package nex

import (
	"bytes"
	"errors"
	"math/big"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

func tpGetTestPaillierKey(t *testing.T) *SealedTallyKey {
	t.Helper()
	return sharedTestSealedTallyKey(t)
}

type tpTestActor struct {
	id  Identity
	pub Public
}

func tpNewActor(t *testing.T) tpTestActor {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	return tpTestActor{id: id, pub: pub}
}

func tpMakeOption(id, title string, priority uint32, guard OptionGuard) AccordOption {
	return AccordOption{
		ID:       id,
		Title:    title,
		Priority: priority,
		Guard:    guard,
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: "continue",
			ActionHash:  Hash("action:" + id + ":" + title),
		},
	}
}

type tpFixture struct {
	proposer1 tpTestActor
	proposer2 tpTestActor
	freezer   tpTestActor
	tallyAuth tpTestActor
	voter1    tpTestActor
	voter2    tpTestActor
	voter3    tpTestActor
	tallyKey  *SealedTallyKey
	spec      TwoPhaseSealedAccordSpec
}

func tpNewFixture(t *testing.T, mode BallotMode) tpFixture {
	t.Helper()
	key := tpGetTestPaillierKey(t)
	p1, p2 := tpNewActor(t), tpNewActor(t)
	freezer, tallyAuth := tpNewActor(t), tpNewActor(t)
	v1, v2, v3 := tpNewActor(t), tpNewActor(t), tpNewActor(t)

	spec := TwoPhaseSealedAccordSpec{
		AccordID:            "accord-twophase-" + string(mode),
		Nonce:               "nonce-01",
		Purpose:             "Dynamic proposal + sealed Paillier voting test",
		Scope:               "release/v3",
		Participants:        []Public{p1.pub, p2.pub, freezer.pub, tallyAuth.pub, v1.pub, v2.pub, v3.pub},
		AuthorizedProposers: []string{p1.pub.ID(), p2.pub.ID()},
		FreezeAuthority:     freezer.pub.ID(),
		TallyAuthority:      tallyAuth.pub.ID(),
		PaillierPublicKey:   key.PublicKey(),
		Voters: []TwoPhaseVoter{
			{Actor: v1.pub.ID(), Weight: 2, DomainRoles: []string{"security"}},
			{Actor: v2.pub.ID(), Weight: 3, DomainRoles: []string{"sre"}},
			{Actor: v3.pub.ID(), Weight: 1, DomainRoles: []string{"release"}},
		},
		MinProposals: 2,
		MaxOptions:   4,
		BallotMode:   mode,
		TieBreak:     TieBreakLexicographicID,
	}
	return tpFixture{
		proposer1: p1,
		proposer2: p2,
		freezer:   freezer,
		tallyAuth: tallyAuth,
		voter1:    v1,
		voter2:    v2,
		voter3:    v3,
		tallyKey:  key,
		spec:      spec,
	}
}

func TestTwoPhaseSealedAccordEndToEndSingleChoiceAndApproval(t *testing.T) {
	t.Parallel()
	for _, mode := range []BallotMode{BallotSingleChoice, BallotApproval} {
		mode := mode
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			fx := tpNewFixture(t, mode)
			acc, err := NewTwoPhaseSealedAccord(fx.spec)
			if err != nil {
				t.Fatalf("NewTwoPhaseSealedAccord: %v", err)
			}
			if acc.Phase() != PhaseOpenProposals {
				t.Fatalf("initial phase = %q, want %q", acc.Phase(), PhaseOpenProposals)
			}

			// Phase 1: Propose options in deliberately unsorted ID order.
			if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-z", "Zero-downtime rollout", 2, OptionGuard{}), 100); err != nil {
				t.Fatalf("ProposeOption opt-z: %v", err)
			}
			if _, err := acc.ProposeOption(fx.proposer2.id, tpMakeOption("opt-a", "Canary rollout", 1, OptionGuard{}), 101); err != nil {
				t.Fatalf("ProposeOption opt-a: %v", err)
			}
			if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-m", "Blue-green cutover", 3, OptionGuard{}), 102); err != nil {
				t.Fatalf("ProposeOption opt-m: %v", err)
			}

			// Atomic Freeze -> canonical sorting + SHA-256 FreezeOptionsCommitment + PhaseSealedVoting.
			freeze, err := acc.FreezeProposals(fx.freezer.id, 200)
			if err != nil {
				t.Fatalf("FreezeProposals: %v", err)
			}
			if acc.Phase() != PhaseSealedVoting {
				t.Fatalf("phase after freeze = %q, want %q", acc.Phase(), PhaseSealedVoting)
			}
			if !acc.ProposalWindowClosed(150) {
				t.Fatalf("ProposalWindowClosed must be true after freeze")
			}
			wantIDs := []string{"opt-a", "opt-m", "opt-z"}
			gotIDs := []string{freeze.Options[0].ID, freeze.Options[1].ID, freeze.Options[2].ID}
			if !slices.Equal(gotIDs, wantIDs) {
				t.Fatalf("frozen option order = %v, want %v", gotIDs, wantIDs)
			}
			if freeze.ProposalCount != 3 || !protocolHash(freeze.CommitmentDigest) {
				t.Fatalf("unexpected freeze commitment: %+v", freeze)
			}

			// Hard-reject any subsequent ProposeOption after freeze!
			if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-late", "Too late", 4, OptionGuard{}), 201); !errors.Is(err, ErrTwoPhasePhase) {
				t.Fatalf("post-freeze ProposeOption err = %v, want ErrTwoPhasePhase", err)
			}
			// Hard-reject double FreezeProposals!
			if _, err := acc.FreezeProposals(fx.freezer.id, 202); !errors.Is(err, ErrTwoPhasePhase) {
				t.Fatalf("double FreezeProposals err = %v, want ErrTwoPhasePhase", err)
			}

			// Phase 2: Cast binary NXOR01 CDS94 Paillier ballots bound to FreezeOptionsCommitment.
			v1Choices := map[string]BallotPosition{"opt-a": BallotApprove, "opt-m": BallotDissent, "opt-z": BallotAbstain}
			v2Choices := map[string]BallotPosition{"opt-a": BallotDissent, "opt-m": BallotApprove, "opt-z": BallotAbstain}
			v3Choices := map[string]BallotPosition{"opt-a": BallotAbstain, "opt-m": BallotApprove, "opt-z": BallotDissent}
			if mode == BallotApproval {
				v3Choices["opt-a"] = BallotApprove // approval mode allows approving >1 option
			}

			ballotSpecs := []struct {
				id      Identity
				choices map[string]BallotPosition
				hash    string
				ts      int64
			}{
				{fx.voter1.id, v1Choices, "r1", 210},
				{fx.voter2.id, v2Choices, "r2", 211},
				{fx.voter3.id, v3Choices, "r3", 212},
			}
			castBallots := make([]TwoPhaseSealedBallot, len(ballotSpecs))
			if err := runParallelOrdered(len(ballotSpecs), 0, func(i int) error {
				bs := ballotSpecs[i]
				b, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, bs.id, bs.choices, Hash(bs.hash), bs.ts)
				if err != nil {
					return err
				}
				castBallots[i] = b
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			b1, b2, b3 := castBallots[0], castBallots[1], castBallots[2]

			// Assert every proof uses binary NXOR\x01 wire format!
			for _, b := range []TwoPhaseSealedBallot{b1, b2, b3} {
				for _, ob := range b.Ballot.Options {
					if !bytes.HasPrefix(ob.ApproveProof, []byte("NXOR\x01")) ||
						!bytes.HasPrefix(ob.DissentProof, []byte("NXOR\x01")) ||
						!bytes.HasPrefix(ob.ExclusiveProof, []byte("NXOR\x01")) {
						t.Fatalf("expected binary NXOR01 CDS94 proof prefix on option %s", ob.OptionID)
					}
				}
				if mode == BallotSingleChoice && !bytes.HasPrefix(b.Ballot.SingleChoiceProof, []byte("NXOR\x01")) {
					t.Fatalf("expected binary NXOR01 prefix on SingleChoiceProof")
				}
			}

			for _, b := range []TwoPhaseSealedBallot{b1, b2, b3} {
				if err := acc.CastSealedBallot(b); err != nil {
					t.Fatalf("CastSealedBallot(%s): %v", b.VoterID, err)
				}
			}

			// Tally homomorphically with GMR equality proofs.
			res, err := acc.Tally(fx.tallyAuth.id, fx.tallyKey, 300)
			if err != nil {
				t.Fatalf("Tally: %v", err)
			}
			if acc.Phase() != PhaseTallied {
				t.Fatalf("phase after tally = %q, want %q", acc.Phase(), PhaseTallied)
			}
			// opt-m received voter2 (weight 3) + voter3 (weight 1) = weight 4; opt-a received at most weight 3.
			if res.WinningOptionID != "opt-m" {
				t.Fatalf("WinningOptionID = %q, want opt-m (tallies=%+v)", res.WinningOptionID, res.OptionTallies)
			}
			if res.ParticipatingCount != 3 || res.ParticipatingWeight != 6 {
				t.Fatalf("participation = (%d, %d), want (3, 6)", res.ParticipatingCount, res.ParticipatingWeight)
			}

			// Full pure-offline verification (public keys only) passes!
			bundle := acc.Bundle()
			if err := VerifyTwoPhaseSealedAccord(bundle); err != nil {
				t.Fatalf("VerifyTwoPhaseSealedAccord valid bundle: %v", err)
			}
		})
	}
}

func TestTwoPhaseSealedAccordPhase1GuardsAndWindowBounds(t *testing.T) {
	t.Parallel()
	fx := tpNewFixture(t, BallotSingleChoice)
	fx.spec.ProposalCloseAt = 150
	fx.spec.MinProposals = 2
	fx.spec.MaxOptions = 2

	acc, err := NewTwoPhaseSealedAccord(fx.spec)
	if err != nil {
		t.Fatalf("NewTwoPhaseSealedAccord: %v", err)
	}
	if acc.ProposalWindowClosed(100) {
		t.Fatalf("window should be open at t=100")
	}
	if !acc.ProposalWindowClosed(150) {
		t.Fatalf("window should be closed at t=150")
	}

	// Unauthorized proposer rejected.
	if _, err := acc.ProposeOption(fx.voter1.id, tpMakeOption("opt-1", "Unauth", 1, OptionGuard{}), 100); !errors.Is(err, ErrTwoPhaseAuthority) {
		t.Fatalf("unauth proposer err = %v, want ErrTwoPhaseAuthority", err)
	}
	// Proposing at/after ProposalCloseAt rejected.
	if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-1", "Late", 1, OptionGuard{}), 150); !errors.Is(err, ErrTwoPhaseProposalWindow) {
		t.Fatalf("late proposal err = %v, want ErrTwoPhaseProposalWindow", err)
	}

	// Propose 1 option, then try to freeze below MinProposals=2 -> rejected.
	if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-1", "First", 1, OptionGuard{}), 100); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.FreezeProposals(fx.freezer.id, 160); !errors.Is(err, ErrTwoPhaseProposalWindow) {
		t.Fatalf("freeze below MinProposals err = %v, want ErrTwoPhaseProposalWindow", err)
	}
	// Duplicate option ID rejected.
	if _, err := acc.ProposeOption(fx.proposer2.id, tpMakeOption("opt-1", "Dup", 2, OptionGuard{}), 105); !errors.Is(err, ErrTwoPhaseOptionDuplicate) {
		t.Fatalf("duplicate option ID err = %v, want ErrTwoPhaseOptionDuplicate", err)
	}
	// Pre-signed proposal via RecordSignedProposal works and reaches MaxOptions=2.
	preSigned, err := SignOptionProposal(fx.proposer2.id, fx.spec, 2, tpMakeOption("opt-2", "Second", 2, OptionGuard{}), 110)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.RecordSignedProposal(preSigned); err != nil {
		t.Fatalf("RecordSignedProposal: %v", err)
	}
	// Exceeding MaxOptions=2 rejected.
	if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-3", "Third", 3, OptionGuard{}), 115); !errors.Is(err, ErrTwoPhaseProposalWindow) {
		t.Fatalf("exceed MaxOptions err = %v, want ErrTwoPhaseProposalWindow", err)
	}
	// Unauthorized FreezeAuthority rejected.
	if _, err := acc.FreezeProposals(fx.proposer1.id, 160); !errors.Is(err, ErrTwoPhaseAuthority) {
		t.Fatalf("unauth freezer err = %v, want ErrTwoPhaseAuthority", err)
	}

	// OptionGuard with attested native V3 ProtocolV3EvidenceBundle evidence.
	pFx := govV3BuildNativeTaskFixture(t, "tp-ci-gate", TaskAccepted, false, false)
	fxG := tpNewFixture(t, BallotSingleChoice)
	fxG.spec.Evidence = []EvidenceSlot{{
		ID:                "ci-gate",
		Kind:              EvidenceProtocolV3,
		ProtocolID:        pFx.specV3.ProtocolID,
		ExpectedAuthority: pFx.auth.pub.ID(),
		ExpectedHead:      pFx.terminalHead,
	}}
	accG, err := NewTwoPhaseSealedAccord(fxG.spec)
	if err != nil {
		t.Fatalf("NewTwoPhaseSealedAccord guarded: %v", err)
	}
	optGuarded := tpMakeOption("opt-guarded", "Guarded Option", 1, OptionGuard{
		AllOf: []EvidencePredicate{{EvidenceID: "ci-gate", Op: GuardOutcomeIn, Outcomes: []TaskOutcome{TaskAccepted}}},
	})
	optFallback := tpMakeOption("opt-fallback", "Fallback Option", 2, OptionGuard{})
	if _, err := accG.ProposeOption(fxG.proposer1.id, optGuarded, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := accG.ProposeOption(fxG.proposer2.id, optFallback, 101); err != nil {
		t.Fatal(err)
	}
	freezeG, err := accG.FreezeProposals(fxG.freezer.id, 150)
	if err != nil {
		t.Fatal(err)
	}
	// Attest native V3 evidence so opt-guarded's guard passes!
	if _, err := accG.AttestEvidenceV3(fxG.freezer.id, AttestPayload{EvidenceID: "ci-gate", ProtocolV3: &pFx.protoBundle}, 155, TrustedSoDContextV3{}); err != nil {
		t.Fatalf("AttestEvidenceV3: %v", err)
	}
	b1, err := EncryptTwoPhaseSealedBallot(fxG.spec, freezeG, fxG.voter2.id, map[string]BallotPosition{"opt-guarded": BallotApprove}, Hash("g1"), 160)
	if err != nil {
		t.Fatal(err)
	}
	if err := accG.CastSealedBallot(b1); err != nil {
		t.Fatal(err)
	}
	resG, err := accG.Tally(fxG.tallyAuth.id, fxG.tallyKey, 200)
	if err != nil {
		t.Fatal(err)
	}
	if resG.WinningOptionID != "opt-guarded" {
		t.Fatalf("guarded winner = %q, want opt-guarded", resG.WinningOptionID)
	}
	if err := VerifyTwoPhaseSealedAccord(accG.Bundle()); err != nil {
		t.Fatalf("VerifyTwoPhaseSealedAccord with OptionGuard+Attest: %v", err)
	}
}

func TestTwoPhaseSealedAccordPostFreezeOptionTamperingRejected(t *testing.T) {
	t.Parallel()
	fx := tpNewFixture(t, BallotSingleChoice)
	acc, err := NewTwoPhaseSealedAccord(fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-a", "Option A", 1, OptionGuard{}), 100); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.ProposeOption(fx.proposer2.id, tpMakeOption("opt-b", "Option B", 2, OptionGuard{}), 101); err != nil {
		t.Fatal(err)
	}
	freeze, err := acc.FreezeProposals(fx.freezer.id, 200)
	if err != nil {
		t.Fatal(err)
	}

	b1, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter1.id, map[string]BallotPosition{"opt-a": BallotApprove, "opt-b": BallotDissent}, Hash("v1"), 210)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter2.id, map[string]BallotPosition{"opt-a": BallotApprove, "opt-b": BallotAbstain}, Hash("v2"), 211)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.CastSealedBallot(b1); err != nil {
		t.Fatal(err)
	}
	if err := acc.CastSealedBallot(b2); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.Tally(fx.tallyAuth.id, fx.tallyKey, 300); err != nil {
		t.Fatal(err)
	}

	// Baseline passes.
	if err := VerifyTwoPhaseSealedAccord(acc.Bundle()); err != nil {
		t.Fatalf("baseline VerifyTwoPhaseSealedAccord: %v", err)
	}

	// Tamper 1: Mutate option title inside Freeze.Options post-freeze.
	t1 := acc.Bundle()
	t1.Freeze.Options[0].Title = "Tampered Post-Freeze Title"
	if err := VerifyTwoPhaseSealedAccord(t1); !errors.Is(err, ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("tampered Freeze.Options title err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}

	// Tamper 2: Inject an extra option into Freeze.Options post-freeze.
	t2 := acc.Bundle()
	t2.Freeze.Options = append(t2.Freeze.Options, tpMakeOption("opt-evil", "Injected", 9, OptionGuard{}))
	if err := VerifyTwoPhaseSealedAccord(t2); !errors.Is(err, ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("injected Freeze.Options err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}

	// Tamper 3: Delete an option from Freeze.Options post-freeze.
	t3 := acc.Bundle()
	t3.Freeze.Options = t3.Freeze.Options[:1]
	if err := VerifyTwoPhaseSealedAccord(t3); !errors.Is(err, ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("deleted Freeze.Options err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}

	// Tamper 4: Reorder Freeze.Options out of canonical sort order.
	t4 := acc.Bundle()
	t4.Freeze.Options[0], t4.Freeze.Options[1] = t4.Freeze.Options[1], t4.Freeze.Options[0]
	if err := VerifyTwoPhaseSealedAccord(t4); !errors.Is(err, ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("reordered Freeze.Options err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}

	// Tamper 5: Rogue FreezeAuthority re-computes digest and re-signs a tampered option list.
	t5 := acc.Bundle()
	specDigest, err := t5.Spec.SpecDigest()
	if err != nil {
		t.Fatal(err)
	}
	t5.Freeze.Options[0].Title = "Rogue Freezer Mutation"
	rogueDigest, err := ComputeFreezeOptionsCommitment(t5.Spec.AccordID, specDigest, t5.Freeze.Options, t5.Freeze.ProposalCount, t5.Freeze.FreezeTimestamp)
	if err != nil {
		t.Fatal(err)
	}
	t5.Freeze.CommitmentDigest = rogueDigest
	t5.Freeze.Signature, err = twoPhaseSign(fx.freezer.id, TwoPhaseFreezeSignDomain, twoPhaseFreezeSignPayload{
		AccordID:         t5.Freeze.AccordID,
		SpecDigest:       t5.Freeze.SpecDigest,
		FreezeAuthority:  t5.Freeze.FreezeAuthority,
		ProposalCount:    t5.Freeze.ProposalCount,
		FreezeTimestamp:  t5.Freeze.FreezeTimestamp,
		CommitmentDigest: rogueDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTwoPhaseSealedAccord(t5); !errors.Is(err, ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("rogue freezer mutation err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}

	// Tamper 6: Ballot encrypted against a DIFFERENT FreezeOptionsCommitment (mismatched contextDigest)
	// fails BOTH live CastSealedBallot AND offline VerifyTwoPhaseSealedAccord!
	altFreeze := cloneFreezeCommitment(freeze)
	altFreeze.FreezeTimestamp = 205
	altDigest, err := ComputeFreezeOptionsCommitment(altFreeze.AccordID, specDigest, altFreeze.Options, altFreeze.ProposalCount, altFreeze.FreezeTimestamp)
	if err != nil {
		t.Fatal(err)
	}
	altFreeze.CommitmentDigest = altDigest
	altBallot, err := EncryptTwoPhaseSealedBallot(fx.spec, altFreeze, fx.voter3.id, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("alt"), 215)
	if err != nil {
		t.Fatal(err)
	}

	// Test against live voting-phase Accord.
	accLive, err := NewTwoPhaseSealedAccord(fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accLive.ProposeOption(fx.proposer1.id, tpMakeOption("opt-a", "Option A", 1, OptionGuard{}), 100); err != nil {
		t.Fatal(err)
	}
	if _, err := accLive.ProposeOption(fx.proposer2.id, tpMakeOption("opt-b", "Option B", 2, OptionGuard{}), 101); err != nil {
		t.Fatal(err)
	}
	liveFreeze, err := accLive.FreezeProposals(fx.freezer.id, 200)
	if err != nil {
		t.Fatal(err)
	}
	if err := accLive.CastSealedBallot(altBallot); !errors.Is(err, ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("mismatched freeze ballot err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}

	// Tamper 7: Re-label altBallot's plaintext CommitmentDigest & ContextDigest to match liveFreeze
	// and re-sign Ed25519 WITHOUT regenerating binary NXOR01 CDS94 proofs -> CDS94 Fiat-Shamir rejects!
	relabeled := cloneTwoPhaseBallot(altBallot)
	relabeled.FreezeCommitmentDigest = liveFreeze.CommitmentDigest
	relabeled.ContextDigest = TwoPhaseBallotContextDigest(fx.spec.AccordID, specDigest, liveFreeze.CommitmentDigest)
	relabeled.Signature, err = twoPhaseSign(fx.voter3.id, TwoPhaseBallotSignDomain, twoPhaseBallotSignPayload{
		AccordID:               relabeled.AccordID,
		SpecDigest:             relabeled.SpecDigest,
		FreezeCommitmentDigest: relabeled.FreezeCommitmentDigest,
		ContextDigest:          relabeled.ContextDigest,
		VoterID:                relabeled.VoterID,
		Ballot:                 relabeled.Ballot,
		CastAt:                 relabeled.CastAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := accLive.CastSealedBallot(relabeled); !errors.Is(err, ErrTwoPhaseBallot) {
		t.Fatalf("relabeled CDS94 context mismatch err = %v, want ErrTwoPhaseBallot", err)
	}

	// Tamper 8: Legacy JSON CDS94 proof (non-NXOR01) is rejected fail-closed!
	pub, err := he.FromPublic(fx.spec.PaillierPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ct, r, err := pub.EncryptBitWithR(1)
	if err != nil {
		t.Fatal(err)
	}
	ctx := TwoPhaseBallotContextDigest(fx.spec.AccordID, specDigest, liveFreeze.CommitmentDigest)
	jsonProof, err := pub.ProveBitJSON(new(big.Int).SetBytes(ct), r, 1, twoPhaseCDS94Domain(fx.spec.AccordID, ctx, fx.voter3.pub.ID(), "opt-a", sealedSlotApprove))
	if err != nil {
		t.Fatal(err)
	}
	validLiveBallot, err := EncryptTwoPhaseSealedBallot(fx.spec, liveFreeze, fx.voter3.id, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("v3"), 215)
	if err != nil {
		t.Fatal(err)
	}
	validLiveBallot.Ballot.Options[0].ApproveCT = ct
	validLiveBallot.Ballot.Options[0].ApproveProof = jsonProof
	validLiveBallot.Signature, err = twoPhaseSign(fx.voter3.id, TwoPhaseBallotSignDomain, twoPhaseBallotSignPayload{
		AccordID:               validLiveBallot.AccordID,
		SpecDigest:             validLiveBallot.SpecDigest,
		FreezeCommitmentDigest: validLiveBallot.FreezeCommitmentDigest,
		ContextDigest:          validLiveBallot.ContextDigest,
		VoterID:                validLiveBallot.VoterID,
		Ballot:                 validLiveBallot.Ballot,
		CastAt:                 validLiveBallot.CastAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := accLive.CastSealedBallot(validLiveBallot); !errors.Is(err, ErrTwoPhaseBallot) {
		t.Fatalf("legacy JSON proof err = %v, want ErrTwoPhaseBallot", err)
	}
}

func TestTwoPhaseSealedAccordBallotEquivocationAndTallyTampering(t *testing.T) {
	t.Parallel()
	fx := tpNewFixture(t, BallotSingleChoice)
	fx.spec.MandatoryRoles = []RoleRequirement{{Role: "security", MinApprovals: 1, MinWeight: 2}}

	acc, err := NewTwoPhaseSealedAccord(fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-a", "A", 1, OptionGuard{}), 100); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.ProposeOption(fx.proposer2.id, tpMakeOption("opt-b", "B", 2, OptionGuard{}), 101); err != nil {
		t.Fatal(err)
	}
	freeze, err := acc.FreezeProposals(fx.freezer.id, 200)
	if err != nil {
		t.Fatal(err)
	}

	// Single-choice voter trying to approve 2 options rejected.
	if _, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter1.id, map[string]BallotPosition{
		"opt-a": BallotApprove,
		"opt-b": BallotApprove,
	}, Hash("double"), 210); !errors.Is(err, ErrTwoPhaseEquivocation) {
		t.Fatalf("single-choice double approve err = %v, want ErrTwoPhaseEquivocation", err)
	}

	// voter1 (role=security, weight=2) approves opt-a; voter2 (role=sre, weight=3) approves opt-b.
	// Mandatory role "security" makes opt-a eligible and disqualifies opt-b despite higher raw weight!
	b1, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter1.id, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("v1"), 210)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter2.id, map[string]BallotPosition{"opt-b": BallotApprove}, Hash("v2"), 211)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.CastSealedBallot(b1); err != nil {
		t.Fatal(err)
	}
	// Duplicate ballot by same voter rejected!
	if err := acc.CastSealedBallot(b1); !errors.Is(err, ErrTwoPhaseEquivocation) {
		t.Fatalf("duplicate voter ballot err = %v, want ErrTwoPhaseEquivocation", err)
	}
	if err := acc.CastSealedBallot(b2); err != nil {
		t.Fatal(err)
	}

	// Wrong Paillier private key rejected at Tally.
	wrongKey := sharedTestSealedTallyKeyAlt(t)
	if _, err := acc.Tally(fx.tallyAuth.id, wrongKey, 300); !errors.Is(err, ErrTwoPhaseAuthority) {
		t.Fatalf("wrong tally key err = %v, want ErrTwoPhaseAuthority", err)
	}

	res, err := acc.Tally(fx.tallyAuth.id, fx.tallyKey, 300)
	if err != nil {
		t.Fatalf("Tally: %v", err)
	}
	if res.WinningOptionID != "opt-a" {
		t.Fatalf("mandatory role winner = %q, want opt-a", res.WinningOptionID)
	}
	if err := VerifyTwoPhaseSealedAccord(acc.Bundle()); err != nil {
		t.Fatalf("VerifyTwoPhaseSealedAccord mandatory role: %v", err)
	}

	// Rogue TallyAuthority forging WinningOptionID to opt-b and re-signing fails offline verification!
	forgedWinner := acc.Bundle()
	forgedWinner.Tally.WinningOptionID = "opt-b"
	forgedWinner.Tally.Signature, err = twoPhaseSign(fx.tallyAuth.id, TwoPhaseTallySignDomain, twoPhaseTallySignPayload{
		AccordID:               forgedWinner.Tally.AccordID,
		SpecDigest:             forgedWinner.Tally.SpecDigest,
		FreezeCommitmentDigest: forgedWinner.Tally.FreezeCommitmentDigest,
		TallyAuthority:         forgedWinner.Tally.TallyAuthority,
		ParticipatingCount:     forgedWinner.Tally.ParticipatingCount,
		ParticipatingWeight:    forgedWinner.Tally.ParticipatingWeight,
		Proof:                  forgedWinner.Tally.Proof,
		OptionTallies:          forgedWinner.Tally.OptionTallies,
		WinningOptionID:        forgedWinner.Tally.WinningOptionID,
		DeadlockReason:         forgedWinner.Tally.DeadlockReason,
		TalliedAt:              forgedWinner.Tally.TalliedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTwoPhaseSealedAccord(forgedWinner); !errors.Is(err, ErrTwoPhaseTally) {
		t.Fatalf("forged tally winner err = %v, want ErrTwoPhaseTally", err)
	}

	// Rogue TallyAuthority forging decrypted count fails GMR VerifyEqual!
	forgedCount := acc.Bundle()
	forgedCount.Tally.Proof.Options[0].ApproveCount = 2
	forgedCount.Tally.Signature, err = twoPhaseSign(fx.tallyAuth.id, TwoPhaseTallySignDomain, twoPhaseTallySignPayload{
		AccordID:               forgedCount.Tally.AccordID,
		SpecDigest:             forgedCount.Tally.SpecDigest,
		FreezeCommitmentDigest: forgedCount.Tally.FreezeCommitmentDigest,
		TallyAuthority:         forgedCount.Tally.TallyAuthority,
		ParticipatingCount:     forgedCount.Tally.ParticipatingCount,
		ParticipatingWeight:    forgedCount.Tally.ParticipatingWeight,
		Proof:                  forgedCount.Tally.Proof,
		OptionTallies:          forgedCount.Tally.OptionTallies,
		WinningOptionID:        forgedCount.Tally.WinningOptionID,
		DeadlockReason:         forgedCount.Tally.DeadlockReason,
		TalliedAt:              forgedCount.Tally.TalliedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTwoPhaseSealedAccord(forgedCount); !errors.Is(err, ErrTwoPhaseTally) {
		t.Fatalf("forged decrypted count err = %v, want ErrTwoPhaseTally", err)
	}

	// Truncated bundle (missing Freeze or missing Tally) rejected.
	noFreeze := acc.Bundle()
	noFreeze.Freeze = nil
	if err := VerifyTwoPhaseSealedAccord(noFreeze); !errors.Is(err, ErrTwoPhasePhase) {
		t.Fatalf("missing freeze err = %v, want ErrTwoPhasePhase", err)
	}
	noTally := acc.Bundle()
	noTally.Tally = nil
	if err := VerifyTwoPhaseSealedAccord(noTally); !errors.Is(err, ErrTwoPhaseTally) {
		t.Fatalf("missing tally err = %v, want ErrTwoPhaseTally", err)
	}
}

func TestTwoPhaseSealedAccordConcurrentBallotsRace(t *testing.T) {
	t.Parallel()
	fx := tpNewFixture(t, BallotApproval)
	acc, err := NewTwoPhaseSealedAccord(fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-a", "A", 1, OptionGuard{}), 100); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.ProposeOption(fx.proposer2.id, tpMakeOption("opt-b", "B", 2, OptionGuard{}), 101); err != nil {
		t.Fatal(err)
	}
	freeze, err := acc.FreezeProposals(fx.freezer.id, 200)
	if err != nil {
		t.Fatal(err)
	}

	b1, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter1.id, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("c1"), 210)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter2.id, map[string]BallotPosition{"opt-a": BallotApprove, "opt-b": BallotDissent}, Hash("c2"), 211)
	if err != nil {
		t.Fatal(err)
	}
	b3, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter3.id, map[string]BallotPosition{"opt-b": BallotApprove}, Hash("c3"), 212)
	if err != nil {
		t.Fatal(err)
	}

	ballots := []TwoPhaseSealedBallot{b1, b2, b3}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	// Launch 2 goroutines per voter racing duplicate submissions + concurrent readers.
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			err := acc.CastSealedBallot(ballots[idx%3])
			if err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, ErrTwoPhaseEquivocation) {
				t.Errorf("unexpected CastSealedBallot race err: %v", err)
			}
			_ = acc.Phase()
			_ = acc.ProposalWindowClosed(250)
			_ = acc.FreezeCommitment()
			_ = acc.Bundle()
		}(i)
	}
	wg.Wait()

	if accepted.Load() != 3 {
		t.Fatalf("accepted ballots = %d, want 3", accepted.Load())
	}
	res, err := acc.Tally(fx.tallyAuth.id, fx.tallyKey, 300)
	if err != nil {
		t.Fatalf("Tally after concurrent voting: %v", err)
	}
	if res.WinningOptionID != "opt-a" {
		t.Fatalf("WinningOptionID = %q, want opt-a", res.WinningOptionID)
	}
	if err := VerifyTwoPhaseSealedAccord(acc.Bundle()); err != nil {
		t.Fatalf("VerifyTwoPhaseSealedAccord after concurrent voting: %v", err)
	}
}

func TestTwoPhaseSealedAccordFinding2SpecDigestMutationAndCrossNonceReplay(t *testing.T) {
	t.Parallel()
	fx := tpNewFixture(t, BallotSingleChoice)
	fx.spec.ProposalCloseAt = 150
	fx.spec.MinProposals = 2
	fx.spec.MaxOptions = 4

	// Canonical determinism: reordering Participants / Voters / AuthorizedProposers yields identical SpecDigest.
	d1, err := fx.spec.SpecDigest()
	if err != nil {
		t.Fatalf("SpecDigest: %v", err)
	}
	reordered := cloneTwoPhaseSpec(fx.spec)
	slices.Reverse(reordered.Participants)
	slices.Reverse(reordered.Voters)
	slices.Reverse(reordered.AuthorizedProposers)
	d2, err := reordered.SpecDigest()
	if err != nil {
		t.Fatalf("reordered SpecDigest: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("canonical SpecDigest differed across slice reorderings")
	}

	acc, err := NewTwoPhaseSealedAccord(fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := acc.ProposeOption(fx.proposer1.id, tpMakeOption("opt-a", "Option A", 1, OptionGuard{}), 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acc.ProposeOption(fx.proposer2.id, tpMakeOption("opt-b", "Option B", 2, OptionGuard{}), 101); err != nil {
		t.Fatal(err)
	}
	freeze, err := acc.FreezeProposals(fx.freezer.id, 160)
	if err != nil {
		t.Fatal(err)
	}
	// Only voter1 and voter2 cast ballots; voter3 is a non-voting voter in Spec.Voters.
	b1, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter1.id, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("r1"), 170)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := EncryptTwoPhaseSealedBallot(fx.spec, freeze, fx.voter2.id, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("r2"), 171)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.CastSealedBallot(b1); err != nil {
		t.Fatal(err)
	}
	if err := acc.CastSealedBallot(b2); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.Tally(fx.tallyAuth.id, fx.tallyKey, 200); err != nil {
		t.Fatal(err)
	}

	baseline := acc.Bundle()
	if err := VerifyTwoPhaseSealedAccord(baseline); err != nil {
		t.Fatalf("baseline VerifyTwoPhaseSealedAccord: %v", err)
	}

	// Mutating ANY Spec field MUST fail VerifyTwoPhaseSealedAccord!
	mutations := []struct {
		name   string
		mutate func(s *TwoPhaseSealedAccordSpec)
	}{
		{"purpose", func(s *TwoPhaseSealedAccordSpec) { s.Purpose = "Mutated purpose" }},
		{"scope", func(s *TwoPhaseSealedAccordSpec) { s.Scope = "mutated/scope" }},
		{"nonce", func(s *TwoPhaseSealedAccordSpec) { s.Nonce = "nonce-02" }},
		{"proposal_close_at", func(s *TwoPhaseSealedAccordSpec) { s.ProposalCloseAt = 155 }},
		{"min_proposals", func(s *TwoPhaseSealedAccordSpec) { s.MinProposals = 1 }},
		{"max_options", func(s *TwoPhaseSealedAccordSpec) { s.MaxOptions = 5 }},
		{"non_voting_voter_weight", func(s *TwoPhaseSealedAccordSpec) { s.Voters[2].Weight = 99 }},
		{"non_voting_voter_removed", func(s *TwoPhaseSealedAccordSpec) { s.Voters = s.Voters[:2] }},
		{"tie_break", func(s *TwoPhaseSealedAccordSpec) { s.TieBreak = TieBreakDeadlock }},
	}
	for _, tc := range mutations {
		t.Run("mutate_"+tc.name, func(t *testing.T) {
			b := acc.Bundle()
			tc.mutate(&b.Spec)
			if err := VerifyTwoPhaseSealedAccord(b); err == nil {
				t.Fatalf("VerifyTwoPhaseSealedAccord accepted mutated Spec.%s", tc.name)
			}
		})
	}

	// Cross-Nonce replay: Phase-1 proposal and Phase-2 ballot from nonce-01 MUST be rejected on nonce-02!
	spec2 := cloneTwoPhaseSpec(fx.spec)
	spec2.Nonce = "nonce-02"
	acc2, err := NewTwoPhaseSealedAccord(spec2)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc2.RecordSignedProposal(p1); err == nil {
		t.Fatalf("cross-Nonce proposal replay unexpectedly accepted")
	}
	if _, err := acc2.ProposeOption(fx.proposer1.id, tpMakeOption("opt-a", "Option A", 1, OptionGuard{}), 100); err != nil {
		t.Fatal(err)
	}
	if _, err := acc2.ProposeOption(fx.proposer2.id, tpMakeOption("opt-b", "Option B", 2, OptionGuard{}), 101); err != nil {
		t.Fatal(err)
	}
	if _, err := acc2.FreezeProposals(fx.freezer.id, 160); err != nil {
		t.Fatal(err)
	}
	if err := acc2.CastSealedBallot(b1); !errors.Is(err, ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("cross-Nonce ballot replay err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}
}

func TestTwoPhaseSealedAccordRejectsSub3072BitModuli(t *testing.T) {
	t.Parallel()
	for _, weakBits := range []int{512, 1024, 2048, 3071} {
		weakMod := testNexRSAModulusOfBits(t, weakBits).Bytes()

		fx := tpNewFixture(t, BallotSingleChoice)
		fx.spec.PaillierPublicKey = weakMod
		if err := fx.spec.Validate(); !errors.Is(err, ErrTwoPhaseSpec) {
			t.Fatalf("TwoPhaseSealedAccordSpec.Validate accepted %d-bit PaillierPublicKey: %v", weakBits, err)
		}

		dist, _ := cloneSharedThreshold3of5(t, []Public{
			fx.proposer1.pub, fx.proposer2.pub, fx.freezer.pub, fx.tallyAuth.pub, fx.voter1.pub,
		})
		weakPK := dist.PublicKey.Clone()
		weakPK.N = slices.Clone(weakMod)
		fxThresh := tpNewFixture(t, BallotSingleChoice)
		fxThresh.spec.PaillierPublicKey = weakMod
		fxThresh.spec.ThresholdPublicKey = weakPK
		fxThresh.spec.ThresholdAuthorities = dist.Authorities
		if err := fxThresh.spec.Validate(); !errors.Is(err, ErrTwoPhaseSpec) {
			t.Fatalf("TwoPhaseSealedAccordSpec.Validate accepted %d-bit ThresholdPublicKey: %v", weakBits, err)
		}
	}
}
