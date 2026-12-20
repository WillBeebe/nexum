package session

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

// A peer's freeze is persisted without touching the cached pre-freeze live
// accord. Reusing that cache used to accept post-freeze proposals and then
// overwrite the stored bundle with an unfrozen copy, erasing the freeze.
func TestV3RemoteFreezeDropsStaleLiveAccord(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	aliceID, alicePub := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)
	carolID, carolPub := newV3TestID(t)

	alice, err := Open(filepath.Join(dir, "alice"), aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(dir, "bob"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(dir, "carol"), carolID, "acme"); err != nil {
		t.Fatal(err)
	}

	proof, proofHead := frozenPeerEvidenceV3(t, aliceID, bobID, alicePub, bobPub, carolPub)
	tallyKey := getTestSealedTallyKey(t)
	spec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            "accord-stale-1",
		Nonce:               "stale-nonce-1",
		Purpose:             "stale live accord regression",
		Scope:               "release/v3",
		Participants:        []nex.Public{alicePub, bobPub, carolPub},
		AuthorizedProposers: []string{alicePub.ID(), bobPub.ID()},
		FreezeAuthority:     alicePub.ID(),
		TallyAuthority:      alicePub.ID(),
		PaillierPublicKey:   tallyKey.PublicKey(),
		Voters: []nex.TwoPhaseVoter{
			{Actor: bobPub.ID(), Weight: 2, DomainRoles: []string{"verifier"}},
			{Actor: carolPub.ID(), Weight: 3, DomainRoles: []string{"maintainer"}},
		},
		Evidence: []nex.EvidenceSlot{{
			ID: "ci", Kind: nex.EvidenceProtocolV3, ProtocolID: proof.Spec.ProtocolID,
			ExpectedAuthority: alicePub.ID(), ExpectedHead: proofHead,
			RequiredAttester: bobPub.ID(),
		}},
		MinProposals: 2,
		MaxOptions:   4,
		BallotMode:   nex.BallotSingleChoice,
		TieBreak:     nex.TieBreakLexicographicID,
	}
	_, openEnv, err := alice.OpenTwoPhaseAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, openEnv)

	_, p1, err := alice.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-a", "A", 1), 100)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, p1)
	_, p2, err := bob.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-b", "B", 2), 110)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, bob, alice, p2)

	// Bob has a cached open accord when the remote freeze arrives.
	stale := bob.twoPhaseLive[spec.AccordID]
	if stale == nil {
		t.Fatal("expected a cached open accord")
	}
	_, freezeEnv, err := alice.FreezeTwoPhaseProposals(spec.AccordID, 120)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, freezeEnv)

	if bob.twoPhaseLive[spec.AccordID] != nil {
		t.Fatal("remote freeze left an open accord cached")
	}
	// Simulate a second session reading the freeze with an older cache.
	bob.twoPhaseLive[spec.AccordID] = stale
	before, err := bob.ViewTwoPhaseAccord(spec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	if before.Phase != nex.TwoPhaseSealedVoting || before.FreezeCommitment == "" {
		t.Fatalf("bob view after freeze = %+v", before)
	}

	if _, _, err := bob.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-late", "Late", 3), 125); !errors.Is(err, nex.ErrTwoPhasePhase) {
		t.Fatalf("post-freeze propose on peer err = %v, want ErrTwoPhasePhase", err)
	}

	after, err := bob.ViewTwoPhaseAccord(spec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Phase != nex.TwoPhaseSealedVoting || after.FreezeCommitment != before.FreezeCommitment {
		t.Fatalf("freeze was erased on peer: before=%+v after=%+v", before, after)
	}

	delete(bob.twoPhaseLive, spec.AccordID)
	_, _, err = bob.VoteTwoPhaseSealed(spec.AccordID, map[string]nex.BallotPosition{
		"opt-a": nex.BallotDissent, "opt-b": nex.BallotApprove,
	}, nex.Hash("rationale"), 130)
	if err != nil {
		t.Fatal(err)
	}
	payload := nex.AttestPayload{EvidenceID: "ci", ProtocolV3: &proof}
	_, raw, err := bob.AttestTwoPhaseEvidence(spec.AccordID, payload, 140)
	if err != nil {
		t.Fatalf("attestation after a peer freeze: %v", err)
	}
	deliverV3(t, bob, alice, raw)
	if _, _, err := bob.AttestTwoPhaseEvidence(spec.AccordID, payload, 141); !errors.Is(err, nex.ErrTwoPhasePhase) {
		t.Fatalf("duplicate attestation: %v", err)
	}
	bundle, err := bob.ExportTwoPhaseBundle(spec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Freeze == nil || bundle.Freeze.CommitmentDigest != before.FreezeCommitment ||
		len(bundle.Ballots) != 1 || len(bundle.Attests) != 1 || len(bundle.Proposals) != 2 || bob.twoPhaseLive[spec.AccordID] != nil {
		t.Fatal("attestation changed frozen state or reopened the cache")
	}
}

// Use a native V3 terminal protocol with an incomplete closeout as the evidence.
func frozenPeerEvidenceV3(t *testing.T, owner, worker nex.Identity, cPub, wPub, w1Pub nex.Public) (nex.ProtocolV3EvidenceBundle, string) {
	t.Helper()
	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   "tp-evidence-v3-1",
		Nonce:        "tp-1",
		Purpose:      "produce artifact",
		Participants: []nex.Public{cPub, wPub, w1Pub},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Entry:            true,
			Terminal:         true,
			Kind:             nex.StageKindWork,
			AllowedWorkers:   []string{wPub.ID()},
			AllowedWitnesses: []string{w1Pub.ID()},
			Quorum:           &nex.WitnessQuorum{RequiredM: 1, TotalN: 1, RequiredFamilies: 1},
		}},
		ReviewPolicy: nex.GradedReviewPolicy{BlockOnCritical: true, MaxAllowedMajor: 1, MinAverageScore: 0.50},
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	report, err := nex.SignStageReport(worker, nex.StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "execute",
		WorkerID:    wPub.ID(),
		ModelFamily: "gemini",
		Digest:      nex.Hash("partial-log"),
		Summary:     "partial work before deadline",
		SubmittedAt: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	transcript := nex.ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []nex.StageExecution{{
			StageID: "execute",
			Status:  nex.QuorumPending,
			Report:  &report,
		}},
	}
	tDigest, err := nex.ComputeProtocolV3TranscriptDigest(spec, transcript)
	if err != nil {
		t.Fatal(err)
	}
	logRef := nex.ArtifactRef{MediaType: "text/plain", Size: 3, Digest: nex.Hash("log")}
	term, err := nex.SignTaskTerminalBindingV3(owner, nex.TaskTerminalBindingV3{
		GoalID:               nex.Hash("evidence-goal"),
		TaskID:               nex.Hash("evidence-task"),
		AuthorityID:          cPub.ID(),
		WorkerID:             wPub.ID(),
		ProtocolID:           spec.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     tDigest,
		Generation:           1,
		FinalizedAtHeight:    40,
		SelectedStageID:      "execute",
		SelectedReportDigest: report.Digest,
		Outcome:              nex.TaskIncomplete,
		ProtocolPhase:        "incomplete",
		ResolutionOutcome:    "incomplete",
		WorkOutcome:          nex.WorkAttempted,
		ReasonHash:           nex.Hash("deadline"),
		Artifacts:            []nex.TaskArtifact{{Slot: "fail", Digest: logRef.Digest}},
		IncompleteArtifacts:  []nex.NamedArtifact{{Name: "fail", Ref: logRef}},
	})
	if err != nil {
		t.Fatal(err)
	}
	head, err := term.Digest()
	if err != nil {
		t.Fatal(err)
	}
	bundle := nex.ProtocolV3EvidenceBundle{
		WireGeneration: nex.WireGenerationV3,
		WireSchema:     nex.WireSchemaV3,
		WireKind:       nex.WireKindProtocolV3Bundle,
		Authority:      cPub,
		Spec:           spec,
		Transcript:     transcript,
		Terminal:       term,
	}
	if _, err := nex.VerifyProtocolV3EvidenceBundle(bundle, nex.ProtocolV3EvidencePins{
		ExpectedProtocolID: spec.ProtocolID,
		ExpectedAuthority:  cPub.ID(),
		ExpectedHead:       head,
	}); err != nil {
		t.Fatalf("frozenPeerEvidenceV3 verify: %v", err)
	}
	return bundle, head
}

// TestV3TwoPhaseEvidenceAttestationEnforcesSessionSoDContext verifies that
// Session.SetSoDContext is enforced on both local post-freeze AttestTwoPhaseEvidence
// and incoming wire verifyAttestPayloadForSlot.
func TestV3TwoPhaseEvidenceAttestationEnforcesSessionSoDContext(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	aliceID, alicePub := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)
	carolID, carolPub := newV3TestID(t)

	alice, err := Open(filepath.Join(dir, "alice"), aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(dir, "bob"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(dir, "carol"), carolID, "acme"); err != nil {
		t.Fatal(err)
	}

	// Evidence bundle has NO CausalSoDProofBundle.
	proof, proofHead := frozenPeerEvidenceV3(t, aliceID, bobID, alicePub, bobPub, carolPub)
	tallyKey := getTestSealedTallyKey(t)
	spec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            "accord-sod-attest-1",
		Nonce:               "sod-attest-nonce-1",
		Purpose:             "verify Session.SetSoDContext plumbing",
		Scope:               "release/v3",
		Participants:        []nex.Public{alicePub, bobPub, carolPub},
		AuthorizedProposers: []string{alicePub.ID(), bobPub.ID()},
		FreezeAuthority:     alicePub.ID(),
		TallyAuthority:      alicePub.ID(),
		PaillierPublicKey:   tallyKey.PublicKey(),
		Voters: []nex.TwoPhaseVoter{
			{Actor: bobPub.ID(), Weight: 2, DomainRoles: []string{"verifier"}},
			{Actor: carolPub.ID(), Weight: 3, DomainRoles: []string{"maintainer"}},
		},
		Evidence: []nex.EvidenceSlot{{
			ID: "ci", Kind: nex.EvidenceProtocolV3, ProtocolID: proof.Spec.ProtocolID,
			ExpectedAuthority: alicePub.ID(), ExpectedHead: proofHead,
			RequiredAttester: bobPub.ID(),
		}},
		MinProposals: 2,
		MaxOptions:   4,
		BallotMode:   nex.BallotSingleChoice,
		TieBreak:     nex.TieBreakLexicographicID,
	}

	_, openEnv, err := alice.OpenTwoPhaseAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, openEnv)
	_, p1, err := alice.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-a", "A", 1), 100)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, p1)
	_, p2, err := bob.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-b", "B", 2), 110)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, bob, alice, p2)
	_, freezeEnv, err := alice.FreezeTwoPhaseProposals(spec.AccordID, 120)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, freezeEnv)

	strictSoD := nex.TrustedSoDContextV3{
		RequireCausalSoD:     true,
		ExpectedPolicyDigest: nex.Hash("strict-sod-policy"),
	}
	payload := nex.AttestPayload{EvidenceID: "ci", ProtocolV3: &proof}

	// 1. With strict SoD configured on bob, post-freeze AttestTwoPhaseEvidence MUST fail closed!
	bob.SetSoDContext(strictSoD)
	if _, _, err := bob.AttestTwoPhaseEvidence(spec.AccordID, payload, 125); err == nil {
		t.Fatal("post-freeze AttestTwoPhaseEvidence ignored Session.SetSoDContext")
	}

	// 2. With relaxed SoD on bob, bob signs the attestation; alice with strict SoD MUST reject it on wire ingress!
	bob.SetSoDContext(nex.TrustedSoDContextV3{})
	_, attestEnv, err := bob.AttestTwoPhaseEvidence(spec.AccordID, payload, 125)
	if err != nil {
		t.Fatalf("relaxed AttestTwoPhaseEvidence failed: %v", err)
	}
	alice.SetSoDContext(strictSoD)
	if _, _, err := alice.IncomingWithAck(attestEnv, bobPub); err == nil {
		t.Fatal("incomingTwoPhaseAttestLocked ignored Session.SetSoDContext")
	}

	// 3. Clearing strict SoD on alice accepts the exact same attestation cleanly.
	alice.SetSoDContext(nex.TrustedSoDContextV3{})
	if _, _, err := alice.IncomingWithAck(attestEnv, bobPub); err != nil {
		t.Fatalf("relaxed incomingTwoPhaseAttestLocked failed: %v", err)
	}
}
