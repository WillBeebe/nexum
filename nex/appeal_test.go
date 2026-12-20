package nex

import (
	"errors"
	"maps"
	"slices"
	"testing"
)

func newAppealTestCase(t *testing.T, handoff TaskHandoffV3, size int) (AppealCase, []Identity, Identity) {
	t.Helper()
	c := AppealCase{
		Nonce: "rollback-checksum-appeal", Dispute: "The delivery omitted the rollback checksum.",
		TaskID: handoff.Task.ID(), ResultHash: Hash(handoff.Result),
		ArtifactSlot: handoff.Result.Artifacts[0].Slot,
		Rules:        AppealRules{Quorum: uint64(size), MinWinningVotes: 2},
		VoteCloseAt:  20, ResolveByAt: 30,
	}
	voters := make([]Identity, size)
	for i := range voters {
		voter, err := NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		voters[i] = voter
		c.Panel = append(c.Panel, AppealReviewer{Identity: protocolPublic(voter)})
	}
	resolver, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c.Resolver = protocolPublic(resolver)
	return c, voters, resolver
}

func newAttestedAppeal(t *testing.T, c AppealCase, handoff TaskHandoffV3, resolver Identity) *PublicAccordV3 {
	t.Helper()
	spec, err := BuildAppealAccordSpec(c, handoff)
	if err != nil {
		t.Fatal(err)
	}
	accord, err := NewPublicAccordV3(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := accord.AttestEvidence(resolver, AttestPayload{EvidenceID: AppealHandoffEvidence, HandoffV3: &handoff}, 1); err != nil {
		t.Fatalf("AttestEvidence: %v", err)
	}
	return accord
}

func appendAppealTestVote(t *testing.T, a *PublicAccordV3, voter Identity, option string, position BallotPosition, rationale string, at int64) {
	t.Helper()
	ballot, err := SignPublicAccordV3Ballot(voter, a.spec, a.ProposalStateDigest(), 1, map[string]BallotPosition{option: position}, AppealRationaleHash(rationale), at)
	if err != nil {
		t.Fatalf("SignPublicAccordV3Ballot: %v", err)
	}
	if err := a.CastBallot(ballot); err != nil {
		t.Fatalf("CastBallot: %v", err)
	}
}

func closeAppealTestAccord(t *testing.T, a *PublicAccordV3, resolver Identity, expire bool) string {
	t.Helper()
	if expire {
		out, err := a.Expire(resolver, Hash("deadline_expired"), a.spec.ResolveByAt)
		if err != nil {
			t.Fatalf("Expire: %v", err)
		}
		return out.Head
	}
	out, err := a.Resolve(resolver, Hash("voting closed"), a.spec.VoteCloseAt)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return out.Head
}

func TestAppealStandaloneOutcomes(t *testing.T) {
	fx := govV3BuildNativeTaskFixture(t, "appeal-standalone", TaskAccepted, false, false)
	handoff := fx.handoffV3
	const minority = "The binary met the release checks. The rollback checksum can follow separately."
	tests := []struct {
		name    string
		size    int
		options []string
		expire  bool
		want    AccordPhase
	}{
		{"split", 3, []string{AppealRemand, AppealRemand, AppealUphold}, false, AccordPhaseDecided},
		{"deadlocked", 4, []string{AppealRemand, AppealRemand, AppealUphold, AppealUphold}, false, AccordPhaseDeadlocked},
		{"expired", 3, []string{AppealReject}, true, AccordPhaseExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, voters, resolver := newAppealTestCase(t, handoff, tt.size)
			accord := newAttestedAppeal(t, c, handoff, resolver)
			rationales := make(map[string]string, len(tt.options))
			for i, option := range tt.options {
				rationale := "The rollback checksum is required by the release terms."
				if option == AppealUphold {
					rationale = minority
				}
				appendAppealTestVote(t, accord, voters[i], option, BallotApprove, rationale, int64(i+2))
				rationales[c.Panel[i].Identity.ID()] = rationale
			}
			head := closeAppealTestAccord(t, accord, resolver, tt.expire)
			proof := AppealProof{Accord: accord.Bundle(), Rationales: rationales}
			result, err := VerifyAppeal(c, proof, head)
			if err != nil {
				t.Fatal(err)
			}
			if result.Accord.Phase != tt.want || len(result.Votes) != len(tt.options) {
				t.Fatalf("got %+v with %d votes", result.Accord.Outcome, len(result.Votes))
			}
			outcome := result.Accord.Outcome
			if len(result.Accord.Evidence) != 1 || result.Accord.Evidence[0].ResultHash != c.ResultHash {
				t.Fatalf("ruling omitted verified handoff evidence: %+v", result.Accord.Evidence)
			}
			if tt.want == AccordPhaseDecided {
				if outcome.WinningOptionID != AppealRemand || outcome.WinningBinding.Disposition != DispositionRemediate ||
					len(result.Dissents) != 1 || result.Dissents[0].Rationale != minority ||
					result.Dissents[0].Actor != c.Panel[2].Identity.ID() {
					t.Fatalf("split ruling did not preserve its minority rationale: %+v", result)
				}
			}
			if tt.want == AccordPhaseDeadlocked && (outcome.DeadlockReason != DeadlockTie ||
				!slices.Equal(outcome.TiedOptionIDs, []string{AppealRemand, AppealUphold})) {
				t.Fatalf("incorrect tie outcome: %+v", outcome)
			}
			if tt.expire && (outcome.ReasonHash != Hash("deadline_expired") || outcome.ResolvedAt != c.ResolveByAt ||
				result.Votes[0].Rationale != rationales[c.Panel[0].Identity.ID()]) {
				t.Fatalf("expiry did not preserve cast rationale: %+v", result)
			}
			for _, opt := range proof.Accord.Spec.GenesisOptions {
				_, err := AuthorizeAppealDisposition(c, proof, head, opt.Binding)
				if tt.want == AccordPhaseDecided && opt.ID == AppealRemand {
					if err != nil {
						t.Fatalf("winning binding refused: %v", err)
					}
				} else if !errors.Is(err, ErrAccordBinding) {
					t.Fatalf("non-winning binding returned %v", err)
				}
			}
			if tt.want != AccordPhaseDecided {
				return
			}
			alteredAction := *outcome.WinningBinding
			alteredAction.ActionHash = Hash("different action")
			alteredParameters := *outcome.WinningBinding
			alteredParameters.ParametersHash = Hash("different parameters")
			for _, altered := range []OptionBinding{alteredAction, alteredParameters} {
				if _, err := AuthorizeAppealDisposition(c, proof, head, altered); !errors.Is(err, ErrAccordBinding) {
					t.Fatalf("altered winning binding returned %v", err)
				}
			}
			proof.Rationales = maps.Clone(proof.Rationales)
			proof.Rationales[c.Panel[2].Identity.ID()] = "substitute"
			if _, err := VerifyAppeal(c, proof, head); !errors.Is(err, ErrAppealRationale) {
				t.Fatalf("altered rationale returned %v", err)
			}
			if _, err := VerifyAppeal(c, proof, Hash("another head")); !errors.Is(err, ErrAccordStale) {
				t.Fatalf("untrusted head returned %v", err)
			}
			changed := c
			changed.Dispute = "A different dispute."
			if _, err := VerifyAppeal(changed, proof, head); !errors.Is(err, ErrAccordStale) {
				t.Fatalf("changed local case returned %v", err)
			}
		})
	}
}

func TestAppealDerivesExclusionsAndRejectsInvalidHandoff(t *testing.T) {
	fx := govV3BuildNativeTaskFixture(t, "appeal-exclusions", TaskAccepted, false, false)
	handoff := fx.handoffV3
	c, _, _ := newAppealTestCase(t, handoff, 3)
	witness := fx.wit1.pub
	alias := clonePublic(witness)
	alias.Encryption = c.Panel[0].Identity.Encryption
	if alias.ID() == witness.ID() {
		t.Fatal("expected a distinct identity with the witness signing key")
	}
	interestedIdentity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	interested := protocolPublic(interestedIdentity)
	c.InterestedParties = []Public{interested}
	if _, err := BuildAppealAccordSpec(c, handoff); err != nil {
		t.Fatalf("independent panel was refused: %v", err)
	}
	for _, excluded := range []Public{fx.auth.pub, fx.worker.pub, witness, alias, interested} {
		for _, resolver := range []bool{true, false} {
			candidate := c
			candidate.Panel = slices.Clone(c.Panel)
			if resolver {
				candidate.Resolver = excluded
			} else {
				candidate.Panel[0].Identity = excluded
			}
			if _, err := BuildAppealAccordSpec(candidate, handoff); !errors.Is(err, ErrAppealConflict) {
				t.Fatalf("excluded identity %s admitted (resolver=%t): %v", excluded.ID(), resolver, err)
			}
		}
	}
	foreignResult := c
	foreignResult.ResultHash = Hash("another result")
	if _, err := BuildAppealAccordSpec(foreignResult, handoff); !errors.Is(err, ErrTaskHandoffV3) {
		t.Fatalf("foreign result pin returned %v", err)
	}
	tampered := handoff
	tampered.Terminal.Signature = slices.Clone(handoff.Terminal.Signature)
	tampered.Terminal.Signature[0] ^= 1
	if _, err := BuildAppealAccordSpec(c, tampered); !errors.Is(err, ErrTaskHandoffV3) {
		t.Fatalf("tampered upstream signature returned %v", err)
	}
}

func TestAppealRejectsMultipleBallotsFromSameReviewer(t *testing.T) {
	fx := govV3BuildNativeTaskFixture(t, "appeal-equivocation", TaskAccepted, true, false)
	handoff := fx.handoffV3
	c, voters, resolver := newAppealTestCase(t, handoff, 3)
	accord := newAttestedAppeal(t, c, handoff, resolver)
	const rationale = "The record supports additional review."
	appendAppealTestVote(t, accord, voters[0], AppealRemand, BallotApprove, rationale, 2)
	secondBallot, err := SignPublicAccordV3Ballot(voters[0], accord.spec, accord.ProposalStateDigest(), 1, map[string]BallotPosition{AppealUphold: BallotAbstain}, AppealRationaleHash(rationale), 3)
	if err != nil {
		t.Fatalf("SignPublicAccordV3Ballot: %v", err)
	}
	if err := accord.CastBallot(secondBallot); !errors.Is(err, ErrAccordEquivocation) {
		t.Fatalf("second ballot in live accord returned %v, want ErrAccordEquivocation", err)
	}
	// Also test forged bundle with duplicate voter ballots fails closed in VerifyAppeal.
	head := closeAppealTestAccord(t, accord, resolver, true)
	bundle := accord.Bundle()
	bundle.Ballots = append(bundle.Ballots, secondBallot)
	proof := AppealProof{
		Accord:     bundle,
		Rationales: map[string]string{c.Panel[0].Identity.ID(): rationale},
	}
	if _, err := VerifyAppeal(c, proof, head); err == nil {
		t.Fatalf("forged duplicate ballot bundle unexpectedly verified")
	}
}
