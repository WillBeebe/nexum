package nex

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
)

func newAppealTestCase(t *testing.T, handoff TaskHandoff, size int) (AppealCase, []Identity, Identity) {
	t.Helper()
	c := AppealCase{
		Nonce: "rollback-checksum-appeal", Dispute: "The delivery omitted the rollback checksum.",
		TaskID: handoff.Task.ID(), ResultHash: Hash(handoff.Result),
		ArtifactSlot: handoff.Result.Artifacts[0].Slot,
		Rules:        AppealRules{Quorum: uint64(size), MinWinningVotes: 2},
		VoteByHeight: 20, ResolveByHeight: 30,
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

func applyAppealTestCommand(t *testing.T, a *Accord, cmd AccordCommand, signer Identity) {
	t.Helper()
	sig, err := SignAccordCommand(signer, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Apply(cmd, sig, cmd.Height); err != nil {
		t.Fatalf("apply %s: %v", cmd.Action, err)
	}
}

func newAttestedAppeal(t *testing.T, c AppealCase, handoff TaskHandoff, resolver Identity) *Accord {
	t.Helper()
	spec, err := BuildAppealAccordSpec(c, handoff)
	if err != nil {
		t.Fatal(err)
	}
	accord, err := NewAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd := accord.Prepare(c.Resolver.ID(), AppealResolverGrant, spec.Scope, "attest", "attach-handoff", 1)
	cmd.Attest = &AttestPayload{EvidenceID: AppealHandoffEvidence, Handoff: &handoff}
	applyAppealTestCommand(t, accord, cmd, resolver)
	return accord
}

func appendAppealTestVote(t *testing.T, a *Accord, voter Identity, option string, position BallotPosition, rationale string, height uint64) {
	t.Helper()
	actor := protocolPublic(voter).ID()
	view := a.View()
	cmd := a.Prepare(actor, "appeal-voter-"+actor, a.spec.Scope, "vote", fmt.Sprintf("vote-%d", view.Height), height)
	cmd.Vote = &VotePayload{OptionID: option, Position: position, RationaleHash: AppealRationaleHash(rationale)}
	applyAppealTestCommand(t, a, cmd, voter)
}

func closeAppealTestAccord(t *testing.T, a *Accord, resolver Identity, expire bool) {
	t.Helper()
	actor := protocolPublic(resolver).ID()
	if expire {
		cmd := a.Prepare(actor, AppealResolverGrant, a.spec.Scope, "expire", "close", a.spec.ResolveByHeight)
		cmd.Expire = &ExpirePayload{ReasonHash: Hash("deadline_expired")}
		applyAppealTestCommand(t, a, cmd, resolver)
		return
	}
	cmd := a.Prepare(actor, AppealResolverGrant, a.spec.Scope, "resolve", "close", a.spec.VoteByHeight)
	cmd.Resolve = &ResolvePayload{ReasonHash: Hash("voting closed")}
	applyAppealTestCommand(t, a, cmd, resolver)
}

func TestAppealStandaloneOutcomes(t *testing.T) {
	f := newHandoffFixture(t, false)
	handoff := f.finalize(t)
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
				appendAppealTestVote(t, accord, voters[i], option, BallotApprove, rationale, uint64(i+2))
				rationales[c.Panel[i].Identity.ID()] = rationale
			}
			closeAppealTestAccord(t, accord, resolver, tt.expire)
			proof := AppealProof{Accord: accord.Bundle(), Rationales: rationales}
			head := accord.View().Head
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
			if tt.expire && (outcome.ExpiredReasonHash != Hash("deadline_expired") || outcome.ResolvedAtHeight != c.ResolveByHeight ||
				result.Votes[0].Rationale != rationales[c.Panel[0].Identity.ID()]) {
				t.Fatalf("expiry did not preserve cast rationale: %+v", result)
			}
			for _, opt := range proof.Accord.Spec.Options {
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
	f := newHandoffFixture(t, false)
	handoff := f.finalize(t)
	c, _, _ := newAppealTestCase(t, handoff, 3)
	witness := protocolPublic(f.world.witness)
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
	for _, excluded := range []Public{protocolPublic(f.world.owner), protocolPublic(f.world.worker), witness, alias, interested} {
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
	if _, err := BuildAppealAccordSpec(foreignResult, handoff); !errors.Is(err, ErrTaskHandoff) {
		t.Fatalf("foreign result pin returned %v", err)
	}
	tampered := cloneProtocol(handoff)
	tampered.Protocol.Events[0].Signature[0] ^= 1
	if _, err := BuildAppealAccordSpec(c, tampered); !errors.Is(err, ErrTaskHandoff) {
		t.Fatalf("tampered upstream signature returned %v", err)
	}
}

func TestAppealRejectsMultipleBallotsFromSameReviewer(t *testing.T) {
	handoff := newHandoffFixture(t, true).finalize(t)
	c, voters, resolver := newAppealTestCase(t, handoff, 3)
	accord := newAttestedAppeal(t, c, handoff, resolver)
	const rationale = "The record supports additional review."
	appendAppealTestVote(t, accord, voters[0], AppealRemand, BallotApprove, rationale, 2)
	appendAppealTestVote(t, accord, voters[0], AppealUphold, BallotAbstain, rationale, 3)
	closeAppealTestAccord(t, accord, resolver, true)
	proof := AppealProof{
		Accord:     accord.Bundle(),
		Rationales: map[string]string{c.Panel[0].Identity.ID(): rationale},
	}
	if _, err := VerifyAppeal(c, proof, accord.View().Head); !errors.Is(err, ErrAccordEquivocation) {
		t.Fatalf("second ballot returned %v", err)
	}
}
