package govcore_test

import (
	"testing"

	"github.com/WillBeebe/nexum/v3/nex/internal/govcore"
)

func TestPrivacyNormalizationAndRetiredPaillier(t *testing.T) {
	res := govcore.NormalizeV3BallotPrivacy("", "public")
	if !res.Ok || res.Val != "public" {
		t.Fatalf("empty default normalize = %+v, want Ok(public)", res)
	}
	res = govcore.NormalizeV3BallotPrivacy("two_phase_sealed", "public")
	if !res.Ok || res.Val != "two_phase_sealed" {
		t.Fatalf("two_phase_sealed = %+v", res)
	}
	res = govcore.NormalizeV3BallotPrivacy("sealed_paillier", "public")
	if res.Ok || res.Err.Code != "ErrGovernanceRetiredPrivacy" {
		t.Fatalf("sealed_paillier = %+v, want ErrGovernanceRetiredPrivacy", res)
	}
	res = govcore.NormalizeV3BallotPrivacy("unknown", "public")
	if res.Ok || res.Err.Code != "ErrGovernancePolicy" {
		t.Fatalf("unknown = %+v, want ErrGovernancePolicy", res)
	}
}

func TestGovernanceEvaluateAndPromotionAndAuthorization(t *testing.T) {
	if !govcore.SampleEvalWinnerOk(0) {
		t.Fatalf("SampleEvalWinnerOk = false (%q)", govcore.SampleEvalWinner(0))
	}

	rules := govcore.GovRules{
		BallotMode:             "single_choice",
		Privacy:                "public",
		MinParticipationCount:  2,
		MinParticipationWeight: 2,
		MinApprovalCount:       1,
		MinApprovalWeight:      1,
		TieBreak:               "deadlock",
		Veto:                   govcore.VetoPolicySpec{Mode: "disabled"},
	}
	opts := []govcore.GovOption{
		{
			Id:                 "opt-a",
			Priority:           1,
			BindingKind:        "disposition",
			BindingCommitment:  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			BindingDisposition: "continue",
			BindingActionHash:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		},
		{
			Id:                 "opt-b",
			Priority:           2,
			BindingKind:        "disposition",
			BindingCommitment:  "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			BindingDisposition: "retry",
			BindingActionHash:  "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
		},
	}
	state := govcore.GovBallotState{
		PublicVotes: []govcore.GovPublicVote{
			{Actor: "v1", GrantId: "g1", OptionId: "opt-a", Position: "approve", Weight: 2, Height: 1},
			{Actor: "v2", GrantId: "g2", OptionId: "opt-b", Position: "approve", Weight: 2, Height: 2},
		},
	}
	dec := govcore.EvaluateGovernance(rules, opts, state, nil)
	if dec.Phase != "deadlocked" || dec.DeadlockReason != "unbroken_tie" {
		t.Fatalf("expected tie deadlock, got %+v", dec)
	}
	promo := govcore.EvaluateGovernancePromotion(dec, "public", opts, govcore.GovPromotionPolicy{
		TargetPrivacy: "two_phase_sealed",
		TopK:          1,
	})
	if !promo.Ok || len(promo.Val.FrozenOptionIds) != 1 || promo.Val.FrozenOptionIds[0] != "opt-a" {
		t.Fatalf("promotion failed: %+v", promo)
	}

	// Tie break lowest_priority picks opt-a and authorizes continue.
	rules.TieBreak = "lowest_priority"
	dec2 := govcore.EvaluateGovernance(rules, opts, state, nil)
	if dec2.Phase != "decided" || dec2.WinningOptionId != "opt-a" {
		t.Fatalf("lowest_priority = %+v", dec2)
	}
	auth := govcore.EvaluateGovernanceAuthorization(dec2, "disposition", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", nil, nil, "")
	if !auth.Ok {
		t.Fatalf("authorization failed: %+v", auth)
	}
}

func TestStringAndOutcomeValidators(t *testing.T) {
	if !govcore.ValidAccordIdBytes([]byte("accord-1")) || govcore.ValidAccordIdBytes([]byte("has space")) {
		t.Fatalf("ValidAccordIdBytes mismatch")
	}
	if !govcore.ValidAccordTextBytes([]byte("hello world")) || govcore.ValidAccordTextBytes([]byte(" leading")) {
		t.Fatalf("ValidAccordTextBytes mismatch")
	}
	if !govcore.ValidOperationIdBytes([]byte("op_1")) || govcore.ValidOperationIdBytes([]byte("bad/slash")) {
		t.Fatalf("ValidOperationIdBytes mismatch")
	}
	if !govcore.CheckAppealBallotChoice("uphold_handoff", "abstain") || govcore.CheckAppealBallotChoice("reverse_handoff", "abstain") {
		t.Fatalf("CheckAppealBallotChoice mismatch")
	}
}
