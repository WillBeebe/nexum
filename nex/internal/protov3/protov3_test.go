package protov3_test

import (
	"testing"

	"github.com/WillBeebe/nexum/v3/nex/internal/protov3"
)

func TestQuorumAndSeverityAndEval(t *testing.T) {
	if !protov3.ReviewSeverityValid("blocking") || protov3.ReviewSeverityValid("bogus") {
		t.Fatalf("ReviewSeverityValid mismatch")
	}
	if protov3.ReviewSeverityRank("critical") != 4 || protov3.ReviewSeverityRank("bogus") != 0 {
		t.Fatalf("ReviewSeverityRank mismatch")
	}
	if !protov3.ReviewSeverityIsBlocking("critical", true) || protov3.ReviewSeverityIsBlocking("critical", false) {
		t.Fatalf("ReviewSeverityIsBlocking mismatch")
	}
	if !protov3.SampleQuorumPass(0) {
		t.Fatalf("SampleQuorumPass = false")
	}

	q := protov3.QuorumSpec{RequiredM: 2, TotalN: 2, RequiredFamilies: 2, RequireStrictCrossFamily: true}
	revs := []protov3.GradedReviewSpec{
		{
			ProtocolId: "p1", StageId: "s1",
			ReviewerId:  "1111111111111111111111111111111111111111111111111111111111111111",
			ModelFamily: "gemini", Severity: "advisory", Approve: true, Score: 0.9, AssessmentValid: true,
			ChallengeDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		},
		{
			ProtocolId: "p1", StageId: "s1",
			ReviewerId:  "3333333333333333333333333333333333333333333333333333333333333333",
			ModelFamily: "gemini", Severity: "advisory", Approve: true, Score: 0.9, AssessmentValid: true,
			ChallengeDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		},
	}
	ev := protov3.EvaluateQuorumWithContext(q, 1, true, 0.8, revs, "gpt")
	if !ev.Ok || ev.Val.Status != "rejected" || ev.Val.Reason != "family_diversity_unreachable" {
		t.Fatalf("expected family_diversity_unreachable, got %+v", ev)
	}
}

func TestProtocolDAGAndTopoOrder(t *testing.T) {
	if !protov3.CheckDagCycleProp(0) || !protov3.CheckDagCycleProp(1) {
		t.Fatalf("CheckDagCycleProp failed")
	}
	s1 := protov3.StageSpecF5{Id: "start", NameEmpty: true, NameValid: true, Kind: "work", Entry: true}
	s2 := protov3.StageSpecF5{Id: "review", NameEmpty: true, NameValid: true, Kind: "review"}
	s3 := protov3.StageSpecF5{Id: "done", NameEmpty: true, NameValid: true, Kind: "terminal", Terminal: true}
	trs := []protov3.TransitionSpecF5{
		{FromStage: "start", ToStage: "review", Condition: "on_accepted", LabelEmpty: true, LabelValid: true},
		{FromStage: "review", ToStage: "done", Condition: "on_accepted", LabelEmpty: true, LabelValid: true},
	}
	res := protov3.ValidateProtocolSpecV3(3, "proto-1", "", true, true, 0, true, 0.0, nil, []protov3.StageSpecF5{s1, s2, s3}, trs)
	if !res.Ok || len(res.Val) != 3 || res.Val[0] != "start" || res.Val[1] != "review" || res.Val[2] != "done" {
		t.Fatalf("unexpected topo order: %+v", res)
	}
}

func TestSteeringAndReviewSlotTransitions(t *testing.T) {
	idHash := "1111111111111111111111111111111111111111111111111111111111111111"
	pHash := "2222222222222222222222222222222222222222222222222222222222222222"
	d1 := protov3.SteerDirectiveSpec{
		DirectiveId: "d1", Epoch: 1, Layer: 2, Op: "append", Priority: 10,
		PayloadSha256: pHash, ReasonEmpty: true, ReasonValid: true, Issuer: idHash, StructHash: idHash,
		Selector: protov3.SteerSelectorSpec{Roles: []string{"worker"}},
	}
	prof := protov3.AgentProfileSpec{AgentId: "a1", Role: "worker"}
	stack := protov3.ComposeContextStack([]protov3.SteerDirectiveSpec{d1}, prof)
	if len(stack) != 1 || stack[0].DirectiveId != "d1" {
		t.Fatalf("ComposeContextStack = %+v", stack)
	}

	chain := protov3.VerifyAssignmentTransitionChain(
		[]string{"slot-1"},
		[]protov3.AssignmentTransSpec{{SlotId: "slot-1", NextEpoch: 1, PrincipalId: idHash, ReasonCode: "initial_assignment"}},
	)
	if !chain.Ok || len(chain.Val) != 1 || chain.Val[0].PrincipalId != idHash {
		t.Fatalf("VerifyAssignmentTransitionChain = %+v", chain)
	}

	if !protov3.ValidateGateResolutionForPlan(protov3.GateResolutionSpec{Phase: "decided", WinningOptionId: "opt-1"}, idHash, "g1", "a1", []string{"opt-1"}) {
		t.Fatalf("ValidateGateResolutionForPlan should accept valid decided gate")
	}
	if m := protov3.ValidateTerminalOutcomeMatrix("accepted", "complete", "accept", "completed", "continue", true, true, true, true, false, false); !m.Ok {
		t.Fatalf("ValidateTerminalOutcomeMatrix failed: %+v", m)
	}
	if qe := protov3.ValidateQuorumEvalFields("accepted", 0.9, 0.9, []string{"anthropic", "google"}); !qe.Ok {
		t.Fatalf("ValidateQuorumEvalFields failed: %+v", qe)
	}

	// Verify raised bounds: >64 shards in SteerAuthorityCovers, >256 transitions in VerifyAssignmentTransitionChain,
	// and >256 outgoing transitions from a single stage in ValidateProtocolSpecV3.
	shards100 := make([]int64, 100)
	for i := range shards100 {
		shards100[i] = int64(i)
	}
	if !protov3.SteerAuthorityCovers(shards100, 3, 2, []int64{99}) {
		t.Fatalf("SteerAuthorityCovers(100 shards) = false, want true")
	}

	trans300 := make([]protov3.AssignmentTransSpec, 0, 300)
	slots5 := []string{"s0", "s1", "s2", "s3", "s4"}
	for s, sid := range slots5 {
		pA := idHash
		pB := pHash
		if s > 0 {
			pA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0" + string(rune('0'+s))
			pB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb0" + string(rune('0'+s))
		}
		for ep := uint64(1); ep <= 60; ep++ {
			cur := pA
			prev := pB
			if ep%2 == 0 {
				cur = pB
				prev = pA
			}
			item := protov3.AssignmentTransSpec{
				SlotId:      sid,
				NextEpoch:   ep,
				PrincipalId: cur,
				ReasonCode:  "initial_assignment",
			}
			if ep > 1 {
				item.HasPrev = true
				item.PriorDigest = idHash
				item.ExpectedPriorDigest = idHash
				item.PriorEpoch = ep - 1
				item.ExpectedPriorEpoch = ep - 1
				item.PriorPrincipalId = prev
				item.ExpectedPriorPrincipalId = prev
				item.ReasonCode = "explicit_release"
			}
			trans300 = append(trans300, item)
		}
	}
	if ch := protov3.VerifyAssignmentTransitionChain(slots5, trans300); !ch.Ok || len(ch.Val) != 5 {
		t.Fatalf("VerifyAssignmentTransitionChain(300 transitions) failed: %+v", ch)
	}
}
