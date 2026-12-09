package nex

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

type v3TestActor struct {
	id  Identity
	pub Public
}

func v3NewActor(t *testing.T) v3TestActor {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	return v3TestActor{id: id, pub: pub}
}

type v3MockSoDValidator struct {
	blockedActor string
	blockedRole  string
	calls        int
}

func (m *v3MockSoDValidator) ValidateSoD(_ ProtocolSpecV3, action SoDAction) error {
	m.calls++
	if action.ActorID == m.blockedActor && (m.blockedRole == "" || action.Role == m.blockedRole) {
		return fmt.Errorf("tainted actor %s forbidden from role %s in stage %s", action.ActorID, action.Role, action.StageID)
	}
	return nil
}

func v3SignedReview(
	t *testing.T,
	reviewer v3TestActor,
	protocolID, stageID, targetDigest, family string,
	sev ReviewSeverity,
	approve bool,
	score float64,
	assessment string,
) GradedReview {
	t.Helper()
	rev, err := SignGradedReview(reviewer.id, GradedReview{
		ProtocolID:      protocolID,
		StageID:         stageID,
		TargetDigest:    targetDigest,
		ReviewerID:      reviewer.pub.ID(),
		ModelFamily:     family,
		Severity:        sev,
		Approve:         approve,
		Score:           score,
		Assessment:      assessment,
		ChallengeDigest: Hash(protocolID + ":" + stageID + ":" + reviewer.pub.ID()),
	})
	if err != nil {
		t.Fatalf("SignGradedReview: %v", err)
	}
	return rev
}

func TestProtocolV3DAGValidationAndTopologicalOrder(t *testing.T) {
	worker := v3NewActor(t)
	w1 := v3NewActor(t)
	w2 := v3NewActor(t)
	decider := v3NewActor(t)
	parts := []Public{worker.pub, w1.pub, w2.pub, decider.pub}

	// 1. Valid diamond DAG.
	diamond := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v3-diamond",
		Purpose:      "Validate declarative multi-stage DAG",
		Participants: parts,
		Stages: []StageSpec{
			{ID: "entry", Entry: true, Kind: StageKindWork, AllowedWorkers: []string{worker.pub.ID()}},
			{ID: "branch_a", Kind: StageKindReview, Quorum: &WitnessQuorum{RequiredM: 1, TotalN: 2}},
			{ID: "branch_b", Kind: StageKindReview, Quorum: &WitnessQuorum{RequiredM: 1, TotalN: 2}},
			{ID: "merge", Terminal: true, Kind: StageKindTerminal},
		},
		Transitions: []TransitionRule{
			{From: "entry", To: "branch_a", Condition: TransitionOnAccepted},
			{From: "entry", To: "branch_b", Condition: TransitionOnAccepted},
			{From: "branch_a", To: "merge", Condition: TransitionOnAccepted},
			{From: "branch_b", To: "merge", Condition: TransitionOnAccepted},
		},
		ReviewPolicy: GradedReviewPolicy{MaxAllowedMajor: 1, BlockOnCritical: true, MinAverageScore: 0.75},
	}
	if err := diamond.Validate(); err != nil {
		t.Fatalf("expected valid diamond DAG, got %v", err)
	}
	order, err := diamond.TopologicalOrder()
	if err != nil {
		t.Fatalf("TopologicalOrder: %v", err)
	}
	wantOrder := []string{"entry", "branch_a", "branch_b", "merge"}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("TopologicalOrder = %v, want %v", order, wantOrder)
	}
	if digest, err := diamond.Digest(); err != nil || !protocolHash(digest) {
		t.Fatalf("Digest failed: digest=%q err=%v", digest, err)
	}

	// 2. Valid multi-entry fan-in DAG.
	fanIn := ProtocolSpecV3{
		ProtocolID: "proto-v3-fanin",
		Stages: []StageSpec{
			{ID: "entry_1", Entry: true},
			{ID: "entry_2", Entry: true},
			{ID: "join", Terminal: true},
		},
		Transitions: []TransitionRule{
			{From: "entry_1", To: "join"},
			{From: "entry_2", To: "join"},
		},
	}
	if err := fanIn.Validate(); err != nil {
		t.Fatalf("expected valid multi-entry fan-in DAG, got %v", err)
	}

	// 3. Invalid cases: empty stages, duplicate IDs, bad endpoints, terminal outgoing edge.
	if err := (ProtocolSpecV3{ProtocolID: "empty"}).Validate(); !errors.Is(err, ErrProtocolV3Spec) {
		t.Fatalf("empty stages err = %v, want ErrProtocolV3Spec", err)
	}
	dupStages := ProtocolSpecV3{
		ProtocolID: "dup",
		Stages:     []StageSpec{{ID: "s1"}, {ID: "s1"}},
	}
	if err := dupStages.Validate(); !errors.Is(err, ErrProtocolV3Spec) {
		t.Fatalf("dup stages err = %v, want ErrProtocolV3Spec", err)
	}
	badEndpoint := ProtocolSpecV3{
		ProtocolID:  "bad-edge",
		Stages:      []StageSpec{{ID: "s1"}},
		Transitions: []TransitionRule{{From: "s1", To: "missing"}},
	}
	if err := badEndpoint.Validate(); !errors.Is(err, ErrProtocolV3Spec) {
		t.Fatalf("bad endpoint err = %v, want ErrProtocolV3Spec", err)
	}
	terminalOut := ProtocolSpecV3{
		ProtocolID:  "term-out",
		Stages:      []StageSpec{{ID: "s1", Terminal: true}, {ID: "s2"}},
		Transitions: []TransitionRule{{From: "s1", To: "s2"}},
	}
	if err := terminalOut.Validate(); !errors.Is(err, ErrProtocolV3Spec) {
		t.Fatalf("terminal outgoing err = %v, want ErrProtocolV3Spec", err)
	}

	// 4. Cycles: self-loop, 3-node cycle, disconnected cycle.
	selfLoop := ProtocolSpecV3{
		ProtocolID:  "self-loop",
		Stages:      []StageSpec{{ID: "s1", Entry: true}},
		Transitions: []TransitionRule{{From: "s1", To: "s1"}},
	}
	if err := selfLoop.Validate(); !errors.Is(err, ErrProtocolV3Cycle) {
		t.Fatalf("self-loop err = %v, want ErrProtocolV3Cycle", err)
	}
	threeCycle := ProtocolSpecV3{
		ProtocolID: "cycle-3",
		Stages:     []StageSpec{{ID: "a", Entry: true}, {ID: "b"}, {ID: "c"}},
		Transitions: []TransitionRule{
			{From: "a", To: "b"},
			{From: "b", To: "c"},
			{From: "c", To: "a"},
		},
	}
	if err := threeCycle.Validate(); !errors.Is(err, ErrProtocolV3Cycle) {
		t.Fatalf("3-cycle err = %v, want ErrProtocolV3Cycle", err)
	}
	disconnCycle := ProtocolSpecV3{
		ProtocolID: "disconn-cycle",
		Stages:     []StageSpec{{ID: "start", Entry: true}, {ID: "x"}, {ID: "y"}},
		Transitions: []TransitionRule{
			{From: "x", To: "y"},
			{From: "y", To: "x"},
		},
	}
	if err := disconnCycle.Validate(); !errors.Is(err, ErrProtocolV3Cycle) {
		t.Fatalf("disconnected cycle err = %v, want ErrProtocolV3Cycle", err)
	}

	// 5. Reachability: unreachable orphan with explicit Entry and without explicit Entry.
	orphanExplicit := ProtocolSpecV3{
		ProtocolID:  "orphan-explicit",
		Stages:      []StageSpec{{ID: "start", Entry: true}, {ID: "next"}, {ID: "orphan"}},
		Transitions: []TransitionRule{{From: "start", To: "next"}},
	}
	if err := orphanExplicit.Validate(); !errors.Is(err, ErrProtocolV3Unreachable) {
		t.Fatalf("orphan explicit err = %v, want ErrProtocolV3Unreachable", err)
	}
	orphanImplicit := ProtocolSpecV3{
		ProtocolID:  "orphan-implicit",
		Stages:      []StageSpec{{ID: "start"}, {ID: "next"}, {ID: "orphan"}},
		Transitions: []TransitionRule{{From: "start", To: "next"}},
	}
	if err := orphanImplicit.Validate(); !errors.Is(err, ErrProtocolV3Unreachable) {
		t.Fatalf("orphan implicit err = %v, want ErrProtocolV3Unreachable", err)
	}

	// 6. Built-in static SoD violation (worker == witness on same stage).
	selfReviewSpec := ProtocolSpecV3{
		ProtocolID:   "static-sod",
		Participants: parts,
		Stages: []StageSpec{{
			ID:               "work",
			Entry:            true,
			AllowedWorkers:   []string{worker.pub.ID()},
			AllowedWitnesses: []string{worker.pub.ID(), w1.pub.ID()},
		}},
	}
	if err := selfReviewSpec.Validate(); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("static SoD err = %v, want ErrProtocolV3SoD", err)
	}

	// 7. External SoDValidator hook (Layer-2 CausalSoDGraph integration).
	sodHook := &v3MockSoDValidator{blockedActor: w2.pub.ID(), blockedRole: "witness"}
	hookedSpec := ProtocolSpecV3{
		ProtocolID:   "hooked-sod",
		Participants: parts,
		Stages: []StageSpec{{
			ID:               "work",
			Entry:            true,
			AllowedWorkers:   []string{worker.pub.ID()},
			AllowedWitnesses: []string{w1.pub.ID(), w2.pub.ID()},
			AllowedDeciders:  []string{decider.pub.ID()},
		}},
		SoDValidator: sodHook,
	}
	if err := hookedSpec.Validate(); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("hooked SoD err = %v, want ErrProtocolV3SoD", err)
	}
	if sodHook.calls == 0 {
		t.Fatalf("expected SoDValidator hook to be invoked")
	}

	// Clearing blocked actor lets Validate() succeed with hook wired.
	sodHook.blockedActor = ""
	if err := hookedSpec.Validate(); err != nil {
		t.Fatalf("expected valid spec with clean SoDValidator, got %v", err)
	}
}

func TestProtocolV3WitnessQuorumEarlySettleAndEarlyReject(t *testing.T) {
	// Validate quorum bounds 1 <= M <= N.
	invalidQuorums := []WitnessQuorum{
		{RequiredM: 0, TotalN: 3},
		{RequiredM: 1, TotalN: 0},
		{RequiredM: 4, TotalN: 3},
		{RequiredM: 2, TotalN: 3, RequiredFamilies: 3},
		{RequiredM: 2, TotalN: 3, RequiredFamilies: -1},
	}
	for i, q := range invalidQuorums {
		if err := q.Validate(); !errors.Is(err, ErrProtocolV3Quorum) {
			t.Fatalf("invalidQuorums[%d] (%+v) err = %v, want ErrProtocolV3Quorum", i, q, err)
		}
	}

	w1, w2, w3, w4, w5 := v3NewActor(t), v3NewActor(t), v3NewActor(t), v3NewActor(t), v3NewActor(t)
	digest := Hash("artifact-v1")

	// 2-of-3 quorum with 2 required families.
	q23 := WitnessQuorum{RequiredM: 2, TotalN: 3, RequiredFamilies: 2}

	r1 := v3SignedReview(t, w1, "p1", "s1", digest, "anthropic", SeverityAdvisory, true, 0.95, "clean")
	r2 := v3SignedReview(t, w2, "p1", "s1", digest, "google", SeverityMinor, true, 0.90, "minor nit")
	r2SameFam := v3SignedReview(t, w2, "p1", "s1", digest, "anthropic", SeverityMinor, true, 0.90, "same family")
	r3 := v3SignedReview(t, w3, "p1", "s1", digest, "openai", SeverityAdvisory, true, 0.92, "lgtm")
	r1Block := v3SignedReview(t, w1, "p1", "s1", digest, "anthropic", SeverityBlocking, false, 0.10, "bug")
	r2Block := v3SignedReview(t, w2, "p1", "s1", digest, "google", SeverityBlocking, false, 0.20, "fail")

	// Early settle at M=2 approvals across 2 distinct families (before 3rd review).
	eval, err := q23.EvaluateQuorum([]GradedReview{r1, r2})
	if err != nil {
		t.Fatalf("EvaluateQuorum early settle: %v", err)
	}
	if eval.Status != QuorumAccepted || eval.ApprovalCount != 2 || eval.RemainingCapacity != 1 {
		t.Fatalf("expected early QuorumAccepted, got %+v", eval)
	}

	// Family diversity check: 2 same-family approvals remain QuorumPending while 3rd slot exists.
	eval, err = q23.EvaluateQuorum([]GradedReview{r1, r2SameFam})
	if err != nil {
		t.Fatalf("EvaluateQuorum same-family pending: %v", err)
	}
	if eval.Status != QuorumPending {
		t.Fatalf("expected QuorumPending with only 1 family, got %+v", eval)
	}
	// Adding 3rd witness from distinct family settles Accepted.
	eval, err = q23.EvaluateQuorum([]GradedReview{r1, r2SameFam, r3})
	if err != nil {
		t.Fatalf("EvaluateQuorum 3rd diff family: %v", err)
	}
	if eval.Status != QuorumAccepted || len(eval.DistinctFamilies) != 2 {
		t.Fatalf("expected QuorumAccepted with 2 families, got %+v", eval)
	}
	// If all 3 approvals share the same family, family diversity is unreachable -> Rejected.
	r3SameFam := v3SignedReview(t, w3, "p1", "s1", digest, "anthropic", SeverityAdvisory, true, 0.91, "same")
	eval, err = q23.EvaluateQuorum([]GradedReview{r1, r2SameFam, r3SameFam})
	if err != nil {
		t.Fatalf("EvaluateQuorum all same family: %v", err)
	}
	if eval.Status != QuorumRejected || eval.Reason != "family_diversity_unreachable" {
		t.Fatalf("expected family_diversity_unreachable rejection, got %+v", eval)
	}

	// Early reject at > N-M blocking dissents (2 blocking in 2-of-3 -> N-M=1 exceeded!).
	eval, err = q23.EvaluateQuorum([]GradedReview{r1Block})
	if err != nil || eval.Status != QuorumPending {
		t.Fatalf("1 blocking in 2-of-3 should stay QuorumPending, got %+v err=%v", eval, err)
	}
	eval, err = q23.EvaluateQuorum([]GradedReview{r1Block, r2Block})
	if err != nil {
		t.Fatalf("EvaluateQuorum early reject: %v", err)
	}
	if eval.Status != QuorumRejected || eval.Reason != "quorum_unreachable" || eval.BlockingCount != 2 {
		t.Fatalf("expected immediate early QuorumRejected at 2 > N-M=1, got %+v", eval)
	}

	// 1 blocking + 2 cross-family approvals in 2-of-3 still settles Accepted.
	eval, err = q23.EvaluateQuorum([]GradedReview{r1Block, r2, r3})
	if err != nil || eval.Status != QuorumAccepted {
		t.Fatalf("1 blocking + 2 approvals in 2-of-3 should settle Accepted, got %+v err=%v", eval, err)
	}

	// 3-of-5 early reject: 2 blocks pending, 3 blocks (> 5-3=2) immediately rejected.
	q35 := WitnessQuorum{RequiredM: 3, TotalN: 5}
	b3 := v3SignedReview(t, w3, "p1", "s1", digest, "openai", SeverityBlocking, false, 0.0, "no")
	eval, err = q35.EvaluateQuorum([]GradedReview{r1Block, r2Block})
	if err != nil || eval.Status != QuorumPending {
		t.Fatalf("2 blocks in 3-of-5 should stay Pending, got %+v err=%v", eval, err)
	}
	eval, err = q35.EvaluateQuorum([]GradedReview{r1Block, r2Block, b3})
	if err != nil || eval.Status != QuorumRejected || eval.RemainingCapacity != 2 {
		t.Fatalf("3 blocks in 3-of-5 should early-reject with 2 slots remaining, got %+v err=%v", eval, err)
	}

	// RequireStrictCrossFamily rejects witnesses matching worker's model family.
	qStrict := WitnessQuorum{RequiredM: 2, TotalN: 3, RequireStrictCrossFamily: true}
	r4SameAsWorker := v3SignedReview(t, w4, "p1", "s1", digest, "google", SeverityAdvisory, true, 0.95, "ok")
	r5Cross := v3SignedReview(t, w5, "p1", "s1", digest, "anthropic", SeverityAdvisory, true, 0.95, "ok")
	eval, err = qStrict.EvaluateQuorumWithContext([]GradedReview{r4SameAsWorker, r5Cross}, GradedReviewPolicy{MaxAllowedMajor: 3}, "google")
	if err != nil || eval.Status != QuorumPending || eval.ApprovalCount != 1 || eval.BlockingCount != 1 {
		t.Fatalf("witness matching worker family should be excluded under strict cross-family, got %+v err=%v", eval, err)
	}

	// Equivocation (duplicate ReviewerID) and > TotalN fail closed.
	if _, err := q23.EvaluateQuorum([]GradedReview{r1, r1}); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("duplicate reviewer err = %v, want ErrProtocolV3Review", err)
	}
	if _, err := q23.EvaluateQuorum([]GradedReview{r1, r2, r3, r4SameAsWorker}); !errors.Is(err, ErrProtocolV3Quorum) {
		t.Fatalf("excess reviews err = %v, want ErrProtocolV3Quorum", err)
	}
}

func TestProtocolV3GradedReviewSigningAndPolicy(t *testing.T) {
	w1, w2, w3 := v3NewActor(t), v3NewActor(t), v3NewActor(t)
	digest := Hash("report-digest")

	rev := v3SignedReview(t, w1, "proto-1", "stage-1", digest, "anthropic", SeverityMinor, true, 0.88, "looks solid")
	if err := VerifyGradedReview(w1.pub, rev); err != nil {
		t.Fatalf("VerifyGradedReview valid: %v", err)
	}

	// Wrong public key rejected.
	if err := VerifyGradedReview(w2.pub, rev); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("wrong pubkey err = %v, want ErrProtocolV3Review", err)
	}

	// Tampering with signed fields rejected.
	tampered := rev
	tampered.Score = 0.99
	if err := VerifyGradedReview(w1.pub, tampered); !errors.Is(err, ErrProtocolV3Signature) {
		t.Fatalf("tampered score err = %v, want ErrProtocolV3Signature", err)
	}
	tampered2 := rev
	tampered2.Assessment = "forged"
	if err := VerifyGradedReview(w1.pub, tampered2); !errors.Is(err, ErrProtocolV3Signature) {
		t.Fatalf("tampered assessment err = %v, want ErrProtocolV3Signature", err)
	}

	// SeverityBlocking with Approve=true is rejected at signing time.
	if _, err := SignGradedReview(w1.id, GradedReview{
		ProtocolID:      "proto-1",
		StageID:         "stage-1",
		ReviewerID:      w1.pub.ID(),
		ModelFamily:     "anthropic",
		Severity:        SeverityBlocking,
		Approve:         true,
		Score:           0.5,
		Assessment:      "contradiction",
		ChallengeDigest: Hash("c1"),
	}); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("blocking+approve err = %v, want ErrProtocolV3Review", err)
	}

	// NaN / out-of-range score rejected.
	if _, err := SignGradedReview(w1.id, GradedReview{
		ProtocolID:      "proto-1",
		StageID:         "stage-1",
		ReviewerID:      w1.pub.ID(),
		ModelFamily:     "anthropic",
		Severity:        SeverityMinor,
		Approve:         true,
		Score:           math.NaN(),
		Assessment:      "nan",
		ChallengeDigest: Hash("c2"),
	}); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("NaN score err = %v, want ErrProtocolV3Review", err)
	}

	// GradedReviewPolicy: BlockOnCritical, MaxAllowedMajor, MinAverageScore.
	q := WitnessQuorum{RequiredM: 2, TotalN: 3}
	critApprove := v3SignedReview(t, w1, "proto-1", "stage-1", digest, "anthropic", SeverityCritical, true, 0.90, "crit")
	critApprove2 := v3SignedReview(t, w2, "proto-1", "stage-1", digest, "google", SeverityCritical, true, 0.90, "crit2")

	// With BlockOnCritical=true, 2 critical reviews count as 2 blocking failures > N-M=1 -> early reject!
	eval, err := q.EvaluateQuorumWithPolicy([]GradedReview{critApprove, critApprove2}, GradedReviewPolicy{
		MaxAllowedMajor: 2,
		BlockOnCritical: true,
		MinAverageScore: 0.70,
	})
	if err != nil || eval.Status != QuorumRejected || eval.BlockingCount != 2 {
		t.Fatalf("BlockOnCritical=true should reject, got %+v err=%v", eval, err)
	}

	// With BlockOnCritical=false, they approve.
	eval, err = q.EvaluateQuorumWithPolicy([]GradedReview{critApprove, critApprove2}, GradedReviewPolicy{
		MaxAllowedMajor: 2,
		BlockOnCritical: false,
		MinAverageScore: 0.70,
	})
	if err != nil || eval.Status != QuorumAccepted {
		t.Fatalf("BlockOnCritical=false should accept, got %+v err=%v", eval, err)
	}

	// MaxAllowedMajor=1: 1 Major allowed, 2 Majors rejected.
	maj1 := v3SignedReview(t, w1, "proto-1", "stage-1", digest, "anthropic", SeverityMajor, true, 0.85, "major 1")
	min2 := v3SignedReview(t, w2, "proto-1", "stage-1", digest, "google", SeverityMinor, true, 0.90, "minor 2")
	maj2 := v3SignedReview(t, w2, "proto-1", "stage-1", digest, "google", SeverityMajor, true, 0.85, "major 2")

	eval, err = q.EvaluateQuorumWithPolicy([]GradedReview{maj1, min2}, GradedReviewPolicy{MaxAllowedMajor: 1, MinAverageScore: 0.80})
	if err != nil || eval.Status != QuorumAccepted {
		t.Fatalf("1 major <= MaxAllowedMajor=1 should accept, got %+v err=%v", eval, err)
	}
	eval, err = q.EvaluateQuorumWithPolicy([]GradedReview{maj1, maj2}, GradedReviewPolicy{MaxAllowedMajor: 1, MinAverageScore: 0.80})
	if err != nil || eval.Status != QuorumRejected || eval.Reason != "major_severity_limit_exceeded" {
		t.Fatalf("2 majors > MaxAllowedMajor=1 should reject, got %+v err=%v", eval, err)
	}

	// MinAverageScore=0.85: unreachable early-reject vs reachable pending vs final accept.
	low1 := v3SignedReview(t, w1, "proto-1", "stage-1", digest, "anthropic", SeverityMinor, true, 0.30, "weak")
	eval, err = q.EvaluateQuorumWithPolicy([]GradedReview{low1}, GradedReviewPolicy{MaxAllowedMajor: 1, MinAverageScore: 0.85})
	// Max possible avg with 2 remaining 1.0s is (0.3+2.0)/3 = 0.7667 < 0.85 -> early reject!
	if err != nil || eval.Status != QuorumRejected || eval.Reason != "min_average_score_unreachable" {
		t.Fatalf("unreachable MinAverageScore should early-reject, got %+v err=%v", eval, err)
	}
	mid1 := v3SignedReview(t, w1, "proto-1", "stage-1", digest, "anthropic", SeverityMinor, true, 0.80, "ok")
	mid2 := v3SignedReview(t, w2, "proto-1", "stage-1", digest, "google", SeverityMinor, true, 0.80, "ok")
	high3 := v3SignedReview(t, w3, "proto-1", "stage-1", digest, "openai", SeverityAdvisory, true, 1.0, "great")
	eval, err = q.EvaluateQuorumWithPolicy([]GradedReview{mid1, mid2}, GradedReviewPolicy{MaxAllowedMajor: 1, MinAverageScore: 0.85})
	if err != nil || eval.Status != QuorumPending {
		t.Fatalf("0.80 avg with 1 remaining witness should stay Pending (max 0.8667 >= 0.85), got %+v err=%v", eval, err)
	}
	eval, err = q.EvaluateQuorumWithPolicy([]GradedReview{mid1, mid2, high3}, GradedReviewPolicy{MaxAllowedMajor: 1, MinAverageScore: 0.85})
	if err != nil || eval.Status != QuorumAccepted {
		t.Fatalf("3rd witness lifting avg to 0.8667 should accept, got %+v err=%v", eval, err)
	}
}

func TestProtocolV3SpeculativeAttemptSetAndConcurrency(t *testing.T) {
	wA, wB, wC, decider := v3NewActor(t), v3NewActor(t), v3NewActor(t), v3NewActor(t)
	parts := []Public{wA.pub, wB.pub, wC.pub, decider.pub}
	pubMap := map[string]Public{
		wA.pub.ID():      wA.pub,
		wB.pub.ID():      wB.pub,
		wC.pub.ID():      wC.pub,
		decider.pub.ID(): decider.pub,
	}

	set, err := NewSpeculativeAttemptSet("proto-hedge", "stage-solve", 3, parts)
	if err != nil {
		t.Fatalf("NewSpeculativeAttemptSet: %v", err)
	}

	if _, err := set.RegisterAttempt(wA.id, "att-a", "anthropic"); err != nil {
		t.Fatalf("RegisterAttempt att-a: %v", err)
	}
	if _, err := set.RegisterAttempt(wB.id, "att-b", "google"); err != nil {
		t.Fatalf("RegisterAttempt att-b: %v", err)
	}
	if _, err := set.RegisterAttempt(wC.id, "att-c", "openai"); err != nil {
		t.Fatalf("RegisterAttempt att-c: %v", err)
	}
	// Exceeding maxAttempts fails.
	if _, err := set.RegisterAttempt(wA.id, "att-d", "anthropic"); !errors.Is(err, ErrSpeculativeAttempt) {
		t.Fatalf("4th attempt err = %v, want ErrSpeculativeAttempt", err)
	}

	// Early prune att-c before winner commit.
	if _, err := set.PruneSpeculativeLoser(decider.id, "att-c", "falsified by unit test", 100); err != nil {
		t.Fatalf("PruneSpeculativeLoser att-c: %v", err)
	}
	// Submitting report to pruned attempt fails.
	if _, err := set.SubmitAttemptReport(wC.id, "att-c", Hash("late"), "late"); !errors.Is(err, ErrAttemptAlreadyPruned) {
		t.Fatalf("report on pruned err = %v, want ErrAttemptAlreadyPruned", err)
	}
	// Committing pruned attempt fails closed with ErrWinnerAlreadyCommitted (and ErrAttemptAlreadyPruned).
	if _, err := set.CommitSpeculativeWinner(decider.id, "att-c", "illegal", 101); !errors.Is(err, ErrWinnerAlreadyCommitted) || !errors.Is(err, ErrAttemptAlreadyPruned) {
		t.Fatalf("commit pruned attempt err = %v, want ErrWinnerAlreadyCommitted+ErrAttemptAlreadyPruned", err)
	}

	// Submit reports for att-a and att-b; wrong worker rejected.
	if _, err := set.SubmitAttemptReport(wB.id, "att-a", Hash("forged"), "spoof"); !errors.Is(err, ErrProtocolV3Signature) {
		t.Fatalf("spoofed report err = %v, want ErrProtocolV3Signature", err)
	}
	if _, err := set.SubmitAttemptReport(wA.id, "att-a", Hash("sol-a"), "solution A"); err != nil {
		t.Fatalf("SubmitAttemptReport att-a: %v", err)
	}
	if _, err := set.SubmitAttemptReport(wB.id, "att-b", Hash("sol-b"), "solution B"); err != nil {
		t.Fatalf("SubmitAttemptReport att-b: %v", err)
	}

	// Worker cannot self-commit own attempt.
	if _, err := set.CommitSpeculativeWinner(wA.id, "att-a", "self", 102); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("self-commit err = %v, want ErrProtocolV3SoD", err)
	}

	// Commit att-a as sole winner.
	winner, err := set.CommitSpeculativeWinner(decider.id, "att-a", "fastest verified solution", 110)
	if err != nil {
		t.Fatalf("CommitSpeculativeWinner att-a: %v", err)
	}
	if winner.AttemptID != "att-a" || winner.ReportDigest != Hash("sol-a") {
		t.Fatalf("unexpected winner: %+v", winner)
	}

	// Double-commit (both same and different attempt) fails closed with ErrWinnerAlreadyCommitted!
	if _, err := set.CommitSpeculativeWinner(decider.id, "att-a", "double", 111); !errors.Is(err, ErrWinnerAlreadyCommitted) {
		t.Fatalf("double commit same err = %v, want ErrWinnerAlreadyCommitted", err)
	}
	if _, err := set.CommitSpeculativeWinner(decider.id, "att-b", "double-other", 112); !errors.Is(err, ErrWinnerAlreadyCommitted) {
		t.Fatalf("double commit other err = %v, want ErrWinnerAlreadyCommitted", err)
	}
	// Cannot prune committed winner!
	if _, err := set.PruneSpeculativeLoser(decider.id, "att-a", "oops", 113); !errors.Is(err, ErrWinnerAlreadyCommitted) {
		t.Fatalf("prune winner err = %v, want ErrWinnerAlreadyCommitted", err)
	}
	// Prune remaining loser att-b cleanly.
	pruneB, err := set.PruneSpeculativeLoser(decider.id, "att-b", "superseded by att-a", 114)
	if err != nil {
		t.Fatalf("PruneSpeculativeLoser att-b: %v", err)
	}
	if pruneB.WinningAttempt != "att-a" {
		t.Fatalf("pruneB.WinningAttempt = %q, want att-a", pruneB.WinningAttempt)
	}

	// Offline snapshot verification passes.
	snap := set.Snapshot()
	if err := VerifySpeculativeAttemptSnapshot(snap, pubMap); err != nil {
		t.Fatalf("VerifySpeculativeAttemptSnapshot valid: %v", err)
	}

	// Tampering with winner digest fails offline verification.
	badSnap := set.Snapshot()
	badSnap.Winner.ReportDigest = Hash("tampered")
	if err := VerifySpeculativeAttemptSnapshot(badSnap, pubMap); err == nil {
		t.Fatalf("expected tampered winner snapshot to fail verification")
	}

	// Tampering to have 2 committed attempts fails offline verification with ErrWinnerAlreadyCommitted.
	doubleSnap := set.Snapshot()
	doubleSnap.Attempts[1].Status = AttemptCommitted
	if err := VerifySpeculativeAttemptSnapshot(doubleSnap, pubMap); !errors.Is(err, ErrWinnerAlreadyCommitted) {
		t.Fatalf("double committed snapshot err = %v, want ErrWinnerAlreadyCommitted", err)
	}

	// Concurrent -race stress test: 16 goroutines racing CommitSpeculativeWinner -> exactly 1 winner!
	raceSet, err := NewSpeculativeAttemptSet("proto-race", "stage-race", 4, parts)
	if err != nil {
		t.Fatalf("NewSpeculativeAttemptSet race: %v", err)
	}
	raceWorkers := []struct {
		id  string
		act v3TestActor
	}{
		{"r1", wA},
		{"r2", wB},
		{"r3", wC},
	}
	for _, rw := range raceWorkers {
		if _, err := raceSet.RegisterAttempt(rw.act.id, rw.id, "family-"+rw.id); err != nil {
			t.Fatalf("RegisterAttempt %s: %v", rw.id, err)
		}
		if _, err := raceSet.SubmitAttemptReport(rw.act.id, rw.id, Hash("out-"+rw.id), "done"); err != nil {
			t.Fatalf("SubmitAttemptReport %s: %v", rw.id, err)
		}
	}

	var wins atomic.Int32
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			attID := raceWorkers[idx%len(raceWorkers)].id
			_, err := raceSet.CommitSpeculativeWinner(decider.id, attID, "race", int64(200+idx))
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, ErrWinnerAlreadyCommitted) {
				t.Errorf("unexpected race error: %v", err)
			}
		}(g)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 speculative winner under concurrency, got %d", wins.Load())
	}
	if err := VerifySpeculativeAttemptSnapshot(raceSet.Snapshot(), pubMap); err != nil {
		t.Fatalf("VerifySpeculativeAttemptSnapshot after race: %v", err)
	}
}

func v3SignedReviewForSpec(
	t *testing.T,
	spec ProtocolSpecV3,
	reviewer v3TestActor,
	stageID, targetDigest, family string,
	sev ReviewSeverity,
	approve bool,
	score float64,
	assessment string,
) GradedReview {
	t.Helper()
	challenge, err := ComputeReviewChallengeDigest(spec, stageID, targetDigest)
	if err != nil {
		t.Fatalf("ComputeReviewChallengeDigest: %v", err)
	}
	rev, err := SignGradedReview(reviewer.id, GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         stageID,
		TargetDigest:    targetDigest,
		ReviewerID:      reviewer.pub.ID(),
		ModelFamily:     family,
		Severity:        sev,
		Approve:         approve,
		Score:           score,
		Assessment:      assessment,
		ChallengeDigest: challenge,
	})
	if err != nil {
		t.Fatalf("SignGradedReview: %v", err)
	}
	return rev
}

func TestProtocolV3VerifyTranscriptEndToEndAndAdversarial(t *testing.T) {
	wA, wB := v3NewActor(t), v3NewActor(t)
	wit1, wit2, wit3 := v3NewActor(t), v3NewActor(t), v3NewActor(t)
	decider := v3NewActor(t)
	parts := []Public{wA.pub, wB.pub, wit1.pub, wit2.pub, wit3.pub, decider.pub}

	sod := &v3MockSoDValidator{}
	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v3-e2e",
		Nonce:        "run-1",
		Purpose:      "End-to-end speculative hedge + 2-of-3 cross-family graded review DAG",
		Participants: parts,
		Stages: []StageSpec{
			{
				ID:                     "hedge",
				Entry:                  true,
				Kind:                   StageKindSpeculative,
				MaxSpeculativeAttempts: 2,
				AllowedWorkers:         []string{wA.pub.ID(), wB.pub.ID()},
				AllowedDeciders:        []string{decider.pub.ID()},
			},
			{
				ID:               "review_gate",
				Kind:             StageKindReview,
				Quorum:           &WitnessQuorum{RequiredM: 2, TotalN: 3, RequiredFamilies: 2, RequireStrictCrossFamily: true},
				AllowedWorkers:   []string{wA.pub.ID()},
				AllowedWitnesses: []string{wit1.pub.ID(), wit2.pub.ID(), wit3.pub.ID()},
				AllowedDeciders:  []string{decider.pub.ID()},
			},
			{
				ID:       "done",
				Terminal: true,
				Kind:     StageKindTerminal,
			},
		},
		Transitions: []TransitionRule{
			{From: "hedge", To: "review_gate", Condition: TransitionOnWinnerCommit},
			{From: "review_gate", To: "done", Condition: TransitionOnAccepted},
		},
		ReviewPolicy: GradedReviewPolicy{
			MaxAllowedMajor: 1,
			BlockOnCritical: true,
			MinAverageScore: 0.85,
		},
		SoDValidator: sod,
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatalf("spec.Digest: %v", err)
	}

	// Stage 1: speculative hedging set bound to spec.Digest().
	hSet, err := NewSpeculativeAttemptSetForSpec(spec, "hedge")
	if err != nil {
		t.Fatalf("NewSpeculativeAttemptSetForSpec: %v", err)
	}
	if _, err := hSet.RegisterAttempt(wA.id, "a1", "google"); err != nil {
		t.Fatal(err)
	}
	if _, err := hSet.RegisterAttempt(wB.id, "a2", "openai"); err != nil {
		t.Fatal(err)
	}
	if _, err := hSet.SubmitAttemptReport(wA.id, "a1", Hash("patch-a1"), "clean patch"); err != nil {
		t.Fatal(err)
	}
	if _, err := hSet.SubmitAttemptReport(wB.id, "a2", Hash("patch-a2"), "slower patch"); err != nil {
		t.Fatal(err)
	}
	if _, err := hSet.CommitSpeculativeWinner(decider.id, "a1", "best patch", 100); err != nil {
		t.Fatal(err)
	}
	if _, err := hSet.PruneSpeculativeLoser(decider.id, "a2", "superseded", 101); err != nil {
		t.Fatal(err)
	}
	hSnap := hSet.Snapshot()

	tr1, err := SignStageTransition(decider.id, StageTransitionRecord{
		ProtocolID: spec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "hedge",
		ToStage:    "review_gate",
		Condition:  TransitionOnWinnerCommit,
		Timestamp:  110,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Stage 2: worker submits report, 2 cross-family witnesses early-settle quorum.
	rep, err := SignStageReport(wA.id, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "review_gate",
		ModelFamily: "google",
		Digest:      Hash("patch-a1"),
		Summary:     "final verified patch",
		SubmittedAt: 120,
	})
	if err != nil {
		t.Fatal(err)
	}
	rev1 := v3SignedReviewForSpec(t, spec, wit1, "review_gate", rep.Digest, "anthropic", SeverityMinor, true, 0.92, "verified")
	rev2 := v3SignedReviewForSpec(t, spec, wit2, "review_gate", rep.Digest, "openai", SeverityAdvisory, true, 0.96, "all tests pass")

	tr2, err := SignStageTransition(decider.id, StageTransitionRecord{
		ProtocolID: spec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "review_gate",
		ToStage:    "done",
		Condition:  TransitionOnAccepted,
		Timestamp:  130,
	})
	if err != nil {
		t.Fatal(err)
	}

	transcript := ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []StageExecution{
			{StageID: "hedge", Speculative: &hSnap},
			{StageID: "review_gate", Report: &rep, Reviews: []GradedReview{rev1, rev2}, Status: QuorumAccepted},
			{StageID: "done"},
		},
		Transitions: []StageTransitionRecord{tr1, tr2},
	}

	if err := VerifyProtocolV3Transcript(spec, transcript); err != nil {
		t.Fatalf("VerifyProtocolV3Transcript valid: %v", err)
	}

	// Adversarial 1: Self-review (worker wA signs review on own stage report) rejected!
	selfRev := v3SignedReviewForSpec(t, spec, wA, "review_gate", rep.Digest, "anthropic", SeverityAdvisory, true, 1.0, "self-lgtm")
	badSelf := transcript
	badSelf.Stages = slices.Clone(transcript.Stages)
	badSelf.Stages[1].Reviews = []GradedReview{selfRev, rev2}
	if err := VerifyProtocolV3Transcript(spec, badSelf); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("self-review transcript err = %v, want ErrProtocolV3SoD", err)
	}

	// Adversarial 2: Forged status (claiming QuorumAccepted when only 1 review exists) rejected!
	badQuorum := transcript
	badQuorum.Stages = slices.Clone(transcript.Stages)
	badQuorum.Stages[1].Reviews = []GradedReview{rev1}
	if err := VerifyProtocolV3Transcript(spec, badQuorum); !errors.Is(err, ErrProtocolV3Transcript) {
		t.Fatalf("forged quorum status err = %v, want ErrProtocolV3Transcript", err)
	}

	// Adversarial 3: Bypassing transition (jumping directly to done without review_gate -> done) rejected!
	badJump := transcript
	badJump.Transitions = []StageTransitionRecord{tr1}
	if err := VerifyProtocolV3Transcript(spec, badJump); !errors.Is(err, ErrProtocolV3Transition) {
		t.Fatalf("unreached stage execution err = %v, want ErrProtocolV3Transition", err)
	}

	// Adversarial 4: Mismatched review TargetDigest rejected!
	wrongTargetRev := v3SignedReviewForSpec(t, spec, wit2, "review_gate", Hash("other-report"), "openai", SeverityAdvisory, true, 0.96, "wrong target")
	badTarget := transcript
	badTarget.Stages = slices.Clone(transcript.Stages)
	badTarget.Stages[1].Reviews = []GradedReview{rev1, wrongTargetRev}
	if err := VerifyProtocolV3Transcript(spec, badTarget); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("mismatched TargetDigest err = %v, want ErrProtocolV3Review", err)
	}

	// Adversarial 5: Empty TargetDigest ("blank check" approval) MUST be rejected!
	emptyTargetRev := v3SignedReview(t, wit2, spec.ProtocolID, "review_gate", "", "openai", SeverityAdvisory, true, 0.96, "blank check")
	badEmptyTarget := transcript
	badEmptyTarget.Stages = slices.Clone(transcript.Stages)
	badEmptyTarget.Stages[1].Reviews = []GradedReview{rev1, emptyTargetRev}
	if err := VerifyProtocolV3Transcript(spec, badEmptyTarget); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("empty TargetDigest blank-check err = %v, want ErrProtocolV3Review", err)
	}

	// Adversarial 6: Worker swaps StageReport.Digest after approvals -> MUST be rejected!
	swappedRep, err := SignStageReport(wA.id, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "review_gate",
		ModelFamily: "google",
		Digest:      Hash("malicious-swapped-patch"),
		Summary:     "swapped post-approval",
		SubmittedAt: 121,
	})
	if err != nil {
		t.Fatal(err)
	}
	badSwap := transcript
	badSwap.Stages = slices.Clone(transcript.Stages)
	badSwap.Stages[1].Report = &swappedRep
	if err := VerifyProtocolV3Transcript(spec, badSwap); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("post-approval report swap err = %v, want ErrProtocolV3Review", err)
	}

	// Adversarial 7: Cross-run replay with reused ProtocolID & different Nonce -> MUST be rejected!
	specRun2 := spec
	specRun2.Nonce = "run-2"
	specRun2Digest, err := specRun2.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProtocolV3Transcript(specRun2, transcript); err == nil {
		t.Fatalf("expected cross-run replay with different Nonce to fail")
	}
	// Even if worker & decider re-sign report/transitions for run-2, replayed run-1 reviews fail ChallengeDigest!
	repRun2, err := SignStageReport(wA.id, StageReport{
		ProtocolID:  specRun2.ProtocolID,
		SpecDigest:  specRun2Digest,
		StageID:     "review_gate",
		ModelFamily: "google",
		Digest:      Hash("patch-a1"),
		Summary:     "final verified patch",
		SubmittedAt: 120,
	})
	if err != nil {
		t.Fatal(err)
	}
	tr1Run2, err := SignStageTransition(decider.id, StageTransitionRecord{
		ProtocolID: specRun2.ProtocolID,
		SpecDigest: specRun2Digest,
		FromStage:  "hedge",
		ToStage:    "review_gate",
		Condition:  TransitionOnWinnerCommit,
		Timestamp:  110,
	})
	if err != nil {
		t.Fatal(err)
	}
	tr2Run2, err := SignStageTransition(decider.id, StageTransitionRecord{
		ProtocolID: specRun2.ProtocolID,
		SpecDigest: specRun2Digest,
		FromStage:  "review_gate",
		ToStage:    "done",
		Condition:  TransitionOnAccepted,
		Timestamp:  130,
	})
	if err != nil {
		t.Fatal(err)
	}
	replayedSpeculative := ProtocolV3Transcript{
		ProtocolID: specRun2.ProtocolID,
		Stages: []StageExecution{
			{StageID: "hedge", Speculative: &hSnap},
			{StageID: "review_gate", Report: &repRun2, Reviews: []GradedReview{rev1, rev2}, Status: QuorumAccepted},
			{StageID: "done"},
		},
		Transitions: []StageTransitionRecord{tr1Run2, tr2Run2},
	}
	if err := VerifyProtocolV3Transcript(specRun2, replayedSpeculative); !errors.Is(err, ErrSpeculativeAttempt) {
		t.Fatalf("cross-run replayed speculative snapshot err = %v, want ErrSpeculativeAttempt", err)
	}
	// Even with a fresh run-2 speculative snapshot, replayed run-1 reviews still fail ChallengeDigest!
	hSetRun2, err := NewSpeculativeAttemptSetForSpec(specRun2, "hedge")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hSetRun2.RegisterAttempt(wA.id, "a1", "google"); err != nil {
		t.Fatal(err)
	}
	if _, err := hSetRun2.SubmitAttemptReport(wA.id, "a1", Hash("patch-a1"), "clean patch"); err != nil {
		t.Fatal(err)
	}
	if _, err := hSetRun2.CommitSpeculativeWinner(decider.id, "a1", "best patch", 100); err != nil {
		t.Fatal(err)
	}
	hSnapRun2 := hSetRun2.Snapshot()
	replayedReviews := ProtocolV3Transcript{
		ProtocolID: specRun2.ProtocolID,
		Stages: []StageExecution{
			{StageID: "hedge", Speculative: &hSnapRun2},
			{StageID: "review_gate", Report: &repRun2, Reviews: []GradedReview{rev1, rev2}, Status: QuorumAccepted},
			{StageID: "done"},
		},
		Transitions: []StageTransitionRecord{tr1Run2, tr2Run2},
	}
	if err := VerifyProtocolV3Transcript(specRun2, replayedReviews); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("cross-run replayed reviews err = %v, want ErrProtocolV3Review", err)
	}

	// Adversarial 8: Arbitrary/unbound ChallengeDigest (valid hex, right TargetDigest, wrong ChallengeDigest) rejected!
	unboundChallengeRev := v3SignedReview(t, wit2, spec.ProtocolID, "review_gate", rep.Digest, "openai", SeverityAdvisory, true, 0.96, "unbound challenge")
	badChallenge := transcript
	badChallenge.Stages = slices.Clone(transcript.Stages)
	badChallenge.Stages[1].Reviews = []GradedReview{rev1, unboundChallengeRev}
	if err := VerifyProtocolV3Transcript(spec, badChallenge); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("unbound ChallengeDigest err = %v, want ErrProtocolV3Review", err)
	}

	// Adversarial 9: Speculative stage with quorum rejects pre-commit reviews, losing-attempt reviews, and competing-worker reviews!
	specHedgeQuorum := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v3-spec-quorum",
		Nonce:        "sq-1",
		Participants: parts,
		Stages: []StageSpec{
			{
				ID:                     "hedge_q",
				Entry:                  true,
				Kind:                   StageKindSpeculative,
				MaxSpeculativeAttempts: 2,
				Quorum:                 &WitnessQuorum{RequiredM: 2, TotalN: 3, RequiredFamilies: 2},
				AllowedWorkers:         []string{wA.pub.ID(), wB.pub.ID()},
				AllowedWitnesses:       []string{wit1.pub.ID(), wit2.pub.ID(), wit3.pub.ID()},
				AllowedDeciders:        []string{decider.pub.ID()},
			},
			{ID: "fin", Terminal: true, Kind: StageKindTerminal},
		},
		Transitions:  []TransitionRule{{From: "hedge_q", To: "fin", Condition: TransitionOnAccepted}},
		ReviewPolicy: GradedReviewPolicy{MaxAllowedMajor: 1, BlockOnCritical: true, MinAverageScore: 0.8},
	}
	sqDigest, err := specHedgeQuorum.Digest()
	if err != nil {
		t.Fatal(err)
	}
	sqSet, err := NewSpeculativeAttemptSetForSpec(specHedgeQuorum, "hedge_q")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqSet.RegisterAttempt(wA.id, "s1", "google"); err != nil {
		t.Fatal(err)
	}
	if _, err := sqSet.RegisterAttempt(wB.id, "s2", "openai"); err != nil {
		t.Fatal(err)
	}
	if _, err := sqSet.SubmitAttemptReport(wA.id, "s1", Hash("win-digest"), "winner"); err != nil {
		t.Fatal(err)
	}
	if _, err := sqSet.SubmitAttemptReport(wB.id, "s2", Hash("lose-digest"), "loser"); err != nil {
		t.Fatal(err)
	}
	uncommittedSnap := sqSet.Snapshot()
	preCommitRev1 := v3SignedReviewForSpec(t, specHedgeQuorum, wit1, "hedge_q", Hash("win-digest"), "anthropic", SeverityAdvisory, true, 0.95, "too early")
	preCommitRev2 := v3SignedReviewForSpec(t, specHedgeQuorum, wit2, "hedge_q", Hash("win-digest"), "openai", SeverityAdvisory, true, 0.95, "too early")
	if err := VerifyProtocolV3Transcript(specHedgeQuorum, ProtocolV3Transcript{
		ProtocolID: specHedgeQuorum.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge_q", Speculative: &uncommittedSnap, Reviews: []GradedReview{preCommitRev1, preCommitRev2}, Status: QuorumAccepted}},
	}); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("pre-commit speculative reviews err = %v, want ErrProtocolV3Review", err)
	}
	if _, err := sqSet.CommitSpeculativeWinner(decider.id, "s1", "best", 200); err != nil {
		t.Fatal(err)
	}
	committedSnap := sqSet.Snapshot()
	// Losing-attempt approval rejected!
	loserRev := v3SignedReviewForSpec(t, specHedgeQuorum, wit2, "hedge_q", Hash("lose-digest"), "openai", SeverityAdvisory, true, 0.95, "wrong attempt")
	if err := VerifyProtocolV3Transcript(specHedgeQuorum, ProtocolV3Transcript{
		ProtocolID: specHedgeQuorum.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge_q", Speculative: &committedSnap, Reviews: []GradedReview{preCommitRev1, loserRev}, Status: QuorumAccepted}},
	}); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("losing-attempt review err = %v, want ErrProtocolV3Review", err)
	}
	// Competing hedger worker (wB) trying to review same stage rejected as SoD!
	specHedgeQuorumNoAllow := specHedgeQuorum
	specHedgeQuorumNoAllow.Stages = slices.Clone(specHedgeQuorum.Stages)
	specHedgeQuorumNoAllow.Stages[0].AllowedWitnesses = nil
	noAllowSet, err := NewSpeculativeAttemptSetForSpec(specHedgeQuorumNoAllow, "hedge_q")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noAllowSet.RegisterAttempt(wA.id, "s1", "google"); err != nil {
		t.Fatal(err)
	}
	if _, err := noAllowSet.RegisterAttempt(wB.id, "s2", "openai"); err != nil {
		t.Fatal(err)
	}
	if _, err := noAllowSet.SubmitAttemptReport(wA.id, "s1", Hash("win-digest"), "winner"); err != nil {
		t.Fatal(err)
	}
	if _, err := noAllowSet.SubmitAttemptReport(wB.id, "s2", Hash("lose-digest"), "loser"); err != nil {
		t.Fatal(err)
	}
	if _, err := noAllowSet.CommitSpeculativeWinner(decider.id, "s1", "best", 200); err != nil {
		t.Fatal(err)
	}
	noAllowSnap := noAllowSet.Snapshot()
	rivalRev := v3SignedReviewForSpec(t, specHedgeQuorumNoAllow, wB, "hedge_q", Hash("win-digest"), "openai", SeverityAdvisory, true, 0.95, "rival")
	if err := VerifyProtocolV3Transcript(specHedgeQuorumNoAllow, ProtocolV3Transcript{
		ProtocolID: specHedgeQuorumNoAllow.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge_q", Speculative: &noAllowSnap, Reviews: []GradedReview{v3SignedReviewForSpec(t, specHedgeQuorumNoAllow, wit1, "hedge_q", Hash("win-digest"), "anthropic", SeverityAdvisory, true, 0.95, "ok"), rivalRev}, Status: QuorumAccepted}},
	}); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("competing hedger witness err = %v, want ErrProtocolV3SoD", err)
	}
	// Winner-bound approvals + spec-bound transition PASS!
	trFin, err := SignStageTransition(decider.id, StageTransitionRecord{
		ProtocolID: specHedgeQuorum.ProtocolID,
		SpecDigest: sqDigest,
		FromStage:  "hedge_q",
		ToStage:    "fin",
		Condition:  TransitionOnAccepted,
		Timestamp:  210,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProtocolV3Transcript(specHedgeQuorum, ProtocolV3Transcript{
		ProtocolID:  specHedgeQuorum.ProtocolID,
		Stages:      []StageExecution{{StageID: "hedge_q", Speculative: &committedSnap, Reviews: []GradedReview{preCommitRev1, preCommitRev2}, Status: QuorumAccepted}, {StageID: "fin"}},
		Transitions: []StageTransitionRecord{trFin},
	}); err != nil {
		t.Fatalf("valid speculative+quorum transcript failed: %v", err)
	}

	// Adversarial 10: Pure review-only stage (no Report, no Speculative) rejects empty or split TargetDigest, passes unanimous TargetDigest!
	reviewOnlySpec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v3-review-only",
		Nonce:        "ro-1",
		Participants: parts,
		Stages: []StageSpec{
			{ID: "audit", Entry: true, Kind: StageKindReview, Quorum: &WitnessQuorum{RequiredM: 2, TotalN: 2, RequiredFamilies: 2}, AllowedWitnesses: []string{wit1.pub.ID(), wit2.pub.ID()}},
			{ID: "approved", Terminal: true, Kind: StageKindTerminal},
		},
		Transitions:  []TransitionRule{{From: "audit", To: "approved", Condition: TransitionOnAccepted}},
		ReviewPolicy: GradedReviewPolicy{MinAverageScore: 0.8},
	}
	roDigest, err := reviewOnlySpec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	roEmpty1 := v3SignedReview(t, wit1, reviewOnlySpec.ProtocolID, "audit", "", "anthropic", SeverityAdvisory, true, 0.9, "blank1")
	roEmpty2 := v3SignedReview(t, wit2, reviewOnlySpec.ProtocolID, "audit", "", "google", SeverityAdvisory, true, 0.9, "blank2")
	if err := VerifyProtocolV3Transcript(reviewOnlySpec, ProtocolV3Transcript{
		ProtocolID: reviewOnlySpec.ProtocolID,
		Stages:     []StageExecution{{StageID: "audit", Reviews: []GradedReview{roEmpty1, roEmpty2}, Status: QuorumAccepted}},
	}); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("review-only empty target err = %v, want ErrProtocolV3Review", err)
	}
	roSplit1 := v3SignedReviewForSpec(t, reviewOnlySpec, wit1, "audit", Hash("doc-1"), "anthropic", SeverityAdvisory, true, 0.9, "doc1")
	roSplit2 := v3SignedReviewForSpec(t, reviewOnlySpec, wit2, "audit", Hash("doc-2"), "google", SeverityAdvisory, true, 0.9, "doc2")
	if err := VerifyProtocolV3Transcript(reviewOnlySpec, ProtocolV3Transcript{
		ProtocolID: reviewOnlySpec.ProtocolID,
		Stages:     []StageExecution{{StageID: "audit", Reviews: []GradedReview{roSplit1, roSplit2}, Status: QuorumAccepted}},
	}); !errors.Is(err, ErrProtocolV3Review) {
		t.Fatalf("review-only split target err = %v, want ErrProtocolV3Review", err)
	}
	roSame2 := v3SignedReviewForSpec(t, reviewOnlySpec, wit2, "audit", Hash("doc-1"), "google", SeverityAdvisory, true, 0.95, "doc1")
	roTr, err := SignStageTransition(decider.id, StageTransitionRecord{
		ProtocolID: reviewOnlySpec.ProtocolID,
		SpecDigest: roDigest,
		FromStage:  "audit",
		ToStage:    "approved",
		Condition:  TransitionOnAccepted,
		Timestamp:  300,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProtocolV3Transcript(reviewOnlySpec, ProtocolV3Transcript{
		ProtocolID:  reviewOnlySpec.ProtocolID,
		Stages:      []StageExecution{{StageID: "audit", Reviews: []GradedReview{roSplit1, roSame2}, Status: QuorumAccepted}, {StageID: "approved"}},
		Transitions: []StageTransitionRecord{roTr},
	}); err != nil {
		t.Fatalf("valid review-only unanimous target failed: %v", err)
	}

	// Adversarial 11: External SoDValidator taints wit1 during offline replay -> ErrProtocolV3SoD!
	sod.blockedActor = wit1.pub.ID()
	sod.blockedRole = "witness"
	if err := VerifyProtocolV3Transcript(spec, transcript); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("tainted witness via SoDValidator err = %v, want ErrProtocolV3SoD", err)
	}
}

func TestProtocolV3Finding3SpeculativePruneAuthSoDAndCrossNonceReplay(t *testing.T) {
	w1, w2 := v3NewActor(t), v3NewActor(t)
	nonDecider, decider, taintedDec := v3NewActor(t), v3NewActor(t), v3NewActor(t)
	parts := []Public{w1.pub, w2.pub, nonDecider.pub, decider.pub, taintedDec.pub}
	pubMap := map[string]Public{
		w1.pub.ID():         w1.pub,
		w2.pub.ID():         w2.pub,
		nonDecider.pub.ID(): nonDecider.pub,
		decider.pub.ID():    decider.pub,
		taintedDec.pub.ID(): taintedDec.pub,
	}

	// 1. Live PruneSpeculativeLoser & CommitSpeculativeWinner enforce AllowedDeciders,
	//    !stageWorkers (rival worker W1 cannot prune W2!), and SoDValidator (Role="decider").
	sod := &v3MockSoDValidator{}
	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-f3-prune",
		Nonce:        "run-1",
		Participants: parts,
		Stages: []StageSpec{
			{
				ID:                     "hedge",
				Entry:                  true,
				Terminal:               true,
				Kind:                   StageKindSpeculative,
				MaxSpeculativeAttempts: 2,
				AllowedWorkers:         []string{w1.pub.ID(), w2.pub.ID()},
				AllowedDeciders:        []string{decider.pub.ID()},
			},
		},
		SoDValidator: sod,
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatal(err)
	}

	set, err := NewSpeculativeAttemptSetForSpec(spec, "hedge")
	if err != nil {
		t.Fatalf("NewSpeculativeAttemptSetForSpec: %v", err)
	}
	if _, err := set.RegisterAttempt(w1.id, "att-w1", "google"); err != nil {
		t.Fatal(err)
	}
	if _, err := set.RegisterAttempt(w2.id, "att-w2", "openai"); err != nil {
		t.Fatal(err)
	}
	if _, err := set.SubmitAttemptReport(w1.id, "att-w1", Hash("w1-out"), "w1"); err != nil {
		t.Fatal(err)
	}
	if _, err := set.SubmitAttemptReport(w2.id, "att-w2", Hash("w2-out"), "w2"); err != nil {
		t.Fatal(err)
	}

	// Rival worker W1 trying to prune W2 rejected!
	if _, err := set.PruneSpeculativeLoser(w1.id, "att-w2", "rival sabotage", 100); err == nil {
		t.Fatalf("rival worker W1 pruning W2 must fail")
	}
	// Non-decider participant trying to prune W2 rejected (AllowedDeciders)!
	if _, err := set.PruneSpeculativeLoser(nonDecider.id, "att-w2", "unauthorized prune", 100); !errors.Is(err, ErrSpeculativeAttempt) {
		t.Fatalf("non-decider pruning W2 err = %v, want ErrSpeculativeAttempt", err)
	}

	// Open AllowedDeciders spec: rival worker W1 STILL rejected (!stageWorkers -> ErrProtocolV3SoD),
	// and SoDValidator-blocked decider rejected (ErrProtocolV3SoD)!
	openDecSpec := spec
	openDecSpec.Stages = slices.Clone(spec.Stages)
	openDecSpec.Stages[0].AllowedDeciders = nil
	sod.blockedActor = taintedDec.pub.ID()
	sod.blockedRole = "decider"
	openSet, err := NewSpeculativeAttemptSetForSpec(openDecSpec, "hedge")
	if err != nil {
		t.Fatalf("NewSpeculativeAttemptSetForSpec(open): %v", err)
	}
	if _, err := openSet.RegisterAttempt(w1.id, "att-w1", "google"); err != nil {
		t.Fatal(err)
	}
	if _, err := openSet.RegisterAttempt(w2.id, "att-w2", "openai"); err != nil {
		t.Fatal(err)
	}
	if _, err := openSet.PruneSpeculativeLoser(w1.id, "att-w2", "rival prune under open deciders", 100); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("rival worker prune under open deciders err = %v, want ErrProtocolV3SoD", err)
	}
	if _, err := openSet.PruneSpeculativeLoser(taintedDec.id, "att-w2", "tainted decider prune", 100); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("SoDValidator-blocked decider prune err = %v, want ErrProtocolV3SoD", err)
	}
	sod.blockedActor = ""

	// 2. Offline forged SpeculativePruneReceipt checks (bypassing live set guards):
	if _, err := set.CommitSpeculativeWinner(decider.id, "att-w1", "valid win", 110); err != nil {
		t.Fatal(err)
	}
	if _, err := set.PruneSpeculativeLoser(decider.id, "att-w2", "valid prune", 111); err != nil {
		t.Fatal(err)
	}
	validSnap := set.Snapshot()
	if err := VerifyProtocolV3Transcript(spec, ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge", Speculative: &validSnap}},
	}); err != nil {
		t.Fatalf("valid speculative transcript failed: %v", err)
	}

	forgePrune := func(signer v3TestActor, digest string) SpeculativePruneReceipt {
		sig, err := protocolV3Sign(signer.id, ProtocolV3SpeculativePruneSignDomain, speculativePruneSignPayload{
			ProtocolID:     spec.ProtocolID,
			SpecDigest:     digest,
			StageID:        "hedge",
			AttemptID:      "att-w2",
			WinningAttempt: "att-w1",
			DeciderID:      signer.pub.ID(),
			Reason:         "forged prune",
			PrunedAt:       112,
		})
		if err != nil {
			t.Fatal(err)
		}
		return SpeculativePruneReceipt{
			ProtocolID:     spec.ProtocolID,
			SpecDigest:     digest,
			StageID:        "hedge",
			AttemptID:      "att-w2",
			WinningAttempt: "att-w1",
			DeciderID:      signer.pub.ID(),
			Reason:         "forged prune",
			PrunedAt:       112,
			Signature:      sig,
		}
	}

	// 2a. Offline rival worker W1 prunes W2 -> rejected by BOTH VerifySpeculativeAttemptSnapshot & VerifyProtocolV3Transcript!
	rivalPruneSnap := validSnap
	rivalPruneSnap.Pruned = []SpeculativePruneReceipt{forgePrune(w1, specDigest)}
	if err := VerifySpeculativeAttemptSnapshot(rivalPruneSnap, pubMap); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("offline rival worker prune snapshot err = %v, want ErrProtocolV3SoD", err)
	}
	if err := VerifyProtocolV3Transcript(spec, ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge", Speculative: &rivalPruneSnap}},
	}); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("offline rival worker prune transcript err = %v, want ErrProtocolV3SoD", err)
	}

	// 2b. Offline non-decider prunes W2 -> rejected by VerifyProtocolV3Transcript (AllowedDeciders)!
	unauthPruneSnap := validSnap
	unauthPruneSnap.Pruned = []SpeculativePruneReceipt{forgePrune(nonDecider, specDigest)}
	if err := VerifyProtocolV3Transcript(spec, ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge", Speculative: &unauthPruneSnap}},
	}); !errors.Is(err, ErrSpeculativeAttempt) {
		t.Fatalf("offline non-decider prune transcript err = %v, want ErrSpeculativeAttempt", err)
	}

	// 2c. Offline SoDValidator-blocked decider prunes W2 under open AllowedDeciders -> rejected with ErrProtocolV3SoD!
	openDigest, err := openDecSpec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSet.SubmitAttemptReport(w1.id, "att-w1", Hash("w1-out"), "w1"); err != nil {
		t.Fatal(err)
	}
	if _, err := openSet.CommitSpeculativeWinner(decider.id, "att-w1", "ok", 110); err != nil {
		t.Fatal(err)
	}
	if _, err := openSet.PruneSpeculativeLoser(taintedDec.id, "att-w2", "clean when unblocked", 111); err != nil {
		t.Fatal(err)
	}
	taintedSnap := openSet.Snapshot()
	if taintedSnap.SpecDigest != openDigest {
		t.Fatalf("expected SpecDigest=%s, got %s", openDigest, taintedSnap.SpecDigest)
	}
	sod.blockedActor = taintedDec.pub.ID()
	sod.blockedRole = "decider"
	if err := VerifyProtocolV3Transcript(openDecSpec, ProtocolV3Transcript{
		ProtocolID: openDecSpec.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge", Speculative: &taintedSnap}},
	}); !errors.Is(err, ErrProtocolV3SoD) {
		t.Fatalf("offline SoD-blocked prune decider err = %v, want ErrProtocolV3SoD", err)
	}
	sod.blockedActor = ""

	// 3. Cross-Nonce speculative replay rejected!
	specRun2 := spec
	specRun2.Nonce = "run-2"
	if err := VerifyProtocolV3Transcript(specRun2, ProtocolV3Transcript{
		ProtocolID: specRun2.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge", Speculative: &validSnap}},
	}); !errors.Is(err, ErrSpeculativeAttempt) {
		t.Fatalf("cross-Nonce speculative snapshot replay err = %v, want ErrSpeculativeAttempt", err)
	}
	// Relabeling SpecDigest on snapshot without re-signing fails signature check!
	specRun2Digest, err := specRun2.Digest()
	if err != nil {
		t.Fatal(err)
	}
	relabeledSnap := validSnap
	relabeledSnap.SpecDigest = specRun2Digest
	relabeledSnap.Attempts = slices.Clone(validSnap.Attempts)
	for i := range relabeledSnap.Attempts {
		relabeledSnap.Attempts[i].SpecDigest = specRun2Digest
	}
	wCopy := cloneSpeculativeWinner(*validSnap.Winner)
	wCopy.SpecDigest = specRun2Digest
	relabeledSnap.Winner = &wCopy
	relabeledSnap.Pruned = slices.Clone(validSnap.Pruned)
	for i := range relabeledSnap.Pruned {
		relabeledSnap.Pruned[i].SpecDigest = specRun2Digest
	}
	if err := VerifyProtocolV3Transcript(specRun2, ProtocolV3Transcript{
		ProtocolID: specRun2.ProtocolID,
		Stages:     []StageExecution{{StageID: "hedge", Speculative: &relabeledSnap}},
	}); !errors.Is(err, ErrProtocolV3Signature) {
		t.Fatalf("relabeled cross-Nonce speculative snapshot err = %v, want ErrProtocolV3Signature", err)
	}
}
