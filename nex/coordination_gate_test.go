package nex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func gateTestStores(t *testing.T) (string, []byte, *GoalStore, *ProtocolV3Store, *CoordinationStore, *AccordV3Store) {
	t.Helper()
	dir := t.TempDir()
	key := bytes.Repeat([]byte{91}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}
	accords, err := OpenAccordV3Store(filepath.Join(dir, "accords"), key)
	if err != nil {
		t.Fatal(err)
	}
	return dir, key, goals, attempts, tasks, accords
}

func makeBranchTask(goalID, nonce string, pf v3TestProtoWorld, owner Public, deps []TaskDependency, gateDeps ...TaskGateDependency) TaskSpec {
	_ = pf
	return TaskSpec{
		GoalID:            goalID,
		Nonce:             nonce,
		Purpose:           "branch task " + nonce,
		Scope:             "branch/v3/" + nonce,
		SpecificationHash: Hash("spec:" + nonce),
		AcceptanceHash:    Hash("accept:" + nonce),
		FailurePolicyHash: Hash("fail:" + nonce),
		Authority:         owner,
		Outputs:           []string{"answer"},
		FailureOutputs:    []string{"failure"},
		Dependencies:      deps,
		GateDependencies:  gateDeps,
	}
}

func makeClaimForTask(t *testing.T, pf v3TestProtoWorld, goalID string, task TaskSpec, nonce string, gen, leaseUntil uint64) (ProtocolSpecV3, ClaimRequest, []byte) {
	t.Helper()
	spec := makeV3ProtocolSpec(nonce, task.Purpose, pf.ownerPub, pf.workerPub, pf.witnessPub)
	req := ClaimRequest{
		GoalID:             goalID,
		TaskID:             task.ID(),
		WorkerID:           pf.workerPub.ID(),
		RequestID:          nonce,
		ProtocolID:         spec.ProtocolID,
		ExpectedGeneration: gen - 1,
		LeaseUntilHeight:   leaseUntil,
	}
	return spec, req, Sign(pf.owner, ClaimSignatureDomain, req)
}

func completeTaskAttempt(t *testing.T, pf v3TestProtoWorld, attempts *ProtocolV3Store, tasks *CoordinationStore, lease TaskLease, spec ProtocolSpecV3, artifactContent string, height uint64) (TaskResult, string, string) {
	t.Helper()
	ansRef := testArtifactRef(artifactContent)
	_, head := finalizeV3ProtocolInStore(t, attempts, spec, pf, v3FinalizeOpts{
		GoalID:            lease.GoalID,
		TaskID:            lease.TaskID,
		Generation:        lease.Generation,
		FinalizedAtHeight: height,
		Outcome:           TaskAccepted,
		Outputs:           []NamedArtifact{{Name: "answer", Ref: ansRef}},
	})
	res, err := tasks.Finalize(lease, head, height)
	if err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	return res, head, ansRef.Digest
}

type v3GateAccordFx struct {
	accordID   string
	sealed     bool
	options    []AccordOption
	pubSpec    PublicAccordV3Spec
	sealedSpec TwoPhaseSealedAccordSpec
	sealedKey  *SealedTallyKey

	resolver  govV3Actor
	freezer   govV3Actor
	tallyAuth govV3Actor
	safety    govV3Actor
	sre       govV3Actor
	security  govV3Actor
}

func newV3GateAccordFx(t *testing.T, name string, sealed bool) v3GateAccordFx {
	t.Helper()
	resolver := govV3NewActor(t)
	freezer := govV3NewActor(t)
	tallyAuth := govV3NewActor(t)
	safety := govV3NewActor(t)
	sre := govV3NewActor(t)
	security := govV3NewActor(t)
	accordID := Hash("gate-accord:" + name)
	options := []AccordOption{
		{
			ID: "full-rollout", Title: "Full rollout", Priority: 1,
			Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("full-" + name), ParametersHash: Hash("fp-" + name)},
		},
		{
			ID: "canary-rollout", Title: "Canary rollout", Priority: 2,
			Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("canary-" + name), ParametersHash: Hash("cp-" + name)},
		},
		{
			ID: "hold-release", Title: "Hold release", Priority: 3,
			Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("hold-" + name), ParametersHash: Hash("hp-" + name)},
		},
	}
	fx := v3GateAccordFx{
		accordID:  accordID,
		sealed:    sealed,
		options:   options,
		resolver:  resolver,
		freezer:   freezer,
		tallyAuth: tallyAuth,
		safety:    safety,
		sre:       sre,
		security:  security,
	}
	if sealed {
		key := sharedTestSealedTallyKey(t)
		fx.sealedKey = key
		fx.sealedSpec = TwoPhaseSealedAccordSpec{
			AccordID:               accordID,
			Nonce:                  "nonce-" + name,
			Purpose:                "Sealed V3 gate accord " + name,
			Scope:                  "gate/sealed/" + name,
			PolicyHash:             Hash("policy-" + name),
			Participants:           []Public{freezer.pub, tallyAuth.pub, safety.pub, sre.pub, security.pub},
			AuthorizedProposers:    []string{freezer.pub.ID()},
			FreezeAuthority:        freezer.pub.ID(),
			TallyAuthority:         tallyAuth.pub.ID(),
			PaillierPublicKey:      key.PublicKey(),
			Voters:                 []TwoPhaseVoter{{Actor: safety.pub.ID(), Weight: 1}, {Actor: sre.pub.ID(), Weight: 1}, {Actor: security.pub.ID(), Weight: 1}},
			GenesisOptions:         options,
			MinProposals:           0,
			MaxOptions:             len(options),
			BallotMode:             BallotSingleChoice,
			MinParticipationCount:  2,
			MinParticipationWeight: 2,
			MinApprovalCount:       2,
			MinApprovalWeight:      2,
			TieBreak:               TieBreakDeadlock,
		}
	} else {
		fx.pubSpec = PublicAccordV3Spec{
			WireGeneration:         WireGenerationV3,
			WireSchema:             WireSchemaV3,
			WireKind:               WireKindAccordPublicV3,
			AccordID:               accordID,
			Nonce:                  "nonce-" + name,
			Purpose:                "Public V3 gate accord " + name,
			Scope:                  "gate/public/" + name,
			PolicyHash:             Hash("policy-" + name),
			Privacy:                BallotPrivacyPublic,
			Participants:           []Public{resolver.pub, safety.pub, sre.pub, security.pub},
			ResolveAuthorities:     []string{resolver.pub.ID()},
			Voters:                 []TwoPhaseVoter{{Actor: safety.pub.ID(), Weight: 1}, {Actor: sre.pub.ID(), Weight: 1}, {Actor: security.pub.ID(), Weight: 1}},
			GenesisOptions:         options,
			MaxOptions:             len(options),
			BallotMode:             BallotSingleChoice,
			MinParticipationCount:  2,
			MinParticipationWeight: 2,
			MinApprovalCount:       2,
			MinApprovalWeight:      2,
			TieBreak:               TieBreakDeadlock,
			ResolveByAt:            50,
		}
	}
	return fx
}

func (fx v3GateAccordFx) optionCommit(id string) string {
	for _, o := range fx.options {
		if o.ID == id {
			return o.Binding.Commitment()
		}
	}
	return ""
}

func (fx v3GateAccordFx) resolvePublicWith(t *testing.T, winningOption string, resolveAt int64) (string, V3AccordExportBundle) {
	t.Helper()
	acc, err := NewPublicAccordV3(fx.pubSpec)
	if err != nil {
		t.Fatalf("NewPublicAccordV3: %v", err)
	}
	if winningOption != "" {
		voters := []govV3Actor{fx.safety, fx.sre, fx.security}
		for i, v := range voters {
			b, err := SignPublicAccordV3Ballot(v.id, fx.pubSpec, acc.ProposalStateDigest(), 1, map[string]BallotPosition{winningOption: BallotApprove}, Hash("ok"), int64(i+2))
			if err != nil {
				t.Fatalf("SignPublicAccordV3Ballot %d: %v", i, err)
			}
			if err := acc.CastBallot(b); err != nil {
				t.Fatalf("CastBallot %d: %v", i, err)
			}
		}
	}
	out, err := acc.Resolve(fx.resolver.id, Hash("resolve-"+winningOption), resolveAt)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return out.Head, NewV3PublicAccordExportBundle(acc.Bundle())
}

func (fx v3GateAccordFx) expirePublic(t *testing.T, reason string) (string, V3AccordExportBundle) {
	t.Helper()
	acc, err := NewPublicAccordV3(fx.pubSpec)
	if err != nil {
		t.Fatalf("NewPublicAccordV3: %v", err)
	}
	out, err := acc.Expire(fx.resolver.id, Hash(reason), fx.pubSpec.ResolveByAt)
	if err != nil {
		t.Fatalf("Expire: %v", err)
	}
	return out.Head, NewV3PublicAccordExportBundle(acc.Bundle())
}

func driveV3AccordInStore(t *testing.T, accords *AccordV3Store, fx v3GateAccordFx, winningOption string) (string, V3AccordExportBundle) {
	t.Helper()
	var (
		head   string
		bundle V3AccordExportBundle
	)
	if fx.sealed {
		acc, err := NewTwoPhaseSealedAccord(fx.sealedSpec)
		if err != nil {
			t.Fatalf("NewTwoPhaseSealedAccord: %v", err)
		}
		freeze, err := acc.FreezeProposals(fx.freezer.id, 1)
		if err != nil {
			t.Fatalf("FreezeProposals: %v", err)
		}
		voters := []govV3Actor{fx.safety, fx.sre, fx.security}
		for i, v := range voters {
			sb, err := EncryptTwoPhaseSealedBallot(fx.sealedSpec, freeze, v.id, map[string]BallotPosition{winningOption: BallotApprove}, Hash("ok"), int64(i+2))
			if err != nil {
				t.Fatalf("EncryptTwoPhaseSealedBallot %d: %v", i, err)
			}
			if err := acc.CastSealedBallot(sb); err != nil {
				t.Fatalf("CastSealedBallot %d: %v", i, err)
			}
		}
		if _, err := acc.Tally(fx.tallyAuth.id, fx.sealedKey, 10); err != nil {
			t.Fatalf("Tally: %v", err)
		}
		sb := acc.Bundle()
		h, err := TwoPhaseSealedAccordHead(sb)
		if err != nil {
			t.Fatalf("TwoPhaseSealedAccordHead: %v", err)
		}
		head = h
		bundle = NewV3TwoPhaseSealedAccordExportBundle(sb)
	} else {
		head, bundle = fx.resolvePublicWith(t, winningOption, 10)
	}
	if accords != nil {
		if _, err := accords.PutVerified(bundle, TrustedSoDContextV3{}); err != nil {
			t.Fatalf("AccordV3Store.PutVerified: %v", err)
		}
	}
	return head, bundle
}

func TestAccordGatePlanValidationAndLookup(t *testing.T) {
	_, _, goals, _, _, _ := gateTestStores(t)
	pf := newV3TestProtoWorld(t)
	owner := pf.ownerPub
	goalID, err := goals.Create(GoalSpec{
		Nonce: "gate-val", Purpose: "Validate gate specs and task dependencies",
		ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}
	accordID := Hash("accord-spec-1")
	validGate := AccordGate{
		ID:             "release-gate",
		GoalID:         goalID,
		AccordID:       accordID,
		Purpose:        "Approve rollout strategy",
		AllowedOptions: []string{"full-rollout", "canary-rollout"},
	}

	applyRev := func(head, reqID string, gates []AccordGate, tasks ...TaskSpec) (string, error) {
		rev := PlanRevision{GoalID: goalID, Head: head, Planner: owner.ID(), RequestID: reqID, Gates: gates, Tasks: tasks}
		return goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev))
	}

	// Empty revision (neither tasks nor gates) rejected.
	if _, err := applyRev(goalID, "empty", nil); !errors.Is(err, ErrPlan) {
		t.Fatalf("empty revision got %v, want ErrPlan", err)
	}

	// Gate validation failures.
	badGates := []struct {
		name   string
		mutate func(*AccordGate)
	}{
		{"empty_id", func(g *AccordGate) { g.ID = "" }},
		{"space_id", func(g *AccordGate) { g.ID = " release-gate" }},
		{"nul_id", func(g *AccordGate) { g.ID = "gate\x00x" }},
		{"ctrl_id", func(g *AccordGate) { g.ID = "gate\nx" }},
		{"invalid_utf8_id", func(g *AccordGate) { g.ID = "gate\xff" }},
		{"wrong_goal_id", func(g *AccordGate) { g.GoalID = Hash("other-goal") }},
		{"empty_accord_id", func(g *AccordGate) { g.AccordID = "" }},
		{"space_accord_id", func(g *AccordGate) { g.AccordID = "bad accord" }},
		{"ctrl_accord_id", func(g *AccordGate) { g.AccordID = "bad\nid" }},
		{"invalid_utf8_accord_id", func(g *AccordGate) { g.AccordID = "bad\xffid" }},
		{"empty_purpose", func(g *AccordGate) { g.Purpose = "" }},
		{"ctrl_purpose", func(g *AccordGate) { g.Purpose = "ok\nline" }},
		{"invalid_utf8_purpose", func(g *AccordGate) { g.Purpose = "bad\xffpurpose" }},
		{"dup_allowed_option", func(g *AccordGate) { g.AllowedOptions = []string{"opt-a", "opt-a"} }},
		{"bad_allowed_option", func(g *AccordGate) { g.AllowedOptions = []string{"opt a"} }},
		{"utf8_ufffd_allowed_option", func(g *AccordGate) { g.AllowedOptions = []string{"opt-\xff", "opt-\xfe"} }},
		{"too_many_allowed_options", func(g *AccordGate) {
			opts := make([]string, maxAccordOptions+1)
			for i := range opts {
				opts[i] = string(rune('a'+i/26)) + string(rune('a'+i%26))
			}
			g.AllowedOptions = opts
		}},
	}
	for _, tc := range badGates {
		t.Run("bad_gate/"+tc.name, func(t *testing.T) {
			g := cloneAccordGate(validGate)
			tc.mutate(&g)
			if _, err := applyRev(goalID, "bad-"+tc.name, []AccordGate{g}); !errors.Is(err, ErrPlan) {
				t.Fatalf("got %v, want ErrPlan", err)
			}
		})
	}

	// Duplicate gate ID in same revision and > maxPlanGates rejected.
	if _, err := applyRev(goalID, "dup-same-rev", []AccordGate{validGate, validGate}); !errors.Is(err, ErrPlan) {
		t.Fatalf("duplicate gate in same revision got %v, want ErrPlan", err)
	}
	tooManyGates := make([]AccordGate, maxPlanGates+1)
	for i := range tooManyGates {
		g := validGate
		g.ID = "g-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		tooManyGates[i] = g
	}
	if _, err := applyRev(goalID, "too-many-gates", tooManyGates); !errors.Is(err, ErrPlan) {
		t.Fatalf("too many gates got %v, want ErrPlan", err)
	}

	// Gate-only revision (0 tasks, 1 gate) succeeds, and forward gate reference in same revision also succeeds!
	sameRevGate := cloneAccordGate(validGate)
	sameRevGate.ID = "same-rev-gate"
	sameRevGate.AccordID = "readable-v3-accord-id"
	sameRevTask := makeBranchTask(goalID, "same-rev-task", pf, owner, nil, TaskGateDependency{
		GateID: "same-rev-gate", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout",
	})
	head1, err := applyRev(goalID, "rev-gate-only", []AccordGate{validGate})
	if err != nil {
		t.Fatalf("gate-only rev failed: %v", err)
	}
	// Duplicate gate across revisions rejected.
	if _, err := applyRev(head1, "dup-prior-rev", []AccordGate{validGate}); !errors.Is(err, ErrPlan) {
		t.Fatalf("duplicate gate across revisions got %v, want ErrPlan", err)
	}
	head2, err := applyRev(head1, "rev-same-gate-and-task", []AccordGate{sameRevGate}, sameRevTask)
	if err != nil {
		t.Fatalf("same-rev gate+task failed: %v", err)
	}

	// Invalid TaskGateDependency cases.
	badDeps := []struct {
		name string
		deps []TaskGateDependency
	}{
		{"dangling_gate", []TaskGateDependency{{GateID: "missing-gate", RequiredPhase: AccordPhaseDecided, OptionID: "full-rollout"}}},
		{"duplicate_gate_dep", []TaskGateDependency{
			{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "full-rollout"},
			{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout"},
		}},
		{"wildcard_phase", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: "*"}}},
		{"open_phase", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseOpen}}},
		{"empty_phase", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: ""}}},
		{"decided_missing_option", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDecided}}},
		{"decided_option_not_in_allowlist", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "hold-release"}}},
		{"decided_with_deadlock_reason", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "full-rollout", ExpectedDeadlockReason: DeadlockTie}}},
		{"decided_bad_commitment", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "full-rollout", ExpectedCommitment: "bad-hex"}}},
		{"deadlocked_with_option", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDeadlocked, OptionID: "full-rollout"}}},
		{"deadlocked_with_commitment", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDeadlocked, ExpectedCommitment: Hash("x")}}},
		{"deadlocked_unknown_reason", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDeadlocked, ExpectedDeadlockReason: "made_up_reason"}}},
		{"expired_with_option", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseExpired, OptionID: "full-rollout"}}},
		{"expired_with_commitment", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseExpired, ExpectedCommitment: Hash("x")}}},
		{"expired_with_deadlock_reason", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseExpired, ExpectedDeadlockReason: DeadlockNoQuorum}}},
		{"invalid_utf8_gate_id", []TaskGateDependency{{GateID: "gate\xff", RequiredPhase: AccordPhaseExpired}}},
		{"nul_option_id", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "opt\x00a"}}},
		{"ctrl_commitment", []TaskGateDependency{{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "full-rollout", ExpectedCommitment: "abc\ndef"}}},
	}
	for _, tc := range badDeps {
		t.Run("bad_dep/"+tc.name, func(t *testing.T) {
			tsk := makeBranchTask(goalID, "bad-dep-"+tc.name, pf, owner, nil, tc.deps...)
			if _, err := applyRev(head2, "bad-dep-"+tc.name, nil, tsk); !errors.Is(err, ErrTaskSpec) {
				t.Fatalf("got %v, want ErrTaskSpec", err)
			}
		})
	}

	// GoalStore.Gate ID validation, cache hit/miss, detached copy, and nil vs []T{} exact retry.
	if _, err := goals.Gate("not-64-hex", "release-gate"); err == nil {
		t.Fatal("expected error for invalid goalID")
	}
	if _, err := goals.Gate(goalID, " bad "); !errors.Is(err, ErrPlan) {
		t.Fatalf("invalid gateID got %v, want ErrPlan", err)
	}
	if _, err := goals.Gate(goalID, "bad\xff"); !errors.Is(err, ErrPlan) {
		t.Fatalf("invalid UTF-8 gateID got %v, want ErrPlan", err)
	}
	if _, err := goals.Gate(goalID, "nonexistent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing gate got %v, want ErrNotFound", err)
	}

	gotGate, err := goals.Gate(goalID, "release-gate")
	if err != nil || gotGate.AccordID != accordID {
		t.Fatalf("Gate failed: %+v err=%v", gotGate, err)
	}
	beforeHits := goals.Stats().CacheHits
	gotGate2, err := goals.Gate(goalID, "release-gate")
	if err != nil {
		t.Fatal(err)
	}
	if goals.Stats().CacheHits <= beforeHits {
		t.Fatalf("expected GoalStore.Gate cache hit: before=%d after=%d", beforeHits, goals.Stats().CacheHits)
	}
	gotGate2.AllowedOptions[0] = "tampered-option"
	gotGate3, err := goals.Gate(goalID, "release-gate")
	if err != nil || gotGate3.AllowedOptions[0] != "full-rollout" {
		t.Fatalf("GoalStore.Gate returned non-detached slice: %+v err=%v", gotGate3, err)
	}

	// Verify TaskSpec detached GateDependencies.
	gotTask, err := goals.Task(goalID, sameRevTask.ID())
	if err != nil {
		t.Fatal(err)
	}
	gotTask.GateDependencies[0].OptionID = "tampered"
	gotTask2, err := goals.Task(goalID, sameRevTask.ID())
	if err != nil || gotTask2.GateDependencies[0].OptionID != "canary-rollout" {
		t.Fatalf("GoalStore.Task returned non-detached GateDependencies: %+v err=%v", gotTask2, err)
	}

	// Exact retry with nil vs non-nil empty Gates/GateDependencies succeeds!
	emptySliceTask := makeBranchTask(goalID, "empty-slice-task", pf, owner, nil)
	emptySliceTask.GateDependencies = []TaskGateDependency{}
	revEmpty := PlanRevision{
		GoalID: goalID, Head: head2, Planner: owner.ID(), RequestID: "empty-slice-rev",
		Gates: []AccordGate{}, Tasks: []TaskSpec{emptySliceTask},
	}
	sigEmpty := Sign(pf.owner, PlanSignatureDomain, revEmpty)
	head3, err := goals.Apply(revEmpty, sigEmpty)
	if err != nil {
		t.Fatal(err)
	}
	revNil := revEmpty
	revNil.Gates = nil
	revNil.Tasks = []TaskSpec{makeBranchTask(goalID, "empty-slice-task", pf, owner, nil)}
	if retried, err := goals.Apply(revNil, sigEmpty); err != nil || retried != head3 {
		t.Fatalf("nil vs empty omitempty slice retry failed: head=%s want=%s err=%v", retried, head3, err)
	}

	// VerifyGoalPlan validates full gated plan and rejects tampered plan.
	plan, err := goals.View(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGoalPlan(plan, goalID, head3); err != nil {
		t.Fatalf("VerifyGoalPlan failed: %v", err)
	}
	tamperedPlan := plan
	tamperedPlan.Revisions = slices.Clone(plan.Revisions)
	tamperedPlan.Revisions[0].Revision.Gates = nil
	if err := VerifyGoalPlan(tamperedPlan, goalID, head3); err == nil {
		t.Fatal("VerifyGoalPlan accepted plan with removed gate")
	}

	// Exceeding maxTaskGateDependencies rejected.
	tooManyDeps := make([]TaskGateDependency, maxTaskGateDependencies+1)
	for i := range tooManyDeps {
		tooManyDeps[i] = TaskGateDependency{GateID: "release-gate", RequiredPhase: AccordPhaseExpired}
	}
	overDepsTask := makeBranchTask(goalID, "over-deps", pf, owner, nil, tooManyDeps...)
	if _, err := applyRev(head3, "over-deps-rev", nil, overDepsTask); !errors.Is(err, ErrTaskSpec) {
		t.Fatalf("exceeding maxTaskGateDependencies got %v, want ErrTaskSpec", err)
	}

	// Verify TaskSpec embedded in OptionBinding enforces validTaskSpecStrings & cloneTaskSpec on GateDependencies.
	fx := newV3GateAccordFx(t, "embedded-task-check", false)
	badEmbeddedTask := makeBranchTask(goalID, "embedded", pf, owner, nil, TaskGateDependency{
		GateID: "g1", RequiredPhase: AccordPhaseDecided, OptionID: "opt\x00bad",
	})
	badSpec := fx.pubSpec
	badSpec.GenesisOptions = slices.Clone(fx.pubSpec.GenesisOptions)
	badSpec.GenesisOptions[2].Binding = OptionBinding{Kind: BindingTaskSpec, TaskSpec: &badEmbeddedTask}
	if err := badSpec.Validate(); err == nil {
		t.Fatalf("NUL in embedded TaskSpec.GateDependencies accepted")
	}
	goodEmbeddedTask := makeBranchTask(goalID, "embedded-good", pf, owner, nil, TaskGateDependency{
		GateID: "g1", RequiredPhase: AccordPhaseDecided, OptionID: "opt-ok",
	})
	clonedEmbedded := cloneTaskSpec(goodEmbeddedTask)
	clonedEmbedded.GateDependencies[0].OptionID = "mutated"
	if goodEmbeddedTask.GateDependencies[0].OptionID != "opt-ok" {
		t.Fatal("cloneTaskSpec did not deep-clone GateDependencies")
	}
}

func TestAccordGateBackwardCompatibilityV202HashesAndGoalRecord(t *testing.T) {
	pf := newV3TestProtoWorld(t)
	owner := pf.ownerPub
	goalSpec := GoalSpec{
		Nonce: "v202-compat", Purpose: "Ensure goal hash and checkpoint compatibility",
		ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
	}
	goalID := goalSpec.ID()

	type legacyTaskSpec struct {
		GoalID, Nonce, Purpose, Scope                        string
		SpecificationHash, AcceptanceHash, FailurePolicyHash string
		Authority                                            Public
		Outputs, FailureOutputs                              []string
		Dependencies                                         []TaskDependency
	}
	type legacyPlanRevision struct {
		GoalID, Head, Planner, RequestID string
		Tasks                            []TaskSpec
	}

	taskNil := makeBranchTask(goalID, "v202-task", pf, owner, nil)
	taskEmpty := taskNil
	taskEmpty.GateDependencies = []TaskGateDependency{}
	legacyTask := legacyTaskSpec{
		GoalID: taskNil.GoalID, Nonce: taskNil.Nonce, Purpose: taskNil.Purpose, Scope: taskNil.Scope,
		SpecificationHash: taskNil.SpecificationHash, AcceptanceHash: taskNil.AcceptanceHash,
		FailurePolicyHash: taskNil.FailurePolicyHash, Authority: taskNil.Authority,
		Outputs: taskNil.Outputs, FailureOutputs: taskNil.FailureOutputs, Dependencies: taskNil.Dependencies,
	}
	legacyTaskID := Hash(struct {
		Domain string
		Spec   legacyTaskSpec
	}{"coordination-task/v1", legacyTask})
	if taskNil.ID() != legacyTaskID || taskEmpty.ID() != legacyTaskID {
		t.Fatalf("TaskSpec.ID() drifted: nil=%s empty=%s want=%s", taskNil.ID(), taskEmpty.ID(), legacyTaskID)
	}

	rawTask, err := json.Marshal(taskNil)
	if err != nil || bytes.Contains(rawTask, []byte(`"gate_dependencies"`)) {
		t.Fatalf("gate-free TaskSpec serialized gate_dependencies: %s err=%v", rawTask, err)
	}

	revNil := PlanRevision{GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1", Tasks: []TaskSpec{taskNil}}
	revEmpty := revNil
	revEmpty.Gates = []AccordGate{}
	sig := Sign(pf.owner, PlanSignatureDomain, revNil)
	signedNil := SignedPlanRevision{Revision: revNil, Signature: sig}
	signedEmpty := SignedPlanRevision{Revision: revEmpty, Signature: sig}
	legacyRev := legacyPlanRevision{GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1", Tasks: []TaskSpec{taskNil}}
	legacyHead := Hash(struct {
		Revision  legacyPlanRevision
		Signature []byte
	}{legacyRev, sig})
	if signedNil.Head() != legacyHead || signedEmpty.Head() != legacyHead {
		t.Fatalf("SignedPlanRevision.Head() drifted: nil=%s empty=%s want=%s", signedNil.Head(), signedEmpty.Head(), legacyHead)
	}

	// Simulate a gate-free goalRecord checkpoint on disk (Gates unmarshals as nil).
	dir := filepath.Join(t.TempDir(), "legacy-goals")
	key := bytes.Repeat([]byte{55}, 32)
	goals, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	type legacyGoalRecord struct {
		Version  int
		Plan     GoalPlan
		Tasks    map[string]goalTaskLocation
		Requests map[string]int
	}
	legacyRec := legacyGoalRecord{
		Version: goalRecordVersion,
		Plan: GoalPlan{
			Spec:      goalSpec,
			Head:      signedNil.Head(),
			Revisions: []SignedPlanRevision{signedNil},
		},
		Tasks:    map[string]goalTaskLocation{taskNil.ID(): {Revision: 0, Task: 0}},
		Requests: map[string]int{owner.ID() + "/r1": 0},
	}
	if err := goals.store.write(goalID, legacyRec); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.View(goalID); err != nil {
		t.Fatalf("View on legacy goalRecord failed: %v", err)
	}
	if gotTask, err := reopened.Task(goalID, taskNil.ID()); err != nil || gotTask.ID() != taskNil.ID() {
		t.Fatalf("Task on legacy goalRecord failed: %v", err)
	}
	if _, err := reopened.Gate(goalID, "missing-gate"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Gate on legacy goalRecord with nil Gates got %v, want ErrNotFound", err)
	}

	gate := AccordGate{
		ID: "post-upgrade-gate", GoalID: goalID, AccordID: Hash("accord"), Purpose: "Post-upgrade gate",
	}
	gatedTask := makeBranchTask(goalID, "gated-after-upgrade", pf, owner, nil, TaskGateDependency{
		GateID: "post-upgrade-gate", RequiredPhase: AccordPhaseDecided, OptionID: "proceed",
	})
	rev2 := PlanRevision{
		GoalID: goalID, Head: signedNil.Head(), Planner: owner.ID(), RequestID: "r2",
		Gates: []AccordGate{gate}, Tasks: []TaskSpec{gatedTask},
	}
	head2, err := reopened.Apply(rev2, Sign(pf.owner, PlanSignatureDomain, rev2))
	if err != nil {
		t.Fatalf("Apply gated rev onto legacy goalRecord: %v", err)
	}
	if gotGate, err := reopened.Gate(goalID, "post-upgrade-gate"); err != nil || gotGate.AccordID != gate.AccordID {
		t.Fatalf("Gate after upgrade failed: %+v err=%v", gotGate, err)
	}
	planAfter, err := reopened.View(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGoalPlan(planAfter, goalID, head2); err != nil {
		t.Fatalf("VerifyGoalPlan after upgrade failed: %v", err)
	}
}

func TestConditionalMultiBranchDAGPlaintextAndSealedAccords(t *testing.T) {
	t.Parallel()
	for _, sealedMode := range []bool{false, true} {
		name := "public_v3"
		if sealedMode {
			name = "two_phase_sealed_v3"
		}
		t.Run(name, func(t *testing.T) {
			_, _, goals, attempts, tasks, accords := gateTestStores(t)
			pf := newV3TestProtoWorld(t)
			owner := pf.ownerPub
			fx := newV3GateAccordFx(t, "cond-dag-"+name, sealedMode)
			accordID := fx.accordID

			goalID, err := goals.Create(GoalSpec{
				Nonce: "conditional-dag-" + name, Purpose: "Multi-branch rollout DAG",
				ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
			})
			if err != nil {
				t.Fatal(err)
			}

			// Upstream preflight task produces the artifact consumed by winning/losing branches.
			preflight := makeBranchTask(goalID, "preflight", pf, owner, nil)
			preSpec, preReq, preSig := makeClaimForTask(t, pf, goalID, preflight, "preflight-attempt", 1, 50)
			preExpectedAnswer := testArtifactRef("preflight-report").Digest

			gate := AccordGate{
				ID:             "release-gate",
				GoalID:         goalID,
				AccordID:       accordID,
				Purpose:        "Choose rollout branch",
				AllowedOptions: []string{"full-rollout", "canary-rollout", "hold-release"},
			}

			rev1 := PlanRevision{
				GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "rev-1",
				Gates: []AccordGate{gate}, Tasks: []TaskSpec{preflight},
			}
			head1, err := goals.Apply(rev1, Sign(pf.owner, PlanSignatureDomain, rev1))
			if err != nil {
				t.Fatal(err)
			}

			preLease, err := tasks.Claim(preReq, preSig, preSpec, 1)
			if err != nil {
				t.Fatalf("Claim preflight: %v", err)
			}
			preRes, preHead, _ := completeTaskAttempt(t, pf, attempts, tasks, preLease, preSpec, "preflight-report", 2)

			preDep := TaskDependency{
				Input: "preflight-answer", TaskID: preflight.ID(), ProtocolID: preReq.ProtocolID,
				Head: preHead, Slot: "answer", Digest: preExpectedAnswer, Outcome: TaskAccepted,
			}
			if preRes.Head != preHead {
				t.Fatalf("unexpected preflight head")
			}

			neverDoneTask := makeBranchTask(goalID, "never-done", pf, owner, nil)
			neverDoneDep := TaskDependency{
				Input: "pending", TaskID: neverDoneTask.ID(), ProtocolID: Hash("pending-proto"),
				Head: Hash("pending-head"), Slot: "answer", Digest: Hash("pending-digest"), Outcome: TaskAccepted,
			}
			taskBlockedWinGate := makeBranchTask(goalID, "task-blocked-win-gate", pf, owner, []TaskDependency{neverDoneDep}, TaskGateDependency{
				GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout",
			})

			fullCommit := fx.optionCommit("full-rollout")
			canaryCommit := fx.optionCommit("canary-rollout")
			holdCommit := fx.optionCommit("hold-release")

			fullTask := makeBranchTask(goalID, "full-branch", pf, owner, []TaskDependency{preDep}, TaskGateDependency{
				GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "full-rollout", ExpectedCommitment: fullCommit,
			})
			canaryTask := makeBranchTask(goalID, "canary-branch", pf, owner, []TaskDependency{preDep}, TaskGateDependency{
				GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout", ExpectedCommitment: canaryCommit,
			})
			holdTask := makeBranchTask(goalID, "hold-branch", pf, owner, nil, TaskGateDependency{
				GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "hold-release", ExpectedCommitment: holdCommit,
			})
			deadlockTask := makeBranchTask(goalID, "deadlock-fallback", pf, owner, nil, TaskGateDependency{
				GateID: "release-gate", RequiredPhase: AccordPhaseDeadlocked,
			})

			rev2 := PlanRevision{
				GoalID: goalID, Head: head1, Planner: owner.ID(), RequestID: "rev-2",
				Tasks: []TaskSpec{fullTask, canaryTask, holdTask, deadlockTask, neverDoneTask, taskBlockedWinGate},
			}
			if _, err := goals.Apply(rev2, Sign(pf.owner, PlanSignatureDomain, rev2)); err != nil {
				t.Fatal(err)
			}

			// Before RecordAccord: GateStatus is ErrNotFound, DiscoverGoal shows unresolved gates, Claim fails with ErrTaskDependency.
			if _, err := tasks.GateStatus(goalID, "release-gate"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("GateStatus before RecordAccord got %v, want ErrNotFound", err)
			}
			discBefore, _, err := tasks.DiscoverGoal(goalID, 3)
			if err != nil || len(discBefore) != 7 {
				t.Fatalf("DiscoverGoal before RecordAccord: len=%d err=%v", len(discBefore), err)
			}
			if !discBefore[0].GatesReady || discBefore[0].GatesMismatch || !discBefore[0].DependenciesReady {
				t.Fatalf("preflight should have GatesReady=true: %+v", discBefore[0])
			}
			for _, d := range discBefore[1:5] {
				if d.GatesReady || d.GatesMismatch || d.DependenciesReady || d.DependenciesMismatch {
					t.Fatalf("unresolved gate branch %s unexpected discovery: %+v", d.Task.Nonce, d)
				}
			}

			canSpec, canReq, canSig := makeClaimForTask(t, pf, goalID, canaryTask, "canary-attempt", 1, 50)
			if _, err := tasks.Claim(canReq, canSig, canSpec, 3); !errors.Is(err, ErrTaskDependency) {
				t.Fatalf("Claim canary before RecordAccord got %v, want ErrTaskDependency", err)
			}

			// Deliberate & decide on "canary-rollout", then RecordAccord offline.
			finalHead, bundle := driveV3AccordInStore(t, accords, fx, "canary-rollout")
			recorded, err := tasks.RecordAccord(goalID, "release-gate", bundle, finalHead, TrustedSoDContextV3{})
			if err != nil {
				t.Fatalf("RecordAccord: %v", err)
			}
			if recorded.GoalID != goalID || recorded.GateID != "release-gate" || recorded.AccordID != accordID ||
				recorded.Head != finalHead || recorded.Phase != AccordPhaseDecided ||
				recorded.WinningOptionID != "canary-rollout" || recorded.WinningCommitment != canaryCommit ||
				recorded.DeadlockReason != "" || recorded.ResolvedAtHeight != 10 || !protocolHash(recorded.OutcomeHash) {
				t.Fatalf("unexpected GateResolution: %+v", recorded)
			}

			// Idempotent retry of RecordAccord does NOT write a new checkpoint.
			writesBefore := tasks.Stats().CheckpointWrites
			retried, err := tasks.RecordAccord(goalID, "release-gate", bundle, finalHead, TrustedSoDContextV3{})
			if err != nil || retried != recorded {
				t.Fatalf("RecordAccord retry: %+v err=%v", retried, err)
			}
			if tasks.Stats().CheckpointWrites != writesBefore {
				t.Fatalf("idempotent RecordAccord incremented CheckpointWrites")
			}

			statusRes, err := tasks.GateStatus(goalID, "release-gate")
			if err != nil || statusRes != recorded {
				t.Fatalf("GateStatus mismatch: %+v err=%v", statusRes, err)
			}

			beforeAfter := tasks.Stats()
			discAfter, missesAfter, err := tasks.DiscoverGoal(goalID, 3)
			afterAfter := tasks.Stats()
			if err != nil || missesAfter != 0 || len(discAfter) != 7 {
				t.Fatalf("DiscoverGoal after RecordAccord: misses=%d len=%d err=%v", missesAfter, len(discAfter), err)
			}
			if afterAfter.CacheHits <= beforeAfter.CacheHits || afterAfter.ReplayValidationOps != beforeAfter.ReplayValidationOps {
				t.Fatalf("expected warm gate+task cache hit after RecordAccord+GateStatus: before=%+v after=%+v", beforeAfter, afterAfter)
			}
			byNonce := make(map[string]TaskDiscovery, len(discAfter))
			for _, d := range discAfter {
				byNonce[d.Task.Nonce] = d
			}
			if !byNonce["canary-branch"].GatesReady || byNonce["canary-branch"].GatesMismatch ||
				!byNonce["canary-branch"].DependenciesReady || byNonce["canary-branch"].DependenciesMismatch {
				t.Fatalf("winning branch should be ready: %+v", byNonce["canary-branch"])
			}
			if !byNonce["task-blocked-win-gate"].GatesReady || byNonce["task-blocked-win-gate"].GatesMismatch ||
				byNonce["task-blocked-win-gate"].DependenciesReady || byNonce["task-blocked-win-gate"].DependenciesMismatch {
				t.Fatalf("task-blocked-win-gate should have GatesReady=true and DependenciesReady=false: %+v", byNonce["task-blocked-win-gate"])
			}
			for _, loser := range []string{"full-branch", "hold-branch", "deadlock-fallback"} {
				d := byNonce[loser]
				if d.GatesReady || !d.GatesMismatch || d.DependenciesReady || !d.DependenciesMismatch {
					t.Fatalf("losing branch %s should report GatesMismatch=true: %+v", loser, d)
				}
			}

			beforeStats := tasks.Stats()
			discCached, missesCached, err := tasks.DiscoverGoal(goalID, 3)
			afterStats := tasks.Stats()
			if err != nil || missesCached != 0 || len(discCached) != 7 {
				t.Fatalf("cached DiscoverGoal: misses=%d len=%d err=%v", missesCached, len(discCached), err)
			}
			if afterStats.CacheHits <= beforeStats.CacheHits || afterStats.ReplayValidationOps != beforeStats.ReplayValidationOps {
				t.Fatalf("expected gate+task cache hit without replay: before=%+v after=%+v", beforeStats, afterStats)
			}

			canLease, err := tasks.Claim(canReq, canSig, canSpec, 3)
			if err != nil {
				t.Fatalf("Claim winning branch failed: %v", err)
			}
			if _, err := tasks.Finalize(canLease, preHead, 3); err == nil {
				t.Fatalf("expected Finalize error before canary protocol completes")
			}
			fullSpec, fullReq, fullSig := makeClaimForTask(t, pf, goalID, fullTask, "full-attempt", 1, 50)
			if _, err := tasks.Claim(fullReq, fullSig, fullSpec, 3); !errors.Is(err, ErrTaskDependency) {
				t.Fatalf("Claim losing full-branch got %v, want ErrTaskDependency", err)
			}
			holdSpec, holdReq, holdSig := makeClaimForTask(t, pf, goalID, holdTask, "hold-attempt", 1, 50)
			if _, err := tasks.Claim(holdReq, holdSig, holdSpec, 3); !errors.Is(err, ErrTaskDependency) {
				t.Fatalf("Claim losing hold-branch got %v, want ErrTaskDependency", err)
			}
			dlSpec, dlReq, dlSig := makeClaimForTask(t, pf, goalID, deadlockTask, "dl-attempt", 1, 50)
			if _, err := tasks.Claim(dlReq, dlSig, dlSpec, 3); !errors.Is(err, ErrTaskDependency) {
				t.Fatalf("Claim losing deadlock-fallback got %v, want ErrTaskDependency", err)
			}
		})
	}
}

func TestAccordGateDeadlockedExpiredPinsConflictsAndTamper(t *testing.T) {
	t.Run("deadlocked_fallback_and_expected_reason", func(t *testing.T) {
		_, _, goals, _, tasks, _ := gateTestStores(t)
		pf := newV3TestProtoWorld(t)
		owner := pf.ownerPub
		fx := newV3GateAccordFx(t, "deadlock-dag", false)
		accordID := fx.accordID

		goalID, err := goals.Create(GoalSpec{
			Nonce: "deadlock-dag", Purpose: "Deadlock fallback branches",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
		})
		if err != nil {
			t.Fatal(err)
		}
		gate := AccordGate{ID: "gate-dl", GoalID: goalID, AccordID: accordID, Purpose: "Decision gate"}
		tDecided := makeBranchTask(goalID, "decided", pf, owner, nil, TaskGateDependency{
			GateID: "gate-dl", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout",
		})
		tDeadlockAny := makeBranchTask(goalID, "dl-any", pf, owner, nil, TaskGateDependency{
			GateID: "gate-dl", RequiredPhase: AccordPhaseDeadlocked,
		})
		tDeadlockQuorum := makeBranchTask(goalID, "dl-quorum", pf, owner, nil, TaskGateDependency{
			GateID: "gate-dl", RequiredPhase: AccordPhaseDeadlocked, ExpectedDeadlockReason: DeadlockNoQuorum,
		})
		tDeadlockVeto := makeBranchTask(goalID, "dl-veto", pf, owner, nil, TaskGateDependency{
			GateID: "gate-dl", RequiredPhase: AccordPhaseDeadlocked, ExpectedDeadlockReason: DeadlockAllVetoed,
		})
		tExpired := makeBranchTask(goalID, "expired", pf, owner, nil, TaskGateDependency{
			GateID: "gate-dl", RequiredPhase: AccordPhaseExpired,
		})

		rev := PlanRevision{
			GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1",
			Gates: []AccordGate{gate}, Tasks: []TaskSpec{tDecided, tDeadlockAny, tDeadlockQuorum, tDeadlockVeto, tExpired},
		}
		if _, err := goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		// Resolve with 0 votes -> DeadlockNoQuorum.
		dlHead, dlBundle := fx.resolvePublicWith(t, "", 10)
		res, err := tasks.RecordAccord(goalID, "gate-dl", dlBundle, dlHead, TrustedSoDContextV3{})
		if err != nil {
			t.Fatal(err)
		}
		if res.Phase != AccordPhaseDeadlocked || res.DeadlockReason != DeadlockNoQuorum {
			t.Fatalf("unexpected deadlock resolution: %+v", res)
		}

		disc, _, err := tasks.DiscoverGoal(goalID, 11)
		if err != nil {
			t.Fatal(err)
		}
		byNonce := make(map[string]TaskDiscovery, len(disc))
		for _, d := range disc {
			byNonce[d.Task.Nonce] = d
		}
		for _, readyNonce := range []string{"dl-any", "dl-quorum"} {
			if !byNonce[readyNonce].GatesReady || byNonce[readyNonce].GatesMismatch {
				t.Fatalf("%s should be ready: %+v", readyNonce, byNonce[readyNonce])
			}
		}
		for _, mismatchNonce := range []string{"decided", "dl-veto", "expired"} {
			if byNonce[mismatchNonce].GatesReady || !byNonce[mismatchNonce].GatesMismatch {
				t.Fatalf("%s should mismatch: %+v", mismatchNonce, byNonce[mismatchNonce])
			}
		}

		for _, okTask := range []TaskSpec{tDeadlockAny, tDeadlockQuorum} {
			sp, rq, sg := makeClaimForTask(t, pf, goalID, okTask, "claim-"+okTask.Nonce, 1, 50)
			if _, err := tasks.Claim(rq, sg, sp, 11); err != nil {
				t.Fatalf("Claim(%s) failed: %v", okTask.Nonce, err)
			}
		}
		for _, badTask := range []TaskSpec{tDecided, tDeadlockVeto, tExpired} {
			sp, rq, sg := makeClaimForTask(t, pf, goalID, badTask, "claim-"+badTask.Nonce, 1, 50)
			if _, err := tasks.Claim(rq, sg, sp, 11); !errors.Is(err, ErrTaskDependency) {
				t.Fatalf("Claim(%s) got %v, want ErrTaskDependency", badTask.Nonce, err)
			}
		}
	})

	t.Run("expired_fallback_unlocking", func(t *testing.T) {
		_, _, goals, _, tasks, _ := gateTestStores(t)
		pf := newV3TestProtoWorld(t)
		owner := pf.ownerPub
		fx := newV3GateAccordFx(t, "expired-dag", false)

		goalID, err := goals.Create(GoalSpec{
			Nonce: "expired-dag", Purpose: "Expired fallback branch",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
		})
		if err != nil {
			t.Fatal(err)
		}
		gate := AccordGate{ID: "gate-exp", GoalID: goalID, AccordID: fx.accordID, Purpose: "Expiring gate"}
		tDecided := makeBranchTask(goalID, "decided", pf, owner, nil, TaskGateDependency{
			GateID: "gate-exp", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout",
		})
		tExpired := makeBranchTask(goalID, "expired-fallback", pf, owner, nil, TaskGateDependency{
			GateID: "gate-exp", RequiredPhase: AccordPhaseExpired,
		})
		rev := PlanRevision{
			GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1",
			Gates: []AccordGate{gate}, Tasks: []TaskSpec{tDecided, tExpired},
		}
		if _, err := goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		expHead, expBundle := fx.expirePublic(t, "timed-out")
		res, err := tasks.RecordAccord(goalID, "gate-exp", expBundle, expHead, TrustedSoDContextV3{})
		if err != nil || res.Phase != AccordPhaseExpired {
			t.Fatalf("RecordAccord expired: %+v err=%v", res, err)
		}

		disc, _, err := tasks.DiscoverGoal(goalID, 1)
		if err != nil || len(disc) != 2 {
			t.Fatalf("DiscoverGoal: len=%d err=%v", len(disc), err)
		}
		if disc[0].GatesReady || !disc[0].GatesMismatch {
			t.Fatalf("decided task should mismatch on expired gate: %+v", disc[0])
		}
		if !disc[1].GatesReady || disc[1].GatesMismatch {
			t.Fatalf("expired fallback should be ready: %+v", disc[1])
		}

		spExp, rqExp, sgExp := makeClaimForTask(t, pf, goalID, tExpired, "claim-exp", 1, 50)
		if _, err := tasks.Claim(rqExp, sgExp, spExp, 1); err != nil {
			t.Fatalf("Claim expired fallback failed: %v", err)
		}
		spDec, rqDec, sgDec := makeClaimForTask(t, pf, goalID, tDecided, "claim-dec", 1, 50)
		if _, err := tasks.Claim(rqDec, sgDec, spDec, 1); !errors.Is(err, ErrTaskDependency) {
			t.Fatalf("Claim decided on expired gate got %v, want ErrTaskDependency", err)
		}
	})

	t.Run("commitment_pin_conflict_invalid_bundles_and_tamper", func(t *testing.T) {
		_, _, goals, _, tasks, _ := gateTestStores(t)
		pf := newV3TestProtoWorld(t)
		owner := pf.ownerPub
		fx := newV3GateAccordFx(t, "pin-conflict", false)
		accordID := fx.accordID

		goalID, err := goals.Create(GoalSpec{
			Nonce: "pin-conflict-tamper", Purpose: "Test pin, conflict, bundle rejection, and tamper",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Restrict AllowedOptions to full-rollout and canary-rollout (excluding hold-release).
		gate := AccordGate{
			ID: "gate-1", GoalID: goalID, AccordID: accordID, Purpose: "Policy gate",
			AllowedOptions: []string{"full-rollout", "canary-rollout"},
		}
		badCommitTask := makeBranchTask(goalID, "bad-commit-pin", pf, owner, nil, TaskGateDependency{
			GateID: "gate-1", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout", ExpectedCommitment: Hash("wrong-commitment"),
		})
		goodCommitTask := makeBranchTask(goalID, "good-commit-pin", pf, owner, nil, TaskGateDependency{
			GateID: "gate-1", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout", ExpectedCommitment: fx.optionCommit("canary-rollout"),
		})
		rev := PlanRevision{
			GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1",
			Gates: []AccordGate{gate}, Tasks: []TaskSpec{badCommitTask, goodCommitTask},
		}
		if _, err := goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		// 1. Open bundle rejected before terminal resolution.
		aOpen, err := NewPublicAccordV3(fx.pubSpec)
		if err != nil {
			t.Fatal(err)
		}
		bOpen, err := SignPublicAccordV3Ballot(fx.sre.id, fx.pubSpec, aOpen.ProposalStateDigest(), 1, map[string]BallotPosition{"canary-rollout": BallotApprove}, Hash("ok"), 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := aOpen.CastBallot(bOpen); err != nil {
			t.Fatal(err)
		}
		openBundle := NewV3PublicAccordExportBundle(aOpen.Bundle())
		if _, err := tasks.RecordAccord(goalID, "gate-1", openBundle, Hash("open-head"), TrustedSoDContextV3{}); err == nil {
			t.Fatalf("open bundle unexpectedly accepted")
		}

		// 2. Wrong AccordID bundle rejected with ErrAccordStale.
		fxWrong := newV3GateAccordFx(t, "wrong-accord", false)
		wrongHead, wrongBundle := fxWrong.expirePublic(t, "exp")
		if _, err := tasks.RecordAccord(goalID, "gate-1", wrongBundle, wrongHead, TrustedSoDContextV3{}); !errors.Is(err, ErrAccordStale) {
			t.Fatalf("wrong AccordID got %v, want ErrAccordStale", err)
		}

		// 3. Disallowed winning option ("hold-release") rejected with ErrAccordBinding.
		disallowedHead, disallowedBundle := fx.resolvePublicWith(t, "hold-release", 10)
		if _, err := tasks.RecordAccord(goalID, "gate-1", disallowedBundle, disallowedHead, TrustedSoDContextV3{}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("disallowed option got %v, want ErrAccordBinding", err)
		}

		// 4. Build honest winning bundle on canary-rollout, check tampered copy + expectedHead mismatch.
		winHead, winBundle := fx.resolvePublicWith(t, "canary-rollout", 10)

		tampered := winBundle
		tamperedPub := *winBundle.Public
		tamperedPub.Ballots = slices.Clone(winBundle.Public.Ballots)
		tamperedPub.Ballots[0].Signature = bytes.Clone(tamperedPub.Ballots[0].Signature)
		tamperedPub.Ballots[0].Signature[0] ^= 0xff
		tampered.Public = &tamperedPub
		if _, err := tasks.RecordAccord(goalID, "gate-1", tampered, winHead, TrustedSoDContextV3{}); err == nil {
			t.Fatal("tampered bundle accepted")
		}
		if _, err := tasks.RecordAccord(goalID, "gate-1", winBundle, Hash("other-head"), TrustedSoDContextV3{}); !errors.Is(err, ErrAccordStale) {
			t.Fatalf("wrong expectedHead got %v, want ErrAccordStale", err)
		}
		if _, err := tasks.GateStatus(goalID, "gate-1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("rejected bundles leaked gate status: %v", err)
		}

		// 5. Commit uncertainty on RecordAccord returns ErrCommitUncertain and retry recovers cleanly.
		tasks.store.commitHook = func(stage string) error {
			if stage == "after-rename" {
				return errors.New("injected sync failure")
			}
			return nil
		}
		if _, err := tasks.RecordAccord(goalID, "gate-1", winBundle, winHead, TrustedSoDContextV3{}); !errors.Is(err, ErrCommitUncertain) {
			t.Fatalf("expected ErrCommitUncertain, got %v", err)
		}
		tasks.store.commitHook = nil
		if _, err := tasks.RecordAccord(goalID, "gate-1", winBundle, winHead, TrustedSoDContextV3{}); err != nil {
			t.Fatalf("retry after ErrCommitUncertain failed: %v", err)
		}

		// 6. Conflicting terminal head for same (goalID, gateID) returns ErrOperationConflict!
		conflictHead, conflictBundle := fx.expirePublic(t, "alt-expired")
		if _, err := tasks.RecordAccord(goalID, "gate-1", conflictBundle, conflictHead, TrustedSoDContextV3{}); !errors.Is(err, ErrOperationConflict) {
			t.Fatalf("conflicting terminal head got %v, want ErrOperationConflict", err)
		}

		// 7. ExpectedCommitment pin mismatch blocks Claim & flags GatesMismatch in DiscoverGoal.
		disc, _, err := tasks.DiscoverGoal(goalID, 11)
		if err != nil || len(disc) != 2 {
			t.Fatalf("DiscoverGoal: len=%d err=%v", len(disc), err)
		}
		if disc[0].GatesReady || !disc[0].GatesMismatch {
			t.Fatalf("bad commitment pin should report GatesMismatch=true: %+v", disc[0])
		}
		if !disc[1].GatesReady || disc[1].GatesMismatch {
			t.Fatalf("good commitment pin should report GatesReady=true: %+v", disc[1])
		}
		spBad, rqBad, sgBad := makeClaimForTask(t, pf, goalID, badCommitTask, "claim-bad-pin", 1, 50)
		if _, err := tasks.Claim(rqBad, sgBad, spBad, 11); !errors.Is(err, ErrTaskDependency) {
			t.Fatalf("Claim with mismatched ExpectedCommitment got %v, want ErrTaskDependency", err)
		}
		spGood, rqGood, sgGood := makeClaimForTask(t, pf, goalID, goodCommitTask, "claim-good-pin", 1, 50)
		if _, err := tasks.Claim(rqGood, sgGood, spGood, 11); err != nil {
			t.Fatalf("Claim with matching ExpectedCommitment failed: %v", err)
		}

		// 8. In-place ciphertext tamper on gate checkpoint fails closed across DiscoverGoal, GateStatus, and Claim!
		gatePath := tasks.store.path(gateRecordKey(goalID, "gate-1"))
		origInfo, err := os.Lstat(gatePath)
		if err != nil {
			t.Fatal(err)
		}
		origBytes, err := os.ReadFile(gatePath)
		if err != nil {
			t.Fatal(err)
		}
		tamperedFile := bytes.Clone(origBytes)
		tamperedFile[len(tamperedFile)-1] ^= 0xff
		fh, err := os.OpenFile(gatePath, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fh.WriteAt(tamperedFile, 0); err != nil {
			fh.Close()
			t.Fatal(err)
		}
		_ = fh.Sync()
		_ = fh.Close()
		_ = os.Chtimes(gatePath, origInfo.ModTime(), origInfo.ModTime())

		if _, _, err := tasks.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("DiscoverGoal on tampered gate checkpoint got %v, want ErrCorruptStore", err)
		}
		if _, err := tasks.GateStatus(goalID, "gate-1"); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("GateStatus on tampered gate checkpoint got %v, want ErrCorruptStore", err)
		}
		spGood2, rqGood2, sgGood2 := makeClaimForTask(t, pf, goalID, goodCommitTask, "claim-corrupt", 1, 50)
		if _, err := tasks.Claim(rqGood2, sgGood2, spGood2, 11); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("Claim on tampered gate checkpoint got %v, want ErrCorruptStore (must not swallow!)", err)
		}
	})
}

func TestSQLConditionalDAGAndTwoPodFailover(t *testing.T) {
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		ctx := context.Background()
		dbA, backing := newTestSQLDB(t, dialect)
		dbB := openPeerSQLDB(t, backing)
		if dialect == SQLDialectSQLite {
			dbA.SetMaxOpenConns(1)
			dbB.SetMaxOpenConns(1)
		}
		key := randomTestKey(t)

		goalsA, err := OpenSQLGoalStore(ctx, dbA, dialect, "gate-goals", key)
		if err != nil {
			t.Fatal(err)
		}
		attemptsA, err := OpenSQLProtocolV3Store(ctx, dbA, dialect, "gate-attempts", key)
		if err != nil {
			t.Fatal(err)
		}
		tasksA, err := OpenSQLCoordinationStore(ctx, dbA, dialect, "gate-tasks", key, goalsA, attemptsA)
		if err != nil {
			t.Fatal(err)
		}
		accordsA, err := OpenSQLAccordV3Store(ctx, dbA, dialect, "gate-accords", key)
		if err != nil {
			t.Fatal(err)
		}

		goalsB, err := OpenSQLGoalStore(ctx, dbB, dialect, "gate-goals", key)
		if err != nil {
			t.Fatal(err)
		}
		attemptsB, err := OpenSQLProtocolV3Store(ctx, dbB, dialect, "gate-attempts", key)
		if err != nil {
			t.Fatal(err)
		}
		tasksB, err := OpenSQLCoordinationStore(ctx, dbB, dialect, "gate-tasks", key, goalsB, attemptsB)
		if err != nil {
			t.Fatal(err)
		}
		accordsB, err := OpenSQLAccordV3Store(ctx, dbB, dialect, "gate-accords", key)
		if err != nil {
			t.Fatal(err)
		}

		pf := newV3TestProtoWorld(t)
		owner := pf.ownerPub
		fx := newV3GateAccordFx(t, "sql-cond-"+string(dialect), false)
		accordID := fx.accordID

		goalID, err := goalsA.Create(GoalSpec{
			Nonce: "sql-conditional-dag", Purpose: "Stateless two-pod conditional DAG failover",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
		})
		if err != nil {
			t.Fatal(err)
		}

		gate := AccordGate{
			ID:             "sql-release-gate",
			GoalID:         goalID,
			AccordID:       accordID,
			Purpose:        "Coordinate release choice across pods",
			AllowedOptions: []string{"full-rollout", "canary-rollout"},
		}
		canaryCommit := fx.optionCommit("canary-rollout")
		canaryTask := makeBranchTask(goalID, "sql-canary", pf, owner, nil, TaskGateDependency{
			GateID: "sql-release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout", ExpectedCommitment: canaryCommit,
		})
		fullTask := makeBranchTask(goalID, "sql-full", pf, owner, nil, TaskGateDependency{
			GateID: "sql-release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "full-rollout",
		})
		dlTask := makeBranchTask(goalID, "sql-deadlock", pf, owner, nil, TaskGateDependency{
			GateID: "sql-release-gate", RequiredPhase: AccordPhaseDeadlocked, ExpectedDeadlockReason: DeadlockAllVetoed,
		})
		rev := PlanRevision{
			GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "sql-plan-1",
			Gates: []AccordGate{gate}, Tasks: []TaskSpec{canaryTask, fullTask, dlTask},
		}
		if _, err := goalsA.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		// Pod B warms GoalStore cache on gate & sees unresolved gate in DiscoverGoal and Claim refusal.
		if gB, err := goalsB.Gate(goalID, "sql-release-gate"); err != nil || gB.AccordID != accordID {
			t.Fatalf("Pod B GoalStore.Gate: %+v err=%v", gB, err)
		}
		discB0, missesB0, err := tasksB.DiscoverGoal(goalID, 1)
		if err != nil || missesB0 != 0 || len(discB0) != 3 {
			t.Fatalf("Pod B initial DiscoverGoal: misses=%d len=%d err=%v", missesB0, len(discB0), err)
		}
		if discB0[0].GatesReady || discB0[0].GatesMismatch {
			t.Fatalf("Pod B initial canary discovery unexpected: %+v", discB0[0])
		}
		canSpec, canReq, canSig := makeClaimForTask(t, pf, goalID, canaryTask, "sql-can-1", 1, 50)
		if _, err := tasksB.Claim(canReq, canSig, canSpec, 1); !errors.Is(err, ErrTaskDependency) {
			t.Fatalf("Pod B Claim before RecordAccord got %v, want ErrTaskDependency", err)
		}

		// Pod A stores verified V3 Accord bundle; Pod B exports intact signed bundle!
		finalHead, origBundle := driveV3AccordInStore(t, accordsA, fx, "canary-rollout")
		bundle, err := accordsB.ExportBundle(accordID)
		if err != nil {
			t.Fatalf("Pod B accordsB.ExportBundle: %v", err)
		}
		_ = origBundle

		// Pod A records the Accord and warms gateCache on commit.
		resA, err := tasksA.RecordAccord(goalID, "sql-release-gate", bundle, finalHead, TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("Pod A RecordAccord: %v", err)
		}
		beforeA1 := tasksA.Stats()
		discA1, missesA1, err := tasksA.DiscoverGoal(goalID, 11)
		afterA1 := tasksA.Stats()
		if err != nil || missesA1 != 0 || !discA1[0].GatesReady || discA1[0].GatesMismatch {
			t.Fatalf("Pod A DiscoverGoal after RecordAccord: misses=%d disc=%+v err=%v", missesA1, discA1, err)
		}
		if afterA1.CacheHits <= beforeA1.CacheHits || afterA1.ReplayValidationOps != beforeA1.ReplayValidationOps {
			t.Fatalf("Pod A expected warm gateCache hit after RecordAccord: before=%+v after=%+v", beforeA1, afterA1)
		}
		if _, missesA2, err := tasksA.DiscoverGoal(goalID, 11); err != nil || missesA2 != 0 {
			t.Fatalf("Pod A warm DiscoverGoal: misses=%d err=%v", missesA2, err)
		}

		// Fail over to Pod B: cold GateStatus populates Pod B gateCache, so DiscoverGoal hits warm cache!
		beforeGateB := tasksB.Stats()
		resB, err := tasksB.GateStatus(goalID, "sql-release-gate")
		afterGateB := tasksB.Stats()
		if err != nil || resB != resA {
			t.Fatalf("Pod B GateStatus mismatch: %+v vs %+v err=%v", resB, resA, err)
		}
		if afterGateB.CacheMisses <= beforeGateB.CacheMisses {
			t.Fatalf("Pod B cold GateStatus expected cache miss: before=%+v after=%+v", beforeGateB, afterGateB)
		}
		beforeB1 := tasksB.Stats()
		discB1, missesB1, err := tasksB.DiscoverGoal(goalID, 11)
		afterB1 := tasksB.Stats()
		if err != nil || missesB1 != 0 {
			t.Fatalf("Pod B DiscoverGoal after GateStatus: misses=%d err=%v", missesB1, err)
		}
		if afterB1.CacheHits <= beforeB1.CacheHits || afterB1.ReplayValidationOps != beforeB1.ReplayValidationOps {
			t.Fatalf("Pod B expected warm gateCache hit after GateStatus: before=%+v after=%+v", beforeB1, afterB1)
		}
		if !discB1[0].GatesReady || discB1[0].GatesMismatch ||
			discB1[1].GatesReady || !discB1[1].GatesMismatch ||
			discB1[2].GatesReady || !discB1[2].GatesMismatch {
			t.Fatalf("Pod B DiscoverGoal branch mismatch: %+v", discB1)
		}

		leaseB, err := tasksB.Claim(canReq, canSig, canSpec, 11)
		if err != nil {
			t.Fatalf("Pod B Claim winning branch: %v", err)
		}
		_, _, _ = completeTaskAttempt(t, pf, attemptsB, tasksB, leaseB, canSpec, "sql-canary-answer", 11)

		// Losing branches refused on Pod B, and conflicting terminal head refused with ErrOperationConflict on Pod B.
		fullSpec, fullReq, fullSig := makeClaimForTask(t, pf, goalID, fullTask, "sql-full-1", 1, 50)
		if _, err := tasksB.Claim(fullReq, fullSig, fullSpec, 11); !errors.Is(err, ErrTaskDependency) {
			t.Fatalf("Pod B Claim losing branch got %v, want ErrTaskDependency", err)
		}
		altHead, altBundle := fx.expirePublic(t, "alt")
		if _, err := tasksB.RecordAccord(goalID, "sql-release-gate", altBundle, altHead, TrustedSoDContextV3{}); !errors.Is(err, ErrOperationConflict) {
			t.Fatalf("Pod B conflicting head got %v, want ErrOperationConflict", err)
		}
		if retryB, err := tasksB.RecordAccord(goalID, "sql-release-gate", bundle, finalHead, TrustedSoDContextV3{}); err != nil || retryB != resA {
			t.Fatalf("Pod B exact retry RecordAccord: %+v err=%v", retryB, err)
		}

		// Pod A immediately detects Pod B's Claim+Finalize of winning branch.
		discA2, missesA3, err := tasksA.DiscoverGoal(goalID, 11)
		if err != nil || missesA3 != 1 || discA2[0].Status != "accepted" {
			t.Fatalf("Pod A post-failover DiscoverGoal: misses=%d disc=%+v err=%v", missesA3, discA2, err)
		}

		// SQL security: wrong key & in-place ciphertext tamper on gate row at same SQL version with warm cache fails closed!
		wrongKey := bytes.Clone(key)
		wrongKey[0] ^= 0xff
		tasksWrong, err := OpenSQLCoordinationStore(ctx, dbA, dialect, "gate-tasks", wrongKey, goalsA, attemptsA)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tasksWrong.GateStatus(goalID, "sql-release-gate"); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("GateStatus with wrong key got %v, want ErrCorruptStore", err)
		}

		gateKey := gateRecordKey(goalID, "sql-release-gate")
		origVer, origPayload, ok := backing.rawRow("gate-tasks", gateKey)
		if !ok {
			t.Fatalf("missing raw SQL row for gate checkpoint")
		}
		tampered := bytes.Clone(origPayload)
		tampered[len(tampered)-1] ^= 0xff
		backing.setRawRow("gate-tasks", gateKey, origVer, tampered)
		if _, _, err := tasksA.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("Pod A DiscoverGoal on in-place SQL gate tamper (warm cache) got %v, want ErrCorruptStore", err)
		}
		if _, err := tasksB.GateStatus(goalID, "sql-release-gate"); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("Pod B GateStatus on tampered SQL gate row got %v, want ErrCorruptStore", err)
		}

		if backing.metrics().nonTxQueries != 0 {
			t.Fatalf("expected 0 non-tx queries, got %d", backing.metrics().nonTxQueries)
		}

		// Concurrent multi-pod RecordAccord race on a fresh gate: exact retries succeed while conflicting terminal head gets ErrOperationConflict!
		raceGate := AccordGate{
			ID: "sql-race-gate", GoalID: goalID, AccordID: accordID, Purpose: "Concurrent RecordAccord race",
		}
		planCur, err := goalsA.View(goalID)
		if err != nil {
			t.Fatal(err)
		}
		raceRev := PlanRevision{
			GoalID: goalID, Head: planCur.Head, Planner: owner.ID(), RequestID: "sql-race-gate-rev",
			Gates: []AccordGate{raceGate},
		}
		if _, err := goalsA.Apply(raceRev, Sign(pf.owner, PlanSignatureDomain, raceRev)); err != nil {
			t.Fatal(err)
		}
		const racePods = 6
		raceErrs := make(chan error, racePods)
		var raceWG sync.WaitGroup
		raceStart := make(chan struct{})
		for i := 0; i < racePods; i++ {
			peerDB := openPeerSQLDB(t, backing)
			if dialect == SQLDialectSQLite {
				peerDB.SetMaxOpenConns(1)
			}
			gPeer, _ := OpenSQLGoalStore(ctx, peerDB, dialect, "gate-goals", key)
			aPeer, _ := OpenSQLProtocolV3Store(ctx, peerDB, dialect, "gate-attempts", key)
			tPeer, _ := OpenSQLCoordinationStore(ctx, peerDB, dialect, "gate-tasks", key, gPeer, aPeer)
			bUse, hUse := bundle, finalHead
			if i%2 == 1 {
				bUse, hUse = altBundle, altHead
			}
			raceWG.Add(1)
			go func(st *CoordinationStore, b V3AccordExportBundle, h string) {
				defer raceWG.Done()
				<-raceStart
				_, err := st.RecordAccord(goalID, "sql-race-gate", b, h, TrustedSoDContextV3{})
				raceErrs <- err
			}(tPeer, bUse, hUse)
		}
		close(raceStart)
		raceWG.Wait()
		close(raceErrs)
		winCnt, conflictCnt := 0, 0
		for err := range raceErrs {
			if err == nil {
				winCnt++
			} else if errors.Is(err, ErrOperationConflict) {
				conflictCnt++
			} else {
				t.Fatalf("unexpected concurrent RecordAccord error: %v", err)
			}
		}
		if winCnt != racePods/2 || conflictCnt != racePods/2 {
			t.Fatalf("concurrent RecordAccord race: win=%d conflict=%d want %d/%d", winCnt, conflictCnt, racePods/2, racePods/2)
		}
		if backing.metrics().nonTxQueries != 0 {
			t.Fatalf("expected 0 non-tx queries after race, got %d", backing.metrics().nonTxQueries)
		}
	})
}

func TestAccordGateScaleCaps128Gates(t *testing.T) {
	const numGates = 128
	if maxPlanGates != numGates || maxTaskGateDependencies != 256 {
		t.Fatalf("unexpected gate caps: maxPlanGates=%d maxTaskGateDependencies=%d", maxPlanGates, maxTaskGateDependencies)
	}

	_, _, goals, _, _, _ := gateTestStores(t)
	pf := newV3TestProtoWorld(t)
	owner := pf.ownerPub
	goalSpec := GoalSpec{
		Nonce: "gate-scale-128", Purpose: "Verify 128 gates per revision and 256 task gate dependencies under -race",
		ConstraintsHash: Hash("gc-128"), CompletionPolicyHash: Hash("gp-128"), Planners: []Public{owner},
	}
	goalID, err := goals.Create(goalSpec)
	if err != nil {
		t.Fatal(err)
	}

	makeGates := func(prefix string, count int) []AccordGate {
		out := make([]AccordGate, count)
		for i := 0; i < count; i++ {
			out[i] = AccordGate{
				ID:             fmt.Sprintf("%s-%03d", prefix, i),
				GoalID:         goalID,
				AccordID:       Hash(fmt.Sprintf("%s-accord-%03d", prefix, i)),
				Purpose:        fmt.Sprintf("Gate %s #%d", prefix, i),
				AllowedOptions: []string{"approve", "reject"},
			}
		}
		return out
	}

	revOver := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "rev-129-gates",
		Gates: makeGates("over", numGates+1),
	}
	if _, err := goals.Apply(revOver, Sign(pf.owner, PlanSignatureDomain, revOver)); !errors.Is(err, ErrPlan) {
		t.Fatalf("129 gates got %v, want ErrPlan", err)
	}

	gates1 := makeGates("g1", numGates)
	deps128 := make([]TaskGateDependency, numGates)
	resolutions := make(map[string]GateResolution, numGates)
	for i, g := range gates1 {
		deps128[i] = TaskGateDependency{
			GateID: g.ID, RequiredPhase: AccordPhaseDecided, OptionID: "approve",
		}
		resolutions[g.ID] = GateResolution{
			GoalID: goalID, GateID: g.ID, AccordID: g.AccordID, Head: Hash("head-" + g.ID),
			Phase: AccordPhaseDecided, WinningOptionID: "approve", WinningCommitment: Hash("commit-" + g.ID),
			OutcomeHash: Hash("out-" + g.ID), ResolvedAtHeight: 10,
		}
	}
	task128 := makeBranchTask(goalID, "task-128-gates", pf, owner, nil, deps128...)
	rev1 := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "rev-128-gates",
		Gates: gates1, Tasks: []TaskSpec{task128},
	}
	head1, err := goals.Apply(rev1, Sign(pf.owner, PlanSignatureDomain, rev1))
	if err != nil {
		t.Fatalf("Apply(128 gates): %v", err)
	}

	gates2 := makeGates("g2", numGates)
	deps256 := make([]TaskGateDependency, 0, maxTaskGateDependencies)
	deps256 = append(deps256, deps128...)
	for _, g := range gates2 {
		deps256 = append(deps256, TaskGateDependency{
			GateID: g.ID, RequiredPhase: AccordPhaseDecided, OptionID: "approve",
		})
	}
	task256 := makeBranchTask(goalID, "task-256-deps", pf, owner, nil, deps256...)
	rev2 := PlanRevision{
		GoalID: goalID, Head: head1, Planner: owner.ID(), RequestID: "rev-256-deps",
		Gates: gates2, Tasks: []TaskSpec{task256},
	}
	head2, err := goals.Apply(rev2, Sign(pf.owner, PlanSignatureDomain, rev2))
	if err != nil {
		t.Fatalf("Apply(second 128 gates + 256 gate deps): %v", err)
	}

	deps257 := append(slices.Clone(deps256), TaskGateDependency{GateID: "g1-000", RequiredPhase: AccordPhaseExpired})
	overTask := makeBranchTask(goalID, "task-257-deps", pf, owner, nil, deps257...)
	revOverDeps := PlanRevision{
		GoalID: goalID, Head: head2, Planner: owner.ID(), RequestID: "rev-257-deps",
		Tasks: []TaskSpec{overTask},
	}
	if _, err := goals.Apply(revOverDeps, Sign(pf.owner, PlanSignatureDomain, revOverDeps)); !errors.Is(err, ErrTaskSpec) {
		t.Fatalf("257 gate deps got %v, want ErrTaskSpec", err)
	}

	plan, err := goals.View(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGoalPlan(plan, goalID, head2); err != nil {
		t.Fatalf("VerifyGoalPlan(256 gates): %v", err)
	}

	ready128 := plan.ReadyTasksWithGates(nil, resolutions)
	if len(ready128) != 1 || ready128[0].Nonce != "task-128-gates" {
		t.Fatalf("ReadyTasksWithGates(128 resolved) = %d tasks, want [task-128-gates]", len(ready128))
	}

	for _, g := range gates2 {
		resolutions[g.ID] = GateResolution{
			GoalID: goalID, GateID: g.ID, AccordID: g.AccordID, Head: Hash("head-" + g.ID),
			Phase: AccordPhaseDecided, WinningOptionID: "approve", WinningCommitment: Hash("commit-" + g.ID),
			OutcomeHash: Hash("out-" + g.ID), ResolvedAtHeight: 11,
		}
	}
	readyAll := plan.ReadyTasksWithGates(nil, resolutions)
	if len(readyAll) != 2 {
		t.Fatalf("ReadyTasksWithGates(256 resolved) = %d tasks, want 2", len(readyAll))
	}

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := worker; i < numGates; i += 8 {
				g, err := goals.Gate(goalID, gates1[i].ID)
				if err != nil || g.AccordID != gates1[i].AccordID {
					t.Errorf("Gate(%s): got=%+v err=%v", gates1[i].ID, g, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

// TestReadyTasksWithGatesNonHexV3AccordID is a regression test for bb-13-1b713086:
// GoalPlan.ReadyTasksWithGates must accept human-readable non-hex V3 AccordIDs
// matching AccordGate.validate and validateGateResolution (validAccordID),
// while continuing to reject malformed AccordIDs fail closed.
func TestReadyTasksWithGatesNonHexV3AccordID(t *testing.T) {
	_, _, goals, _, tasks, accords := gateTestStores(t)
	pf := newV3TestProtoWorld(t)
	owner := pf.ownerPub

	goalID, err := goals.Create(GoalSpec{
		Nonce:                "gate-nonhex-v3",
		Purpose:              "Verify ReadyTasksWithGates with human-readable V3 AccordIDs",
		ConstraintsHash:      Hash("c-nonhex"),
		CompletionPolicyHash: Hash("p-nonhex"),
		Planners:             []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}

	const nonHexAccordID = "release-consensus-v3"
	if protocolHash(nonHexAccordID) {
		t.Fatalf("test fixture %q unexpectedly satisfied protocolHash", nonHexAccordID)
	}
	if !validAccordID(nonHexAccordID) {
		t.Fatalf("test fixture %q must satisfy validAccordID", nonHexAccordID)
	}

	fx := newV3GateAccordFx(t, "nonhex-pub", false)
	fx.accordID = nonHexAccordID
	fx.pubSpec.AccordID = nonHexAccordID

	gate := AccordGate{
		ID:             "release-gate",
		GoalID:         goalID,
		AccordID:       nonHexAccordID,
		Purpose:        "Select rollout path via non-hex V3 AccordID",
		AllowedOptions: []string{"full-rollout", "canary-rollout", "hold-release"},
	}
	canaryTask := makeBranchTask(goalID, "deploy-canary", pf, owner, nil, TaskGateDependency{
		GateID: gate.ID, RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout",
	})
	holdTask := makeBranchTask(goalID, "hold-release", pf, owner, nil, TaskGateDependency{
		GateID: gate.ID, RequiredPhase: AccordPhaseDecided, OptionID: "hold-release",
	})

	rev := PlanRevision{
		GoalID:    goalID,
		Head:      goalID,
		Planner:   owner.ID(),
		RequestID: "rev-nonhex-1",
		Gates:     []AccordGate{gate},
		Tasks:     []TaskSpec{canaryTask, holdTask},
	}
	planHead, err := goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev))
	if err != nil {
		t.Fatalf("goals.Apply(non-hex gate): %v", err)
	}
	plan, err := goals.View(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGoalPlan(plan, goalID, planHead); err != nil {
		t.Fatalf("VerifyGoalPlan: %v", err)
	}

	// Before gate resolution, both gated tasks remain blocked.
	if got := plan.ReadyTasksWithGates(nil, nil); len(got) != 0 {
		t.Fatalf("expected 0 ready tasks before resolution, got %d", len(got))
	}

	// Resolve real native V3 PublicAccordV3 with non-hex AccordID, commit to AccordV3Store,
	// and record via CoordinationStore.RecordAccord.
	accHead, bundle := driveV3AccordInStore(t, accords, fx, "canary-rollout")
	res, err := tasks.RecordAccord(goalID, gate.ID, bundle, accHead, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("CoordinationStore.RecordAccord(non-hex): %v", err)
	}
	if res.AccordID != nonHexAccordID || res.Phase != AccordPhaseDecided || res.WinningOptionID != "canary-rollout" {
		t.Fatalf("unexpected gate resolution: %+v", res)
	}

	statusRes, err := tasks.GateStatus(goalID, gate.ID)
	if err != nil || statusRes != res {
		t.Fatalf("GateStatus mismatch: %+v vs %+v err=%v", statusRes, res, err)
	}
	gatesMap := map[string]GateResolution{gate.ID: statusRes}
	ready := plan.ReadyTasksWithGates(nil, gatesMap)
	if len(ready) != 1 || ready[0].Nonce != "deploy-canary" {
		t.Fatalf("ReadyTasksWithGates(non-hex V3 AccordID) = %+v, want [deploy-canary]", ready)
	}
	disc, misses, err := tasks.DiscoverGoal(goalID, 12)
	if err != nil || misses != 0 || len(disc) != 2 {
		t.Fatalf("DiscoverGoal(non-hex V3 AccordID): misses=%d len=%d err=%v", misses, len(disc), err)
	}

	// Malformed AccordIDs in an unverified/crafted GoalPlan must still fail closed.
	for _, badID := range []string{"", "bad space", "../escape", "bad/slash"} {
		badPlan := cloneGoalPlan(plan)
		badPlan.Revisions[0].Revision.Gates[0].AccordID = badID
		if got := badPlan.ReadyTasksWithGates(nil, gatesMap); len(got) != 0 {
			t.Fatalf("ReadyTasksWithGates accepted invalid AccordID %q: %+v", badID, got)
		}
	}
}
