package nex

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func planFixture(t *testing.T) (Identity, GoalSpec, TaskSpec) {
	t.Helper()
	planner, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	public, err := planner.Public()
	if err != nil {
		t.Fatal(err)
	}
	goal := GoalSpec{
		Nonce: "product-cycle", Purpose: "Produce a reproducible answer and ship the verified change",
		ConstraintsHash: Hash("local fixtures"), CompletionPolicyHash: Hash("verified handoff"),
		Planners: []Public{public},
	}
	task := TaskSpec{
		GoalID: goal.ID(), Nonce: "first task", Purpose: "Produce the proposed change", Scope: "project/change",
		SpecificationHash: Hash("requirements"), AcceptanceHash: Hash("tested"), FailurePolicyHash: Hash("explain gaps"),
		Authority: public, Outputs: []string{"change"},
	}
	return planner, goal, task
}

func TestGoalStoreSignedRevisionsAndExactRetries(t *testing.T) {
	planner, goal, first := planFixture(t)
	key := bytes.Repeat([]byte{23}, 32)
	dir := filepath.Join(t.TempDir(), "goals")
	store, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(goal)
	if err != nil || id != goal.ID() {
		t.Fatal(id, err)
	}
	a := PlanRevision{GoalID: id, Head: id, Planner: goal.Planners[0].ID(), RequestID: "one", Tasks: []TaskSpec{first}}
	aSignature := Sign(planner, PlanSignatureDomain, a)
	head, err := store.Apply(a, aSignature)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Task(id, first.ID()); err != nil {
		t.Fatal(err)
	}

	second := first
	second.Nonce, second.Purpose = "second task", "Review the proposed change"
	second.Dependencies = []TaskDependency{{
		Input: "review input", TaskID: first.ID(), ProtocolID: Hash("attempt"), Head: Hash("return"),
		Slot: "change", Digest: Hash("patch"), Outcome: TaskAccepted,
	}}
	b := PlanRevision{GoalID: id, Head: id, Planner: a.Planner, RequestID: "two", Tasks: []TaskSpec{second}}
	if _, err = store.Apply(b, Sign(planner, PlanSignatureDomain, b)); !errors.Is(err, ErrPlanHead) {
		t.Fatal(err)
	}
	b.Head = head
	finalHead, err := store.Apply(b, Sign(planner, PlanSignatureDomain, b))
	if err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if retried, err := reopened.Apply(a, aSignature); err != nil || retried != head {
		t.Fatal(retried, err)
	}
	a.Tasks = []TaskSpec{second}
	if _, err = reopened.Apply(a, Sign(planner, PlanSignatureDomain, a)); !errors.Is(err, ErrOperationConflict) {
		t.Fatal(err)
	}
	task, err := store.Task(id, second.ID())
	if err != nil || task.ID() != second.ID() {
		t.Fatal(task, err)
	}
	task.Dependencies[0].Digest = Hash("replacement")
	task, err = store.Task(id, second.ID())
	if err != nil || task.ID() != second.ID() {
		t.Fatal("returned task was not detached", err)
	}
	plan, err := reopened.View(id)
	if err != nil || len(plan.Revisions) != 2 {
		t.Fatal(plan.Head, err)
	}
	if err = VerifyGoalPlan(plan, id, finalHead); err != nil {
		t.Fatal(err)
	}
	plan.Revisions = plan.Revisions[:1]
	if err = VerifyGoalPlan(plan, id, finalHead); !errors.Is(err, ErrPlanHead) {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(reopened.store.path(id))
	if err != nil || bytes.Contains(contents, []byte(goal.Purpose)) {
		t.Fatal("goal checkpoint is not encrypted", err)
	}
}

func TestGoalStoreRejectsUnboundOrForwardDependencies(t *testing.T) {
	planner, goal, first := planFixture(t)
	store, err := OpenGoalStore(filepath.Join(t.TempDir(), "goals"), bytes.Repeat([]byte{23}, 32))
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(goal)
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.Nonce = "follow-on"
	dependency := TaskDependency{
		Input: "prior attempt", TaskID: first.ID(), ProtocolID: Hash("attempt"), Head: Hash("head"),
		Slot: "change", Digest: Hash("artifact"), Outcome: TaskIncomplete,
	}
	second.Dependencies = []TaskDependency{dependency}
	rev := PlanRevision{GoalID: id, Head: id, Planner: goal.Planners[0].ID(), RequestID: "one", Tasks: []TaskSpec{second, first}}
	apply := func() error {
		_, err := store.Apply(rev, Sign(planner, PlanSignatureDomain, rev))
		return err
	}
	if err = apply(); !errors.Is(err, ErrTaskSpec) {
		t.Fatal("forward dependency accepted", err)
	}
	rev.Tasks = []TaskSpec{first, second}
	second.Dependencies[0].Slot = "undeclared output"
	if err = apply(); !errors.Is(err, ErrTaskSpec) {
		t.Fatal("unknown output accepted", err)
	}
	second.Dependencies[0] = dependency
	second.Dependencies[0].Outcome = "*"
	if err = apply(); !errors.Is(err, ErrTaskSpec) {
		t.Fatal("wildcard outcome accepted", err)
	}
	second.Dependencies[0] = dependency
	second.Dependencies[0].Outcome = TaskRejected
	if err = apply(); !errors.Is(err, ErrTaskSpec) {
		t.Fatal("a success slot cannot satisfy a rejected dependency", err)
	}
	second.Dependencies[0] = dependency
	if _, err = store.Apply(rev, []byte("forged")); err == nil {
		t.Fatal("invalid planner signature accepted")
	}
	if err = apply(); err != nil {
		t.Fatal(err)
	}
}

func TestGoalStoreResendsAfterUncertainCommit(t *testing.T) {
	planner, goal, task := planFixture(t)
	dir := filepath.Join(t.TempDir(), "goals")
	key := bytes.Repeat([]byte{23}, 32)
	store, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(goal)
	if err != nil {
		t.Fatal(err)
	}
	rev := PlanRevision{GoalID: id, Head: id, Planner: goal.Planners[0].ID(), RequestID: "one", Tasks: []TaskSpec{task}}
	signature := Sign(planner, PlanSignatureDomain, rev)
	store.store.commitHook = func(stage string) error {
		if stage == "after-rename" {
			return errors.New("injected directory sync failure")
		}
		return nil
	}
	head, err := store.Apply(rev, signature)
	if !errors.Is(err, ErrCommitUncertain) {
		t.Fatal(err)
	}
	reopened, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	retried, err := reopened.Apply(rev, signature)
	if err != nil || retried != head {
		t.Fatal(retried, err)
	}
	plan, err := reopened.View(id)
	if err != nil || len(plan.Revisions) != 1 {
		t.Fatal(plan.Head, err)
	}
}

func TestGoalSpecMultiPlannerScale(t *testing.T) {
	planners := make([]Public, 0, 32)
	for i := 0; i < 32; i++ {
		id, err := NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := id.Public()
		if err != nil {
			t.Fatal(err)
		}
		planners = append(planners, pub)
	}
	spec := GoalSpec{
		Nonce:                "multi-planner-32",
		Purpose:              "coordinate 32 independent planners on one shared goal",
		ConstraintsHash:      Hash("c"),
		CompletionPolicyHash: Hash("p"),
		Planners:             planners,
	}
	store, err := OpenGoalStore(filepath.Join(t.TempDir(), "goals"), bytes.Repeat([]byte{29}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(spec); err != nil {
		t.Fatalf("32 planners should be accepted, got %v", err)
	}

	tooMany := make([]Public, 0, maxPlanPlanners+1)
	for i := 0; i <= maxPlanPlanners; i++ {
		id, err := NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := id.Public()
		if err != nil {
			t.Fatal(err)
		}
		tooMany = append(tooMany, pub)
	}
	over := spec
	over.Nonce = "multi-planner-over"
	over.Planners = tooMany
	if _, err := store.Create(over); !errors.Is(err, ErrGoalSpec) {
		t.Fatalf("expected ErrGoalSpec above maxPlanPlanners=%d, got %v", maxPlanPlanners, err)
	}
}

func TestGoalPlanReadyTasksDAGScheduling(t *testing.T) {
	t.Parallel()
	planner, goal, base := planFixture(t)
	store, err := OpenGoalStore(filepath.Join(t.TempDir(), "goals"), bytes.Repeat([]byte{31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(goal)
	if err != nil {
		t.Fatal(err)
	}

	makeTask := func(nonce string, deps ...TaskDependency) TaskSpec {
		ts := base
		ts.Nonce = nonce
		ts.Purpose = "build " + nonce
		ts.Outputs = []string{"package"}
		ts.FailureOutputs = []string{"diagnostic"}
		ts.Dependencies = deps
		return ts
	}
	depOn := func(input string, upstream TaskSpec, outcome TaskOutcome) TaskDependency {
		slot := "package"
		if outcome == TaskRejected {
			slot = "diagnostic"
		}
		return TaskDependency{
			Input: input, TaskID: upstream.ID(), ProtocolID: Hash("proto:" + upstream.Nonce),
			Head: Hash("head:" + upstream.Nonce), Slot: slot, Digest: Hash("digest:" + upstream.Nonce),
			Outcome: outcome,
		}
	}

	// Build a diamond + straggler DAG:
	//   spec -> {crypto, query (slow straggler)}
	//   crypto -> wal (does NOT wait for slow query!)
	//   wal + query -> engine
	//   wal(rejected) -> wal_repair (only triggers on TaskRejected!)
	tSpec := makeTask("spec")
	tCrypto := makeTask("crypto", depOn("spec", tSpec, TaskAccepted))
	tQuery := makeTask("query", depOn("spec", tSpec, TaskAccepted))
	tWAL := makeTask("wal", depOn("spec", tSpec, TaskAccepted), depOn("crypto", tCrypto, TaskAccepted))
	tEngine := makeTask("engine", depOn("wal", tWAL, TaskAccepted), depOn("query", tQuery, TaskAccepted))
	tWALRepair := makeTask("wal-repair", depOn("wal_fail", tWAL, TaskRejected))

	rev := PlanRevision{
		GoalID: id, Head: id, Planner: goal.Planners[0].ID(), RequestID: "dag-v1",
		Tasks: []TaskSpec{tSpec, tCrypto, tQuery, tWAL, tEngine, tWALRepair},
	}
	head, err := store.Apply(rev, Sign(planner, PlanSignatureDomain, rev))
	if err != nil {
		t.Fatal(err)
	}
	// Apply must warm the Task cache so immediate lookups across parallel workers hit RAM cache.
	statsBefore := store.Stats()
	if _, err := store.Task(id, tEngine.ID()); err != nil {
		t.Fatal(err)
	}
	if store.Stats().CacheHits <= statsBefore.CacheHits {
		t.Fatalf("expected GoalStore.Apply to warm Task cache: before=%+v after=%+v", statsBefore, store.Stats())
	}

	plan, err := store.View(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyGoalPlan(plan, id, head); err != nil {
		t.Fatal(err)
	}

	nonces := func(ts []TaskSpec) []string {
		out := make([]string, len(ts))
		for i, x := range ts {
			out[i] = x.Nonce
		}
		return out
	}

	completed := map[string]TaskOutcome{}
	if got := nonces(plan.ReadyTasks(completed)); len(got) != 1 || got[0] != "spec" {
		t.Fatalf("initial ready = %v, want [spec]", got)
	}

	// Completing spec unblocks both crypto and query.
	completed[tSpec.ID()] = TaskAccepted
	if got := nonces(plan.ReadyTasks(completed)); len(got) != 2 || got[0] != "crypto" || got[1] != "query" {
		t.Fatalf("after spec ready = %v, want [crypto query]", got)
	}

	// Completing crypto IMMEDIATELY unblocks wal WITHOUT waiting for slow straggler query!
	completed[tCrypto.ID()] = TaskAccepted
	if got := nonces(plan.ReadyTasks(completed)); len(got) != 2 || got[0] != "query" || got[1] != "wal" {
		t.Fatalf("after crypto ready = %v, want [query wal]", got)
	}

	// Verify returned TaskSpec slices are detached from plan.
	readyDetached := plan.ReadyTasks(completed)
	readyDetached[0].Dependencies[0].Digest = Hash("mutated")
	if plan.ReadyTasks(completed)[0].Dependencies[0].Digest == Hash("mutated") {
		t.Fatal("ReadyTasks returned shared mutable dependency slice")
	}

	// If wal is rejected, wal-repair unblocks while engine stays blocked.
	completed[tWAL.ID()] = TaskRejected
	if got := nonces(plan.ReadyTasks(completed)); len(got) != 2 || got[0] != "query" || got[1] != "wal-repair" {
		t.Fatalf("after wal rejected ready = %v, want [query wal-repair]", got)
	}

	// If wal and query are both accepted, engine unblocks and wal-repair does not.
	completed[tWAL.ID()] = TaskAccepted
	completed[tQuery.ID()] = TaskAccepted
	if got := nonces(plan.ReadyTasks(completed)); len(got) != 1 || got[0] != "engine" {
		t.Fatalf("after wal+query accepted ready = %v, want [engine]", got)
	}
}

func TestGoalStoreApplyClonesCallerSlices(t *testing.T) {
	planner, goal, first := planFixture(t)
	store, err := OpenGoalStore(filepath.Join(t.TempDir(), "goals"), bytes.Repeat([]byte{41}, 32))
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(goal)
	if err != nil {
		t.Fatal(err)
	}
	taskCopy := first
	taskCopy.Outputs = []string{"artifact-a"}
	wantID := taskCopy.ID()
	rev := PlanRevision{
		GoalID: id, Head: id, Planner: goal.Planners[0].ID(), RequestID: "clone-check",
		Tasks: []TaskSpec{taskCopy},
	}
	sig := Sign(planner, PlanSignatureDomain, rev)
	if _, err := store.Apply(rev, sig); err != nil {
		t.Fatal(err)
	}
	// Mutating caller slices after Apply must not corrupt the cached GoalStore record.
	rev.Tasks[0].Outputs[0] = "corrupted"
	sig[0] ^= 0xff
	got, err := store.Task(id, wantID)
	if err != nil {
		t.Fatalf("Task after caller slice mutation failed: %v", err)
	}
	if len(got.Outputs) != 1 || got.Outputs[0] != "artifact-a" {
		t.Fatalf("cached Task outputs mutated via caller alias: %v", got.Outputs)
	}
}

func TestGoalStoreLoadRejectsDivergentHead(t *testing.T) {
	planner, goal, first := planFixture(t)
	store, err := OpenGoalStore(filepath.Join(t.TempDir(), "goals"), bytes.Repeat([]byte{43}, 32))
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(goal)
	if err != nil {
		t.Fatal(err)
	}
	rev := PlanRevision{GoalID: id, Head: id, Planner: goal.Planners[0].ID(), RequestID: "r1", Tasks: []TaskSpec{first}}
	if _, err := store.Apply(rev, Sign(planner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}

	// Corrupt the stored record's Plan.Head so it diverges from Revisions[0].Head().
	if err := store.store.withLocked(id, func(tx checkpointTx) error {
		record, err := store.loadWith(tx, id)
		if err != nil {
			return err
		}
		record.Plan.Head = Hash("divergent-head")
		return store.store.writeWith(tx, id, record)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.View(id); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("View with divergent Plan.Head got %v, want ErrCorruptStore", err)
	}
}

func TestGoalPlanReadyTasksWithGates(t *testing.T) {
	t.Parallel()
	_, _, goals, attempts, coord, accords := gateTestStores(t)
	pf := newProtocolFixture(t)
	owner := protocolPublic(pf.owner)

	goalID, err := goals.Create(GoalSpec{
		Nonce:                "ready-tasks-with-gates",
		Purpose:              "Schedule tasks across both TaskDependencies and AccordGate outcomes",
		ConstraintsHash:      Hash("constraints"),
		CompletionPolicyHash: Hash("completion"),
		Planners:             []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}

	fx := newAccordFixture(t)
	fx.spec.Evidence = nil
	fx.spec.Roles[0].Permissions = []AccordPermission{AccordPermitVote, AccordPermitResolve}
	fx.spec.Rules.Veto.RequireEvidence = false
	for i := range fx.spec.Options {
		fx.spec.Options[i].Guard = OptionGuard{}
	}
	accordID := fx.spec.ID()
	var canaryCommitment string
	for _, o := range fx.spec.Options {
		if o.ID == "canary-rollout" {
			canaryCommitment = o.Binding.Commitment()
		}
	}
	if canaryCommitment == "" {
		t.Fatal("missing canary-rollout commitment")
	}

	releaseGate := AccordGate{
		ID:             "release-gate",
		GoalID:         goalID,
		AccordID:       accordID,
		Purpose:        "Select rollout disposition",
		AllowedOptions: []string{"canary-rollout", "hold-release"},
	}
	auditGate := AccordGate{
		ID:       "audit-gate",
		GoalID:   goalID,
		AccordID: Hash("audit-accord"),
		Purpose:  "Secondary compliance sign-off",
	}

	tPrep := makeBranchTask(goalID, "prep", pf, owner, nil)
	prepDep := []TaskDependency{{
		Input:      "prep-out",
		TaskID:     tPrep.ID(),
		ProtocolID: Hash("prep-proto"),
		Head:       Hash("prep-head"),
		Slot:       "answer",
		Digest:     Hash("prep-digest"),
		Outcome:    TaskAccepted,
	}}

	tCanary := makeBranchTask(goalID, "deploy-canary", pf, owner, prepDep, TaskGateDependency{
		GateID:             "release-gate",
		RequiredPhase:      AccordPhaseDecided,
		OptionID:           "canary-rollout",
		ExpectedCommitment: canaryCommitment,
	})
	tCanaryWrongCommit := makeBranchTask(goalID, "deploy-canary-wrong-commit", pf, owner, prepDep, TaskGateDependency{
		GateID:             "release-gate",
		RequiredPhase:      AccordPhaseDecided,
		OptionID:           "canary-rollout",
		ExpectedCommitment: Hash("wrong-commitment"),
	})
	tHold := makeBranchTask(goalID, "hold-branch", pf, owner, prepDep, TaskGateDependency{
		GateID:        "release-gate",
		RequiredPhase: AccordPhaseDecided,
		OptionID:      "hold-release",
	})
	tDeadlockVeto := makeBranchTask(goalID, "deadlock-veto-remediate", pf, owner, prepDep, TaskGateDependency{
		GateID:                 "release-gate",
		RequiredPhase:          AccordPhaseDeadlocked,
		ExpectedDeadlockReason: DeadlockAllVetoed,
	})
	tExpired := makeBranchTask(goalID, "expired-fallback", pf, owner, prepDep, TaskGateDependency{
		GateID:        "release-gate",
		RequiredPhase: AccordPhaseExpired,
	})

	rev1 := PlanRevision{
		GoalID:    goalID,
		Head:      goalID,
		Planner:   owner.ID(),
		RequestID: "rev-1",
		Gates:     []AccordGate{releaseGate},
		Tasks:     []TaskSpec{tPrep, tCanary, tCanaryWrongCommit, tHold, tDeadlockVeto, tExpired},
	}
	head1, err := goals.Apply(rev1, Sign(pf.owner, PlanSignatureDomain, rev1))
	if err != nil {
		t.Fatal(err)
	}

	// Revision 2 adds a second gate and a dual-gated task requiring BOTH release-gate and audit-gate.
	tDualGate := makeBranchTask(
		goalID,
		"dual-gated-promote",
		pf,
		owner,
		prepDep,
		TaskGateDependency{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout"},
		TaskGateDependency{GateID: "audit-gate", RequiredPhase: AccordPhaseDecided, OptionID: "approved"},
	)
	rev2 := PlanRevision{
		GoalID:    goalID,
		Head:      head1,
		Planner:   owner.ID(),
		RequestID: "rev-2",
		Gates:     []AccordGate{auditGate},
		Tasks:     []TaskSpec{tDualGate},
	}
	if _, err := goals.Apply(rev2, Sign(pf.owner, PlanSignatureDomain, rev2)); err != nil {
		t.Fatal(err)
	}

	plan, err := goals.View(goalID)
	if err != nil {
		t.Fatal(err)
	}
	nonces := func(ts []TaskSpec) []string {
		out := make([]string, len(ts))
		for i, x := range ts {
			out[i] = x.Nonce
		}
		return out
	}

	// 1. Initially, only gate-free prep is ready.
	completed := map[string]TaskOutcome{}
	if got := nonces(plan.ReadyTasksWithGates(completed, nil)); !slices.Equal(got, []string{"prep"}) {
		t.Fatalf("initial ReadyTasksWithGates = %v, want [prep]", got)
	}

	// 2. Completing prep unblocks task dependencies, so ReadyTasks returns all 6 downstream tasks,
	// whereas ReadyTasksWithGates still blocks all 6 because release-gate and audit-gate are unresolved.
	prepSpec, prepReq, prepSig := makeClaimForTask(t, pf, goalID, tPrep, "claim-prep", 1, 50)
	prepLease, err := coord.Claim(prepReq, prepSig, prepSpec, 1)
	if err != nil {
		t.Fatal(err)
	}
	prepRes, prepHead, prepDigest := completeTaskAttempt(t, pf, attempts, coord, prepLease, prepSpec, "prep-artifact", 5)
	completed[tPrep.ID()] = prepRes.Outcome
	if got := plan.ReadyTasksWithGates(completed, nil); len(got) != 0 {
		t.Fatalf("expected 0 ready tasks while gates unresolved, got %v", nonces(got))
	}

	// 3. Real CoordinationStore.RecordAccord resolution for release-gate -> canary-rollout.
	// Also add a third revision task pinned to the real prep handoff so Claim succeeds end-to-end.
	tCanaryLive := makeBranchTask(goalID, "deploy-canary-live", pf, owner, []TaskDependency{{
		Input:      "prep-live",
		TaskID:     tPrep.ID(),
		ProtocolID: prepLease.ProtocolID,
		Head:       prepHead,
		Slot:       "answer",
		Digest:     prepDigest,
		Outcome:    TaskAccepted,
	}}, TaskGateDependency{
		GateID:             "release-gate",
		RequiredPhase:      AccordPhaseDecided,
		OptionID:           "canary-rollout",
		ExpectedCommitment: canaryCommitment,
	})
	rev3 := PlanRevision{
		GoalID:    goalID,
		Head:      plan.Head,
		Planner:   owner.ID(),
		RequestID: "rev-3",
		Tasks:     []TaskSpec{tCanaryLive},
	}
	if _, err := goals.Apply(rev3, Sign(pf.owner, PlanSignatureDomain, rev3)); err != nil {
		t.Fatal(err)
	}
	plan, err = goals.View(goalID)
	if err != nil {
		t.Fatal(err)
	}

	accordHead, accordBundle := driveAccordInStore(t, accords, fx, "canary-rollout", nil, accordActor{})
	recordedGate, err := coord.RecordAccord(goalID, "release-gate", accordBundle, accordHead)
	if err != nil {
		t.Fatalf("RecordAccord: %v", err)
	}
	gates := map[string]GateResolution{"release-gate": recordedGate}
	readyDecided := plan.ReadyTasksWithGates(completed, gates)
	if got := nonces(readyDecided); !slices.Equal(got, []string{"deploy-canary", "deploy-canary-live"}) {
		t.Fatalf("after canary-rollout decided, ReadyTasksWithGates = %v, want [deploy-canary deploy-canary-live]", got)
	}

	// Verify the unblocked live task can immediately be claimed in CoordinationStore without ErrTaskDependency.
	canarySpec, canaryReq, canarySig := makeClaimForTask(t, pf, goalID, tCanaryLive, "claim-canary-live", 1, 50)
	if _, err := coord.Claim(canaryReq, canarySig, canarySpec, 6); err != nil {
		t.Fatalf("Claim on ReadyTasksWithGates task failed: %v", err)
	}

	// Verify returned slices (including GateDependencies) are detached from GoalPlan.
	readyDecided[0].GateDependencies[0].OptionID = "mutated-option"
	if plan.ReadyTasksWithGates(completed, gates)[0].GateDependencies[0].OptionID != "canary-rollout" {
		t.Fatal("ReadyTasksWithGates returned shared mutable GateDependencies slice")
	}

	// 4. Resolving audit-gate unlocks dual-gated-promote as well.
	gates["audit-gate"] = GateResolution{
		GoalID:          goalID,
		GateID:          "audit-gate",
		AccordID:        auditGate.AccordID,
		Phase:           AccordPhaseDecided,
		WinningOptionID: "approved",
	}
	if got := nonces(plan.ReadyTasksWithGates(completed, gates)); !slices.Equal(got, []string{"deploy-canary", "dual-gated-promote", "deploy-canary-live"}) {
		t.Fatalf("after both gates decided, got %v", got)
	}

	// 5. Deadlocked and Expired gate outcomes unlock only their matching branches.
	deadlockGates := map[string]GateResolution{
		"release-gate": {
			GoalID:         goalID,
			GateID:         "release-gate",
			AccordID:       accordID,
			Phase:          AccordPhaseDeadlocked,
			DeadlockReason: DeadlockAllVetoed,
		},
	}
	if got := nonces(plan.ReadyTasksWithGates(completed, deadlockGates)); !slices.Equal(got, []string{"deadlock-veto-remediate"}) {
		t.Fatalf("deadlocked (all_vetoed) got %v, want [deadlock-veto-remediate]", got)
	}
	wrongDeadlock := map[string]GateResolution{
		"release-gate": {
			GoalID:         goalID,
			GateID:         "release-gate",
			AccordID:       accordID,
			Phase:          AccordPhaseDeadlocked,
			DeadlockReason: DeadlockNoQuorum,
		},
	}
	if got := plan.ReadyTasksWithGates(completed, wrongDeadlock); len(got) != 0 {
		t.Fatalf("mismatched DeadlockReason unlocked tasks: %v", nonces(got))
	}

	expiredGates := map[string]GateResolution{
		"release-gate": {
			GoalID:   goalID,
			GateID:   "release-gate",
			AccordID: accordID,
			Phase:    AccordPhaseExpired,
		},
	}
	if got := nonces(plan.ReadyTasksWithGates(completed, expiredGates)); !slices.Equal(got, []string{"expired-fallback"}) {
		t.Fatalf("expired gate got %v, want [expired-fallback]", got)
	}

	// 6. Fail-closed checks: wrong GoalID, wrong GateID, wrong AccordID, non-terminal Open phase,
	// winning option outside gate.AllowedOptions, or forward/undeclared gate in a hand-built GoalPlan.
	badResolutions := []struct {
		name string
		res  GateResolution
	}{
		{"wrong_goal_id", GateResolution{GoalID: Hash("other-goal"), GateID: "release-gate", AccordID: accordID, Phase: AccordPhaseDecided, WinningOptionID: "canary-rollout", WinningCommitment: canaryCommitment}},
		{"wrong_gate_id", GateResolution{GoalID: goalID, GateID: "audit-gate", AccordID: accordID, Phase: AccordPhaseDecided, WinningOptionID: "canary-rollout", WinningCommitment: canaryCommitment}},
		{"wrong_accord_id", GateResolution{GoalID: goalID, GateID: "release-gate", AccordID: Hash("other-accord"), Phase: AccordPhaseDecided, WinningOptionID: "canary-rollout", WinningCommitment: canaryCommitment}},
		{"open_phase", GateResolution{GoalID: goalID, GateID: "release-gate", AccordID: accordID, Phase: AccordPhaseOpen}},
		{"disallowed_option", GateResolution{GoalID: goalID, GateID: "release-gate", AccordID: accordID, Phase: AccordPhaseDecided, WinningOptionID: "full-rollout"}},
		{"contradictory_deadlock_fields", GateResolution{GoalID: goalID, GateID: "release-gate", AccordID: accordID, Phase: AccordPhaseDeadlocked, WinningOptionID: "canary-rollout", DeadlockReason: DeadlockAllVetoed}},
	}
	for _, tc := range badResolutions {
		if got := plan.ReadyTasksWithGates(completed, map[string]GateResolution{"release-gate": tc.res}); len(got) != 0 {
			t.Fatalf("%s unexpectedly unlocked tasks: %v", tc.name, nonces(got))
		}
	}

	// Forward gate reference in an unvalidated in-memory GoalPlan must fail closed.
	forwardPlan := GoalPlan{
		Spec: plan.Spec,
		Head: plan.Head,
		Revisions: []SignedPlanRevision{
			{Revision: PlanRevision{
				GoalID: goalID,
				Tasks: []TaskSpec{makeBranchTask(goalID, "forward-task", pf, owner, nil, TaskGateDependency{
					GateID: "late-gate", RequiredPhase: AccordPhaseExpired,
				})},
			}},
			{Revision: PlanRevision{
				GoalID: goalID,
				Gates: []AccordGate{{
					ID: "late-gate", GoalID: goalID, AccordID: accordID, Purpose: "Added after task",
				}},
			}},
		},
	}
	if got := forwardPlan.ReadyTasksWithGates(nil, map[string]GateResolution{"late-gate": {Phase: AccordPhaseExpired}}); len(got) != 0 {
		t.Fatalf("forward gate reference unlocked task: %v", nonces(got))
	}
}

func TestGoalPlanScaleCaps2048Tasks(t *testing.T) {
	t.Parallel()
	const numTasks = 2048
	if maxPlanTasks != numTasks {
		t.Fatalf("maxPlanTasks = %d, want %d", maxPlanTasks, numTasks)
	}
	if maxPlanRevision > maxCheckpoint {
		t.Fatalf("maxPlanRevision (%d) must remain <= maxCheckpoint (%d)", maxPlanRevision, maxCheckpoint)
	}

	planner, goal, base := planFixture(t)
	dir := filepath.Join(t.TempDir(), "goals-2048")
	key := bytes.Repeat([]byte{0x62}, 32)
	store, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	goalID, err := store.Create(goal)
	if err != nil {
		t.Fatal(err)
	}

	tasks := make([]TaskSpec, numTasks)
	// Task 0 is the root; tasks 1..2047 fan out with planned dependency on task 0.
	root := base
	root.GoalID = goalID
	root.Nonce = "task-0000"
	root.Purpose = "root-0"
	root.Outputs = []string{"out"}
	root.FailureOutputs = []string{"err"}
	tasks[0] = root
	rootID := root.ID()

	for i := 1; i < numTasks; i++ {
		ts := base
		ts.GoalID = goalID
		ts.Nonce = fmt.Sprintf("task-%04d", i)
		ts.Purpose = fmt.Sprintf("work-%d", i)
		ts.Outputs = []string{"out"}
		ts.FailureOutputs = []string{"err"}
		ts.PlannedDependencies = []PlannedDependency{{
			Input: "root", TaskID: rootID, Slot: "out", Outcome: TaskAccepted,
		}}
		tasks[i] = ts
	}

	// 2049 tasks in a single revision must be rejected with ErrPlan.
	extra := base
	extra.GoalID = goalID
	extra.Nonce = "task-2048"
	extra.Purpose = "overflow"
	extra.Outputs = []string{"out"}
	overRev := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: goal.Planners[0].ID(), RequestID: "rev-2049",
		Tasks: append(slices.Clone(tasks), extra),
	}
	if _, err := store.Apply(overRev, Sign(planner, PlanSignatureDomain, overRev)); !errors.Is(err, ErrPlan) {
		t.Fatalf("2049 tasks got %v, want ErrPlan", err)
	}

	// 2048 tasks in a single revision must succeed, persist, verify offline, and schedule cleanly under -race.
	rev := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: goal.Planners[0].ID(), RequestID: "rev-2048",
		Tasks: tasks,
	}
	head, err := store.Apply(rev, Sign(planner, PlanSignatureDomain, rev))
	if err != nil {
		t.Fatalf("Apply(2048 tasks): %v", err)
	}

	reopened, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := reopened.View(goalID)
	if err != nil {
		t.Fatalf("View(2048 tasks): %v", err)
	}
	if err := VerifyGoalPlan(plan, goalID, head); err != nil {
		t.Fatalf("VerifyGoalPlan(2048 tasks): %v", err)
	}

	initialReady := plan.ReadyTasks(nil)
	if len(initialReady) != 1 || initialReady[0].ID() != rootID {
		t.Fatalf("initial ReadyTasks = %d, want 1 root", len(initialReady))
	}
	fanoutReady := plan.ReadyTasks(map[string]TaskOutcome{rootID: TaskAccepted})
	if len(fanoutReady) != numTasks-1 {
		t.Fatalf("fanout ReadyTasks = %d, want %d", len(fanoutReady), numTasks-1)
	}

	// Concurrent Task lookups across the 2048-task plan under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := worker; j < numTasks; j += 64 {
				got, err := reopened.Task(goalID, tasks[j].ID())
				if err != nil || got.Nonce != tasks[j].Nonce {
					t.Errorf("Task(%d): got=%q err=%v", j, got.Nonce, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
