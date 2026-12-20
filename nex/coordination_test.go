package nex

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type coordV3HandoffFixture struct {
	world     v3TestProtoWorld
	goals     *GoalStore
	attempts  *ProtocolV3Store
	store     *CoordinationStore
	task      TaskSpec
	spec      ProtocolSpecV3
	request   ClaimRequest
	claimSig  []byte
	lease     TaskLease
	head      string
	closeoutH uint64
}

func newCoordV3HandoffFixture(t *testing.T, reject bool) coordV3HandoffFixture {
	t.Helper()
	w := newV3TestProtoWorld(t)
	dir := t.TempDir()
	key := bytes.Repeat([]byte{41}, 32)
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
	goalID, err := goals.Create(GoalSpec{
		Nonce: "coord-handoff-goal", Purpose: "Coordinate V3 task handoff",
		ConstraintsHash: Hash("constraints"), CompletionPolicyHash: Hash("policy"),
		Planners: []Public{w.ownerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	task := TaskSpec{
		GoalID: goalID, Nonce: "coord-task", Purpose: "Execute task", Scope: "coord/v3",
		SpecificationHash: Hash("spec"), AcceptanceHash: Hash("accept"), FailurePolicyHash: Hash("fail"),
		Authority: w.ownerPub, Outputs: []string{"answer"}, FailureOutputs: []string{"failure"},
	}
	rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: w.ownerPub.ID(), RequestID: "plan", Tasks: []TaskSpec{task}}
	if _, err := goals.Apply(rev, Sign(w.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}
	spec := makeV3ProtocolSpec(Hash("coord-attempt-1"), task.Purpose, w.ownerPub, w.workerPub, w.witnessPub)
	req := ClaimRequest{
		GoalID: goalID, TaskID: task.ID(), ProtocolID: spec.ProtocolID,
		WorkerID: w.workerPub.ID(), RequestID: "claim-1",
		ExpectedGeneration: 0, LeaseUntilHeight: 41,
	}
	sig := Sign(w.owner, ClaimSignatureDomain, req)
	lease, err := tasks.Claim(req, sig, spec, 1)
	if err != nil {
		t.Fatal(err)
	}
	outcome := TaskAccepted
	if reject {
		outcome = TaskRejected
	}
	const closeoutH uint64 = 10
	_, head := finalizeV3ProtocolInStore(t, attempts, spec, w, v3FinalizeOpts{
		GoalID:            goalID,
		TaskID:            task.ID(),
		Generation:        1,
		FinalizedAtHeight: closeoutH,
		Outcome:           outcome,
	})
	return coordV3HandoffFixture{
		world:     w,
		goals:     goals,
		attempts:  attempts,
		store:     tasks,
		task:      task,
		spec:      spec,
		request:   req,
		claimSig:  sig,
		lease:     lease,
		head:      head,
		closeoutH: closeoutH,
	}
}

func TestCoordinationClaimCASAndRecovery(t *testing.T) {
	f := newV3TestProtoWorld(t)
	dir := t.TempDir()
	key := bytes.Repeat([]byte{21}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	tasksDir := filepath.Join(dir, "tasks")
	tasks, err := OpenCoordinationStore(tasksDir, key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}
	owner := f.ownerPub
	goal := GoalSpec{Nonce: "claim-race", Purpose: "Coordinate work", ConstraintsHash: Hash("constraints"),
		CompletionPolicyHash: Hash("policy"), Planners: []Public{owner}}
	goalID, err := goals.Create(goal)
	if err != nil {
		t.Fatal(err)
	}
	task := TaskSpec{GoalID: goalID, Nonce: "task", Purpose: "Claim race task", Scope: "coord/claim-race",
		SpecificationHash: Hash("spec"), AcceptanceHash: Hash("accept"),
		FailurePolicyHash: Hash("fail"), Authority: owner,
		Outputs: []string{"answer"}, FailureOutputs: []string{"failure"}}
	rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "plan", Tasks: []TaskSpec{task}}
	if _, err := goals.Apply(rev, Sign(f.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}

	type candidate struct {
		spec ProtocolSpecV3
		req  ClaimRequest
		sig  []byte
	}
	makeCandidate := func(name string, generation, leaseUntil uint64) candidate {
		t.Helper()
		spec := makeV3ProtocolSpec(Hash("cand-"+name), task.Purpose, f.ownerPub, f.workerPub, f.witnessPub)
		req := ClaimRequest{GoalID: goalID, TaskID: task.ID(), ProtocolID: spec.ProtocolID,
			WorkerID: f.workerPub.ID(), RequestID: name,
			ExpectedGeneration: generation - 1, LeaseUntilHeight: leaseUntil}
		return candidate{spec, req, Sign(f.owner, ClaimSignatureDomain, req)}
	}
	a, b := makeCandidate("a", 1, 41), makeCandidate("b", 1, 42)
	if _, err := tasks.Claim(a.req, Sign(f.worker, ClaimSignatureDomain, a.req), a.spec, 1); err == nil {
		t.Fatal("worker issued a lease without the task authority")
	}

	fault := errors.New("injected pre-rename failure")
	tasks.store.commitHook = func(stage string) error {
		if stage == "before-rename" {
			return fault
		}
		return nil
	}
	if lease, err := tasks.Claim(a.req, a.sig, a.spec, 1); !errors.Is(err, fault) || lease != (TaskLease{}) {
		t.Fatalf("lease=%+v err=%v", lease, err)
	}
	if _, err := tasks.Finalize(TaskLease{GoalID: goalID, TaskID: task.ID(), ProtocolID: a.req.ProtocolID}, a.req.ProtocolID, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("orphan attempt authorized a result: %v", err)
	}
	tasks.store.commitHook = nil

	other, err := OpenCoordinationStore(tasksDir, key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		candidate candidate
		lease     TaskLease
		err       error
	}
	results := make(chan outcome, 2)
	claim := func(s *CoordinationStore, c candidate) {
		lease, err := s.Claim(c.req, c.sig, c.spec, 1)
		results <- outcome{c, lease, err}
	}
	go claim(tasks, a)
	go claim(other, b)
	first, second := <-results, <-results
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil || !errors.Is(second.err, ErrTaskStale) || first.lease.Generation != 1 {
		t.Fatalf("first=%+v second=%+v", first.err, second.err)
	}
	winner := first.candidate
	if got, err := other.Claim(winner.req, winner.sig, winner.spec, 2); err != nil || !TaskLeasesEqual(got, first.lease) {
		t.Fatalf("exact claim retry: %+v %v", got, err)
	}
	if lease, err := other.Claim(winner.req, winner.sig, winner.spec, first.lease.LeaseUntilHeight); !errors.Is(err, ErrTaskStale) || lease != (TaskLease{}) {
		t.Fatalf("expired claim retry: %+v %v", lease, err)
	}
}

func TestStatusAtReclaimableBeforeLeaseExpiryAndDiscoverGoal(t *testing.T) {
	f := newCoordV3HandoffFixture(t, true)
	closeoutHeight := f.closeoutH
	if closeoutHeight >= f.lease.LeaseUntilHeight {
		t.Fatalf("fixture closeout height %d not before lease %d", closeoutHeight, f.lease.LeaseUntilHeight)
	}
	if _, err := f.store.Finalize(f.lease, f.head, closeoutHeight); err != nil {
		t.Fatal(err)
	}
	status, err := f.store.StatusAt(f.request.GoalID, f.request.TaskID, closeoutHeight)
	if err != nil {
		t.Fatal(err)
	}
	if status != "reclaimable" {
		t.Fatalf("StatusAt=%q want reclaimable before lease expiry", status)
	}

	beforeFirst := f.store.Stats()
	first, lockReads, err := f.store.DiscoverGoal(f.request.GoalID, closeoutHeight)
	afterFirst := f.store.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if lockReads != 0 {
		t.Fatalf("first DiscoverGoal after Finalize+StatusAt lockReads=%d want 0", lockReads)
	}
	if afterFirst.CacheHits <= beforeFirst.CacheHits || afterFirst.ReplayValidationOps != beforeFirst.ReplayValidationOps {
		t.Fatalf("expected warm DiscoverGoal hit after Finalize+StatusAt: before=%+v after=%+v", beforeFirst, afterFirst)
	}
	if len(first) != 1 || first[0].Status != "reclaimable" || first[0].TaskID != f.request.TaskID {
		t.Fatalf("first discovery=%+v", first)
	}

	second, lockReads, err := f.store.DiscoverGoal(f.request.GoalID, closeoutHeight)
	if err != nil {
		t.Fatal(err)
	}
	if lockReads != 0 {
		t.Fatalf("cached DiscoverGoal lockReads=%d want 0", lockReads)
	}
	if len(second) != 1 || second[0].Status != "reclaimable" {
		t.Fatalf("second discovery=%+v", second)
	}

	other, err := OpenCoordinationStore(f.store.store.dir, bytes.Repeat([]byte{41}, 32), f.store.goals, f.store.attempts)
	if err != nil {
		t.Fatal(err)
	}
	spec2 := makeV3ProtocolSpec(Hash("reclaim-g2"), f.task.Purpose, f.world.ownerPub, f.world.workerPub, f.world.witnessPub)
	req := ClaimRequest{
		GoalID: f.request.GoalID, TaskID: f.request.TaskID, ProtocolID: spec2.ProtocolID,
		WorkerID: f.world.workerPub.ID(), RequestID: "reclaim",
		ExpectedGeneration: 1, LeaseUntilHeight: f.lease.LeaseUntilHeight,
	}
	sig := Sign(f.world.owner, ClaimSignatureDomain, req)
	if _, err := other.Claim(req, sig, spec2, 2); err != nil {
		t.Fatal(err)
	}

	third, lockReads, err := f.store.DiscoverGoal(f.request.GoalID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if lockReads == 0 {
		t.Fatal("DiscoverGoal after foreign mutation expected lockReads > 0")
	}
	if len(third) != 1 || third[0].Status != "active" || third[0].Generation != 2 {
		t.Fatalf("after reclaim discovery=%+v", third)
	}
}

func TestDiscoverGoalAuthenticatesCiphertextOnInPlaceTamper(t *testing.T) {
	f := newCoordV3HandoffFixture(t, true)
	closeoutHeight := f.closeoutH
	if _, err := f.store.Finalize(f.lease, f.head, closeoutHeight); err != nil {
		t.Fatal(err)
	}

	stats0 := f.store.Stats()
	first, misses1, err := f.store.DiscoverGoal(f.request.GoalID, closeoutHeight)
	if err != nil {
		t.Fatal(err)
	}
	if misses1 != 0 || len(first) != 1 || first[0].Status != "reclaimable" {
		t.Fatalf("first warm discovery misses=%d res=%+v", misses1, first)
	}
	stats1 := f.store.Stats()
	if stats1.AuthDecryptOps <= stats0.AuthDecryptOps || stats1.CacheHits <= stats0.CacheHits {
		t.Fatalf("expected post-Finalize DiscoverGoal to authenticate ciphertext and hit warm cache: before=%+v after=%+v", stats0, stats1)
	}
	if stats1.ReplayValidationOps != stats0.ReplayValidationOps {
		t.Fatalf("expected post-Finalize DiscoverGoal to skip checkpoint replay/validation: before=%+v after=%+v", stats0, stats1)
	}

	second, misses2, err := f.store.DiscoverGoal(f.request.GoalID, closeoutHeight)
	if err != nil {
		t.Fatal(err)
	}
	if misses2 != 0 || len(second) != 1 || second[0].Status != "reclaimable" {
		t.Fatalf("second warm discovery misses=%d res=%+v", misses2, second)
	}
	stats2 := f.store.Stats()
	if stats2.AuthDecryptOps <= stats1.AuthDecryptOps || stats2.CacheHits <= stats1.CacheHits {
		t.Fatalf("expected warm DiscoverGoal to authenticate ciphertext and hit cache: before=%+v after=%+v", stats1, stats2)
	}
	if stats2.ReplayValidationOps != stats1.ReplayValidationOps {
		t.Fatalf("expected warm DiscoverGoal to skip checkpoint replay/validation: before=%+v after=%+v", stats1, stats2)
	}

	cpPath := f.store.store.path(f.request.TaskID)
	origInfo, err := os.Lstat(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(origBytes)
	tampered[len(tampered)-1] ^= 0xff

	fh, err := os.OpenFile(cpPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.WriteAt(tampered, 0); err != nil {
		fh.Close()
		t.Fatal(err)
	}
	if err := fh.Sync(); err != nil {
		fh.Close()
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(cpPath, origInfo.ModTime(), origInfo.ModTime()); err != nil {
		t.Fatal(err)
	}

	afterTamperInfo, err := os.Lstat(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(origInfo, afterTamperInfo) || afterTamperInfo.Size() != origInfo.Size() || !afterTamperInfo.ModTime().Equal(origInfo.ModTime()) {
		t.Fatalf("in-place tamper setup did not preserve inode/size/mtime")
	}

	if _, _, err := f.store.DiscoverGoal(f.request.GoalID, closeoutHeight); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("DiscoverGoal after in-place ciphertext tamper returned err=%v, want ErrCorruptStore", err)
	}

	fhRestore, err := os.OpenFile(cpPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fhRestore.WriteAt(origBytes, 0); err != nil {
		fhRestore.Close()
		t.Fatal(err)
	}
	_ = fhRestore.Sync()
	_ = fhRestore.Close()
	_ = os.Chtimes(cpPath, origInfo.ModTime(), origInfo.ModTime())

	recovered, missesRec, err := f.store.DiscoverGoal(f.request.GoalID, closeoutHeight)
	if err != nil || missesRec != 0 || len(recovered) != 1 || recovered[0].Status != "reclaimable" {
		t.Fatalf("DiscoverGoal after restoring valid ciphertext: err=%v misses=%d res=%+v", err, missesRec, recovered)
	}

	other, err := OpenCoordinationStore(f.store.store.dir, bytes.Repeat([]byte{41}, 32), f.store.goals, f.store.attempts)
	if err != nil {
		t.Fatal(err)
	}
	spec2 := makeV3ProtocolSpec(Hash("legit-cross-handle-update"), f.task.Purpose, f.world.ownerPub, f.world.workerPub, f.world.witnessPub)
	req := ClaimRequest{
		GoalID: f.request.GoalID, TaskID: f.request.TaskID, ProtocolID: spec2.ProtocolID,
		WorkerID: f.world.workerPub.ID(), RequestID: "legit-cross-handle-update",
		ExpectedGeneration: 1, LeaseUntilHeight: closeoutHeight + 12,
	}
	sig := Sign(f.world.owner, ClaimSignatureDomain, req)
	if _, err := other.Claim(req, sig, spec2, closeoutHeight); err != nil {
		t.Fatal(err)
	}

	updated, missesUpd, err := f.store.DiscoverGoal(f.request.GoalID, closeoutHeight)
	if err != nil {
		t.Fatal(err)
	}
	if missesUpd == 0 || len(updated) != 1 || updated[0].Status != "active" || updated[0].Generation != 2 {
		t.Fatalf("DiscoverGoal after legitimate cross-handle update: misses=%d res=%+v", missesUpd, updated)
	}
}

func TestCoordinationStoreCacheInvalidatedBeforeUncertainWrite(t *testing.T) {
	f := newCoordV3HandoffFixture(t, true)
	closeoutHeight := f.closeoutH

	if _, _, err := f.store.DiscoverGoal(f.request.GoalID, closeoutHeight); err != nil {
		t.Fatal(err)
	}
	f.store.mu.Lock()
	_, warm := f.store.cache.get(f.request.TaskID)
	f.store.mu.Unlock()
	if !warm {
		t.Fatal("expected DiscoverGoal to warm task cache")
	}

	f.store.store.commitHook = func(stage string) error {
		if stage == "after-rename" {
			return errors.New("injected post-rename sync failure")
		}
		return nil
	}
	_, err := f.store.Finalize(f.lease, f.head, closeoutHeight)
	f.store.store.commitHook = nil
	if !errors.Is(err, ErrCommitUncertain) {
		t.Fatalf("expected ErrCommitUncertain, got %v", err)
	}
	f.store.mu.Lock()
	_, stillCached := f.store.cache.get(f.request.TaskID)
	f.store.mu.Unlock()
	if stillCached {
		t.Fatal("stale pre-rename entry remained in CoordinationStore cache after uncertain Finalize write")
	}
}

func TestDiscoverGoalSurfacesCorruptDependency(t *testing.T) {
	planner, goal, first := planFixture(t)
	dir := t.TempDir()
	key := bytes.Repeat([]byte{43}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	goalID, err := goals.Create(goal)
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.Nonce = "downstream"
	second.Purpose = "Consume upstream artifact"
	second.Dependencies = []TaskDependency{{
		Input: "upstream", TaskID: first.ID(), ProtocolID: Hash("proto-upstream"),
		Head: Hash("head-upstream"), Slot: "change", Digest: Hash("digest-upstream"), Outcome: TaskAccepted,
	}}
	rev := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: goal.Planners[0].ID(), RequestID: "r1",
		Tasks: []TaskSpec{first, second},
	}
	if _, err := goals.Apply(rev, Sign(planner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}
	protocols, err := OpenProtocolV3Store(filepath.Join(dir, "protocols"), key)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := OpenCoordinationStore(filepath.Join(dir, "coord"), key, goals, protocols)
	if err != nil {
		t.Fatal(err)
	}
	unclaimed, misses, err := coord.DiscoverGoal(goalID, 1)
	if err != nil {
		t.Fatalf("DiscoverGoal unclaimed: %v", err)
	}
	if misses != 0 || len(unclaimed) != 2 || unclaimed[1].DependenciesReady {
		t.Fatalf("unexpected unclaimed discovery: misses=%d out=%+v", misses, unclaimed)
	}
	if err := os.WriteFile(coord.store.path(first.ID()), []byte("corrupt-ciphertext"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := coord.DiscoverGoal(goalID, 1); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("expected DiscoverGoal to surface ErrCorruptStore on corrupt dependency, got %v", err)
	}
}

func TestLoadAuthenticatedCachedRejectsWrongGoalID(t *testing.T) {
	f := newCoordV3HandoffFixture(t, true)
	if _, err := f.store.Finalize(f.lease, f.head, f.closeoutH); err != nil {
		t.Fatal(err)
	}
	before := f.store.Stats()
	if _, misses, err := f.store.DiscoverGoal(f.request.GoalID, f.closeoutH); err != nil || misses != 0 {
		t.Fatalf("warm DiscoverGoal: misses=%d err=%v", misses, err)
	}
	after := f.store.Stats()
	if after.CacheHits <= before.CacheHits || after.ReplayValidationOps != before.ReplayValidationOps {
		t.Fatalf("expected warm DiscoverGoal hit after Finalize: before=%+v after=%+v", before, after)
	}
	otherGoal := Hash("foreign-goal")
	err := f.store.store.withLocked(f.request.TaskID, func(tx checkpointTx) error {
		_, _, err := f.store.loadAuthenticatedCached(tx, otherGoal, f.request.TaskID)
		return err
	})
	if !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("loadAuthenticatedCached with wrong goalID got %v, want ErrCorruptStore", err)
	}
}

func TestCoordinationDownstreamDependencyEnforcementAndRejection(t *testing.T) {
	f := newV3TestProtoWorld(t)
	dir := t.TempDir()
	key := bytes.Repeat([]byte{47}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}
	owner := f.ownerPub
	workerID := f.workerPub.ID()
	goalID, err := goals.Create(GoalSpec{
		Nonce: "dep-enforcement", Purpose: "Verify rejection handoff and downstream input binding",
		ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}
	upstream := TaskSpec{
		GoalID: goalID, Nonce: "upstream", Purpose: "Upstream task", Scope: "dep/v3",
		SpecificationHash: Hash("spec"), AcceptanceHash: Hash("acc"), FailurePolicyHash: Hash("fail"),
		Authority: owner, Outputs: []string{"answer"}, FailureOutputs: []string{"failure"},
	}
	rev1 := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "plan-1", Tasks: []TaskSpec{upstream},
	}
	planHead, err := goals.Apply(rev1, Sign(f.owner, PlanSignatureDomain, rev1))
	if err != nil {
		t.Fatal(err)
	}

	makeClaimV3 := func(req ClaimRequest, spec ProtocolSpecV3, gen uint64) TaskClaimV3 {
		t.Helper()
		sd, err := spec.Digest()
		if err != nil {
			t.Fatal(err)
		}
		c, err := SignTaskClaimV3(f.owner, TaskClaimV3{
			GoalID: req.GoalID, TaskID: req.TaskID, AuthorityID: owner.ID(),
			WorkerID: req.WorkerID, RequestID: req.RequestID, ProtocolID: req.ProtocolID,
			SpecDigest: sd, ExpectedGeneration: req.ExpectedGeneration, Generation: gen,
			LeaseUntilHeight: req.LeaseUntilHeight, ResolvedDependencies: req.ResolvedDependencies,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Generation 1 of upstream ends in TaskRejected.
	spec1 := makeV3ProtocolSpec(Hash("up-gen-1"), upstream.Purpose, f.ownerPub, f.workerPub, f.witnessPub)
	req1 := ClaimRequest{
		GoalID: goalID, TaskID: upstream.ID(), WorkerID: workerID,
		RequestID: "claim-up-1", ProtocolID: spec1.ProtocolID, ExpectedGeneration: 0, LeaseUntilHeight: 41,
	}
	sig1 := Sign(f.owner, ClaimSignatureDomain, req1)
	lease1, err := coord.Claim(req1, sig1, spec1, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, head1 := finalizeV3ProtocolInStore(t, attempts, spec1, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: upstream.ID(), Generation: 1, FinalizedAtHeight: 10, Outcome: TaskRejected,
	})
	res1, err := coord.Finalize(lease1, head1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if res1.Outcome != TaskRejected || len(res1.Artifacts) != 1 || res1.Artifacts[0].Slot != "failure" {
		t.Fatalf("rejected attempt result = %+v", res1)
	}
	if retry, err := coord.Finalize(lease1, head1, lease1.LeaseUntilHeight+5); err != nil || retry.Head != res1.Head {
		t.Fatalf("post-expiry Finalize retry = (%+v, %v)", retry, err)
	}
	if _, err := coord.Finalize(lease1, Hash("wrong-head"), 10); !errors.Is(err, ErrTaskStale) {
		t.Fatalf("Finalize with wrong head got %v, want ErrTaskStale", err)
	}

	// Generation 2 reclaims upstream before gen-1 lease expiry and gets accepted.
	spec2 := makeV3ProtocolSpec(Hash("up-gen-2"), upstream.Purpose, f.ownerPub, f.workerPub, f.witnessPub)
	req2 := ClaimRequest{
		GoalID: goalID, TaskID: upstream.ID(), WorkerID: workerID,
		RequestID: "claim-up-2", ProtocolID: spec2.ProtocolID, ExpectedGeneration: 1, LeaseUntilHeight: 41,
	}
	sig2 := Sign(f.owner, ClaimSignatureDomain, req2)
	lease2, err := coord.Claim(req2, sig2, spec2, 10)
	if err != nil {
		t.Fatal(err)
	}
	upAnswer := testArtifactRef("upstream verified answer")
	_, head2 := finalizeV3ProtocolInStore(t, attempts, spec2, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: upstream.ID(), Generation: 2, FinalizedAtHeight: 15, Outcome: TaskAccepted,
		Outputs: []NamedArtifact{{Name: "answer", Ref: upAnswer}},
	})
	res2, err := coord.Finalize(lease2, head2, 15)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Outcome != TaskAccepted {
		t.Fatalf("gen-2 outcome = %s, want accepted", res2.Outcome)
	}
	// Generation 1's TaskRejected handoff remains exportable and offline-verifiable after gen-2 acceptance.
	rejectedHandoff, err := coord.ExportHandoffV3(makeClaimV3(req1, spec1, 1), head1, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("ExportHandoffV3 for prior rejected gen failed: %v", err)
	}
	verifiedRej, _, err := VerifyTaskHandoffV3(rejectedHandoff, TaskHandoffV3Pins{ExpectedTaskID: upstream.ID(), ExpectedResultHash: Hash(rejectedHandoff.Result)})
	if err != nil || verifiedRej.Outcome != TaskRejected {
		t.Fatalf("VerifyTaskHandoffV3 rejected gen = (%+v, %v)", verifiedRej, err)
	}

	// Add two downstream tasks: one pins the exact accepted upstream output, one pins a mismatched digest.
	downstreamOK := TaskSpec{
		GoalID: goalID, Nonce: "downstream-ok", Purpose: "Downstream ok", Scope: "dep/v3",
		SpecificationHash: Hash("spec"), AcceptanceHash: Hash("acc"), FailurePolicyHash: Hash("fail"),
		Authority: owner, Outputs: []string{"answer"}, FailureOutputs: []string{"failure"},
		Dependencies: []TaskDependency{{
			Input: "up_input", TaskID: upstream.ID(), ProtocolID: req2.ProtocolID,
			Head: res2.Head, Slot: "answer", Digest: upAnswer.Digest, Outcome: TaskAccepted,
		}},
	}
	downstreamBadPin := downstreamOK
	downstreamBadPin.Nonce = "downstream-bad-pin"
	downstreamBadPin.Dependencies = []TaskDependency{{
		Input: "up_input", TaskID: upstream.ID(), ProtocolID: req2.ProtocolID,
		Head: res2.Head, Slot: "answer", Digest: Hash("wrong-digest"), Outcome: TaskAccepted,
	}}
	rev2 := PlanRevision{
		GoalID: goalID, Head: planHead, Planner: owner.ID(), RequestID: "plan-2",
		Tasks: []TaskSpec{downstreamOK, downstreamBadPin},
	}
	if _, err := goals.Apply(rev2, Sign(f.owner, PlanSignatureDomain, rev2)); err != nil {
		t.Fatal(err)
	}

	discovered, _, err := coord.DiscoverGoal(goalID, 15)
	if err != nil {
		t.Fatal(err)
	}
	if len(discovered) != 3 || !discovered[1].DependenciesReady || discovered[1].DependenciesMismatch {
		t.Fatalf("downstreamOK discovery = %+v", discovered[1])
	}
	if discovered[2].DependenciesReady || !discovered[2].DependenciesMismatch {
		t.Fatalf("downstreamBadPin discovery = %+v", discovered[2])
	}

	badSpec := makeV3ProtocolSpec(Hash("down-bad-gen-1"), downstreamBadPin.Purpose, f.ownerPub, f.workerPub, f.witnessPub)
	badReq := ClaimRequest{
		GoalID: goalID, TaskID: downstreamBadPin.ID(), WorkerID: workerID,
		RequestID: "claim-bad", ProtocolID: badSpec.ProtocolID, ExpectedGeneration: 0, LeaseUntilHeight: 41,
	}
	if _, err := coord.Claim(badReq, Sign(f.owner, ClaimSignatureDomain, badReq), badSpec, 1); !errors.Is(err, ErrTaskDependency) {
		t.Fatalf("Claim with mismatched dependency got %v, want ErrTaskDependency", err)
	}

	// Claim downstreamOK, finalize WITHOUT matching upstream input digest -> Finalize must reject with ErrTaskDependency.
	downSpec := makeV3ProtocolSpec(Hash("down-ok-gen-1"), downstreamOK.Purpose, f.ownerPub, f.workerPub, f.witnessPub)
	downReq := ClaimRequest{
		GoalID: goalID, TaskID: downstreamOK.ID(), WorkerID: workerID,
		RequestID: "claim-down-1", ProtocolID: downSpec.ProtocolID, ExpectedGeneration: 0, LeaseUntilHeight: 41,
	}
	downLease, err := coord.Claim(downReq, Sign(f.owner, ClaimSignatureDomain, downReq), downSpec, 1)
	if err != nil {
		t.Fatal(err)
	}
	downAnswer := testArtifactRef("downstream answer")
	_, downHead1 := finalizeV3ProtocolInStore(t, attempts, downSpec, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: downstreamOK.ID(), Generation: 1, FinalizedAtHeight: 16, Outcome: TaskAccepted,
		Inputs:  []NamedArtifact{{Name: "up_input", Ref: testArtifactRef("wrong input bytes")}},
		Outputs: []NamedArtifact{{Name: "answer", Ref: downAnswer}},
	})
	if _, err := coord.Finalize(downLease, downHead1, 16); !errors.Is(err, ErrTaskDependency) {
		t.Fatalf("Finalize omitting verified dependency input got %v, want ErrTaskDependency", err)
	}

	// Reclaim downstreamOK after gen-1 lease expiry with exact upstream digest -> Finalize and handoff succeed.
	downSpec2 := makeV3ProtocolSpec(Hash("down-ok-gen-2"), downstreamOK.Purpose, f.ownerPub, f.workerPub, f.witnessPub)
	downReq2 := ClaimRequest{
		GoalID: goalID, TaskID: downstreamOK.ID(), WorkerID: workerID,
		RequestID: "claim-down-2", ProtocolID: downSpec2.ProtocolID, ExpectedGeneration: 1, LeaseUntilHeight: 81,
	}
	downSig2 := Sign(f.owner, ClaimSignatureDomain, downReq2)
	downLease2, err := coord.Claim(downReq2, downSig2, downSpec2, downLease.LeaseUntilHeight)
	if err != nil {
		t.Fatal(err)
	}
	_, downHead2 := finalizeV3ProtocolInStore(t, attempts, downSpec2, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: downstreamOK.ID(), Generation: 2, FinalizedAtHeight: 50, Outcome: TaskAccepted,
		Inputs:  []NamedArtifact{{Name: "up_input", Ref: upAnswer}},
		Outputs: []NamedArtifact{{Name: "answer", Ref: downAnswer}},
	})
	downRes2, err := coord.Finalize(downLease2, downHead2, 50)
	if err != nil || downRes2.Outcome != TaskAccepted {
		t.Fatalf("Finalize with matching dependency input = (%+v, %v)", downRes2, err)
	}
	downHandoff, err := coord.ExportHandoffV3(makeClaimV3(downReq2, downSpec2, 2), downHead2, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("ExportHandoffV3 downstream accepted failed: %v", err)
	}
	if got, _, err := VerifyTaskHandoffV3(downHandoff, TaskHandoffV3Pins{ExpectedTaskID: downstreamOK.ID(), ExpectedResultHash: Hash(downHandoff.Result)}); err != nil || got.Outcome != TaskAccepted {
		t.Fatalf("VerifyTaskHandoffV3 downstream = (%+v, %v)", got, err)
	}
}

func TestCoordinationV3RejectedDistinctSlotsHandoffAndAccordAttest(t *testing.T) {
	f := newV3TestProtoWorld(t)
	dir := t.TempDir()
	key := bytes.Repeat([]byte{53}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}

	owner := f.ownerPub
	workerID := f.workerPub.ID()
	goalID, err := goals.Create(GoalSpec{
		Nonce:                "v3-reject-distinct",
		Purpose:              "Verify V3 rejection with distinct output/partial slots and Accord attestation",
		ConstraintsHash:      Hash("constraints"),
		CompletionPolicyHash: Hash("completion-policy"),
		Planners:             []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}

	task := TaskSpec{
		GoalID:            goalID,
		Nonce:             "distinct-slots-task",
		Purpose:           "Distinct slots task",
		Scope:             "coord/v3/distinct",
		SpecificationHash: Hash("spec"),
		AcceptanceHash:    Hash("acc"),
		FailurePolicyHash: Hash("fail"),
		Authority:         owner,
		Outputs:           []string{"output"},
		FailureOutputs:    []string{"partial"},
	}
	rev1 := PlanRevision{GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "plan-1", Tasks: []TaskSpec{task}}
	planHead, err := goals.Apply(rev1, Sign(f.owner, PlanSignatureDomain, rev1))
	if err != nil {
		t.Fatal(err)
	}

	spec := makeV3ProtocolSpec(Hash("attempt-reject-v3"), task.Purpose, f.ownerPub, f.workerPub, f.witnessPub)
	req := ClaimRequest{
		GoalID: goalID, TaskID: task.ID(), WorkerID: workerID,
		RequestID: "claim-1", ProtocolID: spec.ProtocolID, ExpectedGeneration: 0, LeaseUntilHeight: 41,
	}
	claimSig := Sign(f.owner, ClaimSignatureDomain, req)
	lease, err := coord.Claim(req, claimSig, spec, 1)
	if err != nil {
		t.Fatal(err)
	}

	outputRef := testArtifactRef("candidate output bytes rejected by review")
	partialRef := testArtifactRef("diagnostic partial failure artifact")
	_, finalHead := finalizeV3ProtocolInStore(t, attempts, spec, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: task.ID(), Generation: 1, FinalizedAtHeight: 10,
		Outcome:     TaskRejected,
		Dissent:     true,
		Disposition: DispositionRetry,
		Outputs:     []NamedArtifact{{Name: "partial", Ref: partialRef}},
		Artifacts:   []TaskArtifact{{Slot: "partial", Digest: partialRef.Digest}},
	})
	res, err := coord.Finalize(lease, finalHead, 10)
	if err != nil {
		t.Fatalf("Finalize rejected V3 attempt failed: %v", err)
	}
	wantArtifacts := []TaskArtifact{{Slot: "partial", Digest: partialRef.Digest}}
	if res.Outcome != TaskRejected || !reflect.DeepEqual(res.Artifacts, wantArtifacts) {
		t.Fatalf("Finalize result = %+v, want outcome=%s artifacts=%+v", res, TaskRejected, wantArtifacts)
	}

	status, err := coord.StatusAt(goalID, task.ID(), 10)
	if err != nil || status != "reclaimable" {
		t.Fatalf("StatusAt = (%q, %v), want reclaimable", status, err)
	}

	sd, _ := spec.Digest()
	claimV3, err := SignTaskClaimV3(f.owner, TaskClaimV3{
		GoalID: goalID, TaskID: task.ID(), AuthorityID: owner.ID(),
		WorkerID: workerID, RequestID: req.RequestID, ProtocolID: req.ProtocolID,
		SpecDigest: sd, ExpectedGeneration: 0, Generation: 1, LeaseUntilHeight: req.LeaseUntilHeight,
	})
	if err != nil {
		t.Fatal(err)
	}
	handoff, err := coord.ExportHandoffV3(claimV3, finalHead, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("ExportHandoffV3 failed: %v", err)
	}
	wire, err := json.Marshal(handoff)
	if err != nil {
		t.Fatal(err)
	}
	var decoded TaskHandoffV3
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	verified, _, err := VerifyTaskHandoffV3(decoded, TaskHandoffV3Pins{ExpectedTaskID: task.ID(), ExpectedResultHash: Hash(res)})
	if err != nil || !reflect.DeepEqual(verified, res) {
		t.Fatalf("VerifyTaskHandoffV3 = (%+v, %v), want %+v", verified, err, res)
	}

	remediateTask := TaskSpec{
		GoalID: goalID, Nonce: "remediate-from-partial", Purpose: "Inspect partial diagnostic output",
		Scope: task.Scope, SpecificationHash: task.SpecificationHash, AcceptanceHash: task.AcceptanceHash,
		FailurePolicyHash: task.FailurePolicyHash, Authority: owner,
		Outputs: []string{"output"}, FailureOutputs: []string{"partial"},
		Dependencies: []TaskDependency{{
			Input: "rejected_partial", TaskID: task.ID(), ProtocolID: req.ProtocolID,
			Head: res.Head, Slot: "partial", Digest: partialRef.Digest, Outcome: TaskRejected,
		}},
	}
	blockedSuccessTask := TaskSpec{
		GoalID: goalID, Nonce: "requires-accepted-output", Purpose: "Consume accepted output",
		Scope: task.Scope, SpecificationHash: task.SpecificationHash, AcceptanceHash: task.AcceptanceHash,
		FailurePolicyHash: task.FailurePolicyHash, Authority: owner,
		Outputs: []string{"output"}, FailureOutputs: []string{"partial"},
		Dependencies: []TaskDependency{{
			Input: "accepted_output", TaskID: task.ID(), ProtocolID: req.ProtocolID,
			Head: res.Head, Slot: "output", Digest: outputRef.Digest, Outcome: TaskAccepted,
		}},
	}
	rev2 := PlanRevision{GoalID: goalID, Head: planHead, Planner: owner.ID(), RequestID: "plan-2", Tasks: []TaskSpec{remediateTask, blockedSuccessTask}}
	if _, err := goals.Apply(rev2, Sign(f.owner, PlanSignatureDomain, rev2)); err != nil {
		t.Fatal(err)
	}
	discovered, _, err := coord.DiscoverGoal(goalID, 10)
	if err != nil || len(discovered) != 3 {
		t.Fatalf("DiscoverGoal: len=%d err=%v", len(discovered), err)
	}
	if !discovered[1].DependenciesReady || discovered[1].DependenciesMismatch {
		t.Fatalf("remediateTask discovery = %+v, want ready without mismatch", discovered[1])
	}
	if discovered[2].DependenciesReady || !discovered[2].DependenciesMismatch {
		t.Fatalf("blockedSuccessTask discovery = %+v, want not ready with mismatch", discovered[2])
	}

	// Attest the verified V3 TaskRejected handoff into a native V3 PublicAccordV3 and verify guards.
	fx := newV3GateAccordFx(t, "coord-v3-attest", false)
	accSpec := fx.pubSpec
	accSpec.AuthorizedAttesters = []string{fx.resolver.pub.ID()}
	accSpec.Evidence = []EvidenceSlot{{
		ID:                 "rejected-work",
		Kind:               EvidenceTaskHandoffV3,
		GoalID:             goalID,
		TaskID:             task.ID(),
		ExpectedAuthority:  owner.ID(),
		ExpectedResultHash: Hash(res),
		MinGeneration:      1,
		RequiredAttester:   fx.resolver.pub.ID(),
	}}
	accSpec.GenesisOptions = []AccordOption{{
		ID: "remediate-opt", Title: "Remediate rejected attempt", Priority: 1,
		Guard: OptionGuard{AllOf: []EvidencePredicate{
			{EvidenceID: "rejected-work", Op: GuardOutcomeIn, Outcomes: []TaskOutcome{TaskRejected}},
			{EvidenceID: "rejected-work", Op: GuardArtifactSlot, Outcomes: []TaskOutcome{TaskRejected}, Slot: "partial", Digest: partialRef.Digest},
			{EvidenceID: "rejected-work", Op: GuardDispositionIn, Dispositions: []string{DispositionRetry}},
			{EvidenceID: "rejected-work", Op: GuardHasWitnessDissent},
		}},
		Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionRemediate, ActionHash: Hash("remediate-action")},
	}}
	accSpec.MaxOptions = 1
	acc, err := NewPublicAccordV3(accSpec)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := acc.AttestEvidence(fx.resolver.id, AttestPayload{EvidenceID: "rejected-work", HandoffV3: &decoded}, 1)
	if err != nil {
		t.Fatalf("PublicAccordV3.AttestEvidence rejected handoff failed: %v", err)
	}
	if fact.Outcome != TaskRejected || fact.ResolutionOutcome != "reject" || fact.Disposition != DispositionRetry ||
		!reflect.DeepEqual(fact.Artifacts, wantArtifacts) {
		t.Fatalf("unexpected verified evidence fact: %+v", fact)
	}
}

func TestCoordinationV3ExtraTerminalArtifactsMatchHandoffPin(t *testing.T) {
	f := newV3TestProtoWorld(t)
	dir := t.TempDir()
	key := bytes.Repeat([]byte{61}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}

	owner := f.ownerPub
	workerID := f.workerPub.ID()
	goalID, err := goals.Create(GoalSpec{
		Nonce:                "v3-extra-terminal-artifacts",
		Purpose:              "Verify extra terminal artifacts preserve Result digest pin across Finalize, ExportHandoffV3, and VerifyTaskHandoffV3",
		ConstraintsHash:      Hash("constraints"),
		CompletionPolicyHash: Hash("completion-policy"),
		Planners:             []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}

	task := TaskSpec{
		GoalID:            goalID,
		Nonce:             "parent-with-rollups",
		Purpose:           "Parent task with child rollup and remote proof archive slots",
		Scope:             "coord/v3/extra-slots",
		SpecificationHash: Hash("spec"),
		AcceptanceHash:    Hash("acc"),
		FailurePolicyHash: Hash("fail"),
		Authority:         owner,
		Outputs:           []string{"output"},
		FailureOutputs:    []string{"failure"},
	}
	missingSlotTask := task
	missingSlotTask.Nonce = "missing-required-output"
	rev := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "plan-extra",
		Tasks: []TaskSpec{task, missingSlotTask},
	}
	if _, err := goals.Apply(rev, Sign(f.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}

	claimAttempt := func(tsk TaskSpec, nonceSuffix string, gen uint64, reqGen uint64) (ProtocolSpecV3, ClaimRequest, TaskLease, TaskClaimV3) {
		t.Helper()
		spec := makeV3ProtocolSpec(Hash("extra-"+nonceSuffix), tsk.Purpose, f.ownerPub, f.workerPub, f.witnessPub)
		req := ClaimRequest{
			GoalID: goalID, TaskID: tsk.ID(), WorkerID: workerID,
			RequestID: "claim-" + nonceSuffix, ProtocolID: spec.ProtocolID,
			ExpectedGeneration: reqGen, LeaseUntilHeight: 100,
		}
		lease, err := coord.Claim(req, Sign(f.owner, ClaimSignatureDomain, req), spec, 1)
		if err != nil {
			t.Fatalf("Claim(%s): %v", nonceSuffix, err)
		}
		sd, err := spec.Digest()
		if err != nil {
			t.Fatalf("spec.Digest(%s): %v", nonceSuffix, err)
		}
		claimV3, err := SignTaskClaimV3(f.owner, TaskClaimV3{
			GoalID: req.GoalID, TaskID: req.TaskID, AuthorityID: owner.ID(),
			WorkerID: req.WorkerID, RequestID: req.RequestID, ProtocolID: req.ProtocolID,
			SpecDigest: sd, ExpectedGeneration: req.ExpectedGeneration, Generation: gen,
			LeaseUntilHeight: req.LeaseUntilHeight,
		})
		if err != nil {
			t.Fatalf("SignTaskClaimV3(%s): %v", nonceSuffix, err)
		}
		return spec, req, lease, claimV3
	}

	outRef := testArtifactRef("primary output")
	failRef := testArtifactRef("failure summary")
	rollupRef := testArtifactRef("child rollup")
	archiveRef := testArtifactRef("remote proof archive")

	// 1. TaskIncomplete preserves extra slots alongside any partial slots.
	specInc, _, leaseInc, claimInc := claimAttempt(task, "inc-1", 1, 0)
	incArts := []NamedArtifact{
		{Name: "output", Ref: outRef},
		{Name: "child_rollup:c1", Ref: rollupRef},
	}
	_, headInc := finalizeV3ProtocolInStore(t, attempts, specInc, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: task.ID(), Generation: 1, FinalizedAtHeight: 10,
		Outcome:             TaskIncomplete,
		IncompleteArtifacts: incArts,
	})
	resInc, err := coord.Finalize(leaseInc, headInc, 10)
	if err != nil {
		t.Fatalf("Finalize(TaskIncomplete): %v", err)
	}
	handoffInc, err := coord.ExportHandoffV3(claimInc, headInc, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("ExportHandoffV3(TaskIncomplete): %v", err)
	}
	if Hash(resInc) != Hash(handoffInc.Result) {
		t.Fatalf("TaskIncomplete Result hash mismatch: coord=%s handoff=%s", Hash(resInc), Hash(handoffInc.Result))
	}
	if verInc, _, err := VerifyTaskHandoffV3(handoffInc, TaskHandoffV3Pins{ExpectedTaskID: task.ID(), ExpectedResultHash: Hash(resInc)}); err != nil || !reflect.DeepEqual(verInc, resInc) {
		t.Fatalf("VerifyTaskHandoffV3(TaskIncomplete) = (%+v, %v), want %+v", verInc, err, resInc)
	}

	// 2. TaskRejected preserves extra non-FailureOutputs slots alongside required FailureOutputs.
	specRej, _, leaseRej, claimRej := claimAttempt(task, "rej-2", 2, 1)
	rejArtifacts := []TaskArtifact{
		{Slot: "child_rollup:c1", Digest: rollupRef.Digest},
		{Slot: "failure", Digest: failRef.Digest},
		{Slot: "remote_proof_archive:c1", Digest: archiveRef.Digest},
	}
	_, headRej := finalizeV3ProtocolInStore(t, attempts, specRej, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: task.ID(), Generation: 2, FinalizedAtHeight: 20,
		Outcome:   TaskRejected,
		Outputs:   []NamedArtifact{{Name: "failure", Ref: failRef}, {Name: "child_rollup:c1", Ref: rollupRef}, {Name: "remote_proof_archive:c1", Ref: archiveRef}},
		Artifacts: rejArtifacts,
	})
	resRej, err := coord.Finalize(leaseRej, headRej, 20)
	if err != nil {
		t.Fatalf("Finalize(TaskRejected): %v", err)
	}
	handoffRej, err := coord.ExportHandoffV3(claimRej, headRej, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("ExportHandoffV3(TaskRejected): %v", err)
	}
	if Hash(resRej) != Hash(handoffRej.Result) || !reflect.DeepEqual(resRej.Artifacts, rejArtifacts) {
		t.Fatalf("TaskRejected mismatch: res=%+v handoff=%+v", resRej, handoffRej.Result)
	}
	if verRej, _, err := VerifyTaskHandoffV3(handoffRej, TaskHandoffV3Pins{ExpectedTaskID: task.ID(), ExpectedResultHash: Hash(resRej)}); err != nil || !reflect.DeepEqual(verRej, resRej) {
		t.Fatalf("VerifyTaskHandoffV3(TaskRejected) = (%+v, %v), want %+v", verRej, err, resRej)
	}

	// 3. TaskAccepted preserves extra non-Outputs slots alongside required Outputs.
	specAcc, _, leaseAcc, claimAcc := claimAttempt(task, "acc-3", 3, 2)
	accArtifacts := []TaskArtifact{
		{Slot: "child_rollup:c1", Digest: rollupRef.Digest},
		{Slot: "output", Digest: outRef.Digest},
		{Slot: "remote_proof_archive:c1", Digest: archiveRef.Digest},
	}
	_, headAcc := finalizeV3ProtocolInStore(t, attempts, specAcc, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: task.ID(), Generation: 3, FinalizedAtHeight: 30,
		Outcome:   TaskAccepted,
		Outputs:   []NamedArtifact{{Name: "output", Ref: outRef}, {Name: "child_rollup:c1", Ref: rollupRef}, {Name: "remote_proof_archive:c1", Ref: archiveRef}},
		Artifacts: accArtifacts,
	})
	resAcc, err := coord.Finalize(leaseAcc, headAcc, 30)
	if err != nil {
		t.Fatalf("Finalize(TaskAccepted): %v", err)
	}
	handoffAcc, err := coord.ExportHandoffV3(claimAcc, headAcc, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("ExportHandoffV3(TaskAccepted): %v", err)
	}
	if Hash(resAcc) != Hash(handoffAcc.Result) || !reflect.DeepEqual(resAcc.Artifacts, accArtifacts) {
		t.Fatalf("TaskAccepted mismatch: res=%+v handoff=%+v", resAcc, handoffAcc.Result)
	}
	if verAcc, _, err := VerifyTaskHandoffV3(handoffAcc, TaskHandoffV3Pins{ExpectedTaskID: task.ID(), ExpectedResultHash: Hash(resAcc)}); err != nil || !reflect.DeepEqual(verAcc, resAcc) {
		t.Fatalf("VerifyTaskHandoffV3(TaskAccepted) = (%+v, %v), want %+v", verAcc, err, resAcc)
	}

	// 4. Nearest exception: extra slots do not satisfy missing required task.Outputs slot.
	specMiss, _, leaseMiss, _ := claimAttempt(missingSlotTask, "miss-1", 1, 0)
	_, headMiss := finalizeV3ProtocolInStore(t, attempts, specMiss, f, v3FinalizeOpts{
		GoalID: goalID, TaskID: missingSlotTask.ID(), Generation: 1, FinalizedAtHeight: 10,
		Outcome:   TaskAccepted,
		Outputs:   []NamedArtifact{{Name: "child_rollup:c1", Ref: rollupRef}},
		Artifacts: []TaskArtifact{{Slot: "child_rollup:c1", Digest: rollupRef.Digest}},
	})
	if _, err := coord.Finalize(leaseMiss, headMiss, 10); !errors.Is(err, ErrTaskResult) {
		t.Fatalf("Finalize missing required Outputs slot got %v, want ErrTaskResult", err)
	}
}
