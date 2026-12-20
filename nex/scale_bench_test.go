package nex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestStoreWriteWarmCachesAndMultiGoal256(t *testing.T) {
	t.Parallel()
	t.Run("GoalStore256MultiGoalCacheAndFIFOEviction", func(t *testing.T) {
		t.Parallel()
		planner, err := NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := planner.Public()
		if err != nil {
			t.Fatal(err)
		}
		store, err := OpenGoalStore(filepath.Join(t.TempDir(), "goals-256"), bytes.Repeat([]byte{61}, 32))
		if err != nil {
			t.Fatal(err)
		}

		const totalGoals = maxCachedGoals + 8
		goalIDs := make([]string, totalGoals)
		taskIDs := make([]string, totalGoals)
		for i := 0; i < totalGoals; i++ {
			spec := GoalSpec{
				Nonce:                fmt.Sprintf("goal-%03d", i),
				Purpose:              fmt.Sprintf("multi-goal cache test %d", i),
				ConstraintsHash:      Hash(fmt.Sprintf("c-%d", i)),
				CompletionPolicyHash: Hash(fmt.Sprintf("p-%d", i)),
				Planners:             []Public{pub},
			}
			gid, err := store.Create(spec)
			if err != nil {
				t.Fatal(err)
			}
			ts := TaskSpec{
				GoalID: gid, Nonce: "t0", Purpose: "work", Scope: "s/1",
				SpecificationHash: Hash("s"), AcceptanceHash: Hash("a"), FailurePolicyHash: Hash("f"),
				Authority: pub, Outputs: []string{"out"},
			}
			rev := PlanRevision{GoalID: gid, Head: gid, Planner: pub.ID(), RequestID: "r1", Tasks: []TaskSpec{ts}}
			if _, err := store.Apply(rev, Sign(planner, PlanSignatureDomain, rev)); err != nil {
				t.Fatal(err)
			}
			goalIDs[i] = gid
			taskIDs[i] = ts.ID()
		}

		store.mu.Lock()
		cacheLen := len(store.cache.entries)
		store.mu.Unlock()
		if cacheLen > maxCachedGoals {
			t.Fatalf("GoalStore cache grew to %d > maxCachedGoals (%d)", cacheLen, maxCachedGoals)
		}

		before := store.Stats()
		for i := totalGoals - maxCachedGoals; i < totalGoals; i++ {
			plan, err := store.View(goalIDs[i])
			if err != nil || len(plan.Revisions) != 1 {
				t.Fatalf("View(%d): %v", i, err)
			}
			plan.Revisions[0].Revision.Tasks[0].Outputs[0] = "mutated"
			gotTask, err := store.Task(goalIDs[i], taskIDs[i])
			if err != nil || len(gotTask.Outputs) != 1 || gotTask.Outputs[0] != "out" {
				t.Fatalf("Task(%d): %+v %v", i, gotTask, err)
			}
		}
		after := store.Stats()
		if after.CacheMisses != before.CacheMisses {
			t.Fatalf("expected 0 cache misses across 256 warm goals: before=%+v after=%+v", before, after)
		}
		if after.CacheHits-before.CacheHits != int64(maxCachedGoals*2) {
			t.Fatalf("expected %d cache hits, got %d", maxCachedGoals*2, after.CacheHits-before.CacheHits)
		}
	})

	t.Run("AccordV3StoreWriteWarmsCacheAcrossSealedBundleReads", func(t *testing.T) {
		t.Parallel()
		fx := newV3GateAccordFx(t, "accords-warm-sealed", true)
		store, err := OpenAccordV3Store(filepath.Join(t.TempDir(), "accords-warm"), bytes.Repeat([]byte{63}, 32))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = driveV3AccordInStore(t, store, fx, "canary-rollout")
		statsAfterPut := store.Stats()
		for i := 0; i < 4; i++ {
			if _, err := store.View(fx.accordID); err != nil {
				t.Fatal(err)
			}
			if _, err := store.ExportBundle(fx.accordID); err != nil {
				t.Fatal(err)
			}
		}
		finalStats := store.Stats()
		if finalStats.CacheMisses != statsAfterPut.CacheMisses || finalStats.ReplayValidationOps != statsAfterPut.ReplayValidationOps {
			t.Fatalf("expected 0 cache misses / replays after PutVerified on warm AccordV3Store: afterPut=%+v final=%+v", statsAfterPut, finalStats)
		}
		if finalStats.CacheHits-statsAfterPut.CacheHits < 8 {
			t.Fatalf("expected >=8 warm AccordV3Store cache hits across View/ExportBundle, got %+v", finalStats)
		}
	})

	t.Run("ProtocolV3StoreWriteWarmsCache", func(t *testing.T) {
		pf := newV3TestProtoWorld(t)
		store, err := OpenProtocolV3Store(filepath.Join(t.TempDir(), "protos-warm"), bytes.Repeat([]byte{65}, 32))
		if err != nil {
			t.Fatal(err)
		}
		spec := makeV3ProtocolSpec(Hash("protos-warm-1"), "warm cache check", pf.ownerPub, pf.workerPub, pf.witnessPub)
		pid, err := store.Create(spec)
		if err != nil {
			t.Fatal(err)
		}
		afterCreate := store.Stats()
		_, _ = finalizeV3ProtocolInStore(t, store, spec, pf, v3FinalizeOpts{
			GoalID: Hash("warm-goal"), TaskID: Hash("warm-task"), Generation: 1, FinalizedAtHeight: 5, Outcome: TaskAccepted,
		})
		if _, err := store.View(pid); err != nil {
			t.Fatal(err)
		}
		if _, err := store.ExportBundle(pid); err != nil {
			t.Fatal(err)
		}
		afterFinal := store.Stats()
		if afterFinal.CacheMisses != afterCreate.CacheMisses || afterFinal.ReplayValidationOps != afterCreate.ReplayValidationOps {
			t.Fatalf("expected 0 protocol cache misses/replays after Create: before=%+v after=%+v", afterCreate, afterFinal)
		}
	})
}

func TestCoordinationStoreReadyTasksAndWarmCaches(t *testing.T) {
	t.Parallel()
	_, _, goals, attempts, coord, accords := gateTestStores(t)
	pf := newV3TestProtoWorld(t)
	owner := pf.ownerPub

	goalID, err := goals.Create(GoalSpec{
		Nonce:                "coord-ready-tasks",
		Purpose:              "Test CoordinationStore.ReadyTasks across leases and AccordGates",
		ConstraintsHash:      Hash("c"),
		CompletionPolicyHash: Hash("p"),
		Planners:             []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}

	fx := newV3GateAccordFx(t, "coord-ready-gate", false)
	gate := AccordGate{
		ID:             "ship-gate",
		GoalID:         goalID,
		AccordID:       fx.accordID,
		Purpose:        "Approve canary branch",
		AllowedOptions: []string{"canary-rollout", "hold-release"},
	}
	tRoot := makeBranchTask(goalID, "root", pf, owner, nil)
	tCanary := makeBranchTask(goalID, "canary", pf, owner, nil, TaskGateDependency{
		GateID: "ship-gate", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout",
	})
	tHold := makeBranchTask(goalID, "hold", pf, owner, nil, TaskGateDependency{
		GateID: "ship-gate", RequiredPhase: AccordPhaseDecided, OptionID: "hold-release",
	})

	rev := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1",
		Gates: []AccordGate{gate},
		Tasks: []TaskSpec{tRoot, tCanary, tHold},
	}
	if _, err := goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}

	nonces := func(ts []TaskSpec) []string {
		out := make([]string, len(ts))
		for i, x := range ts {
			out[i] = x.Nonce
		}
		return out
	}

	if _, err := coord.ReadyTasks(goalID, 0); !errors.Is(err, ErrTaskStale) {
		t.Fatalf("ReadyTasks(height=0) got %v, want ErrTaskStale", err)
	}
	var nilCoord *CoordinationStore
	if _, err := nilCoord.ReadyTasks(goalID, 1); !errors.Is(err, ErrTaskResult) {
		t.Fatalf("nil ReadyTasks got %v, want ErrTaskResult", err)
	}

	ready, err := coord.ReadyTasks(goalID, 1)
	if err != nil || !slices.Equal(nonces(ready), []string{"root"}) {
		t.Fatalf("initial ReadyTasks = %v, err=%v; want [root]", nonces(ready), err)
	}

	rootSpec, rootReq, rootSig := makeClaimForTask(t, pf, goalID, tRoot, "claim-root", 1, 45)
	rootLease, err := coord.Claim(rootReq, rootSig, rootSpec, 2)
	if err != nil {
		t.Fatal(err)
	}
	readyActive, err := coord.ReadyTasks(goalID, 5)
	if err != nil || len(readyActive) != 0 {
		t.Fatalf("while root active, ReadyTasks = %v, err=%v", nonces(readyActive), err)
	}
	beforeActive2 := coord.Stats()
	if readyActive2, err := coord.ReadyTasks(goalID, 5); err != nil || len(readyActive2) != 0 {
		t.Fatalf("second active ReadyTasks = %v, err=%v", nonces(readyActive2), err)
	}
	if coord.Stats().CacheMisses != beforeActive2.CacheMisses || coord.Stats().CacheHits <= beforeActive2.CacheHits {
		t.Fatalf("expected warm task cache hit on repeated ReadyTasks: before=%+v after=%+v", beforeActive2, coord.Stats())
	}

	readyReclaim, err := coord.ReadyTasks(goalID, 45)
	if err != nil || !slices.Equal(nonces(readyReclaim), []string{"root"}) {
		t.Fatalf("after lease expiry, ReadyTasks = %v, err=%v; want [root]", nonces(readyReclaim), err)
	}

	completeTaskAttempt(t, pf, attempts, coord, rootLease, rootSpec, "root-done", 6)
	readyDone, err := coord.ReadyTasks(goalID, 7)
	if err != nil || len(readyDone) != 0 {
		t.Fatalf("after root accepted and gate unresolved, ReadyTasks = %v, err=%v", nonces(readyDone), err)
	}

	head, bundle := driveV3AccordInStore(t, accords, fx, "canary-rollout")
	if _, err := coord.RecordAccord(goalID, "ship-gate", bundle, head, TrustedSoDContextV3{}); err != nil {
		t.Fatal(err)
	}
	readyAfterGate, err := coord.ReadyTasks(goalID, 11)
	if err != nil || !slices.Equal(nonces(readyAfterGate), []string{"canary"}) {
		t.Fatalf("after gate decided, ReadyTasks = %v, err=%v; want [canary]", nonces(readyAfterGate), err)
	}
	beforeGateReady2 := coord.Stats()
	readyAfterGate2, err := coord.ReadyTasks(goalID, 11)
	if err != nil || !slices.Equal(nonces(readyAfterGate2), []string{"canary"}) {
		t.Fatalf("repeated ReadyTasks after gate = %v, err=%v; want [canary]", nonces(readyAfterGate2), err)
	}
	if coord.Stats().CacheMisses != beforeGateReady2.CacheMisses {
		t.Fatalf("expected warm gate+task cache hits on repeated ReadyTasks: before=%+v after=%+v", beforeGateReady2, coord.Stats())
	}
	readyAfterGate[0].GateDependencies[0].OptionID = "mutated"
	readyAgain, err := coord.ReadyTasks(goalID, 11)
	if err != nil || readyAgain[0].GateDependencies[0].OptionID != "canary-rollout" {
		t.Fatal("CoordinationStore.ReadyTasks returned shared mutable GateDependencies slice")
	}
}

func TestContractConcurrentRaceAndTryHash(t *testing.T) {
	t.Parallel()
	type sample struct {
		Name string `json:"name"`
		N    int    `json:"n"`
	}
	got, err := TryHash(sample{Name: "nexum", N: 230})
	if err != nil || got != Hash(sample{Name: "nexum", N: 230}) {
		t.Fatalf("TryHash valid mismatch: got=%q want=%q err=%v", got, Hash(sample{Name: "nexum", N: 230}), err)
	}
	if _, err := TryHash(make(chan int)); err == nil {
		t.Fatal("TryHash(chan) succeeded, want error")
	}
	if _, err := TryHash(math.NaN()); err == nil {
		t.Fatal("TryHash(NaN) succeeded, want error")
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("Hash(chan) did not panic")
			}
		}()
		_ = Hash(make(chan int))
	}()

	buyer, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	seller, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bp, err := buyer.Public()
	if err != nil {
		t.Fatal(err)
	}
	sp, err := seller.Public()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	c, err := New("work.bounty", bp, sp, 10, "concurrent-contract", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	const workers = 12
	var wg sync.WaitGroup
	var lockOK int64
	var okMu sync.Mutex
	for i := 0; i < workers; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := c.Execute(buyer, "lock", "", now); err == nil {
				okMu.Lock()
				lockOK++
				okMu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			_ = c.Head()
			_ = c.Status()
			_ = c.Agreed()
			_ = c.Phase()
			_ = c.ConsentHistory()
			_ = c.Command("agree", "")
			if err := c.VerifyReceipts(); err != nil {
				t.Errorf("concurrent VerifyReceipts failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if lockOK != 1 {
		t.Fatalf("expected exactly 1 concurrent lock winner, got %d", lockOK)
	}
	if err := c.VerifyReceipts(); err != nil {
		t.Fatalf("final VerifyReceipts failed: %v", err)
	}
}

func TestStorePostCommitCacheWarmingAndSQLMonotonicGuard(t *testing.T) {
	t.Parallel()
	t.Run("SQLMonotonicVersionGuardAcrossStores", func(t *testing.T) {
		id := Hash("monotonic-cache-id")
		v5 := checkpointMeta{exists: true, version: 5}
		v4 := checkpointMeta{exists: true, version: 4}
		v6 := checkpointMeta{exists: true, version: 6}

		as := &AccordV3Store{}
		as.putCacheLocked(id, cachedAccordV3{meta: v5, plainDigest: [32]byte{5}}, 0)
		as.putCacheLocked(id, cachedAccordV3{meta: v4, plainDigest: [32]byte{4}}, 0)
		if got, _ := as.cache.get(id); got.meta.version != 5 || got.plainDigest[0] != 5 {
			t.Fatalf("AccordV3Store cache regressed from v5 to %+v", got.meta)
		}
		as.putCacheLocked(id, cachedAccordV3{meta: v6, plainDigest: [32]byte{6}}, 0)
		if got, _ := as.cache.get(id); got.meta.version != 6 || got.plainDigest[0] != 6 {
			t.Fatalf("AccordV3Store cache did not advance to v6: %+v", got.meta)
		}

		ps := &ProtocolV3Store{}
		ps.putCacheLocked(id, cachedProtocolV3{meta: v5, plainDigest: [32]byte{5}}, 0)
		ps.putCacheLocked(id, cachedProtocolV3{meta: v4, plainDigest: [32]byte{4}}, 0)
		if got, _ := ps.cache.get(id); got.meta.version != 5 || got.plainDigest[0] != 5 {
			t.Fatalf("ProtocolV3Store cache regressed from v5 to %+v", got.meta)
		}
		ps.putCacheLocked(id, cachedProtocolV3{meta: v6, plainDigest: [32]byte{6}}, 0)
		if got, _ := ps.cache.get(id); got.meta.version != 6 || got.plainDigest[0] != 6 {
			t.Fatalf("ProtocolV3Store cache did not advance to v6: %+v", got.meta)
		}

		gs := &GoalStore{}
		gs.putCacheLocked(id, cachedGoal{meta: v5, plainDigest: [32]byte{5}}, 0)
		gs.putCacheLocked(id, cachedGoal{meta: v4, plainDigest: [32]byte{4}}, 0)
		if got, _ := gs.cache.get(id); got.meta.version != 5 || got.plainDigest[0] != 5 {
			t.Fatalf("GoalStore cache regressed from v5 to %+v", got.meta)
		}
		gs.putCacheLocked(id, cachedGoal{meta: v6, plainDigest: [32]byte{6}}, 0)
		if got, _ := gs.cache.get(id); got.meta.version != 6 || got.plainDigest[0] != 6 {
			t.Fatalf("GoalStore cache did not advance to v6: %+v", got.meta)
		}

		cs := &CoordinationStore{}
		cs.putTaskCacheLocked(id, cachedTaskCheckpoint{meta: v5, plainDigest: [32]byte{5}}, 0)
		cs.putTaskCacheLocked(id, cachedTaskCheckpoint{meta: v4, plainDigest: [32]byte{4}}, 0)
		if got, _ := cs.cache.get(id); got.meta.version != 5 || got.plainDigest[0] != 5 {
			t.Fatalf("CoordinationStore task cache regressed from v5 to %+v", got.meta)
		}
		cs.putTaskCacheLocked(id, cachedTaskCheckpoint{meta: v6, plainDigest: [32]byte{6}}, 0)
		if got, _ := cs.cache.get(id); got.meta.version != 6 || got.plainDigest[0] != 6 {
			t.Fatalf("CoordinationStore task cache did not advance to v6: %+v", got.meta)
		}
		cs.putGateCacheLocked(id, cachedGateCheckpoint{meta: v5, plainDigest: [32]byte{5}}, 0)
		cs.putGateCacheLocked(id, cachedGateCheckpoint{meta: v4, plainDigest: [32]byte{4}}, 0)
		if got, _ := cs.gateCache.get(id); got.meta.version != 5 || got.plainDigest[0] != 5 {
			t.Fatalf("CoordinationStore gate cache regressed from v5 to %+v", got.meta)
		}
		cs.putGateCacheLocked(id, cachedGateCheckpoint{meta: v6, plainDigest: [32]byte{6}}, 0)
		if got, _ := cs.gateCache.get(id); got.meta.version != 6 || got.plainDigest[0] != 6 {
			t.Fatalf("CoordinationStore gate cache did not advance to v6: %+v", got.meta)
		}
	})

	t.Run("SQLFailedCommitLeavesCacheEmptyAndSuccessWarmsUnderLock", func(t *testing.T) {
		ctx := context.Background()
		key := bytes.Repeat([]byte{77}, 32)
		for _, dialect := range []SQLDialect{SQLDialectPostgres, SQLDialectSQLite} {
			t.Run(string(dialect), func(t *testing.T) {
				db, backing := newTestSQLDB(t, dialect)
				ps, err := OpenSQLProtocolV3Store(ctx, db, dialect, "proto-oncommit", key)
				if err != nil {
					t.Fatal(err)
				}
				gs, err := OpenSQLGoalStore(ctx, db, dialect, "goal-oncommit", key)
				if err != nil {
					t.Fatal(err)
				}
				as, err := OpenSQLAccordV3Store(ctx, db, dialect, "accord-oncommit", key)
				if err != nil {
					t.Fatal(err)
				}

				// 1. ProtocolV3Store: inject SQL commit failure on Create -> ErrCommitUncertain, cache must stay empty.
				pf := newV3TestProtoWorld(t)
				spec := makeV3ProtocolSpec(Hash("oncommit-proto-"+string(dialect)), "test", pf.ownerPub, pf.workerPub, pf.witnessPub)
				backing.dataMu.Lock()
				backing.failNextCommit = errors.New("injected sql commit failure")
				backing.dataMu.Unlock()
				if _, err := ps.Create(spec); !errors.Is(err, ErrCommitUncertain) {
					t.Fatalf("ProtocolV3Store.Create on failed commit got %v, want ErrCommitUncertain", err)
				}
				ps.mu.Lock()
				_, protoCached := ps.cache.get(protocolV3StoreKey(spec.ProtocolID))
				ps.mu.Unlock()
				if protoCached {
					t.Fatal("ProtocolV3Store warmed cache despite failed SQL commit")
				}
				pid, err := ps.Create(spec)
				if err != nil {
					t.Fatalf("ProtocolV3Store.Create retry failed: %v", err)
				}
				beforeP := ps.Stats()
				if _, err := ps.View(pid); err != nil {
					t.Fatal(err)
				}
				if afterP := ps.Stats(); afterP.CacheMisses != beforeP.CacheMisses || afterP.CacheHits != beforeP.CacheHits+1 {
					t.Fatalf("ProtocolV3Store View after committed write did not hit warm cache: before=%+v after=%+v", beforeP, afterP)
				}

				// 2. GoalStore: inject SQL commit failure on Apply -> cache must stay empty.
				owner := pf.ownerPub
				gid, err := gs.Create(GoalSpec{
					Nonce: "sql-commit-goal", Purpose: "test",
					ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"),
					Planners: []Public{owner},
				})
				if err != nil {
					t.Fatal(err)
				}
				ts := TaskSpec{
					GoalID: gid, Nonce: "t1", Purpose: "work", Scope: "s/1",
					SpecificationHash: Hash("s"), AcceptanceHash: Hash("a"), FailurePolicyHash: Hash("f"),
					Authority: owner, Outputs: []string{"out"},
				}
				rev := PlanRevision{GoalID: gid, Head: gid, Planner: owner.ID(), RequestID: "r1", Tasks: []TaskSpec{ts}}
				revSig := Sign(pf.owner, PlanSignatureDomain, rev)
				backing.dataMu.Lock()
				backing.failNextCommit = errors.New("injected goal commit failure")
				backing.dataMu.Unlock()
				if _, err := gs.Apply(rev, revSig); !errors.Is(err, ErrCommitUncertain) {
					t.Fatalf("GoalStore.Apply on failed commit got %v, want ErrCommitUncertain", err)
				}
				gs.mu.Lock()
				_, goalCached := gs.cache.get(gid)
				gs.mu.Unlock()
				if goalCached {
					t.Fatal("GoalStore warmed cache despite failed SQL commit")
				}
				if _, err := gs.Apply(rev, revSig); err != nil {
					t.Fatalf("GoalStore.Apply retry failed: %v", err)
				}
				beforeG := gs.Stats()
				if _, err := gs.View(gid); err != nil {
					t.Fatal(err)
				}
				if afterG := gs.Stats(); afterG.CacheMisses != beforeG.CacheMisses || afterG.CacheHits != beforeG.CacheHits+1 {
					t.Fatalf("GoalStore View after committed write did not hit warm cache: before=%+v after=%+v", beforeG, afterG)
				}

				// 3. AccordV3Store: inject SQL commit failure on PutVerified -> cache must stay empty.
				fx := newV3GateAccordFx(t, "oncommit-accord-"+string(dialect), false)
				_, bundle := fx.resolvePublicWith(t, "canary-rollout", 10)
				backing.dataMu.Lock()
				backing.failNextCommit = errors.New("injected accord commit failure")
				backing.dataMu.Unlock()
				if _, err := as.PutVerified(bundle, TrustedSoDContextV3{}); !errors.Is(err, ErrCommitUncertain) {
					t.Fatalf("AccordV3Store.PutVerified on failed commit got %v, want ErrCommitUncertain", err)
				}
				as.mu.Lock()
				_, accordCached := as.cache.get(accordV3StoreKey(fx.accordID))
				as.mu.Unlock()
				if accordCached {
					t.Fatal("AccordV3Store warmed cache despite failed SQL commit")
				}
				if _, err := as.PutVerified(bundle, TrustedSoDContextV3{}); err != nil {
					t.Fatalf("AccordV3Store.PutVerified retry failed: %v", err)
				}
				beforeA := as.Stats()
				if _, err := as.View(fx.accordID); err != nil {
					t.Fatal(err)
				}
				if afterA := as.Stats(); afterA.CacheMisses != beforeA.CacheMisses || afterA.CacheHits != beforeA.CacheHits+1 {
					t.Fatalf("AccordV3Store View after committed write did not hit warm cache: before=%+v after=%+v", beforeA, afterA)
				}
			})
		}
	})

	t.Run("ConcurrentLocalWritesKeepNewestCached", func(t *testing.T) {
		key := bytes.Repeat([]byte{79}, 32)
		ps, err := OpenProtocolV3Store(filepath.Join(t.TempDir(), "proto-conc"), key)
		if err != nil {
			t.Fatal(err)
		}
		pf := newV3TestProtoWorld(t)
		spec := makeV3ProtocolSpec(Hash("proto-conc-1"), "concurrent writes", pf.ownerPub, pf.workerPub, pf.witnessPub)
		pid, err := ps.Create(spec)
		if err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		stop := make(chan struct{})
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
						if _, err := ps.View(pid); err != nil {
							t.Errorf("concurrent View failed: %v", err)
							return
						}
					}
				}
			}()
		}
		_, _ = finalizeV3ProtocolInStore(t, ps, spec, pf, v3FinalizeOpts{
			GoalID: Hash("conc-goal"), TaskID: Hash("conc-task"), Generation: 1, FinalizedAtHeight: 5, Outcome: TaskAccepted,
		})
		close(stop)
		wg.Wait()

		before := ps.Stats()
		idx, err := ps.View(pid)
		if err != nil || idx.ProtocolPhase != "complete" {
			t.Fatalf("final View: phase=%q err=%v", idx.ProtocolPhase, err)
		}
		if after := ps.Stats(); after.CacheMisses != before.CacheMisses || after.CacheHits != before.CacheHits+1 {
			t.Fatalf("final View missed warm cache after concurrent access: before=%+v after=%+v", before, after)
		}
	})
}

func BenchmarkGoalStoreMultiGoalCache(b *testing.B) {
	planner, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	pub, err := planner.Public()
	if err != nil {
		b.Fatal(err)
	}
	store, err := OpenGoalStore(filepath.Join(b.TempDir(), "bench-goals"), bytes.Repeat([]byte{71}, 32))
	if err != nil {
		b.Fatal(err)
	}
	const numGoals = 64
	goalIDs := make([]string, numGoals)
	taskIDs := make([]string, numGoals)
	for i := 0; i < numGoals; i++ {
		gid, err := store.Create(GoalSpec{
			Nonce:                fmt.Sprintf("bg-%02d", i),
			Purpose:              "bench",
			ConstraintsHash:      Hash(fmt.Sprintf("c-%d", i)),
			CompletionPolicyHash: Hash(fmt.Sprintf("p-%d", i)),
			Planners:             []Public{pub},
		})
		if err != nil {
			b.Fatal(err)
		}
		ts := TaskSpec{
			GoalID: gid, Nonce: "t0", Purpose: "work", Scope: "s/1",
			SpecificationHash: Hash("s"), AcceptanceHash: Hash("a"), FailurePolicyHash: Hash("f"),
			Authority: pub, Outputs: []string{"out"},
		}
		rev := PlanRevision{GoalID: gid, Head: gid, Planner: pub.ID(), RequestID: "r1", Tasks: []TaskSpec{ts}}
		if _, err := store.Apply(rev, Sign(planner, PlanSignatureDomain, rev)); err != nil {
			b.Fatal(err)
		}
		goalIDs[i] = gid
		taskIDs[i] = ts.ID()
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idx := i % numGoals
		if _, err := store.Task(goalIDs[idx], taskIDs[idx]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAccordV3StorePutVerified(b *testing.B) {
	key := bytes.Repeat([]byte{73}, 32)
	opts := []AccordOption{
		{ID: "opt-a", Title: "A", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: Hash("a")}},
	}
	_, expBundle, _ := buildV3ResolvedPublicAccord(b, Hash("bench-accord-v3"), "bench-0", "bench/accord", opts, "opt-a", 10)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store, err := OpenAccordV3Store(filepath.Join(b.TempDir(), "bench-accord"), key)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := store.PutVerified(expBundle, TrustedSoDContextV3{}); err != nil {
			b.Fatal(err)
		}
	}
}
