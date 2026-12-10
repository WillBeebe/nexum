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

		// Cache must stay strictly bounded at maxCachedGoals.
		store.mu.Lock()
		cacheLen := len(store.cache.entries)
		store.mu.Unlock()
		if cacheLen > maxCachedGoals {
			t.Fatalf("GoalStore cache grew to %d > maxCachedGoals (%d)", cacheLen, maxCachedGoals)
		}

		// Interleaved View + Task reads across the newest 256 goals must all hit RAM cache (0 misses).
		before := store.Stats()
		for i := totalGoals - maxCachedGoals; i < totalGoals; i++ {
			plan, err := store.View(goalIDs[i])
			if err != nil || len(plan.Revisions) != 1 {
				t.Fatalf("View(%d): %v", i, err)
			}
			// Mutate returned plan to verify View detached its copy from cache.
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

	t.Run("AccordStoreWriteWarmsCacheAcrossSequentialSealedVotes", func(t *testing.T) {
		t.Parallel()
		tallyKey := sharedTestSealedTallyKey(t)
		fx := newAccordFixture(t)
		tally := newAccordActor(t)
		fx.spec.Evidence = nil
		fx.spec.Participants = append(fx.spec.Participants, tally.pub)
		fx.spec.Roles[0].Permissions = []AccordPermission{AccordPermitVote}
		fx.spec.Roles = append(fx.spec.Roles, AccordRoleGrant{
			ID: "tally-resolve", Actor: tally.pub.ID(), Scope: fx.spec.Scope,
			Permissions: []AccordPermission{AccordPermitResolve}, ExpiresAtHeight: 20, LimitsHash: Hash("tally"),
		})
		fx.spec.Rules.BallotPrivacy = BallotPrivacySealedPaillier
		fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		fx.spec.Rules.MandatoryRoles = nil
		fx.spec.Options = []AccordOption{fx.spec.Options[1]}
		fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		fx.spec.SealedTally = &SealedTallyConfig{PublicKey: tallyKey.PublicKey(), TallyAuthority: tally.pub.ID()}
		fx.spec.Options[0].Guard = OptionGuard{}
		fx.spec.Options[0].ExtraMandatoryRoles = nil

		store, err := OpenAccordStore(filepath.Join(t.TempDir(), "accords-warm"), bytes.Repeat([]byte{63}, 32))
		if err != nil {
			t.Fatal(err)
		}
		aid, err := store.Create(fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		statsAfterCreate := store.Stats()

		applySealed := func(actor accordActor, grant, reqID string, height uint64) {
			t.Helper()
			sb, err := EncryptSealedBallot(fx.spec, aid, actor.pub.ID(), map[string]BallotPosition{"canary-rollout": BallotApprove}, Hash(reqID))
			if err != nil {
				t.Fatal(err)
			}
			cmd, err := store.Prepare(aid, actor.pub.ID(), grant, fx.spec.Scope, "vote", reqID, height)
			if err != nil {
				t.Fatal(err)
			}
			cmd.Vote = &VotePayload{Sealed: sb}
			sig, err := SignAccordCommand(actor.id, cmd)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Apply(aid, cmd, sig, height); err != nil {
				t.Fatal(err)
			}
		}
		applySealed(fx.safety, "safety-vote", "v-1", 2)
		applySealed(fx.sre, "sre-vote", "v-2", 3)
		applySealed(fx.security, "security-vote", "v-3", 4)

		bundle, err := store.Export(aid)
		if err != nil {
			t.Fatal(err)
		}
		tallyProof, err := tallyKey.TallyAccord(bundle)
		if err != nil {
			t.Fatal(err)
		}
		resCmd, err := store.Prepare(aid, tally.pub.ID(), "tally-resolve", fx.spec.Scope, "resolve", "res-1", 10)
		if err != nil {
			t.Fatal(err)
		}
		resCmd.Resolve = &ResolvePayload{ReasonHash: Hash("done"), SealedTally: tallyProof}
		resSig, err := SignAccordCommand(tally.id, resCmd)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Apply(aid, resCmd, resSig, 10); err != nil {
			t.Fatal(err)
		}

		finalStats := store.Stats()
		if finalStats.CacheMisses != statsAfterCreate.CacheMisses || finalStats.ReplayValidationOps != statsAfterCreate.ReplayValidationOps {
			t.Fatalf("expected 0 cache misses / bundle replays after Create on warm AccordStore: afterCreate=%+v final=%+v", statsAfterCreate, finalStats)
		}
		if finalStats.CacheHits < 8 {
			t.Fatalf("expected warm AccordStore cache hits across Prepare/Apply/Export, got %+v", finalStats)
		}
	})

	t.Run("ProtocolStoreWriteWarmsCache", func(t *testing.T) {
		pf := newProtocolFixture(t)
		store, err := OpenProtocolStore(filepath.Join(t.TempDir(), "protos-warm"), bytes.Repeat([]byte{65}, 32))
		if err != nil {
			t.Fatal(err)
		}
		pid, err := store.Create(pf.spec)
		if err != nil {
			t.Fatal(err)
		}
		afterCreate := store.Stats()

		for i, who := range []Identity{pf.owner, pf.worker, pf.witness} {
			cmd, err := store.Prepare(pid, protocolPublic(who).ID(), "", "", "admit", fmt.Sprintf("admit-%d", i), uint64(i+1))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Apply(pid, cmd, Sign(who, "protocol", cmd), uint64(i+1)); err != nil {
				t.Fatal(err)
			}
		}
		afterAdmits := store.Stats()
		if afterAdmits.CacheMisses != afterCreate.CacheMisses || afterAdmits.ReplayValidationOps != afterCreate.ReplayValidationOps {
			t.Fatalf("expected 0 protocol cache misses/replays after Create: before=%+v after=%+v", afterCreate, afterAdmits)
		}
	})
}

func TestCoordinationStoreReadyTasksAndWarmCaches(t *testing.T) {
	t.Parallel()
	_, _, goals, attempts, coord, accords := gateTestStores(t)
	pf := newProtocolFixture(t)
	owner := protocolPublic(pf.owner)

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

	fx := newAccordFixture(t)
	fx.spec.Evidence = nil
	fx.spec.Roles[0].Permissions = []AccordPermission{AccordPermitVote, AccordPermitResolve}
	fx.spec.Rules.Veto.RequireEvidence = false
	for i := range fx.spec.Options {
		fx.spec.Options[i].Guard = OptionGuard{}
	}
	gate := AccordGate{
		ID:             "ship-gate",
		GoalID:         goalID,
		AccordID:       fx.spec.ID(),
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

	// Initially only gate-free root is ready.
	ready, err := coord.ReadyTasks(goalID, 1)
	if err != nil || !slices.Equal(nonces(ready), []string{"root"}) {
		t.Fatalf("initial ReadyTasks = %v, err=%v; want [root]", nonces(ready), err)
	}

	// Claim root with LeaseUntilHeight=45: while active at height=5, ReadyTasks returns empty.
	rootSpec, rootReq, rootSig := makeClaimForTask(t, pf, goalID, tRoot, "claim-root", 1, 45)
	rootLease, err := coord.Claim(rootReq, rootSig, rootSpec, 2)
	if err != nil {
		t.Fatal(err)
	}
	readyActive, err := coord.ReadyTasks(goalID, 5)
	if err != nil || len(readyActive) != 0 {
		t.Fatalf("while root active, ReadyTasks = %v, err=%v", nonces(readyActive), err)
	}
	// Second ReadyTasks hits the authenticated task cache with 0 misses.
	beforeActive2 := coord.Stats()
	if readyActive2, err := coord.ReadyTasks(goalID, 5); err != nil || len(readyActive2) != 0 {
		t.Fatalf("second active ReadyTasks = %v, err=%v", nonces(readyActive2), err)
	}
	if coord.Stats().CacheMisses != beforeActive2.CacheMisses || coord.Stats().CacheHits <= beforeActive2.CacheHits {
		t.Fatalf("expected warm task cache hit on repeated ReadyTasks: before=%+v after=%+v", beforeActive2, coord.Stats())
	}

	// At height=45 (lease expired), root becomes reclaimable and appears in ReadyTasks again.
	readyReclaim, err := coord.ReadyTasks(goalID, 45)
	if err != nil || !slices.Equal(nonces(readyReclaim), []string{"root"}) {
		t.Fatalf("after lease expiry, ReadyTasks = %v, err=%v; want [root]", nonces(readyReclaim), err)
	}

	// Complete root before lease expiry -> no longer ready.
	completeTaskAttempt(t, pf, attempts, coord, rootLease, rootSpec, "root-done", 6)
	readyDone, err := coord.ReadyTasks(goalID, 7)
	if err != nil || len(readyDone) != 0 {
		t.Fatalf("after root accepted and gate unresolved, ReadyTasks = %v, err=%v", nonces(readyDone), err)
	}

	// Resolve ship-gate -> canary-rollout; ReadyTasks unlocks only canary, and repeated calls hit gate+task caches.
	head, bundle := driveAccordInStore(t, accords, fx, "canary-rollout", nil, accordActor{})
	if _, err := coord.RecordAccord(goalID, "ship-gate", bundle, head); err != nil {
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
	// Returned TaskSpec slices must be detached.
	readyAfterGate[0].GateDependencies[0].OptionID = "mutated"
	readyAgain, err := coord.ReadyTasks(goalID, 11)
	if err != nil || readyAgain[0].GateDependencies[0].OptionID != "canary-rollout" {
		t.Fatal("CoordinationStore.ReadyTasks returned shared mutable GateDependencies slice")
	}
}

func TestContractConcurrentRaceAndTryHash(t *testing.T) {
	t.Parallel()
	// 1. TryHash returns exact Hash on valid inputs and error (no panic) on unmarshalable inputs.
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

	// 2. Concurrent *Contract methods under -race: exactly one competing lock succeeds,
	// no data races across reads and writes.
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

		// AccordStore
		as := &AccordStore{}
		as.putCacheLocked(id, cachedAccord{meta: v5, plainDigest: [32]byte{5}}, 0)
		as.putCacheLocked(id, cachedAccord{meta: v4, plainDigest: [32]byte{4}}, 0)
		if got, _ := as.cache.get(id); got.meta.version != 5 || got.plainDigest[0] != 5 {
			t.Fatalf("AccordStore cache regressed from v5 to %+v", got.meta)
		}
		as.putCacheLocked(id, cachedAccord{meta: v6, plainDigest: [32]byte{6}}, 0)
		if got, _ := as.cache.get(id); got.meta.version != 6 || got.plainDigest[0] != 6 {
			t.Fatalf("AccordStore cache did not advance to v6: %+v", got.meta)
		}

		// ProtocolStore
		ps := &ProtocolStore{}
		ps.putCacheLocked(id, cachedProtocol{meta: v5, plainDigest: [32]byte{5}}, 0)
		ps.putCacheLocked(id, cachedProtocol{meta: v4, plainDigest: [32]byte{4}}, 0)
		if got, _ := ps.cache.get(id); got.meta.version != 5 || got.plainDigest[0] != 5 {
			t.Fatalf("ProtocolStore cache regressed from v5 to %+v", got.meta)
		}
		ps.putCacheLocked(id, cachedProtocol{meta: v6, plainDigest: [32]byte{6}}, 0)
		if got, _ := ps.cache.get(id); got.meta.version != 6 || got.plainDigest[0] != 6 {
			t.Fatalf("ProtocolStore cache did not advance to v6: %+v", got.meta)
		}

		// GoalStore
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

		// CoordinationStore (task & gate caches)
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
				ps, err := OpenSQLProtocolStore(ctx, db, dialect, "proto-oncommit", key)
				if err != nil {
					t.Fatal(err)
				}
				gs, err := OpenSQLGoalStore(ctx, db, dialect, "goal-oncommit", key)
				if err != nil {
					t.Fatal(err)
				}
				as, err := OpenSQLAccordStore(ctx, db, dialect, "accord-oncommit", key)
				if err != nil {
					t.Fatal(err)
				}

				// 1. ProtocolStore: inject SQL commit failure -> ErrCommitUncertain, cache must stay empty.
				pf := newProtocolFixture(t)
				pid, err := ps.Create(pf.spec)
				if err != nil {
					t.Fatal(err)
				}
				admitCmd, err := ps.Prepare(pid, protocolPublic(pf.owner).ID(), "", "", "admit", "admit-fail", 1)
				if err != nil {
					t.Fatal(err)
				}
				backing.dataMu.Lock()
				backing.failNextCommit = errors.New("injected sql commit failure")
				backing.dataMu.Unlock()
				if _, err := ps.Apply(pid, admitCmd, Sign(pf.owner, "protocol", admitCmd), 1); !errors.Is(err, ErrCommitUncertain) {
					t.Fatalf("ProtocolStore.Apply on failed commit got %v, want ErrCommitUncertain", err)
				}
				ps.mu.Lock()
				_, protoCached := ps.cache.get(pid)
				ps.mu.Unlock()
				if protoCached {
					t.Fatal("ProtocolStore warmed cache despite failed SQL commit")
				}
				// Retry succeeds and warms cache; subsequent View must be a cache hit.
				if _, err := ps.Apply(pid, admitCmd, Sign(pf.owner, "protocol", admitCmd), 1); err != nil {
					t.Fatalf("ProtocolStore.Apply retry failed: %v", err)
				}
				beforeP := ps.Stats()
				if _, err := ps.View(pid); err != nil {
					t.Fatal(err)
				}
				if afterP := ps.Stats(); afterP.CacheMisses != beforeP.CacheMisses || afterP.CacheHits != beforeP.CacheHits+1 {
					t.Fatalf("ProtocolStore View after committed write did not hit warm cache: before=%+v after=%+v", beforeP, afterP)
				}

				// 2. GoalStore: inject SQL commit failure on Apply -> cache must stay empty.
				owner := protocolPublic(pf.owner)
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

				// 3. AccordStore: inject SQL commit failure on Apply -> cache must stay empty.
				fx := newAccordFixture(t)
				fx.spec.Evidence = nil
				fx.spec.Roles[0].Permissions = []AccordPermission{AccordPermitVote, AccordPermitResolve}
				for i := range fx.spec.Options {
					fx.spec.Options[i].Guard = OptionGuard{}
				}
				aid, err := as.Create(fx.spec)
				if err != nil {
					t.Fatal(err)
				}
				vCmd, err := as.Prepare(aid, fx.safety.pub.ID(), "safety-vote", fx.spec.Scope, "vote", "v-fail", 2)
				if err != nil {
					t.Fatal(err)
				}
				vCmd.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotApprove, RationaleHash: Hash("ok")}
				vSig, err := SignAccordCommand(fx.safety.id, vCmd)
				if err != nil {
					t.Fatal(err)
				}
				backing.dataMu.Lock()
				backing.failNextCommit = errors.New("injected accord commit failure")
				backing.dataMu.Unlock()
				if _, err := as.Apply(aid, vCmd, vSig, 2); !errors.Is(err, ErrCommitUncertain) {
					t.Fatalf("AccordStore.Apply on failed commit got %v, want ErrCommitUncertain", err)
				}
				as.mu.Lock()
				_, accordCached := as.cache.get(aid)
				as.mu.Unlock()
				if accordCached {
					t.Fatal("AccordStore warmed cache despite failed SQL commit")
				}
				if _, err := as.Apply(aid, vCmd, vSig, 2); err != nil {
					t.Fatalf("AccordStore.Apply retry failed: %v", err)
				}
				beforeA := as.Stats()
				if _, err := as.View(aid); err != nil {
					t.Fatal(err)
				}
				if afterA := as.Stats(); afterA.CacheMisses != beforeA.CacheMisses || afterA.CacheHits != beforeA.CacheHits+1 {
					t.Fatalf("AccordStore View after committed write did not hit warm cache: before=%+v after=%+v", beforeA, afterA)
				}
			})
		}
	})

	t.Run("ConcurrentLocalWritesKeepNewestCached", func(t *testing.T) {
		key := bytes.Repeat([]byte{79}, 32)
		ps, err := OpenProtocolStore(filepath.Join(t.TempDir(), "proto-conc"), key)
		if err != nil {
			t.Fatal(err)
		}
		pf := newProtocolFixture(t)
		pid, err := ps.Create(pf.spec)
		if err != nil {
			t.Fatal(err)
		}

		// Run concurrent readers + sequential writers across goroutines to exercise onCommit under -race.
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
		for i, who := range []Identity{pf.owner, pf.worker, pf.witness} {
			cmd, err := ps.Prepare(pid, protocolPublic(who).ID(), "", "", "admit", fmt.Sprintf("conc-%d", i), uint64(i+1))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ps.Apply(pid, cmd, Sign(who, "protocol", cmd), uint64(i+1)); err != nil {
				t.Fatal(err)
			}
		}
		commitCmd, err := ps.Prepare(pid, protocolPublic(pf.owner).ID(), "owner", pf.spec.Scope, "commit", "conc-commit", 4)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ps.Apply(pid, commitCmd, Sign(pf.owner, "protocol", commitCmd), 4); err != nil {
			t.Fatal(err)
		}
		close(stop)
		wg.Wait()

		before := ps.Stats()
		v, err := ps.View(pid)
		if err != nil || v.Phase != "working" {
			t.Fatalf("final View: phase=%q err=%v", v.Phase, err)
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

func BenchmarkAccordStoreSequentialVotes(b *testing.B) {
	key := bytes.Repeat([]byte{73}, 32)
	id1, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	id2, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	p1, err := id1.Public()
	if err != nil {
		b.Fatal(err)
	}
	p2, err := id2.Public()
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		store, err := OpenAccordStore(filepath.Join(b.TempDir(), "bench-accord"), key)
		if err != nil {
			b.Fatal(err)
		}
		scope := "bench/accord"
		spec := AccordSpec{
			Version: AccordVersion, Nonce: fmt.Sprintf("bench-%d", i), Purpose: "bench", Scope: scope,
			PolicyHash: Hash("pol"), Participants: []Public{p1, p2},
			Roles: []AccordRoleGrant{
				{ID: "r1", Actor: p1.ID(), Scope: scope, Permissions: []AccordPermission{AccordPermitVote, AccordPermitResolve}, Weight: 1, ExpiresAtHeight: 20, LimitsHash: Hash("l1")},
				{ID: "r2", Actor: p2.ID(), Scope: scope, Permissions: []AccordPermission{AccordPermitVote}, Weight: 1, ExpiresAtHeight: 15, LimitsHash: Hash("l2")},
			},
			Options: []AccordOption{
				{ID: "opt-a", Title: "A", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: Hash("a")}},
			},
			VoteByHeight: 10, ResolveByHeight: 20,
			Rules: DecisionRules{
				BallotMode: BallotApproval, MinParticipationCount: 2, MinParticipationWeight: 2,
				MinApprovalCount: 2, MinApprovalWeight: 2, Veto: VetoPolicy{Mode: VetoDisabled}, TieBreak: TieBreakLowestPriority,
			},
			MaxEvents: 16,
		}
		aid, err := store.Create(spec)
		if err != nil {
			b.Fatal(err)
		}
		for idx, voter := range []struct {
			id    Identity
			pub   Public
			grant string
		}{{id1, p1, "r1"}, {id2, p2, "r2"}} {
			cmd, err := store.Prepare(aid, voter.pub.ID(), voter.grant, scope, "vote", fmt.Sprintf("v-%d", idx), uint64(idx+1))
			if err != nil {
				b.Fatal(err)
			}
			cmd.Vote = &VotePayload{OptionID: "opt-a", Position: BallotApprove, RationaleHash: Hash("ok")}
			sig, err := SignAccordCommand(voter.id, cmd)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := store.Apply(aid, cmd, sig, uint64(idx+1)); err != nil {
				b.Fatal(err)
			}
		}
	}
}
