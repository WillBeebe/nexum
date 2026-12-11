package nex

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"
)

func TestBoundedCacheContractRows(t *testing.T) {
	const defaultMax = 4

	t.Run("DefaultAndRestore", func(t *testing.T) {
		var c boundedCache[string]
		for i := 0; i < defaultMax+3; i++ {
			k := fmt.Sprintf("k%d", i)
			c.put(k, "v"+k, checkpointMeta{exists: true}, 10000, defaultMax)
		}
		st := c.stats()
		if st.entries != defaultMax || st.bytes != defaultMax*10000 || st.evictions != 3 {
			t.Fatalf("unexpected default stats: %+v", st)
		}
		for i := 0; i < 3; i++ {
			if _, ok := c.get(fmt.Sprintf("k%d", i)); ok {
				t.Fatalf("expected k%d to be evicted", i)
			}
		}
		for i := 3; i < defaultMax+3; i++ {
			if _, ok := c.get(fmt.Sprintf("k%d", i)); !ok {
				t.Fatalf("expected k%d to remain cached", i)
			}
		}

		// Switch to entry-bounded 6, add items, then restore default (0, <=0).
		c.setLimits(6, -5, defaultMax)
		c.put("extra1", "1", checkpointMeta{exists: true}, 500, defaultMax)
		c.put("extra2", "2", checkpointMeta{exists: true}, 500, defaultMax)
		if c.stats().entries != 6 {
			t.Fatalf("expected 6 entries, got %+v", c.stats())
		}
		c.setLimits(0, 0, defaultMax)
		if st := c.stats(); st.entries != defaultMax || st.evictions != 5 {
			t.Fatalf("restore default failed: %+v", st)
		}
	})

	t.Run("DisabledClearsAndBypasses", func(t *testing.T) {
		var c boundedCache[string]
		c.put("a", "va", checkpointMeta{exists: true}, 400, defaultMax)
		c.put("b", "vb", checkpointMeta{exists: true}, 500, defaultMax)
		c.setLimits(-1, 4096, defaultMax)
		if st := c.stats(); st.entries != 0 || st.bytes != 0 || st.evictions != 2 {
			t.Fatalf("disable did not clear cleanly: %+v", st)
		}
		c.put("c", "vc", checkpointMeta{exists: true}, 300, defaultMax)
		if st := c.stats(); st.entries != 0 || st.bytes != 0 {
			t.Fatalf("disabled cache accepted insert: %+v", st)
		}
		if _, ok := c.get("c"); ok {
			t.Fatal("disabled cache returned entry")
		}
	})

	t.Run("PureByteBoundedAndOversizedBypass", func(t *testing.T) {
		var c boundedCache[int]
		// Pure byte-bounded: maxEntries=0 allows > defaultMax entries when bytes fit.
		c.setLimits(0, 1000, defaultMax)
		for i := 0; i < 10; i++ {
			c.put(fmt.Sprintf("small-%d", i), i, checkpointMeta{exists: true}, 100, defaultMax)
		}
		if st := c.stats(); st.entries != 10 || st.bytes != 1000 || st.evictions != 0 {
			t.Fatalf("pure byte-bounded failed to exceed defaultMaxEntries: %+v", st)
		}

		// Oversized new insert must bypass WITHOUT flushing warm cache.
		c.put("huge", 999, checkpointMeta{exists: true}, 1001, defaultMax)
		if _, ok := c.get("huge"); ok {
			t.Fatal("oversized insert should not be cached")
		}
		if st := c.stats(); st.entries != 10 || st.bytes != 1000 || st.evictions != 0 {
			t.Fatalf("oversized bypass flushed warm cache: %+v", st)
		}

		// Normal insert of 250B evicts oldest 3 entries (300B freed -> 700+250=950).
		c.put("med", 42, checkpointMeta{exists: true}, 250, defaultMax)
		if st := c.stats(); st.entries != 8 || st.bytes != 950 || st.evictions != 3 {
			t.Fatalf("unexpected stats after byte eviction: %+v", st)
		}
	})

	t.Run("EntryBoundedOnly", func(t *testing.T) {
		var c boundedCache[int]
		c.setLimits(2, 0, defaultMax)
		c.put("a", 1, checkpointMeta{exists: true}, 1<<20, defaultMax)
		c.put("b", 2, checkpointMeta{exists: true}, 1<<20, defaultMax)
		if st := c.stats(); st.entries != 2 || st.bytes != 2<<20 {
			t.Fatalf("entry-bounded failed: %+v", st)
		}
		c.put("c", 3, checkpointMeta{exists: true}, 1<<20, defaultMax)
		if st := c.stats(); st.entries != 2 || st.bytes != 2<<20 || st.evictions != 1 {
			t.Fatalf("entry-bounded eviction mismatch: %+v", st)
		}
		if _, ok := c.get("a"); ok {
			t.Fatal("expected oldest entry a to be evicted")
		}
	})

	t.Run("DualBounded", func(t *testing.T) {
		var c boundedCache[int]
		c.setLimits(5, 1000, defaultMax)
		// Hit byte limit first with 3 entries of 400B each -> evicts 1 so 2*400=800 <= 1000.
		c.put("a", 1, checkpointMeta{exists: true}, 400, defaultMax)
		c.put("b", 2, checkpointMeta{exists: true}, 400, defaultMax)
		c.put("c", 3, checkpointMeta{exists: true}, 400, defaultMax)
		if st := c.stats(); st.entries != 2 || st.bytes != 800 || st.evictions != 1 {
			t.Fatalf("dual byte limit failed: %+v", st)
		}
		// Now hit entry limit with tiny 10B entries.
		c.setLimits(3, 10000, defaultMax)
		c.put("d", 4, checkpointMeta{exists: true}, 10, defaultMax)
		c.put("e", 5, checkpointMeta{exists: true}, 10, defaultMax)
		if st := c.stats(); st.entries != 3 || st.evictions != 2 {
			t.Fatalf("dual entry limit failed: %+v", st)
		}
	})

	t.Run("DeleteZeroesBytes", func(t *testing.T) {
		var c boundedCache[int]
		c.put("x", 1, checkpointMeta{exists: true}, 300, defaultMax)
		c.put("y", 2, checkpointMeta{exists: true}, 400, defaultMax)
		c.delete("missing")
		c.delete("x")
		if st := c.stats(); st.entries != 1 || st.bytes != 400 {
			t.Fatalf("after deleting x: %+v", st)
		}
		c.delete("y")
		if st := c.stats(); st.entries != 0 || st.bytes != 0 || c.order != nil || c.head != 0 {
			t.Fatalf("after deleting last entry: %+v order=%v head=%d", st, c.order, c.head)
		}
	})
}

func TestBoundedCacheStaleSeqAndVersionImmunity(t *testing.T) {
	var c boundedCache[int]
	c.setLimits(3, 0, 8)

	// Insert A (seq=1), B (seq=2), then invalidate A and re-insert A (seq=3), C (seq=4).
	c.put("A", 1, checkpointMeta{exists: true}, 100, 8)
	c.put("B", 2, checkpointMeta{exists: true}, 100, 8)
	c.delete("A")
	c.put("A", 3, checkpointMeta{exists: true}, 150, 8)
	c.put("C", 4, checkpointMeta{exists: true}, 100, 8)

	// Insert D (seq=5): pops stale {A,1} (must NOT evict {A,3}!) then pops live {B,2}.
	c.put("D", 5, checkpointMeta{exists: true}, 100, 8)
	if v, ok := c.get("A"); !ok || v != 3 {
		t.Fatalf("stale order item evicted live A: ok=%v v=%d", ok, v)
	}
	if _, ok := c.get("B"); ok {
		t.Fatal("expected B to be evicted")
	}
	if st := c.stats(); st.entries != 3 || st.bytes != 350 || st.evictions != 1 {
		t.Fatalf("unexpected stats after stale seq skip: %+v", st)
	}

	// SQL monotonic guard: stale v4 overwrite must not mutate value or totalBytes.
	v5 := checkpointMeta{exists: true, version: 5}
	v4 := checkpointMeta{exists: true, version: 4}
	v6 := checkpointMeta{exists: true, version: 6}
	c.put("S", 50, v5, 200, 8)
	before := c.stats()
	c.put("S", 40, v4, 900, 8)
	afterStale := c.stats()
	if got, ok := c.get("S"); !ok || got != 50 || afterStale != before {
		t.Fatalf("stale SQL overwrite mutated cache: got=%d ok=%v before=%+v after=%+v", got, ok, before, afterStale)
	}
	c.put("S", 60, v6, 250, 8)
	if got, ok := c.get("S"); !ok || got != 60 {
		t.Fatalf("newer SQL overwrite failed: got=%d ok=%v", got, ok)
	}
}

func TestBoundedCacheOverwriteGrowth(t *testing.T) {
	t.Run("NoSelfEvictAndReEnqueue", func(t *testing.T) {
		var c boundedCache[string]
		c.setLimits(0, 1100, 8)
		c.put("A", "small", checkpointMeta{exists: true}, 300, 8)
		c.put("B", "b", checkpointMeta{exists: true}, 400, 8)
		c.put("C", "c", checkpointMeta{exists: true}, 400, 8)

		// A is at the head of order and grows to 800B (<= 1100B).
		// Must skip self-eviction and evict B and C instead.
		c.put("A", "grown", checkpointMeta{exists: true}, 800, 8)
		if v, ok := c.get("A"); !ok || v != "grown" {
			t.Fatalf("overwrite self-evicted A: ok=%v v=%q", ok, v)
		}
		if st := c.stats(); st.entries != 1 || st.bytes != 800 || st.evictions != 2 {
			t.Fatalf("unexpected stats after overwrite growth: %+v", st)
		}

		// A must still be tracked in FIFO order so a later 400B insert evicts A.
		c.put("D", "d", checkpointMeta{exists: true}, 400, 8)
		if _, ok := c.get("A"); ok {
			t.Fatal("re-enqueued A was not evicted by subsequent insert")
		}
		if st := c.stats(); st.entries != 1 || st.bytes != 400 || st.evictions != 3 {
			t.Fatalf("unexpected stats after D insert: %+v", st)
		}
	})

	t.Run("OversizedOverwriteDrop", func(t *testing.T) {
		var c boundedCache[string]
		c.setLimits(0, 700, 8)
		c.put("A", "a", checkpointMeta{exists: true}, 300, 8)
		c.put("B", "b", checkpointMeta{exists: true}, 300, 8)

		// Overwrite A with 800B > 700B: drop A cleanly, preserve warm B.
		c.put("A", "too-big", checkpointMeta{exists: true}, 800, 8)
		if _, ok := c.get("A"); ok {
			t.Fatal("oversized overwrite remained cached")
		}
		if v, ok := c.get("B"); !ok || v != "b" {
			t.Fatalf("warm B was lost on oversized overwrite of A: ok=%v", ok)
		}
		if st := c.stats(); st.entries != 1 || st.bytes != 300 || st.evictions != 1 {
			t.Fatalf("unexpected stats after oversized drop: %+v", st)
		}
	})
}

func TestBoundedCacheShrinkingCompaction(t *testing.T) {
	var c boundedCache[int]
	c.setLimits(1000, 0, 1000)
	for i := 0; i < 600; i++ {
		c.put(fmt.Sprintf("k-%d", i), i, checkpointMeta{exists: true}, 300, 1000)
	}
	if cap(c.order) < 600 {
		t.Fatalf("expected backing slice cap >= 600, got %d", cap(c.order))
	}

	// Lower cap to 10: triggers head >= cap/2 and cap > max(10*4, 256).
	c.setLimits(10, 0, 1000)
	if st := c.stats(); st.entries != 10 || st.evictions != 590 {
		t.Fatalf("unexpected stats after shrink: %+v", st)
	}
	if cap(c.order) > 256 || len(c.order) != 10 || c.head != 0 {
		t.Fatalf("order slice did not shrink: len=%d cap=%d head=%d", len(c.order), cap(c.order), c.head)
	}

	// Dead-item churn via delete+put without head advancing triggers compaction too.
	for i := 0; i < 200; i++ {
		c.delete("k-590")
		c.put("k-590", i, checkpointMeta{exists: true}, 300, 1000)
	}
	if len(c.order) >= 64 || cap(c.order) > 256 {
		t.Fatalf("dead-item churn did not compact: len=%d cap=%d", len(c.order), cap(c.order))
	}
}

func TestBoundedCacheZeroLiteralLaziness(t *testing.T) {
	gs := &GoalStore{}
	for i := 0; i < maxCachedGoals+5; i++ {
		gs.putCacheLocked(fmt.Sprintf("g-%d", i), cachedGoal{}, 10)
	}
	if st := gs.cache.stats(); st.entries != maxCachedGoals || st.evictions != 5 {
		t.Fatalf("zero-literal GoalStore unbounded: %+v", st)
	}

	ps := &ProtocolStore{}
	for i := 0; i < maxCachedProtocols+5; i++ {
		ps.putCacheLocked(fmt.Sprintf("p-%d", i), cachedProtocol{}, 10)
	}
	if st := ps.cache.stats(); st.entries != maxCachedProtocols || st.evictions != 5 {
		t.Fatalf("zero-literal ProtocolStore unbounded: %+v", st)
	}

	cs := &CoordinationStore{}
	for i := 0; i < maxCachedTasks+5; i++ {
		cs.putTaskCacheLocked(fmt.Sprintf("t-%d", i), cachedTaskCheckpoint{}, 10)
	}
	if st := cs.cache.stats(); st.entries != maxCachedTasks || st.evictions != 5 {
		t.Fatalf("zero-literal CoordinationStore task cache unbounded: %+v", st)
	}
	for i := 0; i < maxCachedGates+5; i++ {
		cs.putGateCacheLocked(fmt.Sprintf("gate-%d", i), cachedGateCheckpoint{}, 10)
	}
	if st := cs.gateCache.stats(); st.entries != maxCachedGates || st.evictions != 5 {
		t.Fatalf("zero-literal CoordinationStore gate cache unbounded: %+v", st)
	}

	as := &AccordStore{}
	for i := 0; i < maxCachedAccords+5; i++ {
		as.putCacheLocked(fmt.Sprintf("a-%d", i), cachedAccord{}, 10)
	}
	if st := as.cache.stats(); st.entries != maxCachedAccords || st.evictions != 5 {
		t.Fatalf("zero-literal AccordStore unbounded: %+v", st)
	}
}

func TestCacheLimitsStoreExportsAndStats(t *testing.T) {
	// Nil receivers must be no-ops.
	var nilGoal *GoalStore
	var nilProto *ProtocolStore
	var nilCoord *CoordinationStore
	var nilAccord *AccordStore
	nilGoal.SetCacheLimits(10, 1024)
	nilProto.SetCacheLimits(10, 1024)
	nilCoord.SetCacheLimits(10, 1024)
	nilCoord.SetGateCacheLimits(10, 1024)
	nilAccord.SetCacheLimits(10, 1024)

	dir := t.TempDir()
	key := bytes.Repeat([]byte{88}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	protos, err := OpenProtocolStore(filepath.Join(dir, "protos"), key)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := OpenCoordinationStore(filepath.Join(dir, "coord"), key, goals, protos)
	if err != nil {
		t.Fatal(err)
	}
	accords, err := OpenAccordStore(filepath.Join(dir, "accords"), key)
	if err != nil {
		t.Fatal(err)
	}

	// 1. writeWithMeta plainLen charging on ProtocolStore Create + Apply + Transact.
	pf := newProtocolFixture(t)
	pid, err := protos.Create(pf.spec)
	if err != nil {
		t.Fatal(err)
	}
	rawPlain, err := protos.store.readEncrypted(pid)
	if err != nil {
		t.Fatal(err)
	}
	stP := protos.Stats()
	wantBytes := int64(len(rawPlain)) + cacheEntryOverheadBytes
	if stP.CacheEntries != 1 || stP.CacheBytes != wantBytes || stP.CacheEvictions != 0 {
		t.Fatalf("ProtocolStore Create cache stats mismatch: got %+v want entries=1 bytes=%d", stP, wantBytes)
	}

	// Pure byte-bounded mode on ProtocolStore: cap below 2 entries forces eviction on 2nd insert.
	protos.SetCacheLimits(0, wantBytes+100)
	spec2 := pf.spec
	spec2.Nonce = "proto-2"
	pid2, err := protos.Create(spec2)
	if err != nil {
		t.Fatal(err)
	}
	stP2 := protos.Stats()
	if stP2.CacheEntries != 1 || stP2.CacheEvictions != 1 || stP2.CacheBytes <= cacheEntryOverheadBytes {
		t.Fatalf("ProtocolStore byte-bounded eviction mismatch: %+v", stP2)
	}
	// Disabled mode clears cache and bypasses reads/writes.
	protos.SetCacheLimits(-1, 0)
	if st := protos.Stats(); st.CacheEntries != 0 || st.CacheBytes != 0 || st.CacheEvictions != 2 {
		t.Fatalf("ProtocolStore disable stats mismatch: %+v", st)
	}
	if _, err := protos.View(pid2); err != nil {
		t.Fatal(err)
	}
	if st := protos.Stats(); st.CacheEntries != 0 || st.CacheBytes != 0 {
		t.Fatalf("ProtocolStore disabled mode cached on View: %+v", st)
	}
	protos.SetCacheLimits(0, 0)

	// 2. GoalStore + CoordinationStore Claim / Finalize invalidateTaskCacheLocked + gateCache Stats().
	owner := protocolPublic(pf.owner)
	gid, err := goals.Create(GoalSpec{
		Nonce: "cache-limits-goal", Purpose: "verify cache limits",
		ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"),
		Planners: []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stG := goals.Stats(); stG.CacheEntries != 1 || stG.CacheBytes <= cacheEntryOverheadBytes {
		t.Fatalf("GoalStore Create cache stats mismatch: %+v", stG)
	}

	fx := newAccordFixture(t)
	fx.spec.Evidence = nil
	fx.spec.Roles[0].Permissions = []AccordPermission{AccordPermitVote, AccordPermitResolve}
	fx.spec.Rules.Veto.RequireEvidence = false
	for i := range fx.spec.Options {
		fx.spec.Options[i].Guard = OptionGuard{}
	}
	gate := AccordGate{
		ID: "g1", GoalID: gid, AccordID: fx.spec.ID(), Purpose: "gate",
		AllowedOptions: []string{"canary-rollout", "hold-release"},
	}
	t1 := makeBranchTask(gid, "t1", pf, owner, nil)
	rev := PlanRevision{
		GoalID: gid, Head: gid, Planner: owner.ID(), RequestID: "r1",
		Gates: []AccordGate{gate}, Tasks: []TaskSpec{t1},
	}
	if _, err := goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}

	head, bundle := driveAccordInStore(t, accords, fx, "canary-rollout", nil, accordActor{})
	if stA := accords.Stats(); stA.CacheEntries != 1 || stA.CacheBytes <= cacheEntryOverheadBytes {
		t.Fatalf("AccordStore cache stats mismatch: %+v", stA)
	}
	if _, err := coord.RecordAccord(gid, "g1", bundle, head); err != nil {
		t.Fatal(err)
	}

	// Claim t1, warm task+gate caches via DiscoverGoal, then verify Claim/Finalize invalidation.
	t1Spec, t1Req, t1Sig := makeClaimForTask(t, pf, gid, t1, "c1", 1, 50)
	lease, err := coord.Claim(t1Req, t1Sig, t1Spec, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := coord.DiscoverGoal(gid, 3); err != nil {
		t.Fatal(err)
	}
	stWarm := coord.Stats()
	if stWarm.CacheEntries != 2 || stWarm.CacheBytes <= 2*cacheEntryOverheadBytes {
		t.Fatalf("expected task + gate caches warm (2 entries), got %+v", stWarm)
	}

	// Disabling gateCache must clear only gateCache (leaving task cache intact).
	coord.SetGateCacheLimits(-1, 0)
	stTaskOnly := coord.Stats()
	if stTaskOnly.CacheEntries != 1 || stTaskOnly.CacheEvictions != 1 || stTaskOnly.CacheBytes <= cacheEntryOverheadBytes {
		t.Fatalf("expected only task cache remaining after gateCache disabled: %+v", stTaskOnly)
	}
	coord.SetGateCacheLimits(0, 0)

	// Finalize invalidates the pre-write entry and warms the committed finalized entry on commit.
	completeTaskAttempt(t, pf, protos, coord, lease, t1Spec, "done", 4)
	stAfterFin := coord.Stats()
	if stAfterFin.CacheEntries != 1 || stAfterFin.CacheBytes <= stTaskOnly.CacheBytes {
		t.Fatalf("Finalize did not warm finalized task entry cleanly: before=%+v after=%+v", stTaskOnly, stAfterFin)
	}
	statusAfterFin, err := coord.StatusAt(gid, t1.ID(), 5)
	if err != nil || statusAfterFin != "accepted" {
		t.Fatalf("StatusAt after Finalize: status=%q err=%v", statusAfterFin, err)
	}
	stAfterFinStatus := coord.Stats()
	if stAfterFinStatus.CacheHits <= stAfterFin.CacheHits || stAfterFinStatus.ReplayValidationOps != stAfterFin.ReplayValidationOps {
		t.Fatalf("expected warm cache hit on StatusAt after Finalize: before=%+v after=%+v", stAfterFin, stAfterFinStatus)
	}

	// DiscoverGoal re-warms gateCache while hitting the warm finalized task cache.
	if _, _, err := coord.DiscoverGoal(gid, 5); err != nil {
		t.Fatal(err)
	}
	if coord.Stats().CacheEntries != 2 {
		t.Fatalf("expected DiscoverGoal to hold task + gate caches (2 entries): %+v", coord.Stats())
	}
	t2 := makeBranchTask(gid, "t2", pf, owner, nil)
	plan, err := goals.View(gid)
	if err != nil {
		t.Fatal(err)
	}
	rev2 := PlanRevision{GoalID: gid, Head: plan.Head, Planner: owner.ID(), RequestID: "r2", Tasks: []TaskSpec{t2}}
	if _, err := goals.Apply(rev2, Sign(pf.owner, PlanSignatureDomain, rev2)); err != nil {
		t.Fatal(err)
	}
	t2Spec, t2Req, t2Sig := makeClaimForTask(t, pf, gid, t2, "c2-1", 1, 45)
	if _, err := coord.Claim(t2Req, t2Sig, t2Spec, 2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := coord.DiscoverGoal(gid, 3); err != nil {
		t.Fatal(err)
	}
	coord.SetGateCacheLimits(-1, 0)
	beforeReclaim := coord.Stats()
	t2Spec2 := t2Spec
	t2Spec2.Generation = 2
	t2Spec2.Nonce = "c2-2"
	t2Spec2.WorkByHeight = 60
	t2Spec2.ReturnByHeight = 80
	t2Spec2.Roles = append([]RoleGrant(nil), t2Spec.Roles...)
	for i := range t2Spec2.Roles {
		t2Spec2.Roles[i].ExpiresAtHeight = 80
	}
	p2, err := NewProtocol(t2Spec2)
	if err != nil {
		t.Fatal(err)
	}
	t2Req2 := ClaimRequest{
		GoalID:             gid,
		TaskID:             t2.ID(),
		WorkerID:           protocolPublic(pf.worker).ID(),
		RequestID:          "c2-2",
		ProtocolID:         p2.View().ID,
		ExpectedGeneration: 1,
		LeaseUntilHeight:   90,
	}
	t2Sig2 := Sign(pf.owner, ClaimSignatureDomain, t2Req2)
	if _, err := coord.Claim(t2Req2, t2Sig2, t2Spec2, 46); err != nil {
		t.Fatal(err)
	}
	afterReclaim := coord.Stats()
	if afterReclaim.CacheEntries != beforeReclaim.CacheEntries || afterReclaim.CacheBytes <= 2*cacheEntryOverheadBytes {
		t.Fatalf("Claim did not warm reclaimed t2 entry in task cache: before=%+v after=%+v", beforeReclaim, afterReclaim)
	}
	curT2, err := coord.Current(gid, t2.ID())
	if err != nil || curT2.Generation != 2 {
		t.Fatalf("Current(t2) after reclaim: lease=%+v err=%v", curT2, err)
	}
	afterCurT2 := coord.Stats()
	if afterCurT2.CacheHits <= afterReclaim.CacheHits || afterCurT2.ReplayValidationOps != afterReclaim.ReplayValidationOps {
		t.Fatalf("expected warm cache hit on Current(t2) after reclaim: before=%+v after=%+v", afterReclaim, afterCurT2)
	}
	// Disabling task cache clears all remaining task entries cleanly.
	coord.SetCacheLimits(-1, 0)
	if stCleared := coord.Stats(); stCleared.CacheEntries != 0 || stCleared.CacheBytes != 0 || stCleared.CacheEvictions <= afterCurT2.CacheEvictions {
		t.Fatalf("SetCacheLimits(-1, 0) did not evict task cache cleanly: before=%+v after=%+v", afterCurT2, stCleared)
	}
}
