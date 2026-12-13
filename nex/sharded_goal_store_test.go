package nex

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestShardedGoalStore_ConfigAndRouting(t *testing.T) {
	if _, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{ShardCount: -1}); !errors.Is(err, ErrInvalidShardConfig) {
		t.Fatalf("negative ShardCount got %v want ErrInvalidShardConfig", err)
	}
	if _, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{ShardCount: MaxShardCount + 1}); !errors.Is(err, ErrInvalidShardConfig) {
		t.Fatalf("oversized ShardCount got %v want ErrInvalidShardConfig", err)
	}
	if _, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{MaxShardBytes: maxCheckpoint}); !errors.Is(err, ErrInvalidShardConfig) {
		t.Fatalf("MaxShardBytes >= 16MiB got %v want ErrInvalidShardConfig", err)
	}
	if _, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{MaxShardBytes: 64}); !errors.Is(err, ErrInvalidShardConfig) {
		t.Fatalf("tiny MaxShardBytes got %v want ErrInvalidShardConfig", err)
	}

	s, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{})
	if err != nil {
		t.Fatalf("OpenMemoryShardedGoalStore default: %v", err)
	}
	if s.ShardCount() != DefaultShardCount {
		t.Fatalf("default ShardCount = %d, want %d", s.ShardCount(), DefaultShardCount)
	}

	// Verify shardForTask determinism and uniform distribution.
	counts := make([]int, DefaultShardCount)
	for i := 0; i < 6400; i++ {
		id := fmt.Sprintf("task-%05d", i)
		sh := s.ShardForTask(id)
		if sh != shardForTask(id, DefaultShardCount) || sh < 0 || sh >= DefaultShardCount {
			t.Fatalf("invalid deterministic shard %d for %s", sh, id)
		}
		counts[sh]++
	}
	for i, c := range counts {
		if c < 40 || c > 180 {
			t.Fatalf("shard %d skewed count %d out of 6400", i, c)
		}
	}

	// Verify invalid task IDs & self-dependencies fail closed.
	if err := s.PutTask(ShardedTask{ID: ""}); !errors.Is(err, ErrTaskSpec) {
		t.Fatalf("empty task ID got %v want ErrTaskSpec", err)
	}
	if err := s.PutTask(ShardedTask{ID: "self-loop", Dependencies: []string{"self-loop"}}); !errors.Is(err, ErrTaskSpec) {
		t.Fatalf("self dependency got %v want ErrTaskSpec", err)
	}
	if err := s.PutTask(ShardedTask{ID: "bad-state", State: ShardedTaskCompleted}); !errors.Is(err, ErrTaskSpec) {
		t.Fatalf("pre-completed task got %v want ErrTaskSpec", err)
	}
	// Verify in-batch cycles (2-node and 3-node) fail closed without mutating the store.
	if err := s.PutTasksBatch([]ShardedTask{
		{ID: "cyc-a", Dependencies: []string{"cyc-b"}},
		{ID: "cyc-b", Dependencies: []string{"cyc-a"}},
	}); !errors.Is(err, ErrTaskSpec) {
		t.Fatalf("2-node in-batch cycle got %v want ErrTaskSpec", err)
	}
	if err := s.PutTasksBatch([]ShardedTask{
		{ID: "cyc-1", Dependencies: []string{"cyc-3"}},
		{ID: "cyc-2", Dependencies: []string{"cyc-1"}},
		{ID: "cyc-3", Dependencies: []string{"cyc-2"}},
	}); !errors.Is(err, ErrTaskSpec) {
		t.Fatalf("3-node in-batch cycle got %v want ErrTaskSpec", err)
	}
	if s.TaskCount() != 0 {
		t.Fatalf("rejected cycle batches leaked tasks: count=%d", s.TaskCount())
	}
}

func TestShardedGoalStore_AllBackendsLifecycleAndCompaction(t *testing.T) {
	t.Parallel()
	runLifecycle := func(t *testing.T, name string, openFn func(t *testing.T) *ShardedGoalStore) {
		t.Run(name, func(t *testing.T) {
			s := openFn(t)
			t.Cleanup(func() { _ = s.Close() })

			// Insert child BEFORE parent in the same batch + cross-batch forward dep + TaskSpec adapter.
			idOwner, _ := NewIdentity()
			pubOwner, _ := idOwner.Public()
			spec := TaskSpec{
				GoalID:            Hash("goal-1"),
				Nonce:             "spec-nonce",
				Purpose:           "verify TaskSpec adapter",
				Scope:             "nex/v3",
				SpecificationHash: Hash("s"),
				AcceptanceHash:    Hash("a"),
				FailurePolicyHash: Hash("f"),
				Authority:         pubOwner,
				Outputs:           []string{"out"},
			}
			specTask := ShardedTaskFromSpec(spec)

			err := s.PutTasksBatch([]ShardedTask{
				{ID: "t-join", Dependencies: []string{"t-branch-a", "t-branch-b"}},
				{ID: "t-branch-b", PlannedDeps: []ShardedTaskDep{{TaskID: "t-root", Outcome: TaskRejected}}},
				{ID: "t-branch-a", Dependencies: []string{"t-root"}},
				{ID: "t-root"},
				specTask,
			})
			if err != nil {
				t.Fatalf("PutTasksBatch: %v", err)
			}
			if got := s.ReadyCount(); got != 2 {
				t.Fatalf("ReadyCount after batch = %d, want 2 (t-root, specTask)", got)
			}
			if deg, ok := s.InDegree("t-join"); !ok || deg != 2 {
				t.Fatalf("InDegree(t-join) = %d,%v want 2,true", deg, ok)
			}
			// Duplicate put fails closed.
			if err := s.PutTask(ShardedTask{ID: "t-root"}); !errors.Is(err, ErrExists) {
				t.Fatalf("duplicate PutTask got %v want ErrExists", err)
			}
			// Completing pending task with unsatisfied deps fails closed.
			if _, err := s.CompleteTask("t-join", TaskAccepted, ""); !errors.Is(err, ErrTaskDependency) {
				t.Fatalf("CompleteTask pending got %v want ErrTaskDependency", err)
			}

			// Dequeue 1 task via ReadyDequeue.
			first, ok, err := s.ReadyDequeue()
			if err != nil || !ok {
				t.Fatalf("ReadyDequeue: ok=%v err=%v", ok, err)
			}
			if first.ID != "t-root" {
				t.Fatalf("first ready task = %q, want t-root", first.ID)
			}
			if s.ReadyCount() != 1 {
				t.Fatalf("ReadyCount after 1 dequeue = %d, want 1", s.ReadyCount())
			}

			// Cold reload while t-root is dequeued and specTask is still ready in queue!
			reopened, err := s.Reopen()
			if err != nil {
				t.Fatalf("Reopen 1: %v", err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			if reopened.ReadyCount() != 1 {
				t.Fatalf("reopened ReadyCount = %d, want 1", reopened.ReadyCount())
			}
			gotRoot, err := reopened.GetTask("t-root")
			if err != nil || gotRoot.State != ShardedTaskDequeued {
				t.Fatalf("reopened t-root = %+v err=%v, want dequeued", gotRoot, err)
			}

			// Complete t-root -> unlocks t-branch-a (wants TaskAccepted), NOT t-branch-b (wants TaskRejected).
			unlocked, err := reopened.CompleteTask("t-root", TaskAccepted, Hash("root-ok"))
			if err != nil {
				t.Fatalf("CompleteTask(t-root): %v", err)
			}
			if len(unlocked) != 1 || unlocked[0] != "t-branch-a" {
				t.Fatalf("unlocked = %v, want [t-branch-a]", unlocked)
			}
			// Double complete fails closed.
			if _, err := reopened.CompleteTask("t-root", TaskAccepted, Hash("root-ok")); !errors.Is(err, ErrTaskClosed) {
				t.Fatalf("double CompleteTask got %v want ErrTaskClosed", err)
			}

			// Compact individual shard + all shards, then Reopen again.
			if err := reopened.CompactShard(reopened.ShardForTask("t-root")); err != nil {
				t.Fatalf("CompactShard: %v", err)
			}
			if err := reopened.CompactAll(); err != nil {
				t.Fatalf("CompactAll: %v", err)
			}
			reopened2, err := reopened.Reopen()
			if err != nil {
				t.Fatalf("Reopen 2: %v", err)
			}
			t.Cleanup(func() { _ = reopened2.Close() })
			if reopened2.ReadyCount() != 2 {
				t.Fatalf("reopened2 ReadyCount = %d, want 2 (specTask, t-branch-a)", reopened2.ReadyCount())
			}
			batch, err := reopened2.ReadyBatch(10)
			if err != nil || len(batch) != 2 {
				t.Fatalf("ReadyBatch = %d err=%v, want 2", len(batch), err)
			}
			if st := reopened2.Stats(); st.TotalTasks != 5 || st.CompletedTasks != 1 || st.DequeuedTasks != 2 || st.PendingTasks != 2 {
				t.Fatalf("unexpected stats after reopen2: %+v", st)
			}
		})
	}

	key := randomTestKey(t)
	runLifecycle(t, "Memory", func(t *testing.T) *ShardedGoalStore {
		s, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{ShardCount: 8})
		if err != nil {
			t.Fatal(err)
		}
		return s
	})

	runLifecycle(t, "LocalAEAD", func(t *testing.T) *ShardedGoalStore {
		s, err := OpenLocalShardedGoalStore(filepath.Join(t.TempDir(), "sharded-local"), key, ShardedGoalStoreConfig{ShardCount: 8})
		if err != nil {
			t.Fatal(err)
		}
		return s
	})

	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		runLifecycle(t, "SQL_"+string(dialect), func(t *testing.T) *ShardedGoalStore {
			db, backing := newTestSQLDB(t, dialect)
			readDB := openPeerSQLDB(t, backing)
			s, err := OpenSQLShardedGoalStoreWithReadDB(context.Background(), db, readDB, dialect, "sharded-lifecycle", key, ShardedGoalStoreConfig{ShardCount: 8})
			if err != nil {
				t.Fatal(err)
			}
			return s
		})
	})
}

func TestShardedGoalStore_SQLReadDBLockFreeAndPostgresStrict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	key := randomTestKey(t)

	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		db, backing := newTestSQLDB(t, dialect)
		readDB := openPeerSQLDB(t, backing)
		s, err := OpenSQLShardedGoalStoreWithReadDB(ctx, db, readDB, dialect, "sharded-readdb", key, ShardedGoalStoreConfig{ShardCount: 16})
		if err != nil {
			t.Fatalf("OpenSQLShardedGoalStoreWithReadDB(%s): %v", dialect, err)
		}
		tasks := make([]ShardedTask, 64)
		for i := range tasks {
			tasks[i] = ShardedTask{ID: fmt.Sprintf("sql-task-%03d", i)}
		}
		if err := s.PutTasksBatch(tasks); err != nil {
			t.Fatalf("PutTasksBatch: %v", err)
		}
		if err := s.CompactAll(); err != nil {
			t.Fatalf("CompactAll: %v", err)
		}

		// Measure metrics before cold Reopen & ReadShard; readDB must perform zero write locks.
		before := backing.metrics()
		reopened, err := s.Reopen()
		if err != nil {
			t.Fatalf("Reopen: %v", err)
		}
		shardTasks, err := reopened.ReadShard(0)
		if err != nil {
			t.Fatalf("ReadShard(0): %v", err)
		}
		if len(shardTasks) == 0 && reopened.TaskCount() != 64 {
			t.Fatalf("unexpected task count after reopen: %d", reopened.TaskCount())
		}
		after := backing.metrics()

		if after.readOnlyTxs <= before.readOnlyTxs || after.readOnlyQueries <= before.readOnlyQueries {
			t.Fatalf("expected readDB ReadOnly transactions/queries on %s: before=%+v after=%+v", dialect, before, after)
		}
		if after.sqliteWriteLocks != before.sqliteWriteLocks || after.advisoryLocks != before.advisoryLocks {
			t.Fatalf("expected ZERO write locks during readDB Reopen/ReadShard on %s: before=%+v after=%+v", dialect, before, after)
		}

		// Toggle SetReadDB(nil) -> falls back to write handle cleanly.
		reopened.SetReadDB(nil)
		if _, err := reopened.ReadShard(1); err != nil {
			t.Fatalf("ReadShard after SetReadDB(nil): %v", err)
		}
	})

	// Strict PostgreSQL audit driver verification (placeholder numbering, BYTEA, pg_advisory_xact_lock, MVCC ReadOnly).
	pgStrict, writeDB, readDB := newNX6PGStrictDB(t)
	s, err := OpenSQLShardedGoalStoreWithReadDB(ctx, writeDB, readDB, SQLDialectPostgres, "nx6-sharded", key, ShardedGoalStoreConfig{ShardCount: 8})
	if err != nil {
		t.Fatalf("strict PG open: %v", err)
	}
	if err := s.PutTasksBatch([]ShardedTask{{ID: "pg-1"}, {ID: "pg-2", Dependencies: []string{"pg-1"}}}); err != nil {
		t.Fatalf("strict PG PutTasksBatch: %v", err)
	}
	if err := s.CompactAll(); err != nil {
		t.Fatalf("strict PG CompactAll: %v", err)
	}
	reopened, err := s.Reopen()
	if err != nil {
		t.Fatalf("strict PG Reopen: %v", err)
	}
	if reopened.TaskCount() != 2 || reopened.ReadyCount() != 1 {
		t.Fatalf("strict PG counts: tasks=%d ready=%d", reopened.TaskCount(), reopened.ReadyCount())
	}
	if pgStrict.nonTxOps.Load() != 0 {
		t.Fatalf("expected 0 non-tx queries on strict PG, got %d", pgStrict.nonTxOps.Load())
	}
	if pgStrict.readOnlyTxs.Load() == 0 || pgStrict.rowLocks.Load() == 0 {
		t.Fatalf("expected both readOnlyTxs (%d) and advisory rowLocks (%d) on strict PG", pgStrict.readOnlyTxs.Load(), pgStrict.rowLocks.Load())
	}
}

func TestShardedGoalStore_LocalAEADTamperAndBounds(t *testing.T) {
	t.Parallel()
	key := randomTestKey(t)
	wrongKey := randomTestKey(t)
	dir := filepath.Join(t.TempDir(), "tamper-shards")

	s, err := OpenLocalShardedGoalStore(dir, key, ShardedGoalStoreConfig{
		ShardCount:    4,
		MaxShardBytes: 1024,
	})
	if err != nil {
		t.Fatalf("OpenLocalShardedGoalStore: %v", err)
	}

	// Pick two tasks routing to shard 0 to verify per-shard MaxShardBytes bound enforcement.
	var shard0Tasks []ShardedTask
	for i := 0; len(shard0Tasks) < 16; i++ {
		id := fmt.Sprintf("bound-task-%04d", i)
		if shardForTask(id, 4) == 0 {
			shard0Tasks = append(shard0Tasks, ShardedTask{ID: id, Purpose: "0123456789abcdef0123456789abcdef0123456789abcdef"})
		}
	}
	if err := s.PutTask(shard0Tasks[0]); err != nil {
		t.Fatalf("PutTask initial: %v", err)
	}
	if err := s.PutTasksBatch(shard0Tasks[1:]); !errors.Is(err, ErrShardTooLarge) {
		t.Fatalf("overflowing shard 0 got %v, want ErrShardTooLarge", err)
	}
	_ = s.Close()

	// Wrong key fails closed on Reopen.
	if _, err := OpenLocalShardedGoalStore(dir, wrongKey, ShardedGoalStoreConfig{ShardCount: 4}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("wrong key open got %v, want ErrCorruptStore", err)
	}
	// Mismatched ShardCount fails closed.
	if _, err := OpenLocalShardedGoalStore(dir, key, ShardedGoalStoreConfig{ShardCount: 8}); !errors.Is(err, ErrInvalidShardConfig) {
		t.Fatalf("mismatched shard count got %v, want ErrInvalidShardConfig", err)
	}

	// Corrupt a byte in shard_0000.log -> must fail closed with ErrCorruptStore.
	logPath := filepath.Join(dir, "shard_0000.log")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", logPath, err)
	}
	corrupted := append([]byte(nil), raw...)
	corrupted[len(corrupted)-1] ^= 0xff
	if err := os.WriteFile(logPath, corrupted, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocalShardedGoalStore(dir, key, ShardedGoalStoreConfig{ShardCount: 4}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("tampered log got %v, want ErrCorruptStore", err)
	}

	// Restore valid log, then truncate tail frame -> must fail closed with ErrCorruptStore.
	if err := os.WriteFile(logPath, raw[:len(raw)-5], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocalShardedGoalStore(dir, key, ShardedGoalStoreConfig{ShardCount: 4}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("truncated log got %v, want ErrCorruptStore", err)
	}

	// Verify log frame cross-shard splicing check using a fresh store:
	// moving shard_0000.log to shard_0001.log must fail AEAD AAD check.
	dir2 := filepath.Join(t.TempDir(), "splice-shards")
	s2, err := OpenLocalShardedGoalStore(dir2, key, ShardedGoalStoreConfig{ShardCount: 4})
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.PutTask(shard0Tasks[0]); err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()
	srcBytes, err := os.ReadFile(filepath.Join(dir2, "shard_0000.log"))
	if err != nil {
		t.Fatal(err)
	}
	// Replace seq or copy raw shard_0000.log to shard_0001.log; AAD mismatch must trigger ErrCorruptStore.
	if err := os.WriteFile(filepath.Join(dir2, "shard_0001.log"), srcBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocalShardedGoalStore(dir2, key, ShardedGoalStoreConfig{ShardCount: 4}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("cross-shard spliced log got %v, want ErrCorruptStore", err)
	}

	// Also test frame length tampering.
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], 99999999)
	copy(srcBytes[len(shardedLogHeader):len(shardedLogHeader)+4], lenBuf[:])
	if err := os.WriteFile(filepath.Join(dir2, "shard_0001.log"), srcBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocalShardedGoalStore(dir2, key, ShardedGoalStoreConfig{ShardCount: 4}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("oversized frame header got %v, want ErrCorruptStore", err)
	}
}

func TestShardedGoalStore_MultiShardBatchAtomicityOnErrShardTooLarge(t *testing.T) {
	t.Parallel()
	// Reproduces and verifies fix for multi-shard ErrShardTooLarge partial commit / Seq reuse
	// across Memory, LocalAEAD, SQL_postgres, and SQL_sqlite backends for PutTasksBatch,
	// ReadyBatch, and CompleteTasksBatch.
	pickShardTasks := func(shardCount, targetShard, count int, prefix, purpose string) []ShardedTask {
		out := make([]ShardedTask, 0, count)
		for i := 0; len(out) < count; i++ {
			id := fmt.Sprintf("%s-%04d", prefix, i)
			if shardForTask(id, shardCount) == targetShard {
				out = append(out, ShardedTask{ID: id, Purpose: purpose})
			}
		}
		return out
	}

	runAtomicity := func(t *testing.T, name string, openFn func(t *testing.T, maxBytes int) *ShardedGoalStore) {
		t.Run(name, func(t *testing.T) {
			const (
				shardCount = 2
				maxBytes   = 640
			)
			s := openFn(t, maxBytes)
			t.Cleanup(func() { _ = s.Close() })

			// 1. PutTasksBatch atomicity: fill shard 0 until the next task X->0 exceeds maxBytes,
			// while shard 1 remains empty and has room for Y->1.
			shard0Fillers := pickShardTasks(shardCount, 0, 12, "s0-fill", "0123456789abcdef0123456789abcdef0123456789abcdef")
			var filled0 []ShardedTask
			var overflowX ShardedTask
			foundOverflow := false
			for _, cand := range shard0Fillers {
				err := s.PutTask(cand)
				if errors.Is(err, ErrShardTooLarge) {
					overflowX = cand
					foundOverflow = true
					break
				}
				if err != nil {
					t.Fatalf("fill PutTask(%s): %v", cand.ID, err)
				}
				filled0 = append(filled0, cand)
			}
			if !foundOverflow || len(filled0) == 0 {
				t.Fatalf("failed to reach shard 0 bound: filled=%d found=%v", len(filled0), foundOverflow)
			}

			shard1Tasks := pickShardTasks(shardCount, 1, 4, "s1-ok", "small")
			yTask := shard1Tasks[0]

			// Test BOTH batch input orders: [X->0, Y->1] and [Y->1, X->0].
			for _, batch := range [][]ShardedTask{{overflowX, yTask}, {yTask, overflowX}} {
				if err := s.PutTasksBatch(batch); !errors.Is(err, ErrShardTooLarge) {
					t.Fatalf("multi-shard PutTasksBatch got %v, want ErrShardTooLarge", err)
				}
				if _, err := s.GetTask(yTask.ID); !errors.Is(err, ErrNotFound) {
					t.Fatalf("failed batch leaked %s into RAM: err=%v", yTask.ID, err)
				}
				sh1, err := s.ReadShard(1)
				if err != nil || len(sh1) != 0 {
					t.Fatalf("failed batch partially wrote shard 1: tasks=%d err=%v", len(sh1), err)
				}
			}

			// Subsequent single-shard PutTask(Y) MUST succeed without Seq collision and survive cold Reopen.
			if err := s.PutTask(yTask); err != nil {
				t.Fatalf("PutTask(Y) after failed multi-shard batch failed: %v", err)
			}
			reopened, err := s.Reopen()
			if err != nil {
				t.Fatalf("Reopen after failed batch + PutTask(Y) failed (possible duplicate Seq): %v", err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			if reopened.TaskCount() != len(filled0)+1 {
				t.Fatalf("reopened TaskCount = %d, want %d", reopened.TaskCount(), len(filled0)+1)
			}
			if _, err := reopened.GetTask(yTask.ID); err != nil {
				t.Fatalf("reopened GetTask(Y): %v", err)
			}
			if _, err := reopened.GetTask(overflowX.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("reopened GetTask(X) got %v, want ErrNotFound", err)
			}

			// 2. ReadyBatch & CompleteTasksBatch atomicity: pad shard 0 right up to the bound so
			// multi-shard ReadyBatch and CompleteTasksBatch hitting shard 0 fail with ErrShardTooLarge
			// without partially modifying shard 1.
			pad0 := pickShardTasks(shardCount, 0, 20, "s0-pad-xxxxxxxxxxxxxxxxxxxxxxxx", "a")
			for _, p := range pad0 {
				if err := reopened.PutTask(p); errors.Is(err, ErrShardTooLarge) {
					break
				} else if err != nil {
					t.Fatalf("pad0 PutTask(%s): %v", p.ID, err)
				}
			}

			// Multi-shard ReadyBatch attempting to dequeue all ready tasks across shard 0 + shard 1
			// must fail with ErrShardTooLarge without partially dequeuing shard 1.
			preReady := reopened.ReadyCount()
			if _, err := reopened.ReadyBatch(preReady); !errors.Is(err, ErrShardTooLarge) {
				t.Fatalf("multi-shard ReadyBatch got %v, want ErrShardTooLarge", err)
			}
			if reopened.ReadyCount() != preReady {
				t.Fatalf("ReadyCount mutated on failed ReadyBatch: got %d want %d", reopened.ReadyCount(), preReady)
			}
			gotYPre, err := reopened.GetTask(yTask.ID)
			if err != nil || gotYPre.State != ShardedTaskReady {
				t.Fatalf("shard 1 task %s state changed on failed ReadyBatch: %+v err=%v", yTask.ID, gotYPre, err)
			}

			// Multi-shard CompleteTasksBatch with a large digest on shard 0 + normal digest on shard 1.
			largeHex := fmt.Sprintf("%0256x", 1)
			if _, err := reopened.CompleteTasksBatch([]ShardedTaskCompletion{
				{TaskID: yTask.ID, Outcome: TaskAccepted, ResultDigest: "ok-1"},
				{TaskID: filled0[0].ID, Outcome: TaskAccepted, ResultDigest: largeHex},
			}); !errors.Is(err, ErrShardTooLarge) {
				t.Fatalf("multi-shard CompleteTasksBatch got %v, want ErrShardTooLarge", err)
			}
			if reopened.ReadyCount() != preReady {
				t.Fatalf("ReadyCount mutated on failed CompleteTasksBatch: got %d want %d", reopened.ReadyCount(), preReady)
			}
			gotY, err := reopened.GetTask(yTask.ID)
			if err != nil || gotY.State != ShardedTaskReady {
				t.Fatalf("shard 1 task %s state changed on failed CompleteTasksBatch: %+v err=%v", yTask.ID, gotY, err)
			}

			// Now completing ONLY shard 1's task Y must succeed and Reopen cleanly with zero duplicate Seq!
			if _, err := reopened.CompleteTask(yTask.ID, TaskAccepted, "ok-1"); err != nil {
				t.Fatalf("CompleteTask(Y) after failed multi-shard batch: %v", err)
			}
			reopened2, err := reopened.Reopen()
			if err != nil {
				t.Fatalf("Reopen after failed CompleteTasksBatch + CompleteTask(Y): %v", err)
			}
			t.Cleanup(func() { _ = reopened2.Close() })
			gotY2, err := reopened2.GetTask(yTask.ID)
			if err != nil || gotY2.State != ShardedTaskCompleted || gotY2.Outcome != TaskAccepted {
				t.Fatalf("reopened2 Y state = %+v err=%v, want completed/accepted", gotY2, err)
			}
		})
	}

	key := randomTestKey(t)
	runAtomicity(t, "Memory", func(t *testing.T, maxBytes int) *ShardedGoalStore {
		s, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{ShardCount: 2, MaxShardBytes: maxBytes})
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
	runAtomicity(t, "LocalAEAD", func(t *testing.T, maxBytes int) *ShardedGoalStore {
		s, err := OpenLocalShardedGoalStore(filepath.Join(t.TempDir(), "atomic-local"), key, ShardedGoalStoreConfig{ShardCount: 2, MaxShardBytes: maxBytes})
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		runAtomicity(t, "SQL_"+string(dialect), func(t *testing.T, maxBytes int) *ShardedGoalStore {
			db, backing := newTestSQLDB(t, dialect)
			readDB := openPeerSQLDB(t, backing)
			s, err := OpenSQLShardedGoalStoreWithReadDB(context.Background(), db, readDB, dialect, "atomic-sql", key, ShardedGoalStoreConfig{ShardCount: 2, MaxShardBytes: maxBytes})
			if err != nil {
				t.Fatal(err)
			}
			return s
		})
	})
}

func TestShardedGoalStore_SQLBatchAtomicRollbackOnWriteAndCommitFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	key := randomTestKey(t)

	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		db, backing := newTestSQLDB(t, dialect)
		readDB := openPeerSQLDB(t, backing)
		s, err := OpenSQLShardedGoalStoreWithReadDB(ctx, db, readDB, dialect, "sql-rollback", key, ShardedGoalStoreConfig{ShardCount: 4})
		if err != nil {
			t.Fatalf("OpenSQLShardedGoalStoreWithReadDB(%s): %v", dialect, err)
		}

		batch := make([]ShardedTask, 16)
		for i := range batch {
			batch[i] = ShardedTask{ID: fmt.Sprintf("rb-task-%02d", i)}
		}

		// 1. Injected write error mid-transaction must roll back ALL touched shards atomically.
		backing.setFailNextWrite(errors.New("injected SQL mid-batch write error"))
		if err := s.PutTasksBatch(batch); err == nil {
			t.Fatal("expected injected SQL write error, got nil")
		}
		if s.TaskCount() != 0 {
			t.Fatalf("TaskCount after failed write = %d, want 0", s.TaskCount())
		}
		for sh := 0; sh < 4; sh++ {
			if rows, err := s.ReadShard(sh); err != nil || len(rows) != 0 {
				t.Fatalf("shard %d leaked %d rows after rolled-back write (err=%v)", sh, len(rows), err)
			}
		}

		// 2. Injected commit error returns ErrCommitUncertain, sets sticky s.failed until Reopen
		// so Seq numbers are never blindly reused across uncertain commit outcomes.
		backing.setFailNextCommit(errors.New("injected SQL commit failure"))
		if err := s.PutTasksBatch(batch); !errors.Is(err, ErrCommitUncertain) {
			t.Fatalf("expected ErrCommitUncertain on commit error, got %v", err)
		}
		if s.TaskCount() != 0 {
			t.Fatalf("TaskCount after failed commit = %d, want 0", s.TaskCount())
		}
		// Sticky failure blocks further mutations on stale handle until Reopen.
		if err := s.PutTasksBatch(batch); !errors.Is(err, ErrCommitUncertain) {
			t.Fatalf("expected sticky ErrCommitUncertain before Reopen, got %v", err)
		}

		// 3. Reopen clears sticky state from durable ground truth; retry batch + concurrent readDB reads.
		reopened0, err := s.Reopen()
		if err != nil {
			t.Fatalf("Reopen after ErrCommitUncertain failed: %v", err)
		}
		if err := reopened0.PutTasksBatch(batch); err != nil {
			t.Fatalf("retry PutTasksBatch on reopened store failed: %v", err)
		}

		// Concurrent lock-free ReadShard on readDB alongside writes must not race or corrupt size accounting.
		doneCh := make(chan struct{})
		readErrs := make(chan error, 8)
		go func() {
			defer close(readErrs)
			for {
				select {
				case <-doneCh:
					return
				default:
					for sh := 0; sh < 4; sh++ {
						if _, rerr := reopened0.ReadShard(sh); rerr != nil {
							readErrs <- rerr
							return
						}
					}
				}
			}
		}()
		for w := 0; w < 8; w++ {
			if err := reopened0.PutTask(ShardedTask{ID: fmt.Sprintf("conc-w-%02d", w)}); err != nil {
				close(doneCh)
				t.Fatalf("concurrent PutTask(%d): %v", w, err)
			}
		}
		close(doneCh)
		for rerr := range readErrs {
			if rerr != nil {
				t.Fatalf("concurrent ReadShard error: %v", rerr)
			}
		}

		reopened, err := reopened0.Reopen()
		if err != nil {
			t.Fatalf("Reopen after concurrent writes failed: %v", err)
		}
		wantTotal := len(batch) + 8
		if reopened.TaskCount() != wantTotal || reopened.ReadyCount() != wantTotal {
			t.Fatalf("unexpected reopened counts: tasks=%d ready=%d want %d", reopened.TaskCount(), reopened.ReadyCount(), wantTotal)
		}
		// Verify recorded byte sizes match fresh cold-load byte sizes (no ReadShard double-counting).
		stBefore := reopened0.Stats()
		stAfter := reopened.Stats()
		for sh := 0; sh < 4; sh++ {
			if stBefore.PerShardBytes[sh] != stAfter.PerShardBytes[sh] {
				t.Fatalf("shard %d byte-size accounting drift: before=%d after=%d", sh, stBefore.PerShardBytes[sh], stAfter.PerShardBytes[sh])
			}
		}
	})
}

func TestShardedGoalStore_100KTasks(t *testing.T) {
	t.Parallel()
	const (
		totalTasks   = 100_000
		tier0Roots   = 10_000
		tier1Fanout  = 40_000
		tier2Chain   = 40_000
		tier3Join    = 10_000
		batchSize    = 50_000
		dequeueBatch = 50_000
	)
	key := randomTestKey(t)
	dir := filepath.Join(t.TempDir(), "scale-100k")
	// Use default 64 shards and default 8 MiB per-shard ceiling (<< 16 MiB maxCheckpoint).
	// Disable per-frame fsync in the 100k scale test so multi-agent disk journal contention
	// does not inflate -race runtime; durability fsync paths are covered in lifecycle/tamper tests.
	store, err := OpenLocalShardedGoalStore(dir, key, ShardedGoalStoreConfig{
		ShardCount:  DefaultShardCount,
		DisableSync: true,
	})
	if err != nil {
		t.Fatalf("OpenLocalShardedGoalStore(100k): %v", err)
	}
	defer func() { _ = store.Close() }()

	taskID := func(i int) string {
		return fmt.Sprintf("t%06d", i)
	}
	goalID := Hash("scale-100k-goal")

	allTasks := make([]ShardedTask, totalTasks)
	for i := 0; i < totalTasks; i++ {
		var deps []string
		switch {
		case i < tier0Roots:
			// Root tasks (no dependencies).
		case i < tier0Roots+tier1Fanout:
			// 4x fan-out from roots.
			parent := (i - tier0Roots) % tier0Roots
			deps = []string{taskID(parent)}
		case i < tier0Roots+tier1Fanout+tier2Chain:
			// 1:1 dependency chain from tier1.
			parent := tier0Roots + (i - (tier0Roots + tier1Fanout))
			deps = []string{taskID(parent)}
		default:
			// Multi-parent join from tier2.
			idx := i - (tier0Roots + tier1Fanout + tier2Chain)
			base := tier0Roots + tier1Fanout + idx*4
			deps = []string{taskID(base), taskID(base + 1), taskID(base + 2), taskID(base + 3)}
		}
		allTasks[i] = ShardedTask{
			ID:           taskID(i),
			GoalID:       goalID,
			Dependencies: deps,
		}
	}

	tStart := time.Now()
	for off := 0; off < totalTasks; off += batchSize {
		end := off + batchSize
		if end > totalTasks {
			end = totalTasks
		}
		if err := store.PutTasksBatch(allTasks[off:end]); err != nil {
			t.Fatalf("PutTasksBatch[%d:%d]: %v", off, end, err)
		}
	}
	ingestDur := time.Since(tStart)

	if store.TaskCount() != totalTasks {
		t.Fatalf("TaskCount = %d, want %d", store.TaskCount(), totalTasks)
	}
	if store.ReadyCount() != tier0Roots {
		t.Fatalf("initial ReadyCount = %d, want %d", store.ReadyCount(), tier0Roots)
	}

	// Verify uniform shard partitioning and strictly bounded per-shard payloads (<< 16 MiB).
	ingestStats := store.Stats()
	if ingestStats.MaxShardBytes >= maxCheckpoint || ingestStats.MaxShardBytes >= 4<<20 {
		t.Fatalf("MaxShardBytes too large: %d (maxCheckpoint=%d)", ingestStats.MaxShardBytes, maxCheckpoint)
	}
	for sh, cnt := range ingestStats.PerShardTasks {
		if cnt < 1200 || cnt > 2000 {
			t.Fatalf("shard %d unexpected task count %d (expected ~1562)", sh, cnt)
		}
	}

	// Single-item O(1) ReadyDequeue + CompleteTask spot check before wave execution.
	deqStart := time.Now()
	singleTask, ok, err := store.ReadyDequeue()
	singleDeqDur := time.Since(deqStart)
	if err != nil || !ok {
		t.Fatalf("ReadyDequeue spot check failed: ok=%v err=%v", ok, err)
	}
	if _, err := store.CompleteTask(singleTask.ID, TaskAccepted, Hash(singleTask.ID)); err != nil {
		t.Fatalf("CompleteTask spot check failed: %v", err)
	}
	completedCount := 1

	// Drain tier0 + tier1 (first ~50,000 tasks), then test mid-flight CompactAll + cold Reopen!
	var midCompactDur, midReopenDur time.Duration
	waveStart := time.Now()
	for completedCount < tier0Roots+tier1Fanout {
		batch, err := store.ReadyBatch(dequeueBatch)
		if err != nil {
			t.Fatalf("ReadyBatch: %v", err)
		}
		if len(batch) == 0 {
			t.Fatalf("stalled with completed=%d, ready=%d", completedCount, store.ReadyCount())
		}
		// Leave half of a batch dequeued right before mid-flight Reopen to verify dequeued persistence!
		if completedCount >= tier0Roots && len(batch) > 100 {
			midCut := len(batch) / 2
			doneBatch := make([]ShardedTaskCompletion, midCut)
			for i := 0; i < midCut; i++ {
				doneBatch[i] = ShardedTaskCompletion{TaskID: batch[i].ID, Outcome: TaskAccepted, ResultDigest: Hash(batch[i].ID)}
			}
			if _, err := store.CompleteTasksBatch(doneBatch); err != nil {
				t.Fatalf("CompleteTasksBatch mid: %v", err)
			}
			completedCount += midCut

			preStats := store.Stats()
			preReady := store.ReadyCount()
			mcStart := time.Now()
			if err := store.CompactAll(); err != nil {
				t.Fatalf("mid-flight CompactAll: %v", err)
			}
			midCompactDur = time.Since(mcStart)
			compactStats := store.Stats()
			if compactStats.MaxShardBytes >= maxCheckpoint {
				t.Fatalf("post-compact MaxShardBytes=%d >= 16MiB", compactStats.MaxShardBytes)
			}

			mrStart := time.Now()
			reloaded, err := store.Reopen()
			midReopenDur = time.Since(mrStart)
			if err != nil {
				t.Fatalf("mid-flight Reopen: %v", err)
			}
			_ = store.Close()
			store = reloaded

			postStats := store.Stats()
			if postStats.TotalTasks != preStats.TotalTasks ||
				postStats.CompletedTasks != preStats.CompletedTasks ||
				postStats.DequeuedTasks != preStats.DequeuedTasks ||
				postStats.ReadyTasks != preStats.ReadyTasks ||
				postStats.PendingTasks != preStats.PendingTasks ||
				store.ReadyCount() != preReady {
				t.Fatalf("mid-flight cold reload state mismatch: before=%+v (ready=%d) after=%+v (ready=%d)",
					preStats, preReady, postStats, store.ReadyCount())
			}

			// Complete the in-flight dequeued tasks from before Reopen!
			remBatch := make([]ShardedTaskCompletion, len(batch)-midCut)
			for i := midCut; i < len(batch); i++ {
				remBatch[i-midCut] = ShardedTaskCompletion{TaskID: batch[i].ID, Outcome: TaskAccepted, ResultDigest: Hash(batch[i].ID)}
			}
			if _, err := store.CompleteTasksBatch(remBatch); err != nil {
				t.Fatalf("CompleteTasksBatch post-reopen remainder: %v", err)
			}
			completedCount += len(remBatch)
			break
		}

		doneBatch := make([]ShardedTaskCompletion, len(batch))
		for i, task := range batch {
			doneBatch[i] = ShardedTaskCompletion{TaskID: task.ID, Outcome: TaskAccepted, ResultDigest: Hash(task.ID)}
		}
		if _, err := store.CompleteTasksBatch(doneBatch); err != nil {
			t.Fatalf("CompleteTasksBatch: %v", err)
		}
		completedCount += len(doneBatch)
	}

	// Drain remaining tiers to completion (all 100,000 tasks).
	for completedCount < totalTasks {
		batch, err := store.ReadyBatch(dequeueBatch)
		if err != nil {
			t.Fatalf("ReadyBatch drain: %v", err)
		}
		if len(batch) == 0 {
			t.Fatalf("unexpected empty ReadyBatch at completed=%d/%d (stats=%+v)", completedCount, totalTasks, store.Stats())
		}
		doneBatch := make([]ShardedTaskCompletion, len(batch))
		for i, task := range batch {
			doneBatch[i] = ShardedTaskCompletion{TaskID: task.ID, Outcome: TaskAccepted, ResultDigest: Hash(task.ID)}
		}
		if _, err := store.CompleteTasksBatch(doneBatch); err != nil {
			t.Fatalf("CompleteTasksBatch drain: %v", err)
		}
		completedCount += len(doneBatch)
	}
	drainDur := time.Since(waveStart) - midCompactDur - midReopenDur

	if store.ReadyCount() != 0 {
		t.Fatalf("final ReadyCount = %d, want 0", store.ReadyCount())
	}

	compactStart := time.Now()
	if err := store.CompactAll(); err != nil {
		t.Fatalf("final CompactAll: %v", err)
	}
	compactDur := time.Since(compactStart)

	reopenStart := time.Now()
	finalStore, err := store.Reopen()
	if err != nil {
		t.Fatalf("final Reopen: %v", err)
	}
	defer func() { _ = finalStore.Close() }()
	reopenDur := time.Since(reopenStart)

	finalStats := finalStore.Stats()
	if finalStats.TotalTasks != totalTasks || finalStats.CompletedTasks != totalTasks ||
		finalStats.PendingTasks != 0 || finalStats.ReadyTasks != 0 || finalStats.DequeuedTasks != 0 {
		t.Fatalf("unexpected final stats: %+v", finalStats)
	}
	if finalStats.MaxShardBytes >= maxCheckpoint {
		t.Fatalf("final MaxShardBytes=%d >= 16MiB (%d)", finalStats.MaxShardBytes, maxCheckpoint)
	}
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	t.Logf("100K_SHARDED_STATS tasks=%d shards=%d ingest=%s single_deq=%s drain=%s mid_compact=%s mid_reopen=%s compact=%s cold_reopen=%s max_shard_bytes=%d avg_shard_bytes=%d total_shard_bytes=%d heap_alloc_mib=%.2f",
		totalTasks, finalStats.ShardCount, ingestDur, singleDeqDur, drainDur, midCompactDur, midReopenDur, compactDur, reopenDur,
		finalStats.MaxShardBytes, finalStats.AvgShardBytes, finalStats.TotalShardBytes,
		float64(memStats.HeapAlloc)/(1024*1024),
	)
}

func TestShardedGoalStore_ColdArchivalAndCompactSlab(t *testing.T) {
	t.Parallel()
	runCase := func(t *testing.T, name string, openFn func(t *testing.T) *ShardedGoalStore) {
		t.Run(name, func(t *testing.T) {
			s := openFn(t)
			t.Cleanup(func() { _ = s.Close() })

			idOwner, err := NewIdentity()
			if err != nil {
				t.Fatal(err)
			}
			pubOwner, err := idOwner.Public()
			if err != nil {
				t.Fatal(err)
			}
			goalID := Hash("cold-archive-goal")
			spec := TaskSpec{
				GoalID:            goalID,
				Nonce:             "cold-spec-1",
				Purpose:           "cold archive spec task",
				Scope:             "nex/sharded",
				SpecificationHash: Hash("spec"),
				AcceptanceHash:    Hash("acc"),
				FailurePolicyHash: Hash("fail"),
				Authority:         pubOwner,
				Outputs:           []string{"out"},
			}
			specTask := ShardedTaskFromSpec(spec)
			rootTask := ShardedTask{
				ID:      "cold-root",
				GoalID:  goalID,
				Purpose: "shared-purpose",
				Scope:   "shared-scope",
			}
			childTask := ShardedTask{
				ID:           "cold-child",
				GoalID:       goalID,
				Purpose:      "shared-purpose",
				Scope:        "shared-scope",
				Dependencies: []string{"cold-root"},
			}
			if err := s.PutTasksBatch([]ShardedTask{rootTask, childTask, specTask}); err != nil {
				t.Fatalf("PutTasksBatch: %v", err)
			}

			// Complete rootTask directly (while Ready, without dequeuing) with non-hex ResultDigest.
			unlocked, err := s.CompleteTask("cold-root", TaskAccepted, "custom-digest-ok")
			if err != nil {
				t.Fatalf("CompleteTask(cold-root): %v", err)
			}
			if len(unlocked) != 1 || unlocked[0] != "cold-child" {
				t.Fatalf("unlocked = %v, want [cold-child]", unlocked)
			}

			// Dequeue & complete both remaining tasks so active count drops to 0.
			rem, err := s.ReadyBatch(10)
			if err != nil || len(rem) != 2 {
				t.Fatalf("ReadyBatch = %d err=%v, want 2", len(rem), err)
			}
			if _, err := s.CompleteTasksBatch([]ShardedTaskCompletion{
				{TaskID: specTask.ID, Outcome: TaskRejected, ResultDigest: Hash("spec-rejected")},
				{TaskID: "cold-child", Outcome: TaskAccepted, ResultDigest: Hash("child-ok")},
			}); err != nil {
				t.Fatalf("CompleteTasksBatch: %v", err)
			}

			// Verify active RAM slabs, ring, and interner were released completely at activeCount == 0.
			s.mu.RLock()
			if s.activeCount != 0 || s.activeSlots != nil || s.activeBuckets != nil ||
				s.activeIDArena != nil || s.activeDepArena != nil || s.outEdges != nil ||
				s.ring.buf != nil || s.strPool.handles != nil {
				s.mu.RUnlock()
				t.Fatalf("expected active arenas/ring/interner nil at activeCount=0")
			}
			s.mu.RUnlock()

			// Verify O(1) metadata & duplicate/closed checks against archived completed tasks.
			if deg, ok := s.InDegree("cold-root"); !ok || deg != 0 {
				t.Fatalf("InDegree(cold-root) = %d,%v want 0,true", deg, ok)
			}
			if _, ok := s.InDegree("does-not-exist"); ok {
				t.Fatal("InDegree(does-not-exist) = true, want false")
			}
			if err := s.PutTask(ShardedTask{ID: "cold-root"}); !errors.Is(err, ErrExists) {
				t.Fatalf("duplicate PutTask against archived task got %v, want ErrExists", err)
			}
			if _, err := s.CompleteTask("cold-root", TaskAccepted, ""); !errors.Is(err, ErrTaskClosed) {
				t.Fatalf("double CompleteTask against archived task got %v, want ErrTaskClosed", err)
			}

			// Verify GetTask cold-reads archived tasks with 100% field fidelity & detached copies.
			gotRoot, err := s.GetTask("cold-root")
			if err != nil {
				t.Fatalf("GetTask(cold-root): %v", err)
			}
			if gotRoot.State != ShardedTaskCompleted || gotRoot.Outcome != TaskAccepted ||
				gotRoot.ResultDigest != "custom-digest-ok" || gotRoot.GoalID != goalID ||
				gotRoot.Purpose != "shared-purpose" || gotRoot.Scope != "shared-scope" {
				t.Fatalf("archived cold-root mismatch: %+v", gotRoot)
			}
			gotChild, err := s.GetTask("cold-child")
			if err != nil {
				t.Fatalf("GetTask(cold-child): %v", err)
			}
			if len(gotChild.Dependencies) != 1 || gotChild.Dependencies[0] != "cold-root" ||
				gotChild.Outcome != TaskAccepted || gotChild.ResultDigest != Hash("child-ok") {
				t.Fatalf("archived cold-child mismatch: %+v", gotChild)
			}
			gotChild.Dependencies[0] = "mutated"
			gotChild2, err := s.GetTask("cold-child")
			if err != nil || len(gotChild2.Dependencies) != 1 || gotChild2.Dependencies[0] != "cold-root" {
				t.Fatalf("GetTask returned aliased slice: %+v err=%v", gotChild2, err)
			}
			gotSpec, err := s.GetTask(specTask.ID)
			if err != nil || gotSpec.Spec == nil || gotSpec.Spec.Nonce != "cold-spec-1" ||
				gotSpec.Outcome != TaskRejected {
				t.Fatalf("archived specTask mismatch: %+v err=%v", gotSpec, err)
			}

			// Insert new tasks depending on archived completed tasks (matching & mismatching outcomes)
			// plus a cross-batch forward dependency.
			if err := s.PutTasksBatch([]ShardedTask{
				{ID: "after-accepted-ok", Dependencies: []string{"cold-root"}},
				{ID: "after-rejected-ok", PlannedDeps: []ShardedTaskDep{{TaskID: specTask.ID, Outcome: TaskRejected}}},
				{ID: "after-mismatch-blocked", Dependencies: []string{specTask.ID}}, // wants Accepted, specTask was Rejected
				{ID: "fwd-child", Dependencies: []string{"fwd-parent"}},
			}); err != nil {
				t.Fatalf("PutTasksBatch post-archive: %v", err)
			}
			if got := s.ReadyCount(); got != 2 {
				t.Fatalf("ReadyCount after archived-dep insert = %d, want 2", got)
			}
			if deg, ok := s.InDegree("after-mismatch-blocked"); !ok || deg != 1 {
				t.Fatalf("InDegree(after-mismatch-blocked) = %d,%v want 1,true", deg, ok)
			}
			if _, err := s.CompleteTask("after-mismatch-blocked", TaskAccepted, ""); !errors.Is(err, ErrTaskDependency) {
				t.Fatalf("CompleteTask mismatch-blocked got %v, want ErrTaskDependency", err)
			}

			// CompactAll with mixed archived + active tasks, then Reopen and verify all 7 tasks.
			if err := s.CompactAll(); err != nil {
				t.Fatalf("CompactAll mixed: %v", err)
			}
			reopened, err := s.Reopen()
			if err != nil {
				t.Fatalf("Reopen mixed: %v", err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			st := reopened.Stats()
			if st.TotalTasks != 7 || st.CompletedTasks != 3 || st.ReadyTasks != 2 || st.PendingTasks != 2 {
				t.Fatalf("unexpected mixed reopen stats: %+v", st)
			}

			// Now insert fwd-parent, complete it, and verify fwd-child unlocks.
			if err := reopened.PutTask(ShardedTask{ID: "fwd-parent"}); err != nil {
				t.Fatalf("PutTask(fwd-parent): %v", err)
			}
			unlockedFwd, err := reopened.CompleteTask("fwd-parent", TaskAccepted, "ok")
			if err != nil || len(unlockedFwd) != 1 || unlockedFwd[0] != "fwd-child" {
				t.Fatalf("CompleteTask(fwd-parent) unlocked=%v err=%v want [fwd-child]", unlockedFwd, err)
			}
		})
	}

	key := randomTestKey(t)
	runCase(t, "Memory", func(t *testing.T) *ShardedGoalStore {
		s, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{ShardCount: 4})
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
	runCase(t, "LocalAEAD", func(t *testing.T) *ShardedGoalStore {
		s, err := OpenLocalShardedGoalStore(filepath.Join(t.TempDir(), "cold-local"), key, ShardedGoalStoreConfig{ShardCount: 4, DisableSync: true})
		if err != nil {
			t.Fatal(err)
		}
		return s
	})
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		runCase(t, "SQL_"+string(dialect), func(t *testing.T) *ShardedGoalStore {
			db, backing := newTestSQLDB(t, dialect)
			readDB := openPeerSQLDB(t, backing)
			s, err := OpenSQLShardedGoalStoreWithReadDB(context.Background(), db, readDB, dialect, "cold-sql", key, ShardedGoalStoreConfig{ShardCount: 4})
			if err != nil {
				t.Fatal(err)
			}
			return s
		})
	})
}

func TestShardedGoalStore_ActiveSlabCompactionAndRingShrink(t *testing.T) {
	t.Parallel()
	// 1. Unit-test readyRingQueue shrink on partial and full drain.
	var q readyRingQueue
	for i := uint32(0); i < 10_000; i++ {
		q.push(i)
	}
	peakCap := len(q.buf)
	if peakCap < 10_000 {
		t.Fatalf("expected ring cap >= 10000, got %d", peakCap)
	}
	picked, consumed := q.peekReady(8500, func(uint32) bool { return true })
	if len(picked) != 8500 || consumed != 8500 {
		t.Fatalf("peekReady = %d,%d want 8500,8500", len(picked), consumed)
	}
	q.discard(consumed)
	if len(q.buf) >= peakCap {
		t.Fatalf("readyRingQueue did not shrink after 85%% drain: len=%d peak=%d", len(q.buf), peakCap)
	}
	rem, consumed2 := q.peekReady(2000, func(uint32) bool { return true })
	if len(rem) != 1500 || consumed2 != 1500 || rem[0] != 8500 || rem[1499] != 9999 {
		t.Fatalf("remaining ring items corrupted after shrink: len=%d first=%d last=%d", len(rem), rem[0], rem[len(rem)-1])
	}
	q.discard(consumed2)
	if q.buf != nil || q.head != 0 || q.count != 0 {
		t.Fatalf("readyRingQueue did not release buf on empty drain: len=%d head=%d count=%d", len(q.buf), q.head, q.count)
	}

	// 2. Active slab compaction under mixed direct-complete, pending forward deps, and live ready queue.
	s, err := OpenMemoryShardedGoalStore(ShardedGoalStoreConfig{ShardCount: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	const total = 1500
	batch := make([]ShardedTask, 0, total+1)
	goalID := Hash("compact-active-goal")
	for i := 0; i < total; i++ {
		batch = append(batch, ShardedTask{
			ID:      fmt.Sprintf("c-%04d", i),
			GoalID:  goalID,
			Purpose: "compact-test",
			Scope:   "nex/test",
		})
	}
	// Cross-batch forward dependency that must survive active compaction remap.
	batch = append(batch, ShardedTask{
		ID:           "fwd-waiter",
		GoalID:       goalID,
		Dependencies: []string{"fwd-trigger"},
	})
	if err := s.PutTasksBatch(batch); err != nil {
		t.Fatalf("PutTasksBatch: %v", err)
	}

	// Complete 1,300 ready tasks directly (without dequeue) to trigger compactActiveLocked().
	comps := make([]ShardedTaskCompletion, 1300)
	for i := 0; i < 1300; i++ {
		comps[i] = ShardedTaskCompletion{
			TaskID:       fmt.Sprintf("c-%04d", i),
			Outcome:      TaskAccepted,
			ResultDigest: Hash(fmt.Sprintf("res-%d", i)),
		}
	}
	if _, err := s.CompleteTasksBatch(comps); err != nil {
		t.Fatalf("CompleteTasksBatch: %v", err)
	}

	s.mu.RLock()
	compactedSlots := len(s.activeSlots)
	compactedBuckets := len(s.activeBuckets)
	s.mu.RUnlock()
	if compactedSlots != 201 {
		t.Fatalf("activeSlots did not compact: len=%d want 201", compactedSlots)
	}
	if compactedBuckets > 512 {
		t.Fatalf("activeBuckets did not shrink: len=%d", compactedBuckets)
	}

	// Remaining 200 ready tasks must still dequeue cleanly in order.
	deq, err := s.ReadyBatch(500)
	if err != nil || len(deq) != 200 {
		t.Fatalf("ReadyBatch after active compaction = %d err=%v, want 200", len(deq), err)
	}
	if deq[0].ID != "c-1300" || deq[199].ID != "c-1499" {
		t.Fatalf("unexpected FIFO order after compaction: first=%s last=%s", deq[0].ID, deq[199].ID)
	}

	// Insert & complete fwd-trigger -> must unlock remapped fwd-waiter!
	if err := s.PutTask(ShardedTask{ID: "fwd-trigger", GoalID: goalID}); err != nil {
		t.Fatalf("PutTask(fwd-trigger): %v", err)
	}
	unlocked, err := s.CompleteTask("fwd-trigger", TaskAccepted, "ok")
	if err != nil || len(unlocked) != 1 || unlocked[0] != "fwd-waiter" {
		t.Fatalf("fwd-trigger unlocked=%v err=%v, want [fwd-waiter]", unlocked, err)
	}

	// Concurrent GetTask (archived + active) and Stats under -race.
	doneCh := make(chan struct{})
	errCh := make(chan error, 4)
	go func() {
		for {
			select {
			case <-doneCh:
				return
			default:
				if _, gerr := s.GetTask("c-0000"); gerr != nil {
					errCh <- gerr
					return
				}
				if _, gerr := s.GetTask("fwd-waiter"); gerr != nil {
					errCh <- gerr
					return
				}
				_ = s.Stats()
			}
		}
	}()
	if err := s.CompactAll(); err != nil {
		close(doneCh)
		t.Fatalf("CompactAll: %v", err)
	}
	close(doneCh)
	select {
	case rerr := <-errCh:
		t.Fatalf("concurrent GetTask error: %v", rerr)
	default:
	}
}

func TestCacheBoundedMapAndOrderShrink(t *testing.T) {
	t.Parallel()
	// 1. Delete-driven shrink: map and order slice both shrink as occupancy drops, and nil on empty.
	var c boundedCache[int]
	c.setLimits(5000, 0, 5000)
	for i := 0; i < 2000; i++ {
		c.put(fmt.Sprintf("k-%04d", i), i, checkpointMeta{exists: true}, 256, 5000)
	}
	if c.peakEntries != 2000 {
		t.Fatalf("peakEntries = %d, want 2000", c.peakEntries)
	}
	for i := 0; i < 1990; i++ {
		c.delete(fmt.Sprintf("k-%04d", i))
	}
	if st := c.stats(); st.entries != 10 {
		t.Fatalf("entries after delete drain = %+v, want 10", st)
	}
	if c.peakEntries > 64 {
		t.Fatalf("boundedCache map did not shrink after delete drain: peakEntries=%d", c.peakEntries)
	}
	if cap(c.order) > 256 {
		t.Fatalf("boundedCache order did not shrink after delete drain: cap=%d", cap(c.order))
	}
	for i := 1990; i < 2000; i++ {
		if v, ok := c.get(fmt.Sprintf("k-%04d", i)); !ok || v != i {
			t.Fatalf("missing surviving key k-%04d after map shrink", i)
		}
	}
	for i := 1990; i < 2000; i++ {
		c.delete(fmt.Sprintf("k-%04d", i))
	}
	if c.entries != nil || c.order != nil || c.peakEntries != 0 || c.head != 0 {
		t.Fatalf("boundedCache did not release empty map/order: entriesNil=%v orderNil=%v peak=%d head=%d",
			c.entries == nil, c.order == nil, c.peakEntries, c.head)
	}

	// 2. Byte-eviction shrink: inserting one large entry evicts thousands of tiny entries and shrinks map.
	var cb boundedCache[int]
	cb.setLimits(0, 200_000, 5000)
	for i := 0; i < 1500; i++ {
		cb.put(fmt.Sprintf("tiny-%04d", i), i, checkpointMeta{exists: true}, 100, 5000)
	}
	cb.put("large", 9999, checkpointMeta{exists: true}, 199_500, 5000)
	if st := cb.stats(); st.entries > 6 || st.evictions < 1490 {
		t.Fatalf("unexpected byte-eviction stats: %+v", st)
	}
	if cb.peakEntries > 64 || cap(cb.order) > 256 {
		t.Fatalf("boundedCache did not shrink after mass byte eviction: peakEntries=%d orderCap=%d", cb.peakEntries, cap(cb.order))
	}
	if v, ok := cb.get("large"); !ok || v != 9999 {
		t.Fatalf("large entry missing after byte eviction shrink: ok=%v v=%d", ok, v)
	}
}
