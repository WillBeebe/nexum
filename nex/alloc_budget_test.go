package nex

import (
	"strings"
	"testing"
)

// Phase 4 Permanent Regression Guardrails: Allocation Budgets on Hot Kernel Paths.

func TestAllocBudget_ProtocolHashAndValidateStoreID(t *testing.T) {
	valid := strings.Repeat("0123456789abcdef", 4)
	invalid := strings.Repeat("0123456789abcdeg", 4)

	if a := testing.AllocsPerRun(500, func() {
		if !protocolHash(valid) {
			t.Fatal("expected valid")
		}
	}); a != 0 {
		t.Fatalf("protocolHash(valid) allocs/op = %.2f, want 0", a)
	}
	if a := testing.AllocsPerRun(500, func() {
		if protocolHash(invalid) {
			t.Fatal("expected invalid")
		}
	}); a != 0 {
		t.Fatalf("protocolHash(invalid) allocs/op = %.2f, want 0", a)
	}
	if a := testing.AllocsPerRun(500, func() {
		if err := validateStoreID(valid); err != nil {
			t.Fatal(err)
		}
	}); a != 0 {
		t.Fatalf("validateStoreID(valid) allocs/op = %.2f, want 0", a)
	}
}

func TestAllocBudget_CompactHexEncodeZeroAlloc(t *testing.T) {
	hex64 := strings.Repeat("0123456789abcdef", 4)
	buf := make([]byte, 0, 128)
	allocs := testing.AllocsPerRun(500, func() {
		buf = appendCompactHexOrStr(buf[:0], hex64)
	})
	if allocs != 0 {
		t.Fatalf("appendCompactHexOrStr(64-hex) into pre-sized buf allocs/op = %.2f, want 0", allocs)
	}
}

func TestAllocBudget_ShardedGoalStoreDequeueHotPath(t *testing.T) {
	store, err := OpenShardedGoalStore(newMemoryShardBackend(4, DefaultMaxShardBytes), ShardedGoalStoreConfig{
		ShardCount: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const n = 256
	tasks := make([]ShardedTask, n)
	for i := range tasks {
		tasks[i] = ShardedTask{
			ID:      "task-" + string(rune('a'+i%26)) + "-" + strings.Repeat("x", 4) + string(rune('0'+i/26)),
			GoalID:  strings.Repeat("ab", 32),
			Purpose: "budget-check",
			Scope:   "core",
		}
	}
	if err := store.PutTasksBatch(tasks); err != nil {
		t.Fatal(err)
	}

	// Verify dequeue + complete round-trip stays well within compact allocation budget.
	idx := 0
	allocs := testing.AllocsPerRun(64, func() {
		task, ok, err := store.ReadyDequeue()
		if err != nil || !ok {
			t.Fatalf("ReadyDequeue: ok=%v err=%v", ok, err)
		}
		if _, err := store.CompleteTask(task.ID, TaskAccepted, strings.Repeat("cd", 32)); err != nil {
			t.Fatalf("CompleteTask(%d): %v", idx, err)
		}
		idx++
	})
	// Pre-Opt #4 was hundreds of allocs per dequeue/complete; assert tight regression ceiling.
	if allocs > 60 {
		t.Fatalf("ShardedGoalStore ReadyDequeue+CompleteTask allocs/op = %.2f, want <= 60", allocs)
	}
}
