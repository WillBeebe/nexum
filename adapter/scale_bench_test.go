package adapter

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

func TestOutboxMetadataIndexScaleAndCrossHandleSync(t *testing.T) {
	w := newStoreWorld(t)
	key := testKey(t)
	dir := filepath.Join(t.TempDir(), "outbox-index")
	o1, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	o1.Quota = 256
	o1.HistoryLimit = 512

	now := w.now
	o1.SetNow(func() time.Time { return now })

	makeItem := func(ten, opID string) OutboundItem {
		t.Helper()
		op, err := w.store.Prepare(w.contract.ID(), opID, "lock", "checked")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), now)
		if err != nil {
			t.Fatal(err)
		}
		return OutboundItem{
			Version:      Version,
			Tenant:       ten,
			AgreementID:  w.contract.ID(),
			OperationID:  opID,
			Kind:         KindAgreement,
			SignedObject: raw,
			Destination:  "authority-1",
			CreatedAt:    now,
		}
	}

	// Enqueue 40 items for tenant-a and 40 for tenant-b. Because o1 tracks
	// per-tenant counts in O(1), enforceBounds must NOT decrypt existing .box
	// files or perform O(N^2) ReadDir/Lstat scans during warm Enqueue.
	for i := 0; i < 40; i++ {
		if err := o1.Enqueue(makeItem("tenant-a", fmt.Sprintf("op-a-%03d", i))); err != nil {
			t.Fatal(err)
		}
		if err := o1.Enqueue(makeItem("tenant-b", fmt.Sprintf("op-b-%03d", i))); err != nil {
			t.Fatal(err)
		}
	}
	stAfterEnqueue := o1.Stats()
	if stAfterEnqueue.BoxWrites != 80 {
		t.Fatalf("BoxWrites = %d, want 80", stAfterEnqueue.BoxWrites)
	}
	if stAfterEnqueue.AuthDecryptOps != 0 {
		t.Fatalf("expected 0 redundant AuthDecryptOps during warm Enqueue, got %+v", stAfterEnqueue)
	}
	if stAfterEnqueue.IndexHits != 0 || stAfterEnqueue.IndexMisses != 0 {
		t.Fatalf("expected O(1) bounds tracking without O(N^2) stat scans during Enqueue, got %+v", stAfterEnqueue)
	}

	// Polling Due for tenant-a must decrypt only tenant-a's 40 due items, NOT tenant-b's 40 items.
	beforeDue := o1.Stats()
	dueA, err := o1.Due("tenant-a")
	if err != nil || len(dueA) != 40 {
		t.Fatalf("Due(tenant-a): len=%d err=%v", len(dueA), err)
	}
	afterDue := o1.Stats()
	if delta := afterDue.AuthDecryptOps - beforeDue.AuthDecryptOps; delta != 40 {
		t.Fatalf("Due(tenant-a) decrypted %d boxes, want exactly 40 (skipping tenant-b)", delta)
	}

	// Open a second handle o2 on the same vault directory: enqueue a new item and
	// reconcile+resolve op-a-000 via o2, then verify o1 observes both changes via
	// index miss + re-validation without stale metadata.
	o2, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	o2.Quota = 256
	o2.HistoryLimit = 512
	o2.SetNow(func() time.Time { return now })

	if err := o2.Enqueue(makeItem("tenant-a", "op-a-from-o2")); err != nil {
		t.Fatal(err)
	}
	w.inner.Tenant = "tenant-a"
	resp, err := o2.Reconcile("tenant-a", "op-a-000", w.inner)
	if err != nil {
		t.Fatal(err)
	}
	if err := o2.RecordVerified("tenant-a", "op-a-000", resp, w.authPub, SignResponse(w.authority, resp)); err != nil {
		t.Fatal(err)
	}

	// o1 must now see 40 due items for tenant-a (40 - 1 resolved + 1 new from o2),
	// and op-a-000 must be skipped as resolved.
	dueA2, err := o1.Due("tenant-a")
	if err != nil || len(dueA2) != 40 {
		t.Fatalf("cross-handle Due(tenant-a): len=%d err=%v", len(dueA2), err)
	}
	for _, rec := range dueA2 {
		if rec.Item.OperationID == "op-a-000" {
			t.Fatal("o1 returned resolved op-a-000 as due after cross-handle update")
		}
	}
	if o1.Stats().IndexMisses < 2 {
		t.Fatalf("expected o1 to record index misses for cross-handle writes, got %+v", o1.Stats())
	}

	// Reconciling op-a-001 with a lost response sets backoff; Due must then skip it
	// without decrypting it while before NextTry.
	w.inner.DropNext = true
	if _, err := o1.Reconcile("tenant-a", "op-a-001", w.inner); err == nil {
		t.Fatal("expected lost response error")
	}
	beforeBackoffDue := o1.Stats()
	dueA3, err := o1.Due("tenant-a")
	if err != nil || len(dueA3) != 39 {
		t.Fatalf("Due during backoff: len=%d err=%v", len(dueA3), err)
	}
	if delta := o1.Stats().AuthDecryptOps - beforeBackoffDue.AuthDecryptOps; delta != 39 {
		t.Fatalf("Due during backoff decrypted %d boxes, want 39 (skipping backed-off + resolved + tenant-b)", delta)
	}
}

func TestOutboxIndexPrunesDeletedKeysWhenCountNonDecreasing(t *testing.T) {
	w := newStoreWorld(t)
	key := testKey(t)
	dir := filepath.Join(t.TempDir(), "outbox-prune")
	o1, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	o2, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	now := w.now
	o1.SetNow(func() time.Time { return now })
	o2.SetNow(func() time.Time { return now })

	makeItem := func(opID string) OutboundItem {
		t.Helper()
		op, err := w.store.Prepare(w.contract.ID(), opID, "lock", "checked")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), now)
		if err != nil {
			t.Fatal(err)
		}
		return OutboundItem{
			Version:      Version,
			Tenant:       "tenant-a",
			AgreementID:  w.contract.ID(),
			OperationID:  opID,
			Kind:         KindAgreement,
			SignedObject: raw,
			Destination:  "authority-1",
			CreatedAt:    now,
		}
	}

	for _, opID := range []string{"op-1", "op-2", "op-3"} {
		if err := o1.Enqueue(makeItem(opID)); err != nil {
			t.Fatal(err)
		}
	}
	id1 := recordID("tenant-a", "op-1")
	id2 := recordID("tenant-a", "op-2")

	// Case 1: equal count (delete 1, add 1 -> len(o1.index) == len(ids) == 3).
	if err := os.Remove(o1.vault.path(id1)); err != nil {
		t.Fatal(err)
	}
	if err := o2.Enqueue(makeItem("op-4")); err != nil {
		t.Fatal(err)
	}
	due, err := o1.Due("tenant-a")
	if err != nil || len(due) != 3 {
		t.Fatalf("Due after 1-for-1 replacement: len=%d err=%v", len(due), err)
	}
	if _, leaked := o1.index[id1]; leaked {
		t.Fatalf("stale deleted key %s leaked in o1.index when len(index)==len(ids)", id1)
	}
	if len(o1.index) != 3 {
		t.Fatalf("o1.index len = %d, want 3", len(o1.index))
	}

	// Case 2: growing count (delete 1, add 2 -> len(o1.index) < len(ids)).
	if err := os.Remove(o1.vault.path(id2)); err != nil {
		t.Fatal(err)
	}
	for _, opID := range []string{"op-5", "op-6"} {
		if err := o2.Enqueue(makeItem(opID)); err != nil {
			t.Fatal(err)
		}
	}
	unres, err := o1.Unresolved("tenant-a")
	if err != nil || len(unres) != 4 {
		t.Fatalf("Unresolved after 1-for-2 replacement: len=%d err=%v", len(unres), err)
	}
	if _, leaked := o1.index[id2]; leaked {
		t.Fatalf("stale deleted key %s leaked in o1.index when len(index)<len(ids)", id2)
	}
	if len(o1.index) != 4 {
		t.Fatalf("o1.index len = %d, want 4", len(o1.index))
	}
}

func TestDirectoryLocksRefCountNoLeak(t *testing.T) {
	w := newStoreWorld(t)
	key := testKey(t)
	baseDir := t.TempDir()

	op, err := w.store.Prepare(w.contract.ID(), "refcount-op", "lock", "checked")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), w.now)
	if err != nil {
		t.Fatal(err)
	}

	const dirs = 24
	const workersPerDir = 4
	var wg sync.WaitGroup
	errs := make(chan error, dirs*workersPerDir)
	for d := 0; d < dirs; d++ {
		dir := filepath.Join(baseDir, fmt.Sprintf("vault-%02d", d))
		o, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		for g := 0; g < workersPerDir; g++ {
			wg.Add(1)
			go func(out *Outbox, idx int) {
				defer wg.Done()
				item := OutboundItem{
					Version:      Version,
					Tenant:       fmt.Sprintf("tenant-%d", idx),
					AgreementID:  w.contract.ID(),
					OperationID:  "refcount-op",
					Kind:         KindAgreement,
					SignedObject: raw,
					Destination:  "authority-1",
					CreatedAt:    w.now,
				}
				if err := out.Enqueue(item); err != nil {
					errs <- err
					return
				}
				if _, err := out.Get(item.Tenant, item.OperationID); err != nil {
					errs <- err
				}
			}(o, g)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if remaining := directoryLockCount(); remaining != 0 {
		t.Fatalf("directoryLocks leaked %d entries after all locks released", remaining)
	}
}

func TestOutboxTrackedCountersCrossHandleAndColdOpen(t *testing.T) {
	w := newStoreWorld(t)
	key := testKey(t)
	dir := filepath.Join(t.TempDir(), "outbox-counters")
	o1, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	o1.Quota = 2
	o1.HistoryLimit = 3
	o1.SetNow(func() time.Time { return w.now })

	makeItem := func(opID string) OutboundItem {
		t.Helper()
		op, err := w.store.Prepare(w.contract.ID(), opID, "lock", "checked")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), w.now)
		if err != nil {
			t.Fatal(err)
		}
		return OutboundItem{
			Version: Version, Tenant: tenant, AgreementID: w.contract.ID(),
			OperationID: opID, Kind: KindAgreement, SignedObject: raw,
			Destination: "authority-1", CreatedAt: w.now,
		}
	}

	if err := o1.Enqueue(makeItem("op-1")); err != nil {
		t.Fatal(err)
	}
	// Second handle shares the vault directory and fills remaining pending quota.
	o2, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	o2.Quota = 2
	o2.HistoryLimit = 3
	o2.SetNow(func() time.Time { return w.now })
	if err := o2.Enqueue(makeItem("op-2")); err != nil {
		t.Fatal(err)
	}
	// o1 must observe o2's enqueue and reject op-3 with ErrQuota.
	if err := o1.Enqueue(makeItem("op-3")); !errors.Is(err, ErrQuota) {
		t.Fatalf("expected ErrQuota on o1 after o2 filled quota, got %v", err)
	}

	// Resolving op-1 on o2 frees 1 pending slot while keeping total=2 (< HistoryLimit 3).
	resp, err := o2.Reconcile(tenant, "op-1", w.inner)
	if err != nil {
		t.Fatal(err)
	}
	if err := o2.RecordVerified(tenant, "op-1", resp, w.authPub, SignResponse(w.authority, resp)); err != nil {
		t.Fatal(err)
	}
	if err := o1.Enqueue(makeItem("op-3")); err != nil {
		t.Fatalf("expected o1.Enqueue to succeed after o2 resolved op-1, got %v", err)
	}

	// Cold-open handle o3 must initialize counts from disk and enforce HistoryLimit=3.
	o3, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	o3.Quota = 10
	o3.HistoryLimit = 3
	o3.SetNow(func() time.Time { return w.now })
	if err := o3.Enqueue(makeItem("op-4")); !errors.Is(err, ErrQuota) {
		t.Fatalf("expected ErrQuota from cold-open HistoryLimit enforcement, got %v", err)
	}
}

func TestOutboxReconcileAndCrossProcessNeverAbsorbForeignWrites(t *testing.T) {
	makeItem := func(t *testing.T, w storeWorld, ten, opID string) OutboundItem {
		t.Helper()
		op, err := w.store.Prepare(w.contract.ID(), opID, "lock", "checked")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), w.now)
		if err != nil {
			t.Fatal(err)
		}
		return OutboundItem{
			Version: Version, Tenant: ten, AgreementID: w.contract.ID(),
			OperationID: opID, Kind: KindAgreement, SignedObject: raw,
			Destination: "authority-1", CreatedAt: w.now,
		}
	}

	t.Run("same_process_reconcile_does_not_absorb_foreign_enqueue", func(t *testing.T) {
		w := newStoreWorld(t)
		key := testKey(t)
		dir := filepath.Join(t.TempDir(), "reconcile-absorb")

		a, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		b, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		a.Quota, a.HistoryLimit = 2, 10
		b.Quota, b.HistoryLimit = 2, 10
		a.SetNow(func() time.Time { return w.now })
		b.SetNow(func() time.Time { return w.now })

		// 1. A.Enqueue syncs A at epoch e0 -> e1.
		if err := a.Enqueue(makeItem(t, w, tenant, "op-1")); err != nil {
			t.Fatal(err)
		}
		// 2. B.Enqueue adds op-2 for the same tenant (fills Quota=2).
		if err := b.Enqueue(makeItem(t, w, tenant, "op-2")); err != nil {
			t.Fatal(err)
		}
		// 3. A.Reconcile writes op-1 without calling ensureSyncedLocked first;
		// it MUST invalidate A's cached counts instead of absorbing B's op-2.
		if _, err := a.Reconcile(tenant, "op-1", w.inner); err != nil {
			t.Fatal(err)
		}
		// 4. A.Enqueue for the same tenant MUST observe op-2 and reject with ErrQuota.
		if err := a.Enqueue(makeItem(t, w, tenant, "op-3")); !errors.Is(err, ErrQuota) {
			t.Fatalf("expected ErrQuota after B.Enqueue + A.Reconcile, got %v", err)
		}
	})

	t.Run("same_process_record_verified_does_not_absorb_history_limit", func(t *testing.T) {
		w := newStoreWorld(t)
		key := testKey(t)
		dir := filepath.Join(t.TempDir(), "verified-absorb")

		a, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		b, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		a.Quota, a.HistoryLimit = 10, 2
		b.Quota, b.HistoryLimit = 10, 2
		a.SetNow(func() time.Time { return w.now })
		b.SetNow(func() time.Time { return w.now })

		if err := a.Enqueue(makeItem(t, w, tenant, "op-1")); err != nil {
			t.Fatal(err)
		}
		resp, err := a.Reconcile(tenant, "op-1", w.inner)
		if err != nil {
			t.Fatal(err)
		}
		// B fills HistoryLimit=2 while A holds stale synced state.
		if err := b.Enqueue(makeItem(t, w, tenant, "op-2")); err != nil {
			t.Fatal(err)
		}
		// A.RecordVerified writes op-1 without ensureSyncedLocked; must not absorb op-2.
		if err := a.RecordVerified(tenant, "op-1", resp, w.authPub, SignResponse(w.authority, resp)); err != nil {
			t.Fatal(err)
		}
		if err := a.Enqueue(makeItem(t, w, tenant, "op-3")); !errors.Is(err, ErrQuota) {
			t.Fatalf("expected ErrQuota (HistoryLimit=2) after B.Enqueue + A.RecordVerified, got %v", err)
		}
	})

	t.Run("cross_process_lock_epoch_prevents_coarse_mtime_and_reconcile_absorption", func(t *testing.T) {
		w := newStoreWorld(t)
		key := testKey(t)
		dir := filepath.Join(t.TempDir(), "cross-proc-absorb")

		a, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		b, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		// Disconnect B's in-process dirEpoch from A to simulate an independent OS
		// process sharing the same vault directory within the same coarse mtime tick.
		b.vault.dirEpoch = new(atomic.Uint64)
		a.Quota, a.HistoryLimit = 2, 10
		b.Quota, b.HistoryLimit = 2, 10
		a.SetNow(func() time.Time { return w.now })
		b.SetNow(func() time.Time { return w.now })

		if err := a.Enqueue(makeItem(t, w, tenant, "op-1")); err != nil {
			t.Fatal(err)
		}
		if err := b.Enqueue(makeItem(t, w, tenant, "op-2")); err != nil {
			t.Fatal(err)
		}
		// Direct cross-process enqueue in same mtime tick must see B's op-2 via outbox.lock.
		if err := a.Enqueue(makeItem(t, w, tenant, "op-3")); !errors.Is(err, ErrQuota) {
			t.Fatalf("expected ErrQuota on cross-process Enqueue, got %v", err)
		}

		// Repeat with A.Reconcile AND A.SealAdmission/ResumeAdmission between B.Enqueue and A.Enqueue.
		a.Quota, b.Quota = 3, 3
		if err := a.Enqueue(makeItem(t, w, tenant, "op-3")); err != nil {
			t.Fatal(err)
		}
		// Bump quota to 4; B takes slot 4 in another "process", then A writes via Reconcile and gate.
		a.Quota, b.Quota = 4, 4
		if err := b.Enqueue(makeItem(t, w, tenant, "op-4")); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Reconcile(tenant, "op-3", w.inner); err != nil {
			t.Fatal(err)
		}
		if err := a.SealAdmission(1); err != nil {
			t.Fatal(err)
		}
		if err := a.ResumeAdmission(2); err != nil {
			t.Fatal(err)
		}
		if err := a.Enqueue(makeItem(t, w, tenant, "op-5")); !errors.Is(err, ErrQuota) {
			t.Fatalf("expected ErrQuota after cross-process Enqueue + Reconcile + gate writes, got %v", err)
		}
	})

	t.Run("admission_gate_write_and_lock_reset_fail_closed", func(t *testing.T) {
		w := newStoreWorld(t)
		key := testKey(t)
		dir := filepath.Join(t.TempDir(), "gate-and-lock-reset")

		a, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		b, err := OpenOutbox(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		b.vault.dirEpoch = new(atomic.Uint64)
		a.Quota, a.HistoryLimit = 2, 10
		b.Quota, b.HistoryLimit = 2, 10
		a.SetNow(func() time.Time { return w.now })
		b.SetNow(func() time.Time { return w.now })

		if err := a.Enqueue(makeItem(t, w, tenant, "op-1")); err != nil {
			t.Fatal(err)
		}
		if err := b.Enqueue(makeItem(t, w, tenant, "op-2")); err != nil {
			t.Fatal(err)
		}
		// Only gate writes (no Reconcile) must still never absorb B's op-2.
		if err := a.SealAdmission(1); err != nil {
			t.Fatal(err)
		}
		if err := a.ResumeAdmission(2); err != nil {
			t.Fatal(err)
		}
		if err := a.Enqueue(makeItem(t, w, tenant, "op-3")); !errors.Is(err, ErrQuota) {
			t.Fatalf("expected ErrQuota after cross-process Enqueue + gate write, got %v", err)
		}

		// Truncating outbox.lock must force a rescan and still enforce quota.
		if err := os.Truncate(filepath.Join(dir, "outbox.lock"), 0); err != nil {
			t.Fatal(err)
		}
		if err := a.Enqueue(makeItem(t, w, tenant, "op-3")); !errors.Is(err, ErrQuota) {
			t.Fatalf("expected ErrQuota after outbox.lock truncation, got %v", err)
		}
	})
}

func BenchmarkOutboxEnqueueScale(b *testing.B) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	buyer, err := nex.NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	seller, err := nex.NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	bp, err := buyer.Public()
	if err != nil {
		b.Fatal(err)
	}
	sp, err := seller.Public()
	if err != nil {
		b.Fatal(err)
	}
	c, err := nex.New("work.bounty", bp, sp, 10, "bench-outbox", now, now.Add(time.Hour))
	if err != nil {
		b.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	dir := filepath.Join(b.TempDir(), "bench-outbox")
	o, err := OpenOutbox(dir, key)
	if err != nil {
		b.Fatal(err)
	}
	o.Quota = 2048
	o.HistoryLimit = 4096

	// Pre-populate 200 items across 2 tenants so benchmark measures warm indexed admission.
	makeItem := func(ten, opID string) OutboundItem {
		op := nex.Operation{ID: opID, Command: nex.Command{Terms: c.ID(), Head: c.Head(), Action: "lock", Evidence: "ok"}}
		raw, err := EncodeOperation(op, nex.Sign(buyer, "operation", op), now)
		if err != nil {
			b.Fatal(err)
		}
		return OutboundItem{
			Version: Version, Tenant: ten, AgreementID: c.ID(), OperationID: opID,
			Kind: KindAgreement, SignedObject: raw, Destination: "authority-1", CreatedAt: now,
		}
	}
	for i := 0; i < 100; i++ {
		if err := o.Enqueue(makeItem("tenant-bg", fmt.Sprintf("bg-%04d", i))); err != nil {
			b.Fatal(err)
		}
		if err := o.Enqueue(makeItem("tenant-hot", fmt.Sprintf("pre-%04d", i))); err != nil {
			b.Fatal(err)
		}
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		item := makeItem("tenant-hot", fmt.Sprintf("bench-%06d", i%1500))
		if err := o.Enqueue(item); err != nil {
			b.Fatal(err)
		}
	}
}
