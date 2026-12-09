package adapter

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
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

	// Enqueue 40 items for tenant-a and 40 for tenant-b. Because each Enqueue warms
	// o1.index on write, enforceBounds must NOT decrypt existing .box files on disk.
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
	if stAfterEnqueue.IndexHits < 3000 {
		t.Fatalf("expected O(N^2) stat-only index hits without decrypts, got %+v", stAfterEnqueue)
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
