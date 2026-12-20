package trust_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

func testIdentity(t *testing.T, label string) nex.Identity {
	t.Helper()
	sig := sha256.Sum256([]byte("TEST TRUST ONLY: sign " + label))
	enc := sha256.Sum256([]byte("TEST TRUST ONLY: enc " + label))
	enc[0] &= 248
	enc[31] &= 127
	enc[31] |= 64
	priv, err := ecdh.X25519().NewPrivateKey(enc[:])
	if err != nil {
		t.Fatal(err)
	}
	return nex.Identity{
		Signing:    ed25519.NewKeyFromSeed(sig[:]),
		Encryption: priv.Bytes(),
	}
}

func emptySHA256() string {
	h := sha256.Sum256(nil)
	return hex.EncodeToString(h[:])
}

type fakeSnapshot struct {
	domain string
	head   trust.Head
}

func (f fakeSnapshot) Domain() string                          { return f.domain }
func (f fakeSnapshot) Head() trust.Head                        { return f.head }
func (f fakeSnapshot) Resolve(trust.Query) (nex.Public, error) { return nex.Public{}, nil }

func TestFileKeyLogLifecycleAndDurableFloorCAS(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := trust.NewFileKeyLog(dir)
	if err != nil {
		t.Fatal(err)
	}

	rootID := testIdentity(t, "root")
	rootSigner, err := contract.NewLocalSigner(rootID)
	if err != nil {
		t.Fatal(err)
	}
	rootPub, err := rootSigner.Public()
	if err != nil {
		t.Fatal(err)
	}
	rep1Pub, _ := testIdentity(t, "rep1").Public()
	rep2Pub, _ := testIdentity(t, "rep2").Public()

	t1 := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	t3 := t2.Add(time.Minute)
	exp := t1.Add(time.Hour)

	const domain = "lab.example"
	e1, err := store.Append(ctx, rootSigner, trust.Event{
		Schema:   trust.EventSchema,
		Domain:   domain,
		Sequence: "1",
		Previous: emptySHA256(),
		Op:       "delegate",
		Next: &trust.Delegation{
			Principal: "speculum",
			Role:      "reporter",
			Scope:     "repo:demo",
			Key:       rep1Pub,
			NotBefore: t1.Format(time.RFC3339Nano),
			NotAfter:  exp.Format(time.RFC3339Nano),
		},
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	h1 := trust.Head{Sequence: "1", Hash: mustHash(t, e1)}
	cp1, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema:  trust.CheckpointSchema,
		Domain:  domain,
		Head:    h1,
		Expires: exp.Format(time.RFC3339Nano),
	}, t1)
	if err != nil {
		t.Fatal(err)
	}
	b1, err := trust.BuildBundle([]nex.SignedPacket{e1}, cp1)
	if err != nil {
		t.Fatal(err)
	}

	anchor1 := trust.Anchor{Root: rootPub, Domain: domain, Floor: h1, MaxAge: time.Hour}
	// Unseeded Advance must fail closed.
	snap1, err := store.Verify(b1, anchor1, t1.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	assertCode(t, store.Advance(ctx, anchor1, snap1), contract.CodeUntrusted)

	// Seed initial floor; duplicate identical seed is idempotent; conflicting seed fails.
	if err := store.SeedFloor(ctx, anchor1); err != nil {
		t.Fatal(err)
	}
	if err := store.SeedFloor(ctx, anchor1); err != nil {
		t.Fatal("idempotent seed failed:", err)
	}
	badAnchor := anchor1
	badAnchor.Floor.Hash = emptySHA256()
	assertCode(t, store.SeedFloor(ctx, badAnchor), contract.CodeConflict)

	// Rotate to rep2 at seq 2.
	e2, err := store.Append(ctx, rootSigner, trust.Event{
		Schema:   trust.EventSchema,
		Domain:   domain,
		Sequence: "2",
		Previous: h1.Hash,
		Op:       "rotate",
		Target:   rep1Pub.ID(),
		Next: &trust.Delegation{
			Principal: "speculum",
			Role:      "reporter",
			Scope:     "repo:demo",
			Key:       rep2Pub,
			NotBefore: t2.Format(time.RFC3339Nano),
			NotAfter:  exp.Format(time.RFC3339Nano),
		},
	}, t2)
	if err != nil {
		t.Fatal(err)
	}
	h2 := trust.Head{Sequence: "2", Hash: mustHash(t, e2)}
	cp2, err := store.Seal(ctx, rootSigner, trust.Checkpoint{
		Schema:  trust.CheckpointSchema,
		Domain:  domain,
		Head:    h2,
		Expires: exp.Format(time.RFC3339Nano),
	}, t2)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := trust.BuildBundle([]nex.SignedPacket{e1, e2}, cp2)
	if err != nil {
		t.Fatal(err)
	}

	// ReplayPinned refuses un-advanced b2 until Advance completes.
	_, err = trust.ReplayPinned(b2, anchor1, t2.Add(10*time.Second))
	assertCode(t, err, contract.CodeStaleHead)

	// FileKeyLog.Verify accepts b2 extending anchor1, and Advance rejects forged snapshots.
	snap2, err := store.Verify(b2, anchor1, t2.Add(10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	assertCode(t, store.Advance(ctx, anchor1, fakeSnapshot{domain: domain, head: h2}), contract.CodeUntrusted)

	// Concurrent CAS on anchor1 -> snap2: exactly one advances, others see conflict.
	const workers = 4
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = store.Advance(ctx, anchor1, snap2)
		}(i)
	}
	wg.Wait()
	succeeded, conflicted := 0, 0
	for _, e := range errs {
		if e == nil {
			succeeded++
		} else {
			var fail *contract.Failure
			if errors.As(e, &fail) && fail.Code == contract.CodeConflict {
				conflicted++
			} else {
				t.Fatalf("unexpected concurrent advance error: %v", e)
			}
		}
	}
	if succeeded != 1 || conflicted != workers-1 {
		t.Fatalf("CAS invariant broken: succeeded=%d conflicted=%d", succeeded, conflicted)
	}

	// Re-open store from disk (simulating restart) and verify persistence & anti-rollback.
	reloaded, err := trust.NewFileKeyLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	anchor2, err := reloaded.LoadAnchor(domain, rootPub, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if anchor2.Floor != h2 {
		t.Fatalf("persisted floor=%+v want %+v", anchor2.Floor, h2)
	}
	// Passing stale anchor1 to Verify or Advance must fail closed.
	_, err = reloaded.Verify(b1, anchor1, t2.Add(10*time.Second))
	assertCode(t, err, contract.CodeRollback)
	_, err = reloaded.Verify(b1, anchor2, t2.Add(10*time.Second))
	assertCode(t, err, contract.CodeRollback)

	// Live Resolve on snap2 resolves rep2 and rejects retired rep1.
	gotKey, err := snap2.Resolve(trust.Query{
		KeyID: rep2Pub.ID(), Principal: "speculum", Role: "reporter", Scope: "repo:demo",
		SignedAt: t3, Now: t3, At: h2,
	})
	if err != nil || gotKey.ID() != rep2Pub.ID() {
		t.Fatalf("resolve rep2 failed: %v", err)
	}
	_, err = snap2.Resolve(trust.Query{
		KeyID: rep1Pub.ID(), Principal: "speculum", Role: "reporter", Scope: "repo:demo",
		SignedAt: t1, Now: t3, At: h1,
	})
	assertCode(t, err, contract.CodeInactiveKey)

	// Separate domain/root floors are isolated in the same directory.
	otherRootPub, _ := testIdentity(t, "other-root").Public()
	if _, exists, err := reloaded.Floor(domain, otherRootPub); err != nil || exists {
		t.Fatalf("unexpected cross-root floor: exists=%v err=%v", exists, err)
	}
	if _, exists, err := reloaded.Floor("other.example", rootPub); err != nil || exists {
		t.Fatalf("unexpected cross-domain floor: exists=%v err=%v", exists, err)
	}
}

func TestAppendRejectsRootKeyReuse(t *testing.T) {
	ctx := context.Background()
	store, err := trust.NewFileKeyLog(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, err := contract.NewLocalSigner(testIdentity(t, "root"))
	if err != nil {
		t.Fatal(err)
	}
	rootPub, _ := rootSigner.Public()
	t1 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	_, err = store.Append(ctx, rootSigner, trust.Event{
		Schema:   trust.EventSchema,
		Domain:   "lab.example",
		Sequence: "1",
		Previous: emptySHA256(),
		Op:       "delegate",
		Next: &trust.Delegation{
			Principal: "speculum",
			Role:      "reporter",
			Scope:     "repo:demo",
			Key:       rootPub,
			NotBefore: t1.Format(time.RFC3339Nano),
			NotAfter:  t1.Add(time.Hour).Format(time.RFC3339Nano),
		},
	}, t1)
	assertCode(t, err, contract.CodeMalformed)
}

func mustHash(t *testing.T, p nex.SignedPacket) string {
	t.Helper()
	id, err := p.TryPacketHash()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func assertCode(t *testing.T, err error, want string) {
	t.Helper()
	var fail *contract.Failure
	if !errors.As(err, &fail) || fail.Code != want {
		t.Fatalf("got err=%v want code %s", err, want)
	}
}
