package settle

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

var (
	sharedSettleOnce   sync.Once
	sharedSettleLedger *EncryptedLedger
	sharedSettleErr    error
)

func sharedLedger3072(t *testing.T) *EncryptedLedger {
	t.Helper()
	sharedSettleOnce.Do(func() {
		sharedSettleLedger, sharedSettleErr = NewEncryptedLedger(he.DefaultPaillierBits)
	})
	if sharedSettleErr != nil {
		t.Fatalf("shared NewEncryptedLedger(%d): %v", he.DefaultPaillierBits, sharedSettleErr)
	}
	return sharedSettleLedger.Clone()
}

func TestNewEncryptedLedgerRejectsSub3072Bits(t *testing.T) {
	for _, badBits := range []int{-1, 0, 512, 1024, 2048, 3070, 3071, 3073} {
		if _, err := NewEncryptedLedger(badBits); !errors.Is(err, he.ErrKeyGen) {
			t.Fatalf("NewEncryptedLedger(%d) = %v, want he.ErrKeyGen", badBits, err)
		}
	}
	l, err := NewEncryptedLedger(he.DefaultPaillierBits)
	if err != nil {
		t.Fatalf("NewEncryptedLedger(%d): %v", he.DefaultPaillierBits, err)
	}
	if got := len(l.PublicModulus()); got != 384 {
		t.Fatalf("PublicModulus len = %d, want 384", got)
	}
}

func TestEncryptedSettlementSumsOnCiphertext(t *testing.T) {
	l, err := NewEncryptedLedger(3072)
	if err != nil {
		t.Fatalf("ledger: %v", err)
	}
	// Three agents seal partial locks. The kernel never sees these ints.
	partials := []int64{300, 450, 250}
	sealed := make([][]byte, 0, len(partials))
	for _, a := range partials {
		c, err := l.SealLock(a)
		if err != nil {
			t.Fatalf("seal %d: %v", a, err)
		}
		sealed = append(sealed, c)
	}
	sum, err := l.Aggregate(sealed)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	got, err := l.Release(sum, 1000)
	if err != nil {
		t.Fatalf("release: %v", err)
	}
	if got != 1000 {
		t.Fatalf("got %d, want 1000", got)
	}
}

func TestReleaseRejectsWrongCommittedAmount(t *testing.T) {
	l := sharedLedger3072(t)
	sealed, err := l.SealLock(700)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sum, err := l.Aggregate([][]byte{sealed})
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	if _, err := l.Release(sum, 999); !errors.Is(err, ErrSumMismatch) {
		t.Fatalf("want ErrSumMismatch, got %v", err)
	}
}

func TestAggregateFailsClosedOnEmpty(t *testing.T) {
	l := sharedLedger3072(t)
	if _, err := l.Aggregate(nil); !errors.Is(err, ErrNoLocks) {
		t.Fatalf("want ErrNoLocks, got %v", err)
	}
}

func TestSealLockRejectsNonPositive(t *testing.T) {
	l := sharedLedger3072(t)
	if _, err := l.SealLock(0); !errors.Is(err, ErrBadLock) {
		t.Fatalf("zero lock must refuse with ErrBadLock, got %v", err)
	}
	if _, err := l.SealLock(-5); !errors.Is(err, ErrBadLock) {
		t.Fatalf("negative lock must refuse with ErrBadLock, got %v", err)
	}
}

func TestReleaseRejectsTamperedCiphertext(t *testing.T) {
	l := sharedLedger3072(t)
	c, err := l.SealLock(500)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	c[0] ^= 0xff // flip one byte: malformed on purpose
	if _, err := l.Release(c, 500); err == nil {
		t.Fatal("tampered aggregate must not settle")
	}
}

// Equality proof: the sealed escrow branch is a zero-knowledge equality proof.
// The aggregate of sealed locks must prove it encrypts the committed
// amount — public key only, no Decrypt anywhere on the path.
func TestProveEqualBranchesWithoutDecrypt(t *testing.T) {
	l := sharedLedger3072(t)
	locks := make([][]byte, 2)
	for i, amt := range []int64{200_000, 150_000} {
		ct, err := l.SealLock(amt)
		if err != nil {
			t.Fatal(err)
		}
		locks[i] = ct
	}
	sum, err := l.Aggregate(locks)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := l.ProveEqual(sum, 350_000)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := l.VerifyEqual(sum, 350_000, proof)
	if err != nil || !ok {
		t.Fatalf("honest aggregate proof rejected: ok=%v err=%v", ok, err)
	}
	// A false committed amount must not branch.
	if ok, _ := l.VerifyEqual(sum, 349_999, proof); ok {
		t.Fatal("proof accepted a false committed amount")
	}
	// A forged proof must not verify.
	if ok, _ := l.VerifyEqual(sum, 350_000, []byte("garbage")); ok {
		t.Fatal("garbage proof accepted")
	}
}

// TestV303_VerifyPublicLargeModulus4480AndCap verifies Catch Bug #4:
// 8-round equality proofs at 4480 bits exceed the legacy 8192-byte cap and
// pass settle.VerifyPublic under the raised 65536-byte cap, while >65536 fails.
func TestV303_VerifyPublicLargeModulus4480AndCap(t *testing.T) {
	l4480, err := NewEncryptedLedger(4480)
	if err != nil {
		t.Fatalf("NewEncryptedLedger(4480): %v", err)
	}
	c1, err := l4480.SealLock(200_000)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := l4480.SealLock(150_000)
	if err != nil {
		t.Fatal(err)
	}
	locks4480 := [][]byte{c1, c2}
	sum4480, err := l4480.Aggregate(locks4480)
	if err != nil {
		t.Fatal(err)
	}
	pf4480, err := l4480.ProveEqual(sum4480, 350_000)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("settle 4480-bit 8-round proof size: %d bytes (cap=%d)", len(pf4480), maxProofBytes)
	if len(pf4480) <= 8192 || len(pf4480) > maxProofBytes {
		t.Fatalf("4480-bit proof size %d outside (8192, %d]", len(pf4480), maxProofBytes)
	}
	if err := VerifyPublic(l4480.PublicModulus(), locks4480, sum4480, 350_000, pf4480); err != nil {
		t.Fatalf("VerifyPublic rejected 4480-bit 8-round proof: %v", err)
	}

	oversized := append(bytes.Repeat([]byte{' '}, maxProofBytes+1-len(pf4480)), pf4480...)
	if err := VerifyPublic(l4480.PublicModulus(), locks4480, sum4480, 350_000, oversized); !errors.Is(err, ErrSumMismatch) {
		t.Fatalf("VerifyPublic accepted oversized proof (%d bytes): %v", len(oversized), err)
	}
}
