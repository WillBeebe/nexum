package settle

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/internal/he"
	"github.com/WillBeebe/nexum/v3/internal/settle/internal/settlew5"
)

func TestSettleW5BoundaryAndParity(t *testing.T) {
	// Hex leaf exact length 64 (upper/lower) vs 63 vs 65 vs non-hex vs >128 bytes.
	if ok, err := settlew5.TryIsHex32Leaf(64, strings.Repeat("aF", 32)); err != nil || !ok {
		t.Fatalf("expected 64-char hex leaf true, got ok=%v err=%v", ok, err)
	}
	if ok, err := settlew5.TryIsHex32Leaf(63, strings.Repeat("a", 63)); err != nil || ok {
		t.Fatalf("expected 63-char hex leaf false, got ok=%v err=%v", ok, err)
	}
	if ok, err := settlew5.TryIsHex32Leaf(200, ""); err != nil || ok {
		t.Fatalf("expected 200-char raw leaf false without trap, got ok=%v err=%v", ok, err)
	}
	// Root handles very large raw leaves (> 1024 bytes) cleanly without Fari traps.
	bigRoot := Root([]string{strings.Repeat("x", 2048), strings.Repeat("a", 64)})
	if len(bigRoot) != 64 {
		t.Fatalf("bigRoot invalid length %d", len(bigRoot))
	}

	// Commit normalizes height 0 -> 1.
	b := Commit(0, nil, []string{"n1"}, []string{"a1", "a2"}, nil, "", 3, time.Unix(100, 0))
	if b.Height != 1 || b.Agreements != 2 || b.Nodes != 1 || b.GPUs != 3 {
		t.Fatalf("Commit(0) = %+v", b)
	}

	// VerifyPublic bounds: 128 cts vs 129 cts, 8192 vs 8193 agg, 65536 vs 65537 proof.
	if dec, err := settlew5.TryValidateVerifyPublicPre(1, 128, 8192, 1, 65536); err != nil || !dec.Ok {
		t.Fatalf("exact boundary failed: dec=%+v err=%v", dec, err)
	}
	if dec, err := settlew5.TryValidateVerifyPublicPre(1, 129, 8192, 1, 65536); err != nil || dec.Ok || dec.ErrCode != "ErrSumMismatch" {
		t.Fatalf("129 cts boundary: dec=%+v err=%v", dec, err)
	}
	if dec, err := settlew5.TryValidateVerifyPublicPre(1, 128, 8193, 1, 65536); err != nil || dec.Ok || dec.ErrCode != "ErrSumMismatch" {
		t.Fatalf("8193 agg boundary: dec=%+v err=%v", dec, err)
	}
	if dec, err := settlew5.TryValidateVerifyPublicPre(1, 128, 8192, 0, 65536); err != nil || dec.Ok || dec.ErrCode != "ErrSumMismatch" {
		t.Fatalf("leading zero agg boundary: dec=%+v err=%v", dec, err)
	}
	if dec, err := settlew5.TryValidateVerifyPublicPre(1, 128, 8192, 1, 65537); err != nil || dec.Ok || dec.ErrCode != "ErrSumMismatch" {
		t.Fatalf("65537 proof boundary: dec=%+v err=%v", dec, err)
	}
	if dec, err := settlew5.TryValidateVerifyPublicPre(0, 1, 10, 1, 10); err != nil || dec.Ok || dec.ErrCode != "ErrBadLock" {
		t.Fatalf("zero amount: dec=%+v err=%v", dec, err)
	}

	// VerifyPublic on 129 ciphertexts fails with ErrSumMismatch.
	l := sharedLedger3072(t)
	ct, err := l.SealLock(1)
	if err != nil {
		t.Fatal(err)
	}
	cts129 := make([][]byte, 129)
	for i := range cts129 {
		cts129[i] = ct
	}
	if err := VerifyPublic(l.PublicModulus(), cts129, ct, 1, []byte("pf")); !errors.Is(err, ErrSumMismatch) {
		t.Fatalf("129 ciphertexts got %v, want ErrSumMismatch", err)
	}

	// RestorePrivate > 128 randomness entries fails closed.
	ps := l.PrivateState()
	ps.Randomness = make([][]byte, 129)
	for i := range ps.Randomness {
		ps.Randomness[i] = []byte{1}
	}
	if _, err := RestorePrivate(ps); err == nil || !strings.Contains(err.Error(), "too many checkpoint locks") {
		t.Fatalf("129 checkpoint locks got %v", err)
	}
	// Checkpoint unit check: zero/non-unit rejected.
	if dec, err := settlew5.TryValidateCheckpointUnit(1, -1, false); err != nil || dec.Ok {
		t.Fatalf("non-unit should fail: dec=%+v err=%v", dec, err)
	}
	_ = he.ErrAdd
}
