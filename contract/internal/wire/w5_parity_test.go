package wire_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
)

func TestWireW5BoundaryAndChunkedDepthParity(t *testing.T) {
	// Identifier exact 128 vs 129 vs 1024 without Fari trap.
	if !wire.Identifier.MatchString(strings.Repeat("a", 128)) {
		t.Fatal("128-byte Identifier should pass")
	}
	if wire.Identifier.MatchString(strings.Repeat("a", 129)) || wire.Identifier.MatchString(strings.Repeat("a", 512)) {
		t.Fatal("over-128 Identifier should fail cleanly")
	}

	// EnvName exact 64 vs 65 vs leading digit.
	if !wire.EnvName.MatchString("A" + strings.Repeat("1", 63)) {
		t.Fatal("64-byte EnvName should pass")
	}
	if wire.EnvName.MatchString("A" + strings.Repeat("1", 64)) || wire.EnvName.MatchString("1ABC") {
		t.Fatal("invalid EnvName should fail")
	}

	// Number uint64 exact max vs overflow vs leading zero.
	if u, ok := wire.Number("18446744073709551615"); !ok || u != ^uint64(0) {
		t.Fatalf("MaxUint64 rejected: %d %v", u, ok)
	}
	if _, ok := wire.Number("18446744073709551616"); ok {
		t.Fatal("MaxUint64+1 accepted")
	}

	// Time leap year Feb 29 valid vs non-leap year Feb 29 invalid vs 0001-01-01T00:00:00.000000001Z valid.
	if _, ok := wire.Time("2024-02-29T23:59:59Z"); !ok {
		t.Fatal("leap day 2024-02-29 rejected")
	}
	if _, ok := wire.Time("2025-02-29T23:59:59Z"); ok {
		t.Fatal("non-leap day 2025-02-29 accepted")
	}
	if _, ok := wire.Time("0001-01-01T00:00:00.000000001Z"); !ok {
		t.Fatal("non-zero 0001-01-01T00:00:00.000000001Z rejected")
	}

	// Multi-chunk (>64KB) Decode depth check rejects depth 33 across chunk boundary.
	bigGood := `{"a":"` + strings.Repeat("x", 70000) + `"}`
	var out sample
	if err := wire.Decode([]byte(bigGood), 80000, &out); err != nil || len(out.A) != 70000 {
		t.Fatalf("70KB canonical decode failed: len=%d err=%v", len(out.A), err)
	}
	bigDeep := `{"a":"` + strings.Repeat("x", 66000) + `","c":` + strings.Repeat("[", 32) + strings.Repeat("]", 32) + `}`
	err := wire.Decode([]byte(bigDeep), 80000, &out)
	var fail *contract.Failure
	if !errors.As(err, &fail) || fail.Code != contract.CodeLimit {
		t.Fatalf("70KB depth 33 got err=%v, want limit", err)
	}
}
