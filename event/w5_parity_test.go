package event

import (
	"bytes"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/event/internal/eventw5"
)

func TestEventW5BoundaryAndParity(t *testing.T) {
	// Token bounds: 1..96 allowed, 0 and 97 rejected cleanly.
	if !isToken("a") {
		t.Fatal("1-byte token should pass")
	}
	if !isToken(strings.Repeat("a", MaxTokenLen)) {
		t.Fatal("96-byte token should pass")
	}
	if isToken("") || isToken(strings.Repeat("a", MaxTokenLen+1)) || isToken(strings.Repeat("a", 512)) {
		t.Fatal("out-of-bounds token should fail cleanly")
	}

	// Digest bounds: exact 64 lowercase hex.
	if !isDigest(strings.Repeat("09abcdef", 8)) {
		t.Fatal("64-char hex digest should pass")
	}
	if isDigest(strings.Repeat("a", 63)) || isDigest(strings.Repeat("a", 65)) || isDigest(strings.Repeat("A", 64)) {
		t.Fatal("malformed digest should fail")
	}

	// Guardrail (7): \t and \x1b allowed in attr values, \x00/\r/\n rejected.
	r := Record{
		Component:        "kernel",
		Kind:             "audit",
		Action:           "emit",
		ObservedAtUnixMs: 1,
		Attrs:            map[string]string{"ok_ctrl": "a\tb\x1bc"},
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("allowed control bytes rejected: %v", err)
	}
	for _, bad := range []string{"a\x00b", "a\rb", "a\nb"} {
		r.Attrs["ok_ctrl"] = bad
		if err := r.Validate(); err == nil {
			t.Fatalf("disallowed control byte %q accepted", bad)
		}
	}

	// SanitizeValue and SanitizeToken on >65536 inputs.
	hugeSpaces := strings.Repeat(" ", 70000) + "hello\x00world\r\n" + strings.Repeat("x", 300)
	gotVal := SanitizeValue(hugeSpaces)
	if len(gotVal) != MaxValueLen || !strings.HasPrefix(gotVal, "hello world ") || !utf8.ValidString(gotVal) {
		t.Fatalf("SanitizeValue(>65536) got len=%d %q", len(gotVal), gotVal)
	}

	hugeTok := strings.Repeat("!", 70000) + "  Alpha-123  "
	if gotTok := SanitizeToken(hugeTok); gotTok != "alpha-123" {
		t.Fatalf("SanitizeToken(>65536) = %q, want alpha-123", gotTok)
	}

	// Multi-byte UTF-8 and consecutive invalid bytes in SanitizeValue parity with Go strings.ToValidUTF8.
	badUTF8 := "hi\xff\xfe\xfdthere\xc3"
	if got := SanitizeValue(badUTF8); got != "hi\uFFFDthere\uFFFD" {
		t.Fatalf("SanitizeValue consecutive invalid UTF-8 = %q, want %q", got, "hi\uFFFDthere\uFFFD")
	}

	// Direct Fari boundary check: utf8_cut_256 (valid UTF-8 and >=5 consecutive 0x80 bytes).
	cut, err := eventw5.TryUtf8Cut256([]byte(strings.Repeat("a", 255) + "é"))
	if err != nil || cut != 255 {
		t.Fatalf("TryUtf8Cut256 = %d, %v, want 255", cut, err)
	}
	cutCont, err := eventw5.TryUtf8Cut256(bytes.Repeat([]byte{0x80}, 300))
	if err != nil || cutCont != 0 {
		t.Fatalf("TryUtf8Cut256(300x0x80) = %d, %v, want 0, nil", cutCont, err)
	}

	// Regression tests for consecutive invalid UTF-8 runs across <=65536 (Fari) and >65536 sibling paths.
	invalidRunCases := []struct {
		name string
		in   string
		want string
	}{
		{"262_ff_plus_a", strings.Repeat("\xff", 262) + "a", "\uFFFDa"},
		{"300_ff_plus_a", strings.Repeat("\xff", 300) + "a", "\uFFFDa"},
		{"a_plus_262_ff_plus_b", "a" + strings.Repeat("\xff", 262) + "b", "a\uFFFDb"},
		{"a_plus_300_ff_plus_b", "a" + strings.Repeat("\xff", 300) + "b", "a\uFFFDb"},
		{"65535_ff_plus_a", strings.Repeat("\xff", 65535) + "a", "\uFFFDa"},
		{"65536_ff_only", strings.Repeat("\xff", 65536), "\uFFFD"},
		{"70000_ff_plus_a", strings.Repeat("\xff", 70000) + "a", "\uFFFDa"},
		{"a_plus_70000_ff_plus_b", "a" + strings.Repeat("\xff", 70000) + "b", "a\uFFFDb"},
		{"literal_fffd_plus_ff", "\uFFFD\xff", "\uFFFD\uFFFD"},
		{"trunc_254_plus_ff", strings.Repeat("a", 254) + "\xff\xff\xff", strings.Repeat("a", 254)},
		{"trunc_253_plus_ff", strings.Repeat("a", 253) + "\xff\xff\xff", strings.Repeat("a", 253) + "\uFFFD"},
		{"overlong_and_surrogate", "\xc0\xaf\xe0\x80\x80\xed\xa0\x80\xf4\x90\x80\x80z", "\uFFFDz"},
	}
	for _, tc := range invalidRunCases {
		got := SanitizeValue(tc.in)
		if got != tc.want {
			t.Fatalf("SanitizeValue(%s) = %q (len=%d), want %q (len=%d)", tc.name, got, len(got), tc.want, len(tc.want))
		}
		if len(tc.in) <= 65536 {
			res, rerr := eventw5.TrySanitizeValueBytes([]byte(tc.in))
			if rerr != nil || !res.Ok || string(res.Val) != tc.want {
				t.Fatalf("TrySanitizeValueBytes(%s) = ok=%v val=%q err=%v, want %q", tc.name, res.Ok, string(res.Val), rerr, tc.want)
			}
		}
	}

	// Direct TrySanitizeTokenBytes check on large leading non-alnum input.
	tokRes, tokErr := eventw5.TrySanitizeTokenBytes([]byte(strings.Repeat("!", 65000) + "ok"))
	if tokErr != nil || !tokRes.Ok || string(tokRes.Val) != "ok" {
		t.Fatalf("TrySanitizeTokenBytes(65000!+ok) = ok=%v val=%q err=%v, want ok", tokRes.Ok, string(tokRes.Val), tokErr)
	}

	// Exhaustive Unicode whitespace trimming parity between Fari is_unicode_space and Go unicode.IsSpace.
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) || r == '\x00' || r == '\r' || r == '\n' {
			continue
		}
		if unicode.IsSpace(r) {
			s := string(r) + "x" + string(r)
			if got := SanitizeValue(s); got != "x" {
				t.Fatalf("SanitizeValue failed to trim Unicode space U+%04X: got %q", r, got)
			}
		}
	}
}
