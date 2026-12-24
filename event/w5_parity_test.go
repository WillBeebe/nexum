package event

import (
	"strings"
	"testing"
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

	// Direct Fari boundary check: utf8_cut_256.
	cut, err := eventw5.TryUtf8Cut256([]byte(strings.Repeat("a", 255) + "é"))
	if err != nil || cut != 255 {
		t.Fatalf("TryUtf8Cut256 = %d, %v, want 255", cut, err)
	}
}
