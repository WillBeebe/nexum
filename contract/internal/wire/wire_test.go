package wire_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
)

type sample struct {
	A string  `json:"a"`
	B *string `json:"b,omitempty"`
}

func TestDecodeStrictRejections(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		code string
	}{
		{"trailing_newline", `{"a":"ok"}` + "\n", contract.CodeMalformed},
		{"whitespace", `{ "a": "ok" }`, contract.CodeMalformed},
		{"unknown_field", `{"a":"ok","c":"x"}`, contract.CodeMalformed},
		{"duplicate_key", `{"a":"first","a":"ok"}`, contract.CodeMalformed},
		{"case_variant_key", `{"A":"ok"}`, contract.CodeMalformed},
		{"explicit_null", `{"a":"ok","b":null}`, contract.CodeMalformed},
		{"missing_required", `{}`, contract.CodeMalformed},
		{"unpaired_surrogate", `{"a":"\uD800"}`, contract.CodeMalformed},
		{"invalid_utf8", "{\"a\":\"\xff\"}", contract.CodeMalformed},
		{"trailing_data", `{"a":"ok"}{}`, contract.CodeMalformed},
		{"depth_exceeded", strings.Repeat("[", 33) + strings.Repeat("]", 33), contract.CodeLimit},
		{"size_exceeded", `{"a":"` + strings.Repeat("x", 100) + `"}`, contract.CodeLimit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out sample
			err := wire.Decode([]byte(tc.raw), 80, &out)
			var fail *contract.Failure
			if !errors.As(err, &fail) || fail.Code != tc.code {
				t.Fatalf("got err=%v want code %s", err, tc.code)
			}
		})
	}
	var good sample
	if err := wire.Decode([]byte(`{"a":"ok"}`), 80, &good); err != nil || good.A != "ok" || good.B != nil {
		t.Fatalf("valid canonical decode failed: %+v err=%v", good, err)
	}
}

func TestNumberAndTimeCanonical(t *testing.T) {
	for _, bad := range []string{"", "00", "01", "-1", "+1", "1.0", "18446744073709551616"} {
		if _, ok := wire.Number(bad); ok {
			t.Fatalf("accepted noncanonical number %q", bad)
		}
	}
	if n, ok := wire.Number("0"); !ok || n != 0 {
		t.Fatalf("zero rejected: %d %v", n, ok)
	}
	if n, ok := wire.Number("42"); !ok || n != 42 {
		t.Fatalf("42 rejected: %d %v", n, ok)
	}
	for _, bad := range []string{"", "2026-12-20T12:00:00+00:00", "2026-12-20T12:00:00.100Z", "0001-01-01T00:00:00Z", "not-a-time"} {
		if _, ok := wire.Time(bad); ok {
			t.Fatalf("accepted noncanonical time %q", bad)
		}
	}
	if _, ok := wire.Time("2026-12-20T12:00:00Z"); !ok {
		t.Fatal("valid UTC time rejected")
	}
	if _, ok := wire.Time("2026-12-20T12:00:00.123456789Z"); !ok {
		t.Fatal("valid nano UTC time rejected")
	}
}
