package event_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/event"
	"github.com/WillBeebe/nexum/v3/nex"
)

var tokenRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:/-]{0,95}$`)

func mustIdentity(t *testing.T) (nex.Identity, nex.Public) {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func fixedIdentity(t *testing.T) (nex.Identity, nex.Public) {
	t.Helper()
	var signSeed, encSeed [32]byte
	for i := range signSeed {
		signSeed[i] = byte(i + 1)
		encSeed[i] = byte(i + 33)
	}
	signing := ed25519.NewKeyFromSeed(signSeed[:])
	enc, err := ecdh.X25519().NewPrivateKey(encSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	id := nex.Identity{Signing: signing, Encryption: enc.Bytes()}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func sampleRecord() event.Record {
	return event.Record{
		Attrs:            map[string]string{"env": "test", "role": "worker"},
		Metrics:          map[string]int64{"duration_ms": 42},
		Component:        "nexum.kernel",
		Kind:             "lease",
		Action:           "claim",
		Outcome:          "ok",
		CodifyTarget:     "policy:lease/v1",
		SubjectDigest:    strings.Repeat("a", 64),
		PolicyDigest:     strings.Repeat("b", 64),
		PrevDigest:       event.GenesisPrev,
		Origin:           "node-1",
		Seq:              1,
		ObservedAtUnixMs: 1700000000123,
		Count:            1,
	}
}

func TestSignVerifyAndTamper(t *testing.T) {
	id, pub := mustIdentity(t)
	otherID, otherPub := mustIdentity(t)

	rec := sampleRecord()
	env, err := event.Sign(id, rec)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if env.Schema != event.Schema {
		t.Fatalf("schema = %q, want %q", env.Schema, event.Schema)
	}
	if env.Author.ID() != pub.ID() {
		t.Fatalf("author = %s, want %s", env.Author.ID(), pub.ID())
	}
	if err := env.Verify(); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	// Mutating caller-owned maps after Sign must not affect the returned envelope.
	rec.Attrs["env"] = "mutated"
	rec.Metrics["duration_ms"] = 999
	if env.Record.Attrs["env"] != "test" || env.Record.Metrics["duration_ms"] != 42 {
		t.Fatal("Sign retained caller map references")
	}
	if err := env.Verify(); err != nil {
		t.Fatalf("Verify failed after caller mutation: %v", err)
	}

	// JSON round-trip preserves validity and digest.
	d1, err := env.Digest()
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var decoded event.Envelope
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Verify(); err != nil {
		t.Fatalf("round-trip Verify failed: %v", err)
	}
	d2, err := decoded.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("digest mismatch after round-trip: %s != %s", d1, d2)
	}

	// Tampering checks.
	tampers := []struct {
		name   string
		mutate func(*event.Envelope)
	}{
		{"schema", func(e *event.Envelope) { e.Schema = "nexum/event/v2" }},
		{"action", func(e *event.Envelope) { e.Record.Action = "release" }},
		{"count", func(e *event.Envelope) { e.Record.Count = 2 }},
		{"attr", func(e *event.Envelope) { e.Record.Attrs["env"] = "prod" }},
		{"metric", func(e *event.Envelope) { e.Record.Metrics["duration_ms"] = 43 }},
		{"signature_bit", func(e *event.Envelope) { e.Signature[0] ^= 0x01 }},
		{"signature_short", func(e *event.Envelope) { e.Signature = e.Signature[:32] }},
		{"author", func(e *event.Envelope) { e.Author = otherPub }},
		{"invalid_author", func(e *event.Envelope) { e.Author.Signing = []byte("short") }},
		{"oversized_sig", func(e *event.Envelope) { e.Signature = make([]byte, event.MaxEnvelopeBytes+1) }},
	}
	for _, tc := range tampers {
		t.Run(tc.name, func(t *testing.T) {
			var copyEnv event.Envelope
			if err := json.Unmarshal(wire, &copyEnv); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&copyEnv)
			if err := copyEnv.Verify(); err == nil {
				t.Fatalf("expected Verify error for tamper %s", tc.name)
			}
		})
	}

	// Invalid identity rejected without panicking.
	if _, err := event.Sign(nex.Identity{}, sampleRecord()); err == nil {
		t.Fatal("expected error for zero identity")
	}
	badID := id
	badID.Signing = append([]byte(nil), id.Signing...)
	badID.Signing[63] ^= 0xff
	if _, err := event.Sign(badID, sampleRecord()); err == nil {
		t.Fatal("expected error for corrupted identity")
	}

	// SignWith checks.
	if _, err := event.SignWith(pub, nil, sampleRecord()); err == nil {
		t.Fatal("expected error for nil signer")
	}
	if _, err := event.SignWith(nex.Public{}, func(string, any) ([]byte, error) { return nil, nil }, sampleRecord()); err == nil {
		t.Fatal("expected error for invalid pub")
	}
	sentinel := errors.New("signer boom")
	if _, err := event.SignWith(pub, func(string, any) ([]byte, error) { return nil, sentinel }, sampleRecord()); !errors.Is(err, sentinel) {
		t.Fatalf("got %v, want %v", err, sentinel)
	}
	// Mismatched signature from another key must fail.
	if _, err := event.SignWith(pub, func(domain string, v any) ([]byte, error) {
		return nex.Sign(otherID, domain, v), nil
	}, sampleRecord()); err == nil {
		t.Fatal("expected error for mismatched signer key")
	}
	// Signer mutating the passed record map must fail or not alter returned envelope.
	if _, err := event.SignWith(pub, func(domain string, v any) ([]byte, error) {
		r := v.(event.Record)
		r.Attrs["env"] = "hijacked"
		return nex.Sign(id, domain, r), nil
	}, sampleRecord()); err == nil {
		t.Fatal("expected error when signer mutates record before signing")
	}
	// Matching SignWith equals Sign.
	var seenDomain string
	env2, err := event.SignWith(pub, func(domain string, v any) ([]byte, error) {
		seenDomain = domain
		return nex.Sign(id, domain, v), nil
	}, sampleRecord())
	if err != nil {
		t.Fatalf("SignWith failed: %v", err)
	}
	if seenDomain != event.Domain {
		t.Fatalf("SignWith domain = %q, want %q", seenDomain, event.Domain)
	}
	if !bytes.Equal(env.Signature, env2.Signature) {
		t.Fatal("SignWith signature differs from Sign")
	}
}

func TestOversizedEnvelopeRejected(t *testing.T) {
	id, pub := mustIdentity(t)
	// Control char 0x1b is allowed by Validate (only \x00, \r, \n are banned)
	// and expands 6x to \u001b under encoding/json (16 * 256 * 6 = 24576 > 16384).
	rec := event.Record{
		Component:        "kernel",
		Kind:             "audit",
		Action:           "emit",
		ObservedAtUnixMs: 1,
		Attrs:            make(map[string]string, event.MaxAttrs),
	}
	val := strings.Repeat("\x1b", event.MaxValueLen)
	for i := range event.MaxAttrs {
		rec.Attrs[fmt.Sprintf("k%02d", i)] = val
	}
	if err := rec.Validate(); err != nil {
		t.Fatalf("expected record itself to pass Validate, got: %v", err)
	}

	called := false
	if _, err := event.SignWith(pub, func(domain string, v any) ([]byte, error) {
		called = true
		return nex.Sign(id, domain, v), nil
	}, rec); err == nil {
		t.Fatal("expected SignWith to reject oversized envelope")
	}
	if called {
		t.Fatal("SignWith should not invoke signer for oversized envelope")
	}
	if _, err := event.Sign(id, rec); err == nil {
		t.Fatal("expected Sign to reject oversized envelope")
	}

	// Manually signed oversized envelope must also be rejected by Verify.
	env := event.Envelope{
		Schema:    event.Schema,
		Author:    pub,
		Record:    rec,
		Signature: nex.Sign(id, event.Domain, rec),
	}
	if err := env.Verify(); err == nil {
		t.Fatal("expected Verify to reject oversized envelope")
	}
}

func TestRecordValidate(t *testing.T) {
	base := func() event.Record {
		return event.Record{
			Component:        "a",
			Kind:             "b",
			Action:           "c",
			ObservedAtUnixMs: 0,
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("minimal record invalid: %v", err)
	}

	// Exact boundary lengths pass.
	maxTok := "a" + strings.Repeat("_-.:/9", 15) + "01234" // 1 + 90 + 5 = 96
	if len(maxTok) != event.MaxTokenLen {
		t.Fatalf("maxTok len = %d", len(maxTok))
	}
	b := base()
	b.Component = maxTok
	b.Outcome = maxTok
	b.CodifyTarget = maxTok
	b.Origin = maxTok
	b.SubjectDigest = strings.Repeat("0123456789abcdef", 4)
	b.PolicyDigest = strings.Repeat("fedcba9876543210", 4)
	b.PrevDigest = event.GenesisPrev
	b.Attrs = make(map[string]string, event.MaxAttrs)
	b.Metrics = make(map[string]int64, event.MaxMetrics)
	for i := range event.MaxAttrs {
		b.Attrs[fmt.Sprintf("k%d", i)] = strings.Repeat("x", event.MaxValueLen)
	}
	for i := range event.MaxMetrics {
		b.Metrics[fmt.Sprintf("m%d", i)] = -int64(i) // negative metric values are allowed
	}
	if err := b.Validate(); err != nil {
		t.Fatalf("boundary record invalid: %v", err)
	}
	b.PrevDigest = strings.Repeat("a", 64)
	if err := b.Validate(); err != nil {
		t.Fatalf("hex prev_digest invalid: %v", err)
	}

	cases := []struct {
		name string
		mod  func(*event.Record)
	}{
		{"empty_component", func(r *event.Record) { r.Component = "" }},
		{"empty_kind", func(r *event.Record) { r.Kind = "" }},
		{"empty_action", func(r *event.Record) { r.Action = "" }},
		{"upper_component", func(r *event.Record) { r.Component = "Kernel" }},
		{"leading_dash", func(r *event.Record) { r.Kind = "-bad" }},
		{"leading_underscore", func(r *event.Record) { r.Action = "_bad" }},
		{"leading_dot", func(r *event.Record) { r.Outcome = ".bad" }},
		{"token_space", func(r *event.Record) { r.CodifyTarget = "a b" }},
		{"token_newline", func(r *event.Record) { r.Origin = "ok\n" }},
		{"token_too_long", func(r *event.Record) { r.Component = strings.Repeat("a", event.MaxTokenLen+1) }},
		{"token_unicode", func(r *event.Record) { r.Action = "café" }},
		{"bad_subject_upper", func(r *event.Record) { r.SubjectDigest = strings.Repeat("A", 64) }},
		{"bad_subject_short", func(r *event.Record) { r.SubjectDigest = strings.Repeat("a", 63) }},
		{"bad_subject_genesis", func(r *event.Record) { r.SubjectDigest = event.GenesisPrev }},
		{"bad_policy", func(r *event.Record) { r.PolicyDigest = strings.Repeat("g", 64) }},
		{"bad_prev", func(r *event.Record) { r.PrevDigest = "not-genesis" }},
		{"bad_prev_upper", func(r *event.Record) { r.PrevDigest = strings.Repeat("F", 64) }},
		{"neg_observed", func(r *event.Record) { r.ObservedAtUnixMs = -1 }},
		{"neg_count", func(r *event.Record) { r.Count = -1 }},
		{"too_many_attrs", func(r *event.Record) {
			r.Attrs = make(map[string]string, event.MaxAttrs+1)
			for i := range event.MaxAttrs + 1 {
				r.Attrs[fmt.Sprintf("k%d", i)] = "v"
			}
		}},
		{"too_many_metrics", func(r *event.Record) {
			r.Metrics = make(map[string]int64, event.MaxMetrics+1)
			for i := range event.MaxMetrics + 1 {
				r.Metrics[fmt.Sprintf("m%d", i)] = 1
			}
		}},
		{"empty_attr_key", func(r *event.Record) { r.Attrs = map[string]string{"": "v"} }},
		{"bad_attr_key", func(r *event.Record) { r.Attrs = map[string]string{"Bad": "v"} }},
		{"attr_too_long", func(r *event.Record) { r.Attrs = map[string]string{"k": strings.Repeat("x", event.MaxValueLen+1)} }},
		{"attr_nul", func(r *event.Record) { r.Attrs = map[string]string{"k": "a\x00b"} }},
		{"attr_cr", func(r *event.Record) { r.Attrs = map[string]string{"k": "a\rb"} }},
		{"attr_lf", func(r *event.Record) { r.Attrs = map[string]string{"k": "a\nb"} }},
		{"attr_invalid_utf8", func(r *event.Record) { r.Attrs = map[string]string{"k": "a\xffb"} }},
		{"empty_metric_key", func(r *event.Record) { r.Metrics = map[string]int64{"": 1} }},
		{"bad_metric_key", func(r *event.Record) { r.Metrics = map[string]int64{"m$": 1} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := base()
			tc.mod(&r)
			if err := r.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func makeChain(t *testing.T, id nex.Identity, startSeq uint64, startPrev string, n int) []event.Envelope {
	t.Helper()
	chain := make([]event.Envelope, 0, n)
	prev := startPrev
	for i := range n {
		rec := event.Record{
			Component:        "kernel",
			Kind:             "step",
			Action:           "advance",
			PrevDigest:       prev,
			Seq:              startSeq + uint64(i),
			ObservedAtUnixMs: 1700000000000 + int64(i),
		}
		env, err := event.Sign(id, rec)
		if err != nil {
			t.Fatal(err)
		}
		d, err := env.Digest()
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, env)
		prev = d
	}
	return chain
}

func TestVerifyChain(t *testing.T) {
	id, pub := mustIdentity(t)
	otherID, otherPub := mustIdentity(t)

	// Empty chain is valid.
	if err := event.VerifyChain(nil, ""); err != nil {
		t.Fatalf("empty chain failed: %v", err)
	}
	if err := event.VerifyChain([]event.Envelope{}, pub.ID()); err != nil {
		t.Fatalf("empty pinned chain failed: %v", err)
	}

	// Valid full chain starting at 1 with genesis.
	chain := makeChain(t, id, 1, event.GenesisPrev, 3)
	if err := event.VerifyChain(chain, ""); err != nil {
		t.Fatalf("valid unpinned chain failed: %v", err)
	}
	if err := event.VerifyChain(chain, pub.ID()); err != nil {
		t.Fatalf("valid pinned chain failed: %v", err)
	}

	// Valid contiguous chain starting above 1 with empty or genesis prev_digest.
	if err := event.VerifyChain(makeChain(t, id, 5, "", 3), pub.ID()); err != nil {
		t.Fatalf("contiguous chain with empty prev failed: %v", err)
	}
	if err := event.VerifyChain(makeChain(t, id, 5, event.GenesisPrev, 2), pub.ID()); err != nil {
		t.Fatalf("contiguous chain with genesis prev failed: %v", err)
	}

	// Wrong author pin.
	if err := event.VerifyChain(chain, otherPub.ID()); err == nil {
		t.Fatal("expected error for wrong pin")
	}

	// Mixed author fails when pinned, succeeds when unpinned if properly linked.
	d0, err := chain[0].Digest()
	if err != nil {
		t.Fatal(err)
	}
	e1Other, err := event.Sign(otherID, event.Record{
		Component:        "kernel",
		Kind:             "step",
		Action:           "advance",
		PrevDigest:       d0,
		Seq:              2,
		ObservedAtUnixMs: 1700000000001,
	})
	if err != nil {
		t.Fatal(err)
	}
	mixed := []event.Envelope{chain[0], e1Other}
	if err := event.VerifyChain(mixed, ""); err != nil {
		t.Fatalf("unpinned linked chain failed: %v", err)
	}
	if err := event.VerifyChain(mixed, pub.ID()); err == nil {
		t.Fatal("expected pinned mixed-author chain to fail")
	}

	// Seq 0 rejected.
	if err := event.VerifyChain(makeChain(t, id, 0, "", 1), ""); err == nil {
		t.Fatal("expected seq 0 chain to fail")
	}
	// Seq 1 requires genesis prev_digest.
	if err := event.VerifyChain(makeChain(t, id, 1, "", 1), ""); err == nil {
		t.Fatal("expected seq 1 with empty prev_digest to fail")
	}
	// Non-empty non-genesis prev_digest at index 0 rejected (including truncated suffix).
	if err := event.VerifyChain(chain[1:], pub.ID()); err == nil {
		t.Fatal("expected truncated chain with non-genesis prev_digest at index 0 to fail")
	}
	if err := event.VerifyChain(makeChain(t, id, 1, strings.Repeat("c", 64), 1), ""); err == nil {
		t.Fatal("expected seq 1 with hex prev_digest to fail")
	}

	// Gap in sequence (even with valid prev_digest).
	gapEnv, err := event.Sign(id, event.Record{
		Component:        "kernel",
		Kind:             "step",
		Action:           "advance",
		PrevDigest:       d0,
		Seq:              3,
		ObservedAtUnixMs: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := event.VerifyChain([]event.Envelope{chain[0], gapEnv}, pub.ID()); err == nil {
		t.Fatal("expected gap chain to fail")
	}

	// Duplicate envelope.
	if err := event.VerifyChain([]event.Envelope{chain[0], chain[0]}, pub.ID()); err == nil {
		t.Fatal("expected duplicate envelope chain to fail")
	}

	// Broken prev_digest (even with sequential seq).
	badPrevEnv, err := event.Sign(id, event.Record{
		Component:        "kernel",
		Kind:             "step",
		Action:           "advance",
		PrevDigest:       strings.Repeat("d", 64),
		Seq:              2,
		ObservedAtUnixMs: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := event.VerifyChain([]event.Envelope{chain[0], badPrevEnv}, pub.ID()); err == nil {
		t.Fatal("expected broken prev_digest to fail")
	}

	// Tampered envelope inside chain.
	tampered := append([]event.Envelope(nil), chain...)
	tampered[1].Record.Action = "tampered"
	if err := event.VerifyChain(tampered, pub.ID()); err == nil {
		t.Fatal("expected tampered chain to fail")
	}

	// Seq overflow at math.MaxUint64.
	maxEnv, err := event.Sign(id, event.Record{
		Component:        "kernel",
		Kind:             "step",
		Action:           "advance",
		PrevDigest:       event.GenesisPrev,
		Seq:              math.MaxUint64,
		ObservedAtUnixMs: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := event.VerifyChain([]event.Envelope{maxEnv}, pub.ID()); err != nil {
		t.Fatalf("single MaxUint64 seq failed: %v", err)
	}
	maxDigest, err := maxEnv.Digest()
	if err != nil {
		t.Fatal(err)
	}
	wrapEnv, err := event.Sign(id, event.Record{
		Component:        "kernel",
		Kind:             "step",
		Action:           "advance",
		PrevDigest:       maxDigest,
		Seq:              0,
		ObservedAtUnixMs: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := event.VerifyChain([]event.Envelope{maxEnv, wrapEnv}, pub.ID()); err == nil {
		t.Fatal("expected overflow wrap to fail")
	}
}

func TestSanitize(t *testing.T) {
	tokenCases := []struct {
		in, want string
	}{
		{"", "other"},
		{"   \t\n  ", "other"},
		{"---___...", "other"},
		{"  Kernel.V1:Run/Now-2_ok  ", "kernel.v1:run/now-2_ok"},
		{"___!!!Hello World!", "hello_world_"},
		{"café", "caf_"},
		{"abc\xffdef", "abc_def"},
		{"___" + strings.Repeat("A", 120), strings.Repeat("a", event.MaxTokenLen)},
		{"0start", "0start"},
	}
	for _, tc := range tokenCases {
		got := event.SanitizeToken(tc.in)
		if got != tc.want {
			t.Errorf("SanitizeToken(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if !tokenRE.MatchString(got) {
			t.Errorf("SanitizeToken(%q) = %q does not match token regex", tc.in, got)
		}
	}

	valCases := []struct {
		name, in, want string
	}{
		{"plain", "  hello world  ", "hello world"},
		{"controls", "a\x00b\rc\nd", "a b c d"},
		{"only_controls", "\x00\r\n  ", ""},
		{"invalid_utf8", "bad\xffutf8", "bad\uFFFDutf8"},
		{"exact_256_utf8", strings.Repeat("a", 254) + "é", strings.Repeat("a", 254) + "é"},
		{"split_2byte_utf8", strings.Repeat("a", 255) + "é", strings.Repeat("a", 255)},
		{"split_4byte_utf8", strings.Repeat("😀", 65), strings.Repeat("😀", 64)},
	}
	for _, tc := range valCases {
		got := event.SanitizeValue(tc.in)
		if got != tc.want {
			t.Errorf("%s: SanitizeValue got len=%d %q, want len=%d %q", tc.name, len(got), got, len(tc.want), tc.want)
		}
		if len(got) > event.MaxValueLen || !utf8.ValidString(got) || strings.ContainsAny(got, "\x00\r\n") {
			t.Errorf("%s: SanitizeValue violated invariants: %q", tc.name, got)
		}
	}
}

func TestBusConcurrencyAndEmit(t *testing.T) {
	id, _ := mustIdentity(t)

	// Nil bus and nil observer safety.
	var nilBus *event.Bus
	nilBus.Subscribe(nil)()
	nilBus.Publish(event.Envelope{})
	var nilFn event.ObserverFunc
	nilFn.ObserveEvent(event.Envelope{})

	var bus event.Bus
	bus.Subscribe(nil)()

	// Re-entrant subscribe/unsubscribe inside Publish callback must not deadlock.
	var unsubSelf func()
	var selfCalls atomic.Int64
	unsubSelf = bus.Subscribe(event.ObserverFunc(func(env event.Envelope) {
		selfCalls.Add(1)
		unsubSelf()
		unsubSelf() // idempotent
		// Mutate delivered copy to ensure caller and sibling observers are isolated.
		env.Record.Attrs["env"] = "poison"
		env.Signature[0] ^= 0xff
	}))

	var seenEnv atomic.Value
	unsubWatch := bus.Subscribe(event.ObserverFunc(func(env event.Envelope) {
		if err := env.Verify(); err != nil {
			t.Errorf("subscriber received tampered envelope: %v", err)
		}
		seenEnv.Store(env.Record.Attrs["env"])
	}))
	defer unsubWatch()

	env, err := event.Emit(&bus, id, sampleRecord())
	if err != nil {
		t.Fatalf("Emit failed: %v", err)
	}
	if env.Record.Attrs["env"] != "test" {
		t.Fatal("Emit return envelope mutated by subscriber")
	}
	if err := env.Verify(); err != nil {
		t.Fatalf("Emit return envelope corrupted by subscriber: %v", err)
	}
	if got := seenEnv.Load(); got != "test" {
		t.Fatalf("sibling subscriber saw %v, want test", got)
	}
	if selfCalls.Load() != 1 {
		t.Fatalf("selfCalls = %d, want 1", selfCalls.Load())
	}

	// Second emit should not invoke unsubscribed listener.
	if _, err := event.Emit(&bus, id, sampleRecord()); err != nil {
		t.Fatal(err)
	}
	if selfCalls.Load() != 1 {
		t.Fatalf("unsubscribed listener invoked again: %d", selfCalls.Load())
	}

	// Emit with nil observer still signs and returns.
	if _, err := event.Emit(nil, id, sampleRecord()); err != nil {
		t.Fatalf("Emit(nil) failed: %v", err)
	}
	// Emit with invalid record does not notify observer.
	var badCalls atomic.Int64
	if _, err := event.Emit(event.ObserverFunc(func(event.Envelope) {
		badCalls.Add(1)
	}), id, event.Record{}); err == nil {
		t.Fatal("expected Emit error for invalid record")
	}
	if badCalls.Load() != 0 {
		t.Fatal("observer invoked on failed Emit")
	}

	// Concurrent subscribe/unsubscribe/publish under -race.
	var total atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				unsub := bus.Subscribe(event.ObserverFunc(func(e event.Envelope) {
					total.Add(1)
					e.Record.Attrs["env"] = "race-write"
				}))
				bus.Publish(env)
				unsub()
			}
		})
	}
	wg.Wait()
	if total.Load() == 0 {
		t.Fatal("expected concurrent deliveries")
	}
	if env.Record.Attrs["env"] != "test" {
		t.Fatal("Publish mutated caller envelope")
	}
}

func TestFromReceipt(t *testing.T) {
	id, pub := mustIdentity(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	hash := strings.Repeat("e", 64)
	prev := strings.Repeat("f", 64)
	receipt := nex.Receipt{
		Seq:            7,
		At:             at,
		Action:         "Accept!",
		Actor:          "buyer\nline2",
		Note:           "CONFIDENTIAL_RAW_PAYLOAD_DO_NOT_COPY",
		PrevHash:       prev,
		Hash:           hash,
		ActorKey:       ed25519.PublicKey(pub.Signing),
		ActorSignature: bytes.Repeat([]byte{0x42}, ed25519.SignatureSize),
	}
	callerAttrs := map[string]string{
		"Custom Key":     "val\x00with\nnewlines",
		"receipt_action": "spoofed",
	}
	callerMetrics := map[string]int64{
		"Latency MS":  12,
		"receipt_seq": 999,
	}

	rec := event.FromReceipt(" Agreement/Core ", "", " OK ", receipt, 1700000000000, callerAttrs, callerMetrics)
	if err := rec.Validate(); err != nil {
		t.Fatalf("FromReceipt record invalid: %v", err)
	}
	if rec.Component != "agreement/core" || rec.Kind != "receipt" || rec.Action != "accept_" || rec.Outcome != "ok" {
		t.Fatalf("unexpected tokens: %+v", rec)
	}
	if rec.SubjectDigest != hash {
		t.Fatalf("SubjectDigest = %q, want %q", rec.SubjectDigest, hash)
	}
	if rec.ObservedAtUnixMs != 1700000000000 {
		t.Fatalf("ObservedAtUnixMs = %d", rec.ObservedAtUnixMs)
	}
	if rec.Attrs["receipt_action"] != "accept_" {
		t.Fatalf("receipt_action was overwritten or unsanitized: %q", rec.Attrs["receipt_action"])
	}
	if rec.Attrs["receipt_actor"] != "buyer line2" {
		t.Fatalf("receipt_actor = %q", rec.Attrs["receipt_actor"])
	}
	if rec.Attrs["receipt_prev_hash"] != prev {
		t.Fatalf("receipt_prev_hash = %q", rec.Attrs["receipt_prev_hash"])
	}
	wantKeyDigest := sha256.Sum256(pub.Signing)
	if rec.Attrs["receipt_actor_key_digest"] != hex.EncodeToString(wantKeyDigest[:]) {
		t.Fatalf("receipt_actor_key_digest = %q", rec.Attrs["receipt_actor_key_digest"])
	}
	if rec.Attrs["receipt_signed"] != "true" {
		t.Fatalf("receipt_signed = %q", rec.Attrs["receipt_signed"])
	}
	if rec.Attrs["custom_key"] != "val with newlines" {
		t.Fatalf("custom_key = %q", rec.Attrs["custom_key"])
	}
	if rec.Metrics["receipt_seq"] != 7 || rec.Metrics["receipt_at_unix_ms"] != at.UnixMilli() || rec.Metrics["latency_ms"] != 12 {
		t.Fatalf("unexpected metrics: %+v", rec.Metrics)
	}

	// Ensure raw payload, raw signature, and raw public key bytes do not appear in serialized record.
	wire, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	wireStr := string(wire)
	for _, forbidden := range []string{
		receipt.Note,
		base64.StdEncoding.EncodeToString(receipt.ActorSignature),
		base64.StdEncoding.EncodeToString(receipt.ActorKey),
	} {
		if strings.Contains(wireStr, forbidden) {
			t.Fatalf("serialized FromReceipt record leaked forbidden substring %q", forbidden)
		}
	}

	// Caller maps are not mutated.
	callerAttrs["Custom Key"] = "changed"
	if rec.Attrs["custom_key"] != "val with newlines" {
		t.Fatal("FromReceipt retained caller attrs map")
	}

	// Signable directly.
	if _, err := event.Sign(id, rec); err != nil {
		t.Fatalf("Sign(FromReceipt) failed: %v", err)
	}

	// Fallback to nex.Hash(receipt) when Hash is absent or non-64-hex, and cap maps at MaxAttrs/MaxMetrics.
	unsigned := nex.Receipt{Seq: 1, Action: "open", Actor: "buyer", Hash: "not-a-digest", PrevHash: "also-bad"}
	manyAttrs := make(map[string]string, 30)
	manyMetrics := make(map[string]int64, 30)
	for i := range 30 {
		manyAttrs[fmt.Sprintf("a%02d", i)] = "v"
		manyMetrics[fmt.Sprintf("m%02d", i)] = int64(i)
	}
	rec2 := event.FromReceipt("core", "recorded", "", unsigned, -50, manyAttrs, manyMetrics)
	if err := rec2.Validate(); err != nil {
		t.Fatalf("rec2 invalid: %v", err)
	}
	if rec2.Action != "recorded" || rec2.Outcome != "" || rec2.ObservedAtUnixMs != 0 {
		t.Fatalf("unexpected rec2 fields: %+v", rec2)
	}
	if rec2.SubjectDigest != nex.Hash(unsigned) {
		t.Fatalf("rec2 SubjectDigest = %q, want %q", rec2.SubjectDigest, nex.Hash(unsigned))
	}
	if _, ok := rec2.Attrs["receipt_prev_hash"]; ok {
		t.Fatal("invalid receipt_prev_hash should be omitted")
	}
	if len(rec2.Attrs) != event.MaxAttrs || len(rec2.Metrics) != event.MaxMetrics {
		t.Fatalf("caps not enforced: attrs=%d metrics=%d", len(rec2.Attrs), len(rec2.Metrics))
	}
}

func TestWireFormatGolden(t *testing.T) {
	id, pub := fixedIdentity(t)
	rec := sampleRecord()

	recJSON, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	wantRecJSON := `{"attrs":{"env":"test","role":"worker"},"metrics":{"duration_ms":42},` +
		`"component":"nexum.kernel","kind":"lease","action":"claim","outcome":"ok",` +
		`"codify_target":"policy:lease/v1",` +
		`"subject_digest":"` + strings.Repeat("a", 64) + `",` +
		`"policy_digest":"` + strings.Repeat("b", 64) + `",` +
		`"prev_digest":"genesis","origin":"node-1","seq":1,"observed_at_unix_ms":1700000000123,"count":1}`
	if string(recJSON) != wantRecJSON {
		t.Fatalf("record JSON mismatch:\n got: %s\nwant: %s", recJSON, wantRecJSON)
	}

	// Minimal record checks omitempty on optional fields and presence of required ones.
	minJSON, err := json.Marshal(event.Record{Component: "c", Kind: "k", Action: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"component":"c","kind":"k","action":"a","observed_at_unix_ms":0}`; string(minJSON) != want {
		t.Fatalf("minimal record JSON = %s, want %s", minJSON, want)
	}

	// Confirm Sign matches raw ed25519 over "nex-example/v1/nexum/codifiable-event/v1/" + nex.Hash(r).
	recSum := sha256.Sum256(recJSON)
	recHash := hex.EncodeToString(recSum[:])
	if recHash != nex.Hash(rec) {
		t.Fatalf("nex.Hash mismatch: %s != %s", nex.Hash(rec), recHash)
	}
	msg := []byte("nex-example/v1/nexum/codifiable-event/v1/" + recHash)
	wantSig := ed25519.Sign(ed25519.PrivateKey(id.Signing), msg)

	env, err := event.Sign(id, rec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(env.Signature, wantSig) {
		t.Fatalf("signature mismatch:\n got: %x\nwant: %x", env.Signature, wantSig)
	}

	// Confirm Envelope JSON field order matches frozen wire schema.
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	wantEnvJSON := fmt.Sprintf(
		`{"schema":"nexum/event/v1","author":{"signing_key":%q,"encryption_key":%q},"record":%s,"signature":%q}`,
		base64.StdEncoding.EncodeToString(pub.Signing),
		base64.StdEncoding.EncodeToString(pub.Encryption),
		wantRecJSON,
		base64.StdEncoding.EncodeToString(wantSig),
	)
	if string(envJSON) != wantEnvJSON {
		t.Fatalf("envelope JSON mismatch:\n got: %s\nwant: %s", envJSON, wantEnvJSON)
	}
	envSum := sha256.Sum256(envJSON)
	wantDigest := hex.EncodeToString(envSum[:])
	gotDigest, err := env.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if gotDigest != wantDigest {
		t.Fatalf("envelope digest = %s, want %s", gotDigest, wantDigest)
	}
}
