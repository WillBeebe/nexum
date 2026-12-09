package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/rand"
	"slices"
	"testing"
)

func steerKey(t *testing.T) (Identity, Public) {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	public, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	return id, public
}

func payloadDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func steerFixture(payload []byte) SteerDirective {
	return SteerDirective{
		DirectiveID: "dir-20261120-0042", Epoch: 19, Layer: 3, Op: SteerAppend,
		Selector: SteerSelector{Roles: []string{"builder", "witness"}, Subsystems: []string{"wal"}},
		Priority: 100, PayloadSHA256: payloadDigest(payload), TTLTurns: 20, ExpiresHeight: 500,
		Reason: "validate header length before allocation",
	}
}

func TestSteerSelectorSemantics(t *testing.T) {
	p := AgentProfile{AgentID: "ag-s02-00442", Role: "builder", MicroRole: "mutation-hunter",
		Subsystem: "wal", ModelFamily: "grok", Shard: 2, Tags: []string{"canary-arm-a", "eu"}, FailStreak: 2}
	cases := []struct {
		name string
		s    SteerSelector
		want bool
	}{
		{"wildcard", SteerSelector{}, true},
		{"or within role", SteerSelector{Roles: []string{"witness", "builder"}}, true},
		{"role miss", SteerSelector{Roles: []string{"witness"}}, false},
		{"and across dimensions", SteerSelector{Roles: []string{"builder"}, Subsystems: []string{"wal"}, ModelFamilies: []string{"grok"}}, true},
		{"and fails on one dimension", SteerSelector{Roles: []string{"builder"}, ModelFamilies: []string{"deepseek"}}, false},
		{"shard or", SteerSelector{Shards: []int{0, 2}}, true},
		{"shard miss", SteerSelector{Shards: []int{0, 1}}, false},
		{"any tag", SteerSelector{Tags: []string{"canary-arm-b", "eu"}}, true},
		{"tag miss", SteerSelector{Tags: []string{"canary-arm-b"}}, false},
		{"micro role", SteerSelector{MicroRoles: []string{"mutation-hunter"}}, true},
		{"agent id", SteerSelector{AgentIDs: []string{"ag-s02-00442"}}, true},
		{"agent id miss", SteerSelector{AgentIDs: []string{"ag-s02-00443"}}, false},
		{"fail streak met", SteerSelector{MinFailStreak: 2}, true},
		{"fail streak unmet", SteerSelector{MinFailStreak: 3}, false},
	}
	for _, c := range cases {
		if got := c.s.Matches(p); got != c.want {
			t.Errorf("%s: Matches = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSteerSignVerify(t *testing.T) {
	id, public := steerKey(t)
	payload := []byte("check MaxFrameSize before version or allocation")
	auth := []SteerAuthority{{Key: public, MaxLayer: 5}}

	sd, err := SignSteerDirective(id, steerFixture(payload))
	if err != nil {
		t.Fatal(err)
	}
	if sd.Directive.Issuer != public.ID() {
		t.Fatal("issuer not filled from identity")
	}
	if err := VerifySteerDirective(sd, auth, 100, payload); err != nil {
		t.Fatal(err)
	}
	if err := VerifySteerDirective(sd, auth, 500, nil); err != nil {
		t.Fatal("expiry height is inclusive:", err)
	}

	forged := sd
	forged.Directive.Priority = 1000
	if err := VerifySteerDirective(forged, auth, 100, payload); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("tampered directive:", err)
	}
	badSig := sd
	badSig.Signature = slices.Clone(sd.Signature)
	badSig.Signature[0] ^= 1
	if err := VerifySteerDirective(badSig, auth, 100, payload); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("forged signature:", err)
	}

	_, other := steerKey(t)
	if err := VerifySteerDirective(sd, []SteerAuthority{{Key: other, MaxLayer: 5}}, 100, payload); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("unpinned issuer:", err)
	}
	if err := VerifySteerDirective(sd, nil, 100, payload); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("no authorities:", err)
	}

	if err := VerifySteerDirective(sd, auth, 501, payload); !errors.Is(err, ErrSteerExpired) {
		t.Fatal("expired:", err)
	}
	if err := VerifySteerDirective(sd, auth, 100, []byte("disable the sandbox")); !errors.Is(err, ErrSteerPayload) {
		t.Fatal("payload mismatch:", err)
	}

	mismatched := steerFixture(payload)
	mismatched.Issuer = other.ID()
	if _, err := SignSteerDirective(id, mismatched); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("signing as another issuer:", err)
	}
}

func TestSteerConstitutionalLockAndMalformed(t *testing.T) {
	id, public := steerKey(t)
	payload := []byte("x")
	auth := []SteerAuthority{{Key: public, MaxLayer: 5}}

	l0 := steerFixture(payload)
	l0.Layer = 0
	if _, err := SignSteerDirective(id, l0); !errors.Is(err, ErrConstitutionalLock) {
		t.Fatal("sign layer 0:", err)
	}
	// A layer 0 directive signed outside SignSteerDirective is still refused.
	l0.Issuer = public.ID()
	raw := SignedSteerDirective{Directive: l0, Signature: Sign(id, SteerSignatureDomain, l0)}
	if err := VerifySteerDirective(raw, auth, 1, payload); !errors.Is(err, ErrConstitutionalLock) {
		t.Fatal("verify layer 0:", err)
	}

	bad := map[string]func(*SteerDirective){
		"layer 6":         func(d *SteerDirective) { d.Layer = 6 },
		"negative layer":  func(d *SteerDirective) { d.Layer = -1 },
		"empty id":        func(d *SteerDirective) { d.DirectiveID = "" },
		"bad op":          func(d *SteerDirective) { d.Op = "merge" },
		"non-hex payload": func(d *SteerDirective) { d.PayloadSHA256 = "zz" },
		"missing payload": func(d *SteerDirective) { d.PayloadSHA256 = "" },
		"negative ttl":    func(d *SteerDirective) { d.TTLTurns = -1 },
		"oversized reason": func(d *SteerDirective) {
			d.Reason = string(make([]byte, 4097))
		},
		"bad ratification": func(d *SteerDirective) { d.RatificationProtocolID = "protocol" },
		"negative shard":   func(d *SteerDirective) { d.Selector.Shards = []int{-1} },
		"duplicate role":   func(d *SteerDirective) { d.Selector.Roles = []string{"a", "a"} },
		"empty tag":        func(d *SteerDirective) { d.Selector.Tags = []string{""} },
	}
	for name, mutate := range bad {
		d := steerFixture(payload)
		mutate(&d)
		if _, err := SignSteerDirective(id, d); !errors.Is(err, ErrSteerDirective) {
			t.Errorf("sign %s: %v", name, err)
		}
		d.Issuer = public.ID()
		sd := SignedSteerDirective{Directive: d, Signature: Sign(id, SteerSignatureDomain, d)}
		if err := VerifySteerDirective(sd, auth, 1, nil); !errors.Is(err, ErrSteerDirective) {
			t.Errorf("verify %s: %v", name, err)
		}
	}

	revoke := steerFixture(payload)
	revoke.Op, revoke.PayloadSHA256 = SteerRevoke, ""
	sd, err := SignSteerDirective(id, revoke)
	if err != nil {
		t.Fatal("revoke without payload:", err)
	}
	if err := VerifySteerDirective(sd, auth, 1, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSteerAuthorityScope(t *testing.T) {
	id, public := steerKey(t)
	payload := []byte("shard coaching")
	captain := []SteerAuthority{{Key: public, AllowedShards: []int{0}, MaxLayer: 5}}

	sign := func(shards []int, layer int) SignedSteerDirective {
		d := steerFixture(payload)
		d.Selector.Shards, d.Layer = shards, layer
		sd, err := SignSteerDirective(id, d)
		if err != nil {
			t.Fatal(err)
		}
		return sd
	}
	if err := VerifySteerDirective(sign([]int{0}, 5), captain, 1, payload); err != nil {
		t.Fatal("own shard:", err)
	}
	if err := VerifySteerDirective(sign([]int{1, 2}, 5), captain, 1, payload); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("foreign shards:", err)
	}
	if err := VerifySteerDirective(sign([]int{0, 1}, 5), captain, 1, payload); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("partly foreign shards:", err)
	}
	if err := VerifySteerDirective(sign(nil, 5), captain, 1, payload); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("all shards from a captain:", err)
	}

	limited := []SteerAuthority{{Key: public, MaxLayer: 4}}
	if err := VerifySteerDirective(sign(nil, 4), limited, 1, payload); err != nil {
		t.Fatal("within max layer:", err)
	}
	if err := VerifySteerDirective(sign(nil, 5), limited, 1, payload); !errors.Is(err, ErrSteerUnauthorized) {
		t.Fatal("max layer exceeded:", err)
	}
	// A broader pin for the same key still admits what the narrow pin does not.
	both := append(slices.Clone(captain), SteerAuthority{Key: public, MaxLayer: 5})
	if err := VerifySteerDirective(sign([]int{1, 2}, 5), both, 1, payload); err != nil {
		t.Fatal("broader pin:", err)
	}
}

func steerComposeFixture() (AgentProfile, []SteerDirective) {
	p := AgentProfile{AgentID: "ag-1", Role: "builder", Subsystem: "wal", ModelFamily: "grok", Shard: 3, FailStreak: 2}
	h := func(s string) string { return payloadDigest([]byte(s)) }
	d := func(id string, epoch uint64, layer int, op string, prio int, sel SteerSelector) SteerDirective {
		x := SteerDirective{DirectiveID: id, Epoch: epoch, Layer: layer, Op: op, Selector: sel,
			Priority: prio, PayloadSHA256: h(id + op), Issuer: Hash("issuer")}
		if op == SteerRevoke {
			x.PayloadSHA256 = ""
		}
		return x
	}
	all := SteerSelector{}
	return p, []SteerDirective{
		d("program", 1, 1, SteerAppend, 10, all),
		d("adr-7", 1, 1, SteerAppend, 20, all),
		d("role-card", 1, 2, SteerAppend, 5, SteerSelector{Roles: []string{"builder"}}),
		d("role-old", 1, 2, SteerAppend, 50, all),
		d("role-pivot", 2, 2, SteerReplace, 40, all), // clears role-card (5), keeps role-old (50)
		d("role-pivot-lo", 2, 2, SteerReplace, 30, all),
		d("witness-only", 1, 2, SteerAppend, 99, SteerSelector{Roles: []string{"witness"}}),
		d("wal-inv", 1, 3, SteerAppend, 10, SteerSelector{Subsystems: []string{"wal"}}),
		d("wal-inv", 3, 3, SteerAppend, 15, SteerSelector{Subsystems: []string{"wal"}}), // newer epoch supersedes
		d("advisory", 1, 3, SteerAppend, 10, all),
		d("advisory", 2, 3, SteerRevoke, 0, all),
		d("readded", 1, 4, SteerAppend, 1, all),
		d("readded", 1, 4, SteerRevoke, 0, all),
		d("readded", 2, 4, SteerAppend, 2, all), // later epoch survives the revoke
		d("coach", 1, 5, SteerAppend, 1, SteerSelector{MinFailStreak: 2, Shards: []int{3}}),
		d("other-shard", 1, 5, SteerAppend, 1, SteerSelector{Shards: []int{4}}),
		d("lock", 1, 0, SteerAppend, 1000, all), // never composed
	}
}

func TestComposeContextStack(t *testing.T) {
	p, directives := steerComposeFixture()
	l0 := Hash("constitution")
	layers, hash := ComposeContextStack(l0, directives, p)
	var got []string
	for _, l := range layers {
		got = append(got, l.DirectiveID)
	}
	want := []string{"adr-7", "program", "role-old", "role-pivot", "wal-inv", "readded", "coach"}
	if !slices.Equal(got, want) {
		t.Fatalf("stack = %v, want %v", got, want)
	}
	if layers[4].Priority != 15 || layers[5].Priority != 2 {
		t.Fatalf("superseding epochs not used: %+v", layers)
	}
	if !protocolHash(hash) {
		t.Fatal("hash not hex sha256:", hash)
	}

	if otherL0, h := ComposeContextStack(Hash("constitution-2"), directives, p); h == hash || !slices.Equal(otherL0, layers) {
		t.Fatal("L0 must bind the hash without changing layers")
	}
	witness := p
	witness.Role = "witness"
	if _, h := ComposeContextStack(l0, directives, witness); h == hash {
		t.Fatal("different profile produced same context")
	}
	empty, h := ComposeContextStack(l0, nil, p)
	if len(empty) != 0 || !protocolHash(h) {
		t.Fatal("empty stack:", empty, h)
	}
}

func TestComposeContextStackOrderIndependent(t *testing.T) {
	p, directives := steerComposeFixture()
	l0 := Hash("constitution")
	wantLayers, wantHash := ComposeContextStack(l0, directives, p)
	rng := rand.New(rand.NewSource(7))
	for i := range 20 {
		shuffled := slices.Clone(directives)
		rng.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
		layers, hash := ComposeContextStack(l0, shuffled, p)
		if hash != wantHash || !slices.Equal(layers, wantLayers) {
			t.Fatalf("shuffle %d changed the effective context", i)
		}
	}
}

func TestSteerSignClonesSelectorAndEdgeCases(t *testing.T) {
	id, public := steerKey(t)
	payload := []byte("bounded selector ownership")
	auth := []SteerAuthority{{Key: public, MaxLayer: 5}}

	d := steerFixture(payload)
	d.ExpiresHeight = 0 // 0 means no height expiry
	d.Selector.Shards = []int{1, 2}
	d.Selector.Tags = []string{"canary"}
	sd, err := SignSteerDirective(id, d)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating caller-owned selector slices after signing must not alter sd.
	d.Selector.Roles[0] = "mutated"
	d.Selector.Shards[0] = 99
	d.Selector.Tags[0] = "mutated"
	if err := VerifySteerDirective(sd, auth, ^uint64(0), payload); err != nil {
		t.Fatalf("caller slice mutation broke signed directive or zero expiry failed: %v", err)
	}
	if sd.Directive.Selector.Roles[0] != "builder" || sd.Directive.Selector.Shards[0] != 1 || sd.Directive.Selector.Tags[0] != "canary" {
		t.Fatalf("signed directive aliased caller selector: %+v", sd.Directive.Selector)
	}

	// MinFailStreak == 0 is a wildcard even if AgentProfile.FailStreak is negative.
	negProfile := AgentProfile{Role: "builder", FailStreak: -1}
	if !(SteerSelector{MinFailStreak: 0}).Matches(negProfile) {
		t.Fatal("MinFailStreak 0 failed to act as wildcard for negative FailStreak")
	}
	if (SteerSelector{MinFailStreak: 1}).Matches(negProfile) {
		t.Fatal("MinFailStreak 1 matched negative FailStreak")
	}

	// Revoke without PayloadSHA256 rejects a non-nil payload.
	rev := steerFixture(payload)
	rev.Op, rev.PayloadSHA256 = SteerRevoke, ""
	signedRev, err := SignSteerDirective(id, rev)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySteerDirective(signedRev, auth, 1, []byte{}); !errors.Is(err, ErrSteerPayload) {
		t.Fatalf("revoke with empty PayloadSHA256 and non-nil payload got %v, want ErrSteerPayload", err)
	}
}
