package identity

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestDistributedSigningAndImmutableAuthority(t *testing.T) {
	issuer, owner, mother, endpoint, policy, now := fixture(t)
	other, _ := circuit.NewIdentity()
	op, _ := other.Public()
	mp, _ := mother.Public()
	credential, _ := circuit.Mint(mother, "11111111"+strings.Repeat("2", 120), op)
	second, err := FromComlink(credential, map[string]string{"11111111": base64.StdEncoding.EncodeToString(mp.Signing)})
	if err != nil {
		t.Fatal(err)
	}
	ip, _ := issuer.Public()
	draft, err := Draft(ip, policy.Subject, policy.Audience, []Endpoint{second, endpoint}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	initialHash := draft.Hash()
	partial, err := draft.Countersign(issuer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = draft.VerifiedActive(); err == nil || len(draft.Signatures) != 0 || VerifyChain([]Binding{partial.Binding}) == nil {
		t.Fatal("partial signature authorized binding or mutated draft")
	}
	partial, err = partial.Countersign(owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = partial.VerifiedActive(); err == nil || VerifyChain([]Binding{partial.Binding}) == nil {
		t.Fatal("second owner signature missing")
	}
	bytes, err := partial.SigningBytes()
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(other.Signing, bytes)
	complete, err := partial.WithSignature(op.ID(), sig)
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 1
	verified, err := complete.VerifiedActive()
	if err != nil || complete.Hash() != initialHash || verified.Hash() != initialHash || VerifyChain([]Binding{verified}) != nil {
		t.Fatal("signature collection changed body or retained caller signature buffer", err)
	}
	current := &authority{}
	current.publish(verified, now)
	if _, err = Verify(context.Background(), []Binding{verified}, policy, current, now); err != nil {
		t.Fatal(err)
	}
	stranger, _ := circuit.NewIdentity()
	if _, err = complete.Countersign(stranger); err == nil {
		t.Fatal("unknown signer accepted")
	}
	if _, err = complete.WithSignature(op.ID(), sig); err == nil {
		t.Fatal("damaged signature accepted")
	}
	for _, mutate := range []func(*Binding){
		func(b *Binding) { b.Audience = "family:join" },
		func(b *Binding) { b.Subject.ID = "another-agent" },
		func(b *Binding) { b.Endpoints[0].Reference.ID = strings.Repeat("0", 128) },
	} {
		next, err := RotationDraft(verified, verified.Endpoints, now.Add(time.Second), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&next.Binding)
		for _, signer := range []Identity{issuer, owner, other} {
			next, err = next.Countersign(signer)
			if err != nil {
				t.Fatal(err)
			}
		}
		if VerifyChain([]Binding{verified, next.Binding}) == nil {
			t.Fatal("rotation changed immutable identity authority")
		}
	}
}

type authority struct {
	head      Head
	endpoints map[Reference]Observation
	failure   bool
}

func (a *authority) CurrentBinding(context.Context, Reference) (Head, error) {
	if a.failure {
		return Head{}, errors.New("offline")
	}
	return a.head, nil
}
func (a *authority) CurrentEndpoint(_ context.Context, r Reference) (Observation, error) {
	v, ok := a.endpoints[r]
	if !ok {
		return Observation{}, errors.New("unknown")
	}
	return v, nil
}
func (a *authority) publish(b Binding, now time.Time) {
	a.head = Head{Reference: b.Reference(), Revision: b.Revision, Hash: b.Hash(), Revoked: b.Status == "revoked", CheckedAt: now}
	a.endpoints = map[Reference]Observation{}
	for _, e := range b.Endpoints {
		a.endpoints[e.Reference] = Observation{Endpoint: e, CheckedAt: now}
	}
}
func fixture(t *testing.T) (Identity, Identity, Identity, Endpoint, Policy, time.Time) {
	t.Helper()
	issuer, _ := circuit.NewIdentity()
	owner, _ := circuit.NewIdentity()
	mother, _ := circuit.NewIdentity()
	p, _ := issuer.Public()
	o, _ := owner.Public()
	m, _ := mother.Public()
	// An all-digit Comlink number is still Comlink, never an implicit decimal alias.
	credential, e := circuit.Mint(mother, strings.Repeat("1", 128), o)
	if e != nil {
		t.Fatal(e)
	}
	endpoint, e := FromComlink(credential, map[string]string{"11111111": base64.StdEncoding.EncodeToString(m.Signing)})
	if e != nil {
		t.Fatal(e)
	}
	policy := Policy{Subject: Reference{Namespace: "agent.external/v1", Authority: p.ID(), ID: "public-agent-7"}, Audience: "comlink:peer-policy", Issuers: map[string]Public{p.ID(): p}}
	return issuer, owner, mother, endpoint, policy, time.Date(2026, 9, 5, 0, 0, 0, 0, time.UTC)
}
func TestBindingVerificationAndAuthorityBoundaries(t *testing.T) {
	issuer, owner, _, endpoint, policy, now := fixture(t)
	b, e := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, []Identity{owner}, now, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(b)
	var roundtrip Binding
	if e = json.Unmarshal(raw, &roundtrip); e != nil {
		t.Fatal(e)
	}
	current := &authority{}
	current.publish(b, now)
	if _, e = Verify(context.Background(), []Binding{roundtrip}, policy, current, now); e != nil {
		t.Fatal(e)
	}
	cases := map[string]func(*Binding, *Policy, *authority){
		"wrong audience":               func(_ *Binding, p *Policy, _ *authority) { p.Audience = "family:join" },
		"untrusted issuer":             func(_ *Binding, p *Policy, _ *authority) { p.Issuers = map[string]Public{} },
		"wrong subject":                func(_ *Binding, p *Policy, _ *authority) { p.Subject.ID = "family-seat" },
		"missing current state":        func(_ *Binding, _ *Policy, a *authority) { a.failure = true },
		"stale binding head":           func(_ *Binding, _ *Policy, a *authority) { a.head.Hash = strings.Repeat("0", 64) },
		"stale authority observation":  func(_ *Binding, _ *Policy, a *authority) { a.head.CheckedAt = now.Add(-31 * time.Second) },
		"future authority observation": func(_ *Binding, _ *Policy, a *authority) { a.head.CheckedAt = now.Add(time.Minute) },
		"revoked current head":         func(_ *Binding, _ *Policy, a *authority) { a.head.Revoked = true },
		"revoked native credential": func(_ *Binding, _ *Policy, a *authority) {
			v := a.endpoints[endpoint.Reference]
			v.Revoked = true
			a.endpoints[endpoint.Reference] = v
		},
		"changed native head": func(_ *Binding, _ *Policy, a *authority) {
			v := a.endpoints[endpoint.Reference]
			v.Endpoint.Head = strings.Repeat("0", 64)
			a.endpoints[endpoint.Reference] = v
		},
		"missing owner proof": func(b *Binding, _ *Policy, _ *authority) { delete(b.Signatures, endpoint.Owner.ID()) },
		"changed namespace":   func(b *Binding, _ *Policy, _ *authority) { b.Endpoints[0].Reference.Namespace = DecimalNamespace },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			var candidate Binding
			_ = json.Unmarshal(raw, &candidate)
			p := policy
			a := &authority{}
			a.publish(candidate, now)
			change(&candidate, &p, a)
			if _, e = Verify(context.Background(), []Binding{candidate}, p, a, now); e == nil {
				t.Fatal("unauthorized or stale claim accepted")
			}
		})
	}
	for _, at := range []time.Time{now.Add(-time.Second), now.Add(time.Hour)} {
		if _, e = Verify(context.Background(), []Binding{b}, policy, current, at); !errors.Is(e, ErrExpired) {
			t.Fatal("validity boundary", e)
		}
	}
	if _, e = Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, nil, now, time.Hour); e == nil {
		t.Fatal("issued without owner proof")
	}
	if _, e = Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, []Identity{owner}, now, MaxLifetime+time.Second); e == nil {
		t.Fatal("unbounded validity")
	}
}
func TestRotationRevocationAndStaleChains(t *testing.T) {
	issuer, owner, mother, endpoint, policy, now := fixture(t)
	b, e := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, []Identity{owner}, now, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	replacement, _ := circuit.NewIdentity()
	rp, _ := replacement.Public()
	mp, _ := mother.Public()
	credential, _ := circuit.Mint(mother, endpoint.Reference.ID, rp)
	nextEndpoint, e := FromComlink(credential, map[string]string{"11111111": base64.StdEncoding.EncodeToString(mp.Signing)})
	if e != nil {
		t.Fatal(e)
	}
	next, e := Rotate(b, issuer, []Endpoint{nextEndpoint}, []Identity{replacement}, now.Add(time.Second), time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	current := &authority{}
	current.publish(next, now.Add(time.Second))
	chain := []Binding{b, next}
	if _, e = Verify(context.Background(), chain, policy, current, now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e = Verify(context.Background(), []Binding{b}, policy, current, now.Add(time.Second)); !errors.Is(e, ErrStale) {
		t.Fatal("stale binding survived rotation", e)
	}
	if _, e = Revoke(next, owner, now.Add(2*time.Second)); e == nil {
		t.Fatal("old owner revoked new revision")
	}
	revoked, e := Revoke(next, replacement, now.Add(2*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	chain = append(chain, revoked)
	current.publish(revoked, now.Add(2*time.Second))
	if VerifyChain(chain) != nil {
		t.Fatal("revocation signature invalid")
	}
	if _, e = Verify(context.Background(), chain, policy, current, now.Add(2*time.Second)); !errors.Is(e, ErrRevoked) {
		t.Fatal(e)
	}
	if _, e = Rotate(revoked, issuer, []Endpoint{nextEndpoint}, []Identity{replacement}, now.Add(3*time.Second), time.Hour); e == nil {
		t.Fatal("revoked binding reopened")
	}
	if _, e = Revoke(b, issuer, now.Add(time.Second)); e != nil {
		t.Fatal("issuer could not revoke", e)
	}
	// Native owner change invalidates even an otherwise-current old binding.
	current.publish(b, now)
	current.endpoints[endpoint.Reference] = Observation{Endpoint: nextEndpoint, CheckedAt: now}
	if _, e = Verify(context.Background(), []Binding{b}, policy, current, now); !errors.Is(e, ErrStale) {
		t.Fatal("native rotation not checked", e)
	}
}
func TestDistinctEndpointOwnersMustEachSign(t *testing.T) {
	issuer, owner, _, comlink, policy, now := fixture(t)
	other, _ := circuit.NewIdentity()
	otherPub, _ := other.Public()
	otherEndpoint := Endpoint{
		Reference:     Reference{DecimalNamespace, strings.Repeat("a", 64), strings.Repeat("1", 128)},
		Owner:         otherPub,
		NativeVersion: 1,
		Head:          strings.Repeat("b", 64),
	}
	if otherEndpoint.Reference == comlink.Reference {
		t.Fatal("namespace separation")
	}
	// Distinct endpoint owners must each sign; a valid issuer cannot waive this.
	if _, e := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{otherEndpoint, comlink}, []Identity{owner}, now, time.Hour); e == nil {
		t.Fatal("missing secondary owner signature accepted")
	}
	if _, e := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{otherEndpoint, comlink}, []Identity{owner, other}, now, time.Hour); e != nil {
		t.Fatal("valid multi-endpoint binding rejected:", e)
	}
}

func TestBodyRevisionPreviousAndRevocationRules(t *testing.T) {
	issuer, owner, _, endpoint, policy, now := fixture(t)
	b, err := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, []Identity{owner}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	genesis := b
	genesis.Status = "revoked"
	genesis.Signatures = nil
	genesis.ExpiresAt = genesis.At.Add(-time.Hour)
	if err = genesis.sign(issuer); err != nil {
		t.Fatal(err)
	}
	if genesis.validateBody() == nil || genesis.verifyRecord() == nil || VerifyChain([]Binding{genesis}) == nil {
		t.Fatal("revoked genesis accepted")
	}
	linked := b
	linked.Previous = b.Hash()
	linked.Signatures = nil
	if linked.validateBody() == nil || linked.verifyRecord() == nil {
		t.Fatal("revision 1 with previous accepted")
	}
	if _, err = RotationDraft(linked, b.Endpoints, now.Add(time.Second), time.Hour); err == nil {
		t.Fatal("rotation draft accepted a genesis body that names a previous hash")
	}
	missing := b
	missing.Revision = 2
	missing.Previous = ""
	missing.Signatures = nil
	if missing.validateBody() == nil {
		t.Fatal("missing previous accepted")
	}
	malformed := missing
	malformed.Previous = "abcd"
	if malformed.validateBody() == nil {
		t.Fatal("malformed previous accepted")
	}
	upper := missing
	upper.Previous = strings.Repeat("AB", 32)
	if upper.validateBody() == nil {
		t.Fatal("uppercase previous accepted")
	}
	draft, err := Draft(b.Issuer, b.Subject, b.Audience, b.Endpoints, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	partial, err := draft.Countersign(issuer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = partial.VerifiedActive(); err == nil || partial.verifyRecord() == nil {
		t.Fatal("partial countersignature is verified authority")
	}
	// Revocation after the original expiry keeps that expiry and the endpoints.
	after := b.ExpiresAt.Add(time.Second)
	revoked, err := Revoke(b, issuer, after)
	if err != nil {
		t.Fatal(err)
	}
	if !revoked.ExpiresAt.Equal(b.ExpiresAt) || !after.After(revoked.ExpiresAt) || digest("endpoints", revoked.Endpoints) != digest("endpoints", b.Endpoints) {
		t.Fatal("revocation rewrote expiry or endpoints", revoked.ExpiresAt, revoked.At)
	}
	if revoked.validateBody() != nil || verifySuccessor(b, revoked) != nil {
		t.Fatal("revocation after expiry rejected")
	}
	both, err := revoked.Countersign(owner)
	if err != nil || len(both.Signatures) < 2 || verifySuccessor(b, both) != nil || both.verifyRecord() != nil {
		t.Fatal("one-or-more revocation signatures rejected", err)
	}
	if _, err = both.VerifiedActive(); err == nil {
		t.Fatal("revoked body reported as verified active")
	}
	unsigned := both
	unsigned.Signatures = nil
	if unsigned.verifyRecord() == nil {
		t.Fatal("unsigned revocation accepted")
	}
	current := &authority{}
	current.publish(both, after)
	if VerifyChain([]Binding{b, both}) != nil {
		t.Fatal("multi-signature revocation chain")
	}
	if _, err = Verify(context.Background(), []Binding{b, both}, policy, current, after); !errors.Is(err, ErrRevoked) {
		t.Fatal("expired revocation hidden", err)
	}
}

func assertPanics(t *testing.T, label string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s: expected panic fail-closed, did not panic", label)
		}
	}()
	fn()
}

func TestBindingOutOfRangeAndInvalidTimesFailClosed(t *testing.T) {
	issuer, owner, _, endpoint, policy, now := fixture(t)
	pub, err := issuer.Public()
	if err != nil {
		t.Fatal(err)
	}
	b1, err := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, []Identity{owner}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := Issue(issuer, policy.Subject, "comlink:secondary-policy", []Endpoint{endpoint}, []Identity{owner}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if b1.Hash() == b2.Hash() {
		t.Fatal("distinct valid bindings collided")
	}

	badPlus24 := time.FixedZone("bad-plus24", 24*3600)
	badMinus24 := time.FixedZone("bad-minus24", -24*3600)
	cases := []struct {
		name      string
		at        time.Time
		expiresAt time.Time
	}{
		{"at year -1", time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(-1, 1, 1, 1, 0, 0, 0, time.UTC)},
		{"at year 10000", time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(10000, 1, 1, 1, 0, 0, 0, time.UTC)},
		{"expires_at wraps to year 10000", time.Date(9999, 12, 31, 23, 30, 0, 0, time.UTC), time.Date(10000, 1, 1, 0, 30, 0, 0, time.UTC)},
		{"at invalid timezone offset", now.In(badPlus24), now.Add(time.Hour)},
		{"expires_at invalid timezone offset", now, now.Add(time.Hour).In(badMinus24)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i, base := range []Binding{b1, b2} {
				cand := base
				cand.At = tc.at
				cand.ExpiresAt = tc.expiresAt
				if err := cand.validateBody(); !errors.Is(err, ErrInvalid) {
					t.Fatalf("cand[%d].validateBody() = %v, want ErrInvalid", i, err)
				}
				if raw, err := cand.SigningBytes(); !errors.Is(err, ErrInvalid) || raw != nil {
					t.Fatalf("cand[%d].SigningBytes() = (%v, %v), want (nil, ErrInvalid)", i, raw, err)
				}
				if _, err := cand.Countersign(issuer); !errors.Is(err, ErrInvalid) {
					t.Fatalf("cand[%d].Countersign() = %v, want ErrInvalid", i, err)
				}
				if _, err := cand.WithSignature(pub.ID(), make([]byte, ed25519.SignatureSize)); !errors.Is(err, ErrInvalid) {
					t.Fatalf("cand[%d].WithSignature() = %v, want ErrInvalid", i, err)
				}
				if _, err := cand.VerifiedActive(); !errors.Is(err, ErrInvalid) {
					t.Fatalf("cand[%d].VerifiedActive() = %v, want ErrInvalid", i, err)
				}
				if err := VerifyChain([]Binding{cand}); !errors.Is(err, ErrInvalid) {
					t.Fatalf("cand[%d].VerifyChain() = %v, want ErrInvalid", i, err)
				}
				assertPanics(t, tc.name+"/Hash", func() { _ = cand.Hash() })
			}
		})
	}

	for _, at := range []time.Time{
		time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(9999, 12, 31, 23, 30, 0, 0, time.UTC),
	} {
		if _, err := Draft(pub, policy.Subject, policy.Audience, []Endpoint{endpoint}, at, time.Hour); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Draft(%v) = %v, want ErrInvalid", at, err)
		}
		if _, err := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, []Identity{owner}, at, time.Hour); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Issue(%v) = %v, want ErrInvalid", at, err)
		}
	}
	for _, at := range []time.Time{
		time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
	} {
		if _, err := Revoke(b1, issuer, at); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Revoke(%v) = %v, want ErrInvalid", at, err)
		}
	}

	// Valid RFC 3339 boundary years (0 and 9999) still succeed.
	for _, at := range []time.Time{
		time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(9999, 12, 31, 22, 0, 0, 0, time.UTC),
	} {
		validB, err := Issue(issuer, policy.Subject, policy.Audience, []Endpoint{endpoint}, []Identity{owner}, at, time.Hour)
		if err != nil {
			t.Fatalf("Issue boundary %v failed: %v", at, err)
		}
		if _, err := validB.SigningBytes(); err != nil {
			t.Fatalf("SigningBytes boundary %v failed: %v", at, err)
		}
	}

	assertPanics(t, "wire unmarshalable value", func() {
		_ = wire("binding", struct{ Bad func() }{Bad: func() {}})
	})
}
