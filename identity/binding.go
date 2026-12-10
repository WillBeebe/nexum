// Package identity binds explicitly namespaced identities without granting
// capabilities, membership, family seats, routing rights or telephone access.
package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/internal/message"
)

type Identity = message.Identity
type Public = message.Public

const (
	DecimalNamespace  = "nex.number.decimal128/v1"
	ComlinkNamespace  = "comlink.number.base36-128/v1"
	BindingNamespace  = "nex.identity.binding/v1"
	MaxLifetime       = 24 * time.Hour
	MaxObservationAge = 30 * time.Second
	MaxClockSkew      = 5 * time.Second
)

var (
	ErrInvalid   = errors.New("identity: invalid binding or proof")
	ErrAuthority = errors.New("identity: untrusted issuer, subject or audience")
	ErrStale     = errors.New("identity: current authority state unavailable or changed")
	ErrRevoked   = errors.New("identity: binding revoked")
	ErrExpired   = errors.New("identity: binding outside validity interval")
	namePattern  = regexp.MustCompile(`^[a-z][a-z0-9._/-]{0,95}$`)
	hashPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Reference struct {
	Namespace string `json:"namespace"`
	Authority string `json:"authority"`
	ID        string `json:"id"`
}

func (r Reference) valid() bool {
	return namePattern.MatchString(r.Namespace) && len(r.Authority) > 0 && len(r.Authority) <= 256 && len(r.ID) > 0 && len(r.ID) <= 256 && !strings.ContainsAny(r.Authority+r.ID, "\x00\r\n")
}
func (r Reference) key() string { return r.Namespace + "\x00" + r.Authority + "\x00" + r.ID }

// Endpoint commits to a native authority's current credential, not just its
// printed number. Use FromComlink to verify native Comlink credential evidence.
type Endpoint struct {
	Reference     Reference `json:"reference"`
	Owner         Public    `json:"owner"`
	NativeVersion int64     `json:"native_version"`
	Head          string    `json:"head"`
}

func SigningAuthority(key []byte) string { return digest("signing-authority", key) }
func FromComlink(c circuit.Credential, roots map[string]string) (Endpoint, error) {
	if c.Admitted(roots) != nil {
		return Endpoint{}, ErrAuthority
	}
	return Endpoint{Reference: Reference{ComlinkNamespace, SigningAuthority(c.Mother), c.Number}, Owner: c.Owner, NativeVersion: 1, Head: digest("comlink-credential", c)}, nil
}
func (e Endpoint) valid() bool {
	if e.Owner.Validate() != nil || !hashPattern.MatchString(e.Head) || !hashPattern.MatchString(e.Reference.Authority) || e.NativeVersion < 1 || e.NativeVersion > 10000 || len(e.Reference.ID) != 128 {
		return false
	}
	switch e.Reference.Namespace {
	case DecimalNamespace:
		for _, c := range e.Reference.ID {
			if c < '0' || c > '9' {
				return false
			}
		}
	case ComlinkNamespace:
		if e.NativeVersion != 1 {
			return false
		}
		for _, c := range e.Reference.ID {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z') {
				return false
			}
		}
	default:
		return false
	}
	return true
}

type Binding struct {
	Version   int        `json:"version"`
	ID        string     `json:"id"`
	Revision  int64      `json:"revision"`
	Previous  string     `json:"previous,omitempty"`
	Issuer    Public     `json:"issuer"`
	Subject   Reference  `json:"subject"`
	Audience  string     `json:"audience"`
	Endpoints []Endpoint `json:"endpoints"`
	// Status is the body's declared status. "active" on an unsigned or
	// partially signed BindingDraft is not verified authority.
	Status     string            `json:"status"`
	At         time.Time         `json:"at"`
	ExpiresAt  time.Time         `json:"expires_at"`
	Signatures map[string][]byte `json:"signatures"`
}

// BindingDraft is a body prepared for countersigning. It is not authority
// until VerifiedActive succeeds. Status may already read "active".
type BindingDraft struct {
	Binding
}

func (b Binding) unsigned() Binding { b.Signatures = nil; return b }
func wire(domain string, v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("identity: cannot encode protocol value: %v", err))
	}
	return append([]byte("nex/identity/v1/"+domain+"\x00"), raw...)
}
func validJSONTime(t time.Time) bool {
	_, err := t.MarshalJSON()
	return err == nil
}
func digest(domain string, v any) string {
	h := sha256.Sum256(wire(domain, v))
	return hex.EncodeToString(h[:])
}
func (b Binding) Hash() string         { return digest("binding", b.unsigned()) }
func (b Binding) Reference() Reference { return Reference{BindingNamespace, b.Issuer.ID(), b.ID} }
func (b *Binding) sign(i Identity) error {
	p, e := i.Public()
	if e != nil {
		return e
	}
	if b.Signatures == nil {
		b.Signatures = map[string][]byte{}
	}
	b.Signatures[p.ID()] = ed25519.Sign(i.Signing, wire("binding", b.unsigned()))
	return nil
}
func (b Binding) signedBy(p Public) bool {
	return p.Validate() == nil && ed25519.Verify(p.Signing, wire("binding", b.unsigned()), b.Signatures[p.ID()])
}
func (b Binding) allowedSigners() map[string]Public {
	out := map[string]Public{b.Issuer.ID(): b.Issuer}
	for _, e := range b.Endpoints {
		out[e.Owner.ID()] = e.Owner
	}
	return out
}
func (b Binding) validateBody() error {
	if b.Version != 1 || !hashPattern.MatchString(b.ID) || b.Revision < 1 || b.Revision > 1024 || b.Issuer.Validate() != nil || !b.Subject.valid() || b.Subject.Authority != b.Issuer.ID() || len(b.Audience) == 0 || len(b.Audience) > 256 || strings.ContainsAny(b.Audience, "\x00\r\n") || b.At.IsZero() || b.ExpiresAt.IsZero() || !validJSONTime(b.At) || !validJSONTime(b.ExpiresAt) || len(b.Endpoints) < 1 || len(b.Endpoints) > 8 {
		return ErrInvalid
	}
	last := ""
	for _, e := range b.Endpoints {
		if !e.valid() || e.Reference.key() <= last {
			return ErrInvalid
		}
		last = e.Reference.key()
	}
	if b.Status != "active" && b.Status != "revoked" {
		return ErrInvalid
	}
	// Genesis has no predecessor and is active. A later revision names a
	// hash; revocation may be signed after the original expiry and keeps it.
	if b.Revision == 1 {
		if b.Previous != "" || b.Status != "active" {
			return ErrInvalid
		}
	} else if !hashPattern.MatchString(b.Previous) {
		return ErrInvalid
	}
	if b.Status == "active" && (!b.ExpiresAt.After(b.At) || b.ExpiresAt.Sub(b.At) > MaxLifetime) {
		return ErrInvalid
	}
	return nil
}
func (b Binding) verifyRecord() error {
	if b.validateBody() != nil {
		return ErrInvalid
	}
	signers := b.allowedSigners()
	if len(b.Signatures) == 0 || len(b.Signatures) > len(signers) {
		return ErrInvalid
	}
	for id := range b.Signatures {
		p, ok := signers[id]
		if !ok || !b.signedBy(p) {
			return ErrInvalid
		}
	}
	if b.Status == "active" {
		if !b.ExpiresAt.After(b.At) || b.ExpiresAt.Sub(b.At) > MaxLifetime {
			return ErrInvalid
		}
		// Every permitted signer. A partial countersignature is still a draft.
		for _, p := range signers {
			if !b.signedBy(p) {
				return ErrInvalid
			}
		}
	}
	return nil
}

// VerifiedActive is an active body with every permitted signature present.
// Callers that only inspect Status will treat an unsigned draft as authority.
func (b Binding) VerifiedActive() (Binding, error) {
	if b.Status != "active" || b.verifyRecord() != nil {
		return Binding{}, ErrInvalid
	}
	return b, nil
}

// Draft creates an unsigned binding for separate endpoints to countersign.
// No participant needs to export its private key to another participant.
// The returned draft declares Status "active" so signers see the intended
// body; that declaration is not a verified active binding.
func Draft(issuer Public, subject Reference, audience string, endpoints []Endpoint, now time.Time, ttl time.Duration) (BindingDraft, error) {
	id := make([]byte, 32)
	if _, e := rand.Read(id); e != nil {
		return BindingDraft{}, e
	}
	b := Binding{Version: 1, ID: hex.EncodeToString(id), Revision: 1, Issuer: issuer, Subject: subject, Audience: audience, Endpoints: append([]Endpoint(nil), endpoints...), Status: "active", At: now.UTC(), ExpiresAt: now.UTC().Add(ttl)}
	sort.Slice(b.Endpoints, func(i, j int) bool { return b.Endpoints[i].Reference.key() < b.Endpoints[j].Reference.key() })
	if e := b.validateBody(); e != nil {
		return BindingDraft{}, e
	}
	return BindingDraft{Binding: b}, nil
}
func (d BindingDraft) Countersign(signer Identity) (BindingDraft, error) {
	b, e := d.Binding.Countersign(signer)
	if e != nil {
		return BindingDraft{}, e
	}
	return BindingDraft{Binding: b}, nil
}
func (d BindingDraft) WithSignature(signerID string, signature []byte) (BindingDraft, error) {
	b, e := d.Binding.WithSignature(signerID, signature)
	if e != nil {
		return BindingDraft{}, e
	}
	return BindingDraft{Binding: b}, nil
}

// SigningBytes is domain-separated and includes every identity and validity
// field. A signer must inspect the complete draft before signing these bytes.
func (b Binding) SigningBytes() ([]byte, error) {
	if e := b.validateBody(); e != nil {
		return nil, e
	}
	return wire("binding", b.unsigned()), nil
}
func (b Binding) WithSignature(signerID string, signature []byte) (Binding, error) {
	raw, e := b.SigningBytes()
	if e != nil {
		return Binding{}, e
	}
	p, ok := b.allowedSigners()[signerID]
	if !ok || !ed25519.Verify(p.Signing, raw, signature) {
		return Binding{}, ErrInvalid
	}
	signatures := map[string][]byte{}
	for id, sig := range b.Signatures {
		signatures[id] = append([]byte(nil), sig...)
	}
	signatures[signerID] = append([]byte(nil), signature...)
	b.Signatures = signatures
	return b, nil
}
func (b Binding) Countersign(signer Identity) (Binding, error) {
	p, e := signer.Public()
	if e != nil {
		return Binding{}, e
	}
	raw, e := b.SigningBytes()
	if e != nil {
		return Binding{}, e
	}
	return b.WithSignature(p.ID(), ed25519.Sign(signer.Signing, raw))
}

// Issue is a convenience for locally held signers. Distributed callers use
// Draft and Countersign (or SigningBytes/WithSignature for external key custody).
func Issue(issuer Identity, subject Reference, audience string, endpoints []Endpoint, owners []Identity, now time.Time, ttl time.Duration) (Binding, error) {
	pub, e := issuer.Public()
	if e != nil {
		return Binding{}, e
	}
	draft, e := Draft(pub, subject, audience, endpoints, now, ttl)
	if e != nil {
		return Binding{}, e
	}
	draft, e = draft.Countersign(issuer)
	if e != nil {
		return Binding{}, e
	}
	for _, i := range owners {
		draft, e = draft.Countersign(i)
		if e != nil {
			return Binding{}, e
		}
	}
	b, e := draft.VerifiedActive()
	if e != nil {
		return Binding{}, e
	}
	return b, VerifyChain([]Binding{b})
}

// Rotate preserves issuer, subject, audience and native references. Replacement
// endpoint owners and the same issuer must all sign. Native recovery is checked
// by the authority resolver, not replaced by this binding protocol.
func Rotate(previous Binding, issuer Identity, endpoints []Endpoint, owners []Identity, now time.Time, ttl time.Duration) (Binding, error) {
	draft, e := RotationDraft(previous, endpoints, now, ttl)
	if e != nil {
		return Binding{}, e
	}
	if draft, e = draft.Countersign(issuer); e != nil {
		return Binding{}, e
	}
	for _, i := range owners {
		if draft, e = draft.Countersign(i); e != nil {
			return Binding{}, e
		}
	}
	b, e := draft.VerifiedActive()
	if e != nil {
		return Binding{}, e
	}
	return b, verifySuccessor(previous, b)
}

// RotationDraft prepares a successor for distributed countersigning. Verify the
// complete chain and publish against the current head after collecting signatures.
// The result is a draft, not a verified active binding.
func RotationDraft(previous Binding, endpoints []Endpoint, now time.Time, ttl time.Duration) (BindingDraft, error) {
	if e := previous.verifyRecord(); e != nil {
		return BindingDraft{}, e
	}
	draft, e := Draft(previous.Issuer, previous.Subject, previous.Audience, endpoints, now, ttl)
	if e != nil {
		return BindingDraft{}, e
	}
	b := draft.Binding
	b.ID, b.Revision, b.Previous = previous.ID, previous.Revision+1, previous.Hash()
	if b.validateBody() != nil || successorBody(previous, b) != nil {
		return BindingDraft{}, ErrInvalid
	}
	return BindingDraft{Binding: b}, nil
}

// Revoke is terminal and may be signed by the issuer or any owner in the
// immediately previous revision. One or more of those signatures is enough;
// expiry may already have passed, and the original expiry is preserved.
// Submit using compare-and-swap on Previous.
func Revoke(previous Binding, signer Identity, now time.Time) (Binding, error) {
	if e := previous.verifyRecord(); e != nil {
		return Binding{}, e
	}
	b := previous
	b.Revision++
	b.Previous = previous.Hash()
	b.Status = "revoked"
	b.At = now.UTC()
	b.Signatures = nil
	if e := b.validateBody(); e != nil {
		return Binding{}, e
	}
	if e := b.sign(signer); e != nil {
		return Binding{}, e
	}
	return b, verifySuccessor(previous, b)
}
func verifySuccessor(a, b Binding) error {
	if b.verifyRecord() != nil {
		return ErrInvalid
	}
	return successorBody(a, b)
}
func successorBody(a, b Binding) error {
	if a.Status != "active" || b.ID != a.ID || b.Revision != a.Revision+1 || b.Previous != a.Hash() || b.Issuer.ID() != a.Issuer.ID() || b.Subject != a.Subject || b.Audience != a.Audience || !b.At.After(a.At) || len(b.Endpoints) != len(a.Endpoints) {
		return ErrInvalid
	}
	for i := range a.Endpoints {
		if a.Endpoints[i].Reference != b.Endpoints[i].Reference {
			return ErrInvalid
		}
	}
	if b.Status == "revoked" {
		if digest("endpoints", a.Endpoints) != digest("endpoints", b.Endpoints) || !b.ExpiresAt.Equal(a.ExpiresAt) {
			return ErrInvalid
		}
	}
	return nil
}

// VerifyChain authenticates history only. Use Verify for current, audience-bound
// identity assertions; a valid historical signature is not current authority.
func VerifyChain(chain []Binding) error {
	if len(chain) == 0 || len(chain) > 1024 {
		return ErrInvalid
	}
	for i, b := range chain {
		if b.verifyRecord() != nil {
			return ErrInvalid
		}
		if i == 0 {
			if b.Revision != 1 || b.Previous != "" || b.Status != "active" {
				return ErrInvalid
			}
		} else if verifySuccessor(chain[i-1], b) != nil {
			return ErrInvalid
		}
	}
	return nil
}

type Head struct {
	Reference Reference
	Revision  int64
	Hash      string
	Revoked   bool
	CheckedAt time.Time
}
type Observation struct {
	Endpoint  Endpoint
	Revoked   bool
	CheckedAt time.Time
}

// Resolver belongs to the verifier, never to the untrusted claimant. It must
// read authenticated current authority state, verify native evidence with pinned
// roots/genesis, and report the actual check time. No public service is implied.
type Resolver interface {
	CurrentBinding(context.Context, Reference) (Head, error)
	CurrentEndpoint(context.Context, Reference) (Observation, error)
}
type Policy struct {
	Subject  Reference
	Audience string
	Issuers  map[string]Public
}

func fresh(at, now time.Time) bool {
	return !at.IsZero() && !at.After(now.Add(MaxClockSkew)) && now.Sub(at) <= MaxObservationAge
}

// Verify returns only an identity binding, never a capability or membership.
// Missing status, revocation, changed native owner/head and stale observations
// all fail closed. Call again at the action boundary; results are not leases.
func Verify(ctx context.Context, chain []Binding, policy Policy, resolver Resolver, now time.Time) (Binding, error) {
	if VerifyChain(chain) != nil {
		return Binding{}, ErrInvalid
	}
	b := chain[len(chain)-1]
	issuer, ok := policy.Issuers[b.Issuer.ID()]
	if !ok || issuer.ID() != b.Issuer.ID() || issuer.Validate() != nil || b.Subject != policy.Subject || b.Audience != policy.Audience {
		return Binding{}, ErrAuthority
	}
	if b.Status == "revoked" {
		return Binding{}, ErrRevoked
	}
	if now.Before(b.At) || !now.Before(b.ExpiresAt) {
		return Binding{}, ErrExpired
	}
	if resolver == nil {
		return Binding{}, ErrStale
	}
	head, e := resolver.CurrentBinding(ctx, b.Reference())
	if e != nil {
		return Binding{}, ErrStale
	}
	if head.Revoked {
		return Binding{}, ErrRevoked
	}
	if head.Reference != b.Reference() || head.Revision != b.Revision || head.Hash != b.Hash() || !fresh(head.CheckedAt, now) {
		return Binding{}, ErrStale
	}
	for _, endpoint := range b.Endpoints {
		observation, e := resolver.CurrentEndpoint(ctx, endpoint.Reference)
		if e != nil || observation.Revoked || !fresh(observation.CheckedAt, now) || !observation.Endpoint.valid() || digest("endpoint", observation.Endpoint) != digest("endpoint", endpoint) {
			return Binding{}, ErrStale
		}
	}
	return b, nil
}
