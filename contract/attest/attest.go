// Package attest implements detached purpose-bound evidence envelopes,
// live verification, claim-change validation, and day-1 historical timestamping.
package attest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"strconv"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	policy "github.com/WillBeebe/nexum/v3/contract/internal/histpolicy"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	Schema                  = "nexum/attestation/v1"
	ClaimSchema             = "nexum/claim-change/v1"
	attestationStreamPrefix = "attestation/v1/"
	maxPayloadBytes         = 16 << 20
	maxManifestBytes        = 1 << 20
	maxExecBodyBytes        = 65536
)

type SignedReport = nex.SignedPacket

type Attestation struct {
	Schema               string            `json:"schema"`
	Domain               string            `json:"domain"`
	Head                 trust.Head        `json:"head"`
	Principal            string            `json:"principal"`
	Role                 string            `json:"role"`
	Scope                string            `json:"scope"`
	Audience             string            `json:"audience"`
	Kind                 string            `json:"kind"`
	Subject              string            `json:"subject"`
	Attempt              *contract.Attempt `json:"attempt,omitempty"`
	Payload              contract.Ref      `json:"payload"`
	Manifest             *contract.Ref     `json:"manifest,omitempty"`
	Previous             string            `json:"previous,omitempty"`
	Expires              string            `json:"expires"`
	TimeChallengesSHA256 string            `json:"time_challenges_sha256,omitempty"`
}

// Expect is caller-owned. Optional pins must match absence as well as presence.
type Expect struct {
	Domain, Principal, Role, Scope, Audience, Kind, Subject string
	Attempt                                                 *contract.Attempt
	Manifest                                                *contract.Ref
	Previous                                                string
	MaxBytes                                                uint64
	MaxAge                                                  time.Duration
}

type Verified struct {
	Body               Attestation
	PacketID, SignerID string
	SignedAt           time.Time
	CheckedAt          trust.Head
}

// Payload and manifest readers are consumed exactly once; nil means absent.
// Verify authenticates bytes and context, not payload semantics or a lease.
type Codec interface {
	Sign(ctx context.Context, signer contract.Signer, view trust.Snapshot, body Attestation, now time.Time) (SignedReport, error)
	Verify(raw []byte, payload, manifest io.Reader, view trust.Snapshot, want Expect, now time.Time) (Verified, error)
}

// ClaimChange binds an exact, complete post-state rather than a partial update.
// State is absent only for a tombstone. Attestation.Previous links signed changes.
type ClaimChange struct {
	Schema   string        `json:"schema"`
	Graph    string        `json:"graph"`
	Claim    string        `json:"claim"`
	Revision string        `json:"revision"`
	Op       string        `json:"op"`
	State    *contract.Ref `json:"state,omitempty"`
}

// StandardCodec implements Codec using the Nexum v3 packet profile, strict
// canonical JSON decoding, streaming byte caps, and Fari 4 role-kind policy.
type StandardCodec struct{}

var _ Codec = (*StandardCodec)(nil)

// NewCodec returns a stateless StandardCodec.
func NewCodec() *StandardCodec { return &StandardCodec{} }

func payloadCap(kind string, maxBytes uint64) uint64 {
	capBytes := min(maxBytes, maxPayloadBytes)
	if kind == "nexum/execution-grant/v1" || kind == "nexum/sandbox-attestation/v1" {
		capBytes = min(capBytes, maxExecBodyBytes)
	}
	return capBytes
}

func validateRefShape(ref contract.Ref, capBytes uint64) (uint64, error) {
	if !wire.Digest.MatchString(ref.SHA256) || ref.MediaType != "application/json" {
		return 0, wire.Fail(contract.CodeMalformed, "ref")
	}
	n, ok := wire.Number(ref.Size)
	if !ok || n == 0 {
		return 0, wire.Fail(contract.CodeMalformed, "ref_size")
	}
	if n > capBytes {
		return 0, wire.Fail(contract.CodeLimit, "ref_size")
	}
	return n, nil
}

func verifyStreamRef(r io.Reader, ref contract.Ref, capBytes uint64) error {
	if r == nil {
		return wire.Fail(contract.CodeDigestMismatch, "payload")
	}
	wantSize, err := validateRefShape(ref, capBytes)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, int64(capBytes)+1))
	if err != nil {
		return wire.Fail(contract.CodeDigestMismatch, "read")
	}
	if uint64(n) > capBytes {
		return wire.Fail(contract.CodeLimit, "payload")
	}
	if uint64(n) != wantSize {
		return wire.Fail(contract.CodeDigestMismatch, "size")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(ref.SHA256)) != 1 {
		return wire.Fail(contract.CodeDigestMismatch, "sha256")
	}
	return nil
}

func readBoundedRef(r io.Reader, ref contract.Ref, capBytes uint64) ([]byte, error) {
	if r == nil {
		return nil, wire.Fail(contract.CodeDigestMismatch, "manifest")
	}
	wantSize, err := validateRefShape(ref, capBytes)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(&buf, h), io.LimitReader(r, int64(capBytes)+1))
	if err != nil {
		return nil, wire.Fail(contract.CodeDigestMismatch, "manifest_read")
	}
	if uint64(n) > capBytes {
		return nil, wire.Fail(contract.CodeLimit, "manifest")
	}
	if uint64(n) != wantSize {
		return nil, wire.Fail(contract.CodeDigestMismatch, "manifest_size")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(ref.SHA256)) != 1 {
		return nil, wire.Fail(contract.CodeDigestMismatch, "manifest_sha256")
	}
	return buf.Bytes(), nil
}

func roleKind(kind, role string) (policy.EvidenceKind, bool) {
	roles := map[string]policy.SignerRole{
		"reporter":      policy.SignerRoleReporter,
		"claim_author":  policy.SignerRoleClaimAuthor,
		"grant_issuer":  policy.SignerRoleGrantIssuer,
		"host_attester": policy.SignerRoleHostAttester,
	}
	kinds := map[string]policy.EvidenceKind{
		"agent-report/v1":              policy.EvidenceKindReport,
		ClaimSchema:                    policy.EvidenceKindClaim,
		"nexum/execution-grant/v1":     policy.EvidenceKindGrant,
		"nexum/sandbox-attestation/v1": policy.EvidenceKindReceipt,
	}
	k := kinds[kind]
	r := roles[role]
	ok, err := policy.RoleMatches(k, r)
	if err != nil || !ok {
		return 0, false
	}
	return k, true
}

func validateAttempt(t *contract.Attempt) bool {
	if t == nil {
		return true
	}
	for _, s := range []string{t.Goal, t.Task, t.Protocol, t.Worker, t.Request} {
		if !wire.Identifier.MatchString(s) {
			return false
		}
	}
	if _, valid := wire.Number(t.Generation); !valid {
		return false
	}
	if _, valid := wire.Number(t.LeaseUntilHeight); !valid {
		return false
	}
	return true
}

// Sign validates body against the v1 profile and view, checks that signer is
// currently authorized for (principal, role, scope) at now, signs the Nexum
// artifact packet, and verifies the returned envelope.
func (c *StandardCodec) Sign(ctx context.Context, signer contract.Signer, view trust.Snapshot, body Attestation, now time.Time) (SignedReport, error) {
	var zero SignedReport
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
	}
	if signer == nil || view == nil || now.IsZero() {
		return zero, wire.Fail(contract.CodeUntrusted, "signer")
	}
	if body.Schema != Schema {
		return zero, wire.Fail(contract.CodeUnsupportedSchema, "schema")
	}
	if body.Domain != view.Domain() || body.Head != view.Head() {
		return zero, wire.Fail(contract.CodeWrongContext, "head")
	}
	for _, s := range []string{body.Domain, body.Principal, body.Role, body.Scope, body.Audience, body.Kind, body.Subject} {
		if !wire.Identifier.MatchString(s) {
			return zero, wire.Fail(contract.CodeMalformed, "context")
		}
	}
	k, ok := roleKind(body.Kind, body.Role)
	if !ok {
		return zero, wire.Fail(contract.CodeWrongContext, "role_kind")
	}
	if !validateAttempt(body.Attempt) {
		return zero, wire.Fail(contract.CodeMalformed, "attempt")
	}
	if body.Previous != "" && (k != policy.EvidenceKindClaim || !wire.Digest.MatchString(body.Previous)) {
		return zero, wire.Fail(contract.CodeWrongContext, "previous")
	}
	if body.TimeChallengesSHA256 != "" && !wire.Digest.MatchString(body.TimeChallengesSHA256) {
		return zero, wire.Fail(contract.CodeMalformed, "time_challenges_sha256")
	}
	switch k {
	case policy.EvidenceKindReport:
		if (body.Attempt == nil) != (body.Manifest == nil) {
			return zero, wire.Fail(contract.CodeWrongContext, "manifest")
		}
	case policy.EvidenceKindClaim:
		if body.Attempt != nil || body.Manifest != nil {
			return zero, wire.Fail(contract.CodeWrongContext, "claim_context")
		}
	case policy.EvidenceKindGrant:
		if body.Attempt == nil || body.Manifest != nil {
			return zero, wire.Fail(contract.CodeWrongContext, "grant_context")
		}
	case policy.EvidenceKindReceipt:
		if body.Attempt == nil || body.Manifest == nil {
			return zero, wire.Fail(contract.CodeWrongContext, "receipt_context")
		}
	}
	if _, err := validateRefShape(body.Payload, payloadCap(body.Kind, maxPayloadBytes)); err != nil {
		return zero, err
	}
	if body.Manifest != nil {
		if _, err := validateRefShape(*body.Manifest, maxManifestBytes); err != nil {
			return zero, err
		}
	}
	exp, expOK := wire.Time(body.Expires)
	if !expOK || !now.Before(exp) {
		return zero, wire.Fail(contract.CodeExpired, "expires")
	}
	pub, err := signer.Public()
	if err != nil || pub.Validate() != nil {
		return zero, wire.Fail(contract.CodeUntrusted, "signer")
	}
	resolved, err := view.Resolve(trust.Query{
		KeyID:     pub.ID(),
		Principal: body.Principal,
		Role:      body.Role,
		Scope:     body.Scope,
		SignedAt:  now,
		Now:       now,
		At:        body.Head,
	})
	if err != nil {
		return zero, err
	}
	if resolved.ID() != pub.ID() || !bytes.Equal(resolved.Signing, pub.Signing) || !bytes.Equal(resolved.Encryption, pub.Encryption) {
		return zero, wire.Fail(contract.CodeUntrusted, "signer")
	}
	rawBody, err := wire.Encode(body)
	if err != nil {
		return zero, err
	}
	req, err := wire.PreparePacket(pub, nex.PacketKindArtifact, attestationStreamPrefix, now, rawBody)
	if err != nil {
		return zero, err
	}
	p, err := signer.SignPacket(ctx, req)
	if err != nil {
		return zero, err
	}
	if err := wire.CheckSigned(p, pub, nex.PacketKindArtifact, attestationStreamPrefix, now, rawBody); err != nil {
		return zero, err
	}
	return p, nil
}

// Verify authenticates a live detached attestation packet and its streamed
// payload/manifest bytes against a current trust.Snapshot and caller-owned Expect.
func (c *StandardCodec) Verify(raw []byte, payload, manifest io.Reader, view trust.Snapshot, want Expect, now time.Time) (Verified, error) {
	var zero Verified
	if view == nil || now.IsZero() || want.Domain != view.Domain() || want.MaxAge <= 0 || want.MaxBytes == 0 {
		return zero, wire.Fail(contract.CodeUntrusted, "expect")
	}
	var p nex.SignedPacket
	if err := wire.Decode(raw, wire.PacketLimit, &p); err != nil {
		return zero, err
	}
	var a Attestation
	if err := wire.Decode(p.PayloadBytes, wire.BodyLimit, &a); err != nil {
		return zero, err
	}
	if a.Schema != Schema {
		return zero, wire.Fail(contract.CodeUnsupportedSchema, "schema")
	}
	signedAt, ok := wire.Time(p.CreatedAtUTC)
	if !ok {
		return zero, wire.Fail(contract.CodeMalformed, "created_at_utc")
	}
	expires, expOK := wire.Time(a.Expires)
	if !expOK {
		return zero, wire.Fail(contract.CodeMalformed, "expires")
	}
	if a.TimeChallengesSHA256 != "" && !wire.Digest.MatchString(a.TimeChallengesSHA256) {
		return zero, wire.Fail(contract.CodeMalformed, "time_challenges_sha256")
	}
	pub, err := view.Resolve(trust.Query{
		KeyID:     p.AuthorID,
		Principal: want.Principal,
		Role:      want.Role,
		Scope:     want.Scope,
		SignedAt:  signedAt,
		Now:       now,
		At:        a.Head,
	})
	if err != nil {
		return zero, err
	}
	verifiedAt, err := wire.Packet(p, pub, nex.PacketKindArtifact, attestationStreamPrefix)
	if err != nil {
		return zero, err
	}
	pid, err := p.TryPacketHash()
	if err != nil {
		return zero, wire.Fail(contract.CodeBadPacket, "packet_id")
	}
	if verifiedAt.After(now) {
		return zero, wire.Fail(contract.CodeBadPacket, "future")
	}
	if !now.Before(expires) || !now.Before(verifiedAt.Add(want.MaxAge)) {
		return zero, wire.Fail(contract.CodeExpired, "attestation")
	}
	if err := verifyStreamRef(payload, a.Payload, payloadCap(a.Kind, want.MaxBytes)); err != nil {
		return zero, err
	}
	var m *nex.EvidenceManifest
	if a.Manifest != nil {
		mBytes, err := readBoundedRef(manifest, *a.Manifest, maxManifestBytes)
		if err != nil {
			return zero, err
		}
		m = new(nex.EvidenceManifest)
		if err := wire.Decode(mBytes, maxManifestBytes, m); err != nil {
			return zero, err
		}
		if m.Validate() != nil {
			return zero, wire.Fail(contract.CodeMalformed, "manifest")
		}
	} else if manifest != nil {
		return zero, wire.Fail(contract.CodeWrongContext, "extra_manifest")
	}
	if !matches(a, want, m) {
		return zero, wire.Fail(contract.CodeWrongContext, "envelope")
	}
	return Verified{
		Body:      a,
		PacketID:  pid,
		SignerID:  p.AuthorID,
		SignedAt:  verifiedAt,
		CheckedAt: view.Head(),
	}, nil
}

// VerifyClaimChange decodes and validates a detached nexum/claim-change/v1 body
// and, for non-tombstone operations, streams and verifies its complete post-state.
func VerifyClaimChange(raw []byte, state io.Reader, wantGraph, wantClaim string, wantRevision, maxStateBytes uint64) (ClaimChange, error) {
	var zero ClaimChange
	if !wire.Identifier.MatchString(wantGraph) || !wire.Identifier.MatchString(wantClaim) || wantRevision == 0 || maxStateBytes == 0 {
		return zero, wire.Fail(contract.CodeUntrusted, "claim_expect")
	}
	var cc ClaimChange
	if err := wire.Decode(raw, wire.BodyLimit, &cc); err != nil {
		return zero, err
	}
	if cc.Schema != ClaimSchema {
		return zero, wire.Fail(contract.CodeUnsupportedSchema, "claim_schema")
	}
	if cc.Graph != wantGraph || cc.Claim != wantClaim || cc.Revision != strconv.FormatUint(wantRevision, 10) {
		return zero, wire.Fail(contract.CodeWrongContext, "claim")
	}
	switch cc.Op {
	case "create":
		if wantRevision != 1 || cc.State == nil {
			return zero, wire.Fail(contract.CodeWrongContext, "claim_create")
		}
	case "replace":
		if wantRevision <= 1 || cc.State == nil {
			return zero, wire.Fail(contract.CodeWrongContext, "claim_replace")
		}
	case "revoke":
		if wantRevision <= 1 || cc.State != nil || state != nil {
			return zero, wire.Fail(contract.CodeWrongContext, "claim_revoke")
		}
		return cc, nil
	default:
		return zero, wire.Fail(contract.CodeMalformed, "claim_op")
	}
	if err := verifyStreamRef(state, *cc.State, min(maxStateBytes, maxPayloadBytes)); err != nil {
		return zero, err
	}
	return cc, nil
}
