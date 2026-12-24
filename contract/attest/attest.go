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
	"github.com/WillBeebe/nexum/v3/contract/internal/attestw5"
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

func mapAttestErr(dec attestw5.AttestDecision, ferr error, fallbackCode, fallbackField string) error {
	if ferr != nil {
		return wire.Fail(fallbackCode, fallbackField)
	}
	if dec.Ok {
		return nil
	}
	return wire.Fail(dec.Code, dec.Field)
}

func boundedAttestStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return ""
}

func payloadCap(kind string, maxBytes uint64) uint64 {
	c, err := attestw5.TryPayloadCap(boundedAttestStr(kind, 64), maxBytes)
	if err != nil {
		return min(maxBytes, maxExecBodyBytes)
	}
	return c
}

func validateRefShape(ref contract.Ref, capBytes uint64) (uint64, error) {
	n, ok := wire.Number(ref.Size)
	dec, err := attestw5.TryValidateRefShape(wire.Digest.MatchString(ref.SHA256), int64(len(ref.MediaType)), boundedAttestStr(ref.MediaType, 32), ok, n, capBytes)
	if aerr := mapAttestErr(dec, err, contract.CodeMalformed, "ref"); aerr != nil {
		return 0, aerr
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
	var idsValid, genOK, leaseOK bool
	if t != nil {
		idsValid = wire.Identifier.MatchString(t.Goal) && wire.Identifier.MatchString(t.Task) && wire.Identifier.MatchString(t.Protocol) && wire.Identifier.MatchString(t.Worker) && wire.Identifier.MatchString(t.Request)
		_, genOK = wire.Number(t.Generation)
		_, leaseOK = wire.Number(t.LeaseUntilHeight)
	}
	ok, err := attestw5.TryValidateAttempt(t != nil, idsValid, genOK, leaseOK)
	return err == nil && ok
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
	idsValid := wire.Identifier.MatchString(body.Domain) && wire.Identifier.MatchString(body.Principal) && wire.Identifier.MatchString(body.Role) && wire.Identifier.MatchString(body.Scope) && wire.Identifier.MatchString(body.Audience) && wire.Identifier.MatchString(body.Kind) && wire.Identifier.MatchString(body.Subject)
	k, rkOK := roleKind(body.Kind, body.Role)
	var domainEq, headEq bool
	if view != nil {
		domainEq = body.Domain == view.Domain()
		headEq = body.Head == view.Head()
	}
	exp, expOK := wire.Time(body.Expires)
	sDec, sErr := attestw5.TryValidateSignBody(attestw5.SignBodySpec{
		HasSigner:         signer != nil,
		HasView:           view != nil,
		NowZero:           now.IsZero(),
		SchemaEq:          body.Schema == Schema,
		DomainEq:          domainEq,
		HeadEq:            headEq,
		IdsValid:          idsValid,
		RoleKindOk:        rkOK,
		KindCode:          int64(k),
		AttemptValid:      validateAttempt(body.Attempt),
		HasAttempt:        body.Attempt != nil,
		HasManifest:       body.Manifest != nil,
		PreviousEmpty:     body.Previous == "",
		PreviousDigestOk:  wire.Digest.MatchString(body.Previous),
		TimeChalEmpty:     body.TimeChallengesSHA256 == "",
		TimeChalDigestOk:  wire.Digest.MatchString(body.TimeChallengesSHA256),
		ExpOk:             expOK,
		NowSec:            now.Unix(),
		NowNsec:           int64(now.Nanosecond()),
		ExpSec:            exp.Unix(),
		ExpNsec:           int64(exp.Nanosecond()),
	})
	if aerr := mapAttestErr(sDec, sErr, contract.CodeUntrusted, "signer"); aerr != nil {
		return zero, aerr
	}
	if _, err := validateRefShape(body.Payload, payloadCap(body.Kind, maxPayloadBytes)); err != nil {
		return zero, err
	}
	if body.Manifest != nil {
		if _, err := validateRefShape(*body.Manifest, maxManifestBytes); err != nil {
			return zero, err
		}
	}
	eDec, eErr := attestw5.TryValidateSignExpiry(expOK, now.Unix(), int64(now.Nanosecond()), exp.Unix(), int64(exp.Nanosecond()))
	if aerr := mapAttestErr(eDec, eErr, contract.CodeExpired, "expires"); aerr != nil {
		return zero, aerr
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
	exDec, exErr := attestw5.TryValidateVerifyExpect(view != nil, now.IsZero(), view != nil && want.Domain == view.Domain(), int64(want.MaxAge), want.MaxBytes)
	if aerr := mapAttestErr(exDec, exErr, contract.CodeUntrusted, "expect"); aerr != nil {
		return zero, aerr
	}
	var p nex.SignedPacket
	if err := wire.Decode(raw, wire.PacketLimit, &p); err != nil {
		return zero, err
	}
	var a Attestation
	if err := wire.Decode(p.PayloadBytes, wire.BodyLimit, &a); err != nil {
		return zero, err
	}
	signedAt, ok := wire.Time(p.CreatedAtUTC)
	expires, expOK := wire.Time(a.Expires)
	emDec, emErr := attestw5.TryValidateVerifyEnvelopeMeta(a.Schema == Schema, ok, expOK, a.TimeChallengesSHA256 == "", wire.Digest.MatchString(a.TimeChallengesSHA256))
	if aerr := mapAttestErr(emDec, emErr, contract.CodeMalformed, "envelope"); aerr != nil {
		return zero, aerr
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
	verPlusMax := verifiedAt.Add(want.MaxAge)
	tmDec, tmErr := attestw5.TryValidateVerifyTiming(
		verifiedAt.Unix(), int64(verifiedAt.Nanosecond()),
		now.Unix(), int64(now.Nanosecond()),
		expires.Unix(), int64(expires.Nanosecond()),
		verPlusMax.Unix(), int64(verPlusMax.Nanosecond()),
	)
	if aerr := mapAttestErr(tmDec, tmErr, contract.CodeExpired, "attestation"); aerr != nil {
		return zero, aerr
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
	preDec, preErr := attestw5.TryValidateClaimChangePre(wire.Identifier.MatchString(wantGraph), wire.Identifier.MatchString(wantClaim), wantRevision, maxStateBytes)
	if aerr := mapAttestErr(preDec, preErr, contract.CodeUntrusted, "claim_expect"); aerr != nil {
		return zero, aerr
	}
	var cc ClaimChange
	if err := wire.Decode(raw, wire.BodyLimit, &cc); err != nil {
		return zero, err
	}
	bDec, bErr := attestw5.TryValidateClaimChangeBody(attestw5.ClaimChangeSpec{
		WantGraphOk:    true,
		WantClaimOk:    true,
		WantRevision:   wantRevision,
		MaxStateBytes:  maxStateBytes,
		SchemaEq:       cc.Schema == ClaimSchema,
		GraphEq:        cc.Graph == wantGraph,
		ClaimEq:        cc.Claim == wantClaim,
		RevisionEq:     cc.Revision == strconv.FormatUint(wantRevision, 10),
		Op:             boundedAttestStr(cc.Op, 32),
		HasState:       cc.State != nil,
		HasStateReader: state != nil,
	})
	if aerr := mapAttestErr(bDec, bErr, contract.CodeMalformed, "claim_op"); aerr != nil {
		return zero, aerr
	}
	if cc.Op == "revoke" {
		return cc, nil
	}
	if err := verifyStreamRef(state, *cc.State, min(maxStateBytes, maxPayloadBytes)); err != nil {
		return zero, err
	}
	return cc, nil
}
