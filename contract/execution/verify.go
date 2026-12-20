package execution

import (
	"bytes"
	"math"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	maxMounts           = 128
	maxMountPathBytes   = 1024
	maxMountSegments    = 64
	maxListEntries      = 64
	maxObservationBytes = 64 << 20
)

var knownControls = map[string]bool{
	"budget":      true,
	"cpu":         true,
	"egress":      true,
	"environment": true,
	"files":       true,
	"memory":      true,
	"models":      true,
	"mounts":      true,
	"observer":    true,
	"region":      true,
	"timeout":     true,
	"tools":       true,
}

// StandardVerifier implements Verifier for live grant admission preflight and
// post-run review against current trust snapshots and trusted local Checks.
type StandardVerifier struct {
	codec attest.Codec
}

var _ Verifier = (*StandardVerifier)(nil)

// NewVerifier returns a StandardVerifier backed by attest.NewCodec().
func NewVerifier() *StandardVerifier {
	return &StandardVerifier{codec: attest.NewCodec()}
}

// ValidateGrant enforces the strict Phase 2 wire and least-privilege constraints
// on an ExecutionGrant structure.
func ValidateGrant(g ExecutionGrant) error {
	if g.Schema != GrantSchema {
		return wire.Fail(contract.CodeUnsupportedSchema, "schema")
	}
	for _, s := range []string{g.Attempt.Goal, g.Attempt.Protocol, g.Attempt.Task, g.Attempt.Worker, g.Attempt.Request, g.Reservation.ID, g.Reservation.Machine, g.Host} {
		if !wire.Identifier.MatchString(s) {
			return wire.Fail(contract.CodeMalformed, "grant_identifier")
		}
	}
	if _, ok := wire.Number(g.Attempt.Generation); !ok {
		return wire.Fail(contract.CodeMalformed, "generation")
	}
	if h, ok := wire.Number(g.Attempt.LeaseUntilHeight); !ok || h == 0 {
		return wire.Fail(contract.CodeMalformed, "lease_until_height")
	}
	if !wire.Digest.MatchString(g.AgreementDigest) || !wire.Digest.MatchString(g.Reservation.GrantsSHA256) || !wire.Digest.MatchString(g.ProfileDigest) || !wire.Digest.MatchString(g.Observer) {
		return wire.Fail(contract.CodeMalformed, "grant_digest")
	}
	if rev, ok := wire.Number(g.Revision); !ok || rev == 0 {
		return wire.Fail(contract.CodeMalformed, "revision")
	}
	if fence, ok := wire.Number(g.Reservation.Fence); !ok || fence == 0 {
		return wire.Fail(contract.CodeMalformed, "fence")
	}
	if !wire.SessionID.MatchString(g.Session) {
		return wire.Fail(contract.CodeMalformed, "session")
	}
	notBefore, ok := wire.Time(g.NotBefore)
	expires, expOK := wire.Time(g.Expires)
	if !ok || !expOK || !notBefore.Before(expires) {
		return wire.Fail(contract.CodeMalformed, "window")
	}
	if err := validateLimits(g.Limits); err != nil {
		return err
	}
	if len(g.Required) == 0 || len(g.Required) > len(knownControls) {
		return wire.Fail(contract.CodeMalformed, "required")
	}
	lastReq := ""
	for _, name := range g.Required {
		if !knownControls[name] || name <= lastReq {
			return wire.Fail(contract.CodeMalformed, "required")
		}
		lastReq = name
	}
	return nil
}

func validateLimits(lim Limits) error {
	for _, pos := range []string{lim.CPUMilli, lim.MemoryBytes, lim.TimeoutSeconds, lim.MaxOpenFiles, lim.ComputeCredits} {
		n, ok := wire.Number(pos)
		if !ok || n == 0 {
			return wire.Fail(contract.CodeMalformed, "limits")
		}
	}
	if _, ok := wire.Number(lim.SpendUSDMicros); !ok {
		return wire.Fail(contract.CodeMalformed, "spend_usd_micros")
	}
	if lim.Egress != "deny" && lim.Egress != "allowlist" {
		return wire.Fail(contract.CodeMalformed, "egress")
	}
	if lim.Models == nil || lim.Mounts == nil || lim.Tools == nil || lim.Regions == nil || lim.EnvAllowlist == nil {
		return wire.Fail(contract.CodeMalformed, "limits_null")
	}
	if len(lim.Models) > maxListEntries {
		return wire.Fail(contract.CodeLimit, "models")
	}
	lastModel := ""
	for _, m := range lim.Models {
		tok, tokOK := wire.Number(m.Tokens)
		usd, usdOK := wire.Number(m.USDMicros)
		if !wire.Identifier.MatchString(m.ID) || m.ID <= lastModel || !tokOK || tok == 0 || !usdOK || usd == 0 {
			return wire.Fail(contract.CodeMalformed, "models")
		}
		lastModel = m.ID
	}
	if len(lim.Mounts) > maxMounts {
		return wire.Fail(contract.CodeLimit, "mounts")
	}
	exactPaths := make(map[string]bool, len(lim.Mounts))
	ancestors := make(map[string]bool, len(lim.Mounts)*2)
	lastMount := ""
	for _, m := range lim.Mounts {
		if (m.Kind != "file" && m.Kind != "directory" && m.Kind != "repo") || (m.Access != "read" && m.Access != "read_write") {
			return wire.Fail(contract.CodeMalformed, "mount")
		}
		if err := validateMountPath(m.Path); err != nil {
			return err
		}
		if m.Path <= lastMount {
			return wire.Fail(contract.CodeMalformed, "mount_order")
		}
		lastMount = m.Path
		exactPaths[m.Path] = true
	}
	for _, m := range lim.Mounts {
		segs := strings.Split(m.Path, "/")
		prefix := ""
		for i := 0; i < len(segs)-1; i++ {
			if i == 0 {
				prefix = segs[0]
			} else {
				prefix += "/" + segs[i]
			}
			if exactPaths[prefix] {
				return wire.Fail(contract.CodeMalformed, "mount_overlap")
			}
			ancestors[prefix] = true
		}
		if ancestors[m.Path] {
			return wire.Fail(contract.CodeMalformed, "mount_overlap")
		}
	}
	if err := validateSortedList(lim.Tools, wire.Identifier.MatchString, "tools"); err != nil {
		return err
	}
	if err := validateSortedList(lim.Regions, wire.Identifier.MatchString, "regions"); err != nil {
		return err
	}
	if err := validateSortedList(lim.EnvAllowlist, wire.EnvName.MatchString, "env_allowlist"); err != nil {
		return err
	}
	return nil
}

func validateMountPath(p string) error {
	if p == "" || len(p) > maxMountPathBytes || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return wire.Fail(contract.CodeMalformed, "mount_path")
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return wire.Fail(contract.CodeMalformed, "mount_path")
		}
	}
	segs := strings.Split(p, "/")
	if len(segs) > maxMountSegments {
		return wire.Fail(contract.CodeLimit, "mount_segments")
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return wire.Fail(contract.CodeMalformed, "mount_segment")
		}
	}
	return nil
}

func validateSortedList(xs []string, match func(string) bool, field string) error {
	if len(xs) > maxListEntries {
		return wire.Fail(contract.CodeLimit, field)
	}
	last := ""
	for _, x := range xs {
		if !match(x) || x <= last {
			return wire.Fail(contract.CodeMalformed, field)
		}
		last = x
	}
	return nil
}

// CheckGrant performs live admission preflight on a signed ExecutionGrant
// against an independently reconstructed Expected projection, current trust
// snapshot, wall clock, and current ledger height. It is not a launch token.
func (v *StandardVerifier) CheckGrant(input Input, view trust.Snapshot, want Expected, now time.Time, height uint64) (ExecutionGrant, error) {
	var zero ExecutionGrant
	if view == nil || now.IsZero() || want.Domain != view.Domain() || want.MaxAge <= 0 || !wire.Identifier.MatchString(want.Issuer) {
		return zero, wire.Fail(contract.CodeUntrusted, "expected")
	}
	if len(input.Manifest) != 0 {
		return zero, wire.Fail(contract.CodeWrongContext, "extra_manifest")
	}
	if err := ValidateGrant(want.Grant); err != nil {
		return zero, err
	}
	if want.Grant.Host == want.Issuer {
		return zero, wire.Fail(contract.CodeWrongContext, "issuer_host")
	}
	leaseUntil, _ := wire.Number(want.Grant.Attempt.LeaseUntilHeight)
	if height >= leaseUntil {
		return zero, wire.Fail(contract.CodeStaleLease, "lease_until_height")
	}
	notBefore, _ := wire.Time(want.Grant.NotBefore)
	expires, _ := wire.Time(want.Grant.Expires)
	if now.Before(notBefore) {
		return zero, wire.Fail(contract.CodeOutsideGrant, "not_before")
	}
	if !now.Before(expires) {
		return zero, wire.Fail(contract.CodeExpired, "grant")
	}
	codec := v.codec
	if codec == nil {
		codec = attest.NewCodec()
	}
	gv, err := codec.Verify(input.Packet, bytes.NewReader(input.Body), nil, view, attest.Expect{
		Domain:    want.Domain,
		Principal: want.Issuer,
		Role:      "grant_issuer",
		Scope:     want.Scope,
		Audience:  want.Audience,
		Kind:      GrantSchema,
		Subject:   want.Grant.Session,
		Attempt:   &want.Grant.Attempt,
		MaxBytes:  wire.BodyLimit,
		MaxAge:    want.MaxAge,
	}, now)
	if err != nil {
		return zero, err
	}
	if gv.Body.Expires != want.Grant.Expires {
		return zero, wire.Fail(contract.CodeWrongContext, "grant_expires")
	}
	var actual ExecutionGrant
	if err := wire.Decode(input.Body, wire.BodyLimit, &actual); err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(actual, want.Grant) {
		return zero, wire.Fail(contract.CodeWrongContext, "grant")
	}
	return actual, nil
}

// ReviewRun verifies both the signed ExecutionGrant and SandboxAttestation
// under current trust, enforces all control/manifest/timing bindings, runs
// trusted local Checks, and returns Review only for complete conforming runs.
func (v *StandardVerifier) ReviewRun(grant, receipt Input, view trust.Snapshot, want Expected, manifest contract.Ref, checks Checks, now time.Time) (Review, error) {
	var zero Review
	if checks == nil || view == nil || now.IsZero() || want.Domain != view.Domain() || want.MaxAge <= 0 || !wire.Identifier.MatchString(want.Issuer) {
		return zero, wire.Fail(contract.CodeUntrusted, "review")
	}
	if len(grant.Manifest) != 0 || len(receipt.Manifest) == 0 {
		return zero, wire.Fail(contract.CodeWrongContext, "manifest")
	}
	g := want.Grant
	if err := ValidateGrant(g); err != nil {
		return zero, err
	}
	if g.Host == want.Issuer {
		return zero, wire.Fail(contract.CodeWrongContext, "issuer_host")
	}
	codec := v.codec
	if codec == nil {
		codec = attest.NewCodec()
	}
	gv, err := codec.Verify(grant.Packet, bytes.NewReader(grant.Body), nil, view, attest.Expect{
		Domain:    want.Domain,
		Principal: want.Issuer,
		Role:      "grant_issuer",
		Scope:     want.Scope,
		Audience:  want.Audience,
		Kind:      GrantSchema,
		Subject:   g.Session,
		Attempt:   &g.Attempt,
		MaxBytes:  wire.BodyLimit,
		MaxAge:    want.MaxAge,
	}, now)
	if err != nil {
		return zero, err
	}
	if gv.Body.Expires != g.Expires {
		return zero, wire.Fail(contract.CodeWrongContext, "grant_expires")
	}
	var actualGrant ExecutionGrant
	if err := wire.Decode(grant.Body, wire.BodyLimit, &actualGrant); err != nil {
		return zero, err
	}
	if !reflect.DeepEqual(actualGrant, g) {
		return zero, wire.Fail(contract.CodeWrongContext, "grant")
	}
	rv, err := codec.Verify(receipt.Packet, bytes.NewReader(receipt.Body), bytes.NewReader(receipt.Manifest), view, attest.Expect{
		Domain:    want.Domain,
		Principal: g.Host,
		Role:      "host_attester",
		Scope:     want.Scope,
		Audience:  want.Audience,
		Kind:      ReceiptSchema,
		Subject:   g.Session,
		Attempt:   &g.Attempt,
		Manifest:  &manifest,
		MaxBytes:  wire.BodyLimit,
		MaxAge:    want.MaxAge,
	}, now)
	if err != nil {
		return zero, err
	}
	if gv.SignerID == rv.SignerID {
		return zero, wire.Fail(contract.CodeUntrusted, "distinct_signers")
	}
	if gv.CheckedAt != rv.CheckedAt {
		return zero, wire.Fail(contract.CodeStaleHead, "review_head")
	}
	var r SandboxAttestation
	if err := wire.Decode(receipt.Body, wire.BodyLimit, &r); err != nil {
		return zero, err
	}
	if r.Schema != ReceiptSchema {
		return zero, wire.Fail(contract.CodeUnsupportedSchema, "receipt_schema")
	}
	var m nex.EvidenceManifest
	if err := wire.Decode(receipt.Manifest, 1<<20, &m); err != nil {
		return zero, err
	}
	if r.GrantID != gv.PacketID || r.GrantSHA256 != wire.Hash(grant.Body) || r.Host != g.Host || r.Session != g.Session || r.Attempt != g.Attempt {
		return zero, wire.Fail(contract.CodeWrongContext, "receipt_binding")
	}
	if r.Reservation.Fence != g.Reservation.Fence {
		return zero, wire.Fail(contract.CodeStaleFence, "fence")
	}
	if r.Reservation != g.Reservation {
		return zero, wire.Fail(contract.CodeWrongContext, "reservation")
	}
	grantMatched := false
	for _, in := range m.Inputs {
		if in.Name == "execution_grant" {
			grantMatched = in.Ref.Digest == r.GrantSHA256 && in.Ref.Size == uint64(len(grant.Body)) && in.Ref.MediaType == "application/json"
		}
	}
	if !grantMatched {
		return zero, wire.Fail(contract.CodeWrongContext, "manifest_grant")
	}
	ended, endedOK := wire.Time(r.Ended)
	if !endedOK || rv.SignedAt.Before(ended) {
		return zero, wire.Fail(contract.CodeOutsideGrant, "ended")
	}
	if len(r.Controls) != len(g.Required) {
		return zero, wire.Fail(contract.CodeControlMismatch, "controls_count")
	}
	for i, c := range r.Controls {
		if c.Name != g.Required[i] {
			return zero, wire.Fail(contract.CodeControlMismatch, "controls_order")
		}
		switch c.State {
		case "applied":
			if c.Proof == nil {
				return zero, wire.Fail(contract.CodeMissingProof, c.Name)
			}
			if err := validateControlProofRef(*c.Proof); err != nil {
				return zero, err
			}
		case "failed":
			if c.Proof != nil {
				if err := validateControlProofRef(*c.Proof); err != nil {
					return zero, err
				}
			}
		case "unsupported", "untested":
			if c.Proof != nil {
				return zero, wire.Fail(contract.CodeMalformed, c.Name)
			}
		default:
			return zero, wire.Fail(contract.CodeMalformed, c.Name)
		}
	}
	notBefore, _ := wire.Time(g.NotBefore)
	expires, _ := wire.Time(g.Expires)
	timeoutSec, _ := wire.Number(g.Limits.TimeoutSeconds)
	switch r.Outcome {
	case "denied":
		if r.Started != "" || r.Result != nil {
			return zero, wire.Fail(contract.CodeMalformed, "denied_fields")
		}
		return zero, wire.FailDetail(contract.CodeIncomplete, "outcome", "run denied")
	case "failed", "cancelled":
		started, ok := wire.Time(r.Started)
		if !ok || started.Before(notBefore) || started.After(ended) {
			return zero, wire.Fail(contract.CodeOutsideGrant, "started")
		}
		return zero, wire.FailDetail(contract.CodeIncomplete, "outcome", "run "+r.Outcome)
	case "unknown":
		return zero, wire.FailDetail(contract.CodeIncomplete, "outcome", "run unknown")
	case "complete":
		started, ok := wire.Time(r.Started)
		if !ok || started.Before(notBefore) || started.After(ended) || !ended.Before(expires) {
			return zero, wire.Fail(contract.CodeOutsideGrant, "timing")
		}
		if timeoutSec > uint64(math.MaxInt64/int64(time.Second)) {
			return zero, wire.Fail(contract.CodeLimit, "timeout_seconds")
		}
		if ended.Sub(started) > time.Duration(timeoutSec)*time.Second {
			return zero, wire.Fail(contract.CodeOutsideGrant, "timeout")
		}
		if r.Result == nil || !wire.Digest.MatchString(r.JournalHead) {
			return zero, wire.Fail(contract.CodeIncomplete, "complete_evidence")
		}
		resSize, resOK := wire.Number(r.Result.Size)
		resMatched := false
		for _, out := range m.Outputs {
			if out.Name == "result" {
				resMatched = resOK && out.Ref.Digest == r.Result.SHA256 && out.Ref.Size == resSize && out.Ref.MediaType == r.Result.MediaType
			}
		}
		if !resMatched {
			return zero, wire.Fail(contract.CodeWrongContext, "manifest_result")
		}
		for _, c := range r.Controls {
			switch c.State {
			case "unsupported":
				return zero, wire.Fail(contract.CodeUnsupportedControl, c.Name)
			case "failed", "untested":
				return zero, wire.Fail(contract.CodeControlMismatch, c.Name)
			case "applied":
				if c.Proof == nil {
					return zero, wire.Fail(contract.CodeMissingProof, c.Name)
				}
				if err := checks.Control(g, r, c); err != nil {
					return zero, err
				}
			}
		}
		if err := checks.Journal(g, r); err != nil {
			return zero, err
		}
		if err := checks.Result(g, r); err != nil {
			return zero, err
		}
		return Review{
			GrantID:   gv.PacketID,
			ReceiptID: rv.PacketID,
			Outcome:   r.Outcome,
			CheckedAt: rv.CheckedAt,
		}, nil
	default:
		return zero, wire.Fail(contract.CodeMalformed, "outcome")
	}
}

func validateControlProofRef(ref contract.Ref) error {
	n, ok := wire.Number(ref.Size)
	if !wire.Digest.MatchString(ref.SHA256) || !ok || n == 0 || ref.MediaType != "application/json" {
		return wire.Fail(contract.CodeMalformed, "proof_ref")
	}
	if n > wire.BodyLimit {
		return wire.Fail(contract.CodeLimit, "proof_ref")
	}
	return nil
}

// VerifyObservation validates a detached nexum/control-observation/v1 record
// against expected grant/session/control bindings, an explicit adapter allowlist,
// and the execution time interval [from, until].
func VerifyObservation(raw []byte, wantGrantID, wantSession, wantName string, allowedAdapters []string, from, until time.Time, maxEvidenceBytes uint64) (Observation, error) {
	var zero Observation
	if !wire.Digest.MatchString(wantGrantID) || !wire.SessionID.MatchString(wantSession) || !knownControls[wantName] || len(allowedAdapters) == 0 || from.IsZero() || until.IsZero() || until.Before(from) || maxEvidenceBytes == 0 {
		return zero, wire.Fail(contract.CodeUntrusted, "observation_expect")
	}
	var obs Observation
	if err := wire.Decode(raw, wire.BodyLimit, &obs); err != nil {
		return zero, err
	}
	if obs.Schema != ObservationSchema {
		return zero, wire.Fail(contract.CodeUnsupportedSchema, "observation_schema")
	}
	if obs.GrantID != wantGrantID || obs.Session != wantSession || obs.Name != wantName {
		return zero, wire.Fail(contract.CodeWrongContext, "observation")
	}
	if !wire.Identifier.MatchString(obs.Adapter) || !slices.Contains(allowedAdapters, obs.Adapter) {
		return zero, wire.Fail(contract.CodeUntrusted, "adapter")
	}
	at, ok := wire.Time(obs.ObservedAt)
	if !ok || at.Before(from) || at.After(until) {
		return zero, wire.Fail(contract.CodeOutsideGrant, "observed_at")
	}
	size, sizeOK := wire.Number(obs.Evidence.Size)
	if !wire.Digest.MatchString(obs.Evidence.SHA256) || !sizeOK || size == 0 || obs.Evidence.MediaType == "" {
		return zero, wire.Fail(contract.CodeMalformed, "evidence_ref")
	}
	if size > min(maxEvidenceBytes, maxObservationBytes) {
		return zero, wire.Fail(contract.CodeLimit, "evidence_ref")
	}
	return obs, nil
}
