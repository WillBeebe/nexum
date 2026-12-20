package attest

import (
	"bytes"
	"reflect"
	"slices"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	policy "github.com/WillBeebe/nexum/v3/contract/internal/histpolicy"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

// Archive contains only untrusted bytes. A historical signature is not a
// current capability, an endorsement of content or a replacement for custody.
type Archive struct{ Packet, Payload, Manifest, Proof, Log []byte }

type Historical struct {
	PacketID, SignerID, ProfileSHA256 string
	Earliest, Latest                  time.Time
	CheckedAt                         trust.Head
	Witnesses                         int
}

func checkRef(b []byte, ref contract.Ref, max uint64) error {
	n, ok := wire.Number(ref.Size)
	if !ok || n > max || n == 0 || ref.MediaType != "application/json" || uint64(len(b)) != n {
		return wire.Fail(contract.CodeDigestMismatch, "ref")
	}
	r := nex.ArtifactRef{Digest: ref.SHA256, Size: n, MediaType: ref.MediaType}
	if r.Verify(bytes.NewReader(b)) != nil {
		return wire.Fail(contract.CodeDigestMismatch, "bytes")
	}
	return nil
}

func matches(a Attestation, w Expect, m *nex.EvidenceManifest) bool {
	for _, s := range []string{w.Domain, w.Principal, w.Role, w.Scope, w.Audience, w.Kind, w.Subject} {
		if !wire.Identifier.MatchString(s) {
			return false
		}
	}
	if a.Schema != Schema || a.Domain != w.Domain || a.Principal != w.Principal || a.Scope != w.Scope || a.Audience != w.Audience || a.Role != w.Role || a.Kind != w.Kind || a.Subject != w.Subject || !reflect.DeepEqual(a.Attempt, w.Attempt) || !reflect.DeepEqual(a.Manifest, w.Manifest) || a.Previous != w.Previous {
		return false
	}
	k, ok := roleKind(a.Kind, a.Role)
	if !ok {
		return false
	}
	if a.Previous != "" && (k != policy.EvidenceKindClaim || !wire.Digest.MatchString(a.Previous)) {
		return false
	}
	if !validateAttempt(a.Attempt) {
		return false
	}
	switch k {
	case policy.EvidenceKindReport:
		if a.Attempt == nil {
			return m == nil
		}
		if m == nil {
			return false
		}
		size, _ := wire.Number(a.Payload.Size)
		for _, o := range m.Outputs {
			if o.Name == "report" {
				return o.Ref.Digest == a.Payload.SHA256 && o.Ref.Size == size && o.Ref.MediaType == a.Payload.MediaType
			}
		}
	case policy.EvidenceKindClaim:
		return a.Attempt == nil && m == nil
	case policy.EvidenceKindGrant:
		return a.Attempt != nil && m == nil
	case policy.EvidenceKindReceipt:
		return a.Attempt != nil && m != nil
	}
	return false
}

// VerifyHistorical authenticates bytes and a time bracket, not the native
// payload semantics. Its output is intentionally not Verified or a live lease.
func VerifyHistorical(in Archive, anchor trust.Anchor, pins TimePins, want Expect, now time.Time) (Historical, error) {
	var none Historical
	if now.IsZero() || want.Domain != anchor.Domain || want.MaxAge <= 0 || want.MaxBytes == 0 {
		return none, wire.Fail(contract.CodeUntrusted, "expect")
	}
	l, err := trust.ReplayPinned(in.Log, anchor, now)
	if err != nil {
		return none, err
	}
	r, err := makeRoster(pins, l)
	if err != nil {
		return none, err
	}
	var p nex.SignedPacket
	var a Attestation
	if err := wire.Decode(in.Packet, wire.PacketLimit, &p); err != nil {
		return none, err
	}
	if err := wire.Decode(p.PayloadBytes, wire.BodyLimit, &a); err != nil {
		return none, err
	}
	if a.TimeChallengesSHA256 == "" || len(in.Proof) == 0 {
		return none, wire.Fail(contract.CodeMissingTime, "proof")
	}
	window, err := l.HistoryWindow(trust.Query{KeyID: p.AuthorID, Principal: want.Principal, Role: want.Role, Scope: want.Scope, At: a.Head, Now: now})
	if err != nil {
		return none, err
	}
	at, err := wire.Packet(p, window.Key, nex.PacketKindArtifact, attestationStreamPrefix)
	if err != nil {
		return none, err
	}
	pid, err := p.TryPacketHash()
	if err != nil {
		return none, err
	}
	expires, ok := wire.Time(a.Expires)
	if !ok {
		return none, wire.Fail(contract.CodeMalformed, "expires")
	}
	if err := checkRef(in.Payload, a.Payload, payloadCap(a.Kind, want.MaxBytes)); err != nil {
		return none, err
	}
	var m *nex.EvidenceManifest
	if a.Manifest != nil {
		if err := checkRef(in.Manifest, *a.Manifest, maxManifestBytes); err != nil {
			return none, err
		}
		m = new(nex.EvidenceManifest)
		if err := wire.Decode(in.Manifest, maxManifestBytes, m); err != nil {
			return none, err
		}
		if m.Validate() != nil {
			return none, wire.Fail(contract.CodeMalformed, "manifest")
		}
	} else if in.Manifest != nil {
		return none, wire.Fail(contract.CodeWrongContext, "extra_manifest")
	}
	b, err := checkTime(in.Proof, r, a, pid, wire.Hash(in.Packet), at)
	if err != nil {
		return none, err
	}
	// Use the outer hull, not the best subset of timestamps. A single trusted
	// pair suffices to bound signing if the configured threshold assumption holds.
	fresh := !pins.AsOf.IsZero() && !pins.AsOf.After(now) && now.Before(pins.AsOf.Add(pins.MaxAge)) && !pins.AsOf.Before(b.hi) && !l.CheckpointAt().Before(b.hi)
	ordered := !b.hi.After(now) && b.hi.Sub(b.lo) <= r.span
	keyOK := !b.lo.Before(window.From) && b.hi.Before(window.Until)
	dataOK := b.hi.Before(expires) && b.hi.Before(at.Add(want.MaxAge))
	result, err := policy.History(fresh, window.Compromised || b.compromised || slices.Contains(pins.BlockedKeys, p.AuthorID) || slices.Contains(pins.BlockedKeys, anchor.Root.ID()), b.count >= r.threshold, ordered, keyOK, dataOK, matches(a, want, m))
	if err != nil {
		return none, err
	}
	switch result {
	case policy.FindingHistoricalOnly:
		return Historical{pid, p.AuthorID, r.profile, b.lo, b.hi, l.Head(), b.count}, nil
	case policy.FindingRefreshTrust:
		return none, wire.Fail(contract.CodeStaleHead, "review")
	case policy.FindingRejectCompromise:
		return none, wire.Fail(contract.CodeRevoked, "history")
	case policy.FindingRejectTime:
		return none, wire.Fail(contract.CodeBadTime, "quorum_or_span")
	case policy.FindingOutsideWindow:
		return none, wire.Fail(contract.CodeOutsideWindow, "history")
	default:
		return none, wire.Fail(contract.CodeWrongContext, "envelope")
	}
}
