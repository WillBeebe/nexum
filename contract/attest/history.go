package attest

import (
	"bytes"
	"reflect"
	"slices"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/internal/attestw5"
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
	r := nex.ArtifactRef{Digest: ref.SHA256, Size: n, MediaType: ref.MediaType}
	dec, err := attestw5.TryCheckRefMatch(ok, n, max, int64(len(ref.MediaType)), boundedAttestStr(ref.MediaType, 32), uint64(len(b)), r.Verify(bytes.NewReader(b)) == nil)
	return mapAttestErr(dec, err, contract.CodeDigestMismatch, "ref")
}

func matches(a Attestation, w Expect, m *nex.EvidenceManifest) bool {
	idsValid := wire.Identifier.MatchString(w.Domain) && wire.Identifier.MatchString(w.Principal) && wire.Identifier.MatchString(w.Role) && wire.Identifier.MatchString(w.Scope) && wire.Identifier.MatchString(w.Audience) && wire.Identifier.MatchString(w.Kind) && wire.Identifier.MatchString(w.Subject)
	fieldsEq := a.Schema == Schema && a.Domain == w.Domain && a.Principal == w.Principal && a.Scope == w.Scope && a.Audience == w.Audience && a.Role == w.Role && a.Kind == w.Kind && a.Subject == w.Subject && reflect.DeepEqual(a.Attempt, w.Attempt) && reflect.DeepEqual(a.Manifest, w.Manifest) && a.Previous == w.Previous
	k, rkOK := roleKind(a.Kind, a.Role)
	var manifestReportMatch bool
	if k == policy.EvidenceKindReport && a.Attempt != nil && m != nil {
		size, _ := wire.Number(a.Payload.Size)
		for _, o := range m.Outputs {
			if o.Name == "report" {
				manifestReportMatch = o.Ref.Digest == a.Payload.SHA256 && o.Ref.Size == size && o.Ref.MediaType == a.Payload.MediaType
				break
			}
		}
	}
	ok, err := attestw5.TryMatchesExpect(idsValid, fieldsEq, rkOK, int64(k), a.Previous != "", wire.Digest.MatchString(a.Previous), validateAttempt(a.Attempt), a.Attempt != nil, m != nil, manifestReportMatch)
	return err == nil && ok
}

// VerifyHistorical authenticates bytes and a time bracket, not the native
// payload semantics. Its output is intentionally not Verified or a live lease.
func VerifyHistorical(in Archive, anchor trust.Anchor, pins TimePins, want Expect, now time.Time) (Historical, error) {
	var none Historical
	exDec, exErr := attestw5.TryValidateVerifyExpect(true, now.IsZero(), want.Domain == anchor.Domain, int64(want.MaxAge), want.MaxBytes)
	if aerr := mapAttestErr(exDec, exErr, contract.CodeUntrusted, "expect"); aerr != nil {
		return none, aerr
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
	asOfPlusMax := pins.AsOf.Add(pins.MaxAge)
	atPlusMax := at.Add(want.MaxAge)
	cpAt := l.CheckpointAt()
	flags, ferr := attestw5.TryEvalHistoricalFlags(attestw5.HistFlagsInput{
		AsOfZero:        pins.AsOf.IsZero(),
		AsOfSec:         pins.AsOf.Unix(),
		AsOfNsec:        int64(pins.AsOf.Nanosecond()),
		PinsMaxAgeNs:    int64(pins.MaxAge),
		NowSec:          now.Unix(),
		NowNsec:         int64(now.Nanosecond()),
		BLoSec:          b.lo.Unix(),
		BLoNsec:         int64(b.lo.Nanosecond()),
		BHiSec:          b.hi.Unix(),
		BHiNsec:         int64(b.hi.Nanosecond()),
		CheckpointSec:   cpAt.Unix(),
		CheckpointNsec:  int64(cpAt.Nanosecond()),
		SpanNs:          int64(r.span),
		BSpanLeRSpan:    b.hi.Sub(b.lo) <= r.span,
		WinFromSec:      window.From.Unix(),
		WinFromNsec:     int64(window.From.Nanosecond()),
		WinUntilSec:     window.Until.Unix(),
		WinUntilNsec:    int64(window.Until.Nanosecond()),
		ExpSec:          expires.Unix(),
		ExpNsec:         int64(expires.Nanosecond()),
		AtPlusMaxSec:    atPlusMax.Unix(),
		AtPlusMaxNsec:   int64(atPlusMax.Nanosecond()),
		AsOfPlusMaxSec:  asOfPlusMax.Unix(),
		AsOfPlusMaxNsec: int64(asOfPlusMax.Nanosecond()),
	})
	if ferr != nil {
		return none, ferr
	}
	result, err := policy.History(flags.Fresh, window.Compromised || b.compromised || slices.Contains(pins.BlockedKeys, p.AuthorID) || slices.Contains(pins.BlockedKeys, anchor.Root.ID()), b.count >= r.threshold, flags.Ordered, flags.KeyOk, flags.DataOk, matches(a, want, m))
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
