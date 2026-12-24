package attest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/internal/attestw5"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	PolicySHA256     = "71e2d4d05c8cf6ec8894ac62f60ccefa0d812aedbb1034bbe33fa24fe4cfd136"
	TimePolicySchema = "nexum/time-policy/v1"
	ChallengeSchema  = "nexum/time-challenge/v1"
	StampSchema      = "nexum/time-receipt/v1"
	ProofSchema      = "nexum/time-proof/v1"
	challengePrefix  = "time-challenge/v1/"
	stampPrefix      = "time-receipt/v1/"
)

// TimePolicy is distributed independently, not obtained from a proof.
type TimePolicy struct {
	Schema      string      `json:"schema"`
	FariSHA256  string      `json:"fari_sha256"`
	Quorum      string      `json:"quorum"`
	MaxSpanMS   string      `json:"max_span_ms"`
	Authorities []Authority `json:"authorities"`
}

type Authority struct {
	Operator string     `json:"operator"`
	Key      nex.Public `json:"key"`
	From     string     `json:"from"`
	Until    string     `json:"until"`
	ErrorMS  string     `json:"error_ms"`
}

// Local status is checked at review time and cannot be embedded by the signer.
// Excluded lists additional parties, e.g. the worker or beneficiary.
type TimePins struct {
	Policy                       TimePolicy
	RootOperator, SignerOperator string
	Excluded                     []string
	BlockedKeys                  []string
	AsOf                         time.Time
	MaxAge                       time.Duration
}

type TimeChallenge struct {
	Schema        string `json:"schema"`
	ProfileSHA256 string `json:"profile_sha256"`
	IntentSHA256  string `json:"intent_sha256"`
	Nonce         string `json:"nonce"`
}

type TimeReceipt struct {
	Schema       string `json:"schema"`
	ChallengeID  string `json:"challenge_id"`
	PacketID     string `json:"packet_id"`
	PacketSHA256 string `json:"packet_sha256"`
}

type TimePair struct {
	Challenge nex.SignedPacket `json:"challenge"`
	Receipt   nex.SignedPacket `json:"receipt"`
}

type TimeProof struct {
	Schema string     `json:"schema"`
	Pairs  []TimePair `json:"pairs"`
}

// TimeAuthority is implemented by local TimeService instances and remote
// time-authority RPC clients.
type TimeAuthority interface {
	Begin(ctx context.Context, profile, intent string) (nex.SignedPacket, error)
	Finish(ctx context.Context, challenge nex.SignedPacket, packet []byte) (nex.SignedPacket, error)
}

// TimeService runs with a dedicated signing key and an independently monitored
// clock. No caller-supplied timestamp is accepted over this interface.
type TimeService struct {
	Signer contract.Signer
	Clock  func() (time.Time, error)
}

var _ TimeAuthority = TimeService{}

func (s TimeService) sign(ctx context.Context, prefix string, body any, after time.Time) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	if dec, ferr := attestw5.TryTimeSignPre(s.Clock != nil, s.Signer != nil); ferr != nil || !dec.Ok {
		return zero, mapAttestErr(dec, ferr, contract.CodeUntrusted, "clock")
	}
	pub, err := s.Signer.Public()
	if err != nil {
		return zero, err
	}
	b, err := wire.Encode(body)
	if err != nil {
		return zero, err
	}
	sid := prefix + wire.Hash(b)
	gen, err := nex.PacketGenesisHash(sid, nex.PacketKindAudit, pub.ID())
	if err != nil {
		return zero, err
	}
	at, err := s.Clock()
	if err != nil {
		return zero, err
	}
	if dec, ferr := attestw5.TryTimeSignClockCheck(at.IsZero(), at.Before(after)); ferr != nil || !dec.Ok {
		return zero, mapAttestErr(dec, ferr, contract.CodeBadTime, "clock")
	}
	req := nex.SignedPacket{
		Version:        1,
		StreamID:       sid,
		Kind:           nex.PacketKindAudit,
		TotalPackets:   1,
		PrevPacketHash: gen,
		AuthorID:       pub.ID(),
		CreatedAtUTC:   at.UTC().Format(time.RFC3339Nano),
		PayloadBytes:   bytes.Clone(b),
	}
	p, err := s.Signer.SignPacket(ctx, req)
	if err != nil {
		return zero, err
	}
	seen, err := wire.Packet(p, pub, nex.PacketKindAudit, prefix)
	if dec, ferr := attestw5.TryTimeSignPost(err == nil, err == nil && seen.Equal(at), bytes.Equal(p.PayloadBytes, b)); ferr != nil || !dec.Ok {
		return zero, mapAttestErr(dec, ferr, contract.CodeBadPacket, "clock")
	}
	return p, nil
}

func (s TimeService) Begin(ctx context.Context, profile, intent string) (nex.SignedPacket, error) {
	if dec, ferr := attestw5.TryTimeBeginCheck(wire.Digest.MatchString(profile), wire.Digest.MatchString(intent)); ferr != nil || !dec.Ok {
		return nex.SignedPacket{}, mapAttestErr(dec, ferr, contract.CodeMalformed, "intent")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nex.SignedPacket{}, err
	}
	return s.sign(ctx, challengePrefix, TimeChallenge{ChallengeSchema, profile, intent, hex.EncodeToString(nonce[:])}, time.Time{})
}

// Finish witnesses possession of exact signed bytes; it is NOT approval of
// their contents. The reviewer checks the challenge set and evidence signature.
func (s TimeService) Finish(ctx context.Context, challenge nex.SignedPacket, packet []byte) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	if s.Signer == nil {
		return zero, wire.Fail(contract.CodeUntrusted, "clock")
	}
	pub, err := s.Signer.Public()
	if err != nil {
		return zero, err
	}
	at, err := wire.Packet(challenge, pub, nex.PacketKindAudit, challengePrefix)
	if err != nil {
		return zero, err
	}
	var p nex.SignedPacket
	if err := wire.Decode(packet, wire.PacketLimit, &p); err != nil {
		return zero, err
	}
	cid, err := challenge.TryPacketHash()
	if err != nil {
		return zero, err
	}
	id, err := p.TryPacketHash()
	if err != nil {
		return zero, err
	}
	return s.sign(ctx, stampPrefix, TimeReceipt{StampSchema, cid, id, wire.Hash(packet)}, at)
}

// SignBracketed runs the challenge -> sign -> receipt bracket protocol across
// the selected TimeAuthority instances and returns the signed packet and its
// canonical TimeProof.
func SignBracketed(ctx context.Context, codec Codec, signer contract.Signer, view trust.Snapshot, body Attestation, profile TimePolicy, authorities []TimeAuthority, now time.Time) (SignedReport, TimeProof, error) {
	var zeroPkt SignedReport
	var zeroProof TimeProof
	if dec, ferr := attestw5.TrySignBracketedPre(codec != nil, int64(len(authorities))); ferr != nil || !dec.Ok {
		return zeroPkt, zeroProof, mapAttestErr(dec, ferr, contract.CodeBadTime, "authorities")
	}
	profileID, err := ProfileID(profile)
	if err != nil {
		return zeroPkt, zeroProof, err
	}
	intent, err := Intent(body)
	if err != nil {
		return zeroPkt, zeroProof, err
	}
	type pending struct {
		auth      TimeAuthority
		challenge nex.SignedPacket
	}
	items := make([]pending, 0, len(authorities))
	for _, auth := range authorities {
		if auth == nil {
			return zeroPkt, zeroProof, wire.Fail(contract.CodeUntrusted, "authority")
		}
		ch, err := auth.Begin(ctx, profileID, intent)
		if err != nil {
			return zeroPkt, zeroProof, err
		}
		items = append(items, pending{auth: auth, challenge: ch})
	}
	slices.SortFunc(items, func(a, b pending) int {
		return strings.Compare(a.challenge.AuthorID, b.challenge.AuthorID)
	})
	challenges := make([]nex.SignedPacket, len(items))
	for i, it := range items {
		challenges[i] = it.challenge
	}
	digest, err := ChallengeSet(challenges)
	if err != nil {
		return zeroPkt, zeroProof, err
	}
	body.TimeChallengesSHA256 = digest
	pkt, err := codec.Sign(ctx, signer, view, body, now)
	if err != nil {
		return zeroPkt, zeroProof, err
	}
	rawPkt, err := wire.Encode(pkt)
	if err != nil {
		return zeroPkt, zeroProof, err
	}
	proof := TimeProof{Schema: ProofSchema, Pairs: make([]TimePair, 0, len(items))}
	for _, it := range items {
		rcpt, err := it.auth.Finish(ctx, it.challenge, rawPkt)
		if err != nil {
			return zeroPkt, zeroProof, err
		}
		proof.Pairs = append(proof.Pairs, TimePair{Challenge: it.challenge, Receipt: rcpt})
	}
	return pkt, proof, nil
}

// Intent excludes just the challenge commitment, so there is no hash cycle.
func Intent(body Attestation) (string, error) {
	body.TimeChallengesSHA256 = ""
	b, err := wire.Encode(body)
	if err != nil {
		return "", err
	}
	return wire.Hash(b), nil
}

func ProfileID(profile TimePolicy) (string, error) {
	b, err := wire.Encode(profile)
	if err != nil {
		return "", err
	}
	return wire.Hash(b), nil
}

func ChallengeSet(challenges []nex.SignedPacket) (string, error) {
	if dec, ferr := attestw5.TryChallengeSetPre(int64(len(challenges))); ferr != nil || !dec.Ok {
		return "", mapAttestErr(dec, ferr, contract.CodeBadTime, "count")
	}
	ids := make([]string, len(challenges))
	last := ""
	for i, c := range challenges {
		if dec, ferr := attestw5.TryChallengeSetOrderOk(c.AuthorID > last); ferr != nil || !dec.Ok {
			return "", mapAttestErr(dec, ferr, contract.CodeBadTime, "order")
		}
		last = c.AuthorID
		id, err := c.TryPacketHash()
		if err != nil {
			return "", err
		}
		ids[i] = id
	}
	b, err := wire.Encode(ids)
	if err != nil {
		return "", err
	}
	return wire.Hash(b), nil
}

type clockPin struct {
	key         nex.Public
	from, until time.Time
	radius      time.Duration
	blocked     bool
}

type roster struct {
	keys      map[string]clockPin
	threshold int
	span      time.Duration
	profile   string
}

func makeRoster(p TimePins, l *trust.Ledger) (roster, error) {
	bad := wire.Fail(contract.CodeUntrusted, "time_policy")
	var r roster
	v := p.Policy
	q, qok := wire.Number(v.Quorum)
	span, sok := wire.Number(v.MaxSpanMS)
	if dec, ferr := attestw5.TryMakeRosterHeaderCheck(
		v.Schema == TimePolicySchema,
		v.FariSHA256 == PolicySHA256,
		qok, q, int64(len(v.Authorities)),
		sok, span, int64(p.MaxAge),
		wire.Identifier.MatchString(p.RootOperator),
		wire.Identifier.MatchString(p.SignerOperator),
	); ferr != nil || !dec.Ok {
		return r, mapAttestErr(dec, ferr, contract.CodeUntrusted, "time_policy")
	}
	r.threshold = int(q)
	r.span = time.Duration(span) * time.Millisecond
	r.keys = map[string]clockPin{}
	ops := map[string]bool{p.RootOperator: true, p.SignerOperator: true}
	used := map[string]bool{}
	blocked := map[string]bool{}
	for _, op := range p.Excluded {
		ops[op] = true
	}
	for _, key := range p.BlockedKeys {
		if !wire.Digest.MatchString(key) {
			return r, bad
		}
		blocked[key] = true
	}
	last := ""
	for _, k := range v.Authorities {
		from, ok := wire.Time(k.From)
		until, valid := wire.Time(k.Until)
		radius, rok := wire.Number(k.ErrorMS)
		id := k.Key.ID()
		if dec, ferr := attestw5.TryMakeRosterAuthorityCheck(
			ok, valid, ok && valid && from.Before(until),
			rok, radius, k.Key.Validate() == nil, id > last,
			wire.Identifier.MatchString(k.Operator), ops[k.Operator],
			l.UsesSigningKey(k.Key.Signing), used[string(k.Key.Signing)],
		); ferr != nil || !dec.Ok {
			return r, mapAttestErr(dec, ferr, contract.CodeUntrusted, "time_policy")
		}
		last = id
		ops[k.Operator] = true
		used[string(k.Key.Signing)] = true
		r.keys[id] = clockPin{k.Key, from, until, time.Duration(radius) * time.Millisecond, blocked[id]}
	}
	var err error
	r.profile, err = ProfileID(v)
	return r, err
}

type bounds struct {
	lo, hi      time.Time
	count       int
	compromised bool
}

func checkTime(proof []byte, r roster, a Attestation, pid, packetHash string, at time.Time) (bounds, error) {
	var b bounds
	var v TimeProof
	if err := wire.Decode(proof, 2<<20, &v); err != nil {
		return b, err
	}
	if dec, ferr := attestw5.TryCheckTimePre(v.Schema == ProofSchema, int64(len(v.Pairs))); ferr != nil || !dec.Ok {
		return b, mapAttestErr(dec, ferr, contract.CodeBadTime, "pairs")
	}
	want, err := Intent(a)
	if err != nil {
		return b, err
	}
	ch := make([]nex.SignedPacket, 0, len(v.Pairs))
	nonces := map[string]bool{}
	for _, pair := range v.Pairs {
		c, p := pair.Challenge, pair.Receipt
		pin, ok := r.keys[c.AuthorID]
		if !ok || p.AuthorID != c.AuthorID {
			return b, wire.Fail(contract.CodeUntrusted, "time_authority")
		}
		before, err := wire.Packet(c, pin.key, nex.PacketKindAudit, challengePrefix)
		if err != nil {
			return b, err
		}
		after, err := wire.Packet(p, pin.key, nex.PacketKindAudit, stampPrefix)
		if err != nil {
			return b, err
		}
		var start TimeChallenge
		var end TimeReceipt
		if err := wire.Decode(c.PayloadBytes, wire.BodyLimit, &start); err != nil {
			return b, err
		}
		if err := wire.Decode(p.PayloadBytes, wire.BodyLimit, &end); err != nil {
			return b, err
		}
		cid, err := c.TryPacketHash()
		if err != nil {
			return b, err
		}
		lo := before.Add(-pin.radius)
		hi := after.Add(pin.radius)
		dec, perr := attestw5.TryCheckTimePairEval(attestw5.CheckTimePairSpec{
			HasPin:          ok,
			ReceiptAuthorEq: p.AuthorID == c.AuthorID,
			StartSchemaEq:   start.Schema == ChallengeSchema,
			ProfileEq:       start.ProfileSHA256 == r.profile,
			IntentEq:        start.IntentSHA256 == want,
			NonceOk:         wire.Digest.MatchString(start.Nonce),
			NonceNonzero:    start.Nonce != strings.Repeat("0", 64),
			NonceDup:        nonces[start.Nonce],
			EndEq:           end == (TimeReceipt{StampSchema, cid, pid, packetHash}),
			AfterBefore:     !after.Before(before),
			LoBeforeFrom:    lo.Before(pin.from),
			HiBeforeUntil:   hi.Before(pin.until),
			AtBeforeLo:      at.Before(lo),
			AtAfterHi:       at.After(hi),
		})
		if aerr := mapAttestErr(dec, perr, contract.CodeBadTime, "binding"); aerr != nil {
			return b, aerr
		}
		nonces[start.Nonce] = true
		if b.lo.IsZero() || lo.Before(b.lo) {
			b.lo = lo
		}
		if b.hi.IsZero() || hi.After(b.hi) {
			b.hi = hi
		}
		ch = append(ch, c)
		b.count++
		b.compromised = b.compromised || pin.blocked
	}
	digest, err := ChallengeSet(ch)
	if err != nil || digest != a.TimeChallengesSHA256 {
		return b, wire.Fail(contract.CodeBadTime, "challenge_set")
	}
	return b, nil
}
