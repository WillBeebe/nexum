package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex/internal/streamcore"
)

const (
	// PacketVersionV1 identifies the v1 Nexum packet wire format and signing schema.
	PacketVersionV1 = 1

	// Domain separation prefixes for Nexum v3.2 packet hashing, Merkle trees,
	// manifests, and stream seals.
	PacketSignatureDomain   = "nexum/packet/v1\x00"
	PacketGenesisDomain     = "nexum/packet/genesis/v1\x00"
	PacketMerkleLeafDomain  = "nexum/packet-merkle-leaf/v1\x00"
	PacketMerkleNodeDomain  = "nexum/packet-merkle-node/v1\x00"
	PacketManifestSigDomain = "nexum/packet-manifest/v1\x00"
	PacketSealRootDomain    = "nexum/packet-seal-root/v1\x00"
	PacketSealSigDomain     = "nexum/packet-seal-sig/v1\x00"

	packetHashDomain       = "nexum/packet/hash/v1\x00"
	packetMerkleRootDomain = "nexum/packet-merkle-root/v1\x00"

	// Bounds for packet payloads, stream packet counts, and summaries.
	DefaultPacketPayloadBytes = 4096
	MaxPacketPayloadBytes     = 65536
	MaxPacketStreamPackets    = 1 << 20
	MaxPacketSummaryBytes     = 4096
)

var (
	ErrPacket              = errors.New("nex: invalid packet")
	ErrPacketKind          = errors.New("nex: invalid packet kind")
	ErrPacketSeq           = errors.New("nex: invalid or duplicate packet sequence")
	ErrPacketPrevHash      = errors.New("nex: invalid or broken prev_packet_hash chain")
	ErrPacketPayloadDigest = errors.New("nex: packet payload_sha256 mismatch")
	ErrPacketSignature     = errors.New("nex: invalid packet signature")
	ErrPacketMerkleProof   = errors.New("nex: invalid packet merkle proof")
	ErrPacketManifest      = errors.New("nex: invalid packet manifest")
	ErrPacketSeal          = errors.New("nex: invalid packet stream seal")
	ErrPacketStream        = errors.New("nex: invalid packet stream")
)

// PacketKind classifies the logical payload carried by a SignedPacket stream.
type PacketKind string

const (
	PacketKindWork       PacketKind = "work"
	PacketKindReview     PacketKind = "review"
	PacketKindAudit      PacketKind = "audit"
	PacketKindArtifact   PacketKind = "artifact"
	PacketKindBundle     PacketKind = "bundle"
	PacketKindREPLLog    PacketKind = "repl_log"
	PacketKindTranscript PacketKind = "transcript"
	PacketKindRelease    PacketKind = "release"
	PacketKindAudio      PacketKind = "audio"
)

// Valid reports whether k is a recognized PacketKind enum value.
func (k PacketKind) Valid() bool {
	ok, err := streamcore.TryValidPacketKind(string(k))
	return err == nil && ok
}

var streamCoreSentinels = [...]error{
	1: ErrPacket, 2: ErrPacketKind, 3: ErrPacketSeq, 4: ErrPacketPrevHash,
	5: ErrPacketPayloadDigest, 6: ErrPacketSignature, 7: ErrPacketMerkleProof,
	8: ErrPacketManifest, 9: ErrPacketSeal, 10: ErrPacketStream,
	11: ErrStreamingReport, 12: ErrStreamingReportSealed, 13: ErrStreamingSeq,
	14: ErrStreamingPrevHash, 15: ErrStreamingChunkDigest, 16: ErrStreamingSignature,
	17: ErrStreamingSealIntegrity, 18: ErrCustodyClaim, 19: ErrCustodyPolicy,
	20: ErrCustodyUnpinnedWitness, 21: ErrCustodySoDViolation,
	22: ErrCustodyDisallowedKind, 23: ErrCustodyExpired,
	24: ErrCustodyActionCardRequired, 25: ErrCustodyPayloadMismatch,
}

var streamCoreFields = [...]string{
	1: "packet", 2: "kind", 3: "summary", 4: "created_at_utc", 5: "payload_bytes",
	6: "stream_id", 7: "author_id", 8: "total_packets", 9: "seq", 10: "version",
	11: "prev_packet_hash", 12: "payload_sha256", 13: "author", 14: "public_key",
	15: "signature", 16: "leaf_hashes", 17: "index", 18: "root", 19: "leaf_hash",
	20: "total", 21: "siblings", 22: "chunk_size", 23: "total_bytes",
	24: "merkle_root", 25: "manifest", 26: "final_packet_hash",
	27: "sealed_root_digest", 28: "seal", 29: "builder", 30: "sealed",
	31: "packets", 32: "verifier", 33: "received", 34: "complete", 35: "writer",
	36: "namespace", 37: "min_witnesses", 38: "pinned_witnesses", 39: "operator_id",
	40: "allowed_kinds", 41: "max_claim_age", 42: "claim_id", 43: "swarm_id",
	44: "idempotency_key", 45: "payload_kind", 46: "execution_receipt_digest",
	47: "broker_id", 48: "author_pub", 49: "selected_packets", 50: "proofs",
	51: "reviews", 52: "sod_bundle", 53: "action_reply", 54: "expires_at_utc",
	55: "now_utc",
}

func mapStreamCoreErr(res streamcore.StreamResult, fariErr error, fallback error) error {
	if fariErr != nil {
		return newValidationError(fallback, "packet", fariErr.Error(), "fix streamcore input invariants")
	}
	if res.Ok {
		return nil
	}
	sent := fallback
	if res.Sentinel >= 1 && int(res.Sentinel) < len(streamCoreSentinels) && streamCoreSentinels[res.Sentinel] != nil {
		sent = streamCoreSentinels[res.Sentinel]
	}
	if res.Sentinel >= 11 && res.Sentinel <= 17 {
		return sent
	}
	field := "packet"
	if res.FieldCode >= 1 && int(res.FieldCode) < len(streamCoreFields) && streamCoreFields[res.FieldCode] != "" {
		field = streamCoreFields[res.FieldCode]
	}
	reason := fmt.Sprintf("validation failed (code %d)", res.ReasonCode)
	hint := "check packet/stream/custody field invariants"
	if res.HasBound {
		return newBoundValidationError(sent, field, res.Actual, res.Limit, reason, hint)
	}
	return newValidationError(sent, field, reason, hint)
}

func streamIDStatus(s string) (int64, int64) {
	if validAccordID(s) {
		return 0, int64(len(s))
	}
	if !utf8.ValidString(s) {
		return 1, int64(len(s))
	}
	if len(s) == 0 {
		return 2, 0
	}
	if len(s) > MaxProtocolV3ModelFamilyBytes {
		return 3, int64(len(s))
	}
	return 4, int64(len(s))
}

func streamClipUTF8(s string, max int) (string, bool) {
	if len(s) > max || !utf8.ValidString(s) {
		return "", true
	}
	return s, false
}

// SignedPacket represents a single Ed25519-signed, payload-hashed, optionally
// hash-chained packet in a bounded or live Nexum v3.2 packet stream.
type SignedPacket struct {
	Version        int        `json:"version"`
	StreamID       string     `json:"stream_id"`
	Kind           PacketKind `json:"kind"`
	Seq            uint64     `json:"seq"`
	TotalPackets   uint64     `json:"total_packets"`
	PrevPacketHash string     `json:"prev_packet_hash,omitempty"`
	PayloadSHA256  string     `json:"payload_sha256"`
	PayloadBytes   []byte     `json:"payload_bytes"`
	AuthorID       string     `json:"author_id"`
	CreatedAtUTC   string     `json:"created_at_utc"`
	Signature      []byte     `json:"signature"`
}

type packetCanonicalBody struct {
	Version        int        `json:"version"`
	StreamID       string     `json:"stream_id"`
	Kind           PacketKind `json:"kind"`
	Seq            uint64     `json:"seq"`
	TotalPackets   uint64     `json:"total_packets"`
	PrevPacketHash string     `json:"prev_packet_hash"`
	PayloadSHA256  string     `json:"payload_sha256"`
	PayloadLen     int        `json:"payload_len"`
	AuthorID       string     `json:"author_id"`
	CreatedAtUTC   string     `json:"created_at_utc"`
}

func cloneSignedPacket(pkt SignedPacket) SignedPacket {
	out := pkt
	out.PayloadBytes = slices.Clone(pkt.PayloadBytes)
	out.Signature = slices.Clone(pkt.Signature)
	return out
}

func validatePacketKindField(sentinel error, k PacketKind) error {
	if k.Valid() {
		return nil
	}
	return newValidationError(sentinel, "kind", fmt.Sprintf("invalid packet kind %q", k), "use a valid PacketKind")
}

func parsePacketTimestampUTC(ts string) (time.Time, error) {
	if !strings.HasSuffix(ts, "Z") {
		return time.Time{}, newValidationError(ErrPacket, "created_at_utc", "must end with 'Z' (canonical UTC RFC3339Nano)", "use RFC3339Nano UTC")
	}
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil || parsed.UTC().Format(time.RFC3339Nano) != ts {
		return time.Time{}, newValidationError(ErrPacket, "created_at_utc", "invalid or non-canonical UTC RFC3339Nano timestamp", "use RFC3339Nano UTC")
	}
	return parsed.UTC(), nil
}

func packetBodyBytes(pkt SignedPacket) ([]byte, error) {
	return json.Marshal(packetCanonicalBody{
		Version:        pkt.Version,
		StreamID:       pkt.StreamID,
		Kind:           pkt.Kind,
		Seq:            pkt.Seq,
		TotalPackets:   pkt.TotalPackets,
		PrevPacketHash: pkt.PrevPacketHash,
		PayloadSHA256:  pkt.PayloadSHA256,
		PayloadLen:     len(pkt.PayloadBytes),
		AuthorID:       pkt.AuthorID,
		CreatedAtUTC:   pkt.CreatedAtUTC,
	})
}

func packetSigningBytes(pkt SignedPacket) ([]byte, error) {
	body, err := packetBodyBytes(pkt)
	if err != nil {
		return nil, newValidationError(ErrPacket, "packet", err.Error(), "ensure packet fields are JSON-serializable")
	}
	out := make([]byte, 0, len(PacketSignatureDomain)+len(body))
	out = append(out, PacketSignatureDomain...)
	out = append(out, body...)
	return out, nil
}

// TryPacketHash computes the canonical domain-separated SHA-256 packet hash
// over packet metadata, PayloadSHA256, PayloadLen, and Signature, returning an
// error instead of panicking on invalid UTF-8 or oversized payloads.
func (p SignedPacket) TryPacketHash() (string, error) {
	if !utf8.ValidString(p.StreamID) ||
		!utf8.ValidString(string(p.Kind)) ||
		!utf8.ValidString(p.PrevPacketHash) ||
		!utf8.ValidString(p.PayloadSHA256) ||
		!utf8.ValidString(p.AuthorID) ||
		!utf8.ValidString(p.CreatedAtUTC) {
		return "", newValidationError(
			ErrPacket,
			"packet",
			"packet metadata contains invalid UTF-8",
			"ensure all string fields contain valid UTF-8",
		)
	}
	if len(p.PayloadBytes) > MaxPacketPayloadBytes {
		return "", newBoundValidationError(
			ErrPacket,
			"payload_bytes",
			int64(len(p.PayloadBytes)),
			MaxPacketPayloadBytes,
			"exceeds max packet payload bytes",
			fmt.Sprintf("keep payload_bytes <= %d bytes", MaxPacketPayloadBytes),
		)
	}
	body, err := packetBodyBytes(p)
	if err != nil {
		return "", newValidationError(ErrPacket, "packet", err.Error(), "ensure packet metadata is JSON-serializable")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(packetHashDomain))
	_, _ = h.Write(body)
	// Raw JSON from json.Marshal never contains 0x00 (control chars are escaped),
	// so 0x00 cleanly separates body from raw signature bytes.
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(p.Signature)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// PacketHash returns the canonical domain-separated SHA-256 packet hash.
// It panics if TryPacketHash fails; prefer TryPacketHash for untrusted inputs.
func (p SignedPacket) PacketHash() string {
	digest, err := p.TryPacketHash()
	if err != nil {
		panic(fmt.Sprintf("nex: cannot compute packet hash: %v", err))
	}
	return digest
}

// PacketGenesisHash derives the domain-separated genesis prev_packet_hash
// anchoring Seq=0 of a packet stream to (streamID, kind, authorID).
func PacketGenesisHash(streamID string, kind PacketKind, authorID string) (string, error) {
	if err := validateAccordIDField(
		ErrPacket,
		"stream_id",
		streamID,
		"provide a valid stream_id (1..128 bytes, no whitespace or control characters)",
	); err != nil {
		return "", err
	}
	if err := validatePacketKindField(ErrPacketKind, kind); err != nil {
		return "", err
	}
	if err := validateAccordIDField(
		ErrPacket,
		"author_id",
		authorID,
		"provide a valid author_id (1..128 bytes, no whitespace or control characters)",
	); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(struct {
		StreamID string     `json:"stream_id"`
		Kind     PacketKind `json:"kind"`
		AuthorID string     `json:"author_id"`
	}{
		StreamID: streamID,
		Kind:     kind,
		AuthorID: authorID,
	})
	if err != nil {
		return "", newValidationError(ErrPacket, "packet_genesis", err.Error(), "ensure genesis fields are JSON-serializable")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(PacketGenesisDomain))
	_, _ = h.Write(encoded)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func validatePacketSeqBounds(seq, total uint64) error {
	res, err := streamcore.TryValidatePacketSeqBounds(seq, total)
	return mapStreamCoreErr(res, err, ErrPacketSeq)
}

func boundUint64Error(sentinel error, field string, actual, limit uint64, reason, hint string) error {
	var act64, lim64 int64
	if actual <= math.MaxInt64 {
		act64 = int64(actual)
	}
	if limit <= math.MaxInt64 {
		lim64 = int64(limit)
	}
	return newBoundValidationError(sentinel, field, act64, lim64, reason, hint)
}

func checkPacketMetaCore(checkPub, pubValid, authorMatches bool, pkt SignedPacket, checkSigLen bool) error {
	sidSt, sidLen := streamIDStatus(pkt.StreamID)
	kindStr, kindTooLong := streamClipUTF8(string(pkt.Kind), 64)
	payloadSHAValid := protocolHash(pkt.PayloadSHA256)
	payloadSHAMatch := false
	if len(pkt.PayloadBytes) <= MaxPacketPayloadBytes && payloadSHAValid {
		sum := sha256.Sum256(pkt.PayloadBytes)
		payloadSHAMatch = subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(pkt.PayloadSHA256)) == 1
	}
	_, tsErr := parsePacketTimestampUTC(pkt.CreatedAtUTC)
	res, err := streamcore.TryValidatePacketMeta(streamcore.PacketMetaReq{
		CheckPub:        checkPub,
		PubValid:        pubValid,
		AuthorIdMatches: authorMatches,
		Version:         int64(pkt.Version),
		StreamIdStatus:  sidSt,
		StreamIdLen:     sidLen,
		Kind:            kindStr,
		KindTooLong:     kindTooLong,
		Seq:             pkt.Seq,
		TotalPackets:    pkt.TotalPackets,
		PrevHashEmpty:   pkt.PrevPacketHash == "",
		PrevHashValid:   protocolHash(pkt.PrevPacketHash),
		PayloadLen:      int64(len(pkt.PayloadBytes)),
		PayloadShaValid: payloadSHAValid,
		PayloadShaMatch: payloadSHAMatch,
		TsValid:         tsErr == nil,
		CheckSigLen:     checkSigLen,
		SigLen:          int64(len(pkt.Signature)),
	})
	return mapStreamCoreErr(res, err, ErrPacket)
}

// SignPacket validates, normalizes defaults (Version, AuthorID, PayloadSHA256,
// CreatedAtUTC when empty), and Ed25519-signs pkt over its canonical metadata
// body (binding PayloadLen instead of raw base64 PayloadBytes) under
// PacketSignatureDomain ("nexum/packet/v1\x00").
func SignPacket(author Identity, pkt SignedPacket) (SignedPacket, error) {
	pub, err := author.Public()
	if err != nil || pub.Validate() != nil || len(author.Signing) != ed25519.PrivateKeySize {
		return SignedPacket{}, newValidationError(ErrPacketSignature, "author", "invalid signing identity", "provide a valid Ed25519 Identity")
	}
	out := cloneSignedPacket(pkt)
	out.Signature = nil
	if out.Version == 0 {
		out.Version = PacketVersionV1
	}
	if out.AuthorID == "" {
		out.AuthorID = pub.ID()
	} else if out.AuthorID != pub.ID() {
		return SignedPacket{}, newValidationError(ErrPacketSignature, "author_id", "author_id does not match signing identity ID", "match Public.ID()")
	}
	if len(out.PayloadBytes) <= MaxPacketPayloadBytes && out.PayloadSHA256 == "" {
		sum := sha256.Sum256(out.PayloadBytes)
		out.PayloadSHA256 = hex.EncodeToString(sum[:])
	}
	if out.CreatedAtUTC == "" {
		out.CreatedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if err := checkPacketMetaCore(false, true, true, out, false); err != nil {
		return SignedPacket{}, err
	}
	msg, err := packetSigningBytes(out)
	if err != nil {
		return SignedPacket{}, err
	}
	out.Signature = ed25519.Sign(author.Signing, msg)
	return out, nil
}

// VerifyPacket performs fail-closed offline verification of pkt against pub,
// checking structural invariants, TotalPackets/PrevPacketHash rules,
// PayloadSHA256 == sha256(PayloadBytes), canonical UTC RFC3339Nano CreatedAtUTC,
// AuthorID == pub.ID(), and the Ed25519 signature under PacketSignatureDomain.
func VerifyPacket(pub Public, pkt SignedPacket) error {
	pubOK := pub.Validate() == nil
	if err := checkPacketMetaCore(true, pubOK, pubOK && pkt.AuthorID == pub.ID(), pkt, true); err != nil {
		return err
	}
	msg, err := packetSigningBytes(pkt)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub.Signing, msg, pkt.Signature) {
		return newValidationError(ErrPacketSignature, "signature", "Ed25519 signature verification failed", "check packet and key")
	}
	return nil
}
