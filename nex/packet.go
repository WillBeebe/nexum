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
	switch k {
	case PacketKindWork,
		PacketKindReview,
		PacketKindAudit,
		PacketKindArtifact,
		PacketKindBundle,
		PacketKindREPLLog,
		PacketKindTranscript,
		PacketKindRelease,
		PacketKindAudio:
		return true
	default:
		return false
	}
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
	return newValidationError(
		sentinel,
		"kind",
		fmt.Sprintf("invalid packet kind %q", k),
		"use one of: work, review, audit, artifact, bundle, repl_log, transcript, release, audio",
	)
}

func validatePacketSummaryField(sentinel error, summary string) error {
	if !validUTF8NoControl(summary) {
		return newValidationError(
			sentinel,
			"summary",
			"must be valid UTF-8 without NUL or control characters",
			"remove invalid UTF-8, NUL, or control characters from summary",
		)
	}
	if len(summary) > MaxPacketSummaryBytes {
		return newBoundValidationError(
			sentinel,
			"summary",
			int64(len(summary)),
			MaxPacketSummaryBytes,
			"exceeds max summary byte length",
			fmt.Sprintf("keep summary <= %d bytes", MaxPacketSummaryBytes),
		)
	}
	return nil
}

func parsePacketTimestampUTC(ts string) (time.Time, error) {
	if !strings.HasSuffix(ts, "Z") {
		return time.Time{}, newValidationError(
			ErrPacket,
			"created_at_utc",
			"must end with 'Z' (canonical UTC RFC3339Nano)",
			"format timestamp via time.Now().UTC().Format(time.RFC3339Nano)",
		)
	}
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, newValidationError(
			ErrPacket,
			"created_at_utc",
			"invalid RFC3339Nano timestamp",
			"format timestamp via time.Now().UTC().Format(time.RFC3339Nano)",
		)
	}
	// Reject non-canonical zero-padding or alternative formatting tricks.
	if parsed.UTC().Format(time.RFC3339Nano) != ts {
		return time.Time{}, newValidationError(
			ErrPacket,
			"created_at_utc",
			"must use canonical UTC RFC3339Nano encoding",
			"format timestamp via time.Now().UTC().Format(time.RFC3339Nano)",
		)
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
	if total > MaxPacketStreamPackets {
		return newBoundValidationError(
			ErrPacketSeq,
			"total_packets",
			int64(total),
			MaxPacketStreamPackets,
			"exceeds max packet stream length",
			fmt.Sprintf("keep total_packets <= %d", MaxPacketStreamPackets),
		)
	}
	if total == 0 {
		if seq >= MaxPacketStreamPackets {
			return boundUint64Error(
				ErrPacketSeq,
				"seq",
				seq,
				MaxPacketStreamPackets-1,
				fmt.Sprintf("seq %d exceeds max packet index %d", seq, MaxPacketStreamPackets-1),
				fmt.Sprintf("keep 0 <= seq < %d", MaxPacketStreamPackets),
			)
		}
		return nil
	}
	if seq >= total {
		return boundUint64Error(
			ErrPacketSeq,
			"seq",
			seq,
			total,
			fmt.Sprintf("seq %d must be < total_packets (%d)", seq, total),
			"use 0-indexed seq strictly less than total_packets",
		)
	}
	return nil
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

func validatePacketMetadataAndPayload(pkt SignedPacket) error {
	if pkt.Version != PacketVersionV1 {
		return newBoundValidationError(
			ErrPacket,
			"version",
			int64(pkt.Version),
			PacketVersionV1,
			fmt.Sprintf("unsupported packet version %d (must be %d)", pkt.Version, PacketVersionV1),
			fmt.Sprintf("set version to PacketVersionV1 (%d)", PacketVersionV1),
		)
	}
	if err := validateAccordIDField(
		ErrPacket,
		"stream_id",
		pkt.StreamID,
		"provide a valid stream_id (1..128 bytes, no whitespace or control characters)",
	); err != nil {
		return err
	}
	if err := validatePacketKindField(ErrPacketKind, pkt.Kind); err != nil {
		return err
	}
	if err := validatePacketSeqBounds(pkt.Seq, pkt.TotalPackets); err != nil {
		return err
	}
	if pkt.TotalPackets == 0 {
		if err := validateProtocolHashField(
			ErrPacketPrevHash,
			"prev_packet_hash",
			pkt.PrevPacketHash,
			"live packets (total_packets == 0) require a 64-char hex prev_packet_hash",
		); err != nil {
			return err
		}
	} else if pkt.PrevPacketHash != "" {
		if err := validateProtocolHashField(
			ErrPacketPrevHash,
			"prev_packet_hash",
			pkt.PrevPacketHash,
			"leave prev_packet_hash empty or set to a 64-char lowercase hex SHA-256 digest",
		); err != nil {
			return err
		}
	}
	if len(pkt.PayloadBytes) > MaxPacketPayloadBytes {
		return newBoundValidationError(
			ErrPacket,
			"payload_bytes",
			int64(len(pkt.PayloadBytes)),
			MaxPacketPayloadBytes,
			"exceeds max packet payload bytes",
			fmt.Sprintf("keep payload_bytes <= %d bytes", MaxPacketPayloadBytes),
		)
	}
	if err := validateProtocolHashField(
		ErrPacketPayloadDigest,
		"payload_sha256",
		pkt.PayloadSHA256,
		"set payload_sha256 to lowercase hex SHA-256 of payload_bytes",
	); err != nil {
		return err
	}
	sum := sha256.Sum256(pkt.PayloadBytes)
	wantSHA := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(wantSHA), []byte(pkt.PayloadSHA256)) != 1 {
		return newValidationError(
			ErrPacketPayloadDigest,
			"payload_sha256",
			"payload_sha256 does not match sha256(payload_bytes)",
			"recompute payload_sha256 from payload_bytes",
		)
	}
	if _, err := parsePacketTimestampUTC(pkt.CreatedAtUTC); err != nil {
		return err
	}
	return nil
}

// SignPacket validates, normalizes defaults (Version, AuthorID, PayloadSHA256,
// CreatedAtUTC when empty), and Ed25519-signs pkt over its canonical metadata
// body (binding PayloadLen instead of raw base64 PayloadBytes) under
// PacketSignatureDomain ("nexum/packet/v1\x00").
func SignPacket(author Identity, pkt SignedPacket) (SignedPacket, error) {
	pub, err := author.Public()
	if err != nil || pub.Validate() != nil || len(author.Signing) != ed25519.PrivateKeySize {
		reason := "invalid signing identity"
		if err != nil {
			reason = err.Error()
		}
		return SignedPacket{}, newValidationError(
			ErrPacketSignature,
			"author",
			reason,
			"provide a valid Ed25519 signing Identity",
		)
	}

	out := cloneSignedPacket(pkt)
	out.Signature = nil
	if out.Version == 0 {
		out.Version = PacketVersionV1
	}
	if out.AuthorID == "" {
		out.AuthorID = pub.ID()
	} else if out.AuthorID != pub.ID() {
		return SignedPacket{}, newValidationError(
			ErrPacketSignature,
			"author_id",
			"author_id does not match signing identity ID",
			"leave author_id empty or set it to signer's Public.ID()",
		)
	}
	if len(out.PayloadBytes) <= MaxPacketPayloadBytes {
		sum := sha256.Sum256(out.PayloadBytes)
		wantSHA := hex.EncodeToString(sum[:])
		if out.PayloadSHA256 == "" {
			out.PayloadSHA256 = wantSHA
		}
	}
	if out.CreatedAtUTC == "" {
		out.CreatedAtUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}

	if err := validatePacketMetadataAndPayload(out); err != nil {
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
	if err := pub.Validate(); err != nil {
		return newValidationError(
			ErrPacketSignature,
			"public_key",
			err.Error(),
			"provide a valid Ed25519 Public key",
		)
	}
	if pkt.AuthorID != pub.ID() {
		return newValidationError(
			ErrPacketSignature,
			"author_id",
			"author_id does not match signer public key ID",
			"verify with the Public key matching pkt.AuthorID",
		)
	}
	if err := validatePacketMetadataAndPayload(pkt); err != nil {
		return err
	}
	if len(pkt.Signature) != ed25519.SignatureSize {
		return newBoundValidationError(
			ErrPacketSignature,
			"signature",
			int64(len(pkt.Signature)),
			ed25519.SignatureSize,
			"invalid Ed25519 signature byte length",
			"provide a 64-byte Ed25519 signature",
		)
	}
	msg, err := packetSigningBytes(pkt)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub.Signing, msg, pkt.Signature) {
		return newValidationError(
			ErrPacketSignature,
			"signature",
			"Ed25519 signature verification failed",
			"ensure packet body and signer public key match signature",
		)
	}
	return nil
}
