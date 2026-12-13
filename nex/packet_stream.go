package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"time"
)

const packetSlotSliceThreshold = 4096

// PacketSeqRange represents an inclusive range [Start, End] of 0-indexed
// packet sequence numbers.
type PacketSeqRange struct {
	Start uint64 `json:"start"`
	End   uint64 `json:"end"`
}

// PacketManifest is an Ed25519-signed stream header pinning StreamID, Kind,
// TotalPackets, TotalBytes, ChunkSize, MerkleRoot, Summary, and AuthorID.
type PacketManifest struct {
	StreamID     string     `json:"stream_id"`
	Kind         PacketKind `json:"kind"`
	TotalPackets uint64     `json:"total_packets"`
	TotalBytes   uint64     `json:"total_bytes"`
	ChunkSize    int        `json:"chunk_size"`
	MerkleRoot   string     `json:"merkle_root"`
	Summary      string     `json:"summary,omitempty"`
	AuthorID     string     `json:"author_id"`
	Signature    []byte     `json:"signature"`
}

type packetManifestSignPayload struct {
	StreamID     string     `json:"stream_id"`
	Kind         PacketKind `json:"kind"`
	TotalPackets uint64     `json:"total_packets"`
	TotalBytes   uint64     `json:"total_bytes"`
	ChunkSize    int        `json:"chunk_size"`
	MerkleRoot   string     `json:"merkle_root"`
	Summary      string     `json:"summary"`
	AuthorID     string     `json:"author_id"`
}

func clonePacketManifest(m PacketManifest) PacketManifest {
	out := m
	out.Signature = slices.Clone(m.Signature)
	return out
}

func validatePacketManifestShape(m PacketManifest) error {
	if err := validateAccordIDField(
		ErrPacketManifest,
		"stream_id",
		m.StreamID,
		"provide a valid stream_id (1..128 bytes, no whitespace or control characters)",
	); err != nil {
		return err
	}
	if err := validatePacketKindField(ErrPacketKind, m.Kind); err != nil {
		return err
	}
	if m.TotalPackets == 0 || m.TotalPackets > MaxPacketStreamPackets {
		var act64 int64
		if m.TotalPackets <= math.MaxInt64 {
			act64 = int64(m.TotalPackets)
		}
		return newBoundValidationError(
			ErrPacketManifest,
			"total_packets",
			act64,
			MaxPacketStreamPackets,
			fmt.Sprintf("total_packets %d must be in [1, %d]", m.TotalPackets, MaxPacketStreamPackets),
			fmt.Sprintf("set total_packets in [1, %d]", MaxPacketStreamPackets),
		)
	}
	if m.ChunkSize <= 0 || m.ChunkSize > MaxPacketPayloadBytes {
		return newBoundValidationError(
			ErrPacketManifest,
			"chunk_size",
			int64(m.ChunkSize),
			MaxPacketPayloadBytes,
			fmt.Sprintf("chunk_size %d must be in [1, %d]", m.ChunkSize, MaxPacketPayloadBytes),
			fmt.Sprintf("set chunk_size in [1, %d]", MaxPacketPayloadBytes),
		)
	}
	maxTotalBytes := m.TotalPackets * uint64(m.ChunkSize)
	if m.TotalBytes > maxTotalBytes {
		return boundUint64Error(
			ErrPacketManifest,
			"total_bytes",
			m.TotalBytes,
			maxTotalBytes,
			fmt.Sprintf("total_bytes %d exceeds total_packets*chunk_size (%d)", m.TotalBytes, maxTotalBytes),
			"ensure total_bytes <= total_packets * chunk_size",
		)
	}
	if err := validateProtocolHashField(
		ErrPacketManifest,
		"merkle_root",
		m.MerkleRoot,
		"set merkle_root to a 64-char lowercase hex SHA-256 Merkle root",
	); err != nil {
		return err
	}
	if err := validatePacketSummaryField(ErrPacketManifest, m.Summary); err != nil {
		return err
	}
	return nil
}

func packetManifestSigningBytes(m PacketManifest) ([]byte, error) {
	encoded, err := json.Marshal(packetManifestSignPayload{
		StreamID:     m.StreamID,
		Kind:         m.Kind,
		TotalPackets: m.TotalPackets,
		TotalBytes:   m.TotalBytes,
		ChunkSize:    m.ChunkSize,
		MerkleRoot:   m.MerkleRoot,
		Summary:      m.Summary,
		AuthorID:     m.AuthorID,
	})
	if err != nil {
		return nil, newValidationError(ErrPacketManifest, "manifest", err.Error(), "ensure manifest fields are JSON-serializable")
	}
	out := make([]byte, 0, len(PacketManifestSigDomain)+len(encoded))
	out = append(out, PacketManifestSigDomain...)
	out = append(out, encoded...)
	return out, nil
}

// SignPacketManifest validates manifest, binds AuthorID if empty, and
// Ed25519-signs it under PacketManifestSigDomain.
func SignPacketManifest(author Identity, manifest PacketManifest) (PacketManifest, error) {
	pub, err := author.Public()
	if err != nil || pub.Validate() != nil || len(author.Signing) != ed25519.PrivateKeySize {
		reason := "invalid signing identity"
		if err != nil {
			reason = err.Error()
		}
		return PacketManifest{}, newValidationError(
			ErrPacketManifest,
			"author",
			reason,
			"provide a valid Ed25519 signing Identity",
		)
	}
	out := clonePacketManifest(manifest)
	out.Signature = nil
	if out.AuthorID == "" {
		out.AuthorID = pub.ID()
	} else if out.AuthorID != pub.ID() {
		return PacketManifest{}, newValidationError(
			ErrPacketManifest,
			"author_id",
			"author_id does not match signing identity ID",
			"leave author_id empty or set it to signer's Public.ID()",
		)
	}
	if err := validatePacketManifestShape(out); err != nil {
		return PacketManifest{}, err
	}
	msg, err := packetManifestSigningBytes(out)
	if err != nil {
		return PacketManifest{}, err
	}
	out.Signature = ed25519.Sign(author.Signing, msg)
	return out, nil
}

// VerifyPacketManifest verifies manifest invariants and its Ed25519 signature
// against pub under PacketManifestSigDomain.
func VerifyPacketManifest(pub Public, manifest PacketManifest) error {
	if err := pub.Validate(); err != nil {
		return newValidationError(
			ErrPacketManifest,
			"public_key",
			err.Error(),
			"provide a valid Ed25519 Public key",
		)
	}
	if manifest.AuthorID != pub.ID() {
		return newValidationError(
			ErrPacketManifest,
			"author_id",
			"author_id does not match signer public key ID",
			"verify with the Public key matching manifest.AuthorID",
		)
	}
	if err := validatePacketManifestShape(manifest); err != nil {
		return err
	}
	if len(manifest.Signature) != ed25519.SignatureSize {
		return newBoundValidationError(
			ErrPacketManifest,
			"signature",
			int64(len(manifest.Signature)),
			ed25519.SignatureSize,
			"invalid Ed25519 signature byte length",
			"provide a 64-byte Ed25519 signature",
		)
	}
	msg, err := packetManifestSigningBytes(manifest)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub.Signing, msg, manifest.Signature) {
		return newValidationError(
			ErrPacketManifest,
			"signature",
			"Ed25519 manifest signature verification failed",
			"ensure manifest fields and signer public key match signature",
		)
	}
	return nil
}

// Sign validates and signs m in place using author.
func (m *PacketManifest) Sign(author Identity) error {
	if m == nil {
		return newValidationError(ErrPacketManifest, "manifest", "manifest pointer must not be nil", "pass a non-nil *PacketManifest")
	}
	signed, err := SignPacketManifest(author, *m)
	if err != nil {
		return err
	}
	*m = signed
	return nil
}

// Verify validates m and checks its Ed25519 signature against pub.
func (m PacketManifest) Verify(pub Public) error {
	return VerifyPacketManifest(pub, m)
}

// PacketStreamSeal commits the final packet chain tip, Merkle root, total
// packet/byte counts, summary, SealedRootDigest, and Ed25519 author signature.
type PacketStreamSeal struct {
	StreamID         string     `json:"stream_id"`
	Kind             PacketKind `json:"kind"`
	TotalPackets     uint64     `json:"total_packets"`
	TotalBytes       uint64     `json:"total_bytes"`
	FinalPacketHash  string     `json:"final_packet_hash"`
	MerkleRoot       string     `json:"merkle_root"`
	Summary          string     `json:"summary,omitempty"`
	SealedRootDigest string     `json:"sealed_root_digest"`
	AuthorID         string     `json:"author_id"`
	Signature        []byte     `json:"signature"`
}

type packetSealRootPayload struct {
	StreamID        string     `json:"stream_id"`
	Kind            PacketKind `json:"kind"`
	TotalPackets    uint64     `json:"total_packets"`
	TotalBytes      uint64     `json:"total_bytes"`
	FinalPacketHash string     `json:"final_packet_hash"`
	MerkleRoot      string     `json:"merkle_root"`
	Summary         string     `json:"summary"`
	AuthorID        string     `json:"author_id"`
}

type packetSealSigPayload struct {
	SealedRootDigest string     `json:"sealed_root_digest"`
	StreamID         string     `json:"stream_id"`
	Kind             PacketKind `json:"kind"`
	TotalPackets     uint64     `json:"total_packets"`
	TotalBytes       uint64     `json:"total_bytes"`
	FinalPacketHash  string     `json:"final_packet_hash"`
	MerkleRoot       string     `json:"merkle_root"`
	Summary          string     `json:"summary"`
	AuthorID         string     `json:"author_id"`
}

func clonePacketStreamSeal(s PacketStreamSeal) PacketStreamSeal {
	out := s
	out.Signature = slices.Clone(s.Signature)
	return out
}

func validatePacketStreamSealFields(s PacketStreamSeal) error {
	if err := validateAccordIDField(
		ErrPacketSeal,
		"stream_id",
		s.StreamID,
		"provide a valid stream_id (1..128 bytes, no whitespace or control characters)",
	); err != nil {
		return err
	}
	if err := validatePacketKindField(ErrPacketKind, s.Kind); err != nil {
		return err
	}
	if s.TotalPackets == 0 || s.TotalPackets > MaxPacketStreamPackets {
		var act64 int64
		if s.TotalPackets <= math.MaxInt64 {
			act64 = int64(s.TotalPackets)
		}
		return newBoundValidationError(
			ErrPacketSeal,
			"total_packets",
			act64,
			MaxPacketStreamPackets,
			fmt.Sprintf("total_packets %d must be in [1, %d]", s.TotalPackets, MaxPacketStreamPackets),
			fmt.Sprintf("set total_packets in [1, %d]", MaxPacketStreamPackets),
		)
	}
	maxTotalBytes := s.TotalPackets * uint64(MaxPacketPayloadBytes)
	if s.TotalBytes > maxTotalBytes {
		return boundUint64Error(
			ErrPacketSeal,
			"total_bytes",
			s.TotalBytes,
			maxTotalBytes,
			fmt.Sprintf("total_bytes %d exceeds max possible stream bytes (%d)", s.TotalBytes, maxTotalBytes),
			"ensure total_bytes <= total_packets * MaxPacketPayloadBytes",
		)
	}
	if err := validateProtocolHashField(
		ErrPacketSeal,
		"final_packet_hash",
		s.FinalPacketHash,
		"set final_packet_hash to the final packet's 64-char hex PacketHash()",
	); err != nil {
		return err
	}
	if err := validateProtocolHashField(
		ErrPacketSeal,
		"merkle_root",
		s.MerkleRoot,
		"set merkle_root to the 64-char hex Merkle root of all packets",
	); err != nil {
		return err
	}
	if err := validatePacketSummaryField(ErrPacketSeal, s.Summary); err != nil {
		return err
	}
	if err := validateAccordIDField(
		ErrPacketSeal,
		"author_id",
		s.AuthorID,
		"provide a valid author_id (1..128 bytes, no whitespace or control characters)",
	); err != nil {
		return err
	}
	return nil
}

// ComputePacketSealRoot derives the domain-separated SHA-256 SealedRootDigest
// under PacketSealRootDomain over seal's stream metadata, chain tip, Merkle root,
// summary, and author ID.
func ComputePacketSealRoot(seal PacketStreamSeal) (string, error) {
	if err := validatePacketStreamSealFields(seal); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(packetSealRootPayload{
		StreamID:        seal.StreamID,
		Kind:            seal.Kind,
		TotalPackets:    seal.TotalPackets,
		TotalBytes:      seal.TotalBytes,
		FinalPacketHash: seal.FinalPacketHash,
		MerkleRoot:      seal.MerkleRoot,
		Summary:         seal.Summary,
		AuthorID:        seal.AuthorID,
	})
	if err != nil {
		return "", newValidationError(ErrPacketSeal, "seal", err.Error(), "ensure seal fields are JSON-serializable")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(PacketSealRootDomain))
	_, _ = h.Write(encoded)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func packetSealSigningBytes(seal PacketStreamSeal) ([]byte, error) {
	encoded, err := json.Marshal(packetSealSigPayload{
		SealedRootDigest: seal.SealedRootDigest,
		StreamID:         seal.StreamID,
		Kind:             seal.Kind,
		TotalPackets:     seal.TotalPackets,
		TotalBytes:       seal.TotalBytes,
		FinalPacketHash:  seal.FinalPacketHash,
		MerkleRoot:       seal.MerkleRoot,
		Summary:          seal.Summary,
		AuthorID:         seal.AuthorID,
	})
	if err != nil {
		return nil, newValidationError(ErrPacketSeal, "seal", err.Error(), "ensure seal fields are JSON-serializable")
	}
	out := make([]byte, 0, len(PacketSealSigDomain)+len(encoded))
	out = append(out, PacketSealSigDomain...)
	out = append(out, encoded...)
	return out, nil
}

// SignPacketStreamSeal validates seal, computes/verifies SealedRootDigest under
// PacketSealRootDomain, and Ed25519-signs it under PacketSealSigDomain.
func SignPacketStreamSeal(author Identity, seal PacketStreamSeal) (PacketStreamSeal, error) {
	pub, err := author.Public()
	if err != nil || pub.Validate() != nil || len(author.Signing) != ed25519.PrivateKeySize {
		reason := "invalid signing identity"
		if err != nil {
			reason = err.Error()
		}
		return PacketStreamSeal{}, newValidationError(
			ErrPacketSeal,
			"author",
			reason,
			"provide a valid Ed25519 signing Identity",
		)
	}
	out := clonePacketStreamSeal(seal)
	out.Signature = nil
	if out.AuthorID == "" {
		out.AuthorID = pub.ID()
	} else if out.AuthorID != pub.ID() {
		return PacketStreamSeal{}, newValidationError(
			ErrPacketSeal,
			"author_id",
			"author_id does not match signing identity ID",
			"leave author_id empty or set it to signer's Public.ID()",
		)
	}
	root, err := ComputePacketSealRoot(out)
	if err != nil {
		return PacketStreamSeal{}, err
	}
	if out.SealedRootDigest == "" {
		out.SealedRootDigest = root
	} else {
		if err := validateProtocolHashField(
			ErrPacketSeal,
			"sealed_root_digest",
			out.SealedRootDigest,
			"leave sealed_root_digest empty or match ComputePacketSealRoot",
		); err != nil {
			return PacketStreamSeal{}, err
		}
		if subtle.ConstantTimeCompare([]byte(root), []byte(out.SealedRootDigest)) != 1 {
			return PacketStreamSeal{}, newValidationError(
				ErrPacketSeal,
				"sealed_root_digest",
				"sealed_root_digest does not match ComputePacketSealRoot",
				"leave sealed_root_digest empty or recompute via ComputePacketSealRoot",
			)
		}
	}
	msg, err := packetSealSigningBytes(out)
	if err != nil {
		return PacketStreamSeal{}, err
	}
	out.Signature = ed25519.Sign(author.Signing, msg)
	return out, nil
}

// VerifyPacketStreamSeal verifies seal invariants, SealedRootDigest under
// PacketSealRootDomain, and the Ed25519 signature against pub under PacketSealSigDomain.
func VerifyPacketStreamSeal(pub Public, seal PacketStreamSeal) error {
	if err := pub.Validate(); err != nil {
		return newValidationError(
			ErrPacketSeal,
			"public_key",
			err.Error(),
			"provide a valid Ed25519 Public key",
		)
	}
	if seal.AuthorID != pub.ID() {
		return newValidationError(
			ErrPacketSeal,
			"author_id",
			"author_id does not match signer public key ID",
			"verify with the Public key matching seal.AuthorID",
		)
	}
	expectedRoot, err := ComputePacketSealRoot(seal)
	if err != nil {
		return err
	}
	if err := validateProtocolHashField(
		ErrPacketSeal,
		"sealed_root_digest",
		seal.SealedRootDigest,
		"provide a valid 64-char lowercase hex sealed_root_digest",
	); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(expectedRoot), []byte(seal.SealedRootDigest)) != 1 {
		return newValidationError(
			ErrPacketSeal,
			"sealed_root_digest",
			"sealed_root_digest does not match computed seal root",
			"ensure seal fields and sealed_root_digest are untampered",
		)
	}
	if len(seal.Signature) != ed25519.SignatureSize {
		return newBoundValidationError(
			ErrPacketSeal,
			"signature",
			int64(len(seal.Signature)),
			ed25519.SignatureSize,
			"invalid Ed25519 signature byte length",
			"provide a 64-byte Ed25519 signature",
		)
	}
	msg, err := packetSealSigningBytes(seal)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub.Signing, msg, seal.Signature) {
		return newValidationError(
			ErrPacketSeal,
			"signature",
			"Ed25519 seal signature verification failed",
			"ensure seal fields and signer public key match signature",
		)
	}
	return nil
}

// Sign validates and signs s in place using author.
func (s *PacketStreamSeal) Sign(author Identity) error {
	if s == nil {
		return newValidationError(ErrPacketSeal, "seal", "seal pointer must not be nil", "pass a non-nil *PacketStreamSeal")
	}
	signed, err := SignPacketStreamSeal(author, *s)
	if err != nil {
		return err
	}
	*s = signed
	return nil
}

// Verify validates s and checks its SealedRootDigest and Ed25519 signature against pub.
func (s PacketStreamSeal) Verify(pub Public) error {
	return VerifyPacketStreamSeal(pub, s)
}

func cloneIdentity(id Identity) Identity {
	return Identity{
		Signing:    slices.Clone(id.Signing),
		Encryption: slices.Clone(id.Encryption),
	}
}

// PacketStreamBuilder constructs signed, hash-chained SignedPacket streams
// and produces Merkle proofs, signed PacketManifest headers, and PacketStreamSeals.
// All methods on PacketStreamBuilder are safe for concurrent use.
type PacketStreamBuilder struct {
	mu                sync.Mutex
	author            Identity
	authorID          string
	streamID          string
	kind              PacketKind
	totalPackets      uint64
	chunkSize         int
	explicitChunkSize bool
	genesisHash       string
	packets           []SignedPacket
	leafHashes        []string
	totalBytes        uint64
	prevTime          time.Time
	sealed            bool
}

// NewPacketStreamBuilder creates a mutex-safe PacketStreamBuilder for either a
// bounded stream (totalPackets > 0) or a live hash-chained stream (totalPackets == 0).
// If chunkSize == 0, DefaultPacketPayloadBytes is used as the initial nominal chunk size.
func NewPacketStreamBuilder(author Identity, streamID string, kind PacketKind, totalPackets uint64, chunkSize int) (*PacketStreamBuilder, error) {
	pub, err := author.Public()
	if err != nil || pub.Validate() != nil || len(author.Signing) != ed25519.PrivateKeySize {
		reason := "invalid signing identity"
		if err != nil {
			reason = err.Error()
		}
		return nil, newValidationError(
			ErrPacketSignature,
			"author",
			reason,
			"provide a valid Ed25519 signing Identity",
		)
	}
	if err := validateAccordIDField(
		ErrPacketStream,
		"stream_id",
		streamID,
		"provide a valid stream_id (1..128 bytes, no whitespace or control characters)",
	); err != nil {
		return nil, err
	}
	if err := validatePacketKindField(ErrPacketKind, kind); err != nil {
		return nil, err
	}
	if totalPackets > MaxPacketStreamPackets {
		var act64 int64
		if totalPackets <= math.MaxInt64 {
			act64 = int64(totalPackets)
		}
		return nil, newBoundValidationError(
			ErrPacketSeq,
			"total_packets",
			act64,
			MaxPacketStreamPackets,
			fmt.Sprintf("total_packets %d exceeds max %d", totalPackets, MaxPacketStreamPackets),
			fmt.Sprintf("keep total_packets <= %d", MaxPacketStreamPackets),
		)
	}
	if chunkSize < 0 || chunkSize > MaxPacketPayloadBytes {
		return nil, newBoundValidationError(
			ErrPacketStream,
			"chunk_size",
			int64(chunkSize),
			MaxPacketPayloadBytes,
			fmt.Sprintf("chunk_size %d must be in [0, %d]", chunkSize, MaxPacketPayloadBytes),
			fmt.Sprintf("set chunk_size to 0 (default %d) or in [1, %d]", DefaultPacketPayloadBytes, MaxPacketPayloadBytes),
		)
	}
	explicitChunk := chunkSize > 0
	effectiveChunk := chunkSize
	if effectiveChunk == 0 {
		effectiveChunk = DefaultPacketPayloadBytes
	}
	authorID := pub.ID()
	genesis, err := PacketGenesisHash(streamID, kind, authorID)
	if err != nil {
		return nil, err
	}
	return &PacketStreamBuilder{
		author:            cloneIdentity(author),
		authorID:          authorID,
		streamID:          streamID,
		kind:              kind,
		totalPackets:      totalPackets,
		chunkSize:         effectiveChunk,
		explicitChunkSize: explicitChunk,
		genesisHash:       genesis,
	}, nil
}

// BuildPacketStream splits payload into signed, hash-chained chunks of size
// chunkSize (defaulting to DefaultPacketPayloadBytes when chunkSize == 0).
// Empty payloads emit a single 0-byte packet (Seq=0, TotalPackets=1).
func BuildPacketStream(author Identity, streamID string, kind PacketKind, payload []byte, chunkSize int, now time.Time) (*PacketStreamBuilder, error) {
	if chunkSize < 0 || chunkSize > MaxPacketPayloadBytes {
		return nil, newBoundValidationError(
			ErrPacketStream,
			"chunk_size",
			int64(chunkSize),
			MaxPacketPayloadBytes,
			fmt.Sprintf("chunk_size %d must be in [0, %d]", chunkSize, MaxPacketPayloadBytes),
			fmt.Sprintf("set chunk_size to 0 (default %d) or in [1, %d]", DefaultPacketPayloadBytes, MaxPacketPayloadBytes),
		)
	}
	if now.IsZero() {
		return nil, newValidationError(
			ErrPacket,
			"created_at_utc",
			"timestamp must not be zero",
			"provide a non-zero time.Time",
		)
	}
	effectiveChunk := chunkSize
	if effectiveChunk == 0 {
		effectiveChunk = DefaultPacketPayloadBytes
	}

	var totalPackets uint64
	if len(payload) == 0 {
		totalPackets = 1
	} else {
		totalPackets = uint64((len(payload)-1)/effectiveChunk) + 1
	}
	if totalPackets > MaxPacketStreamPackets {
		return nil, boundUint64Error(
			ErrPacketSeq,
			"total_packets",
			totalPackets,
			MaxPacketStreamPackets,
			fmt.Sprintf("chunking payload requires %d packets, exceeding max %d", totalPackets, MaxPacketStreamPackets),
			"increase chunk_size or reduce payload size",
		)
	}

	b, err := NewPacketStreamBuilder(author, streamID, kind, totalPackets, effectiveChunk)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		if _, err := b.AppendPacket(nil, now); err != nil {
			return nil, err
		}
		return b, nil
	}
	for off := 0; off < len(payload); off += effectiveChunk {
		end := off + effectiveChunk
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := b.AppendPacket(payload[off:end], now); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// AppendPacket signs and appends the next 0-indexed SignedPacket to b.
// Fails closed if b is sealed, payload exceeds bounds, timestamp regresses, or
// bounded TotalPackets would be exceeded.
func (b *PacketStreamBuilder) AppendPacket(payload []byte, now time.Time) (SignedPacket, error) {
	if b == nil {
		return SignedPacket{}, newValidationError(ErrPacketStream, "builder", "builder must not be nil", "construct via NewPacketStreamBuilder")
	}
	if now.IsZero() {
		return SignedPacket{}, newValidationError(ErrPacket, "created_at_utc", "timestamp must not be zero", "provide a non-zero time.Time")
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.sealed {
		return SignedPacket{}, newValidationError(ErrPacketSeal, "sealed", "packet stream already sealed", "create a new PacketStreamBuilder for additional packets")
	}
	if len(payload) > MaxPacketPayloadBytes {
		return SignedPacket{}, newBoundValidationError(
			ErrPacket,
			"payload_bytes",
			int64(len(payload)),
			MaxPacketPayloadBytes,
			"exceeds max packet payload bytes",
			fmt.Sprintf("keep payload <= %d bytes", MaxPacketPayloadBytes),
		)
	}
	if b.explicitChunkSize && len(payload) > b.chunkSize {
		return SignedPacket{}, newBoundValidationError(
			ErrPacketStream,
			"payload_bytes",
			int64(len(payload)),
			int64(b.chunkSize),
			fmt.Sprintf("payload length %d exceeds configured chunk_size %d", len(payload), b.chunkSize),
			fmt.Sprintf("keep packet payload <= %d bytes", b.chunkSize),
		)
	}
	seq := uint64(len(b.packets))
	if b.totalPackets > 0 && seq >= b.totalPackets {
		return SignedPacket{}, boundUint64Error(
			ErrPacketSeq,
			"seq",
			seq,
			b.totalPackets,
			fmt.Sprintf("cannot append packet seq %d beyond bounded total_packets %d", seq, b.totalPackets),
			"stream already reached total_packets",
		)
	}
	if seq >= MaxPacketStreamPackets {
		return SignedPacket{}, boundUint64Error(
			ErrPacketSeq,
			"seq",
			seq,
			MaxPacketStreamPackets,
			"packet stream reached MaxPacketStreamPackets limit",
			fmt.Sprintf("keep total packets <= %d", MaxPacketStreamPackets),
		)
	}

	tsUTC := now.UTC()
	if !b.prevTime.IsZero() && tsUTC.Before(b.prevTime) {
		return SignedPacket{}, newValidationError(
			ErrPacket,
			"created_at_utc",
			"packet timestamp must not precede previous packet timestamp",
			"pass non-decreasing UTC timestamps",
		)
	}

	prevHash := b.genesisHash
	if seq > 0 {
		prevHash = b.leafHashes[seq-1]
	}
	pkt, err := SignPacket(b.author, SignedPacket{
		Version:        PacketVersionV1,
		StreamID:       b.streamID,
		Kind:           b.kind,
		Seq:            seq,
		TotalPackets:   b.totalPackets,
		PrevPacketHash: prevHash,
		PayloadBytes:   payload,
		AuthorID:       b.authorID,
		CreatedAtUTC:   tsUTC.Format(time.RFC3339Nano),
	})
	if err != nil {
		return SignedPacket{}, err
	}
	pktHash, err := pkt.TryPacketHash()
	if err != nil {
		return SignedPacket{}, err
	}

	b.packets = append(b.packets, pkt)
	b.leafHashes = append(b.leafHashes, pktHash)
	b.totalBytes += uint64(len(payload))
	b.prevTime = tsUTC
	if !b.explicitChunkSize && len(payload) > b.chunkSize {
		b.chunkSize = len(payload)
	}
	return cloneSignedPacket(pkt), nil
}

func (b *PacketStreamBuilder) readyForMetadataLocked() error {
	if len(b.packets) == 0 {
		return newBoundValidationError(
			ErrPacketStream,
			"packets",
			0,
			1,
			"packet stream contains no packets",
			"append at least 1 packet before building manifest, proof, or seal",
		)
	}
	if b.totalPackets > 0 && uint64(len(b.packets)) != b.totalPackets {
		return boundUint64Error(
			ErrPacketStream,
			"packets",
			uint64(len(b.packets)),
			b.totalPackets,
			fmt.Sprintf("bounded packet stream is incomplete (%d of %d packets)", len(b.packets), b.totalPackets),
			"append all expected packets before generating manifest, proof, or seal",
		)
	}
	return nil
}

// Manifest computes the Merkle root and returns a signed PacketManifest.
func (b *PacketStreamBuilder) Manifest(summary string) (PacketManifest, error) {
	if b == nil {
		return PacketManifest{}, newValidationError(ErrPacketManifest, "builder", "builder must not be nil", "construct via NewPacketStreamBuilder")
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if err := b.readyForMetadataLocked(); err != nil {
		return PacketManifest{}, err
	}
	root, err := ComputePacketMerkleRoot(b.leafHashes)
	if err != nil {
		return PacketManifest{}, err
	}
	return SignPacketManifest(b.author, PacketManifest{
		StreamID:     b.streamID,
		Kind:         b.kind,
		TotalPackets: uint64(len(b.packets)),
		TotalBytes:   b.totalBytes,
		ChunkSize:    b.chunkSize,
		MerkleRoot:   root,
		Summary:      summary,
		AuthorID:     b.authorID,
	})
}

// ProofAt returns a PacketMerkleProof for the 0-indexed packet at index.
func (b *PacketStreamBuilder) ProofAt(index uint64) (PacketMerkleProof, error) {
	if b == nil {
		return PacketMerkleProof{}, newValidationError(ErrPacketMerkleProof, "builder", "builder must not be nil", "construct via NewPacketStreamBuilder")
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if err := b.readyForMetadataLocked(); err != nil {
		return PacketMerkleProof{}, err
	}
	return BuildPacketMerkleProof(b.leafHashes, index)
}

// Seal finalizes b and returns a signed PacketStreamSeal. Subsequent calls to
// AppendPacket or Seal fail closed with ErrPacketSeal.
func (b *PacketStreamBuilder) Seal(summary string) (PacketStreamSeal, error) {
	if b == nil {
		return PacketStreamSeal{}, newValidationError(ErrPacketSeal, "builder", "builder must not be nil", "construct via NewPacketStreamBuilder")
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.sealed {
		return PacketStreamSeal{}, newValidationError(ErrPacketSeal, "sealed", "packet stream already sealed", "seal may only be called once")
	}
	if err := b.readyForMetadataLocked(); err != nil {
		return PacketStreamSeal{}, err
	}
	root, err := ComputePacketMerkleRoot(b.leafHashes)
	if err != nil {
		return PacketStreamSeal{}, err
	}
	seal, err := SignPacketStreamSeal(b.author, PacketStreamSeal{
		StreamID:        b.streamID,
		Kind:            b.kind,
		TotalPackets:    uint64(len(b.packets)),
		TotalBytes:      b.totalBytes,
		FinalPacketHash: b.leafHashes[len(b.leafHashes)-1],
		MerkleRoot:      root,
		Summary:         summary,
		AuthorID:        b.authorID,
	})
	if err != nil {
		return PacketStreamSeal{}, err
	}
	b.sealed = true
	return clonePacketStreamSeal(seal), nil
}

// Packets returns deep-cloned copies of all packets appended so far.
func (b *PacketStreamBuilder) Packets() []SignedPacket {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.packets) == 0 {
		return nil
	}
	out := make([]SignedPacket, len(b.packets))
	for i, pkt := range b.packets {
		out[i] = cloneSignedPacket(pkt)
	}
	return out
}

// LeafHashes returns a detached copy of all packet leaf hashes recorded so far.
func (b *PacketStreamBuilder) LeafHashes() []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.leafHashes)
}

type verifiedPacketSlot struct {
	payload        []byte
	leafHash       string
	prevPacketHash string
	createdAt      time.Time
}

// PacketStreamVerifier performs fail-closed, mutex-safe verification (sequential
// or out-of-order via PacketMerkleProof), bitset missing-sequence tracking,
// seal verification, and ordered payload reassembly.
type PacketStreamVerifier struct {
	mu               sync.Mutex
	authorPub        Public
	authorID         string
	streamID         string
	kind             PacketKind
	totalPackets     uint64
	hasManifest      bool
	manifest         PacketManifest
	expectedRoot     string
	expectedBytes    uint64
	maxChunkSize     int
	genesisHash      string
	nextSeq          uint64
	expectedPrevHash string
	prevTime         time.Time
	bitset           []uint64
	slots            []verifiedPacketSlot
	sparseSlots      map[uint64]verifiedPacketSlot
	received         uint64
	totalBytes       uint64
	usedUnprovenNext bool
	sealed           bool
}

// NewPacketStreamVerifier constructs a verifier pinned to authorPub, streamID,
// kind, and totalPackets (0 for live hash-chained stream, 1..MaxPacketStreamPackets
// for bounded stream).
func NewPacketStreamVerifier(authorPub Public, streamID string, kind PacketKind, totalPackets uint64) (*PacketStreamVerifier, error) {
	if err := authorPub.Validate(); err != nil {
		return nil, newValidationError(
			ErrPacketSignature,
			"public_key",
			err.Error(),
			"provide a valid Ed25519 Public key",
		)
	}
	if err := validateAccordIDField(
		ErrPacketStream,
		"stream_id",
		streamID,
		"provide a valid stream_id (1..128 bytes, no whitespace or control characters)",
	); err != nil {
		return nil, err
	}
	if err := validatePacketKindField(ErrPacketKind, kind); err != nil {
		return nil, err
	}
	if totalPackets > MaxPacketStreamPackets {
		var act64 int64
		if totalPackets <= math.MaxInt64 {
			act64 = int64(totalPackets)
		}
		return nil, newBoundValidationError(
			ErrPacketSeq,
			"total_packets",
			act64,
			MaxPacketStreamPackets,
			fmt.Sprintf("total_packets %d exceeds max %d", totalPackets, MaxPacketStreamPackets),
			fmt.Sprintf("keep total_packets <= %d", MaxPacketStreamPackets),
		)
	}

	authorID := authorPub.ID()
	genesis, err := PacketGenesisHash(streamID, kind, authorID)
	if err != nil {
		return nil, err
	}

	v := &PacketStreamVerifier{
		authorPub:        clonePublic(authorPub),
		authorID:         authorID,
		streamID:         streamID,
		kind:             kind,
		totalPackets:     totalPackets,
		genesisHash:      genesis,
		expectedPrevHash: genesis,
	}
	if totalPackets > 0 && totalPackets <= packetSlotSliceThreshold {
		v.bitset = make([]uint64, (totalPackets+63)/64)
		v.slots = make([]verifiedPacketSlot, totalPackets)
	} else if totalPackets > packetSlotSliceThreshold {
		v.sparseSlots = make(map[uint64]verifiedPacketSlot)
	}
	return v, nil
}

// NewPacketStreamVerifierFromManifest verifies manifest against authorPub and
// returns a bounded PacketStreamVerifier pinned to manifest's TotalPackets,
// TotalBytes, ChunkSize, and MerkleRoot.
func NewPacketStreamVerifierFromManifest(authorPub Public, manifest PacketManifest) (*PacketStreamVerifier, error) {
	if err := VerifyPacketManifest(authorPub, manifest); err != nil {
		return nil, err
	}
	v, err := NewPacketStreamVerifier(authorPub, manifest.StreamID, manifest.Kind, manifest.TotalPackets)
	if err != nil {
		return nil, err
	}
	v.hasManifest = true
	v.manifest = clonePacketManifest(manifest)
	v.expectedRoot = manifest.MerkleRoot
	v.expectedBytes = manifest.TotalBytes
	v.maxChunkSize = manifest.ChunkSize
	return v, nil
}

func (v *PacketStreamVerifier) hasSeqLocked(seq uint64) bool {
	if v.totalPackets > 0 && seq >= v.totalPackets {
		return false
	}
	wIdx := seq / 64
	if wIdx >= uint64(len(v.bitset)) {
		return false
	}
	return (v.bitset[wIdx] & (uint64(1) << (seq % 64))) != 0
}

func (v *PacketStreamVerifier) setSeqLocked(seq uint64) {
	wIdx := int(seq / 64)
	if wIdx >= len(v.bitset) {
		grow := make([]uint64, wIdx+1)
		copy(grow, v.bitset)
		v.bitset = grow
	}
	v.bitset[wIdx] |= uint64(1) << (seq % 64)
}

func (v *PacketStreamVerifier) slotAtLocked(seq uint64) (verifiedPacketSlot, bool) {
	if !v.hasSeqLocked(seq) {
		return verifiedPacketSlot{}, false
	}
	if v.totalPackets == 0 || v.totalPackets <= packetSlotSliceThreshold {
		if seq >= uint64(len(v.slots)) {
			return verifiedPacketSlot{}, false
		}
		return v.slots[seq], true
	}
	slot, ok := v.sparseSlots[seq]
	return slot, ok
}

func (v *PacketStreamVerifier) putSlotLocked(seq uint64, slot verifiedPacketSlot) {
	v.setSeqLocked(seq)
	if v.totalPackets == 0 {
		for uint64(len(v.slots)) <= seq {
			v.slots = append(v.slots, verifiedPacketSlot{})
		}
		v.slots[seq] = slot
		return
	}
	if v.totalPackets <= packetSlotSliceThreshold {
		v.slots[seq] = slot
		return
	}
	v.sparseSlots[seq] = slot
}

func (v *PacketStreamVerifier) validateStreamBindingLocked(pkt SignedPacket) error {
	if pkt.StreamID != v.streamID {
		return newValidationError(
			ErrPacketStream,
			"stream_id",
			fmt.Sprintf("packet stream_id %q does not match verifier stream_id %q", pkt.StreamID, v.streamID),
			"deliver packets matching the verifier's stream_id",
		)
	}
	if pkt.Kind != v.kind {
		return newValidationError(
			ErrPacketKind,
			"kind",
			fmt.Sprintf("packet kind %q does not match verifier kind %q", pkt.Kind, v.kind),
			"deliver packets matching the verifier's kind",
		)
	}
	if pkt.AuthorID != v.authorID {
		return newValidationError(
			ErrPacketSignature,
			"author_id",
			"packet author_id does not match pinned verifier public key ID",
			"verify packets signed by the pinned stream author",
		)
	}
	if pkt.TotalPackets != v.totalPackets {
		return boundUint64Error(
			ErrPacketStream,
			"total_packets",
			pkt.TotalPackets,
			v.totalPackets,
			fmt.Sprintf("packet total_packets %d does not match verifier total_packets %d", pkt.TotalPackets, v.totalPackets),
			"deliver packets with consistent total_packets",
		)
	}
	if v.hasManifest && len(pkt.PayloadBytes) > v.maxChunkSize {
		return newBoundValidationError(
			ErrPacketStream,
			"payload_bytes",
			int64(len(pkt.PayloadBytes)),
			int64(v.maxChunkSize),
			fmt.Sprintf("packet payload length %d exceeds manifest chunk_size %d", len(pkt.PayloadBytes), v.maxChunkSize),
			fmt.Sprintf("keep packet payloads <= %d bytes", v.maxChunkSize),
		)
	}
	return nil
}

func (v *PacketStreamVerifier) checkNeighborLinksLocked(pkt SignedPacket, pktHash string) error {
	if pkt.PrevPacketHash != "" {
		if pkt.Seq == 0 {
			if subtle.ConstantTimeCompare([]byte(pkt.PrevPacketHash), []byte(v.genesisHash)) != 1 {
				return newValidationError(
					ErrPacketPrevHash,
					"prev_packet_hash",
					"seq 0 prev_packet_hash does not match stream genesis hash",
					"anchor seq 0 prev_packet_hash to PacketGenesisHash",
				)
			}
		} else if prevSlot, ok := v.slotAtLocked(pkt.Seq - 1); ok {
			if subtle.ConstantTimeCompare([]byte(pkt.PrevPacketHash), []byte(prevSlot.leafHash)) != 1 {
				return newValidationError(
					ErrPacketPrevHash,
					"prev_packet_hash",
					fmt.Sprintf("seq %d prev_packet_hash does not match seq %d hash", pkt.Seq, pkt.Seq-1),
					"ensure prev_packet_hash matches previous packet's PacketHash()",
				)
			}
		}
	}
	if v.totalPackets > 0 && pkt.Seq+1 < v.totalPackets {
		if nextSlot, ok := v.slotAtLocked(pkt.Seq + 1); ok && nextSlot.prevPacketHash != "" {
			if subtle.ConstantTimeCompare([]byte(nextSlot.prevPacketHash), []byte(pktHash)) != 1 {
				return newValidationError(
					ErrPacketPrevHash,
					"prev_packet_hash",
					fmt.Sprintf("seq %d prev_packet_hash does not match seq %d hash", pkt.Seq+1, pkt.Seq),
					"ensure next packet prev_packet_hash matches this packet's PacketHash()",
				)
			}
		}
	}
	return nil
}

func (v *PacketStreamVerifier) checkManifestByteBudgetLocked(payloadLen int, isFinalPacket bool) error {
	if !v.hasManifest {
		return nil
	}
	newTotal := v.totalBytes + uint64(payloadLen)
	if newTotal > v.expectedBytes {
		return boundUint64Error(
			ErrPacketStream,
			"total_bytes",
			newTotal,
			v.expectedBytes,
			fmt.Sprintf("cumulative payload bytes %d exceeds manifest total_bytes %d", newTotal, v.expectedBytes),
			"reject oversized or extra-byte packets",
		)
	}
	if isFinalPacket && newTotal != v.expectedBytes {
		return boundUint64Error(
			ErrPacketStream,
			"total_bytes",
			newTotal,
			v.expectedBytes,
			fmt.Sprintf("final cumulative payload bytes %d does not match manifest total_bytes %d", newTotal, v.expectedBytes),
			"ensure packet stream payload bytes sum to manifest.TotalBytes",
		)
	}
	return nil
}

func (v *PacketStreamVerifier) collectLeafHashesLocked(count uint64) ([]string, error) {
	leaves := make([]string, count)
	for i := uint64(0); i < count; i++ {
		slot, ok := v.slotAtLocked(i)
		if !ok {
			return nil, boundUint64Error(
				ErrPacketStream,
				"seq",
				i,
				count,
				fmt.Sprintf("missing packet seq %d", i),
				"verify all packets 0..total_packets-1",
			)
		}
		leaves[i] = slot.leafHash
	}
	return leaves, nil
}

func (v *PacketStreamVerifier) verifyExpectedRootWithLocked(seq uint64, pktHash, expectedRoot string) error {
	leaves := make([]string, v.totalPackets)
	for i := uint64(0); i < v.totalPackets; i++ {
		if i == seq {
			leaves[i] = pktHash
			continue
		}
		slot, ok := v.slotAtLocked(i)
		if !ok {
			return boundUint64Error(
				ErrPacketStream,
				"seq",
				i,
				v.totalPackets,
				fmt.Sprintf("missing packet seq %d", i),
				"verify all packets 0..total_packets-1",
			)
		}
		leaves[i] = slot.leafHash
	}
	gotRoot, err := ComputePacketMerkleRoot(leaves)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(gotRoot), []byte(expectedRoot)) != 1 {
		return newValidationError(
			ErrPacketMerkleProof,
			"merkle_root",
			"stream Merkle root does not match expected manifest root",
			"ensure all packets match the manifest MerkleRoot",
		)
	}
	return nil
}

func (v *PacketStreamVerifier) advanceSequentialCursorLocked() {
	for v.hasSeqLocked(v.nextSeq) {
		if slot, ok := v.slotAtLocked(v.nextSeq); ok {
			v.expectedPrevHash = slot.leafHash
			v.prevTime = slot.createdAt
		}
		v.nextSeq++
	}
}

// VerifyNext sequentially verifies the next expected packet (0, 1, 2, ...),
// rejecting sealed streams, duplicates/replays, gaps, broken PrevPacketHash
// chains, timestamp regressions, digest mismatches, and invalid signatures.
func (v *PacketStreamVerifier) VerifyNext(pkt SignedPacket) error {
	if v == nil {
		return newValidationError(ErrPacketStream, "verifier", "verifier must not be nil", "construct via NewPacketStreamVerifier")
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.sealed {
		return newValidationError(ErrPacketSeal, "sealed", "packet stream already sealed", "create a new verifier for a new stream")
	}
	if err := v.validateStreamBindingLocked(pkt); err != nil {
		return err
	}
	if v.hasSeqLocked(pkt.Seq) {
		return boundUint64Error(
			ErrPacketSeq,
			"seq",
			pkt.Seq,
			v.nextSeq,
			fmt.Sprintf("duplicate or replayed packet seq %d", pkt.Seq),
			"each sequence number may only be verified once",
		)
	}
	if pkt.Seq != v.nextSeq {
		return boundUint64Error(
			ErrPacketSeq,
			"seq",
			pkt.Seq,
			v.nextSeq,
			fmt.Sprintf("expected sequential packet seq %d, got %d", v.nextSeq, pkt.Seq),
			"deliver packets in 0-indexed sequential order or use VerifyPacketAt",
		)
	}
	if err := VerifyPacket(v.authorPub, pkt); err != nil {
		return err
	}
	if v.totalPackets == 0 {
		if subtle.ConstantTimeCompare([]byte(pkt.PrevPacketHash), []byte(v.expectedPrevHash)) != 1 {
			return newValidationError(
				ErrPacketPrevHash,
				"prev_packet_hash",
				"broken prev_packet_hash chain on live stream",
				"chain seq 0 from PacketGenesisHash and seq N from packet N-1's PacketHash()",
			)
		}
	}
	pktHash, err := pkt.TryPacketHash()
	if err != nil {
		return err
	}
	if err := v.checkNeighborLinksLocked(pkt, pktHash); err != nil {
		return err
	}
	ts, err := parsePacketTimestampUTC(pkt.CreatedAtUTC)
	if err != nil {
		return err
	}
	if !v.prevTime.IsZero() && ts.Before(v.prevTime) {
		return newValidationError(
			ErrPacket,
			"created_at_utc",
			"packet timestamp must not precede previous sequential packet timestamp",
			"deliver sequential packets with non-decreasing timestamps",
		)
	}
	isFinalBounded := v.totalPackets > 0 && v.received+1 == v.totalPackets
	if err := v.checkManifestByteBudgetLocked(len(pkt.PayloadBytes), isFinalBounded); err != nil {
		return err
	}
	if isFinalBounded && v.expectedRoot != "" {
		if err := v.verifyExpectedRootWithLocked(pkt.Seq, pktHash, v.expectedRoot); err != nil {
			return err
		}
	}

	v.putSlotLocked(pkt.Seq, verifiedPacketSlot{
		payload:        slices.Clone(pkt.PayloadBytes),
		leafHash:       pktHash,
		prevPacketHash: pkt.PrevPacketHash,
		createdAt:      ts,
	})
	v.received++
	v.totalBytes += uint64(len(pkt.PayloadBytes))
	v.usedUnprovenNext = true
	v.advanceSequentialCursorLocked()
	return nil
}

// VerifyPacketAt verifies an arbitrary-order packet against its PacketMerkleProof
// on a bounded verifier, rejecting duplicates/replays and mismatched Merkle roots fail-closed.
func (v *PacketStreamVerifier) VerifyPacketAt(pkt SignedPacket, proof PacketMerkleProof) error {
	if v == nil {
		return newValidationError(ErrPacketStream, "verifier", "verifier must not be nil", "construct via NewPacketStreamVerifier")
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.sealed {
		return newValidationError(ErrPacketSeal, "sealed", "packet stream already sealed", "create a new verifier for a new stream")
	}
	if v.totalPackets == 0 {
		return newValidationError(
			ErrPacketStream,
			"total_packets",
			"VerifyPacketAt requires a bounded verifier (total_packets > 0)",
			"use NewPacketStreamVerifierFromManifest or NewPacketStreamVerifier with totalPackets > 0",
		)
	}
	if err := v.validateStreamBindingLocked(pkt); err != nil {
		return err
	}
	if pkt.Seq >= v.totalPackets {
		return boundUint64Error(
			ErrPacketSeq,
			"seq",
			pkt.Seq,
			v.totalPackets,
			fmt.Sprintf("packet seq %d must be < total_packets (%d)", pkt.Seq, v.totalPackets),
			"deliver packets with 0 <= seq < total_packets",
		)
	}
	if v.hasSeqLocked(pkt.Seq) {
		return boundUint64Error(
			ErrPacketSeq,
			"seq",
			pkt.Seq,
			v.totalPackets,
			fmt.Sprintf("duplicate or replayed packet seq %d", pkt.Seq),
			"each sequence number may only be verified once",
		)
	}
	if err := VerifyPacket(v.authorPub, pkt); err != nil {
		return err
	}
	pktHash, err := pkt.TryPacketHash()
	if err != nil {
		return err
	}
	if proof.Index != pkt.Seq {
		return boundUint64Error(
			ErrPacketMerkleProof,
			"index",
			proof.Index,
			pkt.Seq,
			fmt.Sprintf("proof index %d does not match packet seq %d", proof.Index, pkt.Seq),
			"supply the Merkle proof for pkt.Seq",
		)
	}
	if proof.Total != v.totalPackets {
		return boundUint64Error(
			ErrPacketMerkleProof,
			"total",
			proof.Total,
			v.totalPackets,
			fmt.Sprintf("proof total %d does not match verifier total_packets %d", proof.Total, v.totalPackets),
			"supply a Merkle proof matching total_packets",
		)
	}
	if subtle.ConstantTimeCompare([]byte(proof.LeafHash), []byte(pktHash)) != 1 {
		return newValidationError(
			ErrPacketMerkleProof,
			"leaf_hash",
			"proof leaf_hash does not match pkt.PacketHash()",
			"supply the Merkle proof matching pkt.PacketHash()",
		)
	}
	if v.expectedRoot != "" && subtle.ConstantTimeCompare([]byte(proof.Root), []byte(v.expectedRoot)) != 1 {
		return newValidationError(
			ErrPacketMerkleProof,
			"root",
			"proof root does not match expected stream MerkleRoot",
			"supply a Merkle proof against the pinned stream MerkleRoot",
		)
	}
	if err := proof.Verify(); err != nil {
		return err
	}
	if err := v.checkNeighborLinksLocked(pkt, pktHash); err != nil {
		return err
	}
	ts, err := parsePacketTimestampUTC(pkt.CreatedAtUTC)
	if err != nil {
		return err
	}
	isFinal := v.received+1 == v.totalPackets
	if err := v.checkManifestByteBudgetLocked(len(pkt.PayloadBytes), isFinal); err != nil {
		return err
	}
	rootToCheck := v.expectedRoot
	if rootToCheck == "" {
		rootToCheck = proof.Root
	}
	if isFinal && v.usedUnprovenNext {
		if err := v.verifyExpectedRootWithLocked(pkt.Seq, pktHash, rootToCheck); err != nil {
			return err
		}
	}

	if v.expectedRoot == "" {
		v.expectedRoot = proof.Root
	}
	v.putSlotLocked(pkt.Seq, verifiedPacketSlot{
		payload:        slices.Clone(pkt.PayloadBytes),
		leafHash:       pktHash,
		prevPacketHash: pkt.PrevPacketHash,
		createdAt:      ts,
	})
	v.received++
	v.totalBytes += uint64(len(pkt.PayloadBytes))
	if pkt.Seq == v.nextSeq {
		v.advanceSequentialCursorLocked()
	}
	return nil
}

// HasSeq reports whether packet sequence seq has been verified.
func (v *PacketStreamVerifier) HasSeq(seq uint64) bool {
	if v == nil {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.hasSeqLocked(seq)
}

// MissingRanges returns sorted inclusive [Start, End] ranges of unverified
// sequences in a bounded stream using the verifier's bitset.
func (v *PacketStreamVerifier) MissingRanges() []PacketSeqRange {
	if v == nil {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.totalPackets == 0 {
		return nil
	}
	var ranges []PacketSeqRange
	inRange := false
	var start uint64
	var scanned uint64

	for wIdx, word := range v.bitset {
		base := uint64(wIdx) * 64
		if base >= v.totalPackets {
			break
		}
		rem := v.totalPackets - base
		limit := uint64(64)
		fullMask := ^uint64(0)
		if rem < 64 {
			limit = rem
			fullMask = (uint64(1) << rem) - 1
		}
		scanned = base + limit
		missing := (^word) & fullMask
		if missing == 0 {
			if inRange {
				ranges = append(ranges, PacketSeqRange{Start: start, End: base - 1})
				inRange = false
			}
			continue
		}
		if missing == fullMask {
			if !inRange {
				inRange = true
				start = base
			}
			continue
		}
		for bit := uint64(0); bit < limit; bit++ {
			seq := base + bit
			if (missing & (uint64(1) << bit)) != 0 {
				if !inRange {
					inRange = true
					start = seq
				}
			} else if inRange {
				ranges = append(ranges, PacketSeqRange{Start: start, End: seq - 1})
				inRange = false
			}
		}
	}
	if scanned < v.totalPackets {
		if !inRange {
			inRange = true
			start = scanned
		}
	}
	if inRange {
		ranges = append(ranges, PacketSeqRange{Start: start, End: v.totalPackets - 1})
	}
	return ranges
}

// ReceivedCount returns the total number of distinct verified packets recorded.
func (v *PacketStreamVerifier) ReceivedCount() uint64 {
	if v == nil {
		return 0
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.received
}

func (v *PacketStreamVerifier) completeLocked() bool {
	if v.totalPackets == 0 {
		return v.sealed && v.received > 0
	}
	return v.received == v.totalPackets
}

// Complete reports whether all expected packets have been verified (and sealed
// in live total_packets==0 mode).
func (v *PacketStreamVerifier) Complete() bool {
	if v == nil {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.completeLocked()
}

// VerifySeal verifies seal against the pinned author public key and confirms
// that seal matches every verified packet (TotalPackets, TotalBytes, FinalPacketHash,
// MerkleRoot, and SealedRootDigest). Marks the verifier sealed on success.
func (v *PacketStreamVerifier) VerifySeal(seal PacketStreamSeal) error {
	if v == nil {
		return newValidationError(ErrPacketSeal, "verifier", "verifier must not be nil", "construct via NewPacketStreamVerifier")
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.sealed {
		return newValidationError(ErrPacketSeal, "sealed", "packet stream already sealed", "VerifySeal may only succeed once")
	}
	if err := VerifyPacketStreamSeal(v.authorPub, seal); err != nil {
		return err
	}
	if seal.StreamID != v.streamID {
		return newValidationError(
			ErrPacketSeal,
			"stream_id",
			fmt.Sprintf("seal stream_id %q does not match verifier stream_id %q", seal.StreamID, v.streamID),
			"provide seal matching verifier stream_id",
		)
	}
	if seal.Kind != v.kind {
		return newValidationError(
			ErrPacketKind,
			"kind",
			fmt.Sprintf("seal kind %q does not match verifier kind %q", seal.Kind, v.kind),
			"provide seal matching verifier kind",
		)
	}
	if seal.AuthorID != v.authorID {
		return newValidationError(
			ErrPacketSeal,
			"author_id",
			"seal author_id does not match verifier author_id",
			"provide seal signed by the pinned stream author",
		)
	}
	if v.received == 0 {
		return newBoundValidationError(
			ErrPacketSeal,
			"received",
			0,
			1,
			"cannot verify seal with 0 verified packets",
			"verify all packets before calling VerifySeal",
		)
	}
	if v.totalPackets > 0 && seal.TotalPackets != v.totalPackets {
		return boundUint64Error(
			ErrPacketSeal,
			"total_packets",
			seal.TotalPackets,
			v.totalPackets,
			fmt.Sprintf("seal total_packets %d does not match verifier total_packets %d", seal.TotalPackets, v.totalPackets),
			"ensure seal total_packets matches stream total_packets",
		)
	}
	if v.received != seal.TotalPackets {
		return boundUint64Error(
			ErrPacketSeal,
			"received",
			v.received,
			seal.TotalPackets,
			fmt.Sprintf("stream incomplete: received %d of %d packets", v.received, seal.TotalPackets),
			"verify all packets before verifying seal",
		)
	}
	if seal.TotalBytes != v.totalBytes {
		return boundUint64Error(
			ErrPacketSeal,
			"total_bytes",
			seal.TotalBytes,
			v.totalBytes,
			fmt.Sprintf("seal total_bytes %d does not match verified payload bytes %d", seal.TotalBytes, v.totalBytes),
			"ensure seal total_bytes matches verified stream payload bytes",
		)
	}
	if v.hasManifest {
		if seal.TotalPackets != v.manifest.TotalPackets || seal.TotalBytes != v.manifest.TotalBytes ||
			subtle.ConstantTimeCompare([]byte(seal.MerkleRoot), []byte(v.manifest.MerkleRoot)) != 1 {
			return newValidationError(
				ErrPacketSeal,
				"merkle_root",
				"seal metadata does not match pinned manifest",
				"ensure seal and manifest describe the same packet stream",
			)
		}
	}

	leaves, err := v.collectLeafHashesLocked(seal.TotalPackets)
	if err != nil {
		return newValidationError(ErrPacketSeal, "packets", err.Error(), "verify all packets 0..total_packets-1 before VerifySeal")
	}
	finalHash := leaves[len(leaves)-1]
	if subtle.ConstantTimeCompare([]byte(finalHash), []byte(seal.FinalPacketHash)) != 1 {
		return newValidationError(
			ErrPacketSeal,
			"final_packet_hash",
			"seal final_packet_hash does not match final verified packet hash",
			"ensure final packet matches seal.FinalPacketHash",
		)
	}
	merkleRoot, err := ComputePacketMerkleRoot(leaves)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(merkleRoot), []byte(seal.MerkleRoot)) != 1 {
		return newValidationError(
			ErrPacketSeal,
			"merkle_root",
			"computed Merkle root does not match seal.MerkleRoot",
			"ensure packet stream matches seal.MerkleRoot",
		)
	}
	if v.expectedRoot != "" && subtle.ConstantTimeCompare([]byte(merkleRoot), []byte(v.expectedRoot)) != 1 {
		return newValidationError(
			ErrPacketSeal,
			"merkle_root",
			"computed Merkle root does not match expected root",
			"ensure packet stream matches manifest MerkleRoot",
		)
	}

	v.expectedRoot = merkleRoot
	v.sealed = true
	return nil
}

// Reassemble writes all verified packet payloads in strict 0..N-1 order to w
// once the stream is complete, failing closed if any packet is missing or
// unsealed in live mode.
func (v *PacketStreamVerifier) Reassemble(w io.Writer) (int64, error) {
	if v == nil || w == nil {
		return 0, newValidationError(ErrPacketStream, "writer", "verifier and writer must not be nil", "pass non-nil verifier and io.Writer")
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.completeLocked() {
		return 0, newValidationError(
			ErrPacketStream,
			"complete",
			"packet stream is incomplete or unsealed",
			"verify all packets (and VerifySeal for live streams) before Reassemble",
		)
	}

	count := v.received
	var written int64
	for seq := uint64(0); seq < count; seq++ {
		slot, ok := v.slotAtLocked(seq)
		if !ok {
			return written, boundUint64Error(
				ErrPacketStream,
				"seq",
				seq,
				count,
				fmt.Sprintf("missing packet seq %d during reassembly", seq),
				"ensure all packets are verified",
			)
		}
		if len(slot.payload) == 0 {
			continue
		}
		n, err := w.Write(slot.payload)
		written += int64(n)
		if err != nil {
			return written, err
		}
		if n != len(slot.payload) {
			return written, io.ErrShortWrite
		}
	}
	if uint64(written) != v.totalBytes {
		return written, boundUint64Error(
			ErrPacketStream,
			"total_bytes",
			uint64(written),
			v.totalBytes,
			fmt.Sprintf("reassembled bytes %d != expected total_bytes %d", written, v.totalBytes),
			"verify stream integrity",
		)
	}
	return written, nil
}
