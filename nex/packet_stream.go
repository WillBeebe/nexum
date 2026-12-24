package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/WillBeebe/nexum/v3/nex/internal/streamcore"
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

func checkManifestCore(checkPub, pubValid, authorMatches bool, m PacketManifest, checkSigLen bool) error {
	sidSt, sidLen := streamIDStatus(m.StreamID)
	kindStr, kindTooLong := streamClipUTF8(string(m.Kind), 64)
	res, err := streamcore.TryValidateManifestShape(streamcore.ManifestShapeReq{
		CheckPub:        checkPub,
		PubValid:        pubValid,
		AuthorIdMatches: authorMatches,
		StreamIdStatus:  sidSt,
		StreamIdLen:     sidLen,
		Kind:            kindStr,
		KindTooLong:     kindTooLong,
		TotalPackets:    m.TotalPackets,
		TotalBytes:      m.TotalBytes,
		ChunkSize:       int64(m.ChunkSize),
		MerkleRootValid: protocolHash(m.MerkleRoot),
		SummaryUtf8Ok:   validUTF8NoControl(m.Summary),
		SummaryLen:      int64(len(m.Summary)),
		CheckSigLen:     checkSigLen,
		SigLen:          int64(len(m.Signature)),
	})
	return mapStreamCoreErr(res, err, ErrPacketManifest)
}

func packetManifestSigningBytes(m PacketManifest) ([]byte, error) {
	encoded, err := json.Marshal(packetManifestSignPayload{
		StreamID: m.StreamID, Kind: m.Kind, TotalPackets: m.TotalPackets, TotalBytes: m.TotalBytes,
		ChunkSize: m.ChunkSize, MerkleRoot: m.MerkleRoot, Summary: m.Summary, AuthorID: m.AuthorID,
	})
	if err != nil {
		return nil, newValidationError(ErrPacketManifest, "manifest", err.Error(), "ensure manifest is JSON-serializable")
	}
	return append(append(make([]byte, 0, len(PacketManifestSigDomain)+len(encoded)), PacketManifestSigDomain...), encoded...), nil
}

// SignPacketManifest validates manifest, binds AuthorID if empty, and
// Ed25519-signs it under PacketManifestSigDomain.
func SignPacketManifest(author Identity, manifest PacketManifest) (PacketManifest, error) {
	pub, err := author.Public()
	if err != nil || pub.Validate() != nil || len(author.Signing) != ed25519.PrivateKeySize {
		return PacketManifest{}, newValidationError(ErrPacketManifest, "author", "invalid signing identity", "provide valid Ed25519 Identity")
	}
	out := clonePacketManifest(manifest)
	out.Signature = nil
	if out.AuthorID == "" {
		out.AuthorID = pub.ID()
	} else if out.AuthorID != pub.ID() {
		return PacketManifest{}, newValidationError(ErrPacketManifest, "author_id", "author_id does not match signing identity ID", "match Public.ID()")
	}
	if err := checkManifestCore(false, true, true, out, false); err != nil {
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
	pubOK := pub.Validate() == nil
	if err := checkManifestCore(true, pubOK, pubOK && manifest.AuthorID == pub.ID(), manifest, true); err != nil {
		return err
	}
	msg, err := packetManifestSigningBytes(manifest)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub.Signing, msg, manifest.Signature) {
		return newValidationError(ErrPacketManifest, "signature", "Ed25519 manifest signature verification failed", "check manifest and key")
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

func checkStreamSealCore(checkPub, pubValid, authorMatches bool, s PacketStreamSeal, checkRoot, rootMatch, checkSigLen bool) error {
	sidSt, sidLen := streamIDStatus(s.StreamID)
	aidSt, aidLen := streamIDStatus(s.AuthorID)
	kindStr, kindTooLong := streamClipUTF8(string(s.Kind), 64)
	res, err := streamcore.TryValidateStreamSeal(streamcore.StreamSealReq{
		CheckPub:        checkPub,
		PubValid:        pubValid,
		AuthorIdMatches: authorMatches,
		StreamIdStatus:  sidSt,
		StreamIdLen:     sidLen,
		Kind:            kindStr,
		KindTooLong:     kindTooLong,
		TotalPackets:    s.TotalPackets,
		TotalBytes:      s.TotalBytes,
		FinalHashValid:  protocolHash(s.FinalPacketHash),
		MerkleRootValid: protocolHash(s.MerkleRoot),
		SummaryUtf8Ok:   validUTF8NoControl(s.Summary),
		SummaryLen:      int64(len(s.Summary)),
		AuthorIdStatus:  aidSt,
		AuthorIdLen:     aidLen,
		CheckSealedRoot: checkRoot,
		SealedRootValid: protocolHash(s.SealedRootDigest),
		SealedRootMatch: rootMatch,
		CheckSigLen:     checkSigLen,
		SigLen:          int64(len(s.Signature)),
	})
	return mapStreamCoreErr(res, err, ErrPacketSeal)
}

// ComputePacketSealRoot derives the domain-separated SHA-256 SealedRootDigest
// under PacketSealRootDomain over seal's stream metadata, chain tip, Merkle root,
// summary, and author ID.
func ComputePacketSealRoot(seal PacketStreamSeal) (string, error) {
	if err := checkStreamSealCore(false, true, true, seal, false, false, false); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(packetSealRootPayload{
		StreamID: seal.StreamID, Kind: seal.Kind, TotalPackets: seal.TotalPackets, TotalBytes: seal.TotalBytes,
		FinalPacketHash: seal.FinalPacketHash, MerkleRoot: seal.MerkleRoot, Summary: seal.Summary, AuthorID: seal.AuthorID,
	})
	if err != nil {
		return "", newValidationError(ErrPacketSeal, "seal", err.Error(), "ensure seal is JSON-serializable")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(PacketSealRootDomain))
	_, _ = h.Write(encoded)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func packetSealSigningBytes(seal PacketStreamSeal) ([]byte, error) {
	encoded, err := json.Marshal(packetSealSigPayload{
		SealedRootDigest: seal.SealedRootDigest, StreamID: seal.StreamID, Kind: seal.Kind,
		TotalPackets: seal.TotalPackets, TotalBytes: seal.TotalBytes, FinalPacketHash: seal.FinalPacketHash,
		MerkleRoot: seal.MerkleRoot, Summary: seal.Summary, AuthorID: seal.AuthorID,
	})
	if err != nil {
		return nil, newValidationError(ErrPacketSeal, "seal", err.Error(), "ensure seal is JSON-serializable")
	}
	return append(append(make([]byte, 0, len(PacketSealSigDomain)+len(encoded)), PacketSealSigDomain...), encoded...), nil
}

// SignPacketStreamSeal validates seal, computes/verifies SealedRootDigest under
// PacketSealRootDomain, and Ed25519-signs it under PacketSealSigDomain.
func SignPacketStreamSeal(author Identity, seal PacketStreamSeal) (PacketStreamSeal, error) {
	pub, err := author.Public()
	if err != nil || pub.Validate() != nil || len(author.Signing) != ed25519.PrivateKeySize {
		return PacketStreamSeal{}, newValidationError(ErrPacketSeal, "author", "invalid signing identity", "provide valid Ed25519 Identity")
	}
	out := clonePacketStreamSeal(seal)
	out.Signature = nil
	if out.AuthorID == "" {
		out.AuthorID = pub.ID()
	} else if out.AuthorID != pub.ID() {
		return PacketStreamSeal{}, newValidationError(ErrPacketSeal, "author_id", "author_id does not match signing identity ID", "match Public.ID()")
	}
	root, err := ComputePacketSealRoot(out)
	if err != nil {
		return PacketStreamSeal{}, err
	}
	if out.SealedRootDigest == "" {
		out.SealedRootDigest = root
	} else if err := checkStreamSealCore(false, true, true, out, true, subtle.ConstantTimeCompare([]byte(root), []byte(out.SealedRootDigest)) == 1, false); err != nil {
		return PacketStreamSeal{}, err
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
	pubOK := pub.Validate() == nil
	if err := checkStreamSealCore(true, pubOK, pubOK && seal.AuthorID == pub.ID(), seal, false, false, false); err != nil {
		return err
	}
	expectedRoot, err := ComputePacketSealRoot(seal)
	if err != nil {
		return err
	}
	rootMatch := subtle.ConstantTimeCompare([]byte(expectedRoot), []byte(seal.SealedRootDigest)) == 1
	if err := checkStreamSealCore(true, pubOK, true, seal, true, rootMatch, true); err != nil {
		return err
	}
	msg, err := packetSealSigningBytes(seal)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub.Signing, msg, seal.Signature) {
		return newValidationError(ErrPacketSeal, "signature", "Ed25519 seal signature verification failed", "check seal and key")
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
	pub, pubErr := author.Public()
	authorValid := pubErr == nil && pub.Validate() == nil && len(author.Signing) == ed25519.PrivateKeySize
	sidSt, sidLen := streamIDStatus(streamID)
	kindStr, kindTooLong := streamClipUTF8(string(kind), 64)
	plan, ferr := streamcore.TryPlanBuilderInit(streamcore.BuilderInitReq{
		AuthorValid: authorValid, StreamIdStatus: sidSt, StreamIdLen: sidLen,
		Kind: kindStr, KindTooLong: kindTooLong, TotalPackets: totalPackets, ChunkSize: int64(chunkSize),
	})
	if err := mapStreamCoreErr(plan.Res, ferr, ErrPacketStream); err != nil {
		return nil, err
	}
	authorID := pub.ID()
	genesis, err := PacketGenesisHash(streamID, kind, authorID)
	if err != nil {
		return nil, err
	}
	return &PacketStreamBuilder{
		author: cloneIdentity(author), authorID: authorID, streamID: streamID, kind: kind,
		totalPackets: totalPackets, chunkSize: int(plan.EffectiveChunk), explicitChunkSize: plan.ExplicitChunk, genesisHash: genesis,
	}, nil
}

// BuildPacketStream splits payload into signed, hash-chained chunks of size
// chunkSize (defaulting to DefaultPacketPayloadBytes when chunkSize == 0).
// Empty payloads emit a single 0-byte packet (Seq=0, TotalPackets=1).
func BuildPacketStream(author Identity, streamID string, kind PacketKind, payload []byte, chunkSize int, now time.Time) (*PacketStreamBuilder, error) {
	plan, ferr := streamcore.TryPlanBuilderInit(streamcore.BuilderInitReq{
		IsChunkBuild: true, ChunkSize: int64(chunkSize), PayloadLen: int64(len(payload)), NowZero: now.IsZero(),
	})
	if err := mapStreamCoreErr(plan.Res, ferr, ErrPacketStream); err != nil {
		return nil, err
	}
	effectiveChunk := int(plan.EffectiveChunk)
	b, err := NewPacketStreamBuilder(author, streamID, kind, plan.TotalPackets, effectiveChunk)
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
		end := min(off+effectiveChunk, len(payload))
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
	b.mu.Lock()
	defer b.mu.Unlock()

	tsUTC := now.UTC()
	res, ferr := streamcore.TryCheckBuilderAppend(streamcore.BuilderAppendReq{
		Mode: 0, Sealed: b.sealed, NowZero: now.IsZero(), PayloadLen: int64(len(payload)),
		ExplicitChunkSize: b.explicitChunkSize, ChunkSize: int64(b.chunkSize),
		PacketsLen: uint64(len(b.packets)), TotalPackets: b.totalPackets,
		TimeRegressed: !b.prevTime.IsZero() && tsUTC.Before(b.prevTime),
	})
	if err := mapStreamCoreErr(res, ferr, ErrPacketStream); err != nil {
		return SignedPacket{}, err
	}

	seq := uint64(len(b.packets))
	prevHash := b.genesisHash
	if seq > 0 {
		prevHash = b.leafHashes[seq-1]
	}
	pkt, err := SignPacket(b.author, SignedPacket{
		Version: PacketVersionV1, StreamID: b.streamID, Kind: b.kind, Seq: seq,
		TotalPackets: b.totalPackets, PrevPacketHash: prevHash, PayloadBytes: payload,
		AuthorID: b.authorID, CreatedAtUTC: tsUTC.Format(time.RFC3339Nano),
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
	res, ferr := streamcore.TryCheckBuilderAppend(streamcore.BuilderAppendReq{
		Mode: 1, PacketsLen: uint64(len(b.packets)), TotalPackets: b.totalPackets,
	})
	return mapStreamCoreErr(res, ferr, ErrPacketStream)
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

	if res, ferr := streamcore.TryCheckBuilderAppend(streamcore.BuilderAppendReq{
		Mode: 2, Sealed: b.sealed, PacketsLen: uint64(len(b.packets)), TotalPackets: b.totalPackets,
	}); mapStreamCoreErr(res, ferr, ErrPacketSeal) != nil {
		return PacketStreamSeal{}, mapStreamCoreErr(res, ferr, ErrPacketSeal)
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
	sidSt, sidLen := streamIDStatus(streamID)
	kindStr, kindTooLong := streamClipUTF8(string(kind), 64)
	res, ferr := streamcore.TryCheckVerifierInit(streamcore.VerifierInitReq{
		PubValid: authorPub.Validate() == nil, StreamIdStatus: sidSt, StreamIdLen: sidLen,
		Kind: kindStr, KindTooLong: kindTooLong, TotalPackets: totalPackets,
	})
	if err := mapStreamCoreErr(res, ferr, ErrPacketStream); err != nil {
		return nil, err
	}
	authorID := authorPub.ID()
	genesis, err := PacketGenesisHash(streamID, kind, authorID)
	if err != nil {
		return nil, err
	}
	v := &PacketStreamVerifier{
		authorPub: clonePublic(authorPub), authorID: authorID, streamID: streamID, kind: kind,
		totalPackets: totalPackets, genesisHash: genesis, expectedPrevHash: genesis,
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

func (v *PacketStreamVerifier) stepReqLocked(mode int64, pkt SignedPacket) streamcore.VerifierStepReq {
	return streamcore.VerifierStepReq{
		Mode: mode, Sealed: v.sealed, TotalPackets: v.totalPackets,
		StreamIdMatch: pkt.StreamID == v.streamID, KindMatch: pkt.Kind == v.kind,
		AuthorIdMatch: pkt.AuthorID == v.authorID, PktTotalMatch: pkt.TotalPackets == v.totalPackets,
		PktTotalPackets: pkt.TotalPackets, HasManifest: v.hasManifest, MaxChunkSize: int64(v.maxChunkSize),
		PayloadLen: int64(len(pkt.PayloadBytes)), Seq: pkt.Seq, NextSeq: v.nextSeq,
		HasSeq: v.hasSeqLocked(pkt.Seq), HasExpectedRoot: v.expectedRoot != "",
		Received: v.received, TotalBytes: v.totalBytes, ExpectedBytes: v.expectedBytes,
		UsedUnprovenNext: v.usedUnprovenNext,
	}
}

func (v *PacketStreamVerifier) checkNeighborLinksLocked(pkt SignedPacket, pktHash string) error {
	if pkt.PrevPacketHash != "" {
		if pkt.Seq == 0 {
			if subtle.ConstantTimeCompare([]byte(pkt.PrevPacketHash), []byte(v.genesisHash)) != 1 {
				return newValidationError(ErrPacketPrevHash, "prev_packet_hash", "seq 0 prev_packet_hash mismatch", "anchor to PacketGenesisHash")
			}
		} else if prevSlot, ok := v.slotAtLocked(pkt.Seq - 1); ok && subtle.ConstantTimeCompare([]byte(pkt.PrevPacketHash), []byte(prevSlot.leafHash)) != 1 {
			return newValidationError(ErrPacketPrevHash, "prev_packet_hash", "prev_packet_hash does not match previous packet", "fix chain")
		}
	}
	if v.totalPackets > 0 && pkt.Seq+1 < v.totalPackets {
		if nextSlot, ok := v.slotAtLocked(pkt.Seq + 1); ok && nextSlot.prevPacketHash != "" && subtle.ConstantTimeCompare([]byte(nextSlot.prevPacketHash), []byte(pktHash)) != 1 {
			return newValidationError(ErrPacketPrevHash, "prev_packet_hash", "next packet prev_packet_hash mismatch", "fix chain")
		}
	}
	return nil
}

func (v *PacketStreamVerifier) collectLeafHashesLocked(count uint64) ([]string, error) {
	leaves := make([]string, count)
	for i := uint64(0); i < count; i++ {
		slot, ok := v.slotAtLocked(i)
		if !ok {
			return nil, boundUint64Error(ErrPacketStream, "seq", i, count, fmt.Sprintf("missing packet seq %d", i), "verify all packets")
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
			return boundUint64Error(ErrPacketStream, "seq", i, v.totalPackets, fmt.Sprintf("missing packet seq %d", i), "verify all packets")
		}
		leaves[i] = slot.leafHash
	}
	gotRoot, err := ComputePacketMerkleRoot(leaves)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(gotRoot), []byte(expectedRoot)) != 1 {
		return newValidationError(ErrPacketMerkleProof, "merkle_root", "stream Merkle root mismatch", "check manifest root")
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

	if step, ferr := streamcore.TryCheckVerifierStep(v.stepReqLocked(0, pkt)); mapStreamCoreErr(step.Res, ferr, ErrPacketStream) != nil {
		return mapStreamCoreErr(step.Res, ferr, ErrPacketStream)
	}
	if err := VerifyPacket(v.authorPub, pkt); err != nil {
		return err
	}
	if v.totalPackets == 0 && subtle.ConstantTimeCompare([]byte(pkt.PrevPacketHash), []byte(v.expectedPrevHash)) != 1 {
		return newValidationError(ErrPacketPrevHash, "prev_packet_hash", "broken prev_packet_hash chain on live stream", "chain from genesis")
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
	postReq := v.stepReqLocked(3, pkt)
	postReq.TimeRegressed = !v.prevTime.IsZero() && ts.Before(v.prevTime)
	post, ferr := streamcore.TryCheckVerifierStep(postReq)
	if err := mapStreamCoreErr(post.Res, ferr, ErrPacketStream); err != nil {
		return err
	}
	if post.NeedRootCheck {
		if err := v.verifyExpectedRootWithLocked(pkt.Seq, pktHash, v.expectedRoot); err != nil {
			return err
		}
	}
	v.putSlotLocked(pkt.Seq, verifiedPacketSlot{payload: slices.Clone(pkt.PayloadBytes), leafHash: pktHash, prevPacketHash: pkt.PrevPacketHash, createdAt: ts})
	v.received++
	v.totalBytes = post.NewTotalBytes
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

	if step, ferr := streamcore.TryCheckVerifierStep(v.stepReqLocked(1, pkt)); mapStreamCoreErr(step.Res, ferr, ErrPacketStream) != nil {
		return mapStreamCoreErr(step.Res, ferr, ErrPacketStream)
	}
	if err := VerifyPacket(v.authorPub, pkt); err != nil {
		return err
	}
	pktHash, err := pkt.TryPacketHash()
	if err != nil {
		return err
	}
	alignReq := v.stepReqLocked(2, pkt)
	alignReq.ProofIndex = proof.Index
	alignReq.ProofTotal = proof.Total
	alignReq.LeafHashMatch = subtle.ConstantTimeCompare([]byte(proof.LeafHash), []byte(pktHash)) == 1
	alignReq.ProofRootMatch = v.expectedRoot == "" || subtle.ConstantTimeCompare([]byte(proof.Root), []byte(v.expectedRoot)) == 1
	if step, ferr := streamcore.TryCheckVerifierStep(alignReq); mapStreamCoreErr(step.Res, ferr, ErrPacketMerkleProof) != nil {
		return mapStreamCoreErr(step.Res, ferr, ErrPacketMerkleProof)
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
	post, ferr := streamcore.TryCheckVerifierStep(v.stepReqLocked(4, pkt))
	if err := mapStreamCoreErr(post.Res, ferr, ErrPacketStream); err != nil {
		return err
	}
	if post.NeedRootCheck {
		rootToCheck := v.expectedRoot
		if rootToCheck == "" {
			rootToCheck = proof.Root
		}
		if err := v.verifyExpectedRootWithLocked(pkt.Seq, pktHash, rootToCheck); err != nil {
			return err
		}
	}
	if v.expectedRoot == "" {
		v.expectedRoot = proof.Root
	}
	v.putSlotLocked(pkt.Seq, verifiedPacketSlot{payload: slices.Clone(pkt.PayloadBytes), leafHash: pktHash, prevPacketHash: pkt.PrevPacketHash, createdAt: ts})
	v.received++
	v.totalBytes = post.NewTotalBytes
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

	if res, ferr := streamcore.TryCheckVerifierSeal(streamcore.VerifierSealReq{Mode: 0, Sealed: v.sealed}); mapStreamCoreErr(res, ferr, ErrPacketSeal) != nil {
		return mapStreamCoreErr(res, ferr, ErrPacketSeal)
	}
	if err := VerifyPacketStreamSeal(v.authorPub, seal); err != nil {
		return err
	}
	manMatch := !v.hasManifest || (seal.TotalPackets == v.manifest.TotalPackets && seal.TotalBytes == v.manifest.TotalBytes &&
		subtle.ConstantTimeCompare([]byte(seal.MerkleRoot), []byte(v.manifest.MerkleRoot)) == 1)
	if res, ferr := streamcore.TryCheckVerifierSeal(streamcore.VerifierSealReq{
		Mode: 1, StreamIdMatch: seal.StreamID == v.streamID, KindMatch: seal.Kind == v.kind,
		AuthorIdMatch: seal.AuthorID == v.authorID, Received: v.received, TotalPackets: v.totalPackets,
		SealTotalPackets: seal.TotalPackets, TotalBytes: v.totalBytes, SealTotalBytes: seal.TotalBytes,
		HasManifest: v.hasManifest, ManifestMatches: manMatch,
	}); mapStreamCoreErr(res, ferr, ErrPacketSeal) != nil {
		return mapStreamCoreErr(res, ferr, ErrPacketSeal)
	}
	leaves, err := v.collectLeafHashesLocked(seal.TotalPackets)
	if err != nil {
		return newValidationError(ErrPacketSeal, "packets", err.Error(), "verify all packets before VerifySeal")
	}
	merkleRoot, err := ComputePacketMerkleRoot(leaves)
	if err != nil {
		return err
	}
	if res, ferr := streamcore.TryCheckVerifierSeal(streamcore.VerifierSealReq{
		Mode: 2, FinalHashMatch: subtle.ConstantTimeCompare([]byte(leaves[len(leaves)-1]), []byte(seal.FinalPacketHash)) == 1,
		MerkleRootMatch:   subtle.ConstantTimeCompare([]byte(merkleRoot), []byte(seal.MerkleRoot)) == 1,
		HasExpectedRoot:   v.expectedRoot != "",
		ExpectedRootMatch: v.expectedRoot == "" || subtle.ConstantTimeCompare([]byte(merkleRoot), []byte(v.expectedRoot)) == 1,
	}); mapStreamCoreErr(res, ferr, ErrPacketSeal) != nil {
		return mapStreamCoreErr(res, ferr, ErrPacketSeal)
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
