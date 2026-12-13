package nex

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
)

// PacketMerkleProof proves inclusion of a packet LeafHash at 0-indexed position
// Index inside a domain-separated Merkle tree of Total packets rooted at Root.
type PacketMerkleProof struct {
	Root     string   `json:"root"`
	LeafHash string   `json:"leaf_hash"`
	Index    uint64   `json:"index"`
	Total    uint64   `json:"total"`
	Siblings []string `json:"siblings"`
}

// Verify checks all structural bounds, exact tree height, odd trailing
// duplication invariants, and domain-separated Merkle path hashing against Root.
func (p PacketMerkleProof) Verify() error {
	return VerifyPacketMerkleProof(p.Root, p.LeafHash, p.Index, p.Total, p.Siblings)
}

func decodeProtocolHash32(sentinel error, field, value, hint string) ([32]byte, error) {
	var out [32]byte
	if err := validateProtocolHashField(sentinel, field, value, hint); err != nil {
		return out, err
	}
	b, err := hex.DecodeString(value)
	if err != nil || len(b) != 32 {
		return out, newValidationError(sentinel, field, "must be a 64-char lowercase hex SHA-256 digest", hint)
	}
	copy(out[:], b)
	return out, nil
}

func hashPacketMerkleLeaf(leaf [32]byte) [32]byte {
	var buf [len(PacketMerkleLeafDomain) + 32]byte
	copy(buf[:], PacketMerkleLeafDomain)
	copy(buf[len(PacketMerkleLeafDomain):], leaf[:])
	return sha256.Sum256(buf[:])
}

func hashPacketMerkleNode(left, right [32]byte) [32]byte {
	var buf [len(PacketMerkleNodeDomain) + 64]byte
	copy(buf[:], PacketMerkleNodeDomain)
	copy(buf[len(PacketMerkleNodeDomain):], left[:])
	copy(buf[len(PacketMerkleNodeDomain)+32:], right[:])
	return sha256.Sum256(buf[:])
}

func bindPacketMerkleRoot(total uint64, treeRoot [32]byte) [32]byte {
	var buf [len(packetMerkleRootDomain) + 8 + 32]byte
	copy(buf[:], packetMerkleRootDomain)
	binary.BigEndian.PutUint64(buf[len(packetMerkleRootDomain):], total)
	copy(buf[len(packetMerkleRootDomain)+8:], treeRoot[:])
	return sha256.Sum256(buf[:])
}

func expectedPacketMerkleHeight(total uint64) int {
	height := 0
	n := total
	for n > 1 {
		n = (n + 1) / 2
		height++
	}
	return height
}

func buildPacketMerkleLeafLevel(leafHashes []string) ([][32]byte, error) {
	if len(leafHashes) == 0 {
		return nil, newBoundValidationError(
			ErrPacketMerkleProof,
			"leaf_hashes",
			0,
			1,
			"must contain at least 1 packet leaf hash",
			"provide at least one valid 64-char hex packet hash",
		)
	}
	if len(leafHashes) > MaxPacketStreamPackets {
		return nil, newBoundValidationError(
			ErrPacketMerkleProof,
			"leaf_hashes",
			int64(len(leafHashes)),
			MaxPacketStreamPackets,
			"exceeds max packet stream length",
			fmt.Sprintf("keep leaf_hashes <= %d", MaxPacketStreamPackets),
		)
	}
	level := make([][32]byte, len(leafHashes))
	for i, lh := range leafHashes {
		raw, err := decodeProtocolHash32(
			ErrPacketMerkleProof,
			fmt.Sprintf("leaf_hashes[%d]", i),
			lh,
			"provide valid 64-char lowercase hex SHA-256 packet hashes",
		)
		if err != nil {
			return nil, err
		}
		level[i] = hashPacketMerkleLeaf(raw)
	}
	return level, nil
}

// ComputePacketMerkleRoot computes the domain-separated SHA-256 Merkle root
// over leafHashes (using PacketMerkleLeafDomain for leaves, PacketMerkleNodeDomain
// for internal nodes with trailing-node duplication on odd levels, and
// packetMerkleRootDomain || be64(total) || treeRoot to bind leaf count against
// CVE-2012-2459 second-preimage attacks).
func ComputePacketMerkleRoot(leafHashes []string) (string, error) {
	level, err := buildPacketMerkleLeafLevel(leafHashes)
	if err != nil {
		return "", err
	}
	total := uint64(len(leafHashes))
	for len(level) > 1 {
		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, nextLen)
		for i := 0; i < nextLen; i++ {
			left := level[2*i]
			right := left
			if 2*i+1 < len(level) {
				right = level[2*i+1]
			}
			next[i] = hashPacketMerkleNode(left, right)
		}
		level = next
	}
	root := bindPacketMerkleRoot(total, level[0])
	return hex.EncodeToString(root[:]), nil
}

// BuildPacketMerkleProof builds a PacketMerkleProof for leafHashes[index].
func BuildPacketMerkleProof(leafHashes []string, index uint64) (PacketMerkleProof, error) {
	level, err := buildPacketMerkleLeafLevel(leafHashes)
	if err != nil {
		return PacketMerkleProof{}, err
	}
	total := uint64(len(leafHashes))
	if index >= total {
		return PacketMerkleProof{}, boundUint64Error(
			ErrPacketMerkleProof,
			"index",
			index,
			total,
			fmt.Sprintf("index %d out of range [0, %d)", index, total),
			"use 0 <= index < len(leafHashes)",
		)
	}

	height := expectedPacketMerkleHeight(total)
	siblings := make([]string, 0, height)
	idx := index

	for len(level) > 1 {
		var sib [32]byte
		if idx%2 == 0 {
			if idx+1 < uint64(len(level)) {
				sib = level[idx+1]
			} else {
				sib = level[idx]
			}
		} else {
			sib = level[idx-1]
		}
		siblings = append(siblings, hex.EncodeToString(sib[:]))

		nextLen := (len(level) + 1) / 2
		next := make([][32]byte, nextLen)
		for i := 0; i < nextLen; i++ {
			left := level[2*i]
			right := left
			if 2*i+1 < len(level) {
				right = level[2*i+1]
			}
			next[i] = hashPacketMerkleNode(left, right)
		}
		level = next
		idx /= 2
	}

	root := bindPacketMerkleRoot(total, level[0])
	return PacketMerkleProof{
		Root:     hex.EncodeToString(root[:]),
		LeafHash: leafHashes[index],
		Index:    index,
		Total:    total,
		Siblings: siblings,
	}, nil
}

// VerifyPacketMerkleProof verifies a domain-separated packet Merkle inclusion
// proof fail-closed, enforcing 1 <= total <= MaxPacketStreamPackets,
// index < total, exact sibling height, and trailing-node duplication consistency.
func VerifyPacketMerkleProof(root, leafHash string, index, total uint64, siblings []string) error {
	rootBytes, err := decodeProtocolHash32(
		ErrPacketMerkleProof,
		"root",
		root,
		"provide a valid 64-char lowercase hex SHA-256 Merkle root",
	)
	if err != nil {
		return err
	}
	leafBytes, err := decodeProtocolHash32(
		ErrPacketMerkleProof,
		"leaf_hash",
		leafHash,
		"provide a valid 64-char lowercase hex SHA-256 packet hash",
	)
	if err != nil {
		return err
	}
	if total == 0 || total > MaxPacketStreamPackets {
		var act64 int64
		if total <= math.MaxInt64 {
			act64 = int64(total)
		}
		return newBoundValidationError(
			ErrPacketMerkleProof,
			"total",
			act64,
			MaxPacketStreamPackets,
			fmt.Sprintf("total %d must be in [1, %d]", total, MaxPacketStreamPackets),
			fmt.Sprintf("set total in [1, %d]", MaxPacketStreamPackets),
		)
	}
	if index >= total {
		return boundUint64Error(
			ErrPacketMerkleProof,
			"index",
			index,
			total,
			fmt.Sprintf("index %d must be < total (%d)", index, total),
			"ensure 0 <= index < total",
		)
	}

	wantHeight := expectedPacketMerkleHeight(total)
	if len(siblings) != wantHeight {
		return newBoundValidationError(
			ErrPacketMerkleProof,
			"siblings",
			int64(len(siblings)),
			int64(wantHeight),
			fmt.Sprintf("sibling count %d does not match expected tree height %d for total=%d", len(siblings), wantHeight, total),
			fmt.Sprintf("provide exactly %d sibling hashes", wantHeight),
		)
	}

	cur := hashPacketMerkleLeaf(leafBytes)
	idx := index
	n := total

	for i, sibHex := range siblings {
		sib, err := decodeProtocolHash32(
			ErrPacketMerkleProof,
			fmt.Sprintf("siblings[%d]", i),
			sibHex,
			"provide valid 64-char lowercase hex SHA-256 sibling hashes",
		)
		if err != nil {
			return err
		}
		if idx%2 == 0 {
			// When idx is the odd trailing node at this level, BuildPacketMerkleProof
			// duplicates the node itself; rejecting non-self siblings blocks forged
			// shorter-tree proofs against a larger tree root.
			if idx+1 == n && subtle.ConstantTimeCompare(sib[:], cur[:]) != 1 {
				return newValidationError(
					ErrPacketMerkleProof,
					fmt.Sprintf("siblings[%d]", i),
					"odd trailing node sibling does not match duplicated self node",
					"use exact proof generated for total leaves",
				)
			}
			cur = hashPacketMerkleNode(cur, sib)
		} else {
			cur = hashPacketMerkleNode(sib, cur)
		}
		idx /= 2
		n = (n + 1) / 2
	}

	boundRoot := bindPacketMerkleRoot(total, cur)
	if subtle.ConstantTimeCompare(boundRoot[:], rootBytes[:]) != 1 {
		return newValidationError(
			ErrPacketMerkleProof,
			"root",
			"computed Merkle root does not match expected root",
			"verify leaf_hash, index, total, siblings, and root belong to the same packet stream",
		)
	}
	return nil
}
