package nex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"testing"
	"time"
)

func FuzzVerifyPacketMerkleProof(f *testing.F) {
	type seedTree struct {
		leaves []string
		proofs []PacketMerkleProof
	}
	seedTrees := make(map[string]seedTree)
	validProofKeys := make(map[string]struct{})
	proofKey := func(p PacketMerkleProof) string {
		raw, _ := json.Marshal(p)
		return string(raw)
	}

	buildSeedTree := func(n int) (string, []string, []PacketMerkleProof) {
		leaves := make([]string, n)
		for i := 0; i < n; i++ {
			leaves[i] = Hash(fmt.Sprintf("fuzz-merkle-seed-%d-%d", n, i))
		}
		root, err := ComputePacketMerkleRoot(leaves)
		if err != nil {
			f.Fatalf("ComputePacketMerkleRoot(%d): %v", n, err)
		}
		proofs := make([]PacketMerkleProof, n)
		for i := 0; i < n; i++ {
			p, err := BuildPacketMerkleProof(leaves, uint64(i))
			if err != nil {
				f.Fatalf("BuildPacketMerkleProof(%d,%d): %v", n, i, err)
			}
			if err := p.Verify(); err != nil {
				f.Fatalf("seed proof(%d,%d).Verify: %v", n, i, err)
			}
			proofs[i] = p
			validProofKeys[proofKey(p)] = struct{}{}
		}
		seedTrees[root] = seedTree{leaves: leaves, proofs: proofs}
		return root, leaves, proofs
	}

	addProof := func(p PacketMerkleProof) {
		raw, err := json.Marshal(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}

	for _, n := range []int{1, 2, 3, 5, 7, 16} {
		_, _, proofs := buildSeedTree(n)
		addProof(proofs[0])
		if n > 2 {
			addProof(proofs[n/2])
		}
		if n > 1 {
			addProof(proofs[n-1])
		}
	}

	// Targeted adversarial seeds:
	// 1. CVE-2012-2459 duplicated trailing leaf (3 leaves vs 4 duplicated leaves).
	l3 := []string{Hash("dup-0"), Hash("dup-1"), Hash("dup-2")}
	l4Dup := []string{l3[0], l3[1], l3[2], l3[2]}
	r3, _ := ComputePacketMerkleRoot(l3)
	r4Dup, _ := ComputePacketMerkleRoot(l4Dup)
	p3Trail, _ := BuildPacketMerkleProof(l3, 2)
	p4Trail, _ := BuildPacketMerkleProof(l4Dup, 3)
	p4WithR3 := p4Trail
	p4WithR3.Root = r3
	addProof(p4WithR3)
	p3WithR4 := p3Trail
	p3WithR4.Root = r4Dup
	addProof(p3WithR4)

	// 2. Odd trailing node non-self sibling tampering.
	badTrail := p3Trail
	badTrail.Siblings = slices.Clone(p3Trail.Siblings)
	badTrail.Siblings[0] = Hash("non-self-sib")
	addProof(badTrail)

	// 3. Internal-node-as-leaf second preimage attempt.
	b0, _ := hex.DecodeString(l3[0])
	b1, _ := hex.DecodeString(l3[1])
	var k0, k1 [32]byte
	copy(k0[:], b0)
	copy(k1[:], b1)
	internal := hashPacketMerkleNode(hashPacketMerkleLeaf(k0), hashPacketMerkleLeaf(k1))
	addProof(PacketMerkleProof{
		Root:     r3,
		LeafHash: hex.EncodeToString(internal[:]),
		Index:    0,
		Total:    1,
	})

	// 4. Boundary/invalid structural seeds and malformed JSON.
	addProof(PacketMerkleProof{Root: r3, LeafHash: l3[0], Index: 0, Total: 0})
	addProof(PacketMerkleProof{Root: r3, LeafHash: l3[0], Index: 3, Total: 3, Siblings: p3Trail.Siblings})
	addProof(PacketMerkleProof{Root: r3, LeafHash: l3[0], Index: 0, Total: MaxPacketStreamPackets + 1})
	addProof(PacketMerkleProof{Root: "NOTHEX", LeafHash: l3[0], Index: 0, Total: 1})
	f.Add([]byte(`{`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		var proof PacketMerkleProof
		if err := json.Unmarshal(raw, &proof); err != nil {
			vErr := VerifyPacketMerkleProof("", "", 0, 0, nil)
			if !errors.Is(vErr, ErrPacketMerkleProof) {
				t.Fatalf("empty VerifyPacketMerkleProof err = %v, want ErrPacketMerkleProof", vErr)
			}
			return
		}

		err := VerifyPacketMerkleProof(proof.Root, proof.LeafHash, proof.Index, proof.Total, proof.Siblings)
		methodErr := proof.Verify()
		if (err == nil) != (methodErr == nil) {
			t.Fatalf("VerifyPacketMerkleProof (%v) != PacketMerkleProof.Verify (%v)", err, methodErr)
		}

		if err != nil {
			if !errors.Is(err, ErrPacketMerkleProof) {
				t.Fatalf("error %v does not wrap ErrPacketMerkleProof", err)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Reason == "" {
				t.Fatalf("expected *ValidationError with non-empty Reason, got %T (%v)", err, err)
			}
			if _, isSeed := validProofKeys[proofKey(proof)]; isSeed {
				t.Fatalf("valid seed proof unexpectedly failed verification: %v", err)
			}
			return
		}

		// Accepted proof invariants.
		if proof.Total == 0 || proof.Total > MaxPacketStreamPackets {
			t.Fatalf("accepted proof with out-of-bounds total=%d", proof.Total)
		}
		if proof.Index >= proof.Total {
			t.Fatalf("accepted proof with index=%d >= total=%d", proof.Index, proof.Total)
		}
		wantHeight := expectedPacketMerkleHeight(proof.Total)
		if len(proof.Siblings) != wantHeight {
			t.Fatalf("accepted proof siblings=%d != expected height %d", len(proof.Siblings), wantHeight)
		}
		if len(proof.Root) != 64 || len(proof.LeafHash) != 64 {
			t.Fatalf("accepted proof non-64-char hex root/leaf: %d/%d", len(proof.Root), len(proof.LeafHash))
		}

		if tree, known := seedTrees[proof.Root]; known {
			if proof.Total != uint64(len(tree.leaves)) {
				t.Fatalf("seed root second-preimage/total mismatch: got total=%d, want %d", proof.Total, len(tree.leaves))
			}
			if proof.LeafHash != tree.leaves[proof.Index] {
				t.Fatalf("seed root leaf collision at index %d", proof.Index)
			}
			if !slices.Equal(proof.Siblings, tree.proofs[proof.Index].Siblings) {
				t.Fatalf("seed root sibling collision at index %d", proof.Index)
			}
		}

		// Fail-closed mutations on any accepted proof.
		if err := VerifyPacketMerkleProof(fuzzFlipHex(proof.Root), proof.LeafHash, proof.Index, proof.Total, proof.Siblings); !errors.Is(err, ErrPacketMerkleProof) {
			t.Fatalf("mutated root unexpectedly verified or returned wrong error: %v", err)
		}
		if err := VerifyPacketMerkleProof(proof.Root, fuzzFlipHex(proof.LeafHash), proof.Index, proof.Total, proof.Siblings); !errors.Is(err, ErrPacketMerkleProof) {
			t.Fatalf("mutated leafHash unexpectedly verified or returned wrong error: %v", err)
		}
		if err := VerifyPacketMerkleProof(proof.Root, proof.LeafHash, proof.Index, proof.Total+1, proof.Siblings); !errors.Is(err, ErrPacketMerkleProof) {
			t.Fatalf("incremented total unexpectedly verified: %v", err)
		}
		if len(proof.Siblings) > 0 {
			mutSibs := slices.Clone(proof.Siblings)
			mutSibs[0] = fuzzFlipHex(mutSibs[0])
			if err := VerifyPacketMerkleProof(proof.Root, proof.LeafHash, proof.Index, proof.Total, mutSibs); !errors.Is(err, ErrPacketMerkleProof) {
				t.Fatalf("mutated siblings[0] unexpectedly verified: %v", err)
			}
			rawLeaf, decErr := hex.DecodeString(proof.LeafHash)
			if decErr == nil && len(rawLeaf) == 32 && proof.Total > 1 {
				var leaf32 [32]byte
				copy(leaf32[:], rawLeaf)
				leafNode := hashPacketMerkleLeaf(leaf32)
				leafNodeHex := hex.EncodeToString(leafNode[:])
				altIdx := proof.Index ^ 1
				if altIdx < proof.Total && leafNodeHex != proof.Siblings[0] {
					if err := VerifyPacketMerkleProof(proof.Root, proof.LeafHash, altIdx, proof.Total, proof.Siblings); !errors.Is(err, ErrPacketMerkleProof) {
						t.Fatalf("swapped sibling index %d->%d unexpectedly verified: %v", proof.Index, altIdx, err)
					}
				}
			}
		}
	})
}

func FuzzPacketStreamRoundTrip(f *testing.F) {
	author := fuzzNewActor(f)
	attacker := fuzzNewActor(f)
	allKinds := []PacketKind{
		PacketKindWork, PacketKindReview, PacketKindAudit, PacketKindArtifact,
		PacketKindBundle, PacketKindREPLLog, PacketKindTranscript, PacketKindRelease,
	}

	f.Add([]byte(nil), uint16(0), uint8(0), false, uint64(0))
	f.Add([]byte{}, uint16(0), uint8(1), true, uint64(1))
	f.Add([]byte("single-byte-or-short"), uint16(5), uint8(2), false, uint64(7))
	f.Add(pktDeterministicPayload(DefaultPacketPayloadBytes, 1), uint16(0), uint8(3), false, uint64(42))
	f.Add(pktDeterministicPayload(DefaultPacketPayloadBytes+1, 2), uint16(0), uint8(4), true, uint64(99))
	f.Add(pktDeterministicPayload(16384, 3), uint16(512), uint8(5), false, uint64(1337))
	f.Add(pktDeterministicPayload(MaxPacketPayloadBytes+123, 4), uint16(0), uint8(6), false, uint64(2025))
	f.Add(pktDeterministicPayload(32768, 5), uint16(1024), uint8(7), true, uint64(9001))

	f.Fuzz(func(t *testing.T, payload []byte, chunkMod uint16, kindIdx uint8, liveMode bool, orderSeed uint64) {
		const maxFuzzPayload = 128 * 1024
		if len(payload) > maxFuzzPayload {
			payload = payload[:maxFuzzPayload]
		}
		kind := allKinds[int(kindIdx)%len(allKinds)]

		// Keep packet count <= 24 so each fuzz execution finishes in <1ms.
		minChunk := 1
		if len(payload) > 0 {
			minChunk = (len(payload) + 23) / 24
		}
		var chunkSize int
		if chunkMod == 0 && minChunk <= DefaultPacketPayloadBytes {
			chunkSize = 0
		} else if minChunk >= MaxPacketPayloadBytes {
			chunkSize = MaxPacketPayloadBytes
		} else {
			span := MaxPacketPayloadBytes - minChunk + 1
			chunkSize = minChunk + (int(chunkMod) % span)
		}

		baseTS := time.Date(2026, 12, 13, 1, 30, 0, 0, time.UTC)

		if liveMode {
			effectiveChunk := chunkSize
			if effectiveChunk == 0 {
				effectiveChunk = DefaultPacketPayloadBytes
			}
			b, err := NewPacketStreamBuilder(author.id, "fuzz-live", kind, 0, chunkSize)
			if err != nil {
				t.Fatalf("NewPacketStreamBuilder(live): %v", err)
			}
			if len(payload) == 0 {
				if _, err := b.AppendPacket(nil, baseTS); err != nil {
					t.Fatalf("AppendPacket(nil): %v", err)
				}
			} else {
				seq := 0
				for off := 0; off < len(payload); off += effectiveChunk {
					end := off + effectiveChunk
					if end > len(payload) {
						end = len(payload)
					}
					if _, err := b.AppendPacket(payload[off:end], baseTS.Add(time.Duration(seq)*time.Microsecond)); err != nil {
						t.Fatalf("AppendPacket(%d): %v", seq, err)
					}
					seq++
				}
			}
			seal, err := b.Seal("fuzz-live-seal")
			if err != nil {
				t.Fatalf("Seal(live): %v", err)
			}

			// JSON round-trip of packets and seal.
			rawPkts, err := json.Marshal(b.Packets())
			if err != nil {
				t.Fatal(err)
			}
			var pkts []SignedPacket
			if err := json.Unmarshal(rawPkts, &pkts); err != nil {
				t.Fatal(err)
			}
			rawSeal, err := json.Marshal(seal)
			if err != nil {
				t.Fatal(err)
			}
			var decodedSeal PacketStreamSeal
			if err := json.Unmarshal(rawSeal, &decodedSeal); err != nil {
				t.Fatal(err)
			}

			v, err := NewPacketStreamVerifier(author.pub, "fuzz-live", kind, 0)
			if err != nil {
				t.Fatalf("NewPacketStreamVerifier(live): %v", err)
			}
			for i, pkt := range pkts {
				if err := v.VerifyNext(pkt); err != nil {
					t.Fatalf("VerifyNext(%d): %v", i, err)
				}
				if v.Complete() {
					t.Fatalf("live verifier Complete()=true before VerifySeal at %d", i)
				}
			}
			if err := v.VerifySeal(decodedSeal); err != nil {
				t.Fatalf("VerifySeal(live): %v", err)
			}
			if !v.Complete() {
				t.Fatal("live verifier Complete()=false after VerifySeal")
			}
			var out bytes.Buffer
			n, err := v.Reassemble(&out)
			if err != nil {
				t.Fatalf("Reassemble(live): %v", err)
			}
			if n != int64(len(payload)) || !bytes.Equal(out.Bytes(), payload) {
				t.Fatalf("live Reassemble mismatch: wrote=%d want=%d", n, len(payload))
			}
			return
		}

		// Bounded stream round-trip with manifest + out-of-order PacketMerkleProof verification.
		b, err := BuildPacketStream(author.id, "fuzz-bounded", kind, payload, chunkSize, baseTS)
		if err != nil {
			t.Fatalf("BuildPacketStream: %v", err)
		}
		manifest, err := b.Manifest("fuzz-bounded-manifest")
		if err != nil {
			t.Fatalf("Manifest: %v", err)
		}
		seal, err := b.Seal("fuzz-bounded-seal")
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		pkts := b.Packets()
		proofs := make([]PacketMerkleProof, len(pkts))
		for i := range pkts {
			p, err := b.ProofAt(uint64(i))
			if err != nil {
				t.Fatalf("ProofAt(%d): %v", i, err)
			}
			proofs[i] = p
		}

		// JSON round-trip of manifest, packets, proofs, seal.
		rawMan, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		var decMan PacketManifest
		if err := json.Unmarshal(rawMan, &decMan); err != nil {
			t.Fatal(err)
		}
		rawPkts, err := json.Marshal(pkts)
		if err != nil {
			t.Fatal(err)
		}
		var decPkts []SignedPacket
		if err := json.Unmarshal(rawPkts, &decPkts); err != nil {
			t.Fatal(err)
		}
		rawProofs, err := json.Marshal(proofs)
		if err != nil {
			t.Fatal(err)
		}
		var decProofs []PacketMerkleProof
		if err := json.Unmarshal(rawProofs, &decProofs); err != nil {
			t.Fatal(err)
		}
		rawSeal, err := json.Marshal(seal)
		if err != nil {
			t.Fatal(err)
		}
		var decSeal PacketStreamSeal
		if err := json.Unmarshal(rawSeal, &decSeal); err != nil {
			t.Fatal(err)
		}

		v, err := NewPacketStreamVerifierFromManifest(author.pub, decMan)
		if err != nil {
			t.Fatalf("NewPacketStreamVerifierFromManifest: %v", err)
		}

		// Deterministic out-of-order delivery permutation from orderSeed.
		order := make([]int, len(decPkts))
		for i := range order {
			order[i] = i
		}
		rng := orderSeed | 1
		for i := len(order) - 1; i > 0; i-- {
			rng = rng*6364136223846793005 + 1442695040888963407
			j := int((rng >> 16) % uint64(i+1))
			order[i], order[j] = order[j], order[i]
		}

		for _, idx := range order {
			if err := v.VerifyPacketAt(decPkts[idx], decProofs[idx]); err != nil {
				t.Fatalf("VerifyPacketAt(%d): %v", idx, err)
			}
			if !v.HasSeq(uint64(idx)) {
				t.Fatalf("HasSeq(%d)=false", idx)
			}
		}
		if len(v.MissingRanges()) != 0 || v.ReceivedCount() != uint64(len(decPkts)) || !v.Complete() {
			t.Fatalf("bounded verifier incomplete after all packets: missing=%+v received=%d complete=%v",
				v.MissingRanges(), v.ReceivedCount(), v.Complete())
		}
		if err := v.VerifySeal(decSeal); err != nil {
			t.Fatalf("VerifySeal(bounded): %v", err)
		}
		var out bytes.Buffer
		n, err := v.Reassemble(&out)
		if err != nil {
			t.Fatalf("Reassemble(bounded): %v", err)
		}
		if n != int64(len(payload)) || !bytes.Equal(out.Bytes(), payload) {
			t.Fatalf("bounded Reassemble mismatch: wrote=%d want=%d", n, len(payload))
		}

		// Negative invariants: wrong author and single-bit payload tamper fail closed.
		if err := VerifyPacket(attacker.pub, decPkts[0]); !errors.Is(err, ErrPacketSignature) {
			t.Fatalf("VerifyPacket(wrong key) err=%v, want ErrPacketSignature", err)
		}
		if len(decPkts[0].PayloadBytes) > 0 {
			tampered := cloneSignedPacket(decPkts[0])
			tampered.PayloadBytes[0] ^= 0x01
			if err := VerifyPacket(author.pub, tampered); !errors.Is(err, ErrPacketPayloadDigest) {
				t.Fatalf("VerifyPacket(bit-flip) err=%v, want ErrPacketPayloadDigest", err)
			}
		}
	})
}

func BenchmarkPacketSign(b *testing.B) {
	author := pktNewActor(b)
	payload := pktDeterministicPayload(DefaultPacketPayloadBytes, 11)
	sum := sha256.Sum256(payload)
	payloadSHA := hex.EncodeToString(sum[:])
	genesis, err := PacketGenesisHash("bench-sign-stream", PacketKindWork, author.pub.ID())
	if err != nil {
		b.Fatal(err)
	}
	pkt := SignedPacket{
		Version:        PacketVersionV1,
		StreamID:       "bench-sign-stream",
		Kind:           PacketKindWork,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: genesis,
		PayloadSHA256:  payloadSHA,
		PayloadBytes:   payload,
		AuthorID:       author.pub.ID(),
		CreatedAtUTC:   pktBaseTime().Format(time.RFC3339Nano),
	}

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		signed, err := SignPacket(author.id, pkt)
		if err != nil {
			b.Fatal(err)
		}
		if len(signed.Signature) == 0 {
			b.Fatal("empty signature")
		}
	}
}

func BenchmarkPacketVerify(b *testing.B) {
	author := pktNewActor(b)
	payload := pktDeterministicPayload(DefaultPacketPayloadBytes, 12)
	genesis, err := PacketGenesisHash("bench-verify-stream", PacketKindWork, author.pub.ID())
	if err != nil {
		b.Fatal(err)
	}
	signed, err := SignPacket(author.id, SignedPacket{
		Version:        PacketVersionV1,
		StreamID:       "bench-verify-stream",
		Kind:           PacketKindWork,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: genesis,
		PayloadBytes:   payload,
		CreatedAtUTC:   pktBaseTime().Format(time.RFC3339Nano),
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := VerifyPacket(author.pub, signed); err != nil {
		b.Fatal(err)
	}

	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := VerifyPacket(author.pub, signed); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPacketMerkleProofVerify(b *testing.B) {
	const totalLeaves = 1024
	leaves := make([]string, totalLeaves)
	for i := 0; i < totalLeaves; i++ {
		leaves[i] = Hash(fmt.Sprintf("bench-merkle-leaf-%d", i))
	}
	proofs := make([]PacketMerkleProof, 8)
	for i := range proofs {
		p, err := BuildPacketMerkleProof(leaves, uint64(i*137)%totalLeaves)
		if err != nil {
			b.Fatal(err)
		}
		if err := p.Verify(); err != nil {
			b.Fatal(err)
		}
		proofs[i] = p
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := proofs[i&7].Verify(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPacketStreamReassemble4MiB(b *testing.B) {
	const totalBytes = 4 << 20 // 4 MiB (1024 x 4096-byte packets)
	author := pktNewActor(b)
	payload := pktDeterministicPayload(totalBytes, 77)
	stream, err := BuildPacketStream(author.id, "bench-4mib", PacketKindArtifact, payload, DefaultPacketPayloadBytes, pktBaseTime())
	if err != nil {
		b.Fatal(err)
	}
	manifest, err := stream.Manifest("4MiB benchmark")
	if err != nil {
		b.Fatal(err)
	}
	seal, err := stream.Seal("4MiB benchmark seal")
	if err != nil {
		b.Fatal(err)
	}
	pkts := stream.Packets()

	// Preflight correctness check before starting timer.
	preV, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
	if err != nil {
		b.Fatal(err)
	}
	for _, pkt := range pkts {
		if err := preV.VerifyNext(pkt); err != nil {
			b.Fatal(err)
		}
	}
	if err := preV.VerifySeal(seal); err != nil {
		b.Fatal(err)
	}
	var preBuf bytes.Buffer
	preBuf.Grow(totalBytes)
	if n, err := preV.Reassemble(&preBuf); err != nil || n != totalBytes || !bytes.Equal(preBuf.Bytes(), payload) {
		b.Fatalf("preflight Reassemble failed: n=%d err=%v eq=%v", n, err, bytes.Equal(preBuf.Bytes(), payload))
	}

	b.SetBytes(totalBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		v, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
		if err != nil {
			b.Fatal(err)
		}
		for _, pkt := range pkts {
			if err := v.VerifyNext(pkt); err != nil {
				b.Fatal(err)
			}
		}
		if err := v.VerifySeal(seal); err != nil {
			b.Fatal(err)
		}
		n, err := v.Reassemble(io.Discard)
		if err != nil {
			b.Fatal(err)
		}
		if n != totalBytes {
			b.Fatalf("Reassemble wrote %d bytes, want %d", n, totalBytes)
		}
	}
}
