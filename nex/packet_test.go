package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type pktActor struct {
	id  Identity
	pub Public
}

func pktNewActor(tb testing.TB) pktActor {
	tb.Helper()
	id, err := NewIdentity()
	if err != nil {
		tb.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		tb.Fatalf("id.Public: %v", err)
	}
	return pktActor{id: id, pub: pub}
}

func pktDeterministicPayload(n int, seed byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((uint32(i)*131 + uint32(seed)*17 + uint32(i>>8)) & 0xff)
	}
	return out
}

func pktBaseTime() time.Time {
	return time.Date(2026, 12, 13, 1, 20, 0, 123456789, time.UTC)
}

func pktAssertBoundError(t *testing.T, err error, wantSentinel error, wantField string, wantActual, wantLimit int64) *ValidationError {
	t.Helper()
	ve := assertValidationError(t, err, wantSentinel, wantField)
	if ve.Actual != wantActual || ve.Limit != wantLimit {
		t.Fatalf("bounds mismatch for %s (%v): actual=%d limit=%d, want actual=%d limit=%d",
			wantField, err, ve.Actual, ve.Limit, wantActual, wantLimit)
	}
	return ve
}

func pktCopyPacket(p SignedPacket) SignedPacket {
	return cloneSignedPacket(p)
}

type pktShortWriter struct {
	failAfter int
	err       error
	written   int
}

func (w *pktShortWriter) Write(p []byte) (int, error) {
	if w.written >= w.failAfter {
		return 0, w.err
	}
	rem := w.failAfter - w.written
	if rem < len(p) {
		w.written += rem
		return rem, w.err
	}
	w.written += len(p)
	return len(p), nil
}

func TestPacketDomainSeparatorsAndGenesisHash(t *testing.T) {
	t.Parallel()

	domains := []struct {
		name  string
		value string
	}{
		{"PacketSignatureDomain", PacketSignatureDomain},
		{"PacketGenesisDomain", PacketGenesisDomain},
		{"PacketMerkleLeafDomain", PacketMerkleLeafDomain},
		{"PacketMerkleNodeDomain", PacketMerkleNodeDomain},
		{"PacketManifestSigDomain", PacketManifestSigDomain},
		{"PacketSealRootDomain", PacketSealRootDomain},
		{"PacketSealSigDomain", PacketSealSigDomain},
		{"packetHashDomain", packetHashDomain},
		{"packetMerkleRootDomain", packetMerkleRootDomain},
	}
	seen := make(map[string]string, len(domains))
	for _, d := range domains {
		if !strings.HasSuffix(d.value, "\x00") {
			t.Fatalf("%s (%q) must terminate with NUL separator", d.name, d.value)
		}
		if prev, dup := seen[d.value]; dup {
			t.Fatalf("duplicate domain separator between %s and %s: %q", prev, d.name, d.value)
		}
		seen[d.value] = d.name
	}

	a1 := pktNewActor(t)
	a2 := pktNewActor(t)

	g1, err := PacketGenesisHash("stream-alpha", PacketKindWork, a1.pub.ID())
	if err != nil {
		t.Fatalf("PacketGenesisHash: %v", err)
	}
	// Verify exact domain-separated JSON formula.
	rawJSON, err := json.Marshal(struct {
		StreamID string     `json:"stream_id"`
		Kind     PacketKind `json:"kind"`
		AuthorID string     `json:"author_id"`
	}{
		StreamID: "stream-alpha",
		Kind:     PacketKindWork,
		AuthorID: a1.pub.ID(),
	})
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(PacketGenesisDomain))
	_, _ = h.Write(rawJSON)
	wantG1 := hex.EncodeToString(h.Sum(nil))
	if g1 != wantG1 {
		t.Fatalf("PacketGenesisHash = %s, want %s", g1, wantG1)
	}

	// Changing any input (stream_id, kind, author_id) yields a distinct genesis hash.
	gDiffStream, err := PacketGenesisHash("stream-beta", PacketKindWork, a1.pub.ID())
	if err != nil {
		t.Fatal(err)
	}
	gDiffKind, err := PacketGenesisHash("stream-alpha", PacketKindReview, a1.pub.ID())
	if err != nil {
		t.Fatal(err)
	}
	gDiffAuthor, err := PacketGenesisHash("stream-alpha", PacketKindWork, a2.pub.ID())
	if err != nil {
		t.Fatal(err)
	}
	if g1 == gDiffStream || g1 == gDiffKind || g1 == gDiffAuthor || gDiffStream == gDiffKind {
		t.Fatalf("expected distinct genesis hashes across stream/kind/author tuples")
	}

	// Cross-domain non-interchangeability: signing a packet under PacketManifestSigDomain
	// or omitting PacketSignatureDomain must fail VerifyPacket.
	pkt := SignedPacket{
		Version:        PacketVersionV1,
		StreamID:       "stream-dom",
		Kind:           PacketKindAudit,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: g1,
		PayloadBytes:   []byte("domain-check"),
		AuthorID:       a1.pub.ID(),
		CreatedAtUTC:   pktBaseTime().Format(time.RFC3339Nano),
	}
	sum := sha256.Sum256(pkt.PayloadBytes)
	pkt.PayloadSHA256 = hex.EncodeToString(sum[:])

	body, err := packetBodyBytes(pkt)
	if err != nil {
		t.Fatal(err)
	}
	wrongDomainMsg := append([]byte(PacketManifestSigDomain), body...)
	pkt.Signature = ed25519.Sign(a1.id.Signing, wrongDomainMsg)
	assertValidationError(t, VerifyPacket(a1.pub, pkt), ErrPacketSignature, "signature")

	rawBodyMsg := append([]byte(nil), body...)
	pkt.Signature = ed25519.Sign(a1.id.Signing, rawBodyMsg)
	assertValidationError(t, VerifyPacket(a1.pub, pkt), ErrPacketSignature, "signature")

	// Verify SealRoot and SealSig domain separation (signing seal payload under PacketManifestSigDomain fails).
	seal := PacketStreamSeal{
		StreamID:        "stream-dom",
		Kind:            PacketKindAudit,
		TotalPackets:    1,
		TotalBytes:      12,
		FinalPacketHash: Hash("final"),
		MerkleRoot:      Hash("merkle"),
		AuthorID:        a1.pub.ID(),
	}
	sealRoot, err := ComputePacketSealRoot(seal)
	if err != nil {
		t.Fatal(err)
	}
	seal.SealedRootDigest = sealRoot
	sealMsg, err := packetSealSigningBytes(seal)
	if err != nil {
		t.Fatal(err)
	}
	// Replace PacketSealSigDomain prefix with PacketManifestSigDomain.
	badSealMsg := append([]byte(PacketManifestSigDomain), sealMsg[len(PacketSealSigDomain):]...)
	seal.Signature = ed25519.Sign(a1.id.Signing, badSealMsg)
	assertValidationError(t, VerifyPacketStreamSeal(a1.pub, seal), ErrPacketSeal, "signature")
}

func TestPacketLiveStreamingEmptyAndMultiChunk(t *testing.T) {
	t.Parallel()

	author := pktNewActor(t)
	baseTS := pktBaseTime()

	t.Run("bounded_empty_nil_and_empty_slice", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name    string
			payload []byte
		}{
			{"nil", nil},
			{"empty_slice", []byte{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b, err := BuildPacketStream(author.id, "stream-empty-"+tc.name, PacketKindWork, tc.payload, 0, baseTS)
				if err != nil {
					t.Fatalf("BuildPacketStream: %v", err)
				}
				pkts := b.Packets()
				if len(pkts) != 1 {
					t.Fatalf("len(Packets) = %d, want 1", len(pkts))
				}
				if pkts[0].Seq != 0 || pkts[0].TotalPackets != 1 || len(pkts[0].PayloadBytes) != 0 {
					t.Fatalf("unexpected empty packet: %+v", pkts[0])
				}
				genesis, err := PacketGenesisHash("stream-empty-"+tc.name, PacketKindWork, author.pub.ID())
				if err != nil {
					t.Fatal(err)
				}
				if pkts[0].PrevPacketHash != genesis {
					t.Fatalf("seq 0 PrevPacketHash = %s, want genesis %s", pkts[0].PrevPacketHash, genesis)
				}
				manifest, err := b.Manifest("empty payload stream")
				if err != nil {
					t.Fatalf("Manifest: %v", err)
				}
				if manifest.TotalPackets != 1 || manifest.TotalBytes != 0 {
					t.Fatalf("unexpected manifest totals: %+v", manifest)
				}
				seal, err := b.Seal("empty stream seal")
				if err != nil {
					t.Fatalf("Seal: %v", err)
				}
				v, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
				if err != nil {
					t.Fatalf("NewPacketStreamVerifierFromManifest: %v", err)
				}
				if err := v.VerifyNext(pkts[0]); err != nil {
					t.Fatalf("VerifyNext: %v", err)
				}
				if !v.Complete() {
					t.Fatal("expected Complete()=true for 1-packet bounded stream")
				}
				if err := v.VerifySeal(seal); err != nil {
					t.Fatalf("VerifySeal: %v", err)
				}
				var out bytes.Buffer
				n, err := v.Reassemble(&out)
				if err != nil {
					t.Fatalf("Reassemble: %v", err)
				}
				if n != 0 || out.Len() != 0 {
					t.Fatalf("Reassemble wrote %d bytes (%q), want 0", n, out.Bytes())
				}
			})
		}
	})

	t.Run("live_0_byte_stream_and_seal", func(t *testing.T) {
		t.Parallel()
		const streamID = "live-empty-0"
		b, err := NewPacketStreamBuilder(author.id, streamID, PacketKindArtifact, 0, 0)
		if err != nil {
			t.Fatalf("NewPacketStreamBuilder: %v", err)
		}
		pkt0, err := b.AppendPacket(nil, baseTS)
		if err != nil {
			t.Fatalf("AppendPacket(nil): %v", err)
		}
		if pkt0.TotalPackets != 0 || pkt0.Seq != 0 {
			t.Fatalf("unexpected live packet metadata: %+v", pkt0)
		}
		seal, err := b.Seal("live 0-byte seal")
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		v, err := NewPacketStreamVerifier(author.pub, streamID, PacketKindArtifact, 0)
		if err != nil {
			t.Fatalf("NewPacketStreamVerifier: %v", err)
		}
		if got := v.MissingRanges(); got != nil {
			t.Fatalf("live MissingRanges() = %+v, want nil", got)
		}
		if err := v.VerifyNext(pkt0); err != nil {
			t.Fatalf("VerifyNext: %v", err)
		}
		if v.Complete() {
			t.Fatal("live stream must not report Complete() before VerifySeal")
		}
		var out bytes.Buffer
		if _, err := v.Reassemble(&out); !errors.Is(err, ErrPacketStream) {
			t.Fatalf("unsealed live Reassemble err = %v, want ErrPacketStream", err)
		}
		if err := v.VerifySeal(seal); err != nil {
			t.Fatalf("VerifySeal: %v", err)
		}
		if !v.Complete() {
			t.Fatal("expected live stream Complete()=true after VerifySeal")
		}
		n, err := v.Reassemble(&out)
		if err != nil {
			t.Fatalf("Reassemble after seal: %v", err)
		}
		if n != 0 || out.Len() != 0 {
			t.Fatalf("got %d bytes, want 0", n)
		}
	})

	t.Run("live_multi_chunk_streaming_seal_and_reassemble", func(t *testing.T) {
		t.Parallel()
		const streamID = "live-multi-chunk"
		b, err := NewPacketStreamBuilder(author.id, streamID, PacketKindTranscript, 0, 0)
		if err != nil {
			t.Fatalf("NewPacketStreamBuilder: %v", err)
		}
		chunks := [][]byte{
			pktDeterministicPayload(17, 1),
			{}, // 0-byte intermediate heartbeat/frame
			pktDeterministicPayload(DefaultPacketPayloadBytes+513, 2), // allowed when chunkSize==0 (up to MaxPacketPayloadBytes)
			pktDeterministicPayload(MaxPacketPayloadBytes, 3),
			pktDeterministicPayload(99, 4),
		}
		var expected bytes.Buffer
		genesis, err := PacketGenesisHash(streamID, PacketKindTranscript, author.pub.ID())
		if err != nil {
			t.Fatal(err)
		}
		var prevHash string
		for i, ch := range chunks {
			expected.Write(ch)
			pkt, err := b.AppendPacket(ch, baseTS.Add(time.Duration(i)*time.Millisecond))
			if err != nil {
				t.Fatalf("AppendPacket(%d): %v", i, err)
			}
			if pkt.TotalPackets != 0 || pkt.Seq != uint64(i) {
				t.Fatalf("pkt[%d] seq/total = (%d, %d), want (%d, 0)", i, pkt.Seq, pkt.TotalPackets, i)
			}
			if i == 0 && pkt.PrevPacketHash != genesis {
				t.Fatalf("pkt[0].PrevPacketHash = %s, want genesis %s", pkt.PrevPacketHash, genesis)
			}
			if i > 0 && pkt.PrevPacketHash != prevHash {
				t.Fatalf("pkt[%d].PrevPacketHash = %s, want %s", i, pkt.PrevPacketHash, prevHash)
			}
			prevHash = pkt.PacketHash()
		}

		seal, err := b.Seal("live multi-chunk final")
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		if err := VerifyPacketStreamSeal(author.pub, seal); err != nil {
			t.Fatalf("VerifyPacketStreamSeal: %v", err)
		}
		// Subsequent builder AppendPacket and Seal fail closed with ErrPacketSeal.
		_, err = b.AppendPacket([]byte("late"), baseTS.Add(10*time.Second))
		assertValidationError(t, err, ErrPacketSeal, "sealed")
		_, err = b.Seal("double seal")
		assertValidationError(t, err, ErrPacketSeal, "sealed")

		v, err := NewPacketStreamVerifier(author.pub, streamID, PacketKindTranscript, 0)
		if err != nil {
			t.Fatalf("NewPacketStreamVerifier: %v", err)
		}
		pkts := b.Packets()
		// VerifyPacketAt is rejected on live verifiers.
		proof0, err := b.ProofAt(0)
		if err != nil {
			t.Fatalf("ProofAt(0): %v", err)
		}
		assertValidationError(t, v.VerifyPacketAt(pkts[0], proof0), ErrPacketStream, "total_packets")

		for i, pkt := range pkts {
			if err := v.VerifyNext(pkt); err != nil {
				t.Fatalf("VerifyNext(%d): %v", i, err)
			}
			if !v.HasSeq(uint64(i)) {
				t.Fatalf("HasSeq(%d) = false", i)
			}
			if v.ReceivedCount() != uint64(i+1) {
				t.Fatalf("ReceivedCount() = %d, want %d", v.ReceivedCount(), i+1)
			}
			if v.Complete() {
				t.Fatalf("Complete() = true at pkt %d before VerifySeal", i)
			}
		}

		var out bytes.Buffer
		assertValidationError(t, func() error {
			_, err := v.Reassemble(&out)
			return err
		}(), ErrPacketStream, "complete")

		if err := v.VerifySeal(seal); err != nil {
			t.Fatalf("VerifySeal: %v", err)
		}
		if !v.Complete() {
			t.Fatal("Complete() = false after VerifySeal")
		}
		// Double VerifySeal and post-seal VerifyNext fail closed.
		assertValidationError(t, v.VerifySeal(seal), ErrPacketSeal, "sealed")
		assertValidationError(t, v.VerifyNext(pkts[0]), ErrPacketSeal, "sealed")

		written, err := v.Reassemble(&out)
		if err != nil {
			t.Fatalf("Reassemble: %v", err)
		}
		if written != int64(expected.Len()) || !bytes.Equal(out.Bytes(), expected.Bytes()) {
			t.Fatalf("Reassemble mismatch: wrote %d bytes (want %d), exactMatch=%v",
				written, expected.Len(), bytes.Equal(out.Bytes(), expected.Bytes()))
		}
	})
}

func TestPacketOutOfOrderMerkleVerificationCounts(t *testing.T) {
	t.Parallel()

	author := pktNewActor(t)
	baseTS := pktBaseTime()

	counts := []int{1, 2, 3, 7, 16, 1000}
	for _, count := range counts {
		count := count
		t.Run(fmt.Sprintf("packets_%d", count), func(t *testing.T) {
			t.Parallel()

			streamID := fmt.Sprintf("ooo-stream-%d", count)
			const chunkSize = 256
			b, err := NewPacketStreamBuilder(author.id, streamID, PacketKindBundle, uint64(count), chunkSize)
			if err != nil {
				t.Fatalf("NewPacketStreamBuilder: %v", err)
			}
			var wantBuf bytes.Buffer
			for i := 0; i < count; i++ {
				sz := 1 + ((i*53 + count*7) % chunkSize)
				chunk := pktDeterministicPayload(sz, byte(i))
				wantBuf.Write(chunk)
				if _, err := b.AppendPacket(chunk, baseTS.Add(time.Duration(i)*time.Millisecond)); err != nil {
					t.Fatalf("AppendPacket(%d): %v", i, err)
				}
			}

			manifest, err := b.Manifest(fmt.Sprintf("manifest-%d", count))
			if err != nil {
				t.Fatalf("Manifest: %v", err)
			}
			seal, err := b.Seal(fmt.Sprintf("seal-%d", count))
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			pkts := b.Packets()
			proofs := make([]PacketMerkleProof, count)
			for i := 0; i < count; i++ {
				p, err := b.ProofAt(uint64(i))
				if err != nil {
					t.Fatalf("ProofAt(%d): %v", i, err)
				}
				if err := p.Verify(); err != nil {
					t.Fatalf("proof[%d].Verify(): %v", i, err)
				}
				proofs[i] = p
			}

			// Deterministic non-sequential permutation (reverse + interleaved stride).
			order := make([]int, count)
			for i := 0; i < count; i++ {
				order[i] = i
			}
			if count > 1 {
				// Deterministic shuffle via LCG so all indices are visited out of order.
				state := uint64(count)*6364136223846793005 + 1442695040888963407
				for i := count - 1; i > 0; i-- {
					state = state*6364136223846793005 + 1442695040888963407
					j := int(state % uint64(i+1))
					order[i], order[j] = order[j], order[i]
				}
				if order[0] == 0 {
					order[0], order[count-1] = order[count-1], order[0]
				}
			}

			for _, withManifest := range []bool{true, false} {
				modeName := "manifestless"
				var v *PacketStreamVerifier
				if withManifest {
					modeName = "manifest"
					v, err = NewPacketStreamVerifierFromManifest(author.pub, manifest)
				} else {
					v, err = NewPacketStreamVerifier(author.pub, streamID, PacketKindBundle, uint64(count))
				}
				if err != nil {
					t.Fatalf("%s NewPacketStreamVerifier: %v", modeName, err)
				}

				initMissing := v.MissingRanges()
				wantInit := []PacketSeqRange{{Start: 0, End: uint64(count - 1)}}
				if !slices.Equal(initMissing, wantInit) {
					t.Fatalf("%s initial MissingRanges() = %+v, want %+v", modeName, initMissing, wantInit)
				}

				seen := make([]bool, count)
				for step, idx := range order {
					if err := v.VerifyPacketAt(pkts[idx], proofs[idx]); err != nil {
						t.Fatalf("%s VerifyPacketAt(step=%d, seq=%d): %v", modeName, step, idx, err)
					}
					seen[idx] = true
					if !v.HasSeq(uint64(idx)) {
						t.Fatalf("%s HasSeq(%d) = false after VerifyPacketAt", modeName, idx)
					}
					if v.ReceivedCount() != uint64(step+1) {
						t.Fatalf("%s ReceivedCount() = %d, want %d", modeName, v.ReceivedCount(), step+1)
					}
					isLast := step == count-1
					if v.Complete() != isLast {
						t.Fatalf("%s Complete() = %v at step %d/%d", modeName, v.Complete(), step+1, count)
					}
					// Check MissingRanges at strategic checkpoints (first, middle, penultimate, final).
					if step == 0 || step == count/2 || step == count-2 || isLast {
						gotRanges := v.MissingRanges()
						wantRanges := expectedMissingRanges(seen)
						if !slices.Equal(gotRanges, wantRanges) {
							t.Fatalf("%s MissingRanges mismatch at step %d: got=%+v want=%+v",
								modeName, step, gotRanges, wantRanges)
						}
					}
				}

				if err := v.VerifySeal(seal); err != nil {
					t.Fatalf("%s VerifySeal: %v", modeName, err)
				}
				var reassembled bytes.Buffer
				n, err := v.Reassemble(&reassembled)
				if err != nil {
					t.Fatalf("%s Reassemble: %v", modeName, err)
				}
				if n != int64(wantBuf.Len()) || !bytes.Equal(reassembled.Bytes(), wantBuf.Bytes()) {
					t.Fatalf("%s Reassemble mismatch: got %d bytes, want %d", modeName, n, wantBuf.Len())
				}
			}
		})
	}
}

func expectedMissingRanges(seen []bool) []PacketSeqRange {
	var ranges []PacketSeqRange
	inRange := false
	var start uint64
	for i, ok := range seen {
		if !ok {
			if !inRange {
				inRange = true
				start = uint64(i)
			}
		} else if inRange {
			ranges = append(ranges, PacketSeqRange{Start: start, End: uint64(i - 1)})
			inRange = false
		}
	}
	if inRange {
		ranges = append(ranges, PacketSeqRange{Start: start, End: uint64(len(seen) - 1)})
	}
	return ranges
}

func TestPacketMissingRangesBitsetBoundaryAndSparse(t *testing.T) {
	t.Parallel()

	author := pktNewActor(t)
	baseTS := pktBaseTime()

	// Exactly 130 packets crosses multiple 64-bit bitset word boundaries (64, 128).
	const total = 130
	b, err := BuildPacketStream(author.id, "bitset-boundary", PacketKindWork, pktDeterministicPayload(total*32, 9), 32, baseTS)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := b.Manifest("")
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
	if err != nil {
		t.Fatal(err)
	}
	pkts := b.Packets()
	// Deliver seqs 0, 63, 64, 127, 128, 129 to exercise word boundaries and partial final word.
	deliver := []int{64, 0, 128, 63, 129, 127}
	for _, idx := range deliver {
		proof, err := b.ProofAt(uint64(idx))
		if err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyPacketAt(pkts[idx], proof); err != nil {
			t.Fatalf("VerifyPacketAt(%d): %v", idx, err)
		}
	}
	wantRanges := []PacketSeqRange{
		{Start: 1, End: 62},
		{Start: 65, End: 126},
	}
	if got := v.MissingRanges(); !slices.Equal(got, wantRanges) {
		t.Fatalf("MissingRanges() = %+v, want %+v", got, wantRanges)
	}

	// Sparse path (> packetSlotSliceThreshold = 4096): verify MissingRanges works before and after sparse inserts.
	const sparseTotal = packetSlotSliceThreshold + 75 // 4171
	vs, err := NewPacketStreamVerifier(author.pub, "sparse-stream", PacketKindWork, sparseTotal)
	if err != nil {
		t.Fatal(err)
	}
	if got := vs.MissingRanges(); !slices.Equal(got, []PacketSeqRange{{Start: 0, End: sparseTotal - 1}}) {
		t.Fatalf("sparse initial MissingRanges() = %+v", got)
	}
	leaves := make([]string, sparseTotal)
	pktAt100, err := SignPacket(author.id, SignedPacket{
		Version:      PacketVersionV1,
		StreamID:     "sparse-stream",
		Kind:         PacketKindWork,
		Seq:          100,
		TotalPackets: sparseTotal,
		PayloadBytes: []byte("sparse-100"),
		CreatedAtUTC: baseTS.Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range leaves {
		if i == 100 {
			leaves[i] = pktAt100.PacketHash()
		} else {
			leaves[i] = Hash(fmt.Sprintf("dummy-leaf-%d", i))
		}
	}
	proof100, err := BuildPacketMerkleProof(leaves, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := vs.VerifyPacketAt(pktAt100, proof100); err != nil {
		t.Fatalf("sparse VerifyPacketAt(100): %v", err)
	}
	wantSparse := []PacketSeqRange{
		{Start: 0, End: 99},
		{Start: 101, End: sparseTotal - 1},
	}
	if got := vs.MissingRanges(); !slices.Equal(got, wantSparse) {
		t.Fatalf("sparse MissingRanges() after seq 100 = %+v, want %+v", got, wantSparse)
	}
}

func TestPacketConcurrentVerifyAndBuildRace(t *testing.T) {
	t.Parallel()

	author := pktNewActor(t)
	baseTS := pktBaseTime()

	// 1. Concurrent PacketStreamBuilder writes + reads.
	const total = 128
	b, err := NewPacketStreamBuilder(author.id, "race-builder", PacketKindAudit, total, 128)
	if err != nil {
		t.Fatal(err)
	}
	var buildWG sync.WaitGroup
	buildErrCh := make(chan error, total)
	for g := 0; g < 4; g++ {
		buildWG.Add(1)
		go func(gid int) {
			defer buildWG.Done()
			for i := 0; i < total/4; i++ {
				chunk := pktDeterministicPayload(64, byte(gid*32+i))
				if _, err := b.AppendPacket(chunk, baseTS); err != nil {
					buildErrCh <- fmt.Errorf("goroutine %d iter %d: %w", gid, i, err)
					return
				}
				_ = b.Packets()
				_ = b.LeafHashes()
			}
		}(g)
	}
	buildWG.Wait()
	close(buildErrCh)
	for err := range buildErrCh {
		t.Fatal(err)
	}

	pkts := b.Packets()
	if len(pkts) != total {
		t.Fatalf("concurrent builder produced %d packets, want %d", len(pkts), total)
	}
	// Reassemble expected bytes from canonical packet order (0..total-1).
	var expected bytes.Buffer
	for _, p := range pkts {
		expected.Write(p.PayloadBytes)
	}
	manifest, err := b.Manifest("race test")
	if err != nil {
		t.Fatalf("Manifest: %v", err)
	}
	seal, err := b.Seal("race seal")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	proofs := make([]PacketMerkleProof, total)
	for i := 0; i < total; i++ {
		p, err := b.ProofAt(uint64(i))
		if err != nil {
			t.Fatalf("ProofAt(%d): %v", i, err)
		}
		proofs[i] = p
	}

	// 2. Concurrent VerifyPacketAt across workers + concurrent observers under -race.
	v, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 8
	var verifyWG sync.WaitGroup
	errCh := make(chan error, total)
	for w := 0; w < workers; w++ {
		verifyWG.Add(1)
		go func(wid int) {
			defer verifyWG.Done()
			// Reverse stride to force heavy out-of-order interleaving.
			for i := total - 1 - wid; i >= 0; i -= workers {
				if err := v.VerifyPacketAt(pkts[i], proofs[i]); err != nil {
					errCh <- fmt.Errorf("worker %d seq %d: %w", wid, i, err)
					return
				}
				_ = v.HasSeq(uint64(i))
				_ = v.ReceivedCount()
				_ = v.Complete()
				_ = v.MissingRanges()
			}
		}(w)
	}
	verifyWG.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if !v.Complete() || v.ReceivedCount() != total || len(v.MissingRanges()) != 0 {
		t.Fatalf("post-race verifier state inconsistent: complete=%v received=%d missing=%+v",
			v.Complete(), v.ReceivedCount(), v.MissingRanges())
	}
	if err := v.VerifySeal(seal); err != nil {
		t.Fatalf("VerifySeal: %v", err)
	}
	var got bytes.Buffer
	if _, err := v.Reassemble(&got); err != nil {
		t.Fatalf("Reassemble: %v", err)
	}
	if !bytes.Equal(got.Bytes(), expected.Bytes()) {
		t.Fatal("reassembled bytes mismatch after concurrent VerifyPacketAt")
	}
}

func TestPacketManifestlessMixedVerifyEquivocationRejection(t *testing.T) {
	t.Parallel()

	author := pktNewActor(t)
	baseTS := pktBaseTime()
	const streamID = "equivocation-stream"

	buildPair := func(n uint64, label string) ([]SignedPacket, []PacketMerkleProof, PacketStreamSeal) {
		b, err := NewPacketStreamBuilder(author.id, streamID, PacketKindWork, n, 64)
		if err != nil {
			t.Fatal(err)
		}
		for i := uint64(0); i < n; i++ {
			if _, err := b.AppendPacket([]byte(fmt.Sprintf("%s-chunk-%d", label, i)), baseTS.Add(time.Duration(i)*time.Second)); err != nil {
				t.Fatal(err)
			}
		}
		pkts := b.Packets()
		proofs := make([]PacketMerkleProof, n)
		for i := uint64(0); i < n; i++ {
			p, err := b.ProofAt(i)
			if err != nil {
				t.Fatal(err)
			}
			proofs[i] = p
		}
		seal, err := b.Seal(label)
		if err != nil {
			t.Fatal(err)
		}
		return pkts, proofs, seal
	}

	pktsA, proofsA, sealA := buildPair(4, "branch-A")
	pktsB, proofsB, _ := buildPair(4, "branch-B")

	t.Run("verify_next_A_then_verify_packet_at_B_fails_on_final_packet", func(t *testing.T) {
		t.Parallel()
		v, err := NewPacketStreamVerifier(author.pub, streamID, PacketKindWork, 4)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyNext(pktsA[0]); err != nil {
			t.Fatalf("VerifyNext(A0): %v", err)
		}
		if err := v.VerifyNext(pktsA[1]); err != nil {
			t.Fatalf("VerifyNext(A1): %v", err)
		}
		// B2 does not touch seq 1 yet if we only checked seq 2, except checkNeighborLinksLocked
		// sees A1's hash vs B2.PrevPacketHash (B1's hash) and catches broken prev_packet_hash!
		// Even with PrevPacketHash cleared (allowed for bounded packets), Merkle root check at final packet catches equivocation.
		assertValidationError(t, v.VerifyPacketAt(pktsB[2], proofsB[2]), ErrPacketPrevHash, "prev_packet_hash")

		// Build equivocating bounded packets WITHOUT PrevPacketHash to prove Merkle root alone catches it.
		bNoPrevA := make([]SignedPacket, 4)
		bNoPrevB := make([]SignedPacket, 4)
		hashesA := make([]string, 4)
		hashesB := make([]string, 4)
		for i := uint64(0); i < 4; i++ {
			pa, err := SignPacket(author.id, SignedPacket{
				Version:      PacketVersionV1,
				StreamID:     streamID,
				Kind:         PacketKindWork,
				Seq:          i,
				TotalPackets: 4,
				PayloadBytes: []byte(fmt.Sprintf("noprev-A-%d", i)),
				CreatedAtUTC: baseTS.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			})
			if err != nil {
				t.Fatal(err)
			}
			pb, err := SignPacket(author.id, SignedPacket{
				Version:      PacketVersionV1,
				StreamID:     streamID,
				Kind:         PacketKindWork,
				Seq:          i,
				TotalPackets: 4,
				PayloadBytes: []byte(fmt.Sprintf("noprev-B-%d", i)),
				CreatedAtUTC: baseTS.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			})
			if err != nil {
				t.Fatal(err)
			}
			bNoPrevA[i], bNoPrevB[i] = pa, pb
			hashesA[i], hashesB[i] = pa.PacketHash(), pb.PacketHash()
		}
		pNoPrevB2, err := BuildPacketMerkleProof(hashesB, 2)
		if err != nil {
			t.Fatal(err)
		}
		pNoPrevB3, err := BuildPacketMerkleProof(hashesB, 3)
		if err != nil {
			t.Fatal(err)
		}

		v2, err := NewPacketStreamVerifier(author.pub, streamID, PacketKindWork, 4)
		if err != nil {
			t.Fatal(err)
		}
		if err := v2.VerifyNext(bNoPrevA[0]); err != nil {
			t.Fatal(err)
		}
		if err := v2.VerifyNext(bNoPrevA[1]); err != nil {
			t.Fatal(err)
		}
		if err := v2.VerifyPacketAt(bNoPrevB[2], pNoPrevB2); err != nil {
			t.Fatal(err)
		}
		err = v2.VerifyPacketAt(bNoPrevB[3], pNoPrevB3)
		assertValidationError(t, err, ErrPacketMerkleProof, "merkle_root")
		if v2.Complete() {
			t.Fatal("equivocating stream must never become Complete()")
		}
		var out bytes.Buffer
		if _, err := v2.Reassemble(&out); !errors.Is(err, ErrPacketStream) {
			t.Fatalf("Reassemble on rejected equivocation = %v, want ErrPacketStream", err)
		}

		// Also test VerifyPacketAt(B2) first, then VerifyNext(A0), VerifyNext(A1), VerifyNext(A3) -> rejected in VerifyNext.
		v3, err := NewPacketStreamVerifier(author.pub, streamID, PacketKindWork, 4)
		if err != nil {
			t.Fatal(err)
		}
		if err := v3.VerifyPacketAt(bNoPrevB[2], pNoPrevB2); err != nil {
			t.Fatal(err)
		}
		if err := v3.VerifyNext(bNoPrevA[0]); err != nil {
			t.Fatal(err)
		}
		if err := v3.VerifyNext(bNoPrevA[1]); err != nil {
			t.Fatal(err)
		}
		err = v3.VerifyNext(bNoPrevA[3])
		assertValidationError(t, err, ErrPacketMerkleProof, "merkle_root")
		if v3.Complete() {
			t.Fatal("equivocating stream v3 must never become Complete()")
		}
	})

	t.Run("two_different_roots_via_verify_packet_at_rejected_immediately", func(t *testing.T) {
		t.Parallel()
		v, err := NewPacketStreamVerifier(author.pub, streamID, PacketKindWork, 4)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyPacketAt(pktsA[0], proofsA[0]); err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, v.VerifyPacketAt(pktsB[3], proofsB[3]), ErrPacketMerkleProof, "root")
	})

	t.Run("honest_mixed_verify_next_and_verify_packet_at_succeeds", func(t *testing.T) {
		t.Parallel()
		v, err := NewPacketStreamVerifier(author.pub, streamID, PacketKindWork, 4)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyNext(pktsA[0]); err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyPacketAt(pktsA[2], proofsA[2]); err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyPacketAt(pktsA[1], proofsA[1]); err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyNext(pktsA[3]); err != nil {
			t.Fatal(err)
		}
		if !v.Complete() {
			t.Fatal("expected Complete()=true for honest mixed verification")
		}
		if err := v.VerifySeal(sealA); err != nil {
			t.Fatalf("VerifySeal: %v", err)
		}
		var out bytes.Buffer
		if _, err := v.Reassemble(&out); err != nil {
			t.Fatalf("Reassemble: %v", err)
		}
		want := "branch-A-chunk-0branch-A-chunk-1branch-A-chunk-2branch-A-chunk-3"
		if out.String() != want {
			t.Fatalf("Reassemble = %q, want %q", out.String(), want)
		}
	})
}

func TestPacketAdversarialTamperingAndValidationErrors(t *testing.T) {
	t.Parallel()

	author := pktNewActor(t)
	attacker := pktNewActor(t)
	baseTS := pktBaseTime()

	b, err := BuildPacketStream(author.id, "adv-stream", PacketKindReview, pktDeterministicPayload(600, 5), 200, baseTS)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := b.Manifest("adv summary")
	if err != nil {
		t.Fatal(err)
	}
	seal, err := b.Seal("adv seal")
	if err != nil {
		t.Fatal(err)
	}
	pkts := b.Packets()
	proof0, err := b.ProofAt(0)
	if err != nil {
		t.Fatal(err)
	}
	proof1, err := b.ProofAt(1)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("single_bit_payload_and_signature_tamper", func(t *testing.T) {
		t.Parallel()
		// 1. Flip 1 bit in PayloadBytes without updating PayloadSHA256.
		tamperedPayload := pktCopyPacket(pkts[0])
		tamperedPayload.PayloadBytes[0] ^= 0x01
		assertValidationError(t, VerifyPacket(author.pub, tamperedPayload), ErrPacketPayloadDigest, "payload_sha256")

		// 2. Flip 1 bit in PayloadBytes AND recompute PayloadSHA256 -> caught by Ed25519 signature.
		rehashed := pktCopyPacket(pkts[0])
		rehashed.PayloadBytes[len(rehashed.PayloadBytes)-1] ^= 0x80
		sum := sha256.Sum256(rehashed.PayloadBytes)
		rehashed.PayloadSHA256 = hex.EncodeToString(sum[:])
		assertValidationError(t, VerifyPacket(author.pub, rehashed), ErrPacketSignature, "signature")

		// 3. Flip 1 bit in Signature.
		badSig := pktCopyPacket(pkts[0])
		badSig.Signature[len(badSig.Signature)-1] ^= 0x01
		assertValidationError(t, VerifyPacket(author.pub, badSig), ErrPacketSignature, "signature")

		// 4. Truncated signature triggers structured bound error (actual=63, limit=64).
		shortSig := pktCopyPacket(pkts[0])
		shortSig.Signature = shortSig.Signature[:ed25519.SignatureSize-1]
		pktAssertBoundError(t, VerifyPacket(author.pub, shortSig), ErrPacketSignature, "signature", 63, 64)
	})

	t.Run("swapped_seq_and_out_of_bounds_seq", func(t *testing.T) {
		t.Parallel()
		swapped0 := pktCopyPacket(pkts[0])
		swapped0.Seq = 1
		assertValidationError(t, VerifyPacket(author.pub, swapped0), ErrPacketSignature, "signature")

		v, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, v.VerifyNext(pkts[1]), ErrPacketSeq, "seq")
		assertValidationError(t, v.VerifyPacketAt(pkts[1], proof0), ErrPacketMerkleProof, "index")
		assertValidationError(t, v.VerifyPacketAt(pkts[0], proof1), ErrPacketMerkleProof, "index")

		// Out-of-bounds seq == total_packets.
		oob := pktCopyPacket(pkts[0])
		oob.Seq = oob.TotalPackets
		_, err = SignPacket(author.id, oob)
		pktAssertBoundError(t, err, ErrPacketSeq, "seq", int64(oob.TotalPackets), int64(oob.TotalPackets))
	})

	t.Run("forged_author_and_wrong_public_key", func(t *testing.T) {
		t.Parallel()
		// SignPacket rejects mismatched AuthorID.
		mismatch := pktCopyPacket(pkts[0])
		mismatch.AuthorID = attacker.pub.ID()
		_, err := SignPacket(author.id, mismatch)
		assertValidationError(t, err, ErrPacketSignature, "author_id")

		// Attacker signs packet claiming honest author's AuthorID.
		forged := pktCopyPacket(pkts[0])
		forged.AuthorID = author.pub.ID()
		msg, err := packetSigningBytes(forged)
		if err != nil {
			t.Fatal(err)
		}
		forged.Signature = ed25519.Sign(attacker.id.Signing, msg)
		assertValidationError(t, VerifyPacket(author.pub, forged), ErrPacketSignature, "signature")

		// Attacker signs packet with attacker AuthorID, verified under honest public key.
		atkPkt, err := SignPacket(attacker.id, SignedPacket{
			Version:      PacketVersionV1,
			StreamID:     "adv-stream",
			Kind:         PacketKindReview,
			Seq:          0,
			TotalPackets: 3,
			PayloadBytes: []byte("attacker"),
			CreatedAtUTC: baseTS.Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, VerifyPacket(author.pub, atkPkt), ErrPacketSignature, "author_id")

		v, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, v.VerifyNext(atkPkt), ErrPacketSignature, "author_id")
		assertValidationError(t, v.VerifyPacketAt(atkPkt, proof0), ErrPacketSignature, "author_id")

		// Invalid identities/public keys fail closed.
		_, err = SignPacket(Identity{}, pkts[0])
		assertValidationError(t, err, ErrPacketSignature, "author")
		assertValidationError(t, VerifyPacket(Public{}, pkts[0]), ErrPacketSignature, "public_key")
		_, err = NewPacketStreamBuilder(Identity{}, "s", PacketKindWork, 1, 64)
		assertValidationError(t, err, ErrPacketSignature, "author")
		_, err = NewPacketStreamVerifier(Public{}, "s", PacketKindWork, 1)
		assertValidationError(t, err, ErrPacketSignature, "public_key")
	})

	t.Run("broken_prev_packet_hash_chain", func(t *testing.T) {
		t.Parallel()
		const streamID = "broken-chain-live"
		lb, err := NewPacketStreamBuilder(author.id, streamID, PacketKindREPLLog, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		lp0, err := lb.AppendPacket([]byte("line-0"), baseTS)
		if err != nil {
			t.Fatal(err)
		}
		lp1, err := lb.AppendPacket([]byte("line-1"), baseTS.Add(time.Second))
		if err != nil {
			t.Fatal(err)
		}

		// Wrong seq 0 genesis hash in live stream.
		wrongGenesis, err := PacketGenesisHash("other-stream", PacketKindREPLLog, author.pub.ID())
		if err != nil {
			t.Fatal(err)
		}
		badSeq0, err := SignPacket(author.id, SignedPacket{
			Version:        PacketVersionV1,
			StreamID:       streamID,
			Kind:           PacketKindREPLLog,
			Seq:            0,
			TotalPackets:   0,
			PrevPacketHash: wrongGenesis,
			PayloadBytes:   []byte("line-0"),
			CreatedAtUTC:   baseTS.Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		lv, err := NewPacketStreamVerifier(author.pub, streamID, PacketKindREPLLog, 0)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, lv.VerifyNext(badSeq0), ErrPacketPrevHash, "prev_packet_hash")

		// Missing PrevPacketHash on live packet fails VerifyPacket itself.
		noPrevLive := pktCopyPacket(lp0)
		noPrevLive.PrevPacketHash = ""
		assertValidationError(t, VerifyPacket(author.pub, noPrevLive), ErrPacketPrevHash, "prev_packet_hash")

		// Wrong seq 1 PrevPacketHash after valid seq 0.
		if err := lv.VerifyNext(lp0); err != nil {
			t.Fatal(err)
		}
		badSeq1, err := SignPacket(author.id, SignedPacket{
			Version:        PacketVersionV1,
			StreamID:       streamID,
			Kind:           PacketKindREPLLog,
			Seq:            1,
			TotalPackets:   0,
			PrevPacketHash: lp0.PrevPacketHash, // pointing to genesis instead of lp0.PacketHash()
			PayloadBytes:   []byte("line-1"),
			CreatedAtUTC:   baseTS.Add(time.Second).Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, lv.VerifyNext(badSeq1), ErrPacketPrevHash, "prev_packet_hash")
		if err := lv.VerifyNext(lp1); err != nil {
			t.Fatalf("valid lp1 should still verify after rejected badSeq1: %v", err)
		}

		// Out-of-order bounded stream catches broken PrevPacketHash when neighbor arrives later.
		genesisB, err := PacketGenesisHash("ooo-broken-chain", PacketKindWork, author.pub.ID())
		if err != nil {
			t.Fatal(err)
		}
		p0, err := SignPacket(author.id, SignedPacket{
			Version:        PacketVersionV1,
			StreamID:       "ooo-broken-chain",
			Kind:           PacketKindWork,
			Seq:            0,
			TotalPackets:   2,
			PrevPacketHash: genesisB,
			PayloadBytes:   []byte("p0"),
			CreatedAtUTC:   baseTS.Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		p1WrongPrev, err := SignPacket(author.id, SignedPacket{
			Version:        PacketVersionV1,
			StreamID:       "ooo-broken-chain",
			Kind:           PacketKindWork,
			Seq:            1,
			TotalPackets:   2,
			PrevPacketHash: Hash("not-p0-hash"),
			PayloadBytes:   []byte("p1"),
			CreatedAtUTC:   baseTS.Add(time.Second).Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		leaves := []string{p0.PacketHash(), p1WrongPrev.PacketHash()}
		pr0, _ := BuildPacketMerkleProof(leaves, 0)
		pr1, _ := BuildPacketMerkleProof(leaves, 1)
		bv, err := NewPacketStreamVerifier(author.pub, "ooo-broken-chain", PacketKindWork, 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := bv.VerifyPacketAt(p1WrongPrev, pr1); err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, bv.VerifyPacketAt(p0, pr0), ErrPacketPrevHash, "prev_packet_hash")
	})

	t.Run("duplicate_replay_and_cross_stream_packets", func(t *testing.T) {
		t.Parallel()
		v, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyNext(pkts[0]); err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, v.VerifyNext(pkts[0]), ErrPacketSeq, "seq")
		assertValidationError(t, v.VerifyPacketAt(pkts[0], proof0), ErrPacketSeq, "seq")

		if err := v.VerifyPacketAt(pkts[1], proof1); err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, v.VerifyPacketAt(pkts[1], proof1), ErrPacketSeq, "seq")
		assertValidationError(t, v.VerifyNext(pkts[1]), ErrPacketSeq, "seq")

		otherB, err := BuildPacketStream(author.id, "other-stream", PacketKindReview, []byte("other"), 64, baseTS)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, v.VerifyNext(otherB.Packets()[0]), ErrPacketStream, "stream_id")
	})

	t.Run("cve_2012_2459_second_preimage_and_odd_trailing_duplication", func(t *testing.T) {
		t.Parallel()
		h0 := Hash("leaf-0")
		h1 := Hash("leaf-1")
		h2 := Hash("leaf-2")
		h3 := Hash("leaf-3")

		// 1. Odd-leaf duplication: [h0, h1, h2] vs [h0, h1, h2, h2] produce identical un-bound
		// internal tree roots, so bindPacketMerkleRoot(total, treeRoot) MUST make roots differ.
		leaves3 := []string{h0, h1, h2}
		leaves4Dup := []string{h0, h1, h2, h2}
		root3, err := ComputePacketMerkleRoot(leaves3)
		if err != nil {
			t.Fatal(err)
		}
		root4Dup, err := ComputePacketMerkleRoot(leaves4Dup)
		if err != nil {
			t.Fatal(err)
		}
		if root3 == root4Dup {
			t.Fatalf("CVE-2012-2459 regression: 3-leaf and duplicated 4-leaf roots collided: %s", root3)
		}

		// Proof from 4-leaf duplicated tree rejected against root3 (both via root mismatch and total=4).
		proof4, err := BuildPacketMerkleProof(leaves4Dup, 3)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, VerifyPacketMerkleProof(root3, proof4.LeafHash, proof4.Index, proof4.Total, proof4.Siblings),
			ErrPacketMerkleProof, "root")
		// Even claiming index=2, total=3 with root4Dup fails because root binds total=4.
		proof3, err := BuildPacketMerkleProof(leaves3, 2)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, VerifyPacketMerkleProof(root4Dup, proof3.LeafHash, proof3.Index, proof3.Total, proof3.Siblings),
			ErrPacketMerkleProof, "root")

		// 2. Odd trailing node non-self sibling mutation: for total=3, idx=2, siblings[0] must equal hashPacketMerkleLeaf(h2).
		badTrailing := proof3
		badTrailing.Siblings = slices.Clone(proof3.Siblings)
		badTrailing.Siblings[0] = Hash("forged-non-self-sibling")
		assertValidationError(t, badTrailing.Verify(), ErrPacketMerkleProof, "siblings[0]")

		// Multi-level odd trailing node check (total=5, idx=4: odd at level 0 and level 1).
		leaves5 := []string{h0, h1, h2, h3, Hash("leaf-4")}
		proof5, err := BuildPacketMerkleProof(leaves5, 4)
		if err != nil {
			t.Fatal(err)
		}
		if err := proof5.Verify(); err != nil {
			t.Fatalf("valid 5-leaf trailing proof failed: %v", err)
		}
		badLvl1 := proof5
		badLvl1.Siblings = slices.Clone(proof5.Siblings)
		badLvl1.Siblings[1] = badLvl1.Siblings[0] // break level-1 odd trailing self-equality
		assertValidationError(t, badLvl1.Verify(), ErrPacketMerkleProof, "siblings[1]")

		// 3. Internal-node-as-leaf second-preimage attack:
		// Compute internal node hash for (h0, h1) and attempt to pass it as a leaf in a 1-leaf or 2-leaf proof
		// against root4 of [h0, h1, h2, h3].
		leaves4 := []string{h0, h1, h2, h3}
		root4, err := ComputePacketMerkleRoot(leaves4)
		if err != nil {
			t.Fatal(err)
		}
		l0Bytes, _ := hex.DecodeString(h0)
		l1Bytes, _ := hex.DecodeString(h1)
		var b0, b1 [32]byte
		copy(b0[:], l0Bytes)
		copy(b1[:], l1Bytes)
		internal01 := hashPacketMerkleNode(hashPacketMerkleLeaf(b0), hashPacketMerkleLeaf(b1))
		internal01Hex := hex.EncodeToString(internal01[:])

		// 2-leaf proof using internal nodes [N(0,1), N(2,3)] fails against root4 (domain separation + total=4 vs 2).
		l2Bytes, _ := hex.DecodeString(h2)
		l3Bytes, _ := hex.DecodeString(h3)
		var b2, b3 [32]byte
		copy(b2[:], l2Bytes)
		copy(b3[:], l3Bytes)
		internal23 := hashPacketMerkleNode(hashPacketMerkleLeaf(b2), hashPacketMerkleLeaf(b3))
		internal23Hex := hex.EncodeToString(internal23[:])
		assertValidationError(t, VerifyPacketMerkleProof(root4, internal01Hex, 0, 2, []string{internal23Hex}),
			ErrPacketMerkleProof, "root")
		// Also test 1-leaf tree claiming internal root as leaf.
		assertValidationError(t, VerifyPacketMerkleProof(root4, internal01Hex, 0, 1, nil),
			ErrPacketMerkleProof, "root")
	})

	t.Run("manifest_and_seal_tamper", func(t *testing.T) {
		t.Parallel()

		// Manifest field tampers.
		tamperManifest := func(name string, wantSentinel error, wantField string, mut func(*PacketManifest)) {
			t.Run("manifest/"+name, func(t *testing.T) {
				m := clonePacketManifest(manifest)
				mut(&m)
				err := VerifyPacketManifest(author.pub, m)
				assertValidationError(t, err, wantSentinel, wantField)
				_, err = NewPacketStreamVerifierFromManifest(author.pub, m)
				assertValidationError(t, err, wantSentinel, wantField)
			})
		}
		tamperManifest("stream_id", ErrPacketManifest, "signature", func(m *PacketManifest) { m.StreamID = "tampered-id" })
		tamperManifest("kind", ErrPacketKind, "kind", func(m *PacketManifest) { m.Kind = PacketKind("invalid") })
		tamperManifest("total_packets_zero", ErrPacketManifest, "total_packets", func(m *PacketManifest) { m.TotalPackets = 0 })
		tamperManifest("chunk_size_zero", ErrPacketManifest, "chunk_size", func(m *PacketManifest) { m.ChunkSize = 0 })
		tamperManifest("total_bytes_exceeds_bound", ErrPacketManifest, "total_bytes", func(m *PacketManifest) { m.TotalBytes = m.TotalPackets*uint64(m.ChunkSize) + 1 })
		tamperManifest("merkle_root", ErrPacketManifest, "signature", func(m *PacketManifest) { m.MerkleRoot = Hash("bad-root") })
		tamperManifest("summary", ErrPacketManifest, "signature", func(m *PacketManifest) { m.Summary = "tampered" })
		tamperManifest("author_id", ErrPacketManifest, "author_id", func(m *PacketManifest) { m.AuthorID = attacker.pub.ID() })
		tamperManifest("signature_bit", ErrPacketManifest, "signature", func(m *PacketManifest) { m.Signature[0] ^= 0x01 })

		// Over-length manifest summary bound error.
		_, err := b.Manifest(strings.Repeat("x", MaxPacketSummaryBytes+1))
		pktAssertBoundError(t, err, ErrPacketManifest, "summary", MaxPacketSummaryBytes+1, MaxPacketSummaryBytes)

		// Manifest byte budget enforcement on delivery: manifest claims smaller TotalBytes than actual packets.
		underBudgetManifest, err := SignPacketManifest(author.id, PacketManifest{
			StreamID:     manifest.StreamID,
			Kind:         manifest.Kind,
			TotalPackets: manifest.TotalPackets,
			TotalBytes:   manifest.TotalBytes - 1,
			ChunkSize:    manifest.ChunkSize,
			MerkleRoot:   manifest.MerkleRoot,
			AuthorID:     author.pub.ID(),
		})
		if err != nil {
			t.Fatal(err)
		}
		vBudget, err := NewPacketStreamVerifierFromManifest(author.pub, underBudgetManifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := vBudget.VerifyNext(pkts[0]); err != nil {
			t.Fatal(err)
		}
		if err := vBudget.VerifyNext(pkts[1]); err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, vBudget.VerifyNext(pkts[2]), ErrPacketStream, "total_bytes")

		// Seal field tampers.
		tamperSeal := func(name string, wantSentinel error, wantField string, mut func(*PacketStreamSeal)) {
			t.Run("seal/"+name, func(t *testing.T) {
				s := clonePacketStreamSeal(seal)
				mut(&s)
				err := VerifyPacketStreamSeal(author.pub, s)
				assertValidationError(t, err, wantSentinel, wantField)
			})
		}
		tamperSeal("stream_id", ErrPacketSeal, "sealed_root_digest", func(s *PacketStreamSeal) { s.StreamID = "tampered-id" })
		tamperSeal("kind", ErrPacketKind, "kind", func(s *PacketStreamSeal) { s.Kind = PacketKind("nope") })
		tamperSeal("total_packets", ErrPacketSeal, "sealed_root_digest", func(s *PacketStreamSeal) { s.TotalPackets++ })
		tamperSeal("total_bytes", ErrPacketSeal, "sealed_root_digest", func(s *PacketStreamSeal) { s.TotalBytes-- })
		tamperSeal("final_packet_hash", ErrPacketSeal, "sealed_root_digest", func(s *PacketStreamSeal) { s.FinalPacketHash = Hash("wrong-final") })
		tamperSeal("merkle_root", ErrPacketSeal, "sealed_root_digest", func(s *PacketStreamSeal) { s.MerkleRoot = Hash("wrong-root") })
		tamperSeal("summary", ErrPacketSeal, "sealed_root_digest", func(s *PacketStreamSeal) { s.Summary = "tampered seal" })
		tamperSeal("sealed_root_digest", ErrPacketSeal, "sealed_root_digest", func(s *PacketStreamSeal) { s.SealedRootDigest = Hash("wrong-seal-root") })
		tamperSeal("author_id", ErrPacketSeal, "author_id", func(s *PacketStreamSeal) { s.AuthorID = attacker.pub.ID() })
		tamperSeal("signature_bit", ErrPacketSeal, "signature", func(s *PacketStreamSeal) { s.Signature[0] ^= 0x01 })

		// Re-compute SealedRootDigest with tampered summary, keeping old Signature -> caught by signature check!
		reRooted := clonePacketStreamSeal(seal)
		reRooted.Summary = "forged summary"
		reRooted.SealedRootDigest, err = ComputePacketSealRoot(reRooted)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, VerifyPacketStreamSeal(author.pub, reRooted), ErrPacketSeal, "signature")

		// VerifySeal against verifier rejects 0 packets & incomplete streams.
		vIncomplete, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, vIncomplete.VerifySeal(seal), ErrPacketSeal, "received")
		if err := vIncomplete.VerifyNext(pkts[0]); err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, vIncomplete.VerifySeal(seal), ErrPacketSeal, "received")
	})

	t.Run("non_canonical_timestamps_and_regression", func(t *testing.T) {
		t.Parallel()
		badTimestamps := []struct {
			name string
			ts   string
		}{
			{"empty", ""},
			{"no_Z", "2026-12-13T01:20:00"},
			{"plus_zero_offset", "2026-12-13T01:20:00+00:00"},
			{"minus_offset", "2026-12-13T01:20:00-07:00"},
			{"trailing_fractional_zeros", "2026-12-13T01:20:00.100000000Z"},
			{"zero_millis", "2026-12-13T01:20:00.000Z"},
			{"invalid_calendar", "2026-13-40T00:00:00Z"},
			{"lowercase_z", "2026-12-13T01:20:00z"},
		}
		for _, tc := range badTimestamps {
			t.Run(tc.name, func(t *testing.T) {
				p := pktCopyPacket(pkts[0])
				p.CreatedAtUTC = tc.ts
				p.Signature = nil
				if tc.ts != "" {
					_, err := SignPacket(author.id, p)
					assertValidationError(t, err, ErrPacket, "created_at_utc")
				}
				assertValidationError(t, VerifyPacket(author.pub, p), ErrPacket, "created_at_utc")
			})
		}

		// Zero time.Time{} rejected by BuildPacketStream & AppendPacket.
		_, err := BuildPacketStream(author.id, "zero-ts", PacketKindWork, []byte("x"), 64, time.Time{})
		assertValidationError(t, err, ErrPacket, "created_at_utc")

		tb, err := NewPacketStreamBuilder(author.id, "ts-regress", PacketKindWork, 0, 64)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tb.AppendPacket([]byte("ok"), time.Time{})
		assertValidationError(t, err, ErrPacket, "created_at_utc")
		p0, err := tb.AppendPacket([]byte("p0"), baseTS)
		if err != nil {
			t.Fatal(err)
		}
		// Timestamp regression in builder.
		_, err = tb.AppendPacket([]byte("p1"), baseTS.Add(-time.Nanosecond))
		assertValidationError(t, err, ErrPacket, "created_at_utc")

		// Timestamp regression in VerifyNext.
		p1Earlier, err := SignPacket(author.id, SignedPacket{
			Version:        PacketVersionV1,
			StreamID:       "ts-regress",
			Kind:           PacketKindWork,
			Seq:            1,
			TotalPackets:   0,
			PrevPacketHash: p0.PacketHash(),
			PayloadBytes:   []byte("p1"),
			CreatedAtUTC:   baseTS.Add(-time.Second).Format(time.RFC3339Nano),
		})
		if err != nil {
			t.Fatal(err)
		}
		tv, err := NewPacketStreamVerifier(author.pub, "ts-regress", PacketKindWork, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := tv.VerifyNext(p0); err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, tv.VerifyNext(p1Earlier), ErrPacket, "created_at_utc")
	})

	t.Run("invalid_packet_kind_and_structured_bounds", func(t *testing.T) {
		t.Parallel()
		validKinds := []PacketKind{
			PacketKindWork, PacketKindReview, PacketKindAudit, PacketKindArtifact,
			PacketKindBundle, PacketKindREPLLog, PacketKindTranscript, PacketKindRelease,
		}
		for _, k := range validKinds {
			if !k.Valid() {
				t.Fatalf("expected %q to be valid", k)
			}
		}
		badKinds := []PacketKind{"", "unknown", "WORK", "work\x00", "work "}
		for _, bk := range badKinds {
			if bk.Valid() {
				t.Fatalf("expected %q to be invalid", bk)
			}
			_, err := PacketGenesisHash("s", bk, author.pub.ID())
			assertValidationError(t, err, ErrPacketKind, "kind")
			_, err = SignPacket(author.id, SignedPacket{StreamID: "s", Kind: bk, TotalPackets: 1})
			assertValidationError(t, err, ErrPacketKind, "kind")
			_, err = NewPacketStreamBuilder(author.id, "s", bk, 1, 64)
			assertValidationError(t, err, ErrPacketKind, "kind")
			_, err = NewPacketStreamVerifier(author.pub, "s", bk, 1)
			assertValidationError(t, err, ErrPacketKind, "kind")
			_, err = SignPacketManifest(author.id, PacketManifest{
				StreamID: "s", Kind: bk, TotalPackets: 1, TotalBytes: 1, ChunkSize: 1, MerkleRoot: Hash("r"),
			})
			assertValidationError(t, err, ErrPacketKind, "kind")
			_, err = SignPacketStreamSeal(author.id, PacketStreamSeal{
				StreamID: "s", Kind: bk, TotalPackets: 1, TotalBytes: 1, FinalPacketHash: Hash("f"), MerkleRoot: Hash("r"),
			})
			assertValidationError(t, err, ErrPacketKind, "kind")
		}

		// Structured *ValidationError bounds for payload_bytes, stream_id, version, total_packets, merkle siblings.
		overPayload := make([]byte, MaxPacketPayloadBytes+1)
		_, err := SignPacket(author.id, SignedPacket{
			StreamID:     "bound-s",
			Kind:         PacketKindWork,
			TotalPackets: 1,
			PayloadBytes: overPayload,
		})
		pktAssertBoundError(t, err, ErrPacket, "payload_bytes", MaxPacketPayloadBytes+1, MaxPacketPayloadBytes)

		// Exact MaxPacketPayloadBytes succeeds.
		exactPkt, err := SignPacket(author.id, SignedPacket{
			StreamID:     "bound-s",
			Kind:         PacketKindWork,
			TotalPackets: 1,
			PayloadBytes: overPayload[:MaxPacketPayloadBytes],
		})
		if err != nil {
			t.Fatalf("exact MaxPacketPayloadBytes SignPacket: %v", err)
		}
		if err := VerifyPacket(author.pub, exactPkt); err != nil {
			t.Fatalf("exact MaxPacketPayloadBytes VerifyPacket: %v", err)
		}

		// Invalid UTF-8 in TryPacketHash returns ValidationError and PacketHash panics.
		badUTF8 := pktCopyPacket(pkts[0])
		badUTF8.StreamID = "\xff\xfe"
		_, err = badUTF8.TryPacketHash()
		assertValidationError(t, err, ErrPacket, "packet")
		func() {
			defer func() {
				if r := recover(); r == nil {
					t.Fatal("expected PacketHash to panic on invalid UTF-8")
				}
			}()
			_ = badUTF8.PacketHash()
		}()

		// Over-length stream_id (129 > 128).
		_, err = NewPacketStreamBuilder(author.id, strings.Repeat("a", 129), PacketKindWork, 1, 64)
		pktAssertBoundError(t, err, ErrPacketStream, "stream_id", 129, 128)

		// Unsupported PacketVersion.
		badVer := pktCopyPacket(pkts[0])
		badVer.Version = 99
		_, err = SignPacket(author.id, badVer)
		pktAssertBoundError(t, err, ErrPacket, "version", 99, PacketVersionV1)

		// Exceeding MaxPacketStreamPackets.
		_, err = NewPacketStreamVerifier(author.pub, "s", PacketKindWork, MaxPacketStreamPackets+1)
		pktAssertBoundError(t, err, ErrPacketSeq, "total_packets", MaxPacketStreamPackets+1, MaxPacketStreamPackets)

		// Wrong Merkle sibling count.
		err = VerifyPacketMerkleProof(Hash("r"), Hash("l"), 0, 4, []string{Hash("s0")})
		pktAssertBoundError(t, err, ErrPacketMerkleProof, "siblings", 1, 2)

		// Verify total=0 and index>=total in VerifyPacketMerkleProof.
		pktAssertBoundError(t, VerifyPacketMerkleProof(Hash("r"), Hash("l"), 0, 0, nil),
			ErrPacketMerkleProof, "total", 0, MaxPacketStreamPackets)
		pktAssertBoundError(t, VerifyPacketMerkleProof(Hash("r"), Hash("l"), 4, 4, []string{Hash("a"), Hash("b")}),
			ErrPacketMerkleProof, "index", 4, 4)
	})

	t.Run("reassemble_fail_closed_and_writer_errors", func(t *testing.T) {
		t.Parallel()
		var nilVer *PacketStreamVerifier
		var buf bytes.Buffer
		assertValidationError(t, func() error {
			_, err := nilVer.Reassemble(&buf)
			return err
		}(), ErrPacketStream, "writer")

		v, err := NewPacketStreamVerifierFromManifest(author.pub, manifest)
		if err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, func() error {
			_, err := v.Reassemble(nil)
			return err
		}(), ErrPacketStream, "writer")

		// 0 packets received.
		assertValidationError(t, func() error {
			_, err := v.Reassemble(&buf)
			return err
		}(), ErrPacketStream, "complete")

		// Partial packets received (2 of 3).
		if err := v.VerifyNext(pkts[0]); err != nil {
			t.Fatal(err)
		}
		if err := v.VerifyNext(pkts[1]); err != nil {
			t.Fatal(err)
		}
		assertValidationError(t, func() error {
			_, err := v.Reassemble(&buf)
			return err
		}(), ErrPacketStream, "complete")

		// Complete bounded stream succeeds even before VerifySeal, and propagates writer errors / short writes.
		if err := v.VerifyNext(pkts[2]); err != nil {
			t.Fatal(err)
		}
		errBoom := errors.New("disk full")
		_, err = v.Reassemble(&pktShortWriter{failAfter: 250, err: errBoom})
		if !errors.Is(err, errBoom) {
			t.Fatalf("expected writer error %v, got %v", errBoom, err)
		}
		_, err = v.Reassemble(&pktShortWriter{failAfter: 250, err: nil})
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("expected io.ErrShortWrite on short write with nil error, got %v", err)
		}

		// Clean full reassembly matches exact bytes.
		var want bytes.Buffer
		for _, p := range pkts {
			want.Write(p.PayloadBytes)
		}
		n, err := v.Reassemble(&buf)
		if err != nil {
			t.Fatalf("Reassemble: %v", err)
		}
		if n != int64(want.Len()) || !bytes.Equal(buf.Bytes(), want.Bytes()) {
			t.Fatalf("Reassemble got %d bytes, want %d", n, want.Len())
		}
	})

	t.Run("nil_pointer_receivers_fail_closed", func(t *testing.T) {
		t.Parallel()
		var nilMan *PacketManifest
		assertValidationError(t, nilMan.Sign(author.id), ErrPacketManifest, "manifest")
		var nilSeal *PacketStreamSeal
		assertValidationError(t, nilSeal.Sign(author.id), ErrPacketSeal, "seal")
		var nilBuilder *PacketStreamBuilder
		_, err := nilBuilder.AppendPacket([]byte("a"), baseTS)
		assertValidationError(t, err, ErrPacketStream, "builder")
		_, err = nilBuilder.Manifest("")
		assertValidationError(t, err, ErrPacketManifest, "builder")
		_, err = nilBuilder.ProofAt(0)
		assertValidationError(t, err, ErrPacketMerkleProof, "builder")
		_, err = nilBuilder.Seal("")
		assertValidationError(t, err, ErrPacketSeal, "builder")
		if nilBuilder.Packets() != nil || nilBuilder.LeafHashes() != nil {
			t.Fatal("expected nil slices from nil PacketStreamBuilder")
		}
		var nilVer *PacketStreamVerifier
		assertValidationError(t, nilVer.VerifyNext(pkts[0]), ErrPacketStream, "verifier")
		assertValidationError(t, nilVer.VerifyPacketAt(pkts[0], proof0), ErrPacketStream, "verifier")
		assertValidationError(t, nilVer.VerifySeal(seal), ErrPacketSeal, "verifier")
		if nilVer.HasSeq(0) || nilVer.MissingRanges() != nil || nilVer.ReceivedCount() != 0 || nilVer.Complete() {
			t.Fatal("expected zero/false accessors on nil PacketStreamVerifier")
		}
	})
}

func TestPacketHelpersSignedManifestAndSeal(t *testing.T) {
	t.Parallel()

	author := pktNewActor(t)
	leaves := []string{Hash("l0"), Hash("l1"), Hash("l2")}
	root, err := ComputePacketMerkleRoot(leaves)
	if err != nil {
		t.Fatal(err)
	}
	m := PacketManifest{
		StreamID:     "helper-stream",
		Kind:         PacketKindRelease,
		TotalPackets: 3,
		TotalBytes:   120,
		ChunkSize:    64,
		MerkleRoot:   root,
		Summary:      "release manifest",
	}
	if err := m.Sign(author.id); err != nil {
		t.Fatalf("(*PacketManifest).Sign: %v", err)
	}
	if err := m.Verify(author.pub); err != nil {
		t.Fatalf("PacketManifest.Verify: %v", err)
	}

	s := PacketStreamSeal{
		StreamID:        "helper-stream",
		Kind:            PacketKindRelease,
		TotalPackets:    3,
		TotalBytes:      120,
		FinalPacketHash: leaves[2],
		MerkleRoot:      root,
		Summary:         "release seal",
	}
	if err := s.Sign(author.id); err != nil {
		t.Fatalf("(*PacketStreamSeal).Sign: %v", err)
	}
	if err := s.Verify(author.pub); err != nil {
		t.Fatalf("PacketStreamSeal.Verify: %v", err)
	}

	// Empty leaf slice in ComputePacketMerkleRoot / BuildPacketMerkleProof.
	pktAssertBoundError(t, func() error {
		_, err := ComputePacketMerkleRoot(nil)
		return err
	}(), ErrPacketMerkleProof, "leaf_hashes", 0, 1)
	pktAssertBoundError(t, func() error {
		_, err := BuildPacketMerkleProof(leaves, 3)
		return err
	}(), ErrPacketMerkleProof, "index", 3, 3)
}
