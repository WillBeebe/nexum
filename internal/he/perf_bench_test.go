package he

import (
	"crypto/sha256"
	"math/big"
	"testing"
)

func BenchmarkPaillierKeyGen3072Cold(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := NewPaillier(DefaultPaillierBits); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPaillierFromPublic3072(b *testing.B) {
	priv, err := NewPaillier(DefaultPaillierBits)
	if err != nil {
		b.Fatal(err)
	}
	pubBytes := priv.N().Bytes()
	// Warm the 256-entry LRU once so Cached measures cache hits deterministically even under host load.
	if _, err := FromPublic(pubBytes); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := FromPublic(pubBytes); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPaillierProveAndVerifyEqual8Slots3072(b *testing.B) {
	priv, err := NewPaillier(DefaultPaillierBits)
	if err != nil {
		b.Fatal(err)
	}
	pubBytes := priv.N().Bytes()
	cts := make([][]byte, 8)
	rs := make([]*big.Int, 8)
	vals := make([]*big.Int, 8)
	for i := range 8 {
		v := big.NewInt(int64(i + 1))
		vals[i] = v
		r, err := randomUnit(priv.n)
		if err != nil {
			b.Fatal(err)
		}
		rs[i] = r
		ct, err := priv.EncryptWithR(v, r)
		if err != nil {
			b.Fatal(err)
		}
		cts[i] = ct
	}

	b.Run("ProveEqual_8Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := range 8 {
				if _, err := priv.ProveEqual(cts[j], vals[j], rs[j]); err != nil {
					b.Fatal(err)
				}
			}
		}
	})

	proofs := make([][]byte, 8)
	for j := range 8 {
		pf, err := priv.ProveEqual(cts[j], vals[j], rs[j])
		if err != nil {
			b.Fatal(err)
		}
		proofs[j] = pf
	}

	b.Run("FromPublic_And_VerifyEqual_8Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			pub, err := FromPublic(pubBytes)
			if err != nil {
				b.Fatal(err)
			}
			for j := range 8 {
				ok, err := pub.VerifyEqual(cts[j], vals[j], proofs[j])
				if err != nil || !ok {
					b.Fatalf("VerifyEqual(%d): ok=%v err=%v", j, ok, err)
				}
			}
		}
	})
}

func BenchmarkORProofVerifyCompressedBit3072(b *testing.B) {
	priv, err := NewPaillier(DefaultPaillierBits)
	if err != nil {
		b.Fatal(err)
	}
	pubBytes := priv.N().Bytes()
	domain := []byte("bench-bit-domain")
	ct, r, err := priv.EncryptBitWithR(1)
	if err != nil {
		b.Fatal(err)
	}
	cInt := new(big.Int).SetBytes(ct)
	proof, err := priv.ProveBit(cInt, r, 1, domain)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("VerifyBit_FromPublic", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			pub, err := FromPublic(pubBytes)
			if err != nil {
				b.Fatal(err)
			}
			if err := pub.VerifyBit(ct, proof, domain); err != nil {
				b.Fatal(err)
			}
		}
	})

	pub, err := FromPublic(pubBytes)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("VerifyBitSeq_WarmPub", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if err := pub.VerifyBitSeq(ct, proof, domain); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkThresholdPaillier8Slots3072(b *testing.B) {
	pk, shares, err := GenerateThresholdKey(ThresholdParams{
		Bits:      DefaultThresholdPaillierBits,
		Threshold: 3,
		Total:     4,
	})
	if err != nil {
		b.Fatal(err)
	}
	cts := make([][]byte, 8)
	ctxs := make([][]byte, 8)
	for j := range 8 {
		ct, err := pk.Encrypt(big.NewInt(int64(j + 1)))
		if err != nil {
			b.Fatal(err)
		}
		cts[j] = ct
		sum := sha256.Sum256([]byte{byte(j)})
		ctxs[j] = sum[:]
	}

	partialReqs := make([]ThresholdPartialRequest, 8)
	for j := range 8 {
		partialReqs[j] = ThresholdPartialRequest{
			Ciphertext:    cts[j],
			ContextDigest: ctxs[j],
		}
	}

	b.Run("PartialDecrypt_8Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := range 8 {
				if _, err := shares[0].PartialDecrypt(cts[j], ctxs[j]); err != nil {
					b.Fatal(err)
				}
			}
		}
	})

	b.Run("PartialDecryptBatch_8Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := shares[0].PartialDecryptBatch(partialReqs); err != nil {
				b.Fatal(err)
			}
		}
	})

	allPartials := make([][]ThresholdPartialShare, 8)
	for j := range 8 {
		slotPartials := make([]ThresholdPartialShare, 3)
		for k := range 3 {
			p, err := shares[k].PartialDecrypt(cts[j], ctxs[j])
			if err != nil {
				b.Fatal(err)
			}
			slotPartials[k] = *p
		}
		allPartials[j] = slotPartials
	}

	combineReqs := make([]ThresholdCombineRequest, 8)
	for j := range 8 {
		combineReqs[j] = ThresholdCombineRequest{
			Ciphertext:    cts[j],
			ContextDigest: ctxs[j],
			Partials:      allPartials[j],
		}
	}

	b.Run("CombinePartialDecryptions_8Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			for j := range 8 {
				m, err := CombinePartialDecryptions(pk, cts[j], allPartials[j], ctxs[j])
				if err != nil || m.Int64() != int64(j+1) {
					b.Fatalf("slot %d got (%v, %v)", j, m, err)
				}
			}
		}
	})

	b.Run("CombinePartialDecryptionsBatch_Verified_8Slots", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			ms, err := CombinePartialDecryptionsBatch(pk, combineReqs, true)
			if err != nil {
				b.Fatal(err)
			}
			for j, m := range ms {
				if m.Int64() != int64(j+1) {
					b.Fatalf("slot %d got %v", j, m)
				}
			}
		}
	})
}
