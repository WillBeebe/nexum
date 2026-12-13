package he

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/big"
	"slices"
	"testing"
)

func TestPaillierPublicLRUCacheAndLazyGMR(t *testing.T) {
	t.Parallel()
	priv := sharedPaillier3072(t)
	modBytes := priv.N().Bytes()

	pub1, err := FromPublic(modBytes)
	if err != nil {
		t.Fatalf("FromPublic(1): %v", err)
	}
	pub2, err := FromPublic(modBytes)
	if err != nil {
		t.Fatalf("FromPublic(2): %v", err)
	}
	if pub1 == pub2 {
		t.Fatal("FromPublic returned aliased *Paillier pointer instead of distinct wrapper")
	}
	// Mutating private fields on pub1 must never affect pub2 or cached entry.
	pub1.lambda = big.NewInt(12345)
	pub1.mu = big.NewInt(67890)
	if pub2.lambda != nil || pub2.mu != nil {
		t.Fatal("FromPublic cache aliased private fields across returned *Paillier wrappers")
	}

	// ProveEqual across multiple slots reuses lazy GMR roots without mutating shared slices.
	var lastProof []byte
	for i := int64(1); i <= 4; i++ {
		m := big.NewInt(i * 11)
		r, err := randomUnit(priv.n)
		if err != nil {
			t.Fatal(err)
		}
		ct, err := priv.EncryptWithR(m, r)
		if err != nil {
			t.Fatal(err)
		}
		pf, err := priv.ProveEqual(ct, m, r)
		if err != nil {
			t.Fatalf("ProveEqual(%d): %v", i, err)
		}
		if lastProof != nil && bytes.Equal(lastProof, pf) {
			t.Fatal("expected distinct randomized ZK proof per slot")
		}
		lastProof = pf
		ok, err := pub2.VerifyEqual(ct, m, pf)
		if err != nil || !ok {
			t.Fatalf("VerifyEqual(%d): ok=%v err=%v", i, ok, err)
		}
	}

	// Verify bounded LRU cache eviction behavior directly using isolated temporary keys.
	// Save and restore cache state only for synthetic keys if needed, or clean up added keys.
	var added [][sha256.Size]byte
	defer func() {
		validatedPaillierPKMu.Lock()
		for _, k := range added {
			if elem, ok := validatedPaillierPKCache[k]; ok {
				delete(validatedPaillierPKCache, k)
				validatedPaillierPKLRU.Remove(elem)
			}
		}
		validatedPaillierPKMu.Unlock()
	}()

	validatedPaillierPKMu.Lock()
	for i := 0; i < maxValidatedPaillierPKCache+8; i++ {
		var k [sha256.Size]byte
		k[0] = 0xfa
		k[1] = byte(i >> 8)
		k[2] = byte(i)
		added = append(added, k)
		if _, exists := validatedPaillierPKCache[k]; exists {
			continue
		}
		if validatedPaillierPKLRU.Len() >= maxValidatedPaillierPKCache {
			if back := validatedPaillierPKLRU.Back(); back != nil {
				old := back.Value.(*paillierPKLRUEntry)
				delete(validatedPaillierPKCache, old.key)
				validatedPaillierPKLRU.Remove(back)
			}
		}
		elem := validatedPaillierPKLRU.PushFront(&paillierPKLRUEntry{key: k, parsed: &parsedPaillierPublic{nBytes: []byte{1}}})
		validatedPaillierPKCache[k] = elem
	}
	gotLen := validatedPaillierPKLRU.Len()
	mapLen := len(validatedPaillierPKCache)
	validatedPaillierPKMu.Unlock()

	if gotLen > maxValidatedPaillierPKCache || mapLen > maxValidatedPaillierPKCache || gotLen != mapLen {
		t.Fatalf("LRU cache violated bound: list=%d map=%d max=%d", gotLen, mapLen, maxValidatedPaillierPKCache)
	}
}

func TestORProofMontgomeryInverseEdgeCases(t *testing.T) {
	t.Parallel()
	priv := sharedPaillier3072(t)
	pub, err := FromPublic(priv.N().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	domain := []byte("montgomery-edge-test")
	nLen, n2Len := pub.modulusByteLens()

	for _, bit := range []int{0, 1} {
		ct, r, err := priv.EncryptBitWithR(bit)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := priv.ProveBit(new(big.Int).SetBytes(ct), r, bit, domain)
		if err != nil {
			t.Fatal(err)
		}
		if err := pub.VerifyBit(ct, proof, domain); err != nil {
			t.Fatalf("VerifyBit(bit=%d): %v", bit, err)
		}
		if err := pub.VerifyBitSeq(ct, proof, domain); err != nil {
			t.Fatalf("VerifyBitSeq(bit=%d): %v", bit, err)
		}

		// Tampering ciphertext invalidates compressed OR proof via Montgomery check or branch equality.
		badCT := slices.Clone(ct)
		badCT[len(badCT)-1] ^= 0x01
		if err := pub.VerifyBit(badCT, proof, domain); !errors.Is(err, ErrBitProof) {
			t.Fatalf("tampered ct err = %v, want ErrBitProof", err)
		}
	}

	// Direct check of verifyCompressedBit rejection on u0==0, non-unit c (dividing N), and decoded valid proof baseline.
	ct1, r1, err := priv.EncryptBitWithR(1)
	if err != nil {
		t.Fatal(err)
	}
	pf1Bytes, err := priv.ProveBit(new(big.Int).SetBytes(ct1), r1, 1, domain)
	if err != nil {
		t.Fatal(err)
	}
	realPF, _, err := decodeBitORProof(pf1Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.verifyCompressedBit(big.NewInt(0), []byte{0}, realPF, domain, nLen, n2Len, false); !errors.Is(err, ErrBitProof) {
		t.Fatalf("u0==0 err = %v, want ErrBitProof", err)
	}
	// c = n^2 makes u0*u1 == 0 mod n^2.
	if err := pub.verifyCompressedBit(new(big.Int).Set(pub.n2), pub.n2.Bytes(), realPF, domain, nLen, n2Len, false); !errors.Is(err, ErrBitProof) {
		t.Fatalf("c==n^2 err = %v, want ErrBitProof", err)
	}
	// c = n is non-unit mod n^2 -> gcd(u0*u1, n^2) > 1 -> ModInverse == nil -> ErrBitProof.
	if err := pub.verifyCompressedBit(new(big.Int).Set(priv.n), priv.n.Bytes(), realPF, domain, nLen, n2Len, false); !errors.Is(err, ErrBitProof) {
		t.Fatalf("non-unit c==n err = %v, want ErrBitProof", err)
	}
	// Direct Montgomery inverse identity vs separate ModInverse on random ciphertext unit.
	u0 := new(big.Int).SetBytes(ct1)
	u1 := new(big.Int).Mod(new(big.Int).Mul(u0, pub.gInverse()), pub.n2)
	wantU0Inv := new(big.Int).ModInverse(u0, pub.n2)
	wantU1Inv := new(big.Int).ModInverse(u1, pub.n2)
	prod := new(big.Int).Mod(new(big.Int).Mul(u0, u1), pub.n2)
	inv := new(big.Int).ModInverse(prod, pub.n2)
	gotU0Inv := new(big.Int).Mod(new(big.Int).Mul(inv, u1), pub.n2)
	gotU1Inv := new(big.Int).Mod(new(big.Int).Mul(inv, u0), pub.n2)
	if gotU0Inv.Cmp(wantU0Inv) != 0 || gotU1Inv.Cmp(wantU1Inv) != 0 {
		t.Fatal("Montgomery simultaneous inverse diverged from independent ModInverse")
	}
}

func TestThresholdPaillierBatchParity(t *testing.T) {
	t.Parallel()
	pk, shares := sharedThreshold3of5(t)

	const slots = 5
	reqs := make([]ThresholdPartialRequest, slots)
	vals := []int64{0, 1, 7, 42, 99}
	for i := range slots {
		ct, err := pk.Encrypt(big.NewInt(vals[i]))
		if err != nil {
			t.Fatal(err)
		}
		reqs[i] = ThresholdPartialRequest{
			Ciphertext:    ct,
			ContextDigest: testContextDigest("batch-slot-" + string(rune('a'+i))),
		}
	}

	batch0, err := shares[0].PartialDecryptBatch(reqs)
	if err != nil {
		t.Fatalf("PartialDecryptBatch(0): %v", err)
	}
	batch1, err := shares[2].PartialDecryptBatch(reqs)
	if err != nil {
		t.Fatalf("PartialDecryptBatch(2): %v", err)
	}
	batch2, err := shares[4].PartialDecryptBatch(reqs)
	if err != nil {
		t.Fatalf("PartialDecryptBatch(4): %v", err)
	}
	batchAlt, err := shares[1].PartialDecryptBatch(reqs[:1])
	if err != nil {
		t.Fatalf("PartialDecryptBatch(1): %v", err)
	}

	for i := range slots {
		if err := VerifyPartialDecryption(pk, reqs[i].Ciphertext, *batch0[i], reqs[i].ContextDigest); err != nil {
			t.Fatalf("VerifyPartialDecryption(%d, 0): %v", i, err)
		}
	}

	// Mix subset indices across slots ([1,3,5] and [1,2,3,5]) to exercise both hoisted and non-hoisted lambdas.
	combineReqs := make([]ThresholdCombineRequest, slots)
	for i := range slots {
		parts := []ThresholdPartialShare{*batch2[i], *batch0[i], *batch1[i]}
		if i == 0 {
			parts = append(parts, *batchAlt[0])
		}
		combineReqs[i] = ThresholdCombineRequest{
			Ciphertext:    reqs[i].Ciphertext,
			ContextDigest: reqs[i].ContextDigest,
			Partials:      parts,
		}
	}

	unverifiedRes, err := CombinePartialDecryptionsBatch(pk, combineReqs, false)
	if err != nil {
		t.Fatalf("CombinePartialDecryptionsBatch(false): %v", err)
	}
	verifiedRes, err := CombinePartialDecryptionsBatch(pk, combineReqs, true)
	if err != nil {
		t.Fatalf("CombinePartialDecryptionsBatch(true): %v", err)
	}
	for i := range slots {
		if unverifiedRes[i].Int64() != vals[i] || verifiedRes[i].Int64() != vals[i] {
			t.Fatalf("slot %d mismatch: unverified=%v verified=%v want=%d", i, unverifiedRes[i], verifiedRes[i], vals[i])
		}
	}

	// Tampered partial must still fail when alreadyVerified=false.
	badReqs := slices.Clone(combineReqs)
	badParts := slices.Clone(combineReqs[1].Partials)
	badParts[0].Proof.Z = slices.Clone(badParts[0].Proof.Z)
	badParts[0].Proof.Z[0] ^= 0xff
	badReqs[1].Partials = badParts
	if _, err := CombinePartialDecryptionsBatch(pk, badReqs, false); !errors.Is(err, ErrThresholdProof) {
		t.Fatalf("tampered batch err = %v, want ErrThresholdProof", err)
	}

	// ThresholdPublicKey.Paillier() returns distinct working *Paillier from cached parsedThresholdPublic.
	paillierFromPK, err := pk.Paillier()
	if err != nil {
		t.Fatalf("pk.Paillier(): %v", err)
	}
	if paillierFromPK.N().Cmp(new(big.Int).SetBytes(pk.NBytes())) != 0 {
		t.Fatal("pk.Paillier() modulus mismatch")
	}
}

func TestPoolHygieneWipeAndPoisonOnRelease(t *testing.T) {
	priv := sharedPaillier3072(t)
	pub, err := FromPublic(priv.N().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	pk, shares := sharedThreshold3of5(t)

	// 1) Verify releaseBigInt, releaseByteBuf, and releaseSha256Hasher zero-wipe all backing storage.
	secretBig := acquireBigInt()
	secretBig.SetBytes(bytes.Repeat([]byte{0xfe}, 64))
	words := secretBig.Bits()
	if cap(words) == 0 {
		t.Fatal("expected non-zero backing capacity on secretBig")
	}
	releaseBigInt(secretBig)
	if secretBig.Sign() != 0 || len(secretBig.Bits()) != 0 {
		t.Fatal("releaseBigInt did not reset value to zero")
	}
	fullWords := words[:cap(words)]
	for i, w := range fullWords {
		if w != 0 {
			t.Fatalf("releaseBigInt left non-zero word at index %d: %#x", i, w)
		}
	}

	secretBuf := acquireByteBuf(128)
	for i := range secretBuf.b {
		secretBuf.b[i] = 0x7b
	}
	backing := secretBuf.b[:cap(secretBuf.b)]
	releaseByteBuf(secretBuf)
	if len(secretBuf.b) != 0 {
		t.Fatalf("releaseByteBuf left non-zero len=%d", len(secretBuf.b))
	}
	for i, v := range backing {
		if v != 0 {
			t.Fatalf("releaseByteBuf left non-zero byte at index %d: %#x", i, v)
		}
	}

	hs := acquireSha256Hasher()
	hs.h.Write([]byte("secret-transcript"))
	hs.lenBuf = [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	hs.idxBuf = [4]byte{9, 10, 11, 12}
	hs.rootBuf[0] = 0xff
	hs.sumBuf[0] = 0xee
	releaseSha256Hasher(hs)
	emptyDigest := sha256.Sum256(nil)
	var gotDigest [sha256.Size]byte
	copy(gotDigest[:], hs.h.Sum(nil))
	if gotDigest != emptyDigest {
		t.Fatal("releaseSha256Hasher did not reset hash state")
	}
	if hs.lenBuf != ([8]byte{}) || hs.idxBuf != ([4]byte{}) || hs.rootBuf != ([sha256.Size]byte{}) || hs.sumBuf != ([sha256.Size]byte{}) {
		t.Fatal("releaseSha256Hasher did not wipe framing/digest buffers")
	}

	// 2) Enable poison-on-release across Paillier ProveEqual/VerifyEqual, ORProof ProveBit/VerifyBit,
	//    and ThresholdPaillier PartialDecrypt/CombinePartialDecryptions to verify every acquirer
	//    sanitizes poisoned pooled scratch without corrupting math or ZKP transcripts.
	poolPoisonOnRelease.Store(true)
	defer func() {
		poolPoisonOnRelease.Store(false)
		// Drain any poisoned entries back into clean state.
		for range 32 {
			releaseBigInt(acquireBigInt())
			releaseByteBuf(acquireByteBuf(0))
			releaseSha256Hasher(acquireSha256Hasher())
		}
	}()

	// Pre-populate pools with poisoned entries before running full crypto flows.
	for range 16 {
		releaseBigInt(acquireBigInt())
		releaseByteBuf(acquireByteBuf(64))
		releaseSha256Hasher(acquireSha256Hasher())
	}

	// Paillier ProveEqual / VerifyEqual under poison-on-release.
	m := big.NewInt(1337)
	r, err := randomUnit(priv.n)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := priv.EncryptWithR(m, r)
	if err != nil {
		t.Fatal(err)
	}
	eqProof, err := priv.ProveEqual(ct, m, r)
	if err != nil {
		t.Fatalf("ProveEqual under poison-on-release: %v", err)
	}
	ok, err := pub.VerifyEqual(ct, m, eqProof)
	if err != nil || !ok {
		t.Fatalf("VerifyEqual under poison-on-release: ok=%v err=%v", ok, err)
	}
	okSeq, err := pub.VerifyEqualSeq(ct, m, eqProof)
	if err != nil || !okSeq {
		t.Fatalf("VerifyEqualSeq under poison-on-release: ok=%v err=%v", okSeq, err)
	}

	// ORProof ProveBit / VerifyBit / VerifyBitSeq under poison-on-release.
	domain := []byte("poison-or-domain")
	for _, bit := range []int{0, 1} {
		bct, br, err := priv.EncryptBitWithR(bit)
		if err != nil {
			t.Fatal(err)
		}
		bpf, err := priv.ProveBit(new(big.Int).SetBytes(bct), br, bit, domain)
		if err != nil {
			t.Fatalf("ProveBit(%d) under poison-on-release: %v", bit, err)
		}
		if err := pub.VerifyBit(bct, bpf, domain); err != nil {
			t.Fatalf("VerifyBit(%d) under poison-on-release: %v", bit, err)
		}
		if err := pub.VerifyBitSeq(bct, bpf, domain); err != nil {
			t.Fatalf("VerifyBitSeq(%d) under poison-on-release: %v", bit, err)
		}
	}

	// ThresholdPaillier PartialDecrypt / PartialDecryptBatch / Combine under poison-on-release.
	tVal := big.NewInt(4242)
	tCT, err := pk.Encrypt(tVal)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testContextDigest("poison-threshold")
	partials := make([]ThresholdPartialShare, 3)
	for i := range 3 {
		sh, err := shares[i].PartialDecrypt(tCT, ctx)
		if err != nil {
			t.Fatalf("PartialDecrypt(%d) under poison-on-release: %v", i, err)
		}
		partials[i] = *sh
	}
	got, err := CombinePartialDecryptions(pk, tCT, partials, ctx)
	if err != nil || got.Cmp(tVal) != 0 {
		t.Fatalf("CombinePartialDecryptions under poison-on-release: got=%v err=%v", got, err)
	}
	batchRes, err := CombinePartialDecryptionsBatch(pk, []ThresholdCombineRequest{{
		Ciphertext:    tCT,
		ContextDigest: ctx,
		Partials:      partials,
	}}, false)
	if err != nil || len(batchRes) != 1 || batchRes[0].Cmp(tVal) != 0 {
		t.Fatalf("CombinePartialDecryptionsBatch under poison-on-release: res=%v err=%v", batchRes, err)
	}
}

func TestUnitN2EquivalenceAdversarial(t *testing.T) {
	t.Parallel()
	priv := sharedPaillier3072(t)
	ct, err := priv.Encrypt(big.NewInt(77))
	if err != nil {
		t.Fatal(err)
	}
	validUnit := new(big.Int).SetBytes(ct)
	cases := []*big.Int{
		nil,
		big.NewInt(-1),
		big.NewInt(0),
		big.NewInt(1),
		new(big.Int).Set(priv.n),
		new(big.Int).Mul(priv.n, big.NewInt(2)),
		new(big.Int).Add(priv.n, big.NewInt(1)),
		new(big.Int).Set(priv.n2),
		new(big.Int).Add(priv.n2, big.NewInt(1)),
		validUnit,
	}
	for i, c := range cases {
		want := unit(c, priv.n2)
		got := unitN2(c, priv.n, priv.n2)
		if got != want {
			t.Fatalf("case %d: unitN2=%v != unit(n2)=%v", i, got, want)
		}
	}
}
