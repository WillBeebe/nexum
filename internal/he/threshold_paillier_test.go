package he

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"
)

func testContextDigest(label string) []byte {
	h := sha256.Sum256([]byte(label))
	return h[:]
}

func combinations(n, k int) [][]int {
	var out [][]int
	cur := make([]int, 0, k)
	var rec func(start int)
	rec = func(start int) {
		if len(cur) == k {
			cp := make([]int, k)
			copy(cp, cur)
			out = append(out, cp)
			return
		}
		for i := start; i <= n-(k-len(cur))+1; i++ {
			cur = append(cur, i)
			rec(i + 1)
			cur = cur[:len(cur)-1]
		}
	}
	rec(1)
	return out
}

var (
	sharedThresh2of3Once     sync.Once
	sharedThresh2of3PK       *ThresholdPublicKey
	sharedThresh2of3Shares   []*ThresholdKeyShare
	sharedThresh2of3Err      error
	sharedThresh2of3Duration time.Duration

	sharedThresh3of5Once     sync.Once
	sharedThresh3of5PK       *ThresholdPublicKey
	sharedThresh3of5Shares   []*ThresholdKeyShare
	sharedThresh3of5Err      error
	sharedThresh3of5Duration time.Duration
)

func sharedThreshold2of3(t *testing.T) (*ThresholdPublicKey, []*ThresholdKeyShare) {
	t.Helper()
	sharedThresh2of3Once.Do(func() {
		start := time.Now()
		sharedThresh2of3PK, sharedThresh2of3Shares, sharedThresh2of3Err = GenerateThresholdKey(ThresholdParams{
			Bits:      0, // defaults to DefaultThresholdPaillierBits (3072)
			Threshold: 2,
			Total:     3,
		})
		sharedThresh2of3Duration = time.Since(start)
	})
	if sharedThresh2of3Err != nil {
		t.Fatalf("shared GenerateThresholdKey(2-of-3, default bits): %v", sharedThresh2of3Err)
	}
	return sharedThresh2of3PK, sharedThresh2of3Shares
}

func sharedThreshold3of5(t *testing.T) (*ThresholdPublicKey, []*ThresholdKeyShare) {
	t.Helper()
	sharedThresh3of5Once.Do(func() {
		start := time.Now()
		sharedThresh3of5PK, sharedThresh3of5Shares, sharedThresh3of5Err = GenerateThresholdKey(ThresholdParams{
			Bits:      MinThresholdPaillierBits, // 3072
			Threshold: 3,
			Total:     5,
		})
		sharedThresh3of5Duration = time.Since(start)
	})
	if sharedThresh3of5Err != nil {
		t.Fatalf("shared GenerateThresholdKey(3-of-5, %d): %v", MinThresholdPaillierBits, sharedThresh3of5Err)
	}
	return sharedThresh3of5PK, sharedThresh3of5Shares
}

func TestThresholdPaillierDKGAndAllSubsets(t *testing.T) {
	cases := []struct {
		name      string
		threshold int
		total     int
		getKey    func(*testing.T) (*ThresholdPublicKey, []*ThresholdKeyShare)
	}{
		{name: "2-of-3", threshold: 2, total: 3, getKey: sharedThreshold2of3},
		{name: "3-of-5", threshold: 3, total: 5, getKey: sharedThreshold3of5},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pk, shares := tc.getKey(t)
			if pk.KeySize() != 3072 {
				t.Fatalf("expected 3072-bit key, got %d", pk.KeySize())
			}
			if len(pk.NBytes()) != 384 {
				t.Fatalf("expected 384-byte modulus, got %d", len(pk.NBytes()))
			}
			if err := pk.Validate(); err != nil {
				t.Fatalf("pk.Validate(): %v", err)
			}
			if len(shares) != tc.total {
				t.Fatalf("expected %d shares, got %d", tc.total, len(shares))
			}

			// Verify every key share independently and check RestoreThresholdKeyShare round-trip.
			for i, sh := range shares {
				if sh.Index != i+1 {
					t.Fatalf("share %d has index %d", i, sh.Index)
				}
				if err := VerifyKeyShare(pk, sh); err != nil {
					t.Fatalf("VerifyKeyShare(index=%d): %v", sh.Index, err)
				}
				restored, err := RestoreThresholdKeyShare(pk, sh.Index, sh.ExportShareBytes())
				if err != nil {
					t.Fatalf("RestoreThresholdKeyShare(index=%d): %v", sh.Index, err)
				}
				if err := VerifyKeyShare(pk, restored); err != nil {
					t.Fatalf("VerifyKeyShare(restored %d): %v", sh.Index, err)
				}
			}

			// Verify Feldman Lagrange algebraic invariant:
			// prod_{i in S} v_i^{lambda_{0,i}^S} == C_0^Delta (mod N^2) for every t-subset.
			parsed, err := parseAndValidateThresholdPublic(pk)
			if err != nil {
				t.Fatalf("parseAndValidateThresholdPublic: %v", err)
			}
			c0Delta := new(big.Int).Exp(parsed.comms[0], parsed.delta, parsed.n2)
			subsets := combinations(tc.total, tc.threshold)
			for _, sub := range subsets {
				acc := big.NewInt(1)
				for _, idx := range sub {
					lam, err := lagrangeCoeff(parsed.delta, sub, idx)
					if err != nil {
						t.Fatalf("lagrangeCoeff(%v, %d): %v", sub, idx, err)
					}
					vi := parsed.vKeys[idx-1]
					var term *big.Int
					if lam.Sign() >= 0 {
						term = new(big.Int).Exp(vi, lam, parsed.n2)
					} else {
						inv := new(big.Int).ModInverse(vi, parsed.n2)
						term = new(big.Int).Exp(inv, new(big.Int).Neg(lam), parsed.n2)
					}
					acc.Mul(acc, term)
					acc.Mod(acc, parsed.n2)
				}
				if acc.Cmp(c0Delta) != 0 {
					t.Fatalf("Feldman Lagrange check failed for subset %v", sub)
				}
			}

			// Verify homomorphic sums, scalar multiplication, 0, empty ct=[]byte{1}, and large plaintext.
			nMinus1 := new(big.Int).Sub(new(big.Int).SetBytes(pk.N), big.NewInt(1))
			ct17, err := pk.Encrypt(big.NewInt(17))
			if err != nil {
				t.Fatalf("Encrypt(17): %v", err)
			}
			ct25, err := pk.Encrypt(big.NewInt(25))
			if err != nil {
				t.Fatalf("Encrypt(25): %v", err)
			}
			ctSum, err := pk.Add(ct17, ct25)
			if err != nil {
				t.Fatalf("Add: %v", err)
			}
			ctScaled, err := pk.Scale(ctSum, 7)
			if err != nil {
				t.Fatalf("Scale: %v", err)
			}

			plaintexts := []struct {
				label string
				ct    []byte
				want  *big.Int
			}{
				{label: "zero-identity", ct: []byte{1}, want: big.NewInt(0)},
				{label: "zero-encrypted", ct: mustEncrypt(t, pk, big.NewInt(0)), want: big.NewInt(0)},
				{label: "one", ct: mustEncrypt(t, pk, big.NewInt(1)), want: big.NewInt(1)},
				{label: "homomorphic-sum-scaled", ct: ctScaled, want: big.NewInt((17 + 25) * 7)},
				{label: "near-modulus", ct: mustEncrypt(t, pk, nMinus1), want: nMinus1},
			}

			for _, pt := range plaintexts {
				ctx := testContextDigest(tc.name + "/" + pt.label)
				allPartials := make([]ThresholdPartialShare, tc.total)
				for i, sh := range shares {
					ps, err := sh.PartialDecrypt(pt.ct, ctx)
					if err != nil {
						t.Fatalf("PartialDecrypt(%s, auth=%d): %v", pt.label, sh.Index, err)
					}
					if err := VerifyPartialDecryption(pk, pt.ct, *ps, ctx); err != nil {
						t.Fatalf("VerifyPartialDecryption(%s, auth=%d): %v", pt.label, sh.Index, err)
					}
					allPartials[i] = *ps
				}

				// Every single t-of-n subset must reconstruct the exact plaintext.
				for _, sub := range subsets {
					subPartials := make([]ThresholdPartialShare, len(sub))
					for i, idx := range sub {
						subPartials[i] = allPartials[idx-1]
					}
					got, err := CombinePartialDecryptions(pk, pt.ct, subPartials, ctx)
					if err != nil {
						t.Fatalf("CombinePartialDecryptions(%s, subset=%v): %v", pt.label, sub, err)
					}
					if got.Cmp(pt.want) != 0 {
						t.Fatalf("%s subset %v: got %s, want %s", pt.label, sub, got, pt.want)
					}
				}

				// Full n-of-n slice also reconstructs exact plaintext.
				gotAll, err := CombinePartialDecryptions(pk, pt.ct, allPartials, ctx)
				if err != nil {
					t.Fatalf("CombinePartialDecryptions(%s, all): %v", pt.label, err)
				}
				if gotAll.Cmp(pt.want) != 0 {
					t.Fatalf("%s all: got %s, want %s", pt.label, gotAll, pt.want)
				}
			}
		})
	}
}

func mustEncrypt(t *testing.T, pk *ThresholdPublicKey, m *big.Int) []byte {
	t.Helper()
	ct, err := pk.Encrypt(m)
	if err != nil {
		t.Fatalf("Encrypt(%s): %v", m, err)
	}
	return ct
}

func TestThresholdPaillierProductionKeySizeAndInterop(t *testing.T) {
	if DefaultThresholdPaillierBits != 3072 || MinThresholdPaillierBits != 3072 {
		t.Fatalf("unexpected threshold constants: Default=%d Min=%d, want 3072/3072", DefaultThresholdPaillierBits, MinThresholdPaillierBits)
	}

	// Verify 3072-bit DefaultThresholdPaillierBits keygen, FromPublic interop, binary NXOR01 bit proofs, and decrypt soundness.
	pk, shares := sharedThreshold2of3(t)
	t.Logf("3072-bit safe-prime trusted-dealer threshold keygen completed in %s", sharedThresh2of3Duration)
	if pk.KeySize() != DefaultThresholdPaillierBits {
		t.Fatalf("expected %d-bit default key, got %d", DefaultThresholdPaillierBits, pk.KeySize())
	}
	if len(pk.NBytes()) != 384 {
		t.Fatalf("expected 384-byte modulus, got %d", len(pk.NBytes()))
	}

	pub, err := FromPublic(pk.NBytes())
	if err != nil {
		t.Fatalf("FromPublic(3072): %v", err)
	}
	domain := []byte("nexum/v3/test-interop/bit")
	ct0, r0, err := pub.EncryptBitWithR(0)
	if err != nil {
		t.Fatalf("EncryptBitWithR(0): %v", err)
	}
	pf0, err := pub.ProveBit(new(big.Int).SetBytes(ct0), r0, 0, domain)
	if err != nil {
		t.Fatalf("ProveBit(0): %v", err)
	}
	if !bytes.HasPrefix(pf0, []byte(bitORBinaryMagicV1)) {
		t.Fatalf("expected binary NXOR01 bit proof prefix")
	}
	if err := pub.VerifyBit(ct0, pf0, domain); err != nil {
		t.Fatalf("VerifyBit(0): %v", err)
	}

	ct1, r1, err := pub.EncryptBitWithR(1)
	if err != nil {
		t.Fatalf("EncryptBitWithR(1): %v", err)
	}
	pf1, err := pub.ProveBit(new(big.Int).SetBytes(ct1), r1, 1, domain)
	if err != nil {
		t.Fatalf("ProveBit(1): %v", err)
	}
	if err := pub.VerifyBit(ct1, pf1, domain); err != nil {
		t.Fatalf("VerifyBit(1): %v", err)
	}

	ctSum, err := pub.Add(ct0, ct1)
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	ctSum, err = pub.Add(ctSum, ct1)
	if err != nil {
		t.Fatalf("Add 2: %v", err)
	}
	ctx := testContextDigest("3072-interop")
	p1, err := shares[0].PartialDecrypt(ctSum, ctx)
	if err != nil {
		t.Fatalf("PartialDecrypt(1): %v", err)
	}
	p3, err := shares[2].PartialDecrypt(ctSum, ctx)
	if err != nil {
		t.Fatalf("PartialDecrypt(3): %v", err)
	}
	got, err := CombinePartialDecryptions(pk, ctSum, []ThresholdPartialShare{*p1, *p3}, ctx)
	if err != nil {
		t.Fatalf("CombinePartialDecryptions(3072): %v", err)
	}
	if got.Cmp(big.NewInt(2)) != 0 {
		t.Fatalf("3072-bit tally: got %s, want 2", got)
	}

	ctDirect, err := pk.Encrypt(big.NewInt(1337))
	if err != nil {
		t.Fatalf("Encrypt(3072): %v", err)
	}
	ctxDirect := testContextDigest("3072-prod")
	q2, err := shares[1].PartialDecrypt(ctDirect, ctxDirect)
	if err != nil {
		t.Fatalf("PartialDecrypt(3072, auth=2): %v", err)
	}
	q3, err := shares[2].PartialDecrypt(ctDirect, ctxDirect)
	if err != nil {
		t.Fatalf("PartialDecrypt(3072, auth=3): %v", err)
	}
	gotDirect, err := CombinePartialDecryptions(pk, ctDirect, []ThresholdPartialShare{*q2, *q3}, ctxDirect)
	if err != nil {
		t.Fatalf("CombinePartialDecryptions(3072 direct): %v", err)
	}
	if gotDirect.Cmp(big.NewInt(1337)) != 0 {
		t.Fatalf("3072-bit decrypt: got %s, want 1337", gotDirect)
	}
}

func TestThresholdPaillierAdversarial(t *testing.T) {
	// Invalid parameters fail closed, including 512, 1024, and 2048-bit moduli.
	invalidParams := []ThresholdParams{
		{Bits: 3072, Threshold: 1, Total: 3},  // single-host custody rejected
		{Bits: 3072, Threshold: 4, Total: 3},  // t > n
		{Bits: 3072, Threshold: 0, Total: 3},  // t == 0
		{Bits: 256, Threshold: 2, Total: 3},   // bits < 3072
		{Bits: 512, Threshold: 2, Total: 3},   // 512 rejected (< 3072)
		{Bits: 1024, Threshold: 2, Total: 3},  // 1024 rejected (< 3072)
		{Bits: 2048, Threshold: 2, Total: 3},  // 2048 rejected (< 3072)
		{Bits: 3070, Threshold: 2, Total: 3},  // 3070 rejected (< 3072)
		{Bits: 3073, Threshold: 2, Total: 3},  // odd bits
		{Bits: 8194, Threshold: 2, Total: 3},  // > MaxThresholdPaillierBits
		{Bits: 3072, Threshold: 2, Total: 65}, // n > MaxThresholdParties
	}
	for _, p := range invalidParams {
		if _, _, err := GenerateThresholdKey(p); !errors.Is(err, ErrThresholdParams) {
			t.Fatalf("GenerateThresholdKey(%+v): got %v, want ErrThresholdParams", p, err)
		}
	}

	// Sub-3072-bit and <384-byte moduli rejected by validateThresholdModulus and ThresholdPublicKey.Validate.
	for _, weakBits := range []int{512, 1024, 2048, 3064, 3071} {
		weakN := testRSAModulusOfBits(t, weakBits)
		if _, err := validateThresholdModulus(weakN.Bytes()); !errors.Is(err, ErrThresholdPublicKey) {
			t.Fatalf("validateThresholdModulus(%d bits / %d bytes): got %v, want ErrThresholdPublicKey", weakBits, len(weakN.Bytes()), err)
		}
		badModPK := &ThresholdPublicKey{
			N:                weakN.Bytes(),
			V:                []byte{4},
			Threshold:        2,
			Total:            3,
			VerificationKeys: [][]byte{{2}, {2}, {2}},
			Commitments:      [][]byte{{2}, {2}},
		}
		if err := badModPK.Validate(); !errors.Is(err, ErrThresholdPublicKey) {
			t.Fatalf("ThresholdPublicKey.Validate(%d bits): got %v, want ErrThresholdPublicKey", weakBits, err)
		}
	}

	pk, shares := sharedThreshold3of5(t)

	// Post-distribution zero single-host custody: JSON encoding of ThresholdPublicKey has only public fields.
	pubJSON, err := json.Marshal(pk)
	if err != nil {
		t.Fatalf("json.Marshal(pk): %v", err)
	}
	var pubFields map[string]any
	if err := json.Unmarshal(pubJSON, &pubFields); err != nil {
		t.Fatalf("json.Unmarshal(pk): %v", err)
	}
	for _, forbidden := range []string{"lambda", "mu", "d", "p", "q", "share", "secret"} {
		if _, exists := pubFields[forbidden]; exists {
			t.Fatalf("ThresholdPublicKey leaked forbidden secret field %q", forbidden)
		}
	}

	ct := mustEncrypt(t, pk, big.NewInt(77))
	ctOther := mustEncrypt(t, pk, big.NewInt(88))
	ctx := testContextDigest("adversarial-ctx")
	wrongCtx := testContextDigest("wrong-ctx")

	partials := make([]ThresholdPartialShare, 5)
	for i, sh := range shares {
		ps, err := sh.PartialDecrypt(ct, ctx)
		if err != nil {
			t.Fatalf("PartialDecrypt(%d): %v", i+1, err)
		}
		partials[i] = *ps
	}

	// 1. < t shares fail closed (0, 1, and 2 shares for 3-of-5).
	for count := 0; count < 3; count++ {
		if _, err := CombinePartialDecryptions(pk, ct, partials[:count], ctx); !errors.Is(err, ErrInsufficientShares) {
			t.Fatalf("%d shares for 3-of-5: got %v, want ErrInsufficientShares", count, err)
		}
	}

	// 2. Corrupted c_i rejected by ZK proof.
	corruptCI := partials[0]
	corruptCI.PartialCiphertext = append([]byte(nil), partials[0].PartialCiphertext...)
	corruptCI.PartialCiphertext[len(corruptCI.PartialCiphertext)-1] ^= 0x01
	if err := VerifyPartialDecryption(pk, ct, corruptCI, ctx); !errors.Is(err, ErrThresholdProof) {
		t.Fatalf("corrupted c_i VerifyPartialDecryption: got %v, want ErrThresholdProof", err)
	}
	if _, err := CombinePartialDecryptions(pk, ct, []ThresholdPartialShare{corruptCI, partials[1], partials[2]}, ctx); !errors.Is(err, ErrThresholdProof) {
		t.Fatalf("corrupted c_i CombinePartialDecryptions: got %v, want ErrThresholdProof", err)
	}

	// 3. Sign-flipped c_i' = N^2 - c_i with original proof rejected (c_i bound in transcript).
	n := new(big.Int).SetBytes(pk.N)
	n2 := new(big.Int).Mul(n, n)
	negCI := new(big.Int).Sub(n2, new(big.Int).SetBytes(partials[0].PartialCiphertext))
	signFlipped := partials[0]
	signFlipped.PartialCiphertext = negCI.Bytes()
	if err := VerifyPartialDecryption(pk, ct, signFlipped, ctx); !errors.Is(err, ErrThresholdProof) {
		t.Fatalf("sign-flipped c_i with original proof: got %v, want ErrThresholdProof", err)
	}

	// 4. Tampered proof fields A, B, Z and non-canonical leading zero / oversized Z rejected.
	tamperProof := func(name string, mutate func(p *ThresholdPartialShare)) {
		t.Helper()
		bad := partials[0]
		bad.Proof.A = append([]byte(nil), bad.Proof.A...)
		bad.Proof.B = append([]byte(nil), bad.Proof.B...)
		bad.Proof.Z = append([]byte(nil), bad.Proof.Z...)
		mutate(&bad)
		if err := VerifyPartialDecryption(pk, ct, bad, ctx); !errors.Is(err, ErrThresholdProof) {
			t.Fatalf("tampered %s: got %v, want ErrThresholdProof", name, err)
		}
	}
	tamperProof("Proof.A", func(p *ThresholdPartialShare) { p.Proof.A[len(p.Proof.A)-1] ^= 0x01 })
	tamperProof("Proof.B", func(p *ThresholdPartialShare) { p.Proof.B[len(p.Proof.B)-1] ^= 0x01 })
	tamperProof("Proof.Z", func(p *ThresholdPartialShare) { p.Proof.Z[len(p.Proof.Z)-1] ^= 0x01 })
	tamperProof("leading-zero-Z", func(p *ThresholdPartialShare) { p.Proof.Z = append([]byte{0x00}, p.Proof.Z...) })
	tamperProof("oversized-Z", func(p *ThresholdPartialShare) {
		maxBits := maxThresholdZKResponseBits(pk.KeySize(), factorialBig(pk.Total).BitLen())
		huge := new(big.Int).Lsh(big.NewInt(1), uint(maxBits+1))
		p.Proof.Z = huge.Bytes()
	})
	tamperProof("non-unit-c_i", func(p *ThresholdPartialShare) { p.PartialCiphertext = n.Bytes() })

	// 5. Swapped authority index rejected.
	swapped := partials[0]
	swapped.Index = 2
	if err := VerifyPartialDecryption(pk, ct, swapped, ctx); !errors.Is(err, ErrThresholdProof) {
		t.Fatalf("swapped index: got %v, want ErrThresholdProof", err)
	}

	// 6. Duplicate authority index rejected (both at t shares and at > t shares).
	if _, err := CombinePartialDecryptions(pk, ct, []ThresholdPartialShare{partials[0], partials[1], partials[0]}, ctx); !errors.Is(err, ErrDuplicateShareIndex) {
		t.Fatalf("duplicate index (t): got %v, want ErrDuplicateShareIndex", err)
	}
	if _, err := CombinePartialDecryptions(pk, ct, []ThresholdPartialShare{partials[0], partials[1], partials[2], partials[0]}, ctx); !errors.Is(err, ErrDuplicateShareIndex) {
		t.Fatalf("duplicate index (t+1): got %v, want ErrDuplicateShareIndex", err)
	}

	// 7. Forged (t+1)-th share appended to t valid shares must STILL be rejected.
	forgedFourth := partials[3]
	forgedFourth.PartialCiphertext = append([]byte(nil), forgedFourth.PartialCiphertext...)
	forgedFourth.PartialCiphertext[len(forgedFourth.PartialCiphertext)-1] ^= 0x04
	if _, err := CombinePartialDecryptions(pk, ct, []ThresholdPartialShare{partials[0], partials[1], partials[2], forgedFourth}, ctx); !errors.Is(err, ErrThresholdProof) {
		t.Fatalf("forged 4th share in 3-of-5: got %v, want ErrThresholdProof", err)
	}

	// 8. Wrong contextDigest or mismatched ciphertext rejected.
	if err := VerifyPartialDecryption(pk, ct, partials[0], wrongCtx); !errors.Is(err, ErrThresholdProof) {
		t.Fatalf("wrong contextDigest: got %v, want ErrThresholdProof", err)
	}
	if err := VerifyPartialDecryption(pk, ctOther, partials[0], ctx); !errors.Is(err, ErrThresholdProof) {
		t.Fatalf("wrong ciphertext replay: got %v, want ErrThresholdProof", err)
	}

	// 9. Feldman share verification rejects tampered share, swapped index, and tampered commitment.
	badShare := &ThresholdKeyShare{
		Index:  shares[0].Index,
		Public: pk.Clone(),
		share:  new(big.Int).Add(shares[0].share, big.NewInt(1)),
	}
	if err := VerifyKeyShare(pk, badShare); !errors.Is(err, ErrThresholdKeyShare) {
		t.Fatalf("tampered share VerifyKeyShare: got %v, want ErrThresholdKeyShare", err)
	}
	swappedShare := &ThresholdKeyShare{
		Index:  2,
		Public: pk.Clone(),
		share:  new(big.Int).Set(shares[0].share),
	}
	if err := VerifyKeyShare(pk, swappedShare); !errors.Is(err, ErrThresholdKeyShare) {
		t.Fatalf("swapped index VerifyKeyShare: got %v, want ErrThresholdKeyShare", err)
	}
	badPK := pk.Clone()
	badPK.Commitments[1][len(badPK.Commitments[1])-1] ^= 0x01
	if err := badPK.Validate(); !errors.Is(err, ErrThresholdPublicKey) {
		t.Fatalf("tampered Feldman commitment Validate: got %v, want ErrThresholdPublicKey", err)
	}
	if err := VerifyKeyShare(badPK, shares[0]); !errors.Is(err, ErrThresholdPublicKey) {
		t.Fatalf("tampered Feldman commitment VerifyKeyShare: got %v, want ErrThresholdPublicKey", err)
	}

	// 10. Wiped share cannot decrypt or verify.
	wiped, err := RestoreThresholdKeyShare(pk, shares[0].Index, shares[0].ExportShareBytes())
	if err != nil {
		t.Fatalf("RestoreThresholdKeyShare: %v", err)
	}
	wiped.Wipe()
	if wiped.ExportShareBytes() != nil {
		t.Fatalf("wiped share still exported bytes")
	}
	if _, err := wiped.PartialDecrypt(ct, ctx); !errors.Is(err, ErrThresholdKeyShare) {
		t.Fatalf("wiped share PartialDecrypt: got %v, want ErrThresholdKeyShare", err)
	}
}

func TestThresholdPaillierConcurrentRace(t *testing.T) {
	pk, shares := sharedThreshold3of5(t)
	ct := mustEncrypt(t, pk, big.NewInt(2026))
	ctx := testContextDigest("race-ctx")

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			partials := make([]ThresholdPartialShare, 3)
			for k := 0; k < 3; k++ {
				sh := shares[(worker+k)%len(shares)]
				ps, err := sh.PartialDecrypt(ct, ctx)
				if err != nil {
					errs <- err
					return
				}
				if err := VerifyPartialDecryption(pk, ct, *ps, ctx); err != nil {
					errs <- err
					return
				}
				partials[k] = *ps
			}
			got, err := CombinePartialDecryptions(pk, ct, partials, ctx)
			if err != nil {
				errs <- err
				return
			}
			if got.Cmp(big.NewInt(2026)) != 0 {
				errs <- ErrThresholdDecrypt
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent threshold paillier failure: %v", err)
	}
}

func TestThresholdWipeBigInt(t *testing.T) {
	wipeBigInt(nil) // nil-safe

	x := new(big.Int).Lsh(big.NewInt(0x12345), 128)
	words := x.Bits()
	if len(words) == 0 {
		t.Fatalf("expected non-empty backing words before wipe")
	}
	wipeBigInt(x)
	if x.Sign() != 0 {
		t.Fatalf("expected zeroed value after wipeBigInt, got %s", x)
	}
	for i, w := range words {
		if w != 0 {
			t.Fatalf("backing word[%d] not zeroed: %#x", i, w)
		}
	}
}
