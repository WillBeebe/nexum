package he

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// buildPrimePowerModulus constructs N = 3^1939 (3074 bits, 385 bytes, odd),
// which violates Paillier's requirement gcd(N, phi(N)) == 1 so g^3 = (1+N)^3
// is an N-th power mod N^2.
func buildPrimePowerModulus() (n, w *big.Int) {
	n = new(big.Int).Exp(big.NewInt(3), big.NewInt(1939), nil)
	n2 := new(big.Int).Mul(n, n)
	y := new(big.Int).Exp(big.NewInt(4), n, n2)
	l := new(big.Int).Div(new(big.Int).Sub(y, big.NewInt(1)), n)
	u := new(big.Int).Div(l, big.NewInt(3))
	uInv := new(big.Int).ModInverse(u, n)
	w = new(big.Int).Exp(big.NewInt(4), uInv, n)
	return n, w
}

// buildLargePrimePowerModulus constructs N = p^193 with prime p = 65539 > 65537.
// N is 3089 bits (>= 3072), odd, composite, non-square, and has NO prime factor <= 65537,
// so it passes cheap modulus filters and directly exercises the GMR coprimality NIZK.
func buildLargePrimePowerModulus(t *testing.T) (p, n, w *big.Int) {
	t.Helper()
	p = big.NewInt(65539)
	if !p.ProbablyPrime(20) {
		t.Fatal("65539 must be prime")
	}
	n = new(big.Int).Exp(p, big.NewInt(193), nil)
	n2 := new(big.Int).Mul(n, n)
	// By LTE, (1+p)^N = (1+p)^(p^193) == 1 + p*u*N (mod N^2) with u == 1 (mod p),
	// so gcd(u, N) == 1 and w = (1+p)^(u^-1 mod N) mod N satisfies w^N == 1 + p*N == g^p (mod N^2).
	base := new(big.Int).Add(p, big.NewInt(1))
	y := new(big.Int).Exp(base, n, n2)
	l, lRem := new(big.Int).QuoRem(new(big.Int).Sub(y, big.NewInt(1)), n, new(big.Int))
	if lRem.Sign() != 0 {
		t.Fatal("expected (1+p)^N == 1 (mod N)")
	}
	u, uRem := new(big.Int).QuoRem(l, p, new(big.Int))
	if uRem.Sign() != 0 {
		t.Fatal("expected L((1+p)^N) divisible by p")
	}
	uInv := new(big.Int).ModInverse(u, n)
	if uInv == nil {
		t.Fatal("expected gcd(u, N) == 1")
	}
	w = new(big.Int).Exp(base, uInv, n)
	// Sanity-check the equivocation identity w^N == g^p (mod N^2).
	g := new(big.Int).Add(n, big.NewInt(1))
	if new(big.Int).Exp(w, n, n2).Cmp(new(big.Int).Exp(g, p, n2)) != 0 {
		t.Fatal("w^N != g^p (mod N^2)")
	}
	return p, n, w
}

// TestV202_FromPublicRejectsPrimePowerAndInvalidModuli verifies BUG-01:
// FromPublic rejects prime-power moduli with small prime factors (3^1939, 3^1940, 65537*q),
// leading-zero encodings, probable primes, exact squares, even moduli, and <3072-bit moduli.
func TestV202_FromPublicRejectsPrimePowerAndInvalidModuli(t *testing.T) {
	n3Pow1939, _ := buildPrimePowerModulus()
	if _, err := FromPublic(n3Pow1939.Bytes()); err == nil {
		t.Fatal("FromPublic accepted prime-power modulus N=3^1939")
	}

	// Non-square odd prime power with small prime factor (>= 3072 bits).
	n3Pow1940 := new(big.Int).Exp(big.NewInt(3), big.NewInt(1940), nil)
	if _, err := FromPublic(n3Pow1940.Bytes()); err == nil {
		t.Fatal("FromPublic accepted prime-power modulus N=3^1940")
	}

	// Boundary small prime factor 65537 * 3072-bit prime.
	bigPrime, err := rand.Prime(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromPublic(bigPrime.Bytes()); err == nil {
		t.Fatal("FromPublic accepted probable prime modulus")
	}
	with65537 := new(big.Int).Mul(big.NewInt(65537), bigPrime)
	if _, err := FromPublic(with65537.Bytes()); err == nil {
		t.Fatal("FromPublic accepted modulus divisible by 65537")
	}

	// Exact square p^2 of a 1537-bit prime (no prime factor <= 65537, composite, odd, >= 3072 bits).
	p1537, err := rand.Prime(rand.Reader, 1537)
	if err != nil {
		t.Fatal(err)
	}
	squareMod := new(big.Int).Mul(p1537, p1537)
	if _, err := FromPublic(squareMod.Bytes()); err == nil {
		t.Fatal("FromPublic accepted exact square modulus p^2")
	}

	// Sub-3072-bit well-formed RSA moduli (512, 1024, 2048, and 384-byte 3071-bit) rejected.
	for _, weakBits := range []int{512, 1024, 2048, 3071} {
		weakN := testRSAModulusOfBits(t, weakBits)
		if _, err := FromPublic(weakN.Bytes()); err == nil {
			t.Fatalf("FromPublic accepted sub-3072-bit (%d-bit) modulus", weakBits)
		}
	}

	// Leading-zero non-canonical encoding of a valid 3072-bit modulus.
	valid := sharedPaillier3072(t)
	padded := append([]byte{0x00}, valid.N().Bytes()...)
	if _, err := FromPublic(padded); err == nil {
		t.Fatal("FromPublic accepted leading-zero non-canonical modulus")
	}
}

// TestV202_GMRCoprimalityNIZKRejectsPrimePowerAboveTrialBound verifies BUG-01:
// even for a composite prime-power modulus N = 65539^193 whose sole prime factor is
// strictly above the 65537 trial-division bound (and non-square), the Gennaro-Micciancio-Rabin
// coprimality NIZK in ProveEqual/VerifyEqual prevents equivocation.
func TestV202_GMRCoprimalityNIZKRejectsPrimePowerAboveTrialBound(t *testing.T) {
	p, n, w := buildLargePrimePowerModulus(t)
	pub, err := FromPublic(n.Bytes())
	if err != nil {
		t.Fatalf("expected N=65539^193 (all factors > 65537, composite, non-square, >=3072 bits) to pass FromPublic, got %v", err)
	}

	// Verify ProveEqual refuses both public-only key and non-coprime private key (gcd(N, lambda) = p != 1).
	ct := []byte{1}
	wInv := new(big.Int).ModInverse(w, n)
	r1 := new(big.Int).Mod(wInv, n)
	if _, err := pub.ProveEqual(ct, p, r1); err == nil {
		t.Fatal("ProveEqual succeeded on verification-only FromPublic key")
	}
	phi := new(big.Int).Mul(new(big.Int).Exp(p, big.NewInt(192), nil), new(big.Int).Sub(p, big.NewInt(1)))
	badPriv := &Paillier{n: n, n2: pub.n2, g: pub.g, lambda: phi, mu: big.NewInt(1)}
	if _, err := badPriv.ProveEqual(ct, p, r1); err == nil {
		t.Fatal("ProveEqual succeeded when gcd(N, lambda) != 1")
	}

	// Verify mathematically that the deterministic GMR challenges for N=65539^193 have NO N-th root mod N
	// (an element y in Z_{p^193}^* is a p-th power only if y^(p-1) == 1 mod p^2).
	ys, err := coprimeChallenges(n)
	if err != nil {
		t.Fatal(err)
	}
	p2 := new(big.Int).Mul(p, p)
	pMinus1 := new(big.Int).Sub(p, big.NewInt(1))
	unsolvable := 0
	for _, y := range ys {
		if new(big.Int).Exp(y, pMinus1, p2).Cmp(big.NewInt(1)) != 0 {
			unsolvable++
		}
	}
	if unsolvable == 0 {
		t.Fatal("expected at least one GMR challenge to have no N-th root mod 65539^193")
	}

	// Forge an 8-round Schnorr (As, Zs) tuple for ct=[]byte{1} claiming BOTH p and 1000*p,
	// and verify VerifyEqual rejects missing, short, and forged R.
	for _, mult := range []int64{1, 1000} {
		claimed := new(big.Int).Mul(p, big.NewInt(mult))
		r := new(big.Int).Exp(wInv, big.NewInt(mult), n)
		ss := make([]*big.Int, eqRounds)
		as := make([][]byte, eqRounds)
		aInts := make([]*big.Int, eqRounds)
		for i := 0; i < eqRounds; i++ {
			s := big.NewInt(int64(7 + i))
			ss[i] = s
			a := new(big.Int).Exp(s, n, pub.n2)
			aInts[i] = a
			as[i] = a.Bytes()
		}
		es := eqChallenges(ct, claimed.Bytes(), as, n)
		zs := make([][]byte, eqRounds)
		gminv := pub.powGInv(claimed)
		for i := 0; i < eqRounds; i++ {
			z := new(big.Int).Exp(r, es[i], n)
			z.Mul(z, ss[i])
			z.Mod(z, n)
			zs[i] = z.Bytes()

			// Confirm every forged Schnorr equation closes without GMR (proving GMR alone stops it).
			lhs := new(big.Int).Exp(z, n, pub.n2)
			rhs := new(big.Int).Exp(gminv, es[i], pub.n2)
			rhs.Mul(rhs, aInts[i])
			rhs.Mod(rhs, pub.n2)
			if lhs.Cmp(rhs) != 0 {
				t.Fatalf("forged Schnorr equation round %d did not close for mult=%d", i, mult)
			}
		}

		badRs := [][][]byte{
			nil,
			make([][]byte, coprimeChallengeCount-1),
			func() [][]byte {
				rs := make([][]byte, coprimeChallengeCount)
				for i, y := range ys {
					rs[i] = y.Bytes()
				}
				return rs
			}(),
			func() [][]byte {
				rs := make([][]byte, coprimeChallengeCount)
				for i := range rs {
					rs[i] = []byte{2}
				}
				return rs
			}(),
		}
		for idx, fakeR := range badRs {
			raw, err := json.Marshal(zkProof{As: as, Zs: zs, R: fakeR})
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := pub.VerifyEqual(ct, claimed, raw); err != nil || ok {
				t.Fatalf("VerifyEqual accepted forged GMR proof case %d for mult=%d on N=65539^193", idx, mult)
			}
		}
	}

	// On a real 3072-bit key, missing/tampered/non-canonical R must also be rejected.
	realKey := sharedPaillier3072(t)
	m := big.NewInt(42)
	r := big.NewInt(1337)
	realCT, err := realKey.EncryptWithR(m, r)
	if err != nil {
		t.Fatal(err)
	}
	realProof, err := realKey.ProveEqual(realCT, m, r)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := realKey.VerifyEqual(realCT, m, realProof); err != nil || !ok {
		t.Fatalf("honest 3072-bit proof rejected: ok=%v err=%v", ok, err)
	}
	var pf zkProof
	if err := json.Unmarshal(realProof, &pf); err != nil {
		t.Fatal(err)
	}
	if len(pf.As) != eqRounds || len(pf.Zs) != eqRounds || len(pf.R) != coprimeChallengeCount {
		t.Fatalf("expected %d/%d/%d components, got %d/%d/%d", eqRounds, eqRounds, coprimeChallengeCount, len(pf.As), len(pf.Zs), len(pf.R))
	}
	// Missing R.
	noR, _ := json.Marshal(zkProof{As: pf.As, Zs: pf.Zs})
	if ok, _ := realKey.VerifyEqual(realCT, m, noR); ok {
		t.Fatal("VerifyEqual accepted proof with missing R")
	}
	// Tampered R[0].
	tamperedR := append([][]byte(nil), pf.R...)
	tamperedR[0] = append([]byte(nil), pf.R[0]...)
	tamperedR[0][len(tamperedR[0])-1] ^= 0x01
	badRJSON, _ := json.Marshal(zkProof{As: pf.As, Zs: pf.Zs, R: tamperedR})
	if ok, _ := realKey.VerifyEqual(realCT, m, badRJSON); ok {
		t.Fatal("VerifyEqual accepted proof with tampered R[0]")
	}
	// Leading-zero non-canonical R[0].
	paddedR := append([][]byte(nil), pf.R...)
	paddedR[0] = append([]byte{0x00}, pf.R[0]...)
	paddedRJSON, _ := json.Marshal(zkProof{As: pf.As, Zs: pf.Zs, R: paddedR})
	if ok, _ := realKey.VerifyEqual(realCT, m, paddedRJSON); ok {
		t.Fatal("VerifyEqual accepted proof with non-canonical leading-zero R[0]")
	}
}

// TestV202_ZKChallengeFramingBindingAndNonMalleability verifies BUG-29:
// (1) eqChallenges length-frames ct, m, commits[0..7] and binds canonical modulus N;
// (2) VerifyEqual rejects leading-zero As/Zs/R, wrong round counts, unknown JSON fields, and trailing bytes;
// (3) ProveEqual and VerifyEqual reject leading-zero non-canonical ct.
func TestV202_ZKChallengeFramingBindingAndNonMalleability(t *testing.T) {
	p1 := sharedPaillier3072(t)
	p2 := sharedPaillier3072Alt(t)

	commitsA := [][]byte{{0x04}, {0x05}, {0x06}, {0x07}, {0x08}, {0x09}, {0x0a}, {0x0b}}
	commitsB := [][]byte{{0x03, 0x04}, {0x05}, {0x06}, {0x07}, {0x08}, {0x09}, {0x0a}, {0x0b}}
	commitsC := [][]byte{{0x03}, {0x04, 0x05}, {0x06}, {0x07}, {0x08}, {0x09}, {0x0a}, {0x0b}}

	e1 := eqChallenges([]byte{0x01, 0x02}, []byte{0x03}, commitsA, p1.n)
	e2 := eqChallenges([]byte{0x01}, []byte{0x02, 0x03}, commitsA, p1.n)
	if e1[0].Cmp(e2[0]) == 0 {
		t.Fatal("eqChallenges collided across (ct, m) boundary")
	}
	e3 := eqChallenges([]byte{0x01}, []byte{0x02, 0x03}, commitsA, p1.n)
	e4 := eqChallenges([]byte{0x01}, []byte{0x02}, commitsB, p1.n)
	if e3[0].Cmp(e4[0]) == 0 {
		t.Fatal("eqChallenges collided across (m, commit[0]) boundary")
	}
	e5 := eqChallenges([]byte{0x01}, []byte{0x02}, commitsC, p1.n)
	if e4[0].Cmp(e5[0]) == 0 {
		t.Fatal("eqChallenges collided across (commit[0], commit[1]) boundary")
	}
	if e1[0].Cmp(e1[1]) == 0 {
		t.Fatal("eqChallenges emitted identical challenges across rounds 0 and 1")
	}
	eKey1 := eqChallenges([]byte{0x01}, []byte{0x02}, commitsA, p1.n)
	eKey2 := eqChallenges([]byte{0x01}, []byte{0x02}, commitsA, p2.n)
	if eKey1[0].Cmp(eKey2[0]) == 0 {
		t.Fatal("eqChallenges did not bind public modulus N")
	}

	m := big.NewInt(42)
	r := big.NewInt(1337)
	ct, err := p1.EncryptWithR(m, r)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := p1.ProveEqual(ct, m, r)
	if err != nil {
		t.Fatal(err)
	}
	var pf zkProof
	if err := json.Unmarshal(proof, &pf); err != nil {
		t.Fatal(err)
	}

	// Leading-zero As[0].
	padAs := append([][]byte(nil), pf.As...)
	padAs[0] = append([]byte{0x00}, pf.As[0]...)
	padA, _ := json.Marshal(zkProof{As: padAs, Zs: pf.Zs, R: pf.R})
	if ok, _ := p1.VerifyEqual(ct, m, padA); ok {
		t.Fatal("VerifyEqual accepted non-canonical leading-zero As[0]")
	}
	// Leading-zero Zs[0].
	padZs := append([][]byte(nil), pf.Zs...)
	padZs[0] = append([]byte{0x00}, pf.Zs[0]...)
	padZ, _ := json.Marshal(zkProof{As: pf.As, Zs: padZs, R: pf.R})
	if ok, _ := p1.VerifyEqual(ct, m, padZ); ok {
		t.Fatal("VerifyEqual accepted non-canonical leading-zero Zs[0]")
	}
	// Wrong round count (1, 7, 9).
	for _, n := range []int{0, 1, 7} {
		shortProof, _ := json.Marshal(zkProof{As: pf.As[:n], Zs: pf.Zs[:n], R: pf.R})
		if ok, _ := p1.VerifyEqual(ct, m, shortProof); ok {
			t.Fatalf("VerifyEqual accepted proof with %d rounds", n)
		}
	}
	nineProof, _ := json.Marshal(zkProof{As: append(append([][]byte(nil), pf.As...), pf.As[0]), Zs: append(append([][]byte(nil), pf.Zs...), pf.Zs[0]), R: pf.R})
	if ok, _ := p1.VerifyEqual(ct, m, nineProof); ok {
		t.Fatal("VerifyEqual accepted proof with 9 rounds")
	}
	// Legacy single-round JSON schema.
	legacy, _ := json.Marshal(struct {
		A []byte   `json:"a"`
		Z []byte   `json:"z"`
		R [][]byte `json:"r"`
	}{A: pf.As[0], Z: pf.Zs[0], R: pf.R})
	if ok, _ := p1.VerifyEqual(ct, m, legacy); ok {
		t.Fatal("VerifyEqual accepted legacy single-round JSON proof")
	}
	// Unknown JSON field.
	extraField, _ := json.Marshal(struct {
		As    [][]byte `json:"as"`
		Zs    [][]byte `json:"zs"`
		R     [][]byte `json:"r"`
		Extra string   `json:"extra"`
	}{As: pf.As, Zs: pf.Zs, R: pf.R, Extra: "malleated"})
	if ok, _ := p1.VerifyEqual(ct, m, extraField); ok {
		t.Fatal("VerifyEqual accepted proof with unknown JSON field")
	}
	// Trailing JSON tokens / bytes.
	if ok, _ := p1.VerifyEqual(ct, m, append(bytes.Clone(proof), []byte("{}")...)); ok {
		t.Fatal("VerifyEqual accepted proof with trailing JSON object")
	}
	if ok, _ := p1.VerifyEqual(ct, m, append(bytes.Clone(proof), ' ')); ok {
		t.Fatal("VerifyEqual accepted proof with trailing whitespace")
	}

	// Non-canonical leading-zero ciphertext rejected everywhere.
	ctPadded := append([]byte{0x00}, ct...)
	if _, err := p1.ProveEqual(ctPadded, m, r); err == nil {
		t.Fatal("ProveEqual accepted leading-zero non-canonical ciphertext")
	}
	if ok, _ := p1.VerifyEqual(ctPadded, m, proof); ok {
		t.Fatal("VerifyEqual accepted leading-zero non-canonical ciphertext")
	}
	if _, err := p1.Add(ctPadded, ct); err == nil {
		t.Fatal("Add accepted leading-zero non-canonical ciphertext")
	}
	if _, err := p1.Decrypt(ctPadded); err == nil {
		t.Fatal("Decrypt accepted leading-zero non-canonical ciphertext")
	}
}

func testWeakPrivateState(t *testing.T, bits int) PrivateState {
	t.Helper()
	pBits := bits / 2
	qBits := bits - pBits
	one := big.NewInt(1)
	for {
		p, err := rand.Prime(rand.Reader, pBits)
		if err != nil {
			t.Fatal(err)
		}
		q, err := rand.Prime(rand.Reader, qBits)
		if err != nil {
			t.Fatal(err)
		}
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		if n.BitLen() != bits {
			continue
		}
		lambda := lcm(pMinus1(p), pMinus1(q))
		if new(big.Int).GCD(nil, nil, n, lambda).Cmp(one) != 0 {
			continue
		}
		pub := newPaillierPublic(n)
		x := pub.powG(lambda)
		L := new(big.Int).Div(new(big.Int).Sub(x, one), n)
		mu := new(big.Int).ModInverse(L, n)
		if mu == nil {
			continue
		}
		return PrivateState{N: n.Bytes(), Lambda: lambda.Bytes(), Mu: mu.Bytes()}
	}
}

// TestV202_RestorePrivateRejectsWeakModulusAndBogusLambda verifies BUG-30:
// RestorePrivate rejects leading-zero padded 4-bit N=15, sub-3072-bit checkpoints,
// prime-power/prime/square moduli, bogus lambda=1/mu=1, and bogus lambda=3 with valid
// modular inverse, while accepting genuine 3072-bit key checkpoints.
func TestV202_RestorePrivateRejectsWeakModulusAndBogusLambda(t *testing.T) {
	padded15 := make([]byte, 384)
	padded15[383] = 15
	if _, err := RestorePrivate(PrivateState{
		N:      padded15,
		Lambda: []byte{4},
		Mu:     []byte{4},
	}); err == nil {
		t.Fatal("RestorePrivate accepted 4-bit leading-zero padded N=15")
	}

	for _, weakBits := range []int{512, 1024, 2048} {
		if _, err := RestorePrivate(testWeakPrivateState(t, weakBits)); err == nil {
			t.Fatalf("RestorePrivate accepted %d-bit checkpoint (< 3072)", weakBits)
		}
	}

	realKey := sharedPaillier3072(t)
	state := realKey.PrivateState()

	// Genuine checkpoint restores cleanly and round-trips encrypt/decrypt/prove/verify.
	restored, err := RestorePrivate(state)
	if err != nil {
		t.Fatalf("RestorePrivate rejected valid checkpoint: %v", err)
	}
	ct, err := restored.Encrypt(big.NewInt(12345))
	if err != nil {
		t.Fatal(err)
	}
	got, err := restored.Decrypt(ct)
	if err != nil || got.Cmp(big.NewInt(12345)) != 0 {
		t.Fatalf("restored key decrypt mismatch: got=%v err=%v", got, err)
	}

	// Fake lambda=1, mu=1 on valid 3072-bit N.
	if _, err := RestorePrivate(PrivateState{
		N:      state.N,
		Lambda: []byte{1},
		Mu:     []byte{1},
	}); err == nil {
		t.Fatal("RestorePrivate accepted fake lambda=1, mu=1")
	}

	// Fake lambda=3 with valid modular inverse mu=3^-1 mod N (fails Carmichael exponent check).
	mu3 := new(big.Int).ModInverse(big.NewInt(3), realKey.N())
	if _, err := RestorePrivate(PrivateState{
		N:      state.N,
		Lambda: []byte{3},
		Mu:     mu3.Bytes(),
	}); err == nil {
		t.Fatal("RestorePrivate accepted bogus lambda=3")
	}

	// Leading-zero padded N / Lambda / Mu.
	if _, err := RestorePrivate(PrivateState{
		N:      append([]byte{0x00}, state.N...),
		Lambda: state.Lambda,
		Mu:     state.Mu,
	}); err == nil {
		t.Fatal("RestorePrivate accepted leading-zero N")
	}
	if _, err := RestorePrivate(PrivateState{
		N:      state.N,
		Lambda: append([]byte{0x00}, state.Lambda...),
		Mu:     state.Mu,
	}); err == nil {
		t.Fatal("RestorePrivate accepted leading-zero Lambda")
	}
	if _, err := RestorePrivate(PrivateState{
		N:      state.N,
		Lambda: state.Lambda,
		Mu:     append([]byte{0x00}, state.Mu...),
	}); err == nil {
		t.Fatal("RestorePrivate accepted leading-zero Mu")
	}
}

func buildSmallFactorRSAModulusForEqual(t *testing.T) (p, q, n, lambda *big.Int) {
	t.Helper()
	p = big.NewInt(65539)
	one := big.NewInt(1)
	two := big.NewInt(2)
	// Start at verified 3057-bit prime offset 2^3056 + 817 so lookup is instantaneous
	// while preserving the loop fallback.
	qCand := new(big.Int).Add(new(big.Int).Lsh(one, 3056), big.NewInt(817))
	for {
		if qCand.ProbablyPrime(20) {
			qm1 := new(big.Int).Sub(qCand, one)
			if new(big.Int).Rem(qm1, p).Sign() != 0 {
				nCand := new(big.Int).Mul(p, qCand)
				if nCand.BitLen() >= MinPaillierBits {
					pm1 := new(big.Int).Sub(p, one)
					g := new(big.Int).GCD(nil, nil, pm1, qm1)
					lam := new(big.Int).Div(new(big.Int).Mul(pm1, qm1), g)
					if new(big.Int).GCD(nil, nil, nCand, lam).Cmp(one) == 0 {
						return p, qCand, nCand, lam
					}
				}
			}
		}
		qCand.Add(qCand, two)
	}
}

func testDeterministicPaillier8192(t *testing.T) *Paillier {
	t.Helper()
	baseP := new(big.Int).Mul(big.NewInt(3), new(big.Int).Lsh(big.NewInt(1), 4094))
	baseQ := new(big.Int).Add(baseP, new(big.Int).Lsh(big.NewInt(1), 4093))
	p := new(big.Int).Add(baseP, big.NewInt(3389))
	q := new(big.Int).Add(baseQ, big.NewInt(135))
	if !p.ProbablyPrime(20) || !q.ProbablyPrime(20) {
		t.Fatal("deterministic 4096-bit primes failed primality check")
	}
	n := new(big.Int).Mul(p, q)
	if n.BitLen() != MaxPaillierBits {
		t.Fatalf("8192-bit modulus got %d bits", n.BitLen())
	}
	one := big.NewInt(1)
	lam := lcm(pMinus1(p), pMinus1(q))
	if new(big.Int).GCD(nil, nil, n, lam).Cmp(one) != 0 {
		t.Fatal("gcd(N, lambda) != 1 for 8192-bit key")
	}
	pub, err := FromPublic(n.Bytes())
	if err != nil {
		t.Fatalf("FromPublic(8192-bit): %v", err)
	}
	x := pub.powG(lam)
	L := new(big.Int).Div(new(big.Int).Sub(x, one), n)
	mu := new(big.Int).ModInverse(L, n)
	if mu == nil {
		t.Fatal("ModInverse(L, n) == nil for 8192-bit key")
	}
	pub.lambda = lam
	pub.mu = mu
	return pub
}

// TestV303_EightRoundEqualityProofRejects65539xQForgeryAnd8192BitSize verifies
// Catch Bugs #2 & #4:
// (a) On square-free N = 65539 * q (which passes FromPublic and GMR coprimality),
// single-round Schnorr forgery for false claim ct=E(0) == E(q) closes round 0
// with valid GMR roots, yet 8-round VerifyEqual rejects it, rejects duplicated
// round 0, and rejects legacy single-round proofs;
// (b) Honest 8-round ProveEqual/VerifyEqual passes on 3072-bit, N=65539*q (m=0),
// and MaxPaillierBits=8192, with serialized 8192-bit proof size <= 65536.
func TestV303_EightRoundEqualityProofRejects65539xQForgeryAnd8192BitSize(t *testing.T) {
	p, q, n, lambda := buildSmallFactorRSAModulusForEqual(t)
	pub, err := FromPublic(n.Bytes())
	if err != nil {
		t.Fatalf("FromPublic(N=65539*q): %v", err)
	}
	priv := &Paillier{
		n:      n,
		n2:     pub.n2,
		g:      pub.g,
		gInv:   pub.gInv,
		nLen:   pub.nLen,
		n2Len:  pub.n2Len,
		lambda: lambda,
		mu:     big.NewInt(1),
	}

	r := big.NewInt(3)
	ct, err := pub.EncryptWithR(big.NewInt(0), r)
	if err != nil {
		t.Fatalf("EncryptWithR(0): %v", err)
	}

	// Honest 8-round ProveEqual/VerifyEqual passes for m=0 and rejects false m=q.
	honestProof, err := priv.ProveEqual(ct, big.NewInt(0), r)
	if err != nil {
		t.Fatalf("honest ProveEqual(0): %v", err)
	}
	if ok, err := pub.VerifyEqual(ct, big.NewInt(0), honestProof); err != nil || !ok {
		t.Fatalf("honest 8-round VerifyEqual(0) failed: ok=%v err=%v", ok, err)
	}
	if ok, err := pub.VerifyEqual(ct, q, honestProof); err != nil || ok {
		t.Fatalf("VerifyEqual accepted honest proof for wrong message q: ok=%v err=%v", ok, err)
	}

	// Compute valid GMR roots for N = 65539 * q (so GMR alone does NOT stop this key).
	dN := new(big.Int).ModInverse(n, lambda)
	if dN == nil {
		t.Fatal("expected N invertible mod lambda for square-free N=65539*q")
	}
	ys, err := coprimeChallenges(n)
	if err != nil {
		t.Fatal(err)
	}
	roots := make([][]byte, coprimeChallengeCount)
	for i, y := range ys {
		roots[i] = new(big.Int).Exp(y, dN, n).Bytes()
	}

	// Grind round 0 commitment a_0 = (2^N)^k mod N^2 until round 0 challenge e_0 % 65539 == 0.
	// Since ct = r^N mod N^2 and g^(-e_0*q) == 1 (mod N^2) when 65539 | e_0,
	// round 0 closes for false claim m=q even though ct encrypts 0.
	n2 := pub.n2
	step := new(big.Int).Exp(big.NewInt(2), n, n2)
	as := make([][]byte, eqRounds)
	for i := 0; i < eqRounds; i++ {
		as[i] = step.Bytes()
	}
	claimedBytes := q.Bytes()

	writeBufLenFramed := func(buf *bytes.Buffer, b []byte) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		buf.Write(lenBuf[:])
		buf.Write(b)
	}

	var prefixBuf bytes.Buffer
	prefixBuf.WriteString(zkChallengeDomain)
	writeBufLenFramed(&prefixBuf, n.Bytes())
	writeBufLenFramed(&prefixBuf, ct)
	writeBufLenFramed(&prefixBuf, claimedBytes)
	prefix := prefixBuf.Bytes()

	var suffixBuf bytes.Buffer
	for i := 1; i < eqRounds; i++ {
		writeBufLenFramed(&suffixBuf, as[i])
	}
	suffix := suffixBuf.Bytes()

	const maxK = int64(20 * 65539)
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > 16 {
		workers = 16
	}
	stepW := new(big.Int).Exp(step, big.NewInt(int64(workers)), n2)

	var found atomic.Bool
	var winMu sync.Mutex
	winK := maxK + 1
	var winA0 []byte
	var winE0 *big.Int

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		w := w
		go func() {
			defer wg.Done()
			hRoot := sha256.New()
			hRound := sha256.New()
			var lenBuf [8]byte
			var zeroIdx [4]byte
			var rootSum [sha256.Size]byte
			var ch0 [sha256.Size]byte
			e0Int := new(big.Int)
			rem := new(big.Int)

			k := int64(w + 1)
			a0 := new(big.Int).Exp(step, big.NewInt(k), n2)
			for ; k <= maxK && !found.Load(); k += int64(workers) {
				a0b := a0.Bytes()
				binary.BigEndian.PutUint64(lenBuf[:], uint64(len(a0b)))
				hRoot.Reset()
				hRoot.Write(prefix)
				hRoot.Write(lenBuf[:])
				hRoot.Write(a0b)
				hRoot.Write(suffix)
				hRoot.Sum(rootSum[:0])

				hRound.Reset()
				hRound.Write([]byte(zkChallengeDomain))
				hRound.Write(rootSum[:])
				hRound.Write(zeroIdx[:])
				hRound.Sum(ch0[:0])

				e0Int.SetBytes(ch0[:])
				e0Int.Mod(e0Int, n)
				if e0Int.Sign() > 0 && rem.Rem(e0Int, p).Sign() == 0 {
					winMu.Lock()
					if k < winK {
						winK = k
						winA0 = slices.Clone(a0b)
						winE0 = new(big.Int).Set(e0Int)
						found.Store(true)
					}
					winMu.Unlock()
					return
				}
				a0.Mul(a0, stepW)
				a0.Mod(a0, n2)
			}
		}()
	}
	wg.Wait()
	if !found.Load() {
		t.Fatal("failed to find round-0 N=65539*q forgery challenge within bound")
	}

	as[0] = winA0
	es := eqChallenges(ct, claimedBytes, as, n)
	if es[0].Cmp(winE0) != 0 {
		t.Fatalf("eqChallenges[0] mismatch: got %s want %s", es[0], winE0)
	}
	zs := make([][]byte, eqRounds)
	s0 := new(big.Int).Exp(big.NewInt(2), big.NewInt(winK), n)
	z0 := new(big.Int).Exp(r, es[0], n)
	z0.Mul(z0, s0)
	z0.Mod(z0, n)
	zs[0] = z0.Bytes()
	for i := 1; i < eqRounds; i++ {
		zi := new(big.Int).Exp(r, es[i], n)
		zi.Mul(zi, big.NewInt(2))
		zi.Mod(zi, n)
		zs[i] = zi.Bytes()
	}

	// Confirm round 0 Schnorr equation closes for false claim m=q.
	rn := new(big.Int).Mod(new(big.Int).Mul(new(big.Int).SetBytes(ct), pub.powGInv(q)), n2)
	lhs0 := new(big.Int).Exp(z0, n, n2)
	rhs0 := new(big.Int).Exp(rn, es[0], n2)
	rhs0.Mul(rhs0, new(big.Int).SetBytes(as[0]))
	rhs0.Mod(rhs0, n2)
	if lhs0.Cmp(rhs0) != 0 {
		t.Fatal("round-0 N=65539*q forgery did not close")
	}

	// 8-round VerifyEqual MUST reject the round-0 forgery.
	forged8, err := json.Marshal(zkProof{As: as, Zs: zs, R: roots})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := pub.VerifyEqual(ct, q, forged8); err != nil || ok {
		t.Fatalf("8-round VerifyEqual accepted N=65539*q single-round forgery: ok=%v err=%v", ok, err)
	}

	// Duplicating round 0 across all 8 slots MUST also fail (round-index binding).
	dupAs := make([][]byte, eqRounds)
	dupZs := make([][]byte, eqRounds)
	for i := 0; i < eqRounds; i++ {
		dupAs[i] = as[0]
		dupZs[i] = zs[0]
	}
	dupProof, _ := json.Marshal(zkProof{As: dupAs, Zs: dupZs, R: roots})
	if ok, err := pub.VerifyEqual(ct, q, dupProof); err != nil || ok {
		t.Fatalf("8-round VerifyEqual accepted duplicated round-0 forgery: ok=%v err=%v", ok, err)
	}

	// Legacy single-round format carrying the forged round-0 tuple MUST fail closed.
	legacyForged, _ := json.Marshal(struct {
		A []byte   `json:"a"`
		Z []byte   `json:"z"`
		R [][]byte `json:"r"`
	}{A: as[0], Z: zs[0], R: roots})
	if ok, err := pub.VerifyEqual(ct, q, legacyForged); err != nil || ok {
		t.Fatalf("8-round VerifyEqual accepted legacy single-round forgery: ok=%v err=%v", ok, err)
	}

	// 8192-bit (MaxPaillierBits) honest 8-round proof passes and fits cleanly under 65536 bytes.
	k8192 := testDeterministicPaillier8192(t)
	m8 := big.NewInt(987654321)
	r8 := big.NewInt(424242)
	ct8, err := k8192.EncryptWithR(m8, r8)
	if err != nil {
		t.Fatalf("8192-bit EncryptWithR: %v", err)
	}
	pf8, err := k8192.ProveEqual(ct8, m8, r8)
	if err != nil {
		t.Fatalf("8192-bit ProveEqual: %v", err)
	}
	t.Logf("8-round ProveEqual serialized size at MaxPaillierBits=%d: %d bytes (cap=%d)", MaxPaillierBits, len(pf8), maxEqualProofBytes)
	if len(pf8) <= 8192 || len(pf8) > maxEqualProofBytes {
		t.Fatalf("8192-bit proof size %d out of expected range (8192, %d]", len(pf8), maxEqualProofBytes)
	}
	pub8, err := FromPublic(k8192.N().Bytes())
	if err != nil {
		t.Fatalf("FromPublic(8192-bit): %v", err)
	}
	if ok, err := pub8.VerifyEqual(ct8, m8, pf8); err != nil || !ok {
		t.Fatalf("8192-bit VerifyEqual failed: ok=%v err=%v", ok, err)
	}
	if ok, err := pub8.VerifyEqualSeq(ct8, m8, pf8); err != nil || !ok {
		t.Fatalf("8192-bit VerifyEqualSeq failed: ok=%v err=%v", ok, err)
	}

	k3072 := sharedPaillier3072(t)
	m3 := big.NewInt(12345)
	r3 := big.NewInt(67890)
	ct3, err := k3072.EncryptWithR(m3, r3)
	if err != nil {
		t.Fatal(err)
	}
	pf3, err := k3072.ProveEqual(ct3, m3, r3)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("8-round ProveEqual serialized size at DefaultPaillierBits=%d: %d bytes", DefaultPaillierBits, len(pf3))
	if ok, err := k3072.VerifyEqualSeq(ct3, m3, pf3); err != nil || !ok {
		t.Fatalf("3072-bit VerifyEqualSeq failed: ok=%v err=%v", ok, err)
	}
}
