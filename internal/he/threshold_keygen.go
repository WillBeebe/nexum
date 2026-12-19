package he

import (
	"crypto/rand"
	"math"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"
)

// safePrimeBatch packs small odd primes into uint64 products so candidate
// sieving uses ~180 big.Int.Rem calls instead of thousands.
type safePrimeBatch struct {
	prod   uint64
	primes []uint32
	inv2   []uint32
	inv4   []uint32
}

var (
	safePrimeBatchesOnce sync.Once
	safePrimeBatches     []safePrimeBatch
)

func getSafePrimeBatches() []safePrimeBatch {
	safePrimeBatchesOnce.Do(func() {
		composite := make([]bool, safePrimeSieveMax+1)
		var cur safePrimeBatch
		cur.prod = 1
		for i := 3; i <= safePrimeSieveMax; i += 2 {
			if composite[i] {
				continue
			}
			if i <= safePrimeSieveMax/i {
				for j := i * i; j <= safePrimeSieveMax; j += 2 * i {
					composite[j] = true
				}
			}
			p := uint64(i)
			inv2 := (p + 1) / 2
			inv4 := (inv2 * inv2) % p
			if cur.prod > math.MaxUint64/p {
				safePrimeBatches = append(safePrimeBatches, cur)
				cur = safePrimeBatch{prod: 1}
			}
			cur.prod *= p
			cur.primes = append(cur.primes, uint32(p))
			cur.inv2 = append(cur.inv2, uint32(inv2))
			cur.inv4 = append(cur.inv4, uint32(inv4))
		}
		if len(cur.primes) > 0 {
			safePrimeBatches = append(safePrimeBatches, cur)
		}
	})
	return safePrimeBatches
}

// wipeBigInt performs a best-effort zeroing of x's backing word slice and value
// (subject to Go math/big GC allocation and prior copy semantics).
func wipeBigInt(x *big.Int) {
	resetBigIntKeepCap(x)
}

func factorialBig(n int) *big.Int {
	out := big.NewInt(1)
	for i := 2; i <= n; i++ {
		out.Mul(out, big.NewInt(int64(i)))
	}
	return out
}

func validateThresholdParams(params ThresholdParams) (ThresholdParams, error) {
	if params.Bits == 0 {
		params.Bits = DefaultThresholdPaillierBits
	}
	if params.Bits < MinThresholdPaillierBits || params.Bits > MaxThresholdPaillierBits || params.Bits%2 != 0 {
		return ThresholdParams{}, ErrThresholdParams
	}
	if params.Threshold < 2 || params.Total < params.Threshold || params.Total > MaxThresholdParties {
		return ThresholdParams{}, ErrThresholdParams
	}
	return params, nil
}

// generateSafePrimePair generates two distinct safe primes p = 2p'+1 and
// q = 2q'+1 such that N = p*q has exact bit length bits.
func generateSafePrimePair(bits int) (p, pPrime, q, qPrime *big.Int, err error) {
	pBits := bits / 2
	batches := getSafePrimeBatches()
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > maxSafePrimeWorkers {
		workers = maxSafePrimeWorkers
	}

	type safePrimeResult struct {
		p      *big.Int
		pPrime *big.Int
		err    error
	}
	ch := make(chan safePrimeResult, workers*2)
	done := make(chan struct{})
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for !stop.Load() {
				sp, spPrime, genErr := findSafePrime(pBits, batches, &stop)
				if genErr != nil {
					if !stop.Load() {
						select {
						case ch <- safePrimeResult{err: genErr}:
						case <-done:
						}
					}
					return
				}
				if sp == nil {
					return
				}
				select {
				case ch <- safePrimeResult{p: sp, pPrime: spPrime}:
				case <-done:
					wipeBigInt(sp)
					wipeBigInt(spPrime)
					return
				}
			}
		}()
	}

	var firstP, firstPPrime *big.Int
	var secondP, secondPPrime *big.Int
	var retErr error

	for secondP == nil && retErr == nil {
		res := <-ch
		if res.err != nil {
			retErr = res.err
			break
		}
		if firstP == nil {
			firstP, firstPPrime = res.p, res.pPrime
			continue
		}
		if res.p.Cmp(firstP) == 0 {
			wipeBigInt(res.p)
			wipeBigInt(res.pPrime)
			continue
		}
		secondP, secondPPrime = res.p, res.pPrime
	}

	stop.Store(true)
	close(done)
	wg.Wait()
	close(ch)
	for leftover := range ch {
		wipeBigInt(leftover.p)
		wipeBigInt(leftover.pPrime)
	}
	if retErr != nil {
		wipeBigInt(firstP)
		wipeBigInt(firstPPrime)
		wipeBigInt(secondP)
		wipeBigInt(secondPPrime)
		return nil, nil, nil, nil, retErr
	}
	return firstP, firstPPrime, secondP, secondPPrime, nil
}

// findSafePrime finds one safe prime p = 2*p'+1 of exact bit length pBits with
// top two bits set (guaranteeing p*q has exact bit length 2*pBits).
func findSafePrime(pBits int, batches []safePrimeBatch, stop *atomic.Bool) (*big.Int, *big.Int, error) {
	bPrime := pBits - 1
	byteLen := (bPrime + 7) / 8
	excess := uint(byteLen*8 - bPrime)
	raw := make([]byte, byteLen)
	sieve := make([]bool, safePrimeSieveWindow)

	one := bigOne
	two := bigTwo
	var q0, kBig, cand, candMinus1, pCand, pCandMinus1, fermat big.Int
	defer func() {
		clear(raw)
		wipeDealerBigInt("threshold_safeprime_q0", &q0)
		wipeDealerBigInt("threshold_safeprime_k", &kBig)
		wipeDealerBigInt("threshold_safeprime_cand", &cand)
		wipeDealerBigInt("threshold_safeprime_candm1", &candMinus1)
		wipeDealerBigInt("threshold_safeprime_pcand", &pCand)
		wipeDealerBigInt("threshold_safeprime_pcandm1", &pCandMinus1)
		wipeDealerBigInt("threshold_safeprime_fermat", &fermat)
	}()

	for !stop.Load() {
		if _, err := rand.Read(raw); err != nil {
			clear(raw)
			return nil, nil, err
		}
		if excess > 0 {
			raw[0] &= byte(0xff >> excess)
		}
		q0.SetBytes(raw)
		// Set top two bits = 1 and third bit = 0 so q0 in [3/4, 7/8)*2^bPrime:
		// adding 2*safePrimeSieveWindow never overflows bPrime bits, and
		// p = 2*p'+1 >= 3/4 * 2^pBits guarantees (p*q).BitLen() == 2*pBits.
		q0.SetBit(&q0, bPrime-1, 1)
		q0.SetBit(&q0, bPrime-2, 1)
		q0.SetBit(&q0, bPrime-3, 0)
		q0.SetBit(&q0, 0, 1)

		clear(sieve)
		for _, batch := range batches {
			rBatch := modUint64(&q0, batch.prod)
			for idx, r32 := range batch.primes {
				r := uint64(r32)
				qMod := rBatch % r

				// Eliminate q0 + 2k == 0 (mod r).
				var k1 uint64
				if qMod != 0 {
					k1 = ((r - qMod) * uint64(batch.inv2[idx])) % r
				}
				for k := int(k1); k < safePrimeSieveWindow; k += int(r) {
					sieve[k] = true
				}

				// Eliminate 2*(q0 + 2k) + 1 == 0 (mod r).
				pMod := (2*qMod + 1) % r
				var k2 uint64
				if pMod != 0 {
					k2 = ((r - pMod) * uint64(batch.inv4[idx])) % r
				}
				for k := int(k2); k < safePrimeSieveWindow; k += int(r) {
					sieve[k] = true
				}
			}
		}

		for k := 0; k < safePrimeSieveWindow; k++ {
			if sieve[k] {
				continue
			}
			if stop.Load() {
				return nil, nil, nil
			}
			kBig.SetInt64(int64(2 * k))
			cand.Add(&q0, &kBig)
			candMinus1.Sub(&cand, one)
			// Fast base-2 Fermat screen on p' before full Miller-Rabin + Lucas.
			if fermat.Exp(two, &candMinus1, &cand).Cmp(one) != 0 {
				continue
			}
			pCand.Lsh(&cand, 1)
			pCand.Add(&pCand, one)
			pCandMinus1.Sub(&pCand, one)
			if fermat.Exp(two, &pCandMinus1, &pCand).Cmp(one) != 0 {
				continue
			}
			if !cand.ProbablyPrime(20) {
				continue
			}
			if !pCand.ProbablyPrime(20) {
				continue
			}
			outP := new(big.Int).Set(&pCand)
			outPPrime := new(big.Int).Set(&cand)
			return outP, outPPrime, nil
		}
		wipeDealerBigInt("threshold_safeprime_q0", &q0)
	}
	return nil, nil, nil
}

// GenerateThresholdKey performs trusted-dealer (t,n)-Threshold Paillier key
// generation (not interactive multi-party DKG) over a safe-prime modulus
// N = p*q (p = 2p'+1, q = 2q'+1, m = p'q'), constructs a degree-(t-1) Shamir
// polynomial f(X) = d + sum_{k=1}^{t-1} a_k X^k mod (N*m) with d == 0 (mod m)
// and d == 1 (mod N), commits Feldman verification keys v_i = v^(Delta*s_i) mod N^2
// and polynomial commitments C_k = v^(Delta*a_k) mod N^2, verifies every share,
// and best-effort zeroes master secret intermediates (p, q, p', q', m, d, a_k)
// under Go math/big GC semantics before returning. Post-distribution, neither
// ThresholdPublicKey nor any single ThresholdKeyShare holds decryption custody.
func GenerateThresholdKey(params ThresholdParams) (*ThresholdPublicKey, []*ThresholdKeyShare, error) {
	return generateThresholdKeyWithProvider(params, mathBigRefIdentity, refSecretScratch)
}

func generateThresholdKeyWithProvider(params ThresholdParams, id ProviderIdentity, scratch *scratchPool) (*ThresholdPublicKey, []*ThresholdKeyShare, error) {
	params, err := validateThresholdParams(params)
	if err != nil {
		return nil, nil, err
	}

	p, pPrime, q, qPrime, err := generateSafePrimePair(params.Bits)
	if err != nil {
		return nil, nil, ErrKeyGen
	}
	defer wipeDealerBigInt("threshold_keygen_p", p)
	defer wipeDealerBigInt("threshold_keygen_pprime", pPrime)
	defer wipeDealerBigInt("threshold_keygen_q", q)
	defer wipeDealerBigInt("threshold_keygen_qprime", qPrime)

	one := big.NewInt(1)
	n := new(big.Int).Mul(p, q)
	if n.BitLen() != params.Bits {
		return nil, nil, ErrKeyGen
	}
	n2 := new(big.Int).Mul(n, n)

	m := new(big.Int).Mul(pPrime, qPrime)
	defer wipeDealerBigInt("threshold_keygen_m", m)
	if new(big.Int).GCD(nil, nil, n, m).Cmp(one) != 0 {
		return nil, nil, ErrKeyGen
	}

	// d == 0 (mod m) and d == 1 (mod N) via CRT.
	mInv := new(big.Int).ModInverse(m, n)
	defer wipeDealerBigInt("threshold_keygen_minv", mInv)
	if mInv == nil {
		return nil, nil, ErrKeyGen
	}
	d := new(big.Int).Mul(m, mInv)
	defer wipeDealerBigInt("threshold_keygen_d", d)

	nm := new(big.Int).Mul(n, m)
	defer wipeDealerBigInt("threshold_keygen_nm", nm)
	d.Mod(d, nm)

	// Select generator v of cyclic subgroup of squares Q_{N^2} (exact order N*m).
	p2 := new(big.Int).Mul(p, p)
	defer wipeDealerBigInt("threshold_keygen_p2", p2)
	q2 := new(big.Int).Mul(q, q)
	defer wipeDealerBigInt("threshold_keygen_q2", q2)

	var v *big.Int
	for attempt := 0; attempt < 128; attempt++ {
		u, uErr := randomUnit(n2)
		if uErr != nil {
			return nil, nil, ErrKeyGen
		}
		cand := new(big.Int).Mul(u, u)
		wipeDealerBigInt("threshold_keygen_v_sqrt", u)
		cand.Mod(cand, n2)
		if cand.Cmp(one) <= 0 || !unit(cand, n2) {
			continue
		}
		// Q_{p^2} has order p*p' and Q_{q^2} has order q*q' (distinct primes).
		if new(big.Int).Exp(cand, p, p2).Cmp(one) == 0 ||
			new(big.Int).Exp(cand, pPrime, p2).Cmp(one) == 0 ||
			new(big.Int).Exp(cand, q, q2).Cmp(one) == 0 ||
			new(big.Int).Exp(cand, qPrime, q2).Cmp(one) == 0 {
			continue
		}
		v = cand
		break
	}
	if v == nil {
		return nil, nil, ErrKeyGen
	}

	delta := factorialBig(params.Total)
	// Ensure gcd(4*Delta^2, N) == 1 so (4*Delta^2)^-1 mod N exists.
	fourDelta2 := new(big.Int).Mul(delta, delta)
	fourDelta2.Lsh(fourDelta2, 2)
	if new(big.Int).GCD(nil, nil, fourDelta2, n).Cmp(one) != 0 {
		return nil, nil, ErrKeyGen
	}

	// Sample Shamir polynomial f(X) = d + a_1*X + ... + a_{t-1}*X^{t-1} mod (N*m)
	// ensuring every authority share s_i = f(i) mod (N*m) is strictly positive.
	coeffs := make([]*big.Int, params.Threshold)
	defer func() {
		for _, c := range coeffs {
			wipeDealerBigInt("threshold_keygen_coeff", c)
		}
	}()
	// Constant term a_0 = d is invariant across retries; set once and wipe via defer.
	coeffs[0] = new(big.Int).Set(d)

	var rawShares []*big.Int
	sharesBuilt := false
	defer func() {
		if !sharesBuilt {
			for _, rs := range rawShares {
				wipeDealerBigInt("threshold_keygen_raw_share", rs)
			}
		}
	}()

	for polyAttempt := 0; polyAttempt < 32; polyAttempt++ {
		for k := 1; k < params.Threshold; k++ {
			wipeDealerBigInt("threshold_keygen_coeff", coeffs[k])
			coeffs[k] = nil
		}
		for k := 1; k < params.Threshold; k++ {
			ak, akErr := rand.Int(rand.Reader, nm)
			if akErr != nil {
				return nil, nil, ErrKeyGen
			}
			coeffs[k] = ak
		}

		candidateShares := make([]*big.Int, params.Total)
		allPositive := true
		for i := 1; i <= params.Total; i++ {
			x := big.NewInt(int64(i))
			si := new(big.Int).Set(coeffs[params.Threshold-1])
			for k := params.Threshold - 2; k >= 0; k-- {
				si.Mul(si, x)
				si.Add(si, coeffs[k])
				si.Mod(si, nm)
			}
			if si.Sign() <= 0 {
				allPositive = false
				for _, prev := range candidateShares {
					wipeDealerBigInt("threshold_keygen_cand_share", prev)
				}
				break
			}
			candidateShares[i-1] = si
		}
		if allPositive {
			rawShares = candidateShares
			break
		}
	}
	if len(rawShares) != params.Total {
		return nil, nil, ErrKeyGen
	}

	// Compute Feldman polynomial commitments C_k = v^(Delta*a_k) mod N^2.
	commitments := make([][]byte, params.Threshold)
	for k := 0; k < params.Threshold; k++ {
		exp := new(big.Int).Mul(delta, coeffs[k])
		ck := modExp(nil, v, exp, n2)
		wipeDealerBigInt("threshold_keygen_commit_exp", exp)
		commitments[k] = ck.Bytes()
	}

	// Compute per-authority verification keys v_i = v^(Delta*s_i) mod N^2.
	vKeys := make([][]byte, params.Total)
	for i := 0; i < params.Total; i++ {
		exp := new(big.Int).Mul(delta, rawShares[i])
		vi := modExp(nil, v, exp, n2)
		wipeDealerBigInt("threshold_keygen_vkey_exp", exp)
		vKeys[i] = vi.Bytes()
	}

	pub := &ThresholdPublicKey{
		N:                n.Bytes(),
		V:                v.Bytes(),
		Threshold:        params.Threshold,
		Total:            params.Total,
		VerificationKeys: vKeys,
		Commitments:      commitments,
	}

	shares := make([]*ThresholdKeyShare, params.Total)
	for i := 0; i < params.Total; i++ {
		shares[i] = &ThresholdKeyShare{
			Index:            i + 1,
			Public:           pub.Clone(),
			share:            rawShares[i],
			providerIdentity: id,
			scratch:          scratch,
		}
		if err := VerifyKeyShare(pub, shares[i]); err != nil {
			for j := 0; j < params.Total; j++ {
				if shares[j] != nil {
					shares[j].Wipe()
				} else {
					wipeDealerBigInt("threshold_keygen_raw_share", rawShares[j])
				}
			}
			sharesBuilt = true // already wiped individually above
			return nil, nil, err
		}
	}
	sharesBuilt = true

	return pub, shares, nil
}
