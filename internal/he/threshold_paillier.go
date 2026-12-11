package he

// Fouque-Poupard-Stern / Shoup (t,n)-Threshold Paillier over safe-prime RSA
// moduli with Feldman verifiable share commitments and Fiat-Shamir
// Chaum-Pedersen verifiable partial decryption proofs.
//
// Trusted-dealer threshold keygen & post-distribution custody: GenerateThresholdKey
// implements setup-time trusted-dealer key generation (not interactive multi-party
// DKG). At setup time, the dealer generates the safe-prime RSA factors and Shamir
// shares in process memory and performs best-effort wiping of master secret
// intermediates (p, q, p', q', m, d, a_k) under Go math/big GC semantics (not a
// guarantee against prior GC copies or a compromised setup host). Once shares are
// distributed and dealer state is discarded/wiped, no single host retains custody:
// neither ThresholdPublicKey nor any single ThresholdKeyShare holds the full
// decryption key or can decrypt ciphertexts on its own (t >= 2).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
)

const (
	// DefaultThresholdPaillierBits is the production default modulus size.
	DefaultThresholdPaillierBits = 3072
	// MinThresholdPaillierBits is the minimum accepted threshold modulus size.
	MinThresholdPaillierBits = 3072
	// MaxThresholdPaillierBits bounds modulus size against resource exhaustion.
	MaxThresholdPaillierBits = 8192
	// MaxThresholdParties caps the authority committee size n.
	MaxThresholdParties = 64

	// ThresholdShareProofDomain domain-separates the Fiat-Shamir SHA-256
	// challenge transcript for Chaum-Pedersen partial decryption proofs.
	ThresholdShareProofDomain = "nexum/he/threshold-paillier-share/v3\x00"

	thresholdZKStatSecBits = 128
	safePrimeSieveMax      = 16384
	safePrimeSieveWindow   = 4096
	maxSafePrimeWorkers    = 8
)

var (
	ErrThresholdParams     = errors.New("he: invalid threshold paillier parameters")
	ErrThresholdPublicKey  = errors.New("he: invalid threshold paillier public key")
	ErrThresholdKeyShare   = errors.New("he: invalid threshold paillier key share")
	ErrThresholdProof      = errors.New("he: invalid threshold paillier chaum-pedersen proof")
	ErrInsufficientShares  = errors.New("he: insufficient partial decryption shares")
	ErrDuplicateShareIndex = errors.New("he: duplicate partial decryption authority index")
	ErrThresholdDecrypt    = errors.New("he: threshold paillier decryption combination failed")
)

// ThresholdParams configures trusted-dealer (Threshold, Total)-Threshold Paillier key generation.
type ThresholdParams struct {
	Bits      int // modulus bit length (even, [3072, 8192]; 0 defaults to DefaultThresholdPaillierBits)
	Threshold int // t: minimum shares required to decrypt (2 <= t <= Total)
	Total     int // n: total authorities (t <= n <= MaxThresholdParties)
}

// ThresholdPublicKey holds only public threshold Paillier parameters and
// Feldman verification commitments. It contains zero private key material.
type ThresholdPublicKey struct {
	N                []byte   `json:"n"`                 // safe-prime modulus N = p*q
	V                []byte   `json:"v"`                 // generator of cyclic squares subgroup Q_{N^2}
	Threshold        int      `json:"threshold"`         // t
	Total            int      `json:"total"`             // n
	VerificationKeys [][]byte `json:"verification_keys"` // v_i = v^(Delta*s_i) mod N^2 for i = 1..n
	Commitments      [][]byte `json:"commitments"`       // Feldman C_k = v^(Delta*a_k) mod N^2 for k = 0..t-1
}

// ThresholdKeyShare holds one authority's verifiable secret share s_i.
// It stores no master secret (p, q, p', q', m, d) and cannot decrypt alone.
type ThresholdKeyShare struct {
	Index  int                 `json:"index"` // 1-based authority index in [1, Total]
	Public *ThresholdPublicKey `json:"public"`
	share  *big.Int            // unexported secret share s_i = f(Index) mod (N*m)
}

// ChaumPedersenProof is a non-interactive Fiat-Shamir proof of discrete-log
// equality log_{c^4}(c_i^2) == log_v(v_i) (mod N^2) with witness x = Delta*s_i,
// proving c_i^2 == c^(4*Delta*s_i) mod N^2 consistently with v_i == v^(Delta*s_i) mod N^2.
type ChaumPedersenProof struct {
	A []byte `json:"a"` // (c^4)^r mod N^2
	B []byte `json:"b"` // v^r mod N^2
	Z []byte `json:"z"` // r + e * Delta * s_i (canonical positive integer)
}

// ThresholdPartialShare holds one authority's partial decryption c_i and its
// offline-verifiable Chaum-Pedersen zero-knowledge proof.
type ThresholdPartialShare struct {
	Index             int                `json:"index"`              // 1-based authority index in [1, Total]
	PartialCiphertext []byte             `json:"partial_ciphertext"` // c_i = c^(2*Delta*s_i) mod N^2
	Proof             ChaumPedersenProof `json:"proof"`
}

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
	if x == nil {
		return
	}
	clear(x.Bits())
	x.SetInt64(0)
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

	one := big.NewInt(1)
	two := big.NewInt(2)
	var mod, rem, cand, candMinus1, pCand, pCandMinus1, fermat big.Int

	for !stop.Load() {
		if _, err := rand.Read(raw); err != nil {
			clear(raw)
			return nil, nil, err
		}
		if excess > 0 {
			raw[0] &= byte(0xff >> excess)
		}
		q0 := new(big.Int).SetBytes(raw)
		// Set top two bits = 1 and third bit = 0 so q0 in [3/4, 7/8)*2^bPrime:
		// adding 2*safePrimeSieveWindow never overflows bPrime bits, and
		// p = 2*p'+1 >= 3/4 * 2^pBits guarantees (p*q).BitLen() == 2*pBits.
		q0.SetBit(q0, bPrime-1, 1)
		q0.SetBit(q0, bPrime-2, 1)
		q0.SetBit(q0, bPrime-3, 0)
		q0.SetBit(q0, 0, 1)

		clear(sieve)
		for _, batch := range batches {
			mod.SetUint64(batch.prod)
			rem.Rem(q0, &mod)
			rBatch := rem.Uint64()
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
				clear(raw)
				wipeBigInt(q0)
				return nil, nil, nil
			}
			cand.Add(q0, big.NewInt(int64(2*k)))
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
			clear(raw)
			wipeBigInt(q0)
			outP := new(big.Int).Set(&pCand)
			outPPrime := new(big.Int).Set(&cand)
			wipeBigInt(&cand)
			wipeBigInt(&candMinus1)
			wipeBigInt(&pCand)
			wipeBigInt(&pCandMinus1)
			wipeBigInt(&fermat)
			return outP, outPPrime, nil
		}
		wipeBigInt(q0)
	}
	clear(raw)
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
	params, err := validateThresholdParams(params)
	if err != nil {
		return nil, nil, err
	}

	p, pPrime, q, qPrime, err := generateSafePrimePair(params.Bits)
	if err != nil {
		return nil, nil, ErrKeyGen
	}
	defer wipeBigInt(p)
	defer wipeBigInt(pPrime)
	defer wipeBigInt(q)
	defer wipeBigInt(qPrime)

	one := big.NewInt(1)
	n := new(big.Int).Mul(p, q)
	if n.BitLen() != params.Bits {
		return nil, nil, ErrKeyGen
	}
	n2 := new(big.Int).Mul(n, n)

	m := new(big.Int).Mul(pPrime, qPrime)
	defer wipeBigInt(m)
	if new(big.Int).GCD(nil, nil, n, m).Cmp(one) != 0 {
		return nil, nil, ErrKeyGen
	}

	// d == 0 (mod m) and d == 1 (mod N) via CRT.
	mInv := new(big.Int).ModInverse(m, n)
	defer wipeBigInt(mInv)
	if mInv == nil {
		return nil, nil, ErrKeyGen
	}
	d := new(big.Int).Mul(m, mInv)
	defer wipeBigInt(d)

	nm := new(big.Int).Mul(n, m)
	defer wipeBigInt(nm)
	d.Mod(d, nm)

	// Select generator v of cyclic subgroup of squares Q_{N^2} (exact order N*m).
	p2 := new(big.Int).Mul(p, p)
	defer wipeBigInt(p2)
	q2 := new(big.Int).Mul(q, q)
	defer wipeBigInt(q2)

	var v *big.Int
	for attempt := 0; attempt < 128; attempt++ {
		u, uErr := randomUnit(n2)
		if uErr != nil {
			return nil, nil, ErrKeyGen
		}
		cand := new(big.Int).Mul(u, u)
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
			wipeBigInt(c)
		}
	}()
	// Constant term a_0 = d is invariant across retries; set once and wipe via defer.
	coeffs[0] = new(big.Int).Set(d)

	var rawShares []*big.Int
	for polyAttempt := 0; polyAttempt < 32; polyAttempt++ {
		for k := 1; k < params.Threshold; k++ {
			wipeBigInt(coeffs[k])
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
					wipeBigInt(prev)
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
		ck := new(big.Int).Exp(v, exp, n2)
		wipeBigInt(exp)
		commitments[k] = ck.Bytes()
	}

	// Compute per-authority verification keys v_i = v^(Delta*s_i) mod N^2.
	vKeys := make([][]byte, params.Total)
	for i := 0; i < params.Total; i++ {
		exp := new(big.Int).Mul(delta, rawShares[i])
		vi := new(big.Int).Exp(v, exp, n2)
		wipeBigInt(exp)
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
			Index:  i + 1,
			Public: pub.Clone(),
			share:  rawShares[i],
		}
		if err := VerifyKeyShare(pub, shares[i]); err != nil {
			for j := 0; j < params.Total; j++ {
				if shares[j] != nil {
					shares[j].Wipe()
				} else {
					wipeBigInt(rawShares[j])
				}
			}
			return nil, nil, err
		}
	}

	return pub, shares, nil
}

type parsedThresholdPublic struct {
	n           *big.Int
	n2          *big.Int
	v           *big.Int
	delta       *big.Int
	thetaInv    *big.Int
	paillierPub *parsedPaillierPublic
	vKeys       []*big.Int
	comms       []*big.Int
	n2Len       int
}

const maxValidatedThresholdPKCache = 128

var (
	validatedThresholdPKMu    sync.RWMutex
	validatedThresholdPKCache = make(map[[sha256.Size]byte]*parsedThresholdPublic, 32)
	validatedThresholdPKOrder [][sha256.Size]byte
)

func thresholdPublicFingerprint(pk *ThresholdPublicKey) [sha256.Size]byte {
	h := sha256.New()
	var meta [8]byte
	binary.BigEndian.PutUint32(meta[0:4], uint32(pk.Threshold))
	binary.BigEndian.PutUint32(meta[4:8], uint32(pk.Total))
	h.Write(meta[:])
	writeLenFramed(h, pk.N)
	writeLenFramed(h, pk.V)
	binary.BigEndian.PutUint32(meta[0:4], uint32(len(pk.VerificationKeys)))
	binary.BigEndian.PutUint32(meta[4:8], uint32(len(pk.Commitments)))
	h.Write(meta[:])
	for _, vk := range pk.VerificationKeys {
		writeLenFramed(h, vk)
	}
	for _, c := range pk.Commitments {
		writeLenFramed(h, c)
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func validateThresholdModulus(modulus []byte) (*big.Int, error) {
	minBytes := MinThresholdPaillierBits / 8
	maxBytes := MaxThresholdPaillierBits / 8
	if !isCanonicalPositive(modulus) || len(modulus) < minBytes || len(modulus) > maxBytes {
		return nil, ErrThresholdPublicKey
	}
	n := new(big.Int).SetBytes(modulus)
	if n.BitLen() < MinThresholdPaillierBits || n.BitLen() > MaxThresholdPaillierBits || n.Bit(0) == 0 {
		return nil, ErrThresholdPublicKey
	}
	if hasSmallOddPrimeFactor(n) {
		return nil, ErrThresholdPublicKey
	}
	if n.ProbablyPrime(20) {
		return nil, ErrThresholdPublicKey
	}
	s := new(big.Int).Sqrt(n)
	if new(big.Int).Mul(s, s).Cmp(n) == 0 {
		return nil, ErrThresholdPublicKey
	}
	return n, nil
}

func parseAndValidateThresholdPublic(pk *ThresholdPublicKey) (*parsedThresholdPublic, error) {
	if pk == nil {
		return nil, ErrThresholdPublicKey
	}
	if pk.Threshold < 2 || pk.Total < pk.Threshold || pk.Total > MaxThresholdParties {
		return nil, ErrThresholdPublicKey
	}
	if len(pk.VerificationKeys) != pk.Total || len(pk.Commitments) != pk.Threshold {
		return nil, ErrThresholdPublicKey
	}

	fp := thresholdPublicFingerprint(pk)
	validatedThresholdPKMu.RLock()
	if cached, ok := validatedThresholdPKCache[fp]; ok {
		validatedThresholdPKMu.RUnlock()
		return cached, nil
	}
	validatedThresholdPKMu.RUnlock()

	n, err := validateThresholdModulus(pk.N)
	if err != nil {
		return nil, err
	}
	n2 := new(big.Int).Mul(n, n)
	n2Len := len(n2.Bytes())
	one := big.NewInt(1)

	if !isCanonicalPositive(pk.V) || len(pk.V) > n2Len {
		return nil, ErrThresholdPublicKey
	}
	v := new(big.Int).SetBytes(pk.V)
	if v.Cmp(one) <= 0 || !unit(v, n2) {
		return nil, ErrThresholdPublicKey
	}
	// Reject order-2 / degenerate generators (v == +/-1 mod p or q, or v^2 == 1 mod N^2).
	v2 := new(big.Int).Mul(v, v)
	v2.Mod(v2, n2)
	if v2.Cmp(one) == 0 ||
		new(big.Int).GCD(nil, nil, new(big.Int).Sub(v, one), n).Cmp(one) != 0 ||
		new(big.Int).GCD(nil, nil, new(big.Int).Add(v, one), n).Cmp(one) != 0 {
		return nil, ErrThresholdPublicKey
	}

	delta := factorialBig(pk.Total)
	fourDelta2 := new(big.Int).Mul(delta, delta)
	fourDelta2.Lsh(fourDelta2, 2)
	if new(big.Int).GCD(nil, nil, fourDelta2, n).Cmp(one) != 0 {
		return nil, ErrThresholdPublicKey
	}
	fourDelta2ModN := new(big.Int).Mod(fourDelta2, n)
	thetaInv := new(big.Int).ModInverse(fourDelta2ModN, n)
	if thetaInv == nil {
		return nil, ErrThresholdPublicKey
	}
	paillierPub := newParsedPaillierPublic(n, pk.N)

	comms := make([]*big.Int, pk.Threshold)
	for k, raw := range pk.Commitments {
		if !isCanonicalPositive(raw) || len(raw) > n2Len {
			return nil, ErrThresholdPublicKey
		}
		ck := new(big.Int).SetBytes(raw)
		if !unit(ck, n2) {
			return nil, ErrThresholdPublicKey
		}
		comms[k] = ck
	}

	vKeys := make([]*big.Int, pk.Total)
	for i, raw := range pk.VerificationKeys {
		if !isCanonicalPositive(raw) || len(raw) > n2Len {
			return nil, ErrThresholdPublicKey
		}
		vi := new(big.Int).SetBytes(raw)
		if !unit(vi, n2) {
			return nil, ErrThresholdPublicKey
		}
		// Feldman consistency check via Horner's method:
		// prod_{k=0}^{t-1} C_k^(i^k) == v_i (mod N^2), where i is 1-based.
		acc := big.NewInt(1)
		idxBig := big.NewInt(int64(i + 1))
		for k := len(comms) - 1; k >= 0; k-- {
			acc.Exp(acc, idxBig, n2)
			acc.Mul(acc, comms[k])
			acc.Mod(acc, n2)
		}
		if acc.Cmp(vi) != 0 {
			return nil, ErrThresholdPublicKey
		}
		vKeys[i] = vi
	}

	parsed := &parsedThresholdPublic{
		n:           n,
		n2:          n2,
		v:           v,
		delta:       delta,
		thetaInv:    thetaInv,
		paillierPub: paillierPub,
		vKeys:       vKeys,
		comms:       comms,
		n2Len:       n2Len,
	}

	validatedThresholdPKMu.Lock()
	if _, exists := validatedThresholdPKCache[fp]; !exists {
		if len(validatedThresholdPKCache) >= maxValidatedThresholdPKCache && len(validatedThresholdPKOrder) > 0 {
			evict := validatedThresholdPKOrder[0]
			validatedThresholdPKOrder = validatedThresholdPKOrder[1:]
			delete(validatedThresholdPKCache, evict)
		}
		validatedThresholdPKCache[fp] = parsed
		validatedThresholdPKOrder = append(validatedThresholdPKOrder, fp)
	}
	validatedThresholdPKMu.Unlock()

	return parsed, nil
}

// Validate verifies structural bounds, basic modulus sanity (bit length in
// [3072, 8192], odd, non-square, composite, no small odd factors), generator
// non-degeneracy, gcd(4*Delta^2, N) == 1, unit membership, and Feldman
// polynomial commitment consistency across all n verification keys.
//
// Because ThresholdPublicKey carries no safe-prime or GMR coprimality proof,
// Validate relies on the trusted keygen dealer for safe-prime structure
// (N = p*q with p = 2p'+1, q = 2q'+1) and gcd(N, phi(N)) == 1 validity.
func (pk *ThresholdPublicKey) Validate() error {
	_, err := parseAndValidateThresholdPublic(pk)
	return err
}

// Clone returns a deep detached copy of pk.
func (pk *ThresholdPublicKey) Clone() *ThresholdPublicKey {
	if pk == nil {
		return nil
	}
	out := &ThresholdPublicKey{
		N:         slices.Clone(pk.N),
		V:         slices.Clone(pk.V),
		Threshold: pk.Threshold,
		Total:     pk.Total,
	}
	if pk.VerificationKeys != nil {
		out.VerificationKeys = make([][]byte, len(pk.VerificationKeys))
		for i, vk := range pk.VerificationKeys {
			out.VerificationKeys[i] = slices.Clone(vk)
		}
	}
	if pk.Commitments != nil {
		out.Commitments = make([][]byte, len(pk.Commitments))
		for i, c := range pk.Commitments {
			out.Commitments[i] = slices.Clone(c)
		}
	}
	return out
}

// Equal reports whether pk and other carry identical public threshold parameters.
func (pk *ThresholdPublicKey) Equal(other *ThresholdPublicKey) bool {
	if pk == nil || other == nil {
		return pk == other
	}
	if pk.Threshold != other.Threshold || pk.Total != other.Total {
		return false
	}
	if !bytes.Equal(pk.N, other.N) || !bytes.Equal(pk.V, other.V) {
		return false
	}
	if len(pk.VerificationKeys) != len(other.VerificationKeys) || len(pk.Commitments) != len(other.Commitments) {
		return false
	}
	for i := range pk.VerificationKeys {
		if !bytes.Equal(pk.VerificationKeys[i], other.VerificationKeys[i]) {
			return false
		}
	}
	for i := range pk.Commitments {
		if !bytes.Equal(pk.Commitments[i], other.Commitments[i]) {
			return false
		}
	}
	return true
}

// NBytes returns a detached copy of the canonical public Paillier modulus N.
func (pk *ThresholdPublicKey) NBytes() []byte {
	if pk == nil {
		return nil
	}
	return slices.Clone(pk.N)
}

// KeySize reports the bit length of the modulus N, or 0 if invalid/nil.
func (pk *ThresholdPublicKey) KeySize() int {
	if pk == nil || !isCanonicalPositive(pk.N) {
		return 0
	}
	return new(big.Int).SetBytes(pk.N).BitLen()
}

// Paillier returns a public-key-only *Paillier evaluator bound to pk.N,
// supporting homomorphic Encrypt/Add/Scale and binary NXOR01 CDS94 ProveBit/VerifyBit.
func (pk *ThresholdPublicKey) Paillier() (*Paillier, error) {
	parsed, err := parseAndValidateThresholdPublic(pk)
	if err != nil {
		return nil, err
	}
	if parsed.paillierPub != nil {
		return parsed.paillierPub.toPaillier(), nil
	}
	return newPaillierPublic(new(big.Int).Set(parsed.n)), nil
}

// Encrypt encrypts m (0 <= m < N) under the threshold public modulus N.
func (pk *ThresholdPublicKey) Encrypt(m *big.Int) ([]byte, error) {
	p, err := pk.Paillier()
	if err != nil {
		return nil, err
	}
	return p.Encrypt(m)
}

// Add homomorphically adds two ciphertexts modulo N^2.
func (pk *ThresholdPublicKey) Add(a, b []byte) ([]byte, error) {
	p, err := pk.Paillier()
	if err != nil {
		return nil, err
	}
	return p.Add(a, b)
}

// Scale computes homomorphic scalar multiplication ct^scalar mod N^2.
func (pk *ThresholdPublicKey) Scale(ct []byte, scalar uint64) ([]byte, error) {
	p, err := pk.Paillier()
	if err != nil {
		return nil, err
	}
	return p.Scale(ct, scalar)
}

// Wipe performs a best-effort zeroing of the authority's secret share in memory
// (subject to Go math/big GC allocation and copying semantics).
func (s *ThresholdKeyShare) Wipe() {
	if s == nil {
		return
	}
	wipeBigInt(s.share)
	s.share = nil
}

// ExportShareBytes returns a copy of the canonical big-endian secret share bytes
// for encrypted local vault persistence. Never log or broadcast this value.
func (s *ThresholdKeyShare) ExportShareBytes() []byte {
	if s == nil || s.share == nil || s.share.Sign() <= 0 {
		return nil
	}
	return s.share.Bytes()
}

// RestoreThresholdKeyShare reconstructs an authority's ThresholdKeyShare from
// persistent bytes and verifies it against pk's Feldman commitments before returning.
func RestoreThresholdKeyShare(pk *ThresholdPublicKey, index int, shareBytes []byte) (*ThresholdKeyShare, error) {
	if pk == nil || !isCanonicalPositive(shareBytes) {
		return nil, ErrThresholdKeyShare
	}
	s := &ThresholdKeyShare{
		Index:  index,
		Public: pk.Clone(),
		share:  new(big.Int).SetBytes(shareBytes),
	}
	if err := VerifyKeyShare(pk, s); err != nil {
		s.Wipe()
		return nil, err
	}
	return s, nil
}

// VerifyKeyShare independently verifies that share.Index is in [1, n], that pk's
// Feldman commitments C_k are consistent with all verification keys v_j, and
// that v^(Delta*s_i) == v_i == prod_{k=0}^{t-1} C_k^(i^k) (mod N^2).
func VerifyKeyShare(pk *ThresholdPublicKey, share *ThresholdKeyShare) error {
	if pk == nil || share == nil || share.share == nil || share.share.Sign() <= 0 {
		return ErrThresholdKeyShare
	}
	parsed, err := parseAndValidateThresholdPublic(pk)
	if err != nil {
		return err
	}
	if share.Public != nil && !share.Public.Equal(pk) {
		return ErrThresholdKeyShare
	}
	if share.Index < 1 || share.Index > pk.Total {
		return ErrThresholdKeyShare
	}
	// s_i < N*m < N^2.
	if share.share.Cmp(parsed.n2) >= 0 {
		return ErrThresholdKeyShare
	}
	exp := new(big.Int).Mul(parsed.delta, share.share)
	defer wipeBigInt(exp)
	got := new(big.Int).Exp(parsed.v, exp, parsed.n2)
	if got.Cmp(parsed.vKeys[share.Index-1]) != 0 {
		return ErrThresholdKeyShare
	}
	return nil
}

func maxThresholdZKResponseBits(nBits, deltaBits int) int {
	return 2*nBits + deltaBits + 256 + thresholdZKStatSecBits + 4
}

func thresholdShareChallenge(index int, nBytes, vBytes, viBytes, cBytes, ciBytes, aBytes, bBytes, contextDigest []byte) *big.Int {
	h := sha256.New()
	h.Write([]byte(ThresholdShareProofDomain))
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], uint32(index))
	h.Write(idxBuf[:])
	writeLenFramed(h, nBytes)
	writeLenFramed(h, vBytes)
	writeLenFramed(h, viBytes)
	writeLenFramed(h, cBytes)
	writeLenFramed(h, ciBytes)
	writeLenFramed(h, aBytes)
	writeLenFramed(h, bBytes)
	writeLenFramed(h, contextDigest)
	e := new(big.Int).SetBytes(h.Sum(nil))
	if e.Sign() == 0 {
		e.SetInt64(1)
	}
	return e
}

// ThresholdPartialRequest binds a ciphertext and domain-separated context
// digest for batched PartialDecryptBatch execution.
type ThresholdPartialRequest struct {
	Ciphertext    []byte
	ContextDigest []byte
}

// PartialDecrypt computes this authority's partial decryption c_i = c^(2*Delta*s_i) mod N^2
// together with a non-interactive Fiat-Shamir Chaum-Pedersen zero-knowledge proof
// of discrete-log equality log_{c^4}(c_i^2) == log_v(v_i) (mod N^2) bound to contextDigest.
func (s *ThresholdKeyShare) PartialDecrypt(ct []byte, contextDigest []byte) (*ThresholdPartialShare, error) {
	if s == nil || s.Public == nil || s.share == nil || s.share.Sign() <= 0 {
		return nil, ErrThresholdKeyShare
	}
	parsed, err := parseAndValidateThresholdPublic(s.Public)
	if err != nil {
		return nil, err
	}
	if s.Index < 1 || s.Index > s.Public.Total || s.share.Cmp(parsed.n2) >= 0 {
		return nil, ErrThresholdKeyShare
	}
	if !isCanonicalPositive(ct) || len(ct) > parsed.n2Len {
		return nil, ErrDec
	}
	c := new(big.Int).SetBytes(ct)
	if !unit(c, parsed.n2) {
		return nil, ErrDec
	}

	deltaS := new(big.Int).Mul(parsed.delta, s.share)
	defer wipeBigInt(deltaS)
	twoDeltaS := new(big.Int).Lsh(deltaS, 1)
	defer wipeBigInt(twoDeltaS)

	// Run key-share consistency check and c_i/c^4 preparation concurrently on single calls.
	var (
		keyOK bool
		ci    *big.Int
		wg    sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		keyOK = new(big.Int).Exp(parsed.v, deltaS, parsed.n2).Cmp(parsed.vKeys[s.Index-1]) == 0
	}()
	go func() {
		defer wg.Done()
		ci = new(big.Int).Exp(c, twoDeltaS, parsed.n2)
	}()
	rBits := 2*parsed.n.BitLen() + parsed.delta.BitLen() + 256 + thresholdZKStatSecBits
	rLimit := new(big.Int).Lsh(big.NewInt(1), uint(rBits))
	var r *big.Int
	for {
		rCand, rErr := rand.Int(rand.Reader, rLimit)
		if rErr != nil {
			wg.Wait()
			return nil, ErrDec
		}
		if rCand.Sign() > 0 {
			r = rCand
			break
		}
	}
	defer wipeBigInt(r)
	wg.Wait()
	if !keyOK {
		return nil, ErrThresholdKeyShare
	}

	c2 := new(big.Int).Mul(c, c)
	c2.Mod(c2, parsed.n2)
	c4 := new(big.Int).Mul(c2, c2)
	c4.Mod(c4, parsed.n2)

	var a, b *big.Int
	wg.Add(2)
	go func() {
		defer wg.Done()
		a = new(big.Int).Exp(c4, r, parsed.n2)
	}()
	go func() {
		defer wg.Done()
		b = new(big.Int).Exp(parsed.v, r, parsed.n2)
	}()
	wg.Wait()

	return s.finalizePartialShare(parsed, deltaS, ct, ci, a, b, r, contextDigest), nil
}

// PartialDecryptBatch verifies this authority's key share ONCE against s.Public
// and computes partial decryptions + Chaum-Pedersen ZK proofs for every slot in reqs.
func (s *ThresholdKeyShare) PartialDecryptBatch(reqs []ThresholdPartialRequest) ([]*ThresholdPartialShare, error) {
	if s == nil || s.Public == nil || s.share == nil || s.share.Sign() <= 0 {
		return nil, ErrThresholdKeyShare
	}
	parsed, err := parseAndValidateThresholdPublic(s.Public)
	if err != nil {
		return nil, err
	}
	if s.Index < 1 || s.Index > s.Public.Total || s.share.Cmp(parsed.n2) >= 0 {
		return nil, ErrThresholdKeyShare
	}

	deltaS := new(big.Int).Mul(parsed.delta, s.share)
	defer wipeBigInt(deltaS)
	if new(big.Int).Exp(parsed.v, deltaS, parsed.n2).Cmp(parsed.vKeys[s.Index-1]) != 0 {
		return nil, ErrThresholdKeyShare
	}
	if len(reqs) == 0 {
		return nil, nil
	}

	cVals := make([]*big.Int, len(reqs))
	for i, req := range reqs {
		if !isCanonicalPositive(req.Ciphertext) || len(req.Ciphertext) > parsed.n2Len {
			return nil, ErrDec
		}
		c := new(big.Int).SetBytes(req.Ciphertext)
		if !unit(c, parsed.n2) {
			return nil, ErrDec
		}
		cVals[i] = c
	}

	twoDeltaS := new(big.Int).Lsh(deltaS, 1)
	defer wipeBigInt(twoDeltaS)
	rBits := 2*parsed.n.BitLen() + parsed.delta.BitLen() + 256 + thresholdZKStatSecBits
	rLimit := new(big.Int).Lsh(big.NewInt(1), uint(rBits))

	out := make([]*ThresholdPartialShare, len(reqs))
	if len(reqs) == 1 {
		sh, err := s.partialDecryptVerifiedSlot(parsed, deltaS, twoDeltaS, rLimit, cVals[0], reqs[0].Ciphertext, reqs[0].ContextDigest, true)
		if err != nil {
			return nil, err
		}
		out[0] = sh
		return out, nil
	}

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > len(reqs) {
		workers = len(reqs)
	}
	var next atomic.Int64
	var failErr error
	var failOnce sync.Once
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				idx := int(next.Add(1) - 1)
				if idx >= len(reqs) {
					return
				}
				sh, err := s.partialDecryptVerifiedSlot(parsed, deltaS, twoDeltaS, rLimit, cVals[idx], reqs[idx].Ciphertext, reqs[idx].ContextDigest, false)
				if err != nil {
					failOnce.Do(func() { failErr = err })
					return
				}
				out[idx] = sh
			}
		}()
	}
	wg.Wait()
	if failErr != nil {
		return nil, failErr
	}
	return out, nil
}

func (s *ThresholdKeyShare) partialDecryptVerifiedSlot(parsed *parsedThresholdPublic, deltaS, twoDeltaS, rLimit, c *big.Int, ct, contextDigest []byte, parallelExp bool) (*ThresholdPartialShare, error) {
	var r *big.Int
	for {
		rCand, rErr := rand.Int(rand.Reader, rLimit)
		if rErr != nil {
			return nil, ErrDec
		}
		if rCand.Sign() > 0 {
			r = rCand
			break
		}
	}
	defer wipeBigInt(r)

	c2 := new(big.Int).Mul(c, c)
	c2.Mod(c2, parsed.n2)
	c4 := new(big.Int).Mul(c2, c2)
	c4.Mod(c4, parsed.n2)

	var ci, a, b *big.Int
	if parallelExp {
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			ci = new(big.Int).Exp(c, twoDeltaS, parsed.n2)
		}()
		go func() {
			defer wg.Done()
			a = new(big.Int).Exp(c4, r, parsed.n2)
		}()
		go func() {
			defer wg.Done()
			b = new(big.Int).Exp(parsed.v, r, parsed.n2)
		}()
		wg.Wait()
	} else {
		ci = new(big.Int).Exp(c, twoDeltaS, parsed.n2)
		a = new(big.Int).Exp(c4, r, parsed.n2)
		b = new(big.Int).Exp(parsed.v, r, parsed.n2)
	}
	return s.finalizePartialShare(parsed, deltaS, ct, ci, a, b, r, contextDigest), nil
}

func (s *ThresholdKeyShare) finalizePartialShare(parsed *parsedThresholdPublic, deltaS *big.Int, ct []byte, ci, a, b, r *big.Int, contextDigest []byte) *ThresholdPartialShare {
	ciBytes := ci.Bytes()
	aBytes := a.Bytes()
	bBytes := b.Bytes()

	e := thresholdShareChallenge(
		s.Index,
		s.Public.N,
		s.Public.V,
		s.Public.VerificationKeys[s.Index-1],
		ct,
		ciBytes,
		aBytes,
		bBytes,
		contextDigest,
	)

	// z = r + e * Delta * s_i over Z (unreduced).
	z := new(big.Int).Mul(e, deltaS)
	z.Add(z, r)
	zBytes := z.Bytes()
	wipeBigInt(z)

	return &ThresholdPartialShare{
		Index:             s.Index,
		PartialCiphertext: ciBytes,
		Proof: ChaumPedersenProof{
			A: aBytes,
			B: bBytes,
			Z: zBytes,
		},
	}
}

// PartialDecrypt is a convenience function delegating to share.PartialDecrypt.
func PartialDecrypt(share *ThresholdKeyShare, ct []byte, contextDigest []byte) (*ThresholdPartialShare, error) {
	if share == nil {
		return nil, ErrThresholdKeyShare
	}
	return share.PartialDecrypt(ct, contextDigest)
}

// VerifyPartialDecryption performs strict fail-closed offline verification of a
// single authority's partial decryption share and Chaum-Pedersen ZK proof.
func VerifyPartialDecryption(pk *ThresholdPublicKey, ct []byte, partial ThresholdPartialShare, contextDigest []byte) error {
	parsed, err := parseAndValidateThresholdPublic(pk)
	if err != nil {
		return err
	}
	return verifyPartialDecryptionParsed(pk, parsed, ct, partial, contextDigest)
}

func verifyPartialDecryptionParsed(pk *ThresholdPublicKey, parsed *parsedThresholdPublic, ct []byte, partial ThresholdPartialShare, contextDigest []byte) error {
	if partial.Index < 1 || partial.Index > pk.Total {
		return ErrThresholdProof
	}
	if !isCanonicalPositive(ct) || len(ct) > parsed.n2Len {
		return ErrThresholdProof
	}
	c := new(big.Int).SetBytes(ct)
	if !unit(c, parsed.n2) {
		return ErrThresholdProof
	}

	if !isCanonicalPositive(partial.PartialCiphertext) || len(partial.PartialCiphertext) > parsed.n2Len {
		return ErrThresholdProof
	}
	ci := new(big.Int).SetBytes(partial.PartialCiphertext)
	if !unit(ci, parsed.n2) {
		return ErrThresholdProof
	}

	if !isCanonicalPositive(partial.Proof.A) || len(partial.Proof.A) > parsed.n2Len ||
		!isCanonicalPositive(partial.Proof.B) || len(partial.Proof.B) > parsed.n2Len ||
		!isCanonicalPositive(partial.Proof.Z) {
		return ErrThresholdProof
	}
	a := new(big.Int).SetBytes(partial.Proof.A)
	b := new(big.Int).SetBytes(partial.Proof.B)
	z := new(big.Int).SetBytes(partial.Proof.Z)
	if !unit(a, parsed.n2) || !unit(b, parsed.n2) {
		return ErrThresholdProof
	}
	if z.Sign() <= 0 || z.BitLen() > maxThresholdZKResponseBits(parsed.n.BitLen(), parsed.delta.BitLen()) {
		return ErrThresholdProof
	}

	vi := parsed.vKeys[partial.Index-1]
	e := thresholdShareChallenge(
		partial.Index,
		pk.N,
		pk.V,
		pk.VerificationKeys[partial.Index-1],
		ct,
		partial.PartialCiphertext,
		partial.Proof.A,
		partial.Proof.B,
		contextDigest,
	)

	// Equation 1: (c^4)^z == a * (c_i^2)^e (mod N^2).
	c2 := new(big.Int).Mul(c, c)
	c2.Mod(c2, parsed.n2)
	c4 := new(big.Int).Mul(c2, c2)
	c4.Mod(c4, parsed.n2)

	ci2 := new(big.Int).Mul(ci, ci)
	ci2.Mod(ci2, parsed.n2)

	lhs1 := new(big.Int).Exp(c4, z, parsed.n2)
	rhs1 := new(big.Int).Exp(ci2, e, parsed.n2)
	rhs1.Mul(rhs1, a)
	rhs1.Mod(rhs1, parsed.n2)
	if subtle.ConstantTimeCompare(lhs1.Bytes(), rhs1.Bytes()) != 1 || lhs1.Cmp(rhs1) != 0 {
		return ErrThresholdProof
	}

	// Equation 2: v^z == b * v_i^e (mod N^2).
	lhs2 := new(big.Int).Exp(parsed.v, z, parsed.n2)
	rhs2 := new(big.Int).Exp(vi, e, parsed.n2)
	rhs2.Mul(rhs2, b)
	rhs2.Mod(rhs2, parsed.n2)
	if subtle.ConstantTimeCompare(lhs2.Bytes(), rhs2.Bytes()) != 1 || lhs2.Cmp(rhs2) != 0 {
		return ErrThresholdProof
	}

	return nil
}

// lagrangeCoeff computes the exact integer scaled Lagrange coefficient:
//
//	lambda_{0,i}^S = Delta * prod_{j in S \ {i}} (-j) / (i - j)
func lagrangeCoeff(delta *big.Int, indices []int, target int) (*big.Int, error) {
	num := new(big.Int).Set(delta)
	den := big.NewInt(1)
	for _, j := range indices {
		if j == target {
			continue
		}
		num.Mul(num, big.NewInt(int64(-j)))
		den.Mul(den, big.NewInt(int64(target-j)))
	}
	if den.Sign() == 0 {
		return nil, ErrThresholdDecrypt
	}
	q, rem := new(big.Int).QuoRem(num, den, new(big.Int))
	if rem.Sign() != 0 {
		return nil, ErrThresholdDecrypt
	}
	return q, nil
}

// CombinePartialDecryptions verifies every supplied partial decryption share
// (rejecting duplicates, invalid indices, malformed ciphertexts, or invalid
// Chaum-Pedersen proofs), checks that at least t valid distinct shares are
// supplied, and reconstructs the exact plaintext M in [0, N) using Lagrange
// interpolation in the exponent:
//
//	c_comb = prod_{i in S} (c_i^2)^{lambda_{0,i}^S} mod N^2
//	M      = L(c_comb) * (4*Delta^2)^(-1) mod N
//
// ThresholdCombineRequest binds one ciphertext and its partial decryption shares
// for batched Lagrange combination under CombinePartialDecryptionsBatch.
type ThresholdCombineRequest struct {
	Ciphertext    []byte
	ContextDigest []byte
	Partials      []ThresholdPartialShare
}

func validateCombineSubset(parsed *parsedThresholdPublic, pk *ThresholdPublicKey, partials []ThresholdPartialShare) ([]ThresholdPartialShare, []int, error) {
	seen := make(map[int]struct{}, len(partials))
	for _, p := range partials {
		if p.Index < 1 || p.Index > pk.Total {
			return nil, nil, ErrThresholdProof
		}
		if _, dup := seen[p.Index]; dup {
			return nil, nil, ErrDuplicateShareIndex
		}
		seen[p.Index] = struct{}{}
	}
	if len(partials) < pk.Threshold {
		return nil, nil, ErrInsufficientShares
	}
	sorted := make([]ThresholdPartialShare, len(partials))
	copy(sorted, partials)
	slices.SortFunc(sorted, func(a, b ThresholdPartialShare) int {
		if a.Index < b.Index {
			return -1
		}
		if a.Index > b.Index {
			return 1
		}
		return 0
	})
	subset := sorted[:pk.Threshold]
	indices := make([]int, pk.Threshold)
	for i, p := range subset {
		indices[i] = p.Index
	}
	return subset, indices, nil
}

func computeLagrangeCoeffs(delta *big.Int, indices []int) ([]*big.Int, error) {
	lambdas := make([]*big.Int, len(indices))
	for i, idx := range indices {
		lambda, err := lagrangeCoeff(delta, indices, idx)
		if err != nil {
			return nil, err
		}
		lambdas[i] = lambda
	}
	return lambdas, nil
}

func combinePartialSlotWithLambdas(parsed *parsedThresholdPublic, subset []ThresholdPartialShare, lambdas []*big.Int) (*big.Int, error) {
	comb := big.NewInt(1)
	for i, p := range subset {
		if !isCanonicalPositive(p.PartialCiphertext) || len(p.PartialCiphertext) > parsed.n2Len {
			return nil, ErrThresholdDecrypt
		}
		ci := new(big.Int).SetBytes(p.PartialCiphertext)
		// Squaring c_i here eliminates any order-2 sign factor u (u^2 == 1 mod N^2)
		// and aligns with the Chaum-Pedersen proof over c_i^2 == c^(4*Delta*s_i).
		ci2 := new(big.Int).Mul(ci, ci)
		ci2.Mod(ci2, parsed.n2)

		lambda := lambdas[i]
		var term *big.Int
		switch lambda.Sign() {
		case 1:
			term = new(big.Int).Exp(ci2, lambda, parsed.n2)
		case -1:
			inv := new(big.Int).ModInverse(ci2, parsed.n2)
			if inv == nil {
				return nil, ErrThresholdDecrypt
			}
			absLambda := new(big.Int).Neg(lambda)
			term = new(big.Int).Exp(inv, absLambda, parsed.n2)
		default:
			term = big.NewInt(1)
		}
		comb.Mul(comb, term)
		comb.Mod(comb, parsed.n2)
	}

	if comb.Sign() <= 0 {
		return nil, ErrThresholdDecrypt
	}
	one := big.NewInt(1)
	num := new(big.Int).Sub(comb, one)
	lVal, rem := new(big.Int).QuoRem(num, parsed.n, new(big.Int))
	if rem.Sign() != 0 {
		return nil, ErrThresholdDecrypt
	}

	thetaInv := parsed.thetaInv
	if thetaInv == nil {
		// theta = L((1+N)^(4*Delta^2*d) mod N^2) = 4*Delta^2 mod N.
		fourDelta2 := new(big.Int).Mul(parsed.delta, parsed.delta)
		fourDelta2.Lsh(fourDelta2, 2)
		fourDelta2.Mod(fourDelta2, parsed.n)
		thetaInv = new(big.Int).ModInverse(fourDelta2, parsed.n)
		if thetaInv == nil {
			return nil, ErrThresholdDecrypt
		}
	}

	m := new(big.Int).Mul(lVal, thetaInv)
	m.Mod(m, parsed.n)
	return m, nil
}

func CombinePartialDecryptions(pk *ThresholdPublicKey, ct []byte, partials []ThresholdPartialShare, contextDigest []byte) (*big.Int, error) {
	parsed, err := parseAndValidateThresholdPublic(pk)
	if err != nil {
		return nil, err
	}
	if !isCanonicalPositive(ct) || len(ct) > parsed.n2Len {
		return nil, ErrThresholdDecrypt
	}
	c := new(big.Int).SetBytes(ct)
	if !unit(c, parsed.n2) {
		return nil, ErrThresholdDecrypt
	}

	subset, indices, err := validateCombineSubset(parsed, pk, partials)
	if err != nil {
		return nil, err
	}

	// Verify EVERY supplied partial decryption offline before combining.
	for _, p := range partials {
		if err := verifyPartialDecryptionParsed(pk, parsed, ct, p, contextDigest); err != nil {
			return nil, err
		}
	}

	lambdas, err := computeLagrangeCoeffs(parsed.delta, indices)
	if err != nil {
		return nil, err
	}
	return combinePartialSlotWithLambdas(parsed, subset, lambdas)
}

// CombinePartialDecryptionsBatch combines multiple ciphertext slots under pk,
// parsing pk once and hoisting canonical Lagrange coefficients and thetaInv
// once across slots sharing the same authority subset. When alreadyVerified is
// true, callers MUST have already verified every partial decryption in reqs
// against pk via VerifyPartialDecryption.
func CombinePartialDecryptionsBatch(pk *ThresholdPublicKey, reqs []ThresholdCombineRequest, alreadyVerified bool) ([]*big.Int, error) {
	parsed, err := parseAndValidateThresholdPublic(pk)
	if err != nil {
		return nil, err
	}
	if len(reqs) == 0 {
		return nil, nil
	}

	type preparedSlot struct {
		subset  []ThresholdPartialShare
		lambdas []*big.Int
	}
	prepared := make([]preparedSlot, len(reqs))
	var baseIndices []int
	var baseLambdas []*big.Int

	for i, req := range reqs {
		if !isCanonicalPositive(req.Ciphertext) || len(req.Ciphertext) > parsed.n2Len {
			return nil, ErrThresholdDecrypt
		}
		c := new(big.Int).SetBytes(req.Ciphertext)
		if !unit(c, parsed.n2) {
			return nil, ErrThresholdDecrypt
		}
		subset, indices, err := validateCombineSubset(parsed, pk, req.Partials)
		if err != nil {
			return nil, err
		}
		var lambdas []*big.Int
		if baseIndices != nil && slices.Equal(indices, baseIndices) {
			lambdas = baseLambdas
		} else {
			lambdas, err = computeLagrangeCoeffs(parsed.delta, indices)
			if err != nil {
				return nil, err
			}
			if baseIndices == nil {
				baseIndices = indices
				baseLambdas = lambdas
			}
		}
		prepared[i] = preparedSlot{subset: subset, lambdas: lambdas}
	}

	if !alreadyVerified {
		type verifyItem struct {
			slotIdx int
			partial ThresholdPartialShare
		}
		totalChecks := 0
		for _, req := range reqs {
			totalChecks += len(req.Partials)
		}
		items := make([]verifyItem, 0, totalChecks)
		for i, req := range reqs {
			for _, p := range req.Partials {
				items = append(items, verifyItem{slotIdx: i, partial: p})
			}
		}
		workers := runtime.GOMAXPROCS(0)
		if workers < 1 {
			workers = 1
		}
		if workers > len(items) {
			workers = len(items)
		}
		var next atomic.Int64
		var verifyErr error
		var errOnce sync.Once
		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for {
					idx := int(next.Add(1) - 1)
					if idx >= len(items) {
						return
					}
					it := items[idx]
					req := reqs[it.slotIdx]
					if err := verifyPartialDecryptionParsed(pk, parsed, req.Ciphertext, it.partial, req.ContextDigest); err != nil {
						errOnce.Do(func() { verifyErr = err })
						return
					}
				}
			}()
		}
		wg.Wait()
		if verifyErr != nil {
			return nil, verifyErr
		}
	}

	results := make([]*big.Int, len(reqs))
	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > len(reqs) {
		workers = len(reqs)
	}
	var next atomic.Int64
	var combErr error
	var errOnce sync.Once
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				idx := int(next.Add(1) - 1)
				if idx >= len(reqs) {
					return
				}
				m, err := combinePartialSlotWithLambdas(parsed, prepared[idx].subset, prepared[idx].lambdas)
				if err != nil {
					errOnce.Do(func() { combErr = err })
					return
				}
				results[idx] = m
			}
		}()
	}
	wg.Wait()
	if combErr != nil {
		return nil, combErr
	}
	return results, nil
}
