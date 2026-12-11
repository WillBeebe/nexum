package he

// Paillier additive homomorphic encryption using Go's math/big implementation.
// This experimental implementation is not independently audited, is not
// constant-time and does not implement general FHE or encrypted control flow.

import (
	"bytes"
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"math"
	"math/big"
	"sync"
)

const (
	// DefaultPaillierBits is the production default Paillier modulus size.
	DefaultPaillierBits = 3072
	// MinPaillierBits is the minimum accepted Paillier modulus bit length.
	MinPaillierBits = 3072
	// MaxPaillierBits bounds Paillier modulus size against resource exhaustion.
	MaxPaillierBits = 8192

	eqRounds              = 8
	maxEqualProofBytes    = 65536
	maxTrialPrime         = 65537
	coprimeChallengeCount = 8
	coprimeDomain         = "github.com/WillBeebe/nexum/v2/he/coprime-v1\x00"
	zkChallengeDomain     = "nex/zk-equal-v3\x00"
)

var smallPrimeProducts []uint64

func init() {
	sieve := make([]bool, maxTrialPrime+1)
	var prod uint64 = 1
	for i := 3; i <= maxTrialPrime; i += 2 {
		if sieve[i] {
			continue
		}
		if i <= maxTrialPrime/i {
			for j := i * i; j <= maxTrialPrime; j += 2 * i {
				sieve[j] = true
			}
		}
		p := uint64(i)
		if prod > math.MaxUint64/p {
			smallPrimeProducts = append(smallPrimeProducts, prod)
			prod = p
		} else {
			prod *= p
		}
	}
	if prod > 1 {
		smallPrimeProducts = append(smallPrimeProducts, prod)
	}
}

func gcdUint64(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func hasSmallOddPrimeFactor(n *big.Int) bool {
	var mod, rem big.Int
	for _, prod := range smallPrimeProducts {
		mod.SetUint64(prod)
		rem.Rem(n, &mod)
		if gcdUint64(rem.Uint64(), prod) != 1 {
			return true
		}
	}
	return false
}

func isCanonicalPositive(b []byte) bool {
	return len(b) > 0 && b[0] != 0
}

func writeLenFramed(h hash.Hash, b []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	h.Write(lenBuf[:])
	h.Write(b)
}

func validatePublicModulus(modulus []byte) (*big.Int, error) {
	bad := errors.New("he: invalid public modulus")
	minBytes := MinPaillierBits / 8
	maxBytes := MaxPaillierBits / 8
	if !isCanonicalPositive(modulus) || len(modulus) < minBytes || len(modulus) > maxBytes {
		return nil, bad
	}
	n := new(big.Int).SetBytes(modulus)
	if n.BitLen() < MinPaillierBits || n.BitLen() > MaxPaillierBits || n.Bit(0) == 0 {
		return nil, bad
	}
	if hasSmallOddPrimeFactor(n) {
		return nil, bad
	}
	if n.ProbablyPrime(20) {
		return nil, bad
	}
	s := new(big.Int).Sqrt(n)
	if new(big.Int).Mul(s, s).Cmp(n) == 0 {
		return nil, bad
	}
	return n, nil
}

func coprimeChallenges(n *big.Int) ([]*big.Int, error) {
	if n == nil || n.Cmp(big.NewInt(3)) < 0 || n.Bit(0) == 0 {
		return nil, ErrEnc
	}
	nBytes := n.Bytes()
	needBytes := len(nBytes)
	excess := uint(needBytes*8 - n.BitLen())
	one := big.NewInt(1)

	ys := make([]*big.Int, coprimeChallengeCount)
	buf := make([]byte, needBytes)
	var meta [12]byte
	for i := 0; i < coprimeChallengeCount; i++ {
		binary.BigEndian.PutUint32(meta[0:4], uint32(i))
		var found *big.Int
		for ctr := uint32(0); ctr < 1<<16; ctr++ {
			binary.BigEndian.PutUint32(meta[4:8], ctr)
			for off, blk := 0, uint32(0); off < needBytes; off, blk = off+sha256.Size, blk+1 {
				binary.BigEndian.PutUint32(meta[8:12], blk)
				h := sha256.New()
				h.Write([]byte(coprimeDomain))
				writeLenFramed(h, nBytes)
				h.Write(meta[:])
				copy(buf[off:], h.Sum(nil))
			}
			if excess > 0 {
				buf[0] &= byte(0xff >> excess)
			}
			cand := new(big.Int).SetBytes(buf)
			if cand.Cmp(one) > 0 && cand.Cmp(n) < 0 && new(big.Int).GCD(nil, nil, cand, n).Cmp(one) == 0 {
				found = cand
				break
			}
		}
		if found == nil {
			return nil, ErrEnc
		}
		ys[i] = found
	}
	return ys, nil
}

var (
	ErrKeyGen = errors.New("he: paillier keygen failed")
	ErrEnc    = errors.New("he: paillier encrypt failed")
	ErrDec    = errors.New("he: paillier decrypt failed")
	ErrAdd    = errors.New("he: paillier add failed")
)

type parsedPaillierPublic struct {
	nBytes []byte
	n      *big.Int
	n2     *big.Int
	g      *big.Int
	gInv   *big.Int
	nLen   int
	n2Len  int

	ysOnce sync.Once
	ys     []*big.Int
	ysErr  error
}

func newParsedPaillierPublic(n *big.Int, nBytes []byte) *parsedPaillierPublic {
	one := big.NewInt(1)
	n2 := new(big.Int).Mul(n, n)
	g := new(big.Int).Add(n, one)
	// Because g = n + 1, (n + 1)(n^2 - n + 1) = n^3 + 1 == 1 (mod n^2).
	gInv := new(big.Int).Sub(n2, n)
	gInv.Add(gInv, one)
	nLen := len(nBytes)
	if nLen == 0 {
		nBytes = n.Bytes()
		nLen = len(nBytes)
	}
	return &parsedPaillierPublic{
		nBytes: bytes.Clone(nBytes),
		n:      n,
		n2:     n2,
		g:      g,
		gInv:   gInv,
		nLen:   nLen,
		n2Len:  len(n2.Bytes()),
	}
}

func (pp *parsedPaillierPublic) coprimeYs() ([]*big.Int, error) {
	pp.ysOnce.Do(func() {
		pp.ys, pp.ysErr = coprimeChallenges(pp.n)
	})
	return pp.ys, pp.ysErr
}

func (pp *parsedPaillierPublic) toPaillier() *Paillier {
	return &Paillier{
		n:            pp.n,
		n2:           pp.n2,
		g:            pp.g,
		gInv:         pp.gInv,
		nLen:         pp.nLen,
		n2Len:        pp.n2Len,
		cachedPublic: pp,
	}
}

const maxValidatedPaillierPKCache = 256

type paillierPKLRUEntry struct {
	key    [sha256.Size]byte
	parsed *parsedPaillierPublic
}

var (
	validatedPaillierPKMu    sync.Mutex
	validatedPaillierPKCache = make(map[[sha256.Size]byte]*list.Element, 64)
	validatedPaillierPKLRU   = list.New()
)

func parseAndCachePaillierPublic(modulus []byte) (*parsedPaillierPublic, error) {
	if !isCanonicalPositive(modulus) || len(modulus) < MinPaillierBits/8 || len(modulus) > MaxPaillierBits/8 {
		return nil, ErrKeyGen
	}
	key := sha256.Sum256(modulus)
	validatedPaillierPKMu.Lock()
	if elem, ok := validatedPaillierPKCache[key]; ok {
		entry := elem.Value.(*paillierPKLRUEntry)
		if bytes.Equal(entry.parsed.nBytes, modulus) {
			validatedPaillierPKLRU.MoveToFront(elem)
			validatedPaillierPKMu.Unlock()
			return entry.parsed, nil
		}
	}
	validatedPaillierPKMu.Unlock()

	n, err := validatePublicModulus(modulus)
	if err != nil {
		return nil, err
	}
	parsed := newParsedPaillierPublic(n, modulus)

	validatedPaillierPKMu.Lock()
	if elem, ok := validatedPaillierPKCache[key]; ok {
		entry := elem.Value.(*paillierPKLRUEntry)
		if bytes.Equal(entry.parsed.nBytes, modulus) {
			validatedPaillierPKLRU.MoveToFront(elem)
			validatedPaillierPKMu.Unlock()
			return entry.parsed, nil
		}
		// Unreachable barring SHA-256 collision; replace stale collision slot.
		entry.parsed = parsed
		validatedPaillierPKLRU.MoveToFront(elem)
		validatedPaillierPKMu.Unlock()
		return parsed, nil
	}
	if validatedPaillierPKLRU.Len() >= maxValidatedPaillierPKCache {
		if back := validatedPaillierPKLRU.Back(); back != nil {
			old := back.Value.(*paillierPKLRUEntry)
			delete(validatedPaillierPKCache, old.key)
			validatedPaillierPKLRU.Remove(back)
		}
	}
	elem := validatedPaillierPKLRU.PushFront(&paillierPKLRUEntry{key: key, parsed: parsed})
	validatedPaillierPKCache[key] = elem
	validatedPaillierPKMu.Unlock()
	return parsed, nil
}

// Paillier is a concrete additive-PHE scheme.
type Paillier struct {
	n     *big.Int // public modulus
	n2    *big.Int // n^2
	g     *big.Int // generator (n+1)
	gInv  *big.Int // g^-1 mod n^2 == n^2 - n + 1
	nLen  int      // byte length of n
	n2Len int      // byte length of n^2
	// private
	lambda *big.Int // Carmichael lambda(n)
	mu     *big.Int // L(g^lambda mod n^2)^-1 mod n

	cachedPublic *parsedPaillierPublic

	gmrPubOnce sync.Once
	gmrPubYs   []*big.Int
	gmrPubErr  error

	gmrPrivOnce  sync.Once
	gmrPrivDN    *big.Int
	gmrPrivYs    []*big.Int
	gmrPrivRoots [][]byte
	gmrPrivErr   error
}

func (p *Paillier) getPublicCoprimeChallenges() ([]*big.Int, error) {
	if p.cachedPublic != nil {
		return p.cachedPublic.coprimeYs()
	}
	p.gmrPubOnce.Do(func() {
		p.gmrPubYs, p.gmrPubErr = coprimeChallenges(p.n)
	})
	return p.gmrPubYs, p.gmrPubErr
}

func (p *Paillier) getPrivateGMR() ([]*big.Int, [][]byte, error) {
	p.gmrPrivOnce.Do(func() {
		ys, err := p.getPublicCoprimeChallenges()
		if err != nil {
			p.gmrPrivErr = ErrEnc
			return
		}
		dN := new(big.Int).ModInverse(p.n, p.lambda)
		if dN == nil {
			p.gmrPrivErr = ErrEnc
			return
		}
		roots := make([][]byte, coprimeChallengeCount)
		var wg sync.WaitGroup
		wg.Add(coprimeChallengeCount)
		for i := 0; i < coprimeChallengeCount; i++ {
			go func(idx int) {
				defer wg.Done()
				roots[idx] = new(big.Int).Exp(ys[idx], dN, p.n).Bytes()
			}(i)
		}
		wg.Wait()
		for i := 0; i < coprimeChallengeCount; i++ {
			if !isCanonicalPositive(roots[i]) {
				p.gmrPrivErr = ErrEnc
				return
			}
		}
		p.gmrPrivDN = dN
		p.gmrPrivYs = ys
		p.gmrPrivRoots = roots
	})
	if p.gmrPrivErr != nil {
		return nil, nil, p.gmrPrivErr
	}
	return p.gmrPrivYs, p.gmrPrivRoots, nil
}

func newPaillierPublic(n *big.Int) *Paillier {
	one := big.NewInt(1)
	n2 := new(big.Int).Mul(n, n)
	g := new(big.Int).Add(n, one)
	// Because g = n + 1, (n + 1)(n^2 - n + 1) = n^3 + 1 == 1 (mod n^2).
	gInv := new(big.Int).Sub(n2, n)
	gInv.Add(gInv, one)
	return &Paillier{
		n:     n,
		n2:    n2,
		g:     g,
		gInv:  gInv,
		nLen:  len(n.Bytes()),
		n2Len: len(n2.Bytes()),
	}
}

// powG computes g^m mod n^2 in O(1) multiplication using (n + 1)^m == 1 + m*n (mod n^2).
func (p *Paillier) powG(m *big.Int) *big.Int {
	if m.Sign() == 0 {
		return big.NewInt(1)
	}
	out := new(big.Int).Mul(m, p.n)
	out.Add(out, big.NewInt(1))
	out.Mod(out, p.n2)
	return out
}

// powGInv computes g^(-m) mod n^2 in O(1) multiplication using (1 + m*n)^(-1) == 1 - m*n (mod n^2).
func (p *Paillier) powGInv(m *big.Int) *big.Int {
	if m.Sign() == 0 {
		return big.NewInt(1)
	}
	mn := new(big.Int).Mul(m, p.n)
	out := new(big.Int).Sub(p.n2, mn)
	out.Add(out, big.NewInt(1))
	out.Mod(out, p.n2)
	return out
}

func (p *Paillier) gInverse() *big.Int {
	if p.gInv != nil {
		return p.gInv
	}
	one := big.NewInt(1)
	gInv := new(big.Int).Sub(p.n2, p.n)
	gInv.Add(gInv, one)
	return gInv
}

func (p *Paillier) modulusByteLens() (int, int) {
	if p.nLen > 0 && p.n2Len > 0 {
		return p.nLen, p.n2Len
	}
	return len(p.n.Bytes()), len(p.n2.Bytes())
}

// NewPaillier generates a fresh keypair with a modulus of bits
// (MinPaillierBits..MaxPaillierBits even, i.e., 3072..8192; DefaultPaillierBits is 3072).
func NewPaillier(bits int) (*Paillier, error) {
	if bits < MinPaillierBits || bits > MaxPaillierBits || bits%2 != 0 {
		return nil, ErrKeyGen
	}
	pBits := bits / 2
	qBits := bits - pBits
	one := big.NewInt(1)
	// p, q distinct primes generated concurrently (big.Int.ProbablyPrime via rand.Prime)
	for {
		var (
			p, q       *big.Int
			pErr, qErr error
			wg         sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			p, pErr = rand.Prime(rand.Reader, pBits)
		}()
		go func() {
			defer wg.Done()
			q, qErr = rand.Prime(rand.Reader, qBits)
		}()
		wg.Wait()
		if pErr != nil || qErr != nil {
			return nil, ErrKeyGen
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
		// mu = (L(g^lambda mod n^2))^-1 mod n
		x := pub.powG(lambda)
		L := new(big.Int).Div(new(big.Int).Sub(x, one), n)
		mu := new(big.Int).ModInverse(L, n)
		if mu == nil {
			continue // rare; retry with fresh primes
		}
		pub.lambda = lambda
		pub.mu = mu
		return pub, nil
	}
}

func pMinus1(x *big.Int) *big.Int { return new(big.Int).Sub(x, big.NewInt(1)) }

func lcm(a, b *big.Int) *big.Int {
	g := new(big.Int).GCD(nil, nil, a, b)
	return new(big.Int).Div(new(big.Int).Mul(a, b), g)
}

// unit checks membership in the multiplicative group, not just its range.
// The equality proof relies on cancellation in this group. Nonunits can make
// both sides of its equation zero without proving anything about a message.
func unit(value, modulus *big.Int) bool {
	return value != nil && value.Sign() > 0 && value.Cmp(modulus) < 0 &&
		new(big.Int).GCD(nil, nil, value, modulus).Cmp(big.NewInt(1)) == 0
}

func randomUnit(modulus *big.Int) (*big.Int, error) {
	for {
		value, err := rand.Int(rand.Reader, modulus)
		if err != nil {
			return nil, err
		}
		if unit(value, modulus) {
			return value, nil
		}
	}
}

// Encrypt m (0 <= m < n) to a ciphertext in Z_{n^2}*.
func (p *Paillier) Encrypt(m *big.Int) ([]byte, error) {
	if p == nil || p.n == nil || p.n2 == nil || p.g == nil {
		return nil, ErrEnc
	}
	if m == nil || m.Sign() < 0 || m.Cmp(p.n) >= 0 {
		return nil, ErrEnc
	}
	r, err := randomUnit(p.n)
	if err != nil {
		return nil, ErrEnc
	}
	// c = g^m * r^n mod n^2 = (1 + m*n) * r^n mod n^2
	gm := p.powG(m)
	rn := new(big.Int).Exp(r, p.n, p.n2)
	c := new(big.Int).Mul(gm, rn)
	c.Mod(c, p.n2)
	return c.Bytes(), nil
}

// ValidCiphertext reports whether c is a canonically encoded unit in Z_{n^2}*.
func (p *Paillier) ValidCiphertext(c []byte) bool {
	if p == nil || p.n2 == nil || !isCanonicalPositive(c) {
		return false
	}
	ct := new(big.Int).SetBytes(c)
	return unit(ct, p.n2)
}

// Add homomorphically adds two ciphertexts: E(a)*E(b) mod n^2.
func (p *Paillier) Add(a, b []byte) ([]byte, error) {
	if p == nil || p.n2 == nil || !isCanonicalPositive(a) || !isCanonicalPositive(b) {
		return nil, ErrAdd
	}
	ca := new(big.Int).SetBytes(a)
	cb := new(big.Int).SetBytes(b)
	if !unit(ca, p.n2) || !unit(cb, p.n2) {
		return nil, ErrAdd
	}
	out := new(big.Int).Mul(ca, cb)
	out.Mod(out, p.n2)
	return out.Bytes(), nil
}

// Decrypt a ciphertext back to plaintext.
func (p *Paillier) Decrypt(c []byte) (*big.Int, error) {
	if p == nil || p.n == nil || p.n2 == nil || p.lambda == nil || p.mu == nil || !isCanonicalPositive(c) {
		return nil, ErrDec
	}
	ct := new(big.Int).SetBytes(c)
	if !unit(ct, p.n2) {
		return nil, ErrDec
	}
	x := new(big.Int).Exp(ct, p.lambda, p.n2)
	L := new(big.Int).Div(new(big.Int).Sub(x, big.NewInt(1)), p.n)
	m := new(big.Int).Mul(L, p.mu)
	m.Mod(m, p.n)
	return m, nil
}

// FromPublic builds a verification-only key. Decrypt and proving are unavailable.
func FromPublic(modulus []byte) (*Paillier, error) {
	parsed, err := parseAndCachePaillierPublic(modulus)
	if err != nil {
		return nil, err
	}
	return parsed.toPaillier(), nil
}

// Scheme implements Eval.
func (p *Paillier) Scheme() Scheme { return SchemePaillier }

// Mul is not supported by additive PHE — fail closed.
func (p *Paillier) Mul(a, b []byte) ([]byte, error) {
	return nil, ErrNoise
}

// KeySize reports the modulus bit length (for fleet inventory).
func (p *Paillier) KeySize() int {
	if p == nil || p.n == nil {
		return 0
	}
	return p.n.BitLen()
}

// Equal is a constant-time compare for ciphertexts (tests/audit).
func (p *Paillier) Equal(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// N returns a copy of the public modulus (proof randomness lives mod n).
func (p *Paillier) N() *big.Int {
	if p == nil || p.n == nil {
		return nil
	}
	return new(big.Int).Set(p.n)
}

// EncryptWithR encrypts m with explicit randomness r. This is the prover
// side of the equality proof: whoever holds r can later prove (zero-knowledge) what
// the ciphertext encrypts, without revealing m or r.
func (p *Paillier) EncryptWithR(m, r *big.Int) ([]byte, error) {
	if p == nil || p.n == nil || p.n2 == nil || p.g == nil {
		return nil, ErrEnc
	}
	if m == nil || m.Sign() < 0 || m.Cmp(p.n) >= 0 {
		return nil, ErrEnc
	}
	// r must be a unit mod n: r^n mod n^2 is the blinding factor and the
	// proof consumes r^e, so a non-unit would leak the factorization path.
	if !unit(r, p.n) {
		return nil, ErrEnc
	}
	gm := p.powG(m)
	rn := new(big.Int).Exp(r, p.n, p.n2)
	c := new(big.Int).Mul(gm, rn)
	c.Mod(c, p.n2)
	return c.Bytes(), nil
}

// zkProof is an eqRounds-parallel non-interactive (Fiat-Shamir) Schnorr equality
// proof that a ciphertext encrypts a claimed message, without revealing the
// message or the randomness, paired with a Gennaro-Micciancio-Rabin
// coprimality NIZK proving gcd(N, phi(N)) == 1.
//
// Wire: 8 commitments As[i] = s_i^N mod N^2; joint round-indexed challenges
// e_0..e_7 = eqChallenges(ct, m, As[0..7], N); responses Zs[i] = s_i * r^{e_i} mod N;
// GMR roots R[j] = y_j^(N^-1 mod lambda) mod N.
// Binding all 8 commitments under one joint Fiat-Shamir root bounds soundness
// against any square-free modulus N = p*q passing trial division (p > 65537)
// to <= (1/65539)^8 < 2^-128.
// Public-key-only: VerifyEqual never touches lambda/mu.
type zkProof struct {
	As [][]byte `json:"as"` // commitments (eqRounds)
	Zs [][]byte `json:"zs"` // responses (eqRounds)
	R  [][]byte `json:"r"`  // GMR coprimality NIZK N-th roots mod N (coprimeChallengeCount)
}

func decodeZKProof(proof []byte) (zkProof, error) {
	if len(proof) < 2 || len(proof) > maxEqualProofBytes || proof[0] != '{' || proof[len(proof)-1] != '}' {
		return zkProof{}, errors.New("he: malformed proof")
	}
	var pf zkProof
	dec := json.NewDecoder(bytes.NewReader(proof))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pf); err != nil {
		return zkProof{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return zkProof{}, errors.New("he: trailing bytes in proof")
	}
	if len(pf.As) != eqRounds || len(pf.Zs) != eqRounds || len(pf.R) != coprimeChallengeCount {
		return zkProof{}, errors.New("he: invalid proof round count")
	}
	return pf, nil
}

// ProveEqual proves ct encrypts m with eqRounds parallel Fiat-Shamir Schnorr
// rounds bound jointly, and proves gcd(N, phi(N)) == 1 via a
// Gennaro-Micciancio-Rabin coprimality NIZK. The prover must hold both the
// private key (lambda) and the randomness r that created ct (EncryptWithR).
func (p *Paillier) ProveEqual(ct []byte, m *big.Int, r *big.Int) ([]byte, error) {
	if p == nil || p.n == nil || p.n2 == nil || p.g == nil || p.lambda == nil || p.n.Sign() <= 0 {
		return nil, ErrEnc
	}
	_, n2Len := p.modulusByteLens()
	if !isCanonicalPositive(ct) || len(ct) > n2Len {
		return nil, ErrEnc
	}
	c := new(big.Int).SetBytes(ct)
	if !unit(c, p.n2) {
		return nil, ErrEnc
	}
	if m == nil || m.Sign() < 0 || m.Cmp(p.n) >= 0 {
		return nil, ErrEnc
	}
	if !unit(r, p.n) {
		return nil, ErrEnc
	}
	ys, cachedRoots, err := p.getPrivateGMR()
	if err != nil {
		return nil, ErrEnc
	}
	_ = ys
	ss := make([]*big.Int, eqRounds)
	for i := 0; i < eqRounds; i++ {
		s, err := randomUnit(p.n)
		if err != nil {
			return nil, ErrEnc
		}
		ss[i] = s
	}

	roots := make([][]byte, coprimeChallengeCount)
	for i := 0; i < coprimeChallengeCount; i++ {
		roots[i] = bytes.Clone(cachedRoots[i])
	}
	as := make([][]byte, eqRounds)
	var wg sync.WaitGroup
	wg.Add(eqRounds)
	for i := 0; i < eqRounds; i++ {
		go func(idx int) {
			defer wg.Done()
			a := new(big.Int).Exp(ss[idx], p.n, p.n2)
			as[idx] = a.Bytes()
		}(i)
	}
	wg.Wait()

	for i := 0; i < eqRounds; i++ {
		if !isCanonicalPositive(as[i]) {
			return nil, ErrEnc
		}
	}

	es := eqChallenges(c.Bytes(), m.Bytes(), as, p.n)
	zs := make([][]byte, eqRounds)
	for i := 0; i < eqRounds; i++ {
		// z_i = s_i * r^(e_i) mod n
		z := new(big.Int).Exp(r, es[i], p.n)
		z.Mul(z, ss[i])
		z.Mod(z, p.n)
		if !unit(z, p.n) {
			return nil, ErrEnc
		}
		zb := z.Bytes()
		if !isCanonicalPositive(zb) {
			return nil, ErrEnc
		}
		zs[i] = zb
	}
	out, err := json.Marshal(zkProof{As: as, Zs: zs, R: roots})
	if err != nil {
		return nil, ErrEnc
	}
	return out, nil
}

// VerifyEqual checks an eqRounds-parallel ProveEqual transcript (including the
// GMR coprimality NIZK) with the PUBLIC key only — lambda and mu are never touched.
// Legacy single-round and malformed proofs are rejected fail-closed.
func (p *Paillier) VerifyEqual(ct []byte, m *big.Int, proof []byte) (bool, error) {
	return p.verifyEqual(ct, m, proof, true)
}

// VerifyEqualSeq checks the exact same eqRounds-parallel ProveEqual transcript
// sequentially without spawning nested goroutines. Callers inside an outer
// parallel worker pool should use VerifyEqualSeq to avoid oversubscription.
func (p *Paillier) VerifyEqualSeq(ct []byte, m *big.Int, proof []byte) (bool, error) {
	return p.verifyEqual(ct, m, proof, false)
}

func (p *Paillier) verifyEqual(ct []byte, m *big.Int, proof []byte, parallel bool) (bool, error) {
	if p == nil || p.n == nil || p.n2 == nil || p.g == nil || p.n.Sign() <= 0 {
		return false, nil
	}
	nLen, n2Len := p.modulusByteLens()
	if !isCanonicalPositive(ct) || len(ct) > n2Len {
		return false, nil
	}
	pf, err := decodeZKProof(proof)
	if err != nil {
		return false, nil // malformed proof: not an error, just no branch
	}
	c := new(big.Int).SetBytes(ct)
	if !unit(c, p.n2) {
		return false, nil
	}
	if m == nil || m.Sign() < 0 || m.Cmp(p.n) >= 0 {
		return false, nil
	}
	as := make([]*big.Int, eqRounds)
	zs := make([]*big.Int, eqRounds)
	for i := 0; i < eqRounds; i++ {
		if !isCanonicalPositive(pf.As[i]) || len(pf.As[i]) > n2Len ||
			!isCanonicalPositive(pf.Zs[i]) || len(pf.Zs[i]) > nLen {
			return false, nil
		}
		a := new(big.Int).SetBytes(pf.As[i])
		z := new(big.Int).SetBytes(pf.Zs[i])
		if !unit(a, p.n2) || !unit(z, p.n) {
			return false, nil
		}
		as[i] = a
		zs[i] = z
	}
	ys, err := p.getPublicCoprimeChallenges()
	if err != nil {
		return false, nil
	}
	one := big.NewInt(1)
	xis := make([]*big.Int, coprimeChallengeCount)
	for i := 0; i < coprimeChallengeCount; i++ {
		if !isCanonicalPositive(pf.R[i]) || len(pf.R[i]) > nLen {
			return false, nil
		}
		xi := new(big.Int).SetBytes(pf.R[i])
		if xi.Cmp(one) <= 0 || xi.Cmp(p.n) >= 0 {
			return false, nil
		}
		if new(big.Int).GCD(nil, nil, xi, p.n).Cmp(one) != 0 {
			return false, nil
		}
		xis[i] = xi
	}

	es := eqChallenges(c.Bytes(), m.Bytes(), pf.As, p.n)
	// (ct * g^-m) mod n^2  — ct/g^m is r^n iff ct encrypts m
	gminv := p.powGInv(m)
	rn := new(big.Int).Mul(c, gminv)
	rn.Mod(rn, p.n2)

	checkRound := func(idx int) bool {
		lhs := new(big.Int).Exp(zs[idx], p.n, p.n2)
		rhs := new(big.Int).Exp(rn, es[idx], p.n2)
		rhs.Mul(rhs, as[idx])
		rhs.Mod(rhs, p.n2)
		return lhs.Cmp(rhs) == 0
	}

	if !parallel {
		for i := 0; i < coprimeChallengeCount; i++ {
			if new(big.Int).Exp(xis[i], p.n, p.n).Cmp(ys[i]) != 0 {
				return false, nil
			}
		}
		for i := 0; i < eqRounds; i++ {
			if !checkRound(i) {
				return false, nil
			}
		}
		return true, nil
	}

	var gmrOK [coprimeChallengeCount]bool
	var roundOK [eqRounds]bool
	var wg sync.WaitGroup
	wg.Add(coprimeChallengeCount + eqRounds)
	for i := 0; i < coprimeChallengeCount; i++ {
		go func(idx int) {
			defer wg.Done()
			if new(big.Int).Exp(xis[idx], p.n, p.n).Cmp(ys[idx]) == 0 {
				gmrOK[idx] = true
			}
		}(i)
	}
	for i := 0; i < eqRounds; i++ {
		go func(idx int) {
			defer wg.Done()
			if checkRound(idx) {
				roundOK[idx] = true
			}
		}(i)
	}
	wg.Wait()

	for _, ok := range gmrOK {
		if !ok {
			return false, nil
		}
	}
	for _, ok := range roundOK {
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// eqChallenges derives eqRounds domain-separated, length-framed Fiat-Shamir
// challenges from a single joint root binding the modulus, ciphertext, claimed
// message, and all eqRounds commitments As[0..eqRounds-1] simultaneously.
func eqChallenges(ct, m []byte, commits [][]byte, mod *big.Int) [eqRounds]*big.Int {
	h := sha256.New()
	h.Write([]byte(zkChallengeDomain))
	writeLenFramed(h, mod.Bytes())
	writeLenFramed(h, ct)
	writeLenFramed(h, m)
	for i := 0; i < eqRounds; i++ {
		writeLenFramed(h, commits[i])
	}
	root := h.Sum(nil)

	var out [eqRounds]*big.Int
	var idxBuf [4]byte
	for i := 0; i < eqRounds; i++ {
		binary.BigEndian.PutUint32(idxBuf[:], uint32(i))
		rh := sha256.New()
		rh.Write([]byte(zkChallengeDomain))
		rh.Write(root)
		rh.Write(idxBuf[:])
		e := new(big.Int).SetBytes(rh.Sum(nil))
		e.Mod(e, mod)
		if e.Sign() == 0 {
			e.SetInt64(1) // degenerate collision; soundness unaffected
		}
		out[i] = e
	}
	return out
}
