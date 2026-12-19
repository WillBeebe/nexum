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
	"fmt"
	"hash"
	"io"
	"math"
	"math/big"
	"math/bits"
	"sync"
	"sync/atomic"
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

func modUint64(x *big.Int, d uint64) uint64 {
	words := x.Bits()
	if bits.UintSize == 64 {
		var rem uint64
		for i := len(words) - 1; i >= 0; i-- {
			_, rem = bits.Div64(rem, uint64(words[i]), d)
		}
		return rem
	}
	var mod, rem big.Int
	mod.SetUint64(d)
	rem.Rem(x, &mod)
	return rem.Uint64()
}

func hasSmallOddPrimeFactor(n *big.Int) bool {
	for _, prod := range smallPrimeProducts {
		if gcdUint64(modUint64(n, prod), prod) != 1 {
			return true
		}
	}
	return false
}

var (
	bigZero                = big.NewInt(0)
	bigOne                 = big.NewInt(1)
	bigTwo                 = big.NewInt(2)
	coprimeDomainBytes     = []byte(coprimeDomain)
	zkChallengeDomainBytes = []byte(zkChallengeDomain)
	poolPoisonOnRelease    atomic.Bool
)

// bigIntPool pools reusable math/big.Int scratch values with strict zero-wipe hygiene.
var bigIntPool = sync.Pool{
	New: func() any {
		return new(big.Int)
	},
}

func resetBigIntKeepCap(x *big.Int) {
	if x == nil {
		return
	}
	b := x.Bits()
	if cap(b) > 0 {
		clear(b[:cap(b)])
	}
	x.SetInt64(0)
}

func poisonBigIntForTest(x *big.Int) {
	if x == nil {
		return
	}
	x.SetUint64(0xdeadbeefcafebabe)
	b := x.Bits()
	for i := 0; i < cap(b); i++ {
		b[:cap(b)][i] = 0xdeadbeefcafebabe
	}
	x.Neg(x)
}

func acquireBigInt() *big.Int {
	x := bigIntPool.Get().(*big.Int)
	resetBigIntKeepCap(x)
	return x
}

func releaseBigInt(x *big.Int) {
	if x == nil {
		return
	}
	resetBigIntKeepCap(x)
	if poolPoisonOnRelease.Load() {
		poisonBigIntForTest(x)
	}
	bigIntPool.Put(x)
}

type byteBuf struct {
	b []byte
}

func (bb *byteBuf) ensure(n int) []byte {
	if cap(bb.b) < n {
		bb.b = make([]byte, n)
	} else {
		bb.b = bb.b[:n]
	}
	return bb.b
}

var byteBufPool = sync.Pool{
	New: func() any {
		return &byteBuf{}
	},
}

func acquireByteBuf(size int) *byteBuf {
	bb := byteBufPool.Get().(*byteBuf)
	if cap(bb.b) > 0 {
		clear(bb.b[:cap(bb.b)])
	}
	if size > 0 {
		bb.ensure(size)
	} else {
		bb.b = bb.b[:0]
	}
	return bb
}

func releaseByteBuf(bb *byteBuf) {
	if bb == nil {
		return
	}
	if cap(bb.b) > 0 {
		s := bb.b[:cap(bb.b)]
		clear(s)
		if poolPoisonOnRelease.Load() {
			for i := range s {
				s[i] = 0xa5
			}
		}
	}
	bb.b = bb.b[:0]
	byteBufPool.Put(bb)
}

// bigIntBytesInto encodes x > 0 into bb without heap allocation when bb has capacity.
func bigIntBytesInto(x *big.Int, bb *byteBuf) []byte {
	if x == nil || x.Sign() == 0 {
		bb.b = bb.b[:0]
		return nil
	}
	byteLen := (x.BitLen() + 7) / 8
	out := bb.ensure(byteLen)
	x.FillBytes(out)
	return out
}

type sha256Hasher struct {
	h       hash.Hash
	lenBuf  [8]byte
	idxBuf  [4]byte
	rootBuf [sha256.Size]byte
	sumBuf  [sha256.Size]byte
}

func sha256PoolNewHash() hash.Hash {
	return sha256.New()
}

var sha256Pool = sync.Pool{
	New: func() any {
		return &sha256Hasher{h: sha256.New()}
	},
}

func (hs *sha256Hasher) reset() {
	hs.h.Reset()
	clear(hs.lenBuf[:])
	clear(hs.idxBuf[:])
	clear(hs.rootBuf[:])
	clear(hs.sumBuf[:])
}

func (hs *sha256Hasher) poisonForTest() {
	hs.h.Write([]byte("poison"))
	for i := range hs.lenBuf {
		hs.lenBuf[i] = 0xa5
	}
	for i := range hs.idxBuf {
		hs.idxBuf[i] = 0xa5
	}
	for i := range hs.rootBuf {
		hs.rootBuf[i] = 0xa5
	}
	for i := range hs.sumBuf {
		hs.sumBuf[i] = 0xa5
	}
}

func acquireSha256Hasher() *sha256Hasher {
	hs := sha256Pool.Get().(*sha256Hasher)
	hs.reset()
	return hs
}

func releaseSha256Hasher(hs *sha256Hasher) {
	if hs == nil {
		return
	}
	hs.reset()
	if poolPoisonOnRelease.Load() {
		hs.poisonForTest()
	}
	sha256Pool.Put(hs)
}

func (hs *sha256Hasher) writeLenFramed(b []byte) {
	binary.BigEndian.PutUint64(hs.lenBuf[:], uint64(len(b)))
	hs.h.Write(hs.lenBuf[:])
	hs.h.Write(b)
}

func (hs *sha256Hasher) writeUint32(v uint32) {
	binary.BigEndian.PutUint32(hs.idxBuf[:], v)
	hs.h.Write(hs.idxBuf[:])
}

func (hs *sha256Hasher) sumTo(dst []byte) []byte {
	return hs.h.Sum(dst[:0])
}

func isCanonicalPositive(b []byte) bool {
	return len(b) > 0 && b[0] != 0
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

	ys := make([]*big.Int, coprimeChallengeCount)
	buf := acquireByteBuf(needBytes)
	defer releaseByteBuf(buf)
	hs := acquireSha256Hasher()
	defer releaseSha256Hasher(hs)
	g := acquireBigInt()
	defer releaseBigInt(g)

	var meta [12]byte
	for i := 0; i < coprimeChallengeCount; i++ {
		binary.BigEndian.PutUint32(meta[0:4], uint32(i))
		var found *big.Int
		for ctr := uint32(0); ctr < 1<<16; ctr++ {
			binary.BigEndian.PutUint32(meta[4:8], ctr)
			for off, blk := 0, uint32(0); off < needBytes; off, blk = off+sha256.Size, blk+1 {
				binary.BigEndian.PutUint32(meta[8:12], blk)
				hs.h.Reset()
				hs.h.Write(coprimeDomainBytes)
				hs.writeLenFramed(nBytes)
				hs.h.Write(meta[:])
				copy(buf.b[off:], hs.sumTo(hs.sumBuf[:0]))
			}
			if excess > 0 {
				buf.b[0] &= byte(0xff >> excess)
			}
			cand := new(big.Int).SetBytes(buf.b[:needBytes])
			if cand.Cmp(bigOne) > 0 && cand.Cmp(n) < 0 && g.GCD(nil, nil, cand, n).Cmp(bigOne) == 0 {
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

	providerIdentity ProviderIdentity
	scratch          *scratchPool
	exposed          atomic.Bool
	wiped            atomic.Bool
	wipeOnce         sync.Once
	privMu           sync.RWMutex
}

// ProviderIdentity returns the immutable provider identity bound to p, or zero for public-only keys.
func (p *Paillier) ProviderIdentity() ProviderIdentity {
	if p == nil {
		return ProviderIdentity{}
	}
	return p.providerIdentity
}

// MarkExposed records that p's public modulus has been published/exposed so it
// can never be returned to an unused key pool.
func (p *Paillier) MarkExposed() {
	if p != nil {
		p.exposed.Store(true)
	}
}

// IsExposed reports whether p has been marked exposed.
func (p *Paillier) IsExposed() bool {
	if p == nil {
		return false
	}
	return p.exposed.Load()
}

// IsWiped reports whether p's private key material has been revoked and wiped.
func (p *Paillier) IsWiped() bool {
	return p == nil || p.wiped.Load()
}

// Wipe revokes access, drains active private operations, and best-effort zeroes
// private factors (lambda, mu, gmrPrivDN, cached GMR roots).
func (p *Paillier) Wipe() {
	if p == nil {
		return
	}
	p.wipeOnce.Do(func() {
		p.wiped.Store(true)
		p.privMu.Lock()
		defer p.privMu.Unlock()
		wipeDealerBigInt("paillier_lambda", p.lambda)
		wipeDealerBigInt("paillier_mu", p.mu)
		wipeDealerBigInt("paillier_gmr_dn", p.gmrPrivDN)
		for _, root := range p.gmrPrivRoots {
			clear(root)
		}
		p.lambda = nil
		p.mu = nil
		p.gmrPrivDN = nil
		p.gmrPrivYs = nil
		p.gmrPrivRoots = nil
	})
}

func (p *Paillier) beginPrivateBorrow() bool {
	if p == nil || p.wiped.Load() {
		return false
	}
	p.privMu.RLock()
	if p.wiped.Load() {
		p.privMu.RUnlock()
		return false
	}
	return true
}

func (p *Paillier) endPrivateBorrow() {
	p.privMu.RUnlock()
}

func (p *Paillier) privateScratch() *scratchPool {
	if p != nil && p.scratch != nil {
		return p.scratch
	}
	return refSecretScratch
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
		sp := p.privateScratch()
		roots := make([][]byte, coprimeChallengeCount)
		var wg sync.WaitGroup
		wg.Add(coprimeChallengeCount)
		for i := 0; i < coprimeChallengeCount; i++ {
			go func(idx int) {
				defer wg.Done()
				tmp := sp.acquireBigInt()
				modExp(tmp, ys[idx], dN, p.n)
				roots[idx] = tmp.Bytes()
				wipeDealerBigInt("paillier_gmr_tmp", tmp)
				sp.releaseBigInt(tmp)
			}(i)
		}
		wg.Wait()
		for i := 0; i < coprimeChallengeCount; i++ {
			if !isCanonicalPositive(roots[i]) {
				wipeDealerBigInt("paillier_gmr_dn", dN)
				for _, rt := range roots {
					clear(rt)
				}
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
	pp := newParsedPaillierPublic(n, n.Bytes())
	return pp.toPaillier()
}

func (p *Paillier) modulusBytes(bb *byteBuf) []byte {
	if p.cachedPublic != nil && len(p.cachedPublic.nBytes) > 0 {
		return p.cachedPublic.nBytes
	}
	return bigIntBytesInto(p.n, bb)
}

// powG computes g^m mod n^2 in O(1) multiplication using (n + 1)^m == 1 + m*n (mod n^2).
func (p *Paillier) powG(m *big.Int) *big.Int {
	out := new(big.Int)
	p.powGInto(out, m)
	return out
}

func (p *Paillier) powGInto(out, m *big.Int) {
	if m.Sign() == 0 {
		out.SetInt64(1)
		return
	}
	out.Mul(m, p.n)
	out.Add(out, bigOne)
	out.Mod(out, p.n2)
}

// powGInv computes g^(-m) mod n^2 in O(1) multiplication using (1 + m*n)^(-1) == 1 - m*n (mod n^2).
func (p *Paillier) powGInv(m *big.Int) *big.Int {
	out := new(big.Int)
	p.powGInvInto(out, m)
	return out
}

func (p *Paillier) powGInvInto(out, m *big.Int) {
	if m.Sign() == 0 {
		out.SetInt64(1)
		return
	}
	out.Mul(m, p.n)
	out.Sub(p.n2, out)
	out.Add(out, bigOne)
	out.Mod(out, p.n2)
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
	return newPaillierWithProvider(bits, mathBigRefIdentity, refSecretScratch)
}

func newPaillierWithProvider(bits int, id ProviderIdentity, scratch *scratchPool) (*Paillier, error) {
	if bits < MinPaillierBits || bits > MaxPaillierBits || bits%2 != 0 {
		return nil, ErrKeyGen
	}
	for {
		pub, ok, err := generatePaillierAttempt(bits, id, scratch)
		if err != nil {
			return nil, err
		}
		if ok {
			return pub, nil
		}
	}
}

func generatePaillierAttempt(bits int, id ProviderIdentity, scratch *scratchPool) (*Paillier, bool, error) {
	pBits := bits / 2
	qBits := bits - pBits
	one := big.NewInt(1)
	// p, q distinct primes generated concurrently (big.Int.ProbablyPrime via rand.Prime)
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
	defer func() {
		wipeDealerBigInt("paillier_keygen_p", p)
		wipeDealerBigInt("paillier_keygen_q", q)
	}()
	if pErr != nil || qErr != nil {
		return nil, false, ErrKeyGen
	}
	if p.Cmp(q) == 0 {
		return nil, false, nil
	}
	n := new(big.Int).Mul(p, q)
	if n.BitLen() != bits {
		return nil, false, nil
	}
	pm1 := pMinus1(p)
	defer wipeDealerBigInt("paillier_keygen_pm1", pm1)
	qm1 := pMinus1(q)
	defer wipeDealerBigInt("paillier_keygen_qm1", qm1)

	lambda := lcm(pm1, qm1)
	committed := false
	defer func() {
		if !committed {
			wipeDealerBigInt("paillier_keygen_lambda", lambda)
		}
	}()
	if new(big.Int).GCD(nil, nil, n, lambda).Cmp(one) != 0 {
		return nil, false, nil
	}
	pub := newPaillierPublic(n)
	// mu = (L(g^lambda mod n^2))^-1 mod n
	x := pub.powG(lambda)
	defer wipeDealerBigInt("paillier_keygen_x", x)
	xMinus1 := new(big.Int).Sub(x, one)
	defer wipeDealerBigInt("paillier_keygen_xminus1", xMinus1)
	L := new(big.Int).Div(xMinus1, n)
	defer wipeDealerBigInt("paillier_keygen_L", L)
	mu := new(big.Int).ModInverse(L, n)
	if mu == nil {
		return nil, false, nil // rare; retry with fresh primes
	}
	pub.lambda = lambda
	pub.mu = mu
	pub.providerIdentity = id
	pub.scratch = scratch
	committed = true
	return pub, true, nil
}

func pMinus1(x *big.Int) *big.Int { return new(big.Int).Sub(x, big.NewInt(1)) }

func lcm(a, b *big.Int) *big.Int {
	g := new(big.Int).GCD(nil, nil, a, b)
	defer wipeDealerBigInt("paillier_keygen_lcm_gcd", g)
	prod := new(big.Int).Mul(a, b)
	defer wipeDealerBigInt("paillier_keygen_lcm_prod", prod)
	return new(big.Int).Div(prod, g)
}

// unit checks membership in the multiplicative group, not just its range.
// The equality proof relies on cancellation in this group. Nonunits can make
// both sides of its equation zero without proving anything about a message.
func unit(value, modulus *big.Int) bool {
	if value == nil || modulus == nil || value.Sign() <= 0 || value.Cmp(modulus) >= 0 {
		return false
	}
	g := acquireBigInt()
	ok := g.GCD(nil, nil, value, modulus).Cmp(bigOne) == 0
	releaseBigInt(g)
	return ok
}

// unitN2 checks membership in Z_{n^2}* using the exact equivalence:
// gcd(x, n^2) == 1 iff gcd(x mod n, n) == 1 (n and n^2 share the same prime factors).
// Reducing modulo n halves the GCD operand width from 2*k bits to k bits.
func unitN2(value, n, n2 *big.Int) bool {
	if value == nil || n == nil || n2 == nil || n.Sign() <= 0 || value.Sign() <= 0 || value.Cmp(n2) >= 0 {
		return false
	}
	rem := acquireBigInt()
	rem.Rem(value, n)
	if rem.Sign() == 0 {
		releaseBigInt(rem)
		return false
	}
	g := acquireBigInt()
	ok := g.GCD(nil, nil, rem, n).Cmp(bigOne) == 0
	releaseBigInt(g)
	releaseBigInt(rem)
	return ok
}

func randomUnitInto(dst, modulus *big.Int) error {
	return randomUnitIntoWithScratch(dst, modulus, nil)
}

func randomUnitIntoWithScratch(dst, modulus *big.Int, sp *scratchPool) error {
	if dst == nil || modulus == nil || modulus.Cmp(bigOne) <= 0 {
		return ErrEnc
	}
	bitLen := modulus.BitLen()
	byteLen := (bitLen + 7) / 8
	excess := uint(byteLen*8 - bitLen)
	buf := sp.acquireByteBuf(byteLen)
	defer sp.releaseByteBuf(buf)
	for {
		if _, err := io.ReadFull(rand.Reader, buf.b[:byteLen]); err != nil {
			return err
		}
		if excess > 0 {
			buf.b[0] &= byte(0xff >> excess)
		}
		dst.SetBytes(buf.b[:byteLen])
		if unit(dst, modulus) {
			return nil
		}
	}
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
	return p.encryptWithScratch(m, nil)
}

func (p *Paillier) encryptWithScratch(m *big.Int, sp *scratchPool) ([]byte, error) {
	if p == nil || p.n == nil || p.n2 == nil || p.g == nil {
		return nil, ErrEnc
	}
	if m == nil || m.Sign() < 0 || m.Cmp(p.n) >= 0 {
		return nil, ErrEnc
	}
	r := sp.acquireBigInt()
	defer sp.releaseBigInt(r)
	if err := randomUnitIntoWithScratch(r, p.n, sp); err != nil {
		return nil, ErrEnc
	}
	// c = g^m * r^n mod n^2 = (1 + m*n) * r^n mod n^2
	gm := sp.acquireBigInt()
	defer sp.releaseBigInt(gm)
	p.powGInto(gm, m)
	rn := sp.acquireBigInt()
	defer sp.releaseBigInt(rn)
	modExp(rn, r, p.n, p.n2)
	c := sp.acquireBigInt()
	defer sp.releaseBigInt(c)
	c.Mul(gm, rn)
	c.Mod(c, p.n2)
	return c.Bytes(), nil
}

// ValidCiphertext reports whether c is a canonically encoded unit in Z_{n^2}*.
func (p *Paillier) ValidCiphertext(c []byte) bool {
	if p == nil || p.n == nil || p.n2 == nil || !isCanonicalPositive(c) {
		return false
	}
	_, n2Len := p.modulusByteLens()
	if len(c) > n2Len {
		return false
	}
	ct := acquireBigInt()
	defer releaseBigInt(ct)
	ct.SetBytes(c)
	return unitN2(ct, p.n, p.n2)
}

// Add homomorphically adds two ciphertexts: E(a)*E(b) mod n^2.
func (p *Paillier) Add(a, b []byte) ([]byte, error) {
	if p == nil || p.n == nil || p.n2 == nil || !isCanonicalPositive(a) || !isCanonicalPositive(b) {
		return nil, ErrAdd
	}
	_, n2Len := p.modulusByteLens()
	if len(a) > n2Len || len(b) > n2Len {
		return nil, ErrAdd
	}
	ca := acquireBigInt()
	defer releaseBigInt(ca)
	ca.SetBytes(a)
	cb := acquireBigInt()
	defer releaseBigInt(cb)
	cb.SetBytes(b)
	if !unitN2(ca, p.n, p.n2) || !unitN2(cb, p.n, p.n2) {
		return nil, ErrAdd
	}
	out := acquireBigInt()
	defer releaseBigInt(out)
	out.Mul(ca, cb)
	out.Mod(out, p.n2)
	return out.Bytes(), nil
}

// Decrypt a ciphertext back to plaintext.
func (p *Paillier) Decrypt(c []byte) (*big.Int, error) {
	return p.decryptWithScratch(c, p.privateScratch())
}

func (p *Paillier) decryptWithScratch(c []byte, sp *scratchPool) (*big.Int, error) {
	if p == nil {
		return nil, ErrDec
	}
	if !p.beginPrivateBorrow() {
		if p.IsWiped() {
			return nil, fmt.Errorf("%w: %w", ErrDec, ErrKeyWiped)
		}
		return nil, ErrDec
	}
	defer p.endPrivateBorrow()
	return p.decryptBorrowed(c, sp)
}

func (p *Paillier) decryptBorrowed(c []byte, sp *scratchPool) (*big.Int, error) {
	if p == nil || p.n == nil || p.n2 == nil || p.lambda == nil || p.mu == nil || !isCanonicalPositive(c) {
		return nil, ErrDec
	}
	_, n2Len := p.modulusByteLens()
	if len(c) > n2Len {
		return nil, ErrDec
	}
	ct := sp.acquireBigInt()
	defer sp.releaseBigInt(ct)
	ct.SetBytes(c)
	if !unitN2(ct, p.n, p.n2) {
		return nil, ErrDec
	}
	x := sp.acquireBigInt()
	defer sp.releaseBigInt(x)
	modExp(x, ct, p.lambda, p.n2)
	x.Sub(x, bigOne)
	x.Div(x, p.n)
	m := new(big.Int).Mul(x, p.mu)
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
	return p.encryptWithRScratch(m, r, nil)
}

func (p *Paillier) encryptWithRScratch(m, r *big.Int, sp *scratchPool) ([]byte, error) {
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
	gm := sp.acquireBigInt()
	defer sp.releaseBigInt(gm)
	p.powGInto(gm, m)
	rn := sp.acquireBigInt()
	defer sp.releaseBigInt(rn)
	modExp(rn, r, p.n, p.n2)
	c := sp.acquireBigInt()
	defer sp.releaseBigInt(c)
	c.Mul(gm, rn)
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
	return p.proveEqualWithScratch(ct, m, r, p.privateScratch())
}

func (p *Paillier) proveEqualWithScratch(ct []byte, m *big.Int, r *big.Int, sp *scratchPool) ([]byte, error) {
	if p == nil {
		return nil, ErrEnc
	}
	if !p.beginPrivateBorrow() {
		if p.IsWiped() {
			return nil, fmt.Errorf("%w: %w", ErrEnc, ErrKeyWiped)
		}
		return nil, ErrEnc
	}
	defer p.endPrivateBorrow()
	return p.proveEqualBorrowed(ct, m, r, sp)
}

func (p *Paillier) proveEqualBorrowed(ct []byte, m *big.Int, r *big.Int, sp *scratchPool) ([]byte, error) {
	if p == nil || p.n == nil || p.n2 == nil || p.g == nil || p.lambda == nil || p.n.Sign() <= 0 {
		return nil, ErrEnc
	}
	nLen, n2Len := p.modulusByteLens()
	if !isCanonicalPositive(ct) || len(ct) > n2Len {
		return nil, ErrEnc
	}
	c := sp.acquireBigInt()
	defer sp.releaseBigInt(c)
	c.SetBytes(ct)
	if !unitN2(c, p.n, p.n2) {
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
	var ss [eqRounds]*big.Int
	defer func() {
		for _, s := range ss {
			sp.releaseBigInt(s)
		}
	}()
	for i := 0; i < eqRounds; i++ {
		s := sp.acquireBigInt()
		if err := randomUnitIntoWithScratch(s, p.n, sp); err != nil {
			sp.releaseBigInt(s)
			return nil, ErrEnc
		}
		ss[i] = s
	}

	var aBufs [eqRounds]*byteBuf
	defer func() {
		for _, bb := range aBufs {
			sp.releaseByteBuf(bb)
		}
	}()
	var asArr [eqRounds][]byte
	as := asArr[:]
	var wg sync.WaitGroup
	wg.Add(eqRounds)
	for i := 0; i < eqRounds; i++ {
		go func(idx int) {
			defer wg.Done()
			a := sp.acquireBigInt()
			modExp(a, ss[idx], p.n, p.n2)
			bb := sp.acquireByteBuf(n2Len)
			aBufs[idx] = bb
			as[idx] = bigIntBytesInto(a, bb)
			sp.releaseBigInt(a)
		}(i)
	}
	wg.Wait()

	for i := 0; i < eqRounds; i++ {
		if !isCanonicalPositive(as[i]) {
			return nil, ErrEnc
		}
	}

	mBuf := sp.acquireByteBuf((m.BitLen() + 7) / 8)
	defer sp.releaseByteBuf(mBuf)
	nBuf := sp.acquireByteBuf(nLen)
	defer sp.releaseByteBuf(nBuf)
	var es [eqRounds]*big.Int
	for i := 0; i < eqRounds; i++ {
		es[i] = sp.acquireBigInt()
	}
	defer func() {
		for _, e := range es {
			sp.releaseBigInt(e)
		}
	}()
	eqChallengesIntoWithScratch(es[:], ct, bigIntBytesInto(m, mBuf), as, p.modulusBytes(nBuf), p.n, sp)

	var zBufs [eqRounds]*byteBuf
	defer func() {
		for _, bb := range zBufs {
			sp.releaseByteBuf(bb)
		}
	}()
	var zsArr [eqRounds][]byte
	zs := zsArr[:]
	z := sp.acquireBigInt()
	defer sp.releaseBigInt(z)
	for i := 0; i < eqRounds; i++ {
		// z_i = s_i * r^(e_i) mod n. Since r and s_i are validated units mod n,
		// z_i is guaranteed in Z_n*; only bounds check is needed.
		modExp(z, r, es[i], p.n)
		z.Mul(z, ss[i])
		z.Mod(z, p.n)
		if z.Sign() <= 0 || z.Cmp(p.n) >= 0 {
			return nil, ErrEnc
		}
		bb := sp.acquireByteBuf(nLen)
		zBufs[i] = bb
		zb := bigIntBytesInto(z, bb)
		if !isCanonicalPositive(zb) {
			return nil, ErrEnc
		}
		zs[i] = zb
	}
	out, err := json.Marshal(zkProof{As: as, Zs: zs, R: cachedRoots})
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
	c := acquireBigInt()
	defer releaseBigInt(c)
	c.SetBytes(ct)
	if !unitN2(c, p.n, p.n2) {
		return false, nil
	}
	if m == nil || m.Sign() < 0 || m.Cmp(p.n) >= 0 {
		return false, nil
	}
	var as, zs [eqRounds]*big.Int
	defer func() {
		for _, a := range as {
			releaseBigInt(a)
		}
		for _, z := range zs {
			releaseBigInt(z)
		}
	}()
	for i := 0; i < eqRounds; i++ {
		if !isCanonicalPositive(pf.As[i]) || len(pf.As[i]) > n2Len ||
			!isCanonicalPositive(pf.Zs[i]) || len(pf.Zs[i]) > nLen {
			return false, nil
		}
		a := acquireBigInt()
		a.SetBytes(pf.As[i])
		z := acquireBigInt()
		z.SetBytes(pf.Zs[i])
		if !unitN2(a, p.n, p.n2) || !unit(z, p.n) {
			releaseBigInt(a)
			releaseBigInt(z)
			return false, nil
		}
		as[i] = a
		zs[i] = z
	}
	ys, err := p.getPublicCoprimeChallenges()
	if err != nil {
		return false, nil
	}
	var xis [coprimeChallengeCount]*big.Int
	defer func() {
		for _, xi := range xis {
			releaseBigInt(xi)
		}
	}()
	g := acquireBigInt()
	defer releaseBigInt(g)
	for i := 0; i < coprimeChallengeCount; i++ {
		if !isCanonicalPositive(pf.R[i]) || len(pf.R[i]) > nLen {
			return false, nil
		}
		xi := acquireBigInt()
		xi.SetBytes(pf.R[i])
		if xi.Cmp(bigOne) <= 0 || xi.Cmp(p.n) >= 0 || g.GCD(nil, nil, xi, p.n).Cmp(bigOne) != 0 {
			releaseBigInt(xi)
			return false, nil
		}
		xis[i] = xi
	}

	mBuf := acquireByteBuf((m.BitLen() + 7) / 8)
	defer releaseByteBuf(mBuf)
	nBuf := acquireByteBuf(nLen)
	defer releaseByteBuf(nBuf)
	var es [eqRounds]*big.Int
	for i := 0; i < eqRounds; i++ {
		es[i] = acquireBigInt()
	}
	defer func() {
		for _, e := range es {
			releaseBigInt(e)
		}
	}()
	eqChallengesInto(es[:], ct, bigIntBytesInto(m, mBuf), pf.As, p.modulusBytes(nBuf), p.n)

	// (ct * g^-m) mod n^2  — ct/g^m is r^n iff ct encrypts m
	gminv := acquireBigInt()
	defer releaseBigInt(gminv)
	p.powGInvInto(gminv, m)
	rn := acquireBigInt()
	defer releaseBigInt(rn)
	rn.Mul(c, gminv)
	rn.Mod(rn, p.n2)

	checkRoundWith := func(idx int, lhs, rhs *big.Int) bool {
		lhs.Exp(zs[idx], p.n, p.n2)
		rhs.Exp(rn, es[idx], p.n2)
		rhs.Mul(rhs, as[idx])
		rhs.Mod(rhs, p.n2)
		return lhs.Cmp(rhs) == 0
	}

	if !parallel {
		xiPow := acquireBigInt()
		defer releaseBigInt(xiPow)
		for i := 0; i < coprimeChallengeCount; i++ {
			if xiPow.Exp(xis[i], p.n, p.n).Cmp(ys[i]) != 0 {
				return false, nil
			}
		}
		lhs := acquireBigInt()
		rhs := acquireBigInt()
		defer releaseBigInt(lhs)
		defer releaseBigInt(rhs)
		for i := 0; i < eqRounds; i++ {
			if !checkRoundWith(i, lhs, rhs) {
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
			xiPow := acquireBigInt()
			if xiPow.Exp(xis[idx], p.n, p.n).Cmp(ys[idx]) == 0 {
				gmrOK[idx] = true
			}
			releaseBigInt(xiPow)
		}(i)
	}
	for i := 0; i < eqRounds; i++ {
		go func(idx int) {
			defer wg.Done()
			lhs := acquireBigInt()
			rhs := acquireBigInt()
			if checkRoundWith(idx, lhs, rhs) {
				roundOK[idx] = true
			}
			releaseBigInt(lhs)
			releaseBigInt(rhs)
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
	var nBufVal byteBuf
	var out [eqRounds]*big.Int
	for i := 0; i < eqRounds; i++ {
		out[i] = new(big.Int)
	}
	eqChallengesInto(out[:], ct, m, commits, bigIntBytesInto(mod, &nBufVal), mod)
	return out
}

func eqChallengesInto(out []*big.Int, ct, m []byte, commits [][]byte, modBytes []byte, mod *big.Int) {
	eqChallengesIntoWithScratch(out, ct, m, commits, modBytes, mod, nil)
}

func eqChallengesIntoWithScratch(out []*big.Int, ct, m []byte, commits [][]byte, modBytes []byte, mod *big.Int, sp *scratchPool) {
	hs := sp.acquireSha256Hasher()
	defer sp.releaseSha256Hasher(hs)

	hs.h.Write(zkChallengeDomainBytes)
	hs.writeLenFramed(modBytes)
	hs.writeLenFramed(ct)
	hs.writeLenFramed(m)
	for i := 0; i < eqRounds; i++ {
		hs.writeLenFramed(commits[i])
	}
	hs.sumTo(hs.rootBuf[:0])

	for i := 0; i < eqRounds; i++ {
		hs.h.Reset()
		hs.h.Write(zkChallengeDomainBytes)
		hs.h.Write(hs.rootBuf[:])
		hs.writeUint32(uint32(i))
		e := out[i]
		e.SetBytes(hs.sumTo(hs.sumBuf[:0]))
		e.Mod(e, mod)
		if e.Sign() == 0 {
			e.SetInt64(1) // degenerate collision; soundness unaffected
		}
	}
}
