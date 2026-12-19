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
	"fmt"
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
	Index            int                 `json:"index"` // 1-based authority index in [1, Total]
	Public           *ThresholdPublicKey `json:"public"`
	share            *big.Int            // unexported secret share s_i = f(Index) mod (N*m)
	providerIdentity ProviderIdentity
	scratch          *scratchPool
	wiped            atomic.Bool
	wipeOnce         sync.Once
	mu               sync.RWMutex
}

// ProviderIdentity returns the immutable provider identity bound to s.
func (s *ThresholdKeyShare) ProviderIdentity() ProviderIdentity {
	if s == nil {
		return ProviderIdentity{}
	}
	return s.providerIdentity
}

// IsWiped reports whether s has been revoked and wiped.
func (s *ThresholdKeyShare) IsWiped() bool {
	return s == nil || s.wiped.Load()
}

func (s *ThresholdKeyShare) beginShareBorrow() bool {
	if s == nil || s.wiped.Load() {
		return false
	}
	s.mu.RLock()
	if s.wiped.Load() {
		s.mu.RUnlock()
		return false
	}
	return true
}

func (s *ThresholdKeyShare) endShareBorrow() {
	s.mu.RUnlock()
}

func (s *ThresholdKeyShare) privateScratch() *scratchPool {
	if s != nil && s.scratch != nil {
		return s.scratch
	}
	return refSecretScratch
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

var thresholdShareProofDomainBytes = []byte(ThresholdShareProofDomain)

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
	rBits       int
}

const maxValidatedThresholdPKCache = 128

var (
	validatedThresholdPKMu    sync.RWMutex
	validatedThresholdPKCache = make(map[[sha256.Size]byte]*parsedThresholdPublic, 32)
	validatedThresholdPKOrder [][sha256.Size]byte
)

func thresholdPublicFingerprint(pk *ThresholdPublicKey) [sha256.Size]byte {
	hs := acquireSha256Hasher()
	defer releaseSha256Hasher(hs)

	var meta [8]byte
	binary.BigEndian.PutUint32(meta[0:4], uint32(pk.Threshold))
	binary.BigEndian.PutUint32(meta[4:8], uint32(pk.Total))
	hs.h.Write(meta[:])
	hs.writeLenFramed(pk.N)
	hs.writeLenFramed(pk.V)
	binary.BigEndian.PutUint32(meta[0:4], uint32(len(pk.VerificationKeys)))
	binary.BigEndian.PutUint32(meta[4:8], uint32(len(pk.Commitments)))
	hs.h.Write(meta[:])
	for _, vk := range pk.VerificationKeys {
		hs.writeLenFramed(vk)
	}
	for _, c := range pk.Commitments {
		hs.writeLenFramed(c)
	}
	var out [sha256.Size]byte
	copy(out[:], hs.sumTo(hs.sumBuf[:0]))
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
		rBits:       2*n.BitLen() + delta.BitLen() + 256 + thresholdZKStatSecBits,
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

// Wipe revokes share operations, drains active borrows, and performs a
// best-effort zeroing of the authority's secret share in memory (subject to
// Go math/big GC allocation and copying semantics).
func (s *ThresholdKeyShare) Wipe() {
	if s == nil {
		return
	}
	s.wipeOnce.Do(func() {
		s.wiped.Store(true)
		s.mu.Lock()
		defer s.mu.Unlock()
		wipeDealerBigInt("threshold_share", s.share)
		s.share = nil
	})
}

// ExportShareBytes returns a copy of the canonical big-endian secret share bytes
// for encrypted local vault persistence. Never log or broadcast this value.
func (s *ThresholdKeyShare) ExportShareBytes() []byte {
	if !s.beginShareBorrow() {
		return nil
	}
	defer s.endShareBorrow()
	if s.share == nil || s.share.Sign() <= 0 {
		return nil
	}
	return s.share.Bytes()
}

// RestoreThresholdKeyShare reconstructs an authority's ThresholdKeyShare from
// persistent bytes and verifies it against pk's Feldman commitments before returning.
func RestoreThresholdKeyShare(pk *ThresholdPublicKey, index int, shareBytes []byte) (*ThresholdKeyShare, error) {
	return restoreThresholdKeyShareWithProvider(pk, index, shareBytes, mathBigRefIdentity, refSecretScratch)
}

func restoreThresholdKeyShareWithProvider(pk *ThresholdPublicKey, index int, shareBytes []byte, id ProviderIdentity, scratch *scratchPool) (*ThresholdKeyShare, error) {
	if pk == nil || !isCanonicalPositive(shareBytes) {
		return nil, ErrThresholdKeyShare
	}
	s := &ThresholdKeyShare{
		Index:            index,
		Public:           pk.Clone(),
		share:            new(big.Int).SetBytes(shareBytes),
		providerIdentity: id,
		scratch:          scratch,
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
	if pk == nil || share == nil {
		return ErrThresholdKeyShare
	}
	if !share.beginShareBorrow() {
		if share.IsWiped() {
			return fmt.Errorf("%w: %w", ErrThresholdKeyShare, ErrKeyWiped)
		}
		return ErrThresholdKeyShare
	}
	defer share.endShareBorrow()

	if share.share == nil || share.share.Sign() <= 0 {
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
	sp := share.privateScratch()
	exp := sp.acquireBigInt()
	defer func() {
		wipeDealerBigInt("threshold_verify_exp", exp)
		sp.releaseBigInt(exp)
	}()
	exp.Mul(parsed.delta, share.share)
	got := sp.acquireBigInt()
	defer sp.releaseBigInt(got)
	modExp(got, parsed.v, exp, parsed.n2)
	if got.Cmp(parsed.vKeys[share.Index-1]) != 0 {
		return ErrThresholdKeyShare
	}
	return nil
}

func maxThresholdZKResponseBits(nBits, deltaBits int) int {
	return 2*nBits + deltaBits + 256 + thresholdZKStatSecBits + 4
}

func thresholdShareChallenge(index int, nBytes, vBytes, viBytes, cBytes, ciBytes, aBytes, bBytes, contextDigest []byte) *big.Int {
	e := new(big.Int)
	thresholdShareChallengeInto(e, index, nBytes, vBytes, viBytes, cBytes, ciBytes, aBytes, bBytes, contextDigest)
	return e
}

func thresholdShareChallengeInto(e *big.Int, index int, nBytes, vBytes, viBytes, cBytes, ciBytes, aBytes, bBytes, contextDigest []byte) {
	thresholdShareChallengeIntoWithScratch(e, index, nBytes, vBytes, viBytes, cBytes, ciBytes, aBytes, bBytes, contextDigest, nil)
}

func thresholdShareChallengeIntoWithScratch(e *big.Int, index int, nBytes, vBytes, viBytes, cBytes, ciBytes, aBytes, bBytes, contextDigest []byte, sp *scratchPool) {
	hs := sp.acquireSha256Hasher()
	defer sp.releaseSha256Hasher(hs)

	hs.h.Write(thresholdShareProofDomainBytes)
	hs.writeUint32(uint32(index))
	hs.writeLenFramed(nBytes)
	hs.writeLenFramed(vBytes)
	hs.writeLenFramed(viBytes)
	hs.writeLenFramed(cBytes)
	hs.writeLenFramed(ciBytes)
	hs.writeLenFramed(aBytes)
	hs.writeLenFramed(bBytes)
	hs.writeLenFramed(contextDigest)
	e.SetBytes(hs.sumTo(hs.sumBuf[:0]))
	if e.Sign() == 0 {
		e.SetInt64(1)
	}
}

// randomPositivePow2IntoWithScratch samples a uniform integer in [1, 2^bits) into dst
// using the supplied scratch pool.
func randomPositivePow2IntoWithScratch(dst *big.Int, bits int, sp *scratchPool) error {
	byteLen := (bits + 7) / 8
	excess := uint(byteLen*8 - bits)
	buf := sp.acquireByteBuf(byteLen)
	defer sp.releaseByteBuf(buf)
	for {
		if _, err := rand.Read(buf.b[:byteLen]); err != nil {
			return err
		}
		if excess > 0 {
			buf.b[0] &= byte(0xff >> excess)
		}
		dst.SetBytes(buf.b[:byteLen])
		if dst.Sign() > 0 {
			return nil
		}
	}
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
	return s.partialDecryptWithScratch(ct, contextDigest, s.privateScratch())
}

func (s *ThresholdKeyShare) partialDecryptWithScratch(ct []byte, contextDigest []byte, sp *scratchPool) (*ThresholdPartialShare, error) {
	if s == nil {
		return nil, ErrThresholdKeyShare
	}
	if !s.beginShareBorrow() {
		if s.IsWiped() {
			return nil, fmt.Errorf("%w: %w", ErrThresholdKeyShare, ErrKeyWiped)
		}
		return nil, ErrThresholdKeyShare
	}
	defer s.endShareBorrow()

	parsed, err := s.validateShareBorrowed()
	if err != nil {
		return nil, err
	}
	if !isCanonicalPositive(ct) || len(ct) > parsed.n2Len {
		return nil, ErrDec
	}
	c := sp.acquireBigInt()
	defer sp.releaseBigInt(c)
	c.SetBytes(ct)
	if !unitN2(c, parsed.n, parsed.n2) {
		return nil, ErrDec
	}

	deltaS := sp.acquireBigInt()
	defer sp.releaseBigInt(deltaS)
	deltaS.Mul(parsed.delta, s.share)
	twoDeltaS := sp.acquireBigInt()
	defer sp.releaseBigInt(twoDeltaS)
	twoDeltaS.Lsh(deltaS, 1)

	// Run key-share consistency check and c_i/c^4 preparation concurrently on single calls.
	var (
		keyOK bool
		wg    sync.WaitGroup
	)
	ci := sp.acquireBigInt()
	defer sp.releaseBigInt(ci)
	wg.Add(2)
	go func() {
		defer wg.Done()
		check := sp.acquireBigInt()
		keyOK = modExp(check, parsed.v, deltaS, parsed.n2).Cmp(parsed.vKeys[s.Index-1]) == 0
		sp.releaseBigInt(check)
	}()
	go func() {
		defer wg.Done()
		modExp(ci, c, twoDeltaS, parsed.n2)
	}()
	r := sp.acquireBigInt()
	defer sp.releaseBigInt(r)
	if rErr := randomPositivePow2IntoWithScratch(r, parsed.rBits, sp); rErr != nil {
		wg.Wait()
		return nil, ErrDec
	}
	wg.Wait()
	if !keyOK {
		return nil, ErrThresholdKeyShare
	}

	c2 := sp.acquireBigInt()
	defer sp.releaseBigInt(c2)
	c2.Mul(c, c)
	c2.Mod(c2, parsed.n2)
	c4 := sp.acquireBigInt()
	defer sp.releaseBigInt(c4)
	c4.Mul(c2, c2)
	c4.Mod(c4, parsed.n2)

	a := sp.acquireBigInt()
	defer sp.releaseBigInt(a)
	b := sp.acquireBigInt()
	defer sp.releaseBigInt(b)
	wg.Add(2)
	go func() {
		defer wg.Done()
		modExp(a, c4, r, parsed.n2)
	}()
	go func() {
		defer wg.Done()
		modExp(b, parsed.v, r, parsed.n2)
	}()
	wg.Wait()

	e := sp.acquireBigInt()
	defer sp.releaseBigInt(e)
	z := sp.acquireBigInt()
	defer sp.releaseBigInt(z)
	return s.finalizePartialShareWith(ct, ci, a, b, r, deltaS, e, z, contextDigest, sp), nil
}

// PartialDecryptBatch verifies this authority's key share ONCE against s.Public
// and computes partial decryptions + Chaum-Pedersen ZK proofs for every slot in reqs.
func (s *ThresholdKeyShare) PartialDecryptBatch(reqs []ThresholdPartialRequest) ([]*ThresholdPartialShare, error) {
	return s.partialDecryptBatchWithScratch(reqs, s.privateScratch())
}

func (s *ThresholdKeyShare) validateShareBorrowed() (*parsedThresholdPublic, error) {
	if s.Public == nil || s.share == nil || s.share.Sign() <= 0 {
		return nil, ErrThresholdKeyShare
	}
	parsed, err := parseAndValidateThresholdPublic(s.Public)
	if err != nil {
		return nil, err
	}
	if s.Index < 1 || s.Index > s.Public.Total || s.share.Cmp(parsed.n2) >= 0 {
		return nil, ErrThresholdKeyShare
	}
	return parsed, nil
}

func (s *ThresholdKeyShare) partialDecryptBatchWithScratch(reqs []ThresholdPartialRequest, sp *scratchPool) ([]*ThresholdPartialShare, error) {
	if s == nil {
		return nil, ErrThresholdKeyShare
	}
	if !s.beginShareBorrow() {
		if s.IsWiped() {
			return nil, fmt.Errorf("%w: %w", ErrThresholdKeyShare, ErrKeyWiped)
		}
		return nil, ErrThresholdKeyShare
	}
	defer s.endShareBorrow()

	parsed, err := s.validateShareBorrowed()
	if err != nil {
		return nil, err
	}

	deltaS := sp.acquireBigInt()
	defer sp.releaseBigInt(deltaS)
	deltaS.Mul(parsed.delta, s.share)
	keyCheck := sp.acquireBigInt()
	keyOK := modExp(keyCheck, parsed.v, deltaS, parsed.n2).Cmp(parsed.vKeys[s.Index-1]) == 0
	sp.releaseBigInt(keyCheck)
	if !keyOK {
		return nil, ErrThresholdKeyShare
	}
	if len(reqs) == 0 {
		return nil, nil
	}

	cVals := make([]*big.Int, len(reqs))
	defer func() {
		for _, c := range cVals {
			sp.releaseBigInt(c)
		}
	}()
	for i, req := range reqs {
		if !isCanonicalPositive(req.Ciphertext) || len(req.Ciphertext) > parsed.n2Len {
			return nil, ErrDec
		}
		c := sp.acquireBigInt()
		c.SetBytes(req.Ciphertext)
		if !unitN2(c, parsed.n, parsed.n2) {
			sp.releaseBigInt(c)
			return nil, ErrDec
		}
		cVals[i] = c
	}

	twoDeltaS := sp.acquireBigInt()
	defer sp.releaseBigInt(twoDeltaS)
	twoDeltaS.Lsh(deltaS, 1)

	out := make([]*ThresholdPartialShare, len(reqs))
	if len(reqs) == 1 {
		c2 := sp.acquireBigInt()
		c4 := sp.acquireBigInt()
		ci := sp.acquireBigInt()
		a := sp.acquireBigInt()
		b := sp.acquireBigInt()
		r := sp.acquireBigInt()
		e := sp.acquireBigInt()
		z := sp.acquireBigInt()
		defer func() {
			sp.releaseBigInt(c2)
			sp.releaseBigInt(c4)
			sp.releaseBigInt(ci)
			sp.releaseBigInt(a)
			sp.releaseBigInt(b)
			sp.releaseBigInt(r)
			sp.releaseBigInt(e)
			sp.releaseBigInt(z)
		}()
		sh, err := s.partialDecryptVerifiedSlotWith(parsed, deltaS, twoDeltaS, cVals[0], reqs[0].Ciphertext, reqs[0].ContextDigest, true, sp, c2, c4, ci, a, b, r, e, z)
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
			c2 := sp.acquireBigInt()
			c4 := sp.acquireBigInt()
			ci := sp.acquireBigInt()
			a := sp.acquireBigInt()
			b := sp.acquireBigInt()
			r := sp.acquireBigInt()
			e := sp.acquireBigInt()
			z := sp.acquireBigInt()
			defer func() {
				sp.releaseBigInt(c2)
				sp.releaseBigInt(c4)
				sp.releaseBigInt(ci)
				sp.releaseBigInt(a)
				sp.releaseBigInt(b)
				sp.releaseBigInt(r)
				sp.releaseBigInt(e)
				sp.releaseBigInt(z)
			}()
			for {
				idx := int(next.Add(1) - 1)
				if idx >= len(reqs) {
					return
				}
				sh, err := s.partialDecryptVerifiedSlotWith(parsed, deltaS, twoDeltaS, cVals[idx], reqs[idx].Ciphertext, reqs[idx].ContextDigest, false, sp, c2, c4, ci, a, b, r, e, z)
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

func (s *ThresholdKeyShare) partialDecryptVerifiedSlotWith(parsed *parsedThresholdPublic, deltaS, twoDeltaS, c *big.Int, ct, contextDigest []byte, parallelExp bool, sp *scratchPool, c2, c4, ci, a, b, r, e, z *big.Int) (*ThresholdPartialShare, error) {
	if rErr := randomPositivePow2IntoWithScratch(r, parsed.rBits, sp); rErr != nil {
		return nil, ErrDec
	}

	c2.Mul(c, c)
	c2.Mod(c2, parsed.n2)
	c4.Mul(c2, c2)
	c4.Mod(c4, parsed.n2)

	if parallelExp {
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			modExp(ci, c, twoDeltaS, parsed.n2)
		}()
		go func() {
			defer wg.Done()
			modExp(a, c4, r, parsed.n2)
		}()
		go func() {
			defer wg.Done()
			modExp(b, parsed.v, r, parsed.n2)
		}()
		wg.Wait()
	} else {
		modExp(ci, c, twoDeltaS, parsed.n2)
		modExp(a, c4, r, parsed.n2)
		modExp(b, parsed.v, r, parsed.n2)
	}
	return s.finalizePartialShareWith(ct, ci, a, b, r, deltaS, e, z, contextDigest, sp), nil
}

func (s *ThresholdKeyShare) finalizePartialShareWith(ct []byte, ci, a, b, r, deltaS, e, z *big.Int, contextDigest []byte, sp *scratchPool) *ThresholdPartialShare {
	ciBytes := ci.Bytes()
	aBytes := a.Bytes()
	bBytes := b.Bytes()

	thresholdShareChallengeIntoWithScratch(
		e,
		s.Index,
		s.Public.N,
		s.Public.V,
		s.Public.VerificationKeys[s.Index-1],
		ct,
		ciBytes,
		aBytes,
		bBytes,
		contextDigest,
		sp,
	)

	// z = r + e * Delta * s_i over Z (unreduced).
	z.Mul(e, deltaS)
	z.Add(z, r)
	zBytes := z.Bytes()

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
	c := acquireBigInt()
	defer releaseBigInt(c)
	c.SetBytes(ct)
	if !unitN2(c, parsed.n, parsed.n2) {
		return ErrThresholdProof
	}
	c2 := acquireBigInt()
	defer releaseBigInt(c2)
	c2.Mul(c, c)
	c2.Mod(c2, parsed.n2)
	c4 := acquireBigInt()
	defer releaseBigInt(c4)
	c4.Mul(c2, c2)
	c4.Mod(c4, parsed.n2)
	return verifyPartialDecryptionWithPreparedC(pk, parsed, ct, c4, partial, contextDigest)
}

func verifyPartialDecryptionWithPreparedC(pk *ThresholdPublicKey, parsed *parsedThresholdPublic, ct []byte, c4 *big.Int, partial ThresholdPartialShare, contextDigest []byte) error {
	if partial.Index < 1 || partial.Index > pk.Total {
		return ErrThresholdProof
	}

	if !isCanonicalPositive(partial.PartialCiphertext) || len(partial.PartialCiphertext) > parsed.n2Len {
		return ErrThresholdProof
	}
	ci := acquireBigInt()
	defer releaseBigInt(ci)
	ci.SetBytes(partial.PartialCiphertext)
	if !unitN2(ci, parsed.n, parsed.n2) {
		return ErrThresholdProof
	}

	if !isCanonicalPositive(partial.Proof.A) || len(partial.Proof.A) > parsed.n2Len ||
		!isCanonicalPositive(partial.Proof.B) || len(partial.Proof.B) > parsed.n2Len ||
		!isCanonicalPositive(partial.Proof.Z) {
		return ErrThresholdProof
	}
	a := acquireBigInt()
	defer releaseBigInt(a)
	a.SetBytes(partial.Proof.A)
	b := acquireBigInt()
	defer releaseBigInt(b)
	b.SetBytes(partial.Proof.B)
	z := acquireBigInt()
	defer releaseBigInt(z)
	z.SetBytes(partial.Proof.Z)
	if !unitN2(a, parsed.n, parsed.n2) || !unitN2(b, parsed.n, parsed.n2) {
		return ErrThresholdProof
	}
	if z.Sign() <= 0 || z.BitLen() > maxThresholdZKResponseBits(parsed.n.BitLen(), parsed.delta.BitLen()) {
		return ErrThresholdProof
	}

	vi := parsed.vKeys[partial.Index-1]
	e := acquireBigInt()
	defer releaseBigInt(e)
	thresholdShareChallengeInto(
		e,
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
	ci2 := acquireBigInt()
	defer releaseBigInt(ci2)
	ci2.Mul(ci, ci)
	ci2.Mod(ci2, parsed.n2)

	lhs := acquireBigInt()
	defer releaseBigInt(lhs)
	rhs := acquireBigInt()
	defer releaseBigInt(rhs)
	buf1 := acquireByteBuf(parsed.n2Len)
	defer releaseByteBuf(buf1)
	buf2 := acquireByteBuf(parsed.n2Len)
	defer releaseByteBuf(buf2)

	lhs.Exp(c4, z, parsed.n2)
	rhs.Exp(ci2, e, parsed.n2)
	rhs.Mul(rhs, a)
	rhs.Mod(rhs, parsed.n2)
	lhs.FillBytes(buf1.b[:parsed.n2Len])
	rhs.FillBytes(buf2.b[:parsed.n2Len])
	if subtle.ConstantTimeCompare(buf1.b[:parsed.n2Len], buf2.b[:parsed.n2Len]) != 1 || lhs.Cmp(rhs) != 0 {
		return ErrThresholdProof
	}

	// Equation 2: v^z == b * v_i^e (mod N^2).
	lhs.Exp(parsed.v, z, parsed.n2)
	rhs.Exp(vi, e, parsed.n2)
	rhs.Mul(rhs, b)
	rhs.Mod(rhs, parsed.n2)
	lhs.FillBytes(buf1.b[:parsed.n2Len])
	rhs.FillBytes(buf2.b[:parsed.n2Len])
	if subtle.ConstantTimeCompare(buf1.b[:parsed.n2Len], buf2.b[:parsed.n2Len]) != 1 || lhs.Cmp(rhs) != 0 {
		return ErrThresholdProof
	}

	return nil
}

// lagrangeCoeff computes the exact integer scaled Lagrange coefficient:
//
//	lambda_{0,i}^S = Delta * prod_{j in S \ {i}} (-j) / (i - j)
func lagrangeCoeff(delta *big.Int, indices []int, target int) (*big.Int, error) {
	num := new(big.Int).Set(delta)
	den := acquireBigInt()
	defer releaseBigInt(den)
	den.SetInt64(1)
	factor := acquireBigInt()
	defer releaseBigInt(factor)
	for _, j := range indices {
		if j == target {
			continue
		}
		factor.SetInt64(int64(-j))
		num.Mul(num, factor)
		factor.SetInt64(int64(target - j))
		den.Mul(den, factor)
	}
	if den.Sign() == 0 {
		return nil, ErrThresholdDecrypt
	}
	rem := acquireBigInt()
	defer releaseBigInt(rem)
	q, _ := new(big.Int).QuoRem(num, den, rem)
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
	var seen uint64
	sortedAlready := true
	prevIdx := 0
	for _, p := range partials {
		if p.Index < 1 || p.Index > pk.Total {
			return nil, nil, ErrThresholdProof
		}
		bit := uint64(1) << (p.Index - 1)
		if seen&bit != 0 {
			return nil, nil, ErrDuplicateShareIndex
		}
		seen |= bit
		if p.Index <= prevIdx {
			sortedAlready = false
		}
		prevIdx = p.Index
	}
	if len(partials) < pk.Threshold {
		return nil, nil, ErrInsufficientShares
	}
	var subset []ThresholdPartialShare
	if sortedAlready {
		subset = partials[:pk.Threshold]
	} else {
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
		subset = sorted[:pk.Threshold]
	}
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
	comb := acquireBigInt()
	defer releaseBigInt(comb)
	comb.SetInt64(1)
	ci := acquireBigInt()
	defer releaseBigInt(ci)
	ci2 := acquireBigInt()
	defer releaseBigInt(ci2)
	term := acquireBigInt()
	defer releaseBigInt(term)
	inv := acquireBigInt()
	defer releaseBigInt(inv)
	absLambda := acquireBigInt()
	defer releaseBigInt(absLambda)

	for i, p := range subset {
		if !isCanonicalPositive(p.PartialCiphertext) || len(p.PartialCiphertext) > parsed.n2Len {
			return nil, ErrThresholdDecrypt
		}
		ci.SetBytes(p.PartialCiphertext)
		// Squaring c_i here eliminates any order-2 sign factor u (u^2 == 1 mod N^2)
		// and aligns with the Chaum-Pedersen proof over c_i^2 == c^(4*Delta*s_i).
		ci2.Mul(ci, ci)
		ci2.Mod(ci2, parsed.n2)

		lambda := lambdas[i]
		switch lambda.Sign() {
		case 1:
			term.Exp(ci2, lambda, parsed.n2)
		case -1:
			if inv.ModInverse(ci2, parsed.n2) == nil {
				return nil, ErrThresholdDecrypt
			}
			absLambda.Neg(lambda)
			term.Exp(inv, absLambda, parsed.n2)
		default:
			term.SetInt64(1)
		}
		comb.Mul(comb, term)
		comb.Mod(comb, parsed.n2)
	}

	if comb.Sign() <= 0 {
		return nil, ErrThresholdDecrypt
	}
	num := acquireBigInt()
	defer releaseBigInt(num)
	num.Sub(comb, bigOne)
	lVal := acquireBigInt()
	defer releaseBigInt(lVal)
	rem := acquireBigInt()
	defer releaseBigInt(rem)
	lVal.QuoRem(num, parsed.n, rem)
	if rem.Sign() != 0 {
		return nil, ErrThresholdDecrypt
	}

	thetaInv := parsed.thetaInv
	if thetaInv == nil {
		// theta = L((1+N)^(4*Delta^2*d) mod N^2) = 4*Delta^2 mod N.
		fourDelta2 := acquireBigInt()
		defer releaseBigInt(fourDelta2)
		fourDelta2.Mul(parsed.delta, parsed.delta)
		fourDelta2.Lsh(fourDelta2, 2)
		fourDelta2.Mod(fourDelta2, parsed.n)
		thetaInvTmp := acquireBigInt()
		defer releaseBigInt(thetaInvTmp)
		if thetaInvTmp.ModInverse(fourDelta2, parsed.n) == nil {
			return nil, ErrThresholdDecrypt
		}
		thetaInv = thetaInvTmp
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
	c := acquireBigInt()
	defer releaseBigInt(c)
	c.SetBytes(ct)
	if !unitN2(c, parsed.n, parsed.n2) {
		return nil, ErrThresholdDecrypt
	}

	subset, indices, err := validateCombineSubset(parsed, pk, partials)
	if err != nil {
		return nil, err
	}

	// Hoist c^2 and c^4 once across all partial share verifications for ct.
	c2 := acquireBigInt()
	defer releaseBigInt(c2)
	c2.Mul(c, c)
	c2.Mod(c2, parsed.n2)
	c4 := acquireBigInt()
	defer releaseBigInt(c4)
	c4.Mul(c2, c2)
	c4.Mod(c4, parsed.n2)

	// Verify EVERY supplied partial decryption offline before combining.
	for _, p := range partials {
		if err := verifyPartialDecryptionWithPreparedC(pk, parsed, ct, c4, p, contextDigest); err != nil {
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
		c4      *big.Int
	}
	prepared := make([]preparedSlot, len(reqs))
	defer func() {
		for _, sl := range prepared {
			releaseBigInt(sl.c4)
		}
	}()
	var baseIndices []int
	var baseLambdas []*big.Int

	c := acquireBigInt()
	defer releaseBigInt(c)
	c2 := acquireBigInt()
	defer releaseBigInt(c2)

	for i, req := range reqs {
		if !isCanonicalPositive(req.Ciphertext) || len(req.Ciphertext) > parsed.n2Len {
			return nil, ErrThresholdDecrypt
		}
		c.SetBytes(req.Ciphertext)
		if !unitN2(c, parsed.n, parsed.n2) {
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
		var c4 *big.Int
		if !alreadyVerified {
			c2.Mul(c, c)
			c2.Mod(c2, parsed.n2)
			c4 = acquireBigInt()
			c4.Mul(c2, c2)
			c4.Mod(c4, parsed.n2)
		}
		prepared[i] = preparedSlot{subset: subset, lambdas: lambdas, c4: c4}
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
					if err := verifyPartialDecryptionWithPreparedC(pk, parsed, req.Ciphertext, prepared[it.slotIdx].c4, it.partial, req.ContextDigest); err != nil {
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
