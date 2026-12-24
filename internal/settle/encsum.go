package settle

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"

	"github.com/WillBeebe/nexum/v3/internal/he"
	"github.com/WillBeebe/nexum/v3/internal/settle/internal/settlew5"
)

// EncryptedLedger holds local Paillier keys and encryption randomness. It
// encrypts positive lock amounts and aggregates ciphertexts. Its owner sees
// the plaintext inputs and can decrypt; this is not separate remote custody.
// Equality proofs bind the aggregate to a public committed amount.
type EncryptedLedger struct {
	p *he.Paillier
	// rs holds the encryption randomness of each sealed lock, in order.
	// The aggregate's randomness is the product (mod n): the prover side
	// of the equality proof. The private key is NOT used on the
	// accept/reject branch — see ProveEqual / VerifyEqual.
	rs []*big.Int
}

var (
	// ErrSumMismatch fires when the homomorphic sum does not equal the
	// committed Amount. The escrow does not settle "approximately".
	ErrSumMismatch = errors.New("settle: ciphertext sum != committed amount")
	// ErrNoLocks means Aggregate was called with nothing sealed.
	ErrNoLocks = errors.New("settle: no locks sealed")
	// ErrBadSum means the decrypted sum is not a positive amount.
	ErrBadSum = errors.New("settle: decrypted sum is not a positive amount")
	// ErrBadLock means a lock amount was not a positive integer.
	ErrBadLock = errors.New("settle: lock amount must be positive")
)

// NewEncryptedLedger mints a ledger with a `bits`-bit Paillier modulus
// (even, 3072..8192; values below he.MinPaillierBits fail closed).
func NewEncryptedLedger(bits int) (*EncryptedLedger, error) {
	p, err := he.NewPaillier(bits)
	if err != nil {
		return nil, fmt.Errorf("settle: %w", err)
	}
	return &EncryptedLedger{p: p}, nil
}

func mapSettleErr(dec settlew5.SettleDecision, ferr error, fallback error) error {
	if ferr != nil {
		return fallback
	}
	if dec.Ok {
		return nil
	}
	switch dec.ErrCode {
	case "ErrBadLock":
		return ErrBadLock
	case "ErrNoLocks":
		return ErrNoLocks
	case "ErrBadSum":
		return ErrBadSum
	case "ErrAdd":
		return he.ErrAdd
	case "ErrSumMismatch":
		return ErrSumMismatch
	default:
		return fallback
	}
}

// SealLock encrypts one agent's partial lock amount. The plaintext never
// enters the kernel's hands.
func (l *EncryptedLedger) SealLock(amount int64) ([]byte, error) {
	if dec, ferr := settlew5.TryValidateSealLockAmount(amount); ferr != nil || !dec.Ok {
		return nil, mapSettleErr(dec, ferr, ErrBadLock)
	}
	m := big.NewInt(amount)
	n := l.p.N()
	// Draw a unit r (the prover-side randomness); gcd(r,n)=1. With
	// 1536-bit p, q (3072-bit N) the non-unit probability is ~2^-1534 —
	// the loop is defense, not expectation.
	for attempt := 0; attempt < 8; attempt++ {
		r, err := rand.Int(rand.Reader, n)
		if err != nil || r.Sign() == 0 {
			continue
		}
		if new(big.Int).GCD(nil, nil, r, n).Cmp(big.NewInt(1)) != 0 {
			continue
		}
		ct, err := l.p.EncryptWithR(m, r)
		if err != nil {
			continue
		}
		l.rs = append(l.rs, r)
		return ct, nil
	}
	return nil, ErrBadLock
}

// Aggregate sums sealed locks homomorphically: ciphertext in, ciphertext
// out. Empty input fails closed.
func (l *EncryptedLedger) Aggregate(sealed [][]byte) ([]byte, error) {
	hasLedger := l != nil && l.p != nil
	firstValid := len(sealed) > 0 && hasLedger && l.p.ValidCiphertext(sealed[0])
	dec, ferr := settlew5.TryPlanAggregate(hasLedger, hasLedger, int64(len(sealed)), firstValid)
	if ferr != nil || !dec.Ok {
		err := mapSettleErr(dec, ferr, ErrNoLocks)
		if errors.Is(err, he.ErrAdd) {
			return nil, fmt.Errorf("settle: aggregate: %w", err)
		}
		return nil, err
	}
	if dec.Mode == 1 {
		return append([]byte(nil), sealed[0]...), nil
	}
	sum := sealed[0]
	var err error
	for _, c := range sealed[1:] {
		sum, err = l.p.Add(sum, c)
		if err != nil {
			return nil, fmt.Errorf("settle: aggregate: %w", err)
		}
	}
	return sum, nil
}

// Release decrypts the aggregate exactly once and holds it against the
// committed Amount. sum != committed, sum <= 0, or a tampered ciphertext
// all refuse to settle.
func (l *EncryptedLedger) Release(sealedSum []byte, committed int64) (int64, error) {
	total, err := l.p.Decrypt(sealedSum)
	if err != nil {
		return 0, fmt.Errorf("settle: release: %w", err)
	}
	var totalI64 int64
	if total.IsInt64() {
		totalI64 = total.Int64()
	}
	dec, ferr := settlew5.TryValidateRelease(int64(total.Sign()), total.IsInt64(), totalI64, committed)
	if ferr != nil || !dec.Ok {
		mapped := mapSettleErr(dec, ferr, ErrSumMismatch)
		if errors.Is(mapped, ErrSumMismatch) {
			return 0, fmt.Errorf("%w: got %s want %d", ErrSumMismatch, total.String(), committed)
		}
		return 0, mapped
	}
	return totalI64, nil
}

// ProveEqual builds a
// zero-knowledge transcript that the sealed aggregate encrypts the
// committed Amount, and verifies it with the PUBLIC key only — the
// accept/reject decision never calls Decrypt. The aggregate's
// randomness is the product of the per-lock randomness (mod n),
// because homomorphic addition multiplies blinding factors.
//
// The returned proof is wire-safe: it carries no plaintext and can be
// checked by any fleet node or auditor holding the public key.
func (l *EncryptedLedger) ProveEqual(sealedSum []byte, committed int64) ([]byte, error) {
	if dec, ferr := settlew5.TryValidateProveEqual(int64(len(l.rs))); ferr != nil || !dec.Ok {
		return nil, mapSettleErr(dec, ferr, ErrNoLocks)
	}
	r := big.NewInt(1)
	n := l.p.N()
	for _, ri := range l.rs {
		r.Mul(r, ri)
		r.Mod(r, n)
	}
	return l.p.ProveEqual(sealedSum, big.NewInt(committed), r)
}

// VerifyEqual checks a ProveEqual transcript with the public key only.
// Proof reuse is refused: a transcript binds one (ciphertext, message)
// pair via the Fiat-Shamir challenge, but each call re-verifies from
// scratch so a replayed proof for different values fails.
func (l *EncryptedLedger) VerifyEqual(sealedSum []byte, committed int64, proof []byte) (bool, error) {
	return l.p.VerifyEqual(sealedSum, big.NewInt(committed), proof)
}

// PublicModulus is the Paillier public key. It contains no secret factor.
func (l *EncryptedLedger) PublicModulus() []byte {
	if l == nil || l.p == nil {
		return nil
	}
	return l.p.N().Bytes()
}

const maxProofBytes = 65536

// VerifyPublic checks group membership, the homomorphic aggregate and the
// public equality proof. It does not require Paillier private factors or
// encryption randomness.
func VerifyPublic(public []byte, ciphertexts [][]byte, aggregate []byte, amount int64, proof []byte) error {
	var aggFirst uint8
	if len(aggregate) > 0 {
		aggFirst = aggregate[0]
	}
	if pre, ferr := settlew5.TryValidateVerifyPublicPre(amount, int64(len(ciphertexts)), int64(len(aggregate)), aggFirst, int64(len(proof))); ferr != nil || !pre.Ok {
		return mapSettleErr(pre, ferr, ErrSumMismatch)
	}
	p, err := he.FromPublic(public)
	if err != nil {
		return err
	}
	if !p.ValidCiphertext(aggregate) {
		return ErrSumMismatch
	}
	shapes := make([]settlew5.CiphertextShape, len(ciphertexts))
	for i, ct := range ciphertexts {
		var fb uint8
		if len(ct) > 0 {
			fb = ct[0]
		}
		shapes[i] = settlew5.CiphertextShape{
			Length:    int64(len(ct)),
			FirstByte: fb,
			ValidCt:   len(ct) > 0 && len(ct) <= 8192 && fb != 0 && p.ValidCiphertext(ct),
		}
	}
	if ctsDec, ferr := settlew5.TryValidateVerifyPublicCts(shapes); ferr != nil || !ctsDec.Ok {
		return mapSettleErr(ctsDec, ferr, ErrSumMismatch)
	}
	sum := append([]byte(nil), ciphertexts[0]...)
	for _, ct := range ciphertexts[1:] {
		sum, err = p.Add(sum, ct)
		if err != nil {
			return err
		}
	}
	ctEqual := subtle.ConstantTimeCompare(sum, aggregate) == 1
	ok, err := p.VerifyEqual(aggregate, big.NewInt(amount), proof)
	if err != nil {
		return err
	}
	if post, ferr := settlew5.TryValidateVerifyPublicPost(ctEqual, ok); ferr != nil || !post.Ok {
		return mapSettleErr(post, ferr, ErrSumMismatch)
	}
	return nil
}

// Clone isolates mutable encryption randomness for a staged lock.
// Paillier key material is immutable and shared; operations never modify it.
func (l *EncryptedLedger) Clone() *EncryptedLedger {
	next := &EncryptedLedger{p: l.p, rs: make([]*big.Int, len(l.rs))}
	for i, r := range l.rs {
		next.rs[i] = new(big.Int).Set(r)
	}
	return next
}
