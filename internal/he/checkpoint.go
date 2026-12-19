package he

import (
	"errors"
	"math/big"
)

// PrivateState contains secret Paillier key material bound to its ProviderIdentity.
// It is only for encrypted local checkpoints, never public receipts, logs or transport envelopes.
type PrivateState struct {
	N, Lambda, Mu []byte
	Provider      ProviderIdentity `json:"provider,omitempty"`
}

func (p *Paillier) PrivateState() PrivateState {
	if !p.beginPrivateBorrow() {
		return PrivateState{}
	}
	defer p.endPrivateBorrow()
	if p.n == nil || p.lambda == nil || p.mu == nil {
		return PrivateState{}
	}
	return PrivateState{
		N:        p.n.Bytes(),
		Lambda:   p.lambda.Bytes(),
		Mu:       p.mu.Bytes(),
		Provider: p.providerIdentity,
	}
}

func RestorePrivate(s PrivateState) (*Paillier, error) {
	if !s.Provider.IsZero() && !s.Provider.Equal(mathBigRefIdentity) {
		return nil, ErrProviderMismatch
	}
	return restorePrivateWithProvider(s, mathBigRefIdentity, refSecretScratch)
}

func restorePrivateWithProvider(s PrivateState, id ProviderIdentity, scratch *scratchPool) (*Paillier, error) {
	bad := errors.New("he: invalid private checkpoint")
	if !isCanonicalPositive(s.N) || !isCanonicalPositive(s.Lambda) || !isCanonicalPositive(s.Mu) {
		return nil, bad
	}
	if len(s.Lambda) > len(s.N) || len(s.Mu) > len(s.N) {
		return nil, bad
	}
	pub, err := FromPublic(s.N)
	if err != nil {
		return nil, bad
	}
	n := pub.n
	one := big.NewInt(1)
	lambda := new(big.Int).SetBytes(s.Lambda)
	mu := new(big.Int).SetBytes(s.Mu)
	committed := false
	defer func() {
		if !committed {
			wipeDealerBigInt("paillier_restore_lambda", lambda)
			wipeDealerBigInt("paillier_restore_mu", mu)
		}
	}()

	if lambda.Cmp(one) <= 0 || lambda.Cmp(n) >= 0 || mu.Sign() <= 0 || mu.Cmp(n) >= 0 {
		return nil, bad
	}
	g := scratch.acquireBigInt()
	defer func() {
		wipeDealerBigInt("paillier_restore_gcd", g)
		scratch.releaseBigInt(g)
	}()
	if g.GCD(nil, nil, n, lambda).Cmp(one) != 0 {
		return nil, bad
	}
	// Verify Paillier decryption identity: L((1+N)^lambda mod N^2) * mu == 1 (mod N).
	x := scratch.acquireBigInt()
	defer func() {
		wipeDealerBigInt("paillier_restore_x", x)
		scratch.releaseBigInt(x)
	}()
	modExp(x, pub.g, lambda, pub.n2)
	xMinus1 := scratch.acquireBigInt()
	defer func() {
		wipeDealerBigInt("paillier_restore_xminus1", xMinus1)
		scratch.releaseBigInt(xMinus1)
	}()
	xMinus1.Sub(x, one)
	L := scratch.acquireBigInt()
	defer func() {
		wipeDealerBigInt("paillier_restore_L", L)
		scratch.releaseBigInt(L)
	}()
	rem := scratch.acquireBigInt()
	defer func() {
		wipeDealerBigInt("paillier_restore_rem", rem)
		scratch.releaseBigInt(rem)
	}()
	L.QuoRem(xMinus1, n, rem)
	if rem.Sign() != 0 {
		return nil, bad
	}
	check := scratch.acquireBigInt()
	defer func() {
		wipeDealerBigInt("paillier_restore_check", check)
		scratch.releaseBigInt(check)
	}()
	check.Mul(L, mu)
	check.Mod(check, n)
	if check.Cmp(one) != 0 {
		return nil, bad
	}
	// Verify Carmichael exponent property on coprime bases (N has no prime factors <= 65537).
	basePow := scratch.acquireBigInt()
	defer func() {
		wipeDealerBigInt("paillier_restore_basepow", basePow)
		scratch.releaseBigInt(basePow)
	}()
	for _, base := range []int64{2, 3, 5} {
		if modExp(basePow, big.NewInt(base), lambda, n).Cmp(one) != 0 {
			return nil, bad
		}
	}
	p := &Paillier{
		n:                n,
		n2:               pub.n2,
		g:                pub.g,
		gInv:             pub.gInv,
		nLen:             pub.nLen,
		n2Len:            pub.n2Len,
		lambda:           lambda,
		mu:               mu,
		providerIdentity: id,
		scratch:          scratch,
	}
	probe := big.NewInt(12345)
	ct, err := p.encryptWithScratch(probe, scratch)
	if err != nil {
		return nil, bad
	}
	got, err := p.decryptBorrowed(ct, scratch)
	if err != nil || got.Cmp(probe) != 0 {
		return nil, bad
	}
	committed = true
	return p, nil
}
