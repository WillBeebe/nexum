package he

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"math/big"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// ProviderProfile identifies the security posture of an HE backend.
type ProviderProfile string

const (
	// ProfileReferenceUnreviewed marks the non-constant-time Go math/big
	// reference backend used for compiler, V3 cutover, off/shadow, and isolated tests.
	ProfileReferenceUnreviewed ProviderProfile = "reference_unreviewed"
	// ProfileHardenedCTReviewed marks an independently reviewed constant-time
	// backend eligible for enforced live custody admission.
	ProfileHardenedCTReviewed ProviderProfile = "hardened_ct_reviewed"

	// ProviderIDReferenceMathBig is the built-in Go math/big reference provider ID.
	ProviderIDReferenceMathBig = "nexum/he/mathbig-ref"
	// ProviderRevisionReferenceMathBig is the immutable revision of the built-in reference provider.
	ProviderRevisionReferenceMathBig = "mathbig-ref-v1"
)

// SecretOp identifies an individual secret-bearing homomorphic operation.
type SecretOp uint32

const (
	OpPaillierKeyGen          SecretOp = 1 << iota // GeneratePaillier, RestorePaillierPrivate
	OpPaillierEncrypt                              // Encrypt, EncryptWithR, MulUnits, EncryptAndProveBallot
	OpPaillierProveBit                             // ProveBit, EncryptAndProveBallot
	OpPaillierDecrypt                              // Decrypt
	OpPaillierDecryptAndProve                      // DecryptAndProve (includes GMR mod even lambda)
	OpPaillierProveEqual                           // ProveEqual
	OpThresholdKeyGen                              // GenerateThresholdKey, RestoreThresholdKeyShare
	OpThresholdShareVerify                         // VerifyKeyShare
	OpThresholdPartialDecrypt                      // PartialDecryptBatch

	OpAllSecret = OpPaillierKeyGen | OpPaillierEncrypt | OpPaillierProveBit |
		OpPaillierDecrypt | OpPaillierDecryptAndProve | OpPaillierProveEqual |
		OpThresholdKeyGen | OpThresholdShareVerify | OpThresholdPartialDecrypt
)

var (
	ErrProviderNotRegistered       = errors.New("he: provider not registered")
	ErrProviderAlreadyRegistered   = errors.New("he: provider already registered")
	ErrProviderNotReviewed         = errors.New("he: provider lacks independent constant-time review")
	ErrProviderRevisionMismatch    = errors.New("he: provider review revision mismatch")
	ErrProviderPlatformUnsupported = errors.New("he: provider platform unsupported by review")
	ErrProviderWidthUnsupported    = errors.New("he: provider modulus or operand width unsupported")
	ErrProviderOpUncovered         = errors.New("he: provider operation not covered")
	ErrProviderMismatch            = errors.New("he: provider identity mismatch")
	ErrKeyWiped                    = errors.New("he: secret key wiped")
	ErrKeyExposed                  = errors.New("he: secret key exposed")
)

// ProviderIdentity uniquely and immutably identifies an HE backend implementation.
type ProviderIdentity struct {
	ID       string          `json:"id"`
	Revision string          `json:"revision"`
	Profile  ProviderProfile `json:"profile"`
}

// IsZero reports whether all identity fields are empty.
func (id ProviderIdentity) IsZero() bool {
	return id.ID == "" && id.Revision == "" && id.Profile == ""
}

// Valid reports whether id has a non-empty ID, non-empty Revision, and known Profile.
func (id ProviderIdentity) Valid() bool {
	return id.ID != "" && id.Revision != "" &&
		(id.Profile == ProfileReferenceUnreviewed || id.Profile == ProfileHardenedCTReviewed)
}

// Equal reports whether id and other represent the exact same provider identity.
func (id ProviderIdentity) Equal(other ProviderIdentity) bool {
	return id == other
}

// PlatformTarget identifies an OS/architecture pair covered by a provider review.
type PlatformTarget struct {
	GOOS   string `json:"goos"`
	GOARCH string `json:"goarch"`
}

// CurrentPlatformTarget returns the active runtime GOOS/GOARCH target.
func CurrentPlatformTarget() PlatformTarget {
	return PlatformTarget{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
}

// ReviewAttestation binds an independent constant-time security review to a
// specific provider identity, artifact digest, covered operations, parameter bounds,
// and target platforms.
type ReviewAttestation struct {
	Identity            ProviderIdentity `json:"identity"`
	ArtifactSHA256      string           `json:"artifact_sha256"`
	Reviewer            string           `json:"reviewer"`
	ReviewedAt          string           `json:"reviewed_at"` // RFC3339 UTC
	ReportRef           string           `json:"report_ref"`
	CoveredOps          SecretOp         `json:"covered_ops"`
	MinModulusBits      int              `json:"min_modulus_bits"`
	MaxModulusBits      int              `json:"max_modulus_bits"`
	MaxThresholdParties int              `json:"max_threshold_parties"`
	MaxOperandBits      int              `json:"max_operand_bits"`
	Platforms           []PlatformTarget `json:"platforms"`
}

// Clone returns a deep copy of r so callers cannot mutate the provider's attestation.
func (r *ReviewAttestation) Clone() *ReviewAttestation {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Platforms = slices.Clone(r.Platforms)
	return &cp
}

// Capabilities describes the supported operations, bounds, and optional review
// evidence for an HE provider.
type Capabilities struct {
	Identity            ProviderIdentity   `json:"identity"`
	SupportedOps        SecretOp           `json:"supported_ops"`
	MinModulusBits      int                `json:"min_modulus_bits"`
	MaxModulusBits      int                `json:"max_modulus_bits"`
	MaxThresholdParties int                `json:"max_threshold_parties"`
	MaxOperandBits      int                `json:"max_operand_bits"`
	Review              *ReviewAttestation `json:"review,omitempty"`
}

// Clone returns a deep copy of c including any attached ReviewAttestation.
func (c Capabilities) Clone() Capabilities {
	cp := c
	cp.Review = c.Review.Clone()
	return cp
}

// ReadinessRequest specifies the secret operations, cryptographic parameters,
// target platform, and enforcement policy checked by CheckEnforcementReady.
type ReadinessRequest struct {
	RequiredOps SecretOp       `json:"required_ops"`
	ModulusBits int            `json:"modulus_bits"`
	Threshold   int            `json:"threshold"`
	Total       int            `json:"total"`
	Platform    PlatformTarget `json:"platform"`
	Enforce     bool           `json:"enforce"`
}

// BallotOptionEncryptSpec describes one option's bit encryption request.
// ApproveBit and DissentBit must be in {0,1} with ApproveBit+DissentBit <= 1.
type BallotOptionEncryptSpec struct {
	ApproveBit      int    `json:"approve_bit"`
	DissentBit      int    `json:"dissent_bit"`
	ApproveDomain   []byte `json:"approve_domain"`
	DissentDomain   []byte `json:"dissent_domain"`
	ExclusiveDomain []byte `json:"exclusive_domain"`
}

// BallotEncryptRequest requests provider-scoped encryption and CDS94 proving of
// a complete sealed ballot without returning blinding randomness to callers.
type BallotEncryptRequest struct {
	Options            []BallotOptionEncryptSpec `json:"options"`
	SingleChoice       bool                      `json:"single_choice"`
	SingleChoiceDomain []byte                    `json:"single_choice_domain,omitempty"`
}

// BallotOptionEncryptResult holds the ciphertexts and CDS94 bit proofs for one option.
type BallotOptionEncryptResult struct {
	ApproveCT      []byte `json:"approve_ct"`
	ApproveProof   []byte `json:"approve_proof"`
	DissentCT      []byte `json:"dissent_ct"`
	DissentProof   []byte `json:"dissent_proof"`
	ExclusiveProof []byte `json:"exclusive_proof"`
}

// BallotEncryptResult holds the sealed ballot option ciphertexts/proofs and optional
// single-choice aggregate bit proof.
type BallotEncryptResult struct {
	Options           []BallotOptionEncryptResult `json:"options"`
	SingleChoiceProof []byte                      `json:"single_choice_proof,omitempty"`
}

// Provider owns all secret-bearing HE operations (1:1 with SecretOp).
// It never exposes ModExp or raw key bytes and disposes intermediate scalars
// inside the provider on every normal and error return.
type Provider interface {
	Capabilities() Capabilities
	GeneratePaillier(bits int) (*Paillier, error)
	RestorePaillierPrivate(state PrivateState) (*Paillier, error)
	Encrypt(pub *Paillier, m *big.Int) ([]byte, error)
	EncryptWithR(pub *Paillier, m, r *big.Int) ([]byte, error)
	MulUnits(pub *Paillier, r1, r2 *big.Int) (*big.Int, error)
	ProveBit(pub *Paillier, ct, r *big.Int, bit int, domain []byte) ([]byte, error)
	EncryptAndProveBallot(pub *Paillier, req BallotEncryptRequest) (*BallotEncryptResult, error)
	Decrypt(priv *Paillier, ct []byte) (*big.Int, error)
	DecryptAndProve(priv *Paillier, ct []byte) (*big.Int, []byte, error)
	ProveEqual(priv *Paillier, ct []byte, m, r *big.Int) ([]byte, error)
	GenerateThresholdKey(params ThresholdParams) (*ThresholdPublicKey, []*ThresholdKeyShare, error)
	RestoreThresholdKeyShare(pk *ThresholdPublicKey, index int, shareBytes []byte, id ProviderIdentity) (*ThresholdKeyShare, error)
	VerifyKeyShare(pk *ThresholdPublicKey, share *ThresholdKeyShare) error
	PartialDecryptBatch(share *ThresholdKeyShare, reqs []ThresholdPartialRequest) ([]*ThresholdPartialShare, error)
	WipeScalar(x *big.Int)
}

// scratchPool isolates secret-bearing math/big, byteBuf, and SHA-256 scratch
// buffers per provider from public-key verification pools.
type scratchPool struct {
	ints    sync.Pool
	bytes   sync.Pool
	hashers sync.Pool
}

func newScratchPool() *scratchPool {
	return &scratchPool{
		ints: sync.Pool{
			New: func() any { return new(big.Int) },
		},
		bytes: sync.Pool{
			New: func() any { return &byteBuf{} },
		},
		hashers: sync.Pool{
			New: func() any { return &sha256Hasher{h: sha256PoolNewHash()} },
		},
	}
}

func (sp *scratchPool) acquireBigInt() *big.Int {
	if sp == nil {
		return acquireBigInt()
	}
	x := sp.ints.Get().(*big.Int)
	resetBigIntKeepCap(x)
	return x
}

func (sp *scratchPool) releaseBigInt(x *big.Int) {
	if sp == nil {
		releaseBigInt(x)
		return
	}
	if x == nil {
		return
	}
	resetBigIntKeepCap(x)
	if poolPoisonOnRelease.Load() {
		poisonBigIntForTest(x)
	}
	sp.ints.Put(x)
}

func (sp *scratchPool) acquireByteBuf(size int) *byteBuf {
	if sp == nil {
		return acquireByteBuf(size)
	}
	bb := sp.bytes.Get().(*byteBuf)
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

func (sp *scratchPool) releaseByteBuf(bb *byteBuf) {
	if sp == nil {
		releaseByteBuf(bb)
		return
	}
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
	sp.bytes.Put(bb)
}

func (sp *scratchPool) acquireSha256Hasher() *sha256Hasher {
	if sp == nil {
		return acquireSha256Hasher()
	}
	hs := sp.hashers.Get().(*sha256Hasher)
	hs.reset()
	return hs
}

func (sp *scratchPool) releaseSha256Hasher(hs *sha256Hasher) {
	if sp == nil {
		releaseSha256Hasher(hs)
		return
	}
	if hs == nil {
		return
	}
	hs.reset()
	if poolPoisonOnRelease.Load() {
		hs.poisonForTest()
	}
	sp.hashers.Put(hs)
}

// modExp computes base^exp mod mod privately inside internal/he.
// ModExp is never exported on Provider, *Paillier, *ThresholdKeyShare, or package he.
func modExp(dst, base, exp, mod *big.Int) *big.Int {
	if dst == nil {
		dst = new(big.Int)
	}
	return dst.Exp(base, exp, mod)
}

type intermediateWipeRecord struct {
	Tag      string
	HadWords bool
	Zeroed   bool
}

var intermediateWipeHook atomic.Pointer[func(intermediateWipeRecord)]

func wipeDealerBigInt(tag string, x *big.Int) {
	if x == nil {
		return
	}
	words := x.Bits()
	hadWords := len(words) > 0 || cap(words) > 0
	resetBigIntKeepCap(x)
	zeroed := x.Sign() == 0 && len(x.Bits()) == 0
	if zeroed && cap(words) > 0 {
		for _, w := range words[:cap(words)] {
			if w != 0 {
				zeroed = false
				break
			}
		}
	}
	if hook := intermediateWipeHook.Load(); hook != nil {
		(*hook)(intermediateWipeRecord{
			Tag:      tag,
			HadWords: hadWords,
			Zeroed:   zeroed,
		})
	}
}

var mathBigRefIdentity = ProviderIdentity{
	ID:       ProviderIDReferenceMathBig,
	Revision: ProviderRevisionReferenceMathBig,
	Profile:  ProfileReferenceUnreviewed,
}

var refSecretScratch = newScratchPool()

// RequiredMaxOperandBits computes the minimum operand width required for
// secret operations at the requested modulus bit size, threshold party count, and ops.
func RequiredMaxOperandBits(modulusBits, total int, ops SecretOp) int {
	if ops == 0 {
		return 0
	}
	need := 2 * modulusBits
	thresholdOps := OpThresholdKeyGen | OpThresholdShareVerify | OpThresholdPartialDecrypt
	if (ops&thresholdOps) != 0 || total > 0 {
		deltaBits := 0
		if total >= 2 {
			deltaBits = factorialBig(total).BitLen()
		}
		need = 2*modulusBits + deltaBits + 256 + thresholdZKStatSecBits
	}
	return need
}

type mathBigRefProvider struct {
	caps    Capabilities
	scratch *scratchPool
}

var defaultReferenceProvider = &mathBigRefProvider{
	caps: Capabilities{
		Identity:            mathBigRefIdentity,
		SupportedOps:        OpAllSecret,
		MinModulusBits:      MinPaillierBits,
		MaxModulusBits:      MaxPaillierBits,
		MaxThresholdParties: MaxThresholdParties,
		MaxOperandBits:      RequiredMaxOperandBits(MaxPaillierBits, MaxThresholdParties, OpAllSecret) + 4,
		Review:              nil,
	},
	scratch: refSecretScratch,
}

// ReferenceProvider returns the built-in non-constant-time math/big provider.
func ReferenceProvider() Provider {
	return defaultReferenceProvider
}

func (p *mathBigRefProvider) Capabilities() Capabilities {
	return p.caps.Clone()
}

func (p *mathBigRefProvider) GeneratePaillier(bits int) (*Paillier, error) {
	return newPaillierWithProvider(bits, p.caps.Identity, p.scratch)
}

func (p *mathBigRefProvider) RestorePaillierPrivate(state PrivateState) (*Paillier, error) {
	if state.Provider.IsZero() || !state.Provider.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return restorePrivateWithProvider(state, p.caps.Identity, p.scratch)
}

func (p *mathBigRefProvider) Encrypt(pub *Paillier, m *big.Int) ([]byte, error) {
	if pub == nil {
		return nil, ErrEnc
	}
	if !pub.providerIdentity.IsZero() && !pub.providerIdentity.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return pub.encryptWithScratch(m, p.scratch)
}

func (p *mathBigRefProvider) EncryptWithR(pub *Paillier, m, r *big.Int) ([]byte, error) {
	if pub == nil {
		return nil, ErrEnc
	}
	if !pub.providerIdentity.IsZero() && !pub.providerIdentity.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return pub.encryptWithRScratch(m, r, p.scratch)
}

func (p *mathBigRefProvider) MulUnits(pub *Paillier, r1, r2 *big.Int) (*big.Int, error) {
	if pub == nil || !pub.validPublic() || !unit(r1, pub.n) || !unit(r2, pub.n) {
		return nil, ErrEnc
	}
	if !pub.providerIdentity.IsZero() && !pub.providerIdentity.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	out := new(big.Int).Mul(r1, r2)
	out.Mod(out, pub.n)
	return out, nil
}

func (p *mathBigRefProvider) ProveBit(pub *Paillier, ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	if pub == nil {
		return nil, ErrEnc
	}
	if !pub.providerIdentity.IsZero() && !pub.providerIdentity.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return pub.proveBitWithScratch(ct, r, bit, domain, p.scratch)
}

func (p *mathBigRefProvider) EncryptAndProveBallot(pub *Paillier, req BallotEncryptRequest) (*BallotEncryptResult, error) {
	return encryptAndProveBallotWithProvider(p, pub, req, p.scratch)
}

func (p *mathBigRefProvider) Decrypt(priv *Paillier, ct []byte) (*big.Int, error) {
	if priv == nil {
		return nil, ErrDec
	}
	if !priv.providerIdentity.IsZero() && !priv.providerIdentity.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return priv.decryptWithScratch(ct, p.scratch)
}

func (p *mathBigRefProvider) DecryptAndProve(priv *Paillier, ct []byte) (*big.Int, []byte, error) {
	if priv == nil {
		return nil, nil, ErrDec
	}
	if !priv.providerIdentity.IsZero() && !priv.providerIdentity.Equal(p.caps.Identity) {
		return nil, nil, ErrProviderMismatch
	}
	return priv.decryptAndProveWithScratch(ct, p.scratch)
}

func (p *mathBigRefProvider) ProveEqual(priv *Paillier, ct []byte, m, r *big.Int) ([]byte, error) {
	if priv == nil {
		return nil, ErrEnc
	}
	if !priv.providerIdentity.IsZero() && !priv.providerIdentity.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return priv.proveEqualWithScratch(ct, m, r, p.scratch)
}

func (p *mathBigRefProvider) GenerateThresholdKey(params ThresholdParams) (*ThresholdPublicKey, []*ThresholdKeyShare, error) {
	return generateThresholdKeyWithProvider(params, p.caps.Identity, p.scratch)
}

func (p *mathBigRefProvider) RestoreThresholdKeyShare(pk *ThresholdPublicKey, index int, shareBytes []byte, id ProviderIdentity) (*ThresholdKeyShare, error) {
	if id.IsZero() || !id.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return restoreThresholdKeyShareWithProvider(pk, index, shareBytes, p.caps.Identity, p.scratch)
}

func (p *mathBigRefProvider) VerifyKeyShare(pk *ThresholdPublicKey, share *ThresholdKeyShare) error {
	if share != nil && !share.providerIdentity.IsZero() && !share.providerIdentity.Equal(p.caps.Identity) {
		return ErrProviderMismatch
	}
	return VerifyKeyShare(pk, share)
}

func (p *mathBigRefProvider) PartialDecryptBatch(share *ThresholdKeyShare, reqs []ThresholdPartialRequest) ([]*ThresholdPartialShare, error) {
	if share == nil {
		return nil, ErrThresholdKeyShare
	}
	if !share.providerIdentity.IsZero() && !share.providerIdentity.Equal(p.caps.Identity) {
		return nil, ErrProviderMismatch
	}
	return share.partialDecryptBatchWithScratch(reqs, p.scratch)
}

func (p *mathBigRefProvider) WipeScalar(x *big.Int) {
	wipeDealerBigInt("caller_scalar", x)
}

func encryptAndProveBallotWithProvider(p Provider, pub *Paillier, req BallotEncryptRequest, scratch *scratchPool) (*BallotEncryptResult, error) {
	if p == nil {
		return nil, ErrProviderNotRegistered
	}
	if pub == nil || !pub.validPublic() || len(req.Options) == 0 {
		return nil, ErrEnc
	}
	if !pub.providerIdentity.IsZero() && !pub.providerIdentity.Equal(p.Capabilities().Identity) {
		return nil, ErrProviderMismatch
	}

	approveTotal := 0
	for _, opt := range req.Options {
		if (opt.ApproveBit != 0 && opt.ApproveBit != 1) ||
			(opt.DissentBit != 0 && opt.DissentBit != 1) ||
			opt.ApproveBit+opt.DissentBit > 1 {
			return nil, ErrEnc
		}
		approveTotal += opt.ApproveBit
	}
	if req.SingleChoice && approveTotal > 1 {
		return nil, ErrEnc
	}

	outOpts := make([]BallotOptionEncryptResult, len(req.Options))
	appRs := make([]*big.Int, len(req.Options))
	defer func() {
		for _, r := range appRs {
			wipeDealerBigInt("ballot_app_r", r)
		}
	}()

	encryptOption := func(i int, opt BallotOptionEncryptSpec) error {
		appR := scratch.acquireBigInt()
		defer func() {
			wipeDealerBigInt("ballot_app_r", appR)
			scratch.releaseBigInt(appR)
		}()
		if err := randomUnitIntoWithScratch(appR, pub.n, scratch); err != nil {
			return ErrEnc
		}
		appM := bigZero
		if opt.ApproveBit == 1 {
			appM = bigOne
		}
		appCT, err := p.EncryptWithR(pub, appM, appR)
		if err != nil {
			return err
		}
		appCInt := scratch.acquireBigInt()
		appCInt.SetBytes(appCT)
		appProof, err := p.ProveBit(pub, appCInt, appR, opt.ApproveBit, opt.ApproveDomain)
		scratch.releaseBigInt(appCInt)
		if err != nil {
			return err
		}

		disR := scratch.acquireBigInt()
		defer func() {
			wipeDealerBigInt("ballot_dis_r", disR)
			scratch.releaseBigInt(disR)
		}()
		if err := randomUnitIntoWithScratch(disR, pub.n, scratch); err != nil {
			return ErrEnc
		}
		disM := bigZero
		if opt.DissentBit == 1 {
			disM = bigOne
		}
		disCT, err := p.EncryptWithR(pub, disM, disR)
		if err != nil {
			return err
		}
		disCInt := scratch.acquireBigInt()
		disCInt.SetBytes(disCT)
		disProof, err := p.ProveBit(pub, disCInt, disR, opt.DissentBit, opt.DissentDomain)
		scratch.releaseBigInt(disCInt)
		if err != nil {
			return err
		}

		exclCT, err := pub.Add(appCT, disCT)
		if err != nil {
			return err
		}
		exclR, err := p.MulUnits(pub, appR, disR)
		defer wipeDealerBigInt("ballot_excl_r", exclR)
		if err != nil {
			return err
		}
		exclCInt := scratch.acquireBigInt()
		exclCInt.SetBytes(exclCT)
		exclProof, err := p.ProveBit(pub, exclCInt, exclR, opt.ApproveBit+opt.DissentBit, opt.ExclusiveDomain)
		scratch.releaseBigInt(exclCInt)
		if err != nil {
			return err
		}

		outOpts[i] = BallotOptionEncryptResult{
			ApproveCT:      appCT,
			ApproveProof:   appProof,
			DissentCT:      disCT,
			DissentProof:   disProof,
			ExclusiveProof: exclProof,
		}
		if req.SingleChoice {
			// Retain a standalone copy for final product aggregation; outer defer wipes appRs.
			appRs[i] = new(big.Int).Set(appR)
		}
		return nil
	}

	if len(req.Options) == 1 {
		if err := encryptOption(0, req.Options[0]); err != nil {
			return nil, err
		}
	} else {
		workers := runtime.GOMAXPROCS(0)
		if workers < 1 {
			workers = 1
		}
		if workers > len(req.Options) {
			workers = len(req.Options)
		}
		var next atomic.Int64
		var failErr error
		var errOnce sync.Once
		var wg sync.WaitGroup
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				for {
					idx := int(next.Add(1) - 1)
					if idx >= len(req.Options) {
						return
					}
					if err := encryptOption(idx, req.Options[idx]); err != nil {
						errOnce.Do(func() { failErr = err })
						return
					}
				}
			}()
		}
		wg.Wait()
		if failErr != nil {
			return nil, failErr
		}
	}

	var singleChoiceProof []byte
	if req.SingleChoice {
		prodApproveCT := []byte{1}
		prodApproveR := big.NewInt(1)
		defer func() {
			wipeDealerBigInt("ballot_prod_approve_r", prodApproveR)
		}()
		for i := range outOpts {
			var err error
			prodApproveCT, err = pub.Add(prodApproveCT, outOpts[i].ApproveCT)
			if err != nil {
				return nil, err
			}
			nextProdR, err := p.MulUnits(pub, prodApproveR, appRs[i])
			if err != nil {
				wipeDealerBigInt("ballot_prod_approve_r", nextProdR)
				return nil, err
			}
			wipeDealerBigInt("ballot_prod_approve_r", prodApproveR)
			prodApproveR = nextProdR
		}
		prodCInt := scratch.acquireBigInt()
		prodCInt.SetBytes(prodApproveCT)
		var err error
		singleChoiceProof, err = p.ProveBit(pub, prodCInt, prodApproveR, approveTotal, req.SingleChoiceDomain)
		scratch.releaseBigInt(prodCInt)
		if err != nil {
			return nil, err
		}
	}

	return &BallotEncryptResult{
		Options:           outOpts,
		SingleChoiceProof: singleChoiceProof,
	}, nil
}

type immutableProviderWrapper struct {
	inner Provider
	caps  Capabilities
}

func (w *immutableProviderWrapper) Capabilities() Capabilities {
	return w.caps.Clone()
}

func (w *immutableProviderWrapper) GeneratePaillier(bits int) (*Paillier, error) {
	return w.inner.GeneratePaillier(bits)
}

func (w *immutableProviderWrapper) RestorePaillierPrivate(state PrivateState) (*Paillier, error) {
	return w.inner.RestorePaillierPrivate(state)
}

func (w *immutableProviderWrapper) Encrypt(pub *Paillier, m *big.Int) ([]byte, error) {
	return w.inner.Encrypt(pub, m)
}

func (w *immutableProviderWrapper) EncryptWithR(pub *Paillier, m, r *big.Int) ([]byte, error) {
	return w.inner.EncryptWithR(pub, m, r)
}

func (w *immutableProviderWrapper) MulUnits(pub *Paillier, r1, r2 *big.Int) (*big.Int, error) {
	return w.inner.MulUnits(pub, r1, r2)
}

func (w *immutableProviderWrapper) ProveBit(pub *Paillier, ct, r *big.Int, bit int, domain []byte) ([]byte, error) {
	return w.inner.ProveBit(pub, ct, r, bit, domain)
}

func (w *immutableProviderWrapper) EncryptAndProveBallot(pub *Paillier, req BallotEncryptRequest) (*BallotEncryptResult, error) {
	return w.inner.EncryptAndProveBallot(pub, req)
}

func (w *immutableProviderWrapper) Decrypt(priv *Paillier, ct []byte) (*big.Int, error) {
	return w.inner.Decrypt(priv, ct)
}

func (w *immutableProviderWrapper) DecryptAndProve(priv *Paillier, ct []byte) (*big.Int, []byte, error) {
	return w.inner.DecryptAndProve(priv, ct)
}

func (w *immutableProviderWrapper) ProveEqual(priv *Paillier, ct []byte, m, r *big.Int) ([]byte, error) {
	return w.inner.ProveEqual(priv, ct, m, r)
}

func (w *immutableProviderWrapper) GenerateThresholdKey(params ThresholdParams) (*ThresholdPublicKey, []*ThresholdKeyShare, error) {
	return w.inner.GenerateThresholdKey(params)
}

func (w *immutableProviderWrapper) RestoreThresholdKeyShare(pk *ThresholdPublicKey, index int, shareBytes []byte, id ProviderIdentity) (*ThresholdKeyShare, error) {
	return w.inner.RestoreThresholdKeyShare(pk, index, shareBytes, id)
}

func (w *immutableProviderWrapper) VerifyKeyShare(pk *ThresholdPublicKey, share *ThresholdKeyShare) error {
	return w.inner.VerifyKeyShare(pk, share)
}

func (w *immutableProviderWrapper) PartialDecryptBatch(share *ThresholdKeyShare, reqs []ThresholdPartialRequest) ([]*ThresholdPartialShare, error) {
	return w.inner.PartialDecryptBatch(share, reqs)
}

func (w *immutableProviderWrapper) WipeScalar(x *big.Int) {
	w.inner.WipeScalar(x)
}

var (
	providerRegistryMu sync.RWMutex
	providerRegistry   = map[string]Provider{
		ProviderIDReferenceMathBig: defaultReferenceProvider,
	}
)

// RegisterProvider permanently registers a provider under its immutable ID.
// Duplicate registrations (including ProviderIDReferenceMathBig) fail closed.
func RegisterProvider(p Provider) error {
	if p == nil {
		return ErrProviderNotRegistered
	}
	caps := p.Capabilities().Clone()
	if !caps.Identity.Valid() {
		return ErrProviderMismatch
	}

	providerRegistryMu.Lock()
	defer providerRegistryMu.Unlock()
	if _, exists := providerRegistry[caps.Identity.ID]; exists {
		return ErrProviderAlreadyRegistered
	}
	providerRegistry[caps.Identity.ID] = &immutableProviderWrapper{
		inner: p,
		caps:  caps,
	}
	return nil
}

// LookupProvider retrieves a registered provider by exact ID, failing closed
// with ErrProviderNotRegistered if unknown or empty.
func LookupProvider(id string) (Provider, error) {
	if id == "" {
		return nil, ErrProviderNotRegistered
	}
	providerRegistryMu.RLock()
	p, ok := providerRegistry[id]
	providerRegistryMu.RUnlock()
	if !ok || p == nil {
		return nil, ErrProviderNotRegistered
	}
	return p, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32
}

func isValidRFC3339UTC(s string) bool {
	if s == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return false
	}
	_, offset := t.Zone()
	return offset == 0
}

// CheckEnforcementReady verifies that p supports the requested secret operations,
// modulus/threshold widths, and (when req.Enforce is true) carries an independent
// constant-time ReviewAttestation matching p's exact identity, revision, covered
// ops, operand widths, and target platform.
func CheckEnforcementReady(p Provider, req ReadinessRequest) error {
	if p == nil {
		return ErrProviderNotRegistered
	}
	caps := p.Capabilities()
	if !caps.Identity.Valid() {
		return ErrProviderMismatch
	}

	if req.RequiredOps == 0 {
		if req.ModulusBits != 0 && (req.ModulusBits < MinPaillierBits || req.ModulusBits > MaxPaillierBits || req.ModulusBits%2 != 0) {
			return ErrProviderWidthUnsupported
		}
		if req.Threshold != 0 || req.Total != 0 {
			if req.Threshold < 2 || req.Total < req.Threshold || req.Total > MaxThresholdParties {
				return ErrProviderWidthUnsupported
			}
		}
		return nil
	}

	if req.RequiredOps&^OpAllSecret != 0 {
		return ErrProviderOpUncovered
	}
	if caps.SupportedOps&req.RequiredOps != req.RequiredOps {
		return ErrProviderOpUncovered
	}

	if req.ModulusBits < MinPaillierBits || req.ModulusBits > MaxPaillierBits || req.ModulusBits%2 != 0 {
		return ErrProviderWidthUnsupported
	}
	if caps.MinModulusBits <= 0 || caps.MaxModulusBits < caps.MinModulusBits ||
		req.ModulusBits < caps.MinModulusBits || req.ModulusBits > caps.MaxModulusBits {
		return ErrProviderWidthUnsupported
	}

	thresholdOps := OpThresholdKeyGen | OpThresholdShareVerify | OpThresholdPartialDecrypt
	needsThreshold := (req.RequiredOps&thresholdOps) != 0 || req.Threshold != 0 || req.Total != 0
	if needsThreshold {
		if req.Threshold < 2 || req.Total < req.Threshold || req.Total > MaxThresholdParties {
			return ErrProviderWidthUnsupported
		}
		if caps.MaxThresholdParties < req.Total {
			return ErrProviderWidthUnsupported
		}
	}

	needOperandBits := RequiredMaxOperandBits(req.ModulusBits, req.Total, req.RequiredOps)
	if caps.MaxOperandBits < needOperandBits {
		return ErrProviderWidthUnsupported
	}

	if !req.Enforce {
		return nil
	}

	if caps.Identity.Profile != ProfileHardenedCTReviewed {
		return ErrProviderNotReviewed
	}
	rev := caps.Review
	if rev == nil {
		return ErrProviderNotReviewed
	}
	if rev.Identity.ID != caps.Identity.ID || rev.Identity.Profile != ProfileHardenedCTReviewed {
		return ErrProviderMismatch
	}
	if subtle.ConstantTimeCompare([]byte(rev.Identity.Revision), []byte(caps.Identity.Revision)) != 1 || rev.Identity.Revision == "" {
		return ErrProviderRevisionMismatch
	}
	if rev.Reviewer == "" || rev.ReportRef == "" || !isValidSHA256Hex(rev.ArtifactSHA256) || !isValidRFC3339UTC(rev.ReviewedAt) {
		return ErrProviderNotReviewed
	}
	if rev.CoveredOps&req.RequiredOps != req.RequiredOps {
		return ErrProviderOpUncovered
	}
	if rev.MinModulusBits <= 0 || rev.MaxModulusBits < rev.MinModulusBits ||
		req.ModulusBits < rev.MinModulusBits || req.ModulusBits > rev.MaxModulusBits {
		return ErrProviderWidthUnsupported
	}
	if needsThreshold && rev.MaxThresholdParties < req.Total {
		return ErrProviderWidthUnsupported
	}
	if rev.MaxOperandBits < needOperandBits || rev.MaxOperandBits < 2*rev.MaxModulusBits {
		return ErrProviderWidthUnsupported
	}

	plat := req.Platform
	if plat.GOOS == "" {
		plat.GOOS = runtime.GOOS
	}
	if plat.GOARCH == "" {
		plat.GOARCH = runtime.GOARCH
	}
	platformOK := false
	for _, target := range rev.Platforms {
		if target.GOOS != "" && target.GOARCH != "" && target.GOOS == plat.GOOS && target.GOARCH == plat.GOARCH {
			platformOK = true
			break
		}
	}
	if !platformOK {
		return ErrProviderPlatformUnsupported
	}

	return nil
}
