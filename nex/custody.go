package nex

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

// HEProviderProfile identifies the security review posture of an HE backend.
type HEProviderProfile string

const (
	HEProviderProfileReferenceUnreviewed HEProviderProfile = HEProviderProfile(he.ProfileReferenceUnreviewed)
	HEProviderProfileHardenedCTReviewed  HEProviderProfile = HEProviderProfile(he.ProfileHardenedCTReviewed)
	HEProviderIDReferenceMathBig                           = he.ProviderIDReferenceMathBig
)

// HESecretOp identifies an individual secret-bearing homomorphic operation.
type HESecretOp uint32

const (
	HESecretOpPaillierKeyGen          HESecretOp = HESecretOp(he.OpPaillierKeyGen)
	HESecretOpPaillierEncrypt         HESecretOp = HESecretOp(he.OpPaillierEncrypt)
	HESecretOpPaillierProveBit        HESecretOp = HESecretOp(he.OpPaillierProveBit)
	HESecretOpPaillierDecrypt         HESecretOp = HESecretOp(he.OpPaillierDecrypt)
	HESecretOpPaillierDecryptAndProve HESecretOp = HESecretOp(he.OpPaillierDecryptAndProve)
	HESecretOpPaillierProveEqual      HESecretOp = HESecretOp(he.OpPaillierProveEqual)
	HESecretOpThresholdKeyGen         HESecretOp = HESecretOp(he.OpThresholdKeyGen)
	HESecretOpThresholdShareVerify    HESecretOp = HESecretOp(he.OpThresholdShareVerify)
	HESecretOpThresholdPartialDecrypt HESecretOp = HESecretOp(he.OpThresholdPartialDecrypt)
	HESecretOpAll                     HESecretOp = HESecretOp(he.OpAllSecret)
)

const (
	HEBlockerUnsupportedPrivacyMode   = "unsupported_privacy_mode"
	HEBlockerProviderNotRegistered    = "provider_not_registered"
	HEBlockerProviderUnreviewed       = "provider_unreviewed"
	HEBlockerProviderRevisionMismatch = "provider_revision_mismatch"
	HEBlockerProviderPlatformUnsupp   = "provider_platform_unsupported"
	HEBlockerProviderWidthUnsupported = "provider_width_unsupported"
	HEBlockerProviderOpUncovered      = "provider_op_uncovered"
	HEBlockerProviderMismatch         = "provider_mismatch"

	heRedactedDealerString = "<nex:he-threshold-dealer:redacted>"
	heRedactedShareString  = "<nex:he-threshold-share:redacted>"
)

var (
	ErrHEProviderNotRegistered       = fmt.Errorf("nex: %w", he.ErrProviderNotRegistered)
	ErrHEProviderNotReviewed         = fmt.Errorf("nex: %w", he.ErrProviderNotReviewed)
	ErrHEProviderRevisionMismatch    = fmt.Errorf("nex: %w", he.ErrProviderRevisionMismatch)
	ErrHEProviderPlatformUnsupported = fmt.Errorf("nex: %w", he.ErrProviderPlatformUnsupported)
	ErrHEProviderWidthUnsupported    = fmt.Errorf("nex: %w", he.ErrProviderWidthUnsupported)
	ErrHEProviderOpUncovered         = fmt.Errorf("nex: %w", he.ErrProviderOpUncovered)
	ErrHEProviderMismatch            = fmt.Errorf("nex: %w", he.ErrProviderMismatch)
	ErrHEKeyWiped                    = fmt.Errorf("nex: %w", he.ErrKeyWiped)
	ErrHEKeyExposed                  = fmt.Errorf("nex: %w", he.ErrKeyExposed)
	ErrHEDealerUnbound               = errors.New("nex: threshold dealer authorities not bound")
	ErrHEDealerAlreadyBound          = errors.New("nex: threshold dealer authorities already bound")
	ErrHEPoolClosed                  = errors.New("nex: he custody key pool closed")
)

// HEProviderIdentity uniquely and immutably identifies an HE backend implementation.
type HEProviderIdentity struct {
	ID       string            `json:"id"`
	Revision string            `json:"revision"`
	Profile  HEProviderProfile `json:"profile"`
}

func (id HEProviderIdentity) IsZero() bool {
	return id.ID == "" && id.Revision == "" && id.Profile == ""
}
func (id HEProviderIdentity) Valid() bool {
	return id.ID != "" && id.Revision != "" &&
		(id.Profile == HEProviderProfileReferenceUnreviewed || id.Profile == HEProviderProfileHardenedCTReviewed)
}
func (id HEProviderIdentity) Equal(other HEProviderIdentity) bool { return id == other }

// HEProviderReadiness reports provider capabilities, target platform, and live
// enforcement eligibility for a V3 custody requirement.
type HEProviderReadiness struct {
	Identity            HEProviderIdentity `json:"identity"`
	EnforceEligible     bool               `json:"enforce_eligible"`
	BlockerCode         string             `json:"blocker_code,omitempty"`
	MinModulusBits      int                `json:"min_modulus_bits"`
	MaxModulusBits      int                `json:"max_modulus_bits"`
	MaxThresholdParties int                `json:"max_threshold_parties"`
	Platform            string             `json:"platform"`
}

// HECustodyRequirement describes the V3 Accord privacy mode, custody posture,
// cryptographic parameter bounds, and enforcement requirement.
type HECustodyRequirement struct {
	Mode              BallotPrivacy `json:"mode"`
	LocalCustody      bool          `json:"local_custody"`
	LocalVoterEncrypt bool          `json:"local_voter_encrypt"`
	RequiredOps       HESecretOp    `json:"required_ops,omitempty"`
	ModulusBits       int           `json:"modulus_bits,omitempty"`
	Threshold         int           `json:"threshold,omitempty"`
	Total             int           `json:"total,omitempty"`
	Enforce           bool          `json:"enforce"`
}

// RequiredSecretOps deterministically derives the required HE secret operation
// bitmask from req's V3 privacy mode and local custody flags. Public mode
// requires zero secret ops; retired V2 or unknown modes fail closed.
func (req HECustodyRequirement) RequiredSecretOps() (HESecretOp, error) {
	switch req.Mode {
	case BallotPrivacyPublic:
		if req.RequiredOps != 0 {
			return 0, ErrAccordSpec
		}
		return 0, nil
	case BallotPrivacyTwoPhaseSealed:
		if req.RequiredOps != 0 {
			return req.RequiredOps, nil
		}
		var ops HESecretOp
		if req.LocalCustody {
			ops |= HESecretOpPaillierKeyGen | HESecretOpPaillierDecryptAndProve
		}
		if req.LocalVoterEncrypt {
			ops |= HESecretOpPaillierEncrypt | HESecretOpPaillierProveBit
		}
		return ops, nil
	case BallotPrivacyThresholdPaillier:
		if req.RequiredOps != 0 {
			return req.RequiredOps, nil
		}
		var ops HESecretOp
		if req.LocalCustody {
			ops |= HESecretOpThresholdKeyGen | HESecretOpThresholdShareVerify | HESecretOpThresholdPartialDecrypt
		}
		if req.LocalVoterEncrypt {
			ops |= HESecretOpPaillierEncrypt | HESecretOpPaillierProveBit
		}
		return ops, nil
	case "":
		if req.RequiredOps != 0 {
			return req.RequiredOps, nil
		}
		return 0, ErrAccordSpec
	default:
		return 0, ErrAccordSpec
	}
}

func heIdentityFromInternal(id he.ProviderIdentity) HEProviderIdentity {
	return HEProviderIdentity{ID: id.ID, Revision: id.Revision, Profile: HEProviderProfile(id.Profile)}
}

func heIdentityToInternal(id HEProviderIdentity) he.ProviderIdentity {
	return he.ProviderIdentity{ID: id.ID, Revision: id.Revision, Profile: he.ProviderProfile(id.Profile)}
}

func resolveHEProvider(providerID string) (he.Provider, error) {
	if providerID == "" {
		return he.ReferenceProvider(), nil
	}
	return he.LookupProvider(providerID)
}

var heErrorMappings = []struct {
	src     error
	dst     error
	blocker string
}{
	{he.ErrKeyWiped, ErrHEKeyWiped, ""},
	{he.ErrKeyExposed, ErrHEKeyExposed, ""},
	{he.ErrProviderNotRegistered, ErrHEProviderNotRegistered, HEBlockerProviderNotRegistered},
	{he.ErrProviderNotReviewed, ErrHEProviderNotReviewed, HEBlockerProviderUnreviewed},
	{he.ErrProviderRevisionMismatch, ErrHEProviderRevisionMismatch, HEBlockerProviderRevisionMismatch},
	{he.ErrProviderPlatformUnsupported, ErrHEProviderPlatformUnsupported, HEBlockerProviderPlatformUnsupp},
	{he.ErrProviderWidthUnsupported, ErrHEProviderWidthUnsupported, HEBlockerProviderWidthUnsupported},
	{he.ErrProviderOpUncovered, ErrHEProviderOpUncovered, HEBlockerProviderOpUncovered},
	{he.ErrProviderMismatch, ErrHEProviderMismatch, HEBlockerProviderMismatch},
}

func heBlockerCodeForError(err error) string {
	if err == nil {
		return ""
	}
	for _, m := range heErrorMappings {
		if m.blocker != "" && errors.Is(err, m.src) {
			return m.blocker
		}
	}
	return HEBlockerUnsupportedPrivacyMode
}

func mapHEProviderError(err error) error {
	if err == nil {
		return nil
	}
	for _, m := range heErrorMappings {
		if errors.Is(err, m.src) {
			return m.dst
		}
	}
	if err.Error() == "he: key pool closed" {
		return ErrHEPoolClosed
	}
	return err
}

// DefaultHEProviderIdentity returns the immutable identity of the built-in
// Go math/big reference HE provider.
func DefaultHEProviderIdentity() HEProviderIdentity {
	return heIdentityFromInternal(he.ReferenceProvider().Capabilities().Identity)
}

// ValidateHEProviderReadiness verifies that providerID satisfies req's secret
// ops, modulus/threshold widths, and (when req.Enforce is true) independent
// constant-time review requirements. Pure public and external zero-secret modes
// succeed with zero provider dependency even when req.Enforce is true.
func ValidateHEProviderReadiness(providerID string, req HECustodyRequirement) (HEProviderReadiness, error) {
	plat := he.CurrentPlatformTarget()
	platStr := plat.GOOS + "/" + plat.GOARCH

	requiredOps, err := req.RequiredSecretOps()
	if err != nil {
		return HEProviderReadiness{BlockerCode: HEBlockerUnsupportedPrivacyMode, Platform: platStr}, err
	}
	if requiredOps == 0 {
		return HEProviderReadiness{EnforceEligible: true, Platform: platStr}, nil
	}

	p, err := resolveHEProvider(providerID)
	if err != nil {
		return HEProviderReadiness{BlockerCode: heBlockerCodeForError(err), Platform: platStr}, mapHEProviderError(err)
	}

	caps := p.Capabilities()
	readiness := HEProviderReadiness{
		Identity: heIdentityFromInternal(caps.Identity), MinModulusBits: caps.MinModulusBits,
		MaxModulusBits: caps.MaxModulusBits, MaxThresholdParties: caps.MaxThresholdParties, Platform: platStr,
	}

	bits := req.ModulusBits
	if bits == 0 {
		bits = he.DefaultPaillierBits
	}
	heReq := he.ReadinessRequest{
		RequiredOps: he.SecretOp(requiredOps), ModulusBits: bits,
		Threshold: req.Threshold, Total: req.Total, Platform: plat, Enforce: req.Enforce,
	}

	checkErr := he.CheckEnforcementReady(p, heReq)
	enforceReq := heReq
	enforceReq.Enforce = true
	if enforceErr := he.CheckEnforcementReady(p, enforceReq); enforceErr == nil {
		readiness.EnforceEligible = true
	} else {
		readiness.BlockerCode = heBlockerCodeForError(enforceErr)
	}
	if checkErr != nil {
		readiness.BlockerCode = heBlockerCodeForError(checkErr)
		return readiness, mapHEProviderError(checkErr)
	}
	return readiness, nil
}

// ThresholdPublicKeyHandle wraps a validated public-only (t,n)-Threshold
// Paillier key without exposing internal/he types outside nexum.
type ThresholdPublicKeyHandle struct {
	pk *he.ThresholdPublicKey
}

func newValidatedThresholdPublicKeyHandle(pk *he.ThresholdPublicKey) (*ThresholdPublicKeyHandle, error) {
	if pk == nil {
		return nil, ErrTwoPhaseSpec
	}
	if err := pk.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTwoPhaseSpec, err)
	}
	return &ThresholdPublicKeyHandle{pk: pk.Clone()}, nil
}

// ParseThresholdPublicKeyJSON strictly decodes and validates a canonical JSON
// ThresholdPublicKey with zero private key material.
func ParseThresholdPublicKeyJSON(raw []byte) (*ThresholdPublicKeyHandle, error) {
	var pk he.ThresholdPublicKey
	if err := DecodeStrictJSON(raw, MaxWireSpecBytes, &pk); err != nil {
		return nil, err
	}
	return newValidatedThresholdPublicKeyHandle(&pk)
}

// ThresholdPublicKeyFromSpec extracts and validates a detached public threshold key handle.
func ThresholdPublicKeyFromSpec(spec TwoPhaseSealedAccordSpec) (*ThresholdPublicKeyHandle, error) {
	h, err := newValidatedThresholdPublicKeyHandle(spec.ThresholdPublicKey)
	if err != nil {
		return nil, err
	}
	if len(spec.PaillierPublicKey) > 0 && !bytes.Equal(h.pk.NBytes(), spec.PaillierPublicKey) {
		return nil, ErrTwoPhaseSpec
	}
	return h, nil
}

// ThresholdPublicKeyFromTallyResult extracts and validates a detached public
// threshold key handle from res.
func ThresholdPublicKeyFromTallyResult(res *TwoPhaseThresholdTallyResult) (*ThresholdPublicKeyHandle, error) {
	if res == nil {
		return nil, ErrTwoPhaseSpec
	}
	return newValidatedThresholdPublicKeyHandle(res.ThresholdPublicKey)
}

func (h *ThresholdPublicKeyHandle) Clone() *ThresholdPublicKeyHandle {
	if h == nil || h.pk == nil {
		return nil
	}
	return &ThresholdPublicKeyHandle{pk: h.pk.Clone()}
}

func (h *ThresholdPublicKeyHandle) NBytes() []byte {
	if h == nil || h.pk == nil {
		return nil
	}
	return h.pk.NBytes()
}

func (h *ThresholdPublicKeyHandle) Bits() int {
	if h == nil || h.pk == nil {
		return 0
	}
	return h.pk.KeySize()
}

func (h *ThresholdPublicKeyHandle) Threshold() int {
	if h == nil || h.pk == nil {
		return 0
	}
	return h.pk.Threshold
}

func (h *ThresholdPublicKeyHandle) Total() int {
	if h == nil || h.pk == nil {
		return 0
	}
	return h.pk.Total
}

func (h *ThresholdPublicKeyHandle) MarshalJSON() ([]byte, error) {
	if h == nil || h.pk == nil {
		return nil, ErrTwoPhaseSpec
	}
	if err := h.pk.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTwoPhaseSpec, err)
	}
	return EncodeCanonicalJSON(h.pk, MaxWireSpecBytes)
}

func (h *ThresholdPublicKeyHandle) UnmarshalJSON(raw []byte) error {
	if h == nil {
		return ErrTwoPhaseSpec
	}
	parsed, err := ParseThresholdPublicKeyJSON(raw)
	if err != nil {
		return err
	}
	h.pk = parsed.pk
	return nil
}

func (h *ThresholdPublicKeyHandle) Equal(other *ThresholdPublicKeyHandle) bool {
	if h == nil || other == nil {
		return h == other
	}
	return h.pk.Equal(other.pk)
}

// ApplyToSpec validates the key and authority roster (len == Total, distinct
// valid Ed25519 keys, 1..Total indices) and pins PaillierPublicKey,
// ThresholdPublicKey, and ThresholdAuthorities onto spec directly.
func (h *ThresholdPublicKeyHandle) ApplyToSpec(spec *TwoPhaseSealedAccordSpec, authorities []ThresholdAuthority) error {
	if h == nil || h.pk == nil || spec == nil {
		return ErrTwoPhaseSpec
	}
	if err := h.pk.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrTwoPhaseSpec, err)
	}
	roster, err := validateThresholdAuthorityRoster(h.pk, authorities)
	if err != nil {
		return err
	}
	spec.PaillierPublicKey = h.pk.NBytes()
	spec.ThresholdPublicKey = h.pk.Clone()
	spec.ThresholdAuthorities = roster
	return nil
}

func accordThresholdPinned(accord *TwoPhaseSealedAccord) (TwoPhaseSealedAccordBundle, *he.ThresholdPublicKey, []ThresholdAuthority, error) {
	if accord == nil {
		return TwoPhaseSealedAccordBundle{}, nil, nil, ErrTwoPhaseSpec
	}
	bundle := accord.Bundle()
	if bundle.Spec.ThresholdPublicKey == nil || len(bundle.Spec.ThresholdAuthorities) == 0 {
		return TwoPhaseSealedAccordBundle{}, nil, nil, ErrTwoPhaseSpec
	}
	return bundle, bundle.Spec.ThresholdPublicKey, bundle.Spec.ThresholdAuthorities, nil
}

// PrepareTwoPhaseThresholdSnapshotFromAccord computes the frozen Phase-2
// aggregate snapshot using the threshold public key pinned in accord's spec.
func PrepareTwoPhaseThresholdSnapshotFromAccord(accord *TwoPhaseSealedAccord) (TwoPhaseThresholdSnapshot, error) {
	if accord == nil {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhaseSpec
	}
	if accord.Phase() != TwoPhaseSealedVoting {
		return TwoPhaseThresholdSnapshot{}, ErrTwoPhasePhase
	}
	bundle, pk, _, err := accordThresholdPinned(accord)
	if err != nil {
		return TwoPhaseThresholdSnapshot{}, err
	}
	return computeTwoPhaseThresholdSnapshotFromBundle(bundle, pk)
}

// VerifyTwoPhaseThresholdPartialWithHandle offline-verifies a signed threshold
// partial decryption using an opaque public key handle.
func VerifyTwoPhaseThresholdPartialWithHandle(pk *ThresholdPublicKeyHandle, authorities []ThresholdAuthority, snap TwoPhaseThresholdSnapshot, partial TwoPhaseThresholdPartialDecryption) error {
	if pk == nil || pk.pk == nil {
		return ErrTwoPhaseSpec
	}
	return VerifyTwoPhaseThresholdPartial(pk.pk, authorities, snap, partial)
}

// VerifyTwoPhaseThresholdPartialFromAccord offline-verifies a signed partial
// decryption against the threshold key and roster pinned in accord.
func VerifyTwoPhaseThresholdPartialFromAccord(accord *TwoPhaseSealedAccord, snap TwoPhaseThresholdSnapshot, partial TwoPhaseThresholdPartialDecryption) error {
	_, pk, auths, err := accordThresholdPinned(accord)
	if err != nil {
		return err
	}
	return VerifyTwoPhaseThresholdPartial(pk, auths, snap, partial)
}

// FinalizeTwoPhaseThresholdTallyWithHandle combines >= t verified partials via
// Lagrange interpolation using an opaque public key handle.
func FinalizeTwoPhaseThresholdTallyWithHandle(accord *TwoPhaseSealedAccord, pk *ThresholdPublicKeyHandle, authorities []ThresholdAuthority, partials []TwoPhaseThresholdPartialDecryption, talliedAt int64) (TwoPhaseThresholdAccordBundle, error) {
	if accord == nil || pk == nil || pk.pk == nil {
		return TwoPhaseThresholdAccordBundle{}, ErrTwoPhaseSpec
	}
	return FinalizeTwoPhaseThresholdTally(accord, pk.pk, authorities, partials, talliedAt)
}

// FinalizeTwoPhaseThresholdTallyFromAccord combines >= t verified partials
// against the threshold key and authority roster pinned in accord's spec.
func FinalizeTwoPhaseThresholdTallyFromAccord(accord *TwoPhaseSealedAccord, partials []TwoPhaseThresholdPartialDecryption, talliedAt int64) (TwoPhaseThresholdAccordBundle, error) {
	_, pk, auths, err := accordThresholdPinned(accord)
	if err != nil {
		return TwoPhaseThresholdAccordBundle{}, err
	}
	return FinalizeTwoPhaseThresholdTally(accord, pk, auths, partials, talliedAt)
}

// HEDealerDisposalEvent summarizes deterministic cleanup of a ThresholdDealerHandle.
type HEDealerDisposalEvent struct {
	Provider       HEProviderIdentity `json:"provider"`
	Bits           int                `json:"bits"`
	Threshold      int                `json:"threshold"`
	Total          int                `json:"total"`
	DetachedShares int                `json:"detached_shares"`
	WipedShares    int                `json:"wiped_shares"`
	Reason         string             `json:"reason"`
}

func validateThresholdAuthorityPublics(authorities []Public, threshold, expectedTotal int) ([]ThresholdAuthority, map[string]int, error) {
	n := len(authorities)
	if threshold < 2 || n < threshold || n > he.MaxThresholdParties || (expectedTotal > 0 && n != expectedTotal) {
		return nil, nil, ErrAccordSpec
	}
	seenActor := make(map[string]bool, n)
	seenSig := make(map[string]bool, n)
	roster := make([]ThresholdAuthority, n)
	indexByActor := make(map[string]int, n)
	for i, pub := range authorities {
		if pub.Validate() != nil {
			return nil, nil, ErrAccordSpec
		}
		actor := pub.ID()
		if seenActor[actor] || seenSig[string(pub.Signing)] {
			return nil, nil, ErrAccordSpec
		}
		seenActor[actor] = true
		seenSig[string(pub.Signing)] = true
		roster[i] = ThresholdAuthority{Index: i + 1, Actor: actor, Public: cloneThresholdPublic(pub)}
		indexByActor[actor] = i + 1
	}
	return roster, indexByActor, nil
}

func cloneThresholdAuthoritySlice(roster []ThresholdAuthority) []ThresholdAuthority {
	if len(roster) == 0 {
		return nil
	}
	out := make([]ThresholdAuthority, len(roster))
	for i, a := range roster {
		out[i] = ThresholdAuthority{Index: a.Index, Actor: a.Actor, Public: cloneThresholdPublic(a.Public)}
	}
	return out
}

// ThresholdDealerHandle owns the linear setup obligation for a provider-bound
// (Threshold, Total)-Threshold Paillier ceremony.
type ThresholdDealerHandle struct {
	mu              sync.Mutex
	dealer          *he.ThresholdDealer
	provider        he.Provider
	identity        HEProviderIdentity
	bound           bool
	abortedExplicit bool
	authorities     []ThresholdAuthority
	indexByActor    map[string]int
	detached        map[string]bool
}

func newThresholdDealerHandle(p he.Provider, dealer *he.ThresholdDealer) *ThresholdDealerHandle {
	return &ThresholdDealerHandle{
		dealer:   dealer,
		provider: p,
		identity: heIdentityFromInternal(dealer.ProviderIdentity()),
		detached: make(map[string]bool),
	}
}

// BeginUnboundThresholdDealerSetup checks provider readiness BEFORE generating
// an unbound, unexposed dealer suitable for isolated pre-warming pools.
func BeginUnboundThresholdDealerSetup(providerID string, bits, threshold, total int, enforce bool) (*ThresholdDealerHandle, error) {
	p, err := resolveHEProvider(providerID)
	if err != nil {
		return nil, mapHEProviderError(err)
	}
	if bits == 0 {
		bits = he.DefaultThresholdPaillierBits
	}
	dealer, err := he.NewThresholdDealer(p, he.ThresholdParams{Bits: bits, Threshold: threshold, Total: total}, enforce)
	if err != nil {
		return nil, mapHEProviderError(err)
	}
	return newThresholdDealerHandle(p, dealer), nil
}

// BeginThresholdDealerSetup validates authorities, checks provider readiness
// BEFORE keygen, generates a threshold dealer, and binds authorities atomically.
func BeginThresholdDealerSetup(providerID string, bits, threshold int, authorities []Public, enforce bool) (*ThresholdDealerHandle, error) {
	if _, _, err := validateThresholdAuthorityPublics(authorities, threshold, len(authorities)); err != nil {
		return nil, err
	}
	h, err := BeginUnboundThresholdDealerSetup(providerID, bits, threshold, len(authorities), enforce)
	if err != nil {
		return nil, err
	}
	if err := h.BindAuthorities(authorities); err != nil {
		h.Abort()
		return nil, err
	}
	return h, nil
}

func (h *ThresholdDealerHandle) ProviderIdentity() HEProviderIdentity {
	if h == nil {
		return HEProviderIdentity{}
	}
	return h.identity
}

func (h *ThresholdDealerHandle) dealerRef() *he.ThresholdDealer {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	d := h.dealer
	h.mu.Unlock()
	return d
}

// SetDisposalHook registers a callback invoked once on completion, abort, or eviction.
func (h *ThresholdDealerHandle) SetDisposalHook(fn func(HEDealerDisposalEvent)) {
	d := h.dealerRef()
	if d == nil {
		return
	}
	if fn == nil {
		d.SetDisposalHook(nil)
		return
	}
	d.SetDisposalHook(func(ev he.DealerDisposalEvent) {
		fn(HEDealerDisposalEvent{
			Provider: heIdentityFromInternal(ev.Provider), Bits: ev.Bits, Threshold: ev.Threshold,
			Total: ev.Total, DetachedShares: ev.DetachedShares, WipedShares: ev.WipedShares, Reason: ev.Reason,
		})
	})
}

func (h *ThresholdDealerHandle) IsBound() bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.bound
}

func (h *ThresholdDealerHandle) IsExposed() bool {
	d := h.dealerRef()
	return d != nil && d.IsExposed()
}
func (h *ThresholdDealerHandle) IsAborted() bool {
	d := h.dealerRef()
	return d == nil || d.IsAborted()
}

// PublicKey marks the dealer exposed (ineligible for pool return) and returns a
// detached public threshold key handle, or nil if aborted/completed.
func (h *ThresholdDealerHandle) PublicKey() *ThresholdPublicKeyHandle {
	d := h.dealerRef()
	if d == nil {
		return nil
	}
	pk := d.PublicKey()
	if pk == nil {
		return nil
	}
	return &ThresholdPublicKeyHandle{pk: pk}
}

// BindAuthorities performs the one-time unbound -> bound transition.
func (h *ThresholdDealerHandle) BindAuthorities(authorities []Public) error {
	if h == nil {
		return ErrHEKeyWiped
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dealer == nil || h.dealer.IsAborted() {
		return ErrHEKeyWiped
	}
	if h.bound {
		return ErrHEDealerAlreadyBound
	}
	params := h.dealer.Params()
	roster, idxMap, err := validateThresholdAuthorityPublics(authorities, params.Threshold, params.Total)
	if err != nil {
		return err
	}
	if err := h.dealer.Bind(); err != nil {
		return mapHEProviderError(err)
	}
	h.authorities = roster
	h.indexByActor = idxMap
	h.bound = true
	return nil
}

// Authorities returns a detached copy of the bound authority roster.
func (h *ThresholdDealerHandle) Authorities() ([]ThresholdAuthority, error) {
	if h == nil {
		return nil, ErrHEKeyWiped
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.abortedExplicit {
		return nil, ErrHEKeyWiped
	}
	if !h.bound {
		if h.dealer == nil || h.dealer.IsAborted() {
			return nil, ErrHEKeyWiped
		}
		return nil, ErrHEDealerUnbound
	}
	return cloneThresholdAuthoritySlice(h.authorities), nil
}

// DetachShare transfers single-owner custody of actor's verifiable secret share
// out of the dealer after verifying the share through the bound provider.
func (h *ThresholdDealerHandle) DetachShare(actor string) (*ThresholdShareHandle, error) {
	if h == nil {
		return nil, ErrHEKeyWiped
	}
	h.mu.Lock()
	if h.dealer == nil || h.dealer.IsAborted() {
		h.mu.Unlock()
		return nil, ErrHEKeyWiped
	}
	if !h.bound {
		h.mu.Unlock()
		return nil, ErrHEDealerUnbound
	}
	idx, ok := h.indexByActor[actor]
	if !ok {
		h.mu.Unlock()
		return nil, ErrTwoPhaseAuthority
	}
	if h.detached[actor] {
		h.mu.Unlock()
		return nil, ErrHEKeyWiped
	}
	sh, err := h.dealer.DetachShare(idx)
	if err != nil {
		h.mu.Unlock()
		return nil, mapHEProviderError(err)
	}
	h.detached[actor] = true
	authPub := cloneThresholdPublic(h.authorities[idx-1].Public)
	p, id, d := h.provider, h.identity, h.dealer
	h.mu.Unlock()

	abortShare := func(reason string, retErr error) (*ThresholdShareHandle, error) {
		sh.Wipe()
		h.mu.Lock()
		h.abortedExplicit = true
		h.mu.Unlock()
		d.AbortWithReason(reason)
		return nil, retErr
	}
	if !sh.ProviderIdentity().Equal(p.Capabilities().Identity) {
		return abortShare("provider_mismatch", ErrHEProviderMismatch)
	}
	if err := p.VerifyKeyShare(sh.Public, sh); err != nil {
		return abortShare("share_verify_failed", mapHEProviderError(err))
	}

	return &ThresholdShareHandle{provider: p, identity: id, index: idx, actor: actor, public: authPub, share: sh}, nil
}

func (h *ThresholdDealerHandle) Remaining() int {
	if d := h.dealerRef(); d != nil {
		return d.Remaining()
	}
	return 0
}

// Abort idempotently revokes and wipes all remaining undetached shares.
func (h *ThresholdDealerHandle) Abort() {
	if h == nil {
		return
	}
	h.mu.Lock()
	d := h.dealer
	if d == nil || d.Remaining() > 0 {
		h.abortedExplicit = true
	}
	h.mu.Unlock()
	if d != nil {
		d.Abort()
	}
}

func (h *ThresholdDealerHandle) String() string   { return heRedactedDealerString }
func (h *ThresholdDealerHandle) GoString() string { return heRedactedDealerString }
func (h *ThresholdDealerHandle) MarshalText() ([]byte, error) {
	return nil, errors.New("nex: threshold dealer handle cannot be serialized")
}
func (h *ThresholdDealerHandle) MarshalJSON() ([]byte, error) {
	return nil, errors.New("nex: threshold dealer handle cannot be serialized")
}

// ThresholdShareHandle owns one authority's isolated threshold secret share
// with provider-bound partial decryption and concurrency-safe revoke+drain+wipe.
type ThresholdShareHandle struct {
	mu       sync.RWMutex
	provider he.Provider
	identity HEProviderIdentity
	index    int
	actor    string
	public   Public
	share    *he.ThresholdKeyShare
	wiped    atomic.Bool
	wipeOnce sync.Once
}

func (s *ThresholdShareHandle) ProviderIdentity() HEProviderIdentity {
	if s == nil {
		return HEProviderIdentity{}
	}
	return s.identity
}

func (s *ThresholdShareHandle) Index() int {
	if s == nil {
		return 0
	}
	return s.index
}

func (s *ThresholdShareHandle) Actor() string {
	if s == nil {
		return ""
	}
	return s.actor
}

func (s *ThresholdShareHandle) Public() Public {
	if s == nil {
		return Public{}
	}
	return cloneThresholdPublic(s.public)
}

func (s *ThresholdShareHandle) IsWiped() bool {
	if s == nil || s.wiped.Load() {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.share == nil || s.share.IsWiped()
}

func buildThresholdPartialRequests(snap TwoPhaseThresholdSnapshot, canonRoster []ThresholdAuthority) []he.ThresholdPartialRequest {
	totalSlots := 0
	for _, agg := range snap.Aggregates {
		totalSlots += 4 + 2*len(agg.RoleAggregates)
	}
	reqs := make([]he.ThresholdPartialRequest, 0, totalSlots)
	ctx := func(optID, slot string) []byte {
		return twoPhaseThresholdContextDigest(snap.SpecDigest, canonRoster, snap.AccordID, snap.FreezeCommitmentDigest, snap.AggregateDigest, optID, slot)
	}
	for _, agg := range snap.Aggregates {
		reqs = append(reqs,
			he.ThresholdPartialRequest{Ciphertext: agg.ApproveCountCT, ContextDigest: ctx(agg.OptionID, thresholdSlotApproveCount)},
			he.ThresholdPartialRequest{Ciphertext: agg.ApproveWeightCT, ContextDigest: ctx(agg.OptionID, thresholdSlotApproveWeight)},
			he.ThresholdPartialRequest{Ciphertext: agg.DissentCountCT, ContextDigest: ctx(agg.OptionID, thresholdSlotDissentCount)},
			he.ThresholdPartialRequest{Ciphertext: agg.DissentWeightCT, ContextDigest: ctx(agg.OptionID, thresholdSlotDissentWeight)},
		)
		for _, ra := range agg.RoleAggregates {
			reqs = append(reqs,
				he.ThresholdPartialRequest{Ciphertext: ra.ApproveCountCT, ContextDigest: ctx(agg.OptionID, "role:"+ra.Role+":count")},
				he.ThresholdPartialRequest{Ciphertext: ra.ApproveWeightCT, ContextDigest: ctx(agg.OptionID, "role:"+ra.Role+":weight")},
			)
		}
	}
	return reqs
}

func assembleThresholdPartialOptions(snap TwoPhaseThresholdSnapshot, batchShares []*he.ThresholdPartialShare) ([]TwoPhaseThresholdOptionPartialShare, error) {
	optShares := make([]TwoPhaseThresholdOptionPartialShare, len(snap.Aggregates))
	pos := 0
	for i, agg := range snap.Aggregates {
		if pos+4 > len(batchShares) || batchShares[pos] == nil || batchShares[pos+1] == nil || batchShares[pos+2] == nil || batchShares[pos+3] == nil {
			return nil, ErrThresholdPartialProof
		}
		os := TwoPhaseThresholdOptionPartialShare{
			OptionID: agg.OptionID, ApproveCountShare: *batchShares[pos], ApproveWeightShare: *batchShares[pos+1],
			DissentCountShare: *batchShares[pos+2], DissentWeightShare: *batchShares[pos+3],
		}
		pos += 4
		if len(agg.RoleAggregates) > 0 {
			os.RoleShares = make([]TwoPhaseThresholdRolePartialShare, len(agg.RoleAggregates))
			for j, ra := range agg.RoleAggregates {
				if pos+2 > len(batchShares) || batchShares[pos] == nil || batchShares[pos+1] == nil {
					return nil, ErrThresholdPartialProof
				}
				os.RoleShares[j] = TwoPhaseThresholdRolePartialShare{
					Role: ra.Role, ApproveCountShare: *batchShares[pos], ApproveWeightShare: *batchShares[pos+1],
				}
				pos += 2
			}
		}
		optShares[i] = os
	}
	if pos != len(batchShares) {
		return nil, ErrThresholdPartialProof
	}
	return optShares, nil
}

// ComputePartial verifies auth matches this handle's authority, delegates
// partial decryption through the bound HE provider, and signs the bundle.
func (s *ThresholdShareHandle) ComputePartial(roster []ThresholdAuthority, snap TwoPhaseThresholdSnapshot, auth Identity, createdAt int64) (TwoPhaseThresholdPartialDecryption, error) {
	if s == nil || s.wiped.Load() {
		return TwoPhaseThresholdPartialDecryption{}, ErrHEKeyWiped
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.wiped.Load() || s.share == nil || s.share.IsWiped() || s.provider == nil {
		return TwoPhaseThresholdPartialDecryption{}, ErrHEKeyWiped
	}
	if createdAt <= 0 || !protocolHash(snap.SpecDigest) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseTally
	}
	authPub, err := auth.Public()
	if err != nil || len(auth.Signing) != ed25519.PrivateKeySize {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseSignature
	}
	if authPub.ID() != s.actor || !bytes.Equal(authPub.Signing, s.public.Signing) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseAuthority
	}

	canonRoster, err := validateThresholdAuthorityRoster(s.share.Public, roster)
	if err != nil {
		return TwoPhaseThresholdPartialDecryption{}, err
	}
	authEntry, ok := findTwoPhaseThresholdAuthority(canonRoster, s.index)
	if !ok || authEntry.Actor != s.actor || !bytes.Equal(authEntry.Public.Signing, authPub.Signing) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseAuthority
	}
	if snap.AggregateDigest == "" || snap.AggregateDigest != computeTwoPhaseThresholdAggregateDigest(snap) {
		return TwoPhaseThresholdPartialDecryption{}, ErrTwoPhaseTally
	}

	reqs := buildThresholdPartialRequests(snap, canonRoster)
	batchShares, err := s.provider.PartialDecryptBatch(s.share, reqs)
	if err != nil {
		if errors.Is(err, he.ErrKeyWiped) || errors.Is(err, he.ErrProviderMismatch) {
			return TwoPhaseThresholdPartialDecryption{}, mapHEProviderError(err)
		}
		return TwoPhaseThresholdPartialDecryption{}, ErrThresholdPartialProof
	}
	optShares, err := assembleThresholdPartialOptions(snap, batchShares)
	if err != nil {
		return TwoPhaseThresholdPartialDecryption{}, err
	}

	signPayload := twoPhaseThresholdPartialSignPayload{
		AccordID: snap.AccordID, SpecDigest: snap.SpecDigest,
		FreezeCommitmentDigest: snap.FreezeCommitmentDigest, AggregateDigest: snap.AggregateDigest,
		AuthorityIndex: s.index, AuthorityActor: authEntry.Actor,
		CreatedAt: createdAt, Options: optShares,
	}
	sig, err := twoPhaseSign(auth, TwoPhaseThresholdPartialSignDomain, signPayload)
	if err != nil {
		return TwoPhaseThresholdPartialDecryption{}, err
	}
	return TwoPhaseThresholdPartialDecryption{
		AccordID: signPayload.AccordID, SpecDigest: signPayload.SpecDigest,
		FreezeCommitmentDigest: signPayload.FreezeCommitmentDigest, AggregateDigest: signPayload.AggregateDigest,
		AuthorityIndex: s.index, AuthorityActor: authEntry.Actor,
		CreatedAt: createdAt, Options: optShares, Signature: sig,
	}, nil
}

// Wipe revokes future calls, drains any active borrow, and zeroes the secret share once.
func (s *ThresholdShareHandle) Wipe() {
	if s == nil {
		return
	}
	s.wipeOnce.Do(func() {
		s.wiped.Store(true)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.share != nil {
			s.share.Wipe()
			s.share = nil
		}
		s.provider = nil
	})
}

func (s *ThresholdShareHandle) String() string   { return heRedactedShareString }
func (s *ThresholdShareHandle) GoString() string { return heRedactedShareString }
func (s *ThresholdShareHandle) MarshalText() ([]byte, error) {
	return nil, errors.New("nex: threshold share handle cannot be serialized")
}
func (s *ThresholdShareHandle) MarshalJSON() ([]byte, error) {
	return nil, errors.New("nex: threshold share handle cannot be serialized")
}

func wrapProviderPaillierKey(p he.Provider, pk *he.Paillier) (*SealedTallyKey, error) {
	if pk == nil || !pk.ProviderIdentity().Equal(p.Capabilities().Identity) {
		if pk != nil {
			pk.Wipe()
		}
		return nil, ErrHEProviderMismatch
	}
	return &SealedTallyKey{p: pk}, nil
}

func checkHEProviderOps(p he.Provider, ops he.SecretOp, bits int, enforce bool) error {
	return mapHEProviderError(he.CheckEnforcementReady(p, he.ReadinessRequest{
		RequiredOps: ops, ModulusBits: bits, Enforce: enforce,
	}))
}

// NewSealedTallyKeyWithProvider checks provider readiness BEFORE generating a
// single-authority Paillier tally key bound immutably to providerID.
func NewSealedTallyKeyWithProvider(providerID string, bits int, enforce bool) (*SealedTallyKey, error) {
	p, err := resolveHEProvider(providerID)
	if err != nil {
		return nil, mapHEProviderError(err)
	}
	if bits == 0 {
		bits = he.DefaultPaillierBits
	}
	if err := checkHEProviderOps(p, he.OpPaillierKeyGen|he.OpPaillierDecryptAndProve, bits, enforce); err != nil {
		return nil, err
	}
	pk, err := p.GeneratePaillier(bits)
	if err != nil {
		return nil, mapHEProviderError(err)
	}
	return wrapProviderPaillierKey(p, pk)
}

func (k *SealedTallyKey) ProviderIdentity() HEProviderIdentity {
	if k == nil || k.p == nil {
		return HEProviderIdentity{}
	}
	return heIdentityFromInternal(k.p.ProviderIdentity())
}

func (k *SealedTallyKey) MarkExposed() {
	if k != nil && k.p != nil {
		k.p.MarkExposed()
	}
}

func (k *SealedTallyKey) IsExposed() bool { return k != nil && k.p != nil && k.p.IsExposed() }
func (k *SealedTallyKey) IsWiped() bool   { return k == nil || k.p == nil || k.p.IsWiped() }

func (k *SealedTallyKey) Bits() int {
	if k == nil || k.p == nil {
		return 0
	}
	return k.p.KeySize()
}

// PublicKeyExposed marks k exposed and returns its canonical public modulus bytes.
func (k *SealedTallyKey) PublicKeyExposed() []byte {
	if k == nil || k.p == nil || k.p.IsWiped() {
		return nil
	}
	k.p.MarkExposed()
	return k.PublicKey()
}

// Wipe revokes access, drains active decrypt borrows, and zeroes private factors.
func (k *SealedTallyKey) Wipe() {
	if k != nil && k.p != nil {
		k.p.Wipe()
	}
}

// EncryptTwoPhaseSealedBallotWithProvider checks provider readiness for
// OpPaillierEncrypt|OpPaillierProveBit BEFORE encrypting through
// provider.EncryptAndProveBallot (keeping all blinding scalars inside provider).
func EncryptTwoPhaseSealedBallotWithProvider(providerID string, enforce bool, spec TwoPhaseSealedAccordSpec, freeze FreezeOptionsCommitment, voter Identity, choices map[string]BallotPosition, rationaleHash string, castAt int64) (TwoPhaseSealedBallot, error) {
	p, err := resolveHEProvider(providerID)
	if err != nil {
		return TwoPhaseSealedBallot{}, mapHEProviderError(err)
	}
	specDigest, pub, err := spec.specDigestWithPublic()
	if err != nil {
		return TwoPhaseSealedBallot{}, err
	}
	if err := checkHEProviderOps(p, he.OpPaillierEncrypt|he.OpPaillierProveBit, pub.KeySize(), enforce); err != nil {
		return TwoPhaseSealedBallot{}, err
	}

	specDigestHex := hex.EncodeToString(specDigest[:])
	if freeze.AccordID != spec.AccordID || freeze.SpecDigest != specDigestHex || len(freeze.Options) == 0 || castAt <= 0 || !protocolHash(rationaleHash) {
		return TwoPhaseSealedBallot{}, ErrTwoPhaseBallot
	}
	expectedDigest, err := ComputeFreezeOptionsCommitment(freeze.AccordID, specDigest, freeze.Options, freeze.ProposalCount, freeze.FreezeTimestamp)
	if err != nil || expectedDigest != freeze.CommitmentDigest {
		return TwoPhaseSealedBallot{}, ErrTwoPhaseFreezeMismatch
	}
	vPub, err := voter.Public()
	if err != nil {
		return TwoPhaseSealedBallot{}, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}

	declared := make(map[string]bool, len(freeze.Options))
	for _, opt := range freeze.Options {
		declared[opt.ID] = true
	}
	approveTotal := 0
	for optID, pos := range choices {
		if !declared[optID] || !allowedBallotPosition(pos) {
			return TwoPhaseSealedBallot{}, ErrTwoPhaseBallot
		}
		if pos == BallotApprove {
			approveTotal++
		}
	}
	if spec.BallotMode == BallotSingleChoice && approveTotal > 1 {
		return TwoPhaseSealedBallot{}, ErrTwoPhaseEquivocation
	}

	voterID := vPub.ID()
	contextDigest := TwoPhaseBallotContextDigest(spec.AccordID, specDigest, freeze.CommitmentDigest)
	encReq := he.BallotEncryptRequest{
		Options:      make([]he.BallotOptionEncryptSpec, len(freeze.Options)),
		SingleChoice: spec.BallotMode == BallotSingleChoice,
	}
	for i, opt := range freeze.Options {
		pos := BallotAbstain
		if chosen, ok := choices[opt.ID]; ok {
			pos = chosen
		}
		var appBit, disBit int
		switch pos {
		case BallotApprove:
			appBit = 1
		case BallotDissent:
			disBit = 1
		}
		encReq.Options[i] = he.BallotOptionEncryptSpec{
			ApproveBit: appBit, DissentBit: disBit,
			ApproveDomain:   twoPhaseCDS94Domain(spec.AccordID, contextDigest, voterID, opt.ID, sealedSlotApprove),
			DissentDomain:   twoPhaseCDS94Domain(spec.AccordID, contextDigest, voterID, opt.ID, sealedSlotDissent),
			ExclusiveDomain: twoPhaseCDS94Domain(spec.AccordID, contextDigest, voterID, opt.ID, sealedSlotExclusive),
		}
	}
	if encReq.SingleChoice {
		encReq.SingleChoiceDomain = twoPhaseCDS94Domain(spec.AccordID, contextDigest, voterID, "", sealedSlotSingleChoice)
	}

	encRes, err := p.EncryptAndProveBallot(pub, encReq)
	if err != nil {
		return TwoPhaseSealedBallot{}, mapHEProviderError(err)
	}
	if encRes == nil || len(encRes.Options) != len(freeze.Options) {
		return TwoPhaseSealedBallot{}, ErrTwoPhaseBallot
	}

	outOpts := make([]SealedOptionBallot, len(freeze.Options))
	for i, opt := range freeze.Options {
		r := encRes.Options[i]
		outOpts[i] = SealedOptionBallot{
			OptionID: opt.ID, ApproveCT: slices.Clone(r.ApproveCT), ApproveProof: slices.Clone(r.ApproveProof),
			DissentCT: slices.Clone(r.DissentCT), DissentProof: slices.Clone(r.DissentProof),
			ExclusiveProof: slices.Clone(r.ExclusiveProof),
		}
	}

	payload := SealedBallotPayload{
		Options:           outOpts,
		SingleChoiceProof: slices.Clone(encRes.SingleChoiceProof),
		RationaleHash:     rationaleHash,
	}
	signPayload := twoPhaseBallotSignPayload{
		AccordID: spec.AccordID, SpecDigest: specDigestHex,
		FreezeCommitmentDigest: freeze.CommitmentDigest, ContextDigest: contextDigest,
		VoterID: voterID, Ballot: payload, CastAt: castAt,
	}
	sig, err := twoPhaseSign(voter, TwoPhaseBallotSignDomain, signPayload)
	if err != nil {
		return TwoPhaseSealedBallot{}, err
	}
	return TwoPhaseSealedBallot{
		AccordID: signPayload.AccordID, SpecDigest: signPayload.SpecDigest,
		FreezeCommitmentDigest: signPayload.FreezeCommitmentDigest, ContextDigest: signPayload.ContextDigest,
		VoterID: signPayload.VoterID, Ballot: payload, CastAt: castAt, Signature: sig,
	}, nil
}

// TallyTwoPhaseSealedAccordWithProvider enforces provider identity binding and
// readiness for OpPaillierDecryptAndProve BEFORE decrypting accord's aggregates
// through provider.DecryptAndProve.
func TallyTwoPhaseSealedAccordWithProvider(accord *TwoPhaseSealedAccord, providerID string, enforce bool, authority Identity, tallyKey *SealedTallyKey, talliedAt int64) (TwoPhaseTallyResult, error) {
	if accord == nil {
		return TwoPhaseTallyResult{}, ErrTwoPhaseSpec
	}
	if tallyKey == nil || tallyKey.p == nil || tallyKey.IsWiped() {
		return TwoPhaseTallyResult{}, ErrHEKeyWiped
	}
	p, err := resolveHEProvider(providerID)
	if err != nil {
		return TwoPhaseTallyResult{}, mapHEProviderError(err)
	}
	keyID := tallyKey.p.ProviderIdentity()
	provID := p.Capabilities().Identity
	if (keyID.IsZero() && enforce) || (!keyID.IsZero() && !keyID.Equal(provID)) {
		return TwoPhaseTallyResult{}, ErrHEProviderMismatch
	}
	if err := checkHEProviderOps(p, he.OpPaillierDecryptAndProve, tallyKey.p.KeySize(), enforce); err != nil {
		return TwoPhaseTallyResult{}, err
	}

	accord.mu.Lock()
	defer accord.mu.Unlock()

	if accord.spec.ThresholdPublicKey != nil {
		return TwoPhaseTallyResult{}, ErrTwoPhaseAuthority
	}
	if accord.phase != TwoPhaseSealedVoting || accord.freeze == nil {
		return TwoPhaseTallyResult{}, ErrTwoPhasePhase
	}
	if talliedAt <= 0 || talliedAt < accord.freeze.FreezeTimestamp {
		return TwoPhaseTallyResult{}, ErrTwoPhaseTally
	}
	for _, b := range accord.ballots {
		if b.CastAt > talliedAt {
			return TwoPhaseTallyResult{}, ErrTwoPhaseTally
		}
	}
	pub, err := authority.Public()
	if err != nil {
		return TwoPhaseTallyResult{}, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}
	reg, ok := accord.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || pub.ID() != accord.spec.TallyAuthority {
		return TwoPhaseTallyResult{}, ErrTwoPhaseAuthority
	}
	if !bytes.Equal(tallyKey.publicKeyBytes(), accord.spec.PaillierPublicKey) {
		return TwoPhaseTallyResult{}, ErrTwoPhaseAuthority
	}
	tallyKey.MarkExposed()

	aggs, partCount, partWeight, err := computeTwoPhaseAggregates(accord.spec, accord.freeze.Options, accord.voters, accord.ballots, accord.pubKey)
	if err != nil {
		return TwoPhaseTallyResult{}, err
	}

	type decryptJob struct {
		ct    []byte
		val   uint64
		proof []byte
	}
	jobs := make([]decryptJob, 0, len(aggs)*4)
	for _, agg := range aggs {
		jobs = append(jobs,
			decryptJob{ct: agg.approveCountCT},
			decryptJob{ct: agg.approveWeightCT},
			decryptJob{ct: agg.dissentCountCT},
			decryptJob{ct: agg.dissentWeightCT},
		)
		for _, req := range agg.requiredRoles {
			jobs = append(jobs, decryptJob{ct: agg.roleCountCT[req.Role]}, decryptJob{ct: agg.roleWeightCT[req.Role]})
		}
	}

	if err := runParallelOrdered(len(jobs), 0, func(idx int) error {
		m, pf, err := p.DecryptAndProve(tallyKey.p, jobs[idx].ct)
		if err != nil {
			if errors.Is(err, he.ErrKeyWiped) || errors.Is(err, he.ErrProviderMismatch) {
				return mapHEProviderError(err)
			}
			return ErrTwoPhaseTally
		}
		if m == nil || !m.IsUint64() {
			return ErrTwoPhaseTally
		}
		jobs[idx].val, jobs[idx].proof = m.Uint64(), pf
		return nil
	}); err != nil {
		return TwoPhaseTallyResult{}, err
	}

	optProofs := make([]SealedOptionTallyProof, len(aggs))
	pos := 0
	for i, agg := range aggs {
		op := SealedOptionTallyProof{
			OptionID:     agg.optionID,
			ApproveCount: jobs[pos].val, ApproveCountProof: jobs[pos].proof,
			ApproveWeight: jobs[pos+1].val, ApproveWeightProof: jobs[pos+1].proof,
			DissentCount: jobs[pos+2].val, DissentCountProof: jobs[pos+2].proof,
			DissentWeight: jobs[pos+3].val, DissentWeightProof: jobs[pos+3].proof,
		}
		pos += 4
		if len(agg.requiredRoles) > 0 {
			op.RoleTallies = make([]SealedRoleTallyProof, len(agg.requiredRoles))
			for j, req := range agg.requiredRoles {
				op.RoleTallies[j] = SealedRoleTallyProof{
					Role:         req.Role,
					ApproveCount: jobs[pos].val, ApproveCountProof: jobs[pos].proof,
					ApproveWeight: jobs[pos+1].val, ApproveWeightProof: jobs[pos+1].proof,
				}
				pos += 2
			}
		}
		optProofs[i] = op
	}

	tallyProof := SealedTallyProof{Options: optProofs}
	govFactsSlice := make([]GovernanceEvidenceFact, 0, len(accord.govFacts))
	for _, gf := range accord.govFacts {
		govFactsSlice = append(govFactsSlice, gf)
	}
	factSet, err := NewGovernanceEvidenceSet(accord.spec.evidenceScope(), govFactsSlice...)
	if err != nil {
		return TwoPhaseTallyResult{}, err
	}
	tallies, winnerID, deadlock := evaluateTwoPhaseOutcome(accord.spec, accord.freeze.Options, tallyProof, partCount, partWeight, factSet)

	payload := twoPhaseTallySignPayload{
		AccordID: accord.spec.AccordID, SpecDigest: accord.specDigestHex,
		FreezeCommitmentDigest: accord.freeze.CommitmentDigest, TallyAuthority: pub.ID(),
		ParticipatingCount: partCount, ParticipatingWeight: partWeight,
		Proof: tallyProof, OptionTallies: tallies,
		WinningOptionID: winnerID, DeadlockReason: deadlock, TalliedAt: talliedAt,
	}
	sig, err := twoPhaseSign(authority, TwoPhaseTallySignDomain, payload)
	if err != nil {
		return TwoPhaseTallyResult{}, err
	}
	res := TwoPhaseTallyResult{
		AccordID: payload.AccordID, SpecDigest: payload.SpecDigest,
		FreezeCommitmentDigest: payload.FreezeCommitmentDigest, TallyAuthority: payload.TallyAuthority,
		ParticipatingCount: payload.ParticipatingCount, ParticipatingWeight: payload.ParticipatingWeight,
		Proof: payload.Proof, OptionTallies: payload.OptionTallies,
		WinningOptionID: payload.WinningOptionID, DeadlockReason: payload.DeadlockReason,
		TalliedAt: payload.TalliedAt, Signature: sig,
	}
	accord.tally = &res
	accord.phase = TwoPhaseTallied
	return cloneTwoPhaseTallyResult(res), nil
}

// HEKeyPoolStats summarizes bounded HE custody pool capacity and disposal counts.
type HEKeyPoolStats struct {
	Available        int  `json:"available"`
	Buckets          int  `json:"buckets"`
	MaxPerBucket     int  `json:"max_per_bucket"`
	MaxBuckets       int  `json:"max_buckets"`
	WipedOnOverflow  int  `json:"wiped_on_overflow"`
	WipedOnReconfig  int  `json:"wiped_on_reconfig"`
	WipedOnClose     int  `json:"wiped_on_close"`
	RejectedExposed  int  `json:"rejected_exposed"`
	RejectedMismatch int  `json:"rejected_mismatch"`
	RejectedWiped    int  `json:"rejected_wiped"`
	Closed           bool `json:"closed"`
}

// SealedTallyKeyPool caches unused, unexposed Paillier keys isolated by
// {ProviderIdentity, Bits} and wipes synchronously on reject/overflow/reconfig/close.
type SealedTallyKeyPool struct {
	inner *he.PaillierKeyPool
}

func NewSealedTallyKeyPool(maxPerBucket, maxBuckets int) *SealedTallyKeyPool {
	return &SealedTallyKeyPool{inner: he.NewPaillierKeyPool(maxPerBucket, maxBuckets)}
}

func (pool *SealedTallyKeyPool) Warm(providerID string, bits, count int, enforce bool) error {
	if pool == nil || pool.inner == nil {
		return ErrHEPoolClosed
	}
	p, err := resolveHEProvider(providerID)
	if err != nil {
		return mapHEProviderError(err)
	}
	return mapHEProviderError(pool.inner.Warm(p, bits, count, enforce))
}

func (pool *SealedTallyKeyPool) Acquire(providerID string, bits int, enforce bool) (*SealedTallyKey, error) {
	p, err := resolveHEProvider(providerID)
	if err != nil {
		return nil, mapHEProviderError(err)
	}
	var inner *he.PaillierKeyPool
	if pool != nil {
		inner = pool.inner
	}
	pk, err := inner.Acquire(p, bits, enforce)
	if err != nil {
		return nil, mapHEProviderError(err)
	}
	return wrapProviderPaillierKey(p, pk)
}

// Release returns an unused, unexposed key to its isolated bucket or wipes it
// synchronously on exposure, mismatch, overflow, or closed pool.
func (pool *SealedTallyKeyPool) Release(providerID string, key *SealedTallyKey) error {
	if key == nil {
		return nil
	}
	if key.p == nil {
		return ErrHEKeyWiped
	}
	p, err := resolveHEProvider(providerID)
	if err != nil {
		key.p.Wipe()
		return mapHEProviderError(err)
	}
	if pool == nil || pool.inner == nil {
		key.p.Wipe()
		return nil
	}
	innerKey := key.p
	if innerKey.IsWiped() || innerKey.IsExposed() || !innerKey.ProviderIdentity().Equal(p.Capabilities().Identity) {
		return mapHEProviderError(pool.inner.Release(p, innerKey))
	}
	// Relinquish caller ownership BEFORE innerKey becomes visible in pool.
	key.p = nil
	return mapHEProviderError(pool.inner.Release(p, innerKey))
}

func (pool *SealedTallyKeyPool) Reconfigure(maxPerBucket, maxBuckets int) {
	if pool != nil && pool.inner != nil {
		pool.inner.Reconfigure(maxPerBucket, maxBuckets)
	}
}

func (pool *SealedTallyKeyPool) Close() {
	if pool != nil && pool.inner != nil {
		pool.inner.Close()
	}
}

func (pool *SealedTallyKeyPool) AvailableFor(id HEProviderIdentity, bits int) int {
	if pool == nil || pool.inner == nil {
		return 0
	}
	return pool.inner.AvailableFor(heIdentityToInternal(id), bits)
}

func (pool *SealedTallyKeyPool) Stats() HEKeyPoolStats {
	if pool == nil || pool.inner == nil {
		return HEKeyPoolStats{}
	}
	return HEKeyPoolStats(pool.inner.Stats())
}

// ThresholdDealerPool caches unbound, unexposed ThresholdDealerHandles isolated
// by {ProviderIdentity, Bits, Threshold, Total}.
type ThresholdDealerPool struct {
	inner *he.ThresholdDealerPool
}

func NewThresholdDealerPool(maxPerBucket, maxBuckets int) *ThresholdDealerPool {
	return &ThresholdDealerPool{inner: he.NewThresholdDealerPool(maxPerBucket, maxBuckets)}
}

func (pool *ThresholdDealerPool) Warm(providerID string, bits, threshold, total, count int, enforce bool) error {
	if pool == nil || pool.inner == nil {
		return ErrHEPoolClosed
	}
	p, err := resolveHEProvider(providerID)
	if err != nil {
		return mapHEProviderError(err)
	}
	return mapHEProviderError(pool.inner.Warm(p, he.ThresholdParams{Bits: bits, Threshold: threshold, Total: total}, count, enforce))
}

func (pool *ThresholdDealerPool) Acquire(providerID string, bits, threshold, total int, enforce bool) (*ThresholdDealerHandle, error) {
	p, err := resolveHEProvider(providerID)
	if err != nil {
		return nil, mapHEProviderError(err)
	}
	var inner *he.ThresholdDealerPool
	if pool != nil {
		inner = pool.inner
	}
	dealer, err := inner.Acquire(p, he.ThresholdParams{Bits: bits, Threshold: threshold, Total: total}, enforce)
	if err != nil {
		return nil, mapHEProviderError(err)
	}
	return newThresholdDealerHandle(p, dealer), nil
}

// Release returns an unbound, unexposed dealer to its isolated bucket or
// synchronously aborts/wipes it on binding, exposure, mismatch, overflow, or close.
func (pool *ThresholdDealerPool) Release(providerID string, h *ThresholdDealerHandle) error {
	if h == nil {
		return nil
	}
	p, err := resolveHEProvider(providerID)
	if err != nil {
		h.Abort()
		return mapHEProviderError(err)
	}
	h.mu.Lock()
	d := h.dealer
	if d == nil {
		h.mu.Unlock()
		return ErrHEKeyWiped
	}
	if pool == nil || pool.inner == nil {
		h.abortedExplicit = true
		h.mu.Unlock()
		d.Abort()
		return nil
	}
	if d.IsAborted() || h.bound || d.IsExposed() || d.Remaining() != d.Params().Total || !d.ProviderIdentity().Equal(p.Capabilities().Identity) {
		h.abortedExplicit = true
		h.mu.Unlock()
		return mapHEProviderError(pool.inner.Release(p, d))
	}
	// Relinquish caller ownership BEFORE d becomes visible in pool.
	h.dealer = nil
	h.mu.Unlock()
	return mapHEProviderError(pool.inner.Release(p, d))
}

func (pool *ThresholdDealerPool) Reconfigure(maxPerBucket, maxBuckets int) {
	if pool != nil && pool.inner != nil {
		pool.inner.Reconfigure(maxPerBucket, maxBuckets)
	}
}

func (pool *ThresholdDealerPool) Close() {
	if pool != nil && pool.inner != nil {
		pool.inner.Close()
	}
}

func (pool *ThresholdDealerPool) AvailableFor(id HEProviderIdentity, bits, threshold, total int) int {
	if pool == nil || pool.inner == nil {
		return 0
	}
	return pool.inner.AvailableFor(heIdentityToInternal(id), he.ThresholdParams{Bits: bits, Threshold: threshold, Total: total})
}

func (pool *ThresholdDealerPool) Stats() HEKeyPoolStats {
	if pool == nil || pool.inner == nil {
		return HEKeyPoolStats{}
	}
	return HEKeyPoolStats(pool.inner.Stats())
}
