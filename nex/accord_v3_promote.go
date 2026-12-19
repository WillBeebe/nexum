package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

// AccordV3PromotionPolicyDomain domain-separates the policy hash committing a
// promoted Stage-2 sealed Accord back to its verified Stage-1 public Accord.
const AccordV3PromotionPolicyDomain = "nexum/v3/accord-promotion/policy/v3\x00"

// AccordPromotionLineage commits the immutable Stage-1 public source identity,
// terminal head, outcome hash, source policy hash, and frozen option IDs into
// the promoted Stage-2 TwoPhaseSealedAccordSpec.
type AccordPromotionLineage struct {
	WireGeneration    int      `json:"wire_generation"`
	WireSchema        string   `json:"wire_schema"`
	WireKind          WireKind `json:"wire_kind"`
	SourceAccordID    string   `json:"source_accord_id"`
	SourceSpecDigest  string   `json:"source_spec_digest"`
	SourceHead        string   `json:"source_head"`
	SourceOutcomeHash string   `json:"source_outcome_hash"`
	SourcePolicyHash  string   `json:"source_policy_hash"`
	FrozenOptionIDs   []string `json:"frozen_option_ids"`
}

// Validate checks structural and canonical-sorting invariants on l.
func (l AccordPromotionLineage) Validate() error {
	if err := ValidateWireHeaderV3(l.WireGeneration, l.WireSchema, l.WireKind, WireKindAccordPromotionV3); err != nil {
		return fmt.Errorf("%w: %w", ErrGovernancePromotion, err)
	}
	if !validAccordID(l.SourceAccordID) || !protocolHash(l.SourceSpecDigest) ||
		!protocolHash(l.SourceHead) || !protocolHash(l.SourceOutcomeHash) || !protocolHash(l.SourcePolicyHash) {
		return fmt.Errorf("%w: invalid promotion lineage digests", ErrGovernancePromotion)
	}
	if len(l.FrozenOptionIDs) == 0 || !uniqueStrings(l.FrozenOptionIDs, maxAccordOptions, validAccordID) {
		return fmt.Errorf("%w: invalid frozen_option_ids", ErrGovernancePromotion)
	}
	for i := 1; i < len(l.FrozenOptionIDs); i++ {
		if l.FrozenOptionIDs[i-1] >= l.FrozenOptionIDs[i] {
			return fmt.Errorf("%w: frozen_option_ids must be canonically sorted", ErrGovernancePromotion)
		}
	}
	return nil
}

// ComputeV3PromotionPolicyHash returns the deterministic SHA-256 policy hash
// binding l into the target Accord's PolicyHash.
func ComputeV3PromotionPolicyHash(l AccordPromotionLineage) (string, error) {
	if err := l.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(struct {
		Domain  string                 `json:"domain"`
		Lineage AccordPromotionLineage `json:"lineage"`
	}{
		Domain:  AccordV3PromotionPolicyDomain,
		Lineage: l,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// PromotePublicAccordV3Request configures promotion of a verified terminal V3
// public Accord into a fixed-option V3 TwoPhaseSealedAccord (default privacy:
// two_phase_sealed; retired sealed_paillier and unsupported vetoes fail closed).
type PromotePublicAccordV3Request struct {
	TargetAccordID          string
	Nonce                   string
	Purpose                 string
	Scope                   string
	TargetPrivacy           BallotPrivacy // default: BallotPrivacyTwoPhaseSealed
	TopK                    int
	OptionIDs               []string
	CarryGuards             bool
	Veto                    VetoPolicy // must be disabled for sealed/threshold targets
	BallotMode              BallotMode
	MinParticipationCount   uint64
	MinParticipationWeight  uint64
	MinApprovalCount        uint64
	MinApprovalWeight       uint64
	MinApprovalMarginWeight uint64
	MandatoryRoles          []RoleRequirement
	TieBreak                TieBreakPolicy // default: TieBreakDeadlock
	Participants            []Public
	AuthorizedProposers     []string
	AuthorizedAttesters     []string
	FreezeAuthority         string
	TallyAuthority          string
	Voters                  []TwoPhaseVoter
	PaillierPublicKey       []byte
	ThresholdPublicKey      *he.ThresholdPublicKey
	ThresholdAuthorities    []ThresholdAuthority
}

// PreparePromotionFromPublicAccordV3 natively verifies sourceBundle against
// expectedSourceAccordID and expectedSourceHead (with ZERO sealed provider
// dependency for the public verification), runs pure EvaluateGovernancePromotion
// to select and freeze 1..32 options, rejects retired privacy modes and
// unsupported veto carry-over fail-closed, preserves source policy hash and
// lineage, and returns a validated fixed-option TwoPhaseSealedAccordSpec ready
// for immediate freeze.
func PreparePromotionFromPublicAccordV3(
	sourceBundle PublicAccordV3Bundle,
	expectedSourceAccordID, expectedSourceHead string,
	sodCtx TrustedSoDContextV3,
	req PromotePublicAccordV3Request,
) (TwoPhaseSealedAccordSpec, AccordPromotionLineage, error) {
	// 1. Validate target privacy and veto policy FIRST (fail closed before any key/state work).
	targetPrivacy, err := NormalizeV3BallotPrivacy(req.TargetPrivacy, BallotPrivacyTwoPhaseSealed)
	if err != nil {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: %w", ErrGovernancePromotion, err)
	}
	if targetPrivacy == BallotPrivacyPublic {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: sealed promotion target must be two_phase_sealed or threshold_paillier", ErrGovernancePromotion)
	}
	vp := req.Veto
	if vp.Mode == "" {
		vp.Mode = VetoDisabled
	}
	if vp.Mode != VetoDisabled {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: veto mode %q is unsupported on promoted %q gate", ErrGovernancePromotion, vp.Mode, targetPrivacy)
	}

	// 2. Natively verify the Stage-1 public Accord offline without any sealed provider.
	if !validAccordID(expectedSourceAccordID) || !protocolHash(expectedSourceHead) {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: expected source accord ID and head are required", ErrGovernancePromotion)
	}
	srcView, err := VerifyPublicAccordV3(sourceBundle, sodCtx)
	if err != nil {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: verify public source: %w", ErrGovernancePromotion, err)
	}
	if srcView.AccordID != expectedSourceAccordID || srcView.Head != expectedSourceHead || srcView.Outcome == nil {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: source accord ID/head mismatch or non-terminal", ErrGovernancePromotion)
	}
	if req.TargetAccordID == "" || req.TargetAccordID == srcView.AccordID {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: target accord_id must be non-empty and distinct from source", ErrGovernancePromotion)
	}

	// 3. Evaluate pure governance promotion rules.
	govSrcOpts := make([]GovernanceOption, len(srcView.Options))
	optByID := make(map[string]AccordOption, len(srcView.Options))
	for i, opt := range srcView.Options {
		govSrcOpts[i] = accordOptionToGovernance(opt)
		optByID[opt.ID] = opt
	}
	plan, err := EvaluateGovernancePromotion(srcView.Decision, BallotPrivacyPublic, govSrcOpts, GovernancePromotionPolicy{
		TargetPrivacy: targetPrivacy,
		TopK:          req.TopK,
		OptionIDs:     req.OptionIDs,
		TargetVeto:    GovernanceVetoPolicy{Mode: vp.Mode},
	})
	if err != nil {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, err
	}

	// 4. Construct frozen Stage-2 options (carrying or clearing guards/roles atomically).
	frozenOpts := make([]AccordOption, len(plan.FrozenOptionIDs))
	for i, id := range plan.FrozenOptionIDs {
		opt := cloneAccordOption(optByID[id])
		if !req.CarryGuards {
			opt.Guard = OptionGuard{}
			opt.ExtraMandatoryRoles = nil
		}
		frozenOpts[i] = opt
	}
	var evidenceSlots []EvidenceSlot
	var mandatoryRoles []RoleRequirement
	if req.CarryGuards {
		evidenceSlots = slices.Clone(sourceBundle.Spec.Evidence)
		if len(req.MandatoryRoles) > 0 {
			mandatoryRoles = slices.Clone(req.MandatoryRoles)
		} else {
			mandatoryRoles = slices.Clone(sourceBundle.Spec.MandatoryRoles)
		}
	} else {
		mandatoryRoles = slices.Clone(req.MandatoryRoles)
	}

	// 5. Build immutable promotion lineage and policy hash.
	lineage := AccordPromotionLineage{
		WireGeneration:    WireGenerationV3,
		WireSchema:        WireSchemaV3,
		WireKind:          WireKindAccordPromotionV3,
		SourceAccordID:    srcView.AccordID,
		SourceSpecDigest:  srcView.SpecDigest,
		SourceHead:        srcView.Head,
		SourceOutcomeHash: srcView.Outcome.OutcomeHash,
		SourcePolicyHash:  sourceBundle.Spec.PolicyHash,
		FrozenOptionIDs:   slices.Clone(plan.FrozenOptionIDs),
	}
	policyHash, err := ComputeV3PromotionPolicyHash(lineage)
	if err != nil {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, err
	}

	participants := req.Participants
	if len(participants) == 0 {
		participants = sourceBundle.Spec.Participants
	}
	voters := req.Voters
	if len(voters) == 0 {
		voters = sourceBundle.Spec.Voters
	}
	proposers := req.AuthorizedProposers
	if len(proposers) == 0 {
		proposers = []string{req.FreezeAuthority}
	}
	purpose := req.Purpose
	if purpose == "" {
		purpose = fmt.Sprintf("Promoted from %s: %s", srcView.AccordID, sourceBundle.Spec.Purpose)
	}
	scope := req.Scope
	if scope == "" {
		scope = sourceBundle.Spec.Scope
	}
	ballotMode := req.BallotMode
	if ballotMode == "" {
		ballotMode = sourceBundle.Spec.BallotMode
	}
	tieBreak := req.TieBreak
	if tieBreak == "" {
		tieBreak = TieBreakDeadlock
	}
	if targetPrivacy == BallotPrivacyThresholdPaillier && (req.ThresholdPublicKey == nil || len(req.ThresholdAuthorities) == 0) {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: threshold_paillier promotion requires ThresholdPublicKey and ThresholdAuthorities", ErrGovernancePromotion)
	}
	if targetPrivacy == BallotPrivacyTwoPhaseSealed && (req.ThresholdPublicKey != nil || len(req.ThresholdAuthorities) > 0) {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: two_phase_sealed promotion must not set threshold parameters", ErrGovernancePromotion)
	}

	lineageCopy := cloneAccordPromotionLineage(lineage)
	targetSpec := TwoPhaseSealedAccordSpec{
		AccordID:                req.TargetAccordID,
		Nonce:                   req.Nonce,
		Purpose:                 purpose,
		Scope:                   scope,
		PolicyHash:              policyHash,
		Participants:            participants,
		AuthorizedProposers:     proposers,
		AuthorizedAttesters:     req.AuthorizedAttesters,
		FreezeAuthority:         req.FreezeAuthority,
		TallyAuthority:          req.TallyAuthority,
		PaillierPublicKey:       slices.Clone(req.PaillierPublicKey),
		ThresholdPublicKey:      req.ThresholdPublicKey,
		ThresholdAuthorities:    req.ThresholdAuthorities,
		Voters:                  voters,
		Evidence:                evidenceSlots,
		GenesisOptions:          frozenOpts,
		MinProposals:            0, // Fixed options: immediate freeze.
		MaxOptions:              len(frozenOpts),
		BallotMode:              ballotMode,
		TieBreak:                tieBreak,
		MinParticipationCount:   req.MinParticipationCount,
		MinParticipationWeight:  req.MinParticipationWeight,
		MinApprovalCount:        req.MinApprovalCount,
		MinApprovalWeight:       req.MinApprovalWeight,
		MinApprovalMarginWeight: req.MinApprovalMarginWeight,
		MandatoryRoles:          mandatoryRoles,
		Promotion:               &lineageCopy,
	}
	if err := targetSpec.Validate(); err != nil {
		return TwoPhaseSealedAccordSpec{}, AccordPromotionLineage{}, fmt.Errorf("%w: invalid promoted target spec: %w", ErrGovernancePromotion, err)
	}
	return targetSpec, lineage, nil
}

// OpenAndFreezePromotedTwoPhaseAccord opens a promoted fixed-option
// TwoPhaseSealedAccord and immediately freezes its promoted options into
// TwoPhaseSealedVoting so no extra proposals can be injected.
func OpenAndFreezePromotedTwoPhaseAccord(spec TwoPhaseSealedAccordSpec, freezeAuthority Identity, freezeTimestamp int64) (*TwoPhaseSealedAccord, FreezeOptionsCommitment, error) {
	if spec.Promotion == nil || spec.MinProposals != 0 || len(spec.GenesisOptions) == 0 || spec.MaxOptions != len(spec.GenesisOptions) {
		return nil, FreezeOptionsCommitment{}, fmt.Errorf("%w: promoted accord must use fixed genesis options with immediate freeze", ErrGovernancePromotion)
	}
	acc, err := NewTwoPhaseSealedAccord(spec)
	if err != nil {
		return nil, FreezeOptionsCommitment{}, err
	}
	fc, err := acc.FreezeProposals(freezeAuthority, freezeTimestamp)
	if err != nil {
		return nil, FreezeOptionsCommitment{}, err
	}
	return acc, fc, nil
}

func EncodeAccordPromotionLineageCanonical(l AccordPromotionLineage) ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(l, MaxWireSmallBytes)
}

func DecodeAccordPromotionLineageStrict(raw []byte) (AccordPromotionLineage, error) {
	var l AccordPromotionLineage
	if err := DecodeStrictJSON(raw, MaxWireSmallBytes, &l); err != nil {
		return AccordPromotionLineage{}, err
	}
	if err := l.Validate(); err != nil {
		return AccordPromotionLineage{}, err
	}
	return l, nil
}

func cloneAccordPromotionLineage(l AccordPromotionLineage) AccordPromotionLineage {
	out := l
	out.FrozenOptionIDs = slices.Clone(l.FrozenOptionIDs)
	return out
}
