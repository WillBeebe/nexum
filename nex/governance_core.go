package nex

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Pure, generation-independent governance core.
//
// Architectural boundary:
//   - Owns admission, eligible actors, proposals, ballots, quorum, margins,
//     evidence predicates, vetoes, tie-breaking, outcomes, promotion selection,
//     and successor/action authorization predicates.
//   - MUST NOT depend on encoding/json, JSON struct tags, wire DTOs, storage
//     checkpoints, HE provider handles, clocks, randomness, or Go module versions.
//   - Only kernel-minted GovernanceEvidenceFact entries carrying the unexported
//     verification sentinel and matching GovernanceEvidenceScope may satisfy
//     evidence predicates.

const governanceFactSentinel uint64 = 0x9e3779b97f4a7c15

var (
	ErrGovernancePolicy         = errors.New("nex: governance policy violation")
	ErrGovernanceRetiredPrivacy = errors.New("nex: retired ballot privacy mode rejected")
	ErrGovernanceUnverifiedFact = errors.New("nex: unverified or unscoped governance evidence fact rejected")
	ErrGovernanceScopeMismatch  = errors.New("nex: governance evidence fact scope mismatch")
	ErrGovernancePromotion      = errors.New("nex: invalid accord promotion policy or source state")
	ErrGovernanceAuthorization  = errors.New("nex: governance decision does not authorize requested action")
)

// GovernanceEvidenceScope pins a verified evidence fact to the exact gate,
// authority, purpose, and protocol generation under which it was verified.
type GovernanceEvidenceScope struct {
	GateID             string
	AuthorityID        string
	Purpose            string
	ProtocolGeneration int
}

// GovernanceEvidenceFact is a codec-free, kernel-minted projection of verified
// upstream evidence. Callers cannot deserialize or fabricate a verified fact
// because verifiedProof is unexported and UnmarshalJSON fails closed.
type GovernanceEvidenceFact struct {
	verifiedProof       uint64
	Scope               GovernanceEvidenceScope
	EvidenceID          string
	Kind                EvidenceKind
	ProofHash           string
	GoalID              string
	TaskID              string
	AuthorityID         string
	WorkerID            string
	ProtocolID          string
	ProtocolHead        string
	Generation          uint64
	ResultHash          string
	Outcome             TaskOutcome
	ProtocolPhase       string
	WorkOutcome         WorkOutcome
	ResolutionOutcome   string
	Disposition         string
	HasWitnessDissent   bool
	DissentingWitnesses []string
	ReviewingWitnesses  []string
	MissingWitnesses    []string
	Participants        []string
	Artifacts           []TaskArtifact
	ArtifactRefs        []NamedArtifact
	SuccessorSpecs      []string
	AttestedBy          string
	AttestedAtHeight    uint64
}

// UnmarshalJSON always fails closed: verified governance facts can ONLY be
// minted by cryptographic verification, never deserialized from wire input.
func (*GovernanceEvidenceFact) UnmarshalJSON([]byte) error {
	return ErrGovernanceUnverifiedFact
}

// IsVerified reports whether f was minted by a Nexum cryptographic verifier.
func (f GovernanceEvidenceFact) IsVerified() bool {
	return f.verifiedProof == governanceFactSentinel && f.EvidenceID != "" && f.Scope.ProtocolGeneration > 0
}

// mintGovernanceEvidenceFact is the sole internal constructor for verified
// governance evidence facts, invoked only after full cryptographic verification.
func mintGovernanceEvidenceFact(scope GovernanceEvidenceScope, v VerifiedEvidenceFact) GovernanceEvidenceFact {
	return GovernanceEvidenceFact{
		verifiedProof:       governanceFactSentinel,
		Scope:               scope,
		EvidenceID:          v.EvidenceID,
		Kind:                v.Kind,
		ProofHash:           v.ProofHash,
		GoalID:              v.GoalID,
		TaskID:              v.TaskID,
		AuthorityID:         v.AuthorityID,
		WorkerID:            v.WorkerID,
		ProtocolID:          v.ProtocolID,
		ProtocolHead:        v.ProtocolHead,
		Generation:          v.Generation,
		ResultHash:          v.ResultHash,
		Outcome:             v.Outcome,
		ProtocolPhase:       v.ProtocolPhase,
		WorkOutcome:         v.WorkOutcome,
		ResolutionOutcome:   v.ResolutionOutcome,
		Disposition:         v.Disposition,
		HasWitnessDissent:   v.HasWitnessDissent,
		DissentingWitnesses: slices.Clone(v.DissentingWitnesses),
		ReviewingWitnesses:  slices.Clone(v.ReviewingWitnesses),
		MissingWitnesses:    slices.Clone(v.MissingWitnesses),
		Participants:        slices.Clone(v.Participants),
		Artifacts:           slices.Clone(v.Artifacts),
		ArtifactRefs:        slices.Clone(v.ArtifactRefs),
		SuccessorSpecs:      slices.Clone(v.SuccessorSpecs),
		AttestedBy:          v.AttestedBy,
		AttestedAtHeight:    v.AttestedAtHeight,
	}
}

// ToVerifiedEvidenceFact projects a kernel-verified fact into the public
// VerifiedEvidenceFact view for terminal audit summaries.
func (f GovernanceEvidenceFact) ToVerifiedEvidenceFact() (VerifiedEvidenceFact, error) {
	if !f.IsVerified() {
		return VerifiedEvidenceFact{}, ErrGovernanceUnverifiedFact
	}
	return VerifiedEvidenceFact{
		EvidenceID:          f.EvidenceID,
		Kind:                f.Kind,
		Assurance:           EvidenceFactsVerified,
		ProofHash:           f.ProofHash,
		GoalID:              f.GoalID,
		TaskID:              f.TaskID,
		AuthorityID:         f.AuthorityID,
		WorkerID:            f.WorkerID,
		ProtocolID:          f.ProtocolID,
		ProtocolHead:        f.ProtocolHead,
		Generation:          f.Generation,
		ResultHash:          f.ResultHash,
		Outcome:             f.Outcome,
		ProtocolPhase:       f.ProtocolPhase,
		WorkOutcome:         f.WorkOutcome,
		ResolutionOutcome:   f.ResolutionOutcome,
		Disposition:         f.Disposition,
		HasWitnessDissent:   f.HasWitnessDissent,
		DissentingWitnesses: slices.Clone(f.DissentingWitnesses),
		ReviewingWitnesses:  slices.Clone(f.ReviewingWitnesses),
		MissingWitnesses:    slices.Clone(f.MissingWitnesses),
		Participants:        slices.Clone(f.Participants),
		Artifacts:           slices.Clone(f.Artifacts),
		ArtifactRefs:        slices.Clone(f.ArtifactRefs),
		SuccessorSpecs:      slices.Clone(f.SuccessorSpecs),
		AttestedBy:          f.AttestedBy,
		AttestedAtHeight:    f.AttestedAtHeight,
	}, nil
}

// GovernanceEvidenceSet holds an immutable, scope-pinned map of kernel-verified
// evidence facts supplied to EvaluateGovernance.
type GovernanceEvidenceSet struct {
	scope GovernanceEvidenceScope
	facts map[string]GovernanceEvidenceFact
}

// UnmarshalJSON always fails closed to block deserialization of forged fact sets.
func (*GovernanceEvidenceSet) UnmarshalJSON([]byte) error {
	return ErrGovernanceUnverifiedFact
}

// NewGovernanceEvidenceSet validates that every fact is kernel-minted and bound
// to expectedScope, rejecting duplicates or foreign-scope facts fail-closed.
func NewGovernanceEvidenceSet(expectedScope GovernanceEvidenceScope, facts ...GovernanceEvidenceFact) (*GovernanceEvidenceSet, error) {
	if expectedScope.ProtocolGeneration <= 0 || expectedScope.GateID == "" {
		return nil, fmt.Errorf("%w: invalid governance evidence scope", ErrGovernanceScopeMismatch)
	}
	byID := make(map[string]GovernanceEvidenceFact, len(facts))
	for _, f := range facts {
		if !f.IsVerified() {
			return nil, ErrGovernanceUnverifiedFact
		}
		if f.Scope != expectedScope {
			return nil, fmt.Errorf("%w: fact %q scope %+v != expected %+v", ErrGovernanceScopeMismatch, f.EvidenceID, f.Scope, expectedScope)
		}
		if _, dup := byID[f.EvidenceID]; dup {
			return nil, fmt.Errorf("%w: duplicate evidence fact %q", ErrGovernancePolicy, f.EvidenceID)
		}
		byID[f.EvidenceID] = f
	}
	return &GovernanceEvidenceSet{scope: expectedScope, facts: byID}, nil
}

// Scope returns the scope bound to s.
func (s *GovernanceEvidenceSet) Scope() GovernanceEvidenceScope {
	if s == nil {
		return GovernanceEvidenceScope{}
	}
	return s.scope
}

// Get returns the verified fact for evidenceID if present.
func (s *GovernanceEvidenceSet) Get(evidenceID string) (GovernanceEvidenceFact, bool) {
	if s == nil {
		return GovernanceEvidenceFact{}, false
	}
	f, ok := s.facts[evidenceID]
	if !ok || !f.IsVerified() {
		return GovernanceEvidenceFact{}, false
	}
	return f, true
}

// SortedFacts returns all verified facts in canonical EvidenceID order.
func (s *GovernanceEvidenceSet) SortedFacts() []GovernanceEvidenceFact {
	if s == nil || len(s.facts) == 0 {
		return nil
	}
	out := make([]GovernanceEvidenceFact, 0, len(s.facts))
	for _, f := range s.facts {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b GovernanceEvidenceFact) int {
		return strings.Compare(a.EvidenceID, b.EvidenceID)
	})
	return out
}

// Pure codec-free governance policy structures (zero JSON tags).

type GovernanceRoleRequirement struct {
	Role         string
	MinApprovals uint64
	MinWeight    uint64
}

type GovernanceVetoPolicy struct {
	Mode               VetoMode
	MaxVetoesPerActor  uint32
	OverrideWeight     uint64
	RequireEvidence    bool
	AllowedDomainRoles []string
}

type GovernanceRules struct {
	BallotMode                 BallotMode
	Privacy                    BallotPrivacy
	MinParticipationCount      uint64
	MinParticipationWeight     uint64
	MinApprovalCount           uint64
	MinApprovalWeight          uint64
	MinApprovalMarginWeight    uint64
	MandatoryRoles             []GovernanceRoleRequirement
	Veto                       GovernanceVetoPolicy
	TieBreak                   TieBreakPolicy
	RequireIndependentResolver bool
}

// EffectiveTieBreak returns the deterministic tie-break policy. Empty TieBreak
// always defaults to TieBreakDeadlock (never lexicographic auto-picking).
func (r GovernanceRules) EffectiveTieBreak() TieBreakPolicy {
	if r.TieBreak == "" {
		return TieBreakDeadlock
	}
	return r.TieBreak
}

func (r GovernanceRules) effectiveMinApprovalCount() uint64 {
	if r.MinApprovalCount == 0 {
		return 1
	}
	return r.MinApprovalCount
}

func (r GovernanceRules) effectiveMinApprovalWeight() uint64 {
	if r.MinApprovalWeight == 0 {
		return 1
	}
	return r.MinApprovalWeight
}

type GovernancePredicate struct {
	EvidenceID    string
	Op            GuardOp
	Outcomes      []TaskOutcome
	Slot          string
	Digest        string
	ActorID       string
	Dispositions  []string
	MinGeneration uint64
}

type GovernanceGuard struct {
	AllOf []GovernancePredicate
	AnyOf []GovernancePredicate
}

type GovernanceOption struct {
	ID                  string
	Title               string
	Priority            uint32
	Guard               GovernanceGuard
	ExtraMandatoryRoles []GovernanceRoleRequirement
	BindingKind         BindingKind
	BindingCommitment   string
	BindingDisposition  string
	BindingActionHash   string
}

type GovernanceVoter struct {
	Actor       string
	Weight      uint64
	DomainRoles []string
}

type GovernancePublicVote struct {
	Actor         string
	GrantID       string
	OptionID      string
	Position      BallotPosition
	Weight        uint64
	DomainRoles   []string
	RationaleHash string
	Height        uint64
	ReceiptHash   string
}

type GovernanceVeto struct {
	Actor       string
	GrantID     string
	OptionID    string
	DomainRoles []string
	ReasonHash  string
	EvidenceIDs []string
	Height      uint64
	ReceiptHash string
}

type GovernanceAggregateRoleTally struct {
	Role          string
	ApproveCount  uint64
	ApproveWeight uint64
}

type GovernanceAggregateOption struct {
	OptionID      string
	ApproveCount  uint64
	ApproveWeight uint64
	DissentCount  uint64
	DissentWeight uint64
	RoleTallies   []GovernanceAggregateRoleTally
}

type GovernanceBallotState struct {
	UseAggregates       bool
	PublicVotes         []GovernancePublicVote
	Vetoes              []GovernanceVeto
	ParticipatingCount  uint64
	ParticipatingWeight uint64
	Aggregates          []GovernanceAggregateOption
}

type GovernanceDecision struct {
	Phase                 AccordPhase
	WinningOptionID       string
	WinningBindingKind    BindingKind
	WinningCommitment     string
	WinningDisposition    string
	WinningActionHash     string
	ParticipatingCount    uint64
	ParticipatingWeight   uint64
	Tallies               []OptionTally
	DeadlockReason        DeadlockReason
	TiedOptionIDs         []string
	WinningOptionDissents []GovernancePublicVote
	WinningOptionVetoes   []GovernanceVeto
}

// GovernancePromotionPolicy describes policy inputs for promoting a terminal
// public Accord into a new fixed-option target Accord.
type GovernancePromotionPolicy struct {
	TargetPrivacy BallotPrivacy
	TopK          int
	OptionIDs     []string
	TargetVeto    GovernanceVetoPolicy
}

// GovernancePromotionPlan is the deterministic result of EvaluateGovernancePromotion.
type GovernancePromotionPlan struct {
	TargetPrivacy   BallotPrivacy
	FrozenOptions   []GovernanceOption
	FrozenOptionIDs []string
}

// NormalizeV3BallotPrivacy validates and normalizes a V3 ballot privacy mode.
// Retired V2 sealed_paillier is hard-rejected rather than downgraded or translated.
func NormalizeV3BallotPrivacy(raw, defaultMode BallotPrivacy) (BallotPrivacy, error) {
	mode := raw
	if mode == "" {
		mode = defaultMode
	}
	switch mode {
	case BallotPrivacyPublic, BallotPrivacyTwoPhaseSealed, BallotPrivacyThresholdPaillier:
		return mode, nil
	case BallotPrivacy("sealed_paillier"):
		return "", fmt.Errorf("%w: %q is retired and not permitted on V3", ErrGovernanceRetiredPrivacy, mode)
	default:
		return "", fmt.Errorf("%w: unsupported ballot privacy %q", ErrGovernancePolicy, mode)
	}
}

// ValidateGovernanceAdmission enforces privacy-mode, veto, quorum, approval,
// margin, mandatory-role, and option admission invariants independently of any
// wire format.
func ValidateGovernanceAdmission(rules GovernanceRules, voters []GovernanceVoter, options []GovernanceOption, evidenceSlotIDs []string) error {
	privacy, err := NormalizeV3BallotPrivacy(rules.Privacy, BallotPrivacyPublic)
	if err != nil {
		return err
	}
	switch rules.BallotMode {
	case BallotSingleChoice, BallotApproval:
	default:
		return fmt.Errorf("%w: unsupported ballot mode %q", ErrGovernancePolicy, rules.BallotMode)
	}
	switch rules.EffectiveTieBreak() {
	case TieBreakDeadlock, TieBreakLowestPriority, TieBreakFewestDissents, TieBreakLexicographicID:
	default:
		return fmt.Errorf("%w: unsupported tie_break %q", ErrGovernancePolicy, rules.TieBreak)
	}
	// Sealed and threshold modes do not support blocking/overridable vetoes;
	// fail closed rather than silently relaxing requested veto rules.
	if privacy != BallotPrivacyPublic && rules.Veto.Mode != "" && rules.Veto.Mode != VetoDisabled {
		return fmt.Errorf("%w: veto mode %q is not supported for privacy mode %q", ErrGovernancePolicy, rules.Veto.Mode, privacy)
	}
	if len(voters) == 0 || len(voters) > maxAccordParticipants {
		return fmt.Errorf("%w: voters count %d out of bounds [1,%d]", ErrGovernancePolicy, len(voters), maxAccordParticipants)
	}
	seenVoters := make(map[string]bool, len(voters))
	roleCount := make(map[string]uint64)
	roleWeight := make(map[string]uint64)
	var totalWeight uint64
	for _, v := range voters {
		if v.Actor == "" || seenVoters[v.Actor] || v.Weight == 0 {
			return fmt.Errorf("%w: invalid or duplicate voter %q", ErrGovernancePolicy, v.Actor)
		}
		if v.Weight > maxAccordTotalWeight || totalWeight > maxAccordTotalWeight-v.Weight {
			return fmt.Errorf("%w: total voting weight overflow", ErrGovernancePolicy)
		}
		seenVoters[v.Actor] = true
		totalWeight += v.Weight
		seenRoles := make(map[string]bool, len(v.DomainRoles))
		for _, dr := range v.DomainRoles {
			if dr == "" || seenRoles[dr] {
				return fmt.Errorf("%w: invalid or duplicate domain role %q", ErrGovernancePolicy, dr)
			}
			seenRoles[dr] = true
			roleCount[dr]++
			roleWeight[dr] += v.Weight
		}
	}
	voterCount := uint64(len(voters))
	if rules.MinParticipationCount > voterCount || rules.MinParticipationWeight > totalWeight {
		return fmt.Errorf("%w: participation quorum exceeds total voters/weight", ErrGovernancePolicy)
	}
	if rules.effectiveMinApprovalCount() > voterCount || rules.effectiveMinApprovalWeight() > totalWeight || rules.MinApprovalMarginWeight > totalWeight {
		return fmt.Errorf("%w: approval threshold or margin exceeds total voters/weight", ErrGovernancePolicy)
	}
	vp := rules.Veto
	if vp.Mode == "" {
		vp.Mode = VetoDisabled
	}
	if err := validateGovernanceVetoPolicy(vp, len(evidenceSlotIDs), rules.effectiveMinApprovalWeight(), totalWeight); err != nil {
		return err
	}
	if err := validateGovernanceRoleReqs(rules.MandatoryRoles, roleCount, roleWeight); err != nil {
		return err
	}
	slotSet := make(map[string]bool, len(evidenceSlotIDs))
	for _, sid := range evidenceSlotIDs {
		slotSet[sid] = true
	}
	seenOpt := make(map[string]bool, len(options))
	for _, opt := range options {
		if opt.ID == "" || seenOpt[opt.ID] {
			return fmt.Errorf("%w: invalid or duplicate option %q", ErrGovernancePolicy, opt.ID)
		}
		seenOpt[opt.ID] = true
		if err := validateGovernanceRoleReqs(opt.ExtraMandatoryRoles, roleCount, roleWeight); err != nil {
			return err
		}
		for _, p := range opt.Guard.AllOf {
			if !slotSet[p.EvidenceID] {
				return fmt.Errorf("%w: guard references undeclared evidence %q", ErrGovernancePolicy, p.EvidenceID)
			}
		}
		for _, p := range opt.Guard.AnyOf {
			if !slotSet[p.EvidenceID] {
				return fmt.Errorf("%w: guard references undeclared evidence %q", ErrGovernancePolicy, p.EvidenceID)
			}
		}
	}
	return nil
}

func validateGovernanceVetoPolicy(vp GovernanceVetoPolicy, evidenceCount int, minAppWeight, totalWeight uint64) error {
	switch vp.Mode {
	case VetoDisabled:
		if vp.MaxVetoesPerActor != 0 || vp.OverrideWeight != 0 || vp.RequireEvidence || len(vp.AllowedDomainRoles) != 0 {
			return fmt.Errorf("%w: disabled veto policy must leave veto parameters zero", ErrGovernancePolicy)
		}
		return nil
	case VetoBlocking:
		if vp.MaxVetoesPerActor < 1 || vp.MaxVetoesPerActor > maxAccordOptions || vp.OverrideWeight != 0 {
			return fmt.Errorf("%w: invalid blocking veto bounds", ErrGovernancePolicy)
		}
	case VetoOverridable:
		if vp.MaxVetoesPerActor < 1 || vp.MaxVetoesPerActor > maxAccordOptions {
			return fmt.Errorf("%w: invalid overridable veto bounds", ErrGovernancePolicy)
		}
		if vp.OverrideWeight <= minAppWeight || vp.OverrideWeight > totalWeight {
			return fmt.Errorf("%w: veto override_weight must be in (min_approval_weight, total_weight]", ErrGovernancePolicy)
		}
	default:
		return fmt.Errorf("%w: unknown veto mode %q", ErrGovernancePolicy, vp.Mode)
	}
	if vp.RequireEvidence && evidenceCount < 1 {
		return fmt.Errorf("%w: veto require_evidence needs at least one declared evidence slot", ErrGovernancePolicy)
	}
	return nil
}

func validateGovernanceRoleReqs(reqs []GovernanceRoleRequirement, roleCount, roleWeight map[string]uint64) error {
	if len(reqs) > maxAccordDomainRoles {
		return fmt.Errorf("%w: mandatory roles exceed %d", ErrGovernancePolicy, maxAccordDomainRoles)
	}
	seen := make(map[string]bool, len(reqs))
	for _, r := range reqs {
		if r.Role == "" || seen[r.Role] || r.MinApprovals < 1 {
			return fmt.Errorf("%w: invalid mandatory role requirement %q", ErrGovernancePolicy, r.Role)
		}
		if roleCount[r.Role] < r.MinApprovals || roleWeight[r.Role] < r.MinWeight {
			return fmt.Errorf("%w: mandatory role %q unsatisfiable by voter roster", ErrGovernancePolicy, r.Role)
		}
		seen[r.Role] = true
	}
	return nil
}

func mergeGovernanceRoles(global, extra []GovernanceRoleRequirement) []GovernanceRoleRequirement {
	if len(global) == 0 && len(extra) == 0 {
		return nil
	}
	merged := make(map[string]GovernanceRoleRequirement, len(global)+len(extra))
	for _, r := range global {
		merged[r.Role] = r
	}
	for _, r := range extra {
		if cur, ok := merged[r.Role]; ok {
			if r.MinApprovals > cur.MinApprovals {
				cur.MinApprovals = r.MinApprovals
			}
			if r.MinWeight > cur.MinWeight {
				cur.MinWeight = r.MinWeight
			}
			merged[r.Role] = cur
		} else {
			merged[r.Role] = r
		}
	}
	out := make([]GovernanceRoleRequirement, 0, len(merged))
	for _, r := range merged {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b GovernanceRoleRequirement) int {
		return strings.Compare(a.Role, b.Role)
	})
	return out
}

func evaluateGovernancePredicate(p GovernancePredicate, facts *GovernanceEvidenceSet) (passed bool, attestedRef bool, reason string) {
	fact, ok := facts.Get(p.EvidenceID)
	switch p.Op {
	case GuardAttested:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		return true, true, ""
	case GuardNotAttested:
		if ok {
			return false, false, "evidence_already_attested"
		}
		return true, false, ""
	case GuardOutcomeIn:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if slices.Contains(p.Outcomes, fact.Outcome) {
			return true, true, ""
		}
		return false, false, "outcome_mismatch"
	case GuardArtifactSlot:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if !slices.Contains(p.Outcomes, fact.Outcome) {
			return false, false, "outcome_mismatch"
		}
		for _, a := range fact.Artifacts {
			if a.Slot == p.Slot && (p.Digest == "" || a.Digest == p.Digest) {
				return true, true, ""
			}
		}
		return false, false, "artifact_slot_missing"
	case GuardNoWitnessDissent:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if fact.ProtocolPhase != "complete" {
			return false, false, "protocol_not_complete"
		}
		if len(fact.MissingWitnesses) > 0 {
			return false, false, "missing_witnesses"
		}
		if fact.HasWitnessDissent {
			return false, false, "witness_dissent_present"
		}
		return true, true, ""
	case GuardHasWitnessDissent:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if fact.HasWitnessDissent {
			return true, true, ""
		}
		return false, false, "no_witness_dissent"
	case GuardWitnessReviewed:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if slices.Contains(fact.ReviewingWitnesses, p.ActorID) {
			return true, true, ""
		}
		return false, false, "witness_did_not_review"
	case GuardWitnessApproved:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if !slices.Contains(fact.ReviewingWitnesses, p.ActorID) {
			return false, false, "witness_did_not_review"
		}
		if slices.Contains(fact.DissentingWitnesses, p.ActorID) {
			return false, false, "witness_dissented"
		}
		return true, true, ""
	case GuardParticipantPresent:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if slices.Contains(fact.Participants, p.ActorID) {
			return true, true, ""
		}
		return false, false, "participant_not_present"
	case GuardAuthorityMatch:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if fact.AuthorityID == p.ActorID {
			return true, true, ""
		}
		return false, false, "authority_mismatch"
	case GuardDispositionIn:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if fact.Disposition != "" && slices.Contains(p.Dispositions, fact.Disposition) {
			return true, true, ""
		}
		return false, false, "disposition_mismatch"
	case GuardMinGeneration:
		if !ok {
			return false, false, "evidence_not_attested"
		}
		if fact.Generation >= p.MinGeneration {
			return true, true, ""
		}
		return false, false, "generation_below_minimum"
	default:
		return false, false, "evidence_not_attested"
	}
}

func evaluateGovernanceGuard(optID string, guard GovernanceGuard, facts *GovernanceEvidenceSet) OptionGuardStatus {
	status := OptionGuardStatus{
		OptionID: optID,
		Passed:   true,
	}
	satisfiedSet := make(map[string]bool)

	for i, p := range guard.AllOf {
		ok, attestedRef, reason := evaluateGovernancePredicate(p, facts)
		if ok {
			if attestedRef {
				satisfiedSet[p.EvidenceID] = true
			}
		} else {
			status.Passed = false
			status.FailedPredicates = append(status.FailedPredicates, PredicateFailure{
				Clause:     "all_of",
				Index:      i,
				EvidenceID: p.EvidenceID,
				Op:         p.Op,
				Reason:     reason,
			})
		}
	}

	if len(guard.AnyOf) > 0 {
		anyPassed := false
		var anyFailures []PredicateFailure
		for i, p := range guard.AnyOf {
			ok, attestedRef, reason := evaluateGovernancePredicate(p, facts)
			if ok {
				anyPassed = true
				if attestedRef {
					satisfiedSet[p.EvidenceID] = true
				}
			} else {
				anyFailures = append(anyFailures, PredicateFailure{
					Clause:     "any_of",
					Index:      i,
					EvidenceID: p.EvidenceID,
					Op:         p.Op,
					Reason:     reason,
				})
			}
		}
		if !anyPassed {
			status.Passed = false
			status.FailedPredicates = append(status.FailedPredicates, anyFailures...)
		}
	}

	if len(satisfiedSet) > 0 {
		status.SatisfiedEvidenceIDs = make([]string, 0, len(satisfiedSet))
		for id := range satisfiedSet {
			status.SatisfiedEvidenceIDs = append(status.SatisfiedEvidenceIDs, id)
		}
		slices.Sort(status.SatisfiedEvidenceIDs)
	}
	if len(status.FailedPredicates) == 0 {
		status.FailedPredicates = nil
	}
	return status
}

// EvaluateGovernance runs the single deterministic, generation-independent
// collective decision engine across public, single-authority sealed, and
// threshold-sealed ballot states.
func EvaluateGovernance(
	rules GovernanceRules,
	options []GovernanceOption,
	state GovernanceBallotState,
	facts *GovernanceEvidenceSet,
	expectedScope GovernanceEvidenceScope,
) (GovernanceDecision, error) {
	if facts != nil {
		if facts.Scope() != expectedScope {
			return GovernanceDecision{}, fmt.Errorf("%w: evidence set scope %+v != expected %+v", ErrGovernanceScopeMismatch, facts.Scope(), expectedScope)
		}
		for _, f := range facts.facts {
			if !f.IsVerified() || f.Scope != expectedScope {
				return GovernanceDecision{}, ErrGovernanceUnverifiedFact
			}
		}
	}

	// Canonical option ordering eliminates input slice order dependence.
	sortedOpts := make([]GovernanceOption, len(options))
	copy(sortedOpts, options)
	slices.SortFunc(sortedOpts, func(a, b GovernanceOption) int {
		return strings.Compare(a.ID, b.ID)
	})

	var partCount, partWeight uint64
	if state.UseAggregates {
		partCount = state.ParticipatingCount
		partWeight = state.ParticipatingWeight
	} else {
		seen := make(map[string]uint64)
		for _, v := range state.PublicVotes {
			if _, ok := seen[v.Actor]; !ok {
				seen[v.Actor] = v.Weight
				partCount++
				partWeight += v.Weight
			}
		}
	}

	decision := GovernanceDecision{
		ParticipatingCount:  partCount,
		ParticipatingWeight: partWeight,
	}

	if len(sortedOpts) == 0 {
		decision.Phase = AccordPhaseDeadlocked
		decision.DeadlockReason = DeadlockNoOptions
		return decision, nil
	}

	tallies := make([]OptionTally, len(sortedOpts))
	passedWithoutVeto := make(map[string]bool, len(sortedOpts))

	var votesByOption map[string][]GovernancePublicVote
	var vetoesByOption map[string][]GovernanceVeto
	var aggByOption map[string]GovernanceAggregateOption

	if state.UseAggregates {
		aggByOption = make(map[string]GovernanceAggregateOption, len(state.Aggregates))
		for _, a := range state.Aggregates {
			aggByOption[a.OptionID] = a
		}
	} else {
		votesByOption = make(map[string][]GovernancePublicVote, len(sortedOpts))
		for _, v := range state.PublicVotes {
			votesByOption[v.OptionID] = append(votesByOption[v.OptionID], v)
		}
		vetoesByOption = make(map[string][]GovernanceVeto, len(sortedOpts))
		for _, vt := range state.Vetoes {
			vetoesByOption[vt.OptionID] = append(vetoesByOption[vt.OptionID], vt)
		}
	}

	minCount := rules.effectiveMinApprovalCount()
	minWeight := rules.effectiveMinApprovalWeight()
	vetoMode := rules.Veto.Mode
	if vetoMode == "" {
		vetoMode = VetoDisabled
	}

	for i, opt := range sortedOpts {
		gs := evaluateGovernanceGuard(opt.ID, opt.Guard, facts)
		tally := OptionTally{
			OptionID:             opt.ID,
			Priority:             opt.Priority,
			GuardPassed:          gs.Passed,
			SatisfiedEvidenceIDs: gs.SatisfiedEvidenceIDs,
			FailedPredicates:     gs.FailedPredicates,
		}

		requiredRoles := mergeGovernanceRoles(rules.MandatoryRoles, opt.ExtraMandatoryRoles)
		roleApprovals := make(map[string]uint64)
		roleWeights := make(map[string]uint64)

		if state.UseAggregates {
			agg := aggByOption[opt.ID]
			tally.ApproveCount = agg.ApproveCount
			tally.ApproveWeight = agg.ApproveWeight
			tally.DissentCount = agg.DissentCount
			tally.DissentWeight = agg.DissentWeight
			for _, rt := range agg.RoleTallies {
				roleApprovals[rt.Role] = rt.ApproveCount
				roleWeights[rt.Role] = rt.ApproveWeight
			}
		} else {
			for _, v := range votesByOption[opt.ID] {
				switch v.Position {
				case BallotApprove:
					tally.ApproveCount++
					tally.ApproveWeight += v.Weight
					tally.Approvers = append(tally.Approvers, v.Actor)
					for _, dr := range v.DomainRoles {
						roleApprovals[dr]++
						roleWeights[dr] += v.Weight
					}
				case BallotDissent:
					tally.DissentCount++
					tally.DissentWeight += v.Weight
					tally.Dissenters = append(tally.Dissenters, v.Actor)
				case BallotAbstain:
					tally.AbstainCount++
					tally.AbstainWeight += v.Weight
					tally.Abstainers = append(tally.Abstainers, v.Actor)
				}
			}
			slices.Sort(tally.Approvers)
			slices.Sort(tally.Dissenters)
			slices.Sort(tally.Abstainers)
		}

		for _, req := range requiredRoles {
			if roleApprovals[req.Role] < req.MinApprovals || roleWeights[req.Role] < req.MinWeight {
				tally.MissingRoles = append(tally.MissingRoles, req.Role)
			}
		}
		slices.Sort(tally.MissingRoles)

		if !state.UseAggregates {
			optVetoes := vetoesByOption[opt.ID]
			if len(optVetoes) > 0 {
				tally.Vetoed = true
				tally.Vetoers = make([]string, len(optVetoes))
				for j, vt := range optVetoes {
					tally.Vetoers[j] = vt.Actor
				}
				slices.Sort(tally.Vetoers)
				switch vetoMode {
				case VetoBlocking:
					tally.VetoEffective = true
				case VetoOverridable:
					tally.VetoOverridden = tally.ApproveWeight >= rules.Veto.OverrideWeight
					tally.VetoEffective = !tally.VetoOverridden
				}
			}
		}

		marginOK := tally.ApproveWeight >= tally.DissentWeight &&
			tally.ApproveWeight-tally.DissentWeight >= rules.MinApprovalMarginWeight
		countOK := tally.ApproveCount >= minCount
		weightOK := tally.ApproveWeight >= minWeight
		rolesOK := len(tally.MissingRoles) == 0

		// Fixed canonical DisqualificationReasons order.
		if !tally.GuardPassed {
			tally.DisqualificationReasons = append(tally.DisqualificationReasons, "guard_failed")
		}
		if tally.VetoEffective {
			tally.DisqualificationReasons = append(tally.DisqualificationReasons, "vetoed")
		}
		if !countOK {
			tally.DisqualificationReasons = append(tally.DisqualificationReasons, "below_approval_count")
		}
		if !weightOK {
			tally.DisqualificationReasons = append(tally.DisqualificationReasons, "below_approval_weight")
		}
		if !marginOK {
			tally.DisqualificationReasons = append(tally.DisqualificationReasons, "below_approval_margin")
		}
		if !rolesOK {
			tally.DisqualificationReasons = append(tally.DisqualificationReasons, "missing_mandatory_role")
		}

		nonVetoOK := tally.GuardPassed && countOK && weightOK && marginOK && rolesOK
		tally.Eligible = nonVetoOK && !tally.VetoEffective
		passedWithoutVeto[opt.ID] = nonVetoOK
		tallies[i] = tally
	}
	decision.Tallies = tallies

	// Deadlock precedence #2: participation quorum unmet.
	if partCount < rules.MinParticipationCount || partWeight < rules.MinParticipationWeight {
		decision.Phase = AccordPhaseDeadlocked
		decision.DeadlockReason = DeadlockNoQuorum
		return decision, nil
	}

	var eligible []OptionTally
	anyGuardPassed := false
	anyBlockedOnlyByVeto := false
	for _, t := range tallies {
		if t.GuardPassed {
			anyGuardPassed = true
		}
		if t.Eligible {
			eligible = append(eligible, t)
		} else if passedWithoutVeto[t.OptionID] && t.VetoEffective {
			anyBlockedOnlyByVeto = true
		}
	}

	if len(eligible) == 0 {
		decision.Phase = AccordPhaseDeadlocked
		switch {
		case !anyGuardPassed:
			decision.DeadlockReason = DeadlockAllDisqualifiedByEvidence
		case anyBlockedOnlyByVeto:
			decision.DeadlockReason = DeadlockAllVetoed
		default:
			decision.DeadlockReason = DeadlockNoThresholdMet
		}
		return decision, nil
	}

	var maxWeight uint64
	for _, t := range eligible {
		if t.ApproveWeight > maxWeight {
			maxWeight = t.ApproveWeight
		}
	}
	contenders := make([]OptionTally, 0, len(eligible))
	for _, t := range eligible {
		if t.ApproveWeight == maxWeight {
			contenders = append(contenders, t)
		}
	}

	if len(contenders) > 1 {
		switch rules.EffectiveTieBreak() {
		case TieBreakDeadlock:
			decision.Phase = AccordPhaseDeadlocked
			decision.DeadlockReason = DeadlockTie
			decision.TiedOptionIDs = sortedTallyIDs(contenders)
			return decision, nil
		case TieBreakLowestPriority:
			minPrio := contenders[0].Priority
			for _, t := range contenders[1:] {
				if t.Priority < minPrio {
					minPrio = t.Priority
				}
			}
			narrowed := make([]OptionTally, 0, len(contenders))
			for _, t := range contenders {
				if t.Priority == minPrio {
					narrowed = append(narrowed, t)
				}
			}
			contenders = narrowed
			if len(contenders) > 1 {
				decision.Phase = AccordPhaseDeadlocked
				decision.DeadlockReason = DeadlockTie
				decision.TiedOptionIDs = sortedTallyIDs(contenders)
				return decision, nil
			}
		case TieBreakFewestDissents:
			minDW := contenders[0].DissentWeight
			for _, t := range contenders[1:] {
				if t.DissentWeight < minDW {
					minDW = t.DissentWeight
				}
			}
			narrowed := make([]OptionTally, 0, len(contenders))
			for _, t := range contenders {
				if t.DissentWeight == minDW {
					narrowed = append(narrowed, t)
				}
			}
			contenders = narrowed
			if len(contenders) > 1 {
				minDC := contenders[0].DissentCount
				for _, t := range contenders[1:] {
					if t.DissentCount < minDC {
						minDC = t.DissentCount
					}
				}
				narrowed2 := make([]OptionTally, 0, len(contenders))
				for _, t := range contenders {
					if t.DissentCount == minDC {
						narrowed2 = append(narrowed2, t)
					}
				}
				contenders = narrowed2
			}
			if len(contenders) > 1 {
				decision.Phase = AccordPhaseDeadlocked
				decision.DeadlockReason = DeadlockTie
				decision.TiedOptionIDs = sortedTallyIDs(contenders)
				return decision, nil
			}
		case TieBreakLexicographicID:
			contenders = contenders[:1]
		}
	}

	winnerID := contenders[0].OptionID
	var winnerOpt GovernanceOption
	for _, opt := range sortedOpts {
		if opt.ID == winnerID {
			winnerOpt = opt
			break
		}
	}

	decision.Phase = AccordPhaseDecided
	decision.WinningOptionID = winnerID
	decision.WinningBindingKind = winnerOpt.BindingKind
	decision.WinningCommitment = winnerOpt.BindingCommitment
	decision.WinningDisposition = winnerOpt.BindingDisposition
	decision.WinningActionHash = winnerOpt.BindingActionHash

	if !state.UseAggregates {
		for _, v := range votesByOption[winnerID] {
			if v.Position == BallotDissent {
				decision.WinningOptionDissents = append(decision.WinningOptionDissents, v)
			}
		}
		slices.SortFunc(decision.WinningOptionDissents, func(a, b GovernancePublicVote) int {
			if c := strings.Compare(a.Actor, b.Actor); c != 0 {
				return c
			}
			return strings.Compare(a.OptionID, b.OptionID)
		})
		decision.WinningOptionVetoes = append([]GovernanceVeto(nil), vetoesByOption[winnerID]...)
		slices.SortFunc(decision.WinningOptionVetoes, func(a, b GovernanceVeto) int {
			if c := strings.Compare(a.Actor, b.Actor); c != 0 {
				return c
			}
			return strings.Compare(a.OptionID, b.OptionID)
		})
	}
	return decision, nil
}

// EvaluateGovernancePromotion applies generation-independent promotion policy
// to select and canonically freeze 1..32 options from a verified terminal public
// Accord for a new Stage-2 sealed/threshold gate (default: two_phase_sealed).
func EvaluateGovernancePromotion(
	sourceDecision GovernanceDecision,
	sourcePrivacy BallotPrivacy,
	sourceOptions []GovernanceOption,
	req GovernancePromotionPolicy,
) (GovernancePromotionPlan, error) {
	if sourcePrivacy != BallotPrivacyPublic {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: promotion source must be public (got %q)", ErrGovernancePromotion, sourcePrivacy)
	}
	isTieDeadlock := sourceDecision.Phase == AccordPhaseDeadlocked && sourceDecision.DeadlockReason == DeadlockTie
	if sourceDecision.Phase != AccordPhaseDecided && !isTieDeadlock {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: source phase %q (deadlock=%q) is not promotable", ErrGovernancePromotion, sourceDecision.Phase, sourceDecision.DeadlockReason)
	}
	targetPrivacy, err := NormalizeV3BallotPrivacy(req.TargetPrivacy, BallotPrivacyTwoPhaseSealed)
	if err != nil {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: %w", ErrGovernancePromotion, err)
	}
	if targetPrivacy != BallotPrivacyPublic && req.TargetVeto.Mode != "" && req.TargetVeto.Mode != VetoDisabled {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: veto mode %q unsupported on target %q", ErrGovernancePromotion, req.TargetVeto.Mode, targetPrivacy)
	}
	if req.TopK < 0 {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: negative top_k %d", ErrGovernancePromotion, req.TopK)
	}
	if req.TopK > 0 && len(req.OptionIDs) > 0 {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: specify either top_k or explicit option_ids, not both", ErrGovernancePromotion)
	}
	if len(sourceOptions) == 0 {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: source has no options", ErrGovernancePromotion)
	}

	optByID := make(map[string]GovernanceOption, len(sourceOptions))
	for _, opt := range sourceOptions {
		optByID[opt.ID] = opt
	}
	tallyByID := make(map[string]OptionTally, len(sourceDecision.Tallies))
	for _, t := range sourceDecision.Tallies {
		tallyByID[t.OptionID] = t
	}

	var selected []GovernanceOption
	if len(req.OptionIDs) > 0 {
		seen := make(map[string]bool, len(req.OptionIDs))
		for _, id := range req.OptionIDs {
			if seen[id] {
				return GovernancePromotionPlan{}, fmt.Errorf("%w: duplicate promotion option_id %q", ErrGovernancePromotion, id)
			}
			opt, ok := optByID[id]
			if !ok {
				return GovernancePromotionPlan{}, fmt.Errorf("%w: option_id %q not present in source Accord", ErrGovernancePromotion, id)
			}
			seen[id] = true
			selected = append(selected, opt)
		}
	} else {
		ranked := make([]GovernanceOption, len(sourceOptions))
		copy(ranked, sourceOptions)
		slices.SortFunc(ranked, func(a, b GovernanceOption) int {
			ta, tb := tallyByID[a.ID], tallyByID[b.ID]
			if ta.Eligible != tb.Eligible {
				if ta.Eligible {
					return -1
				}
				return 1
			}
			if ta.ApproveWeight != tb.ApproveWeight {
				if ta.ApproveWeight > tb.ApproveWeight {
					return -1
				}
				return 1
			}
			if ta.ApproveCount != tb.ApproveCount {
				if ta.ApproveCount > tb.ApproveCount {
					return -1
				}
				return 1
			}
			if ta.DissentWeight != tb.DissentWeight {
				if ta.DissentWeight < tb.DissentWeight {
					return -1
				}
				return 1
			}
			if a.Priority != b.Priority {
				if a.Priority < b.Priority {
					return -1
				}
				return 1
			}
			return strings.Compare(a.ID, b.ID)
		})
		k := req.TopK
		if k == 0 || k > len(ranked) {
			k = len(ranked)
		}
		selected = ranked[:k]
	}

	if len(selected) == 0 || len(selected) > maxAccordOptions {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: promoted option count %d out of bounds [1,%d]", ErrGovernancePromotion, len(selected), maxAccordOptions)
	}
	slices.SortFunc(selected, func(a, b GovernanceOption) int {
		return strings.Compare(a.ID, b.ID)
	})
	ids := make([]string, len(selected))
	for i, opt := range selected {
		ids[i] = opt.ID
	}
	return GovernancePromotionPlan{
		TargetPrivacy:   targetPrivacy,
		FrozenOptions:   selected,
		FrozenOptionIDs: ids,
	}, nil
}

// EvaluateGovernanceAuthorization checks pure policy authorization without
// performing any side effect or referencing wire/transport types.
func EvaluateGovernanceAuthorization(
	decision GovernanceDecision,
	targetKind BindingKind,
	candidateCommitment string,
	proposedSuccessors []string,
	candidateSuccessors []string,
	successorSetCommitment string,
) error {
	if decision.Phase != AccordPhaseDecided || decision.WinningOptionID == "" || decision.WinningCommitment == "" {
		return fmt.Errorf("%w: accord did not reach decided outcome (phase=%q)", ErrGovernanceAuthorization, decision.Phase)
	}
	if len(candidateSuccessors) > 0 {
		if len(proposedSuccessors) == 0 {
			return fmt.Errorf("%w: no proposed successors in verified upstream evidence", ErrGovernanceAuthorization)
		}
		allowed := make(map[string]bool, len(proposedSuccessors))
		for _, h := range proposedSuccessors {
			allowed[h] = true
		}
		seen := make(map[string]bool, len(candidateSuccessors))
		for _, c := range candidateSuccessors {
			if c == "" || seen[c] || !allowed[c] {
				return fmt.Errorf("%w: successor %q is duplicate or was not proposed in upstream evidence", ErrGovernanceAuthorization, c)
			}
			seen[c] = true
		}
		switch decision.WinningBindingKind {
		case BindingProtocolSpecV3:
			if len(candidateSuccessors) != 1 || candidateSuccessors[0] != decision.WinningCommitment {
				return fmt.Errorf("%w: single successor commitment mismatch", ErrGovernanceAuthorization)
			}
			return nil
		case BindingDisposition:
			if decision.WinningDisposition != DispositionContinue && decision.WinningDisposition != DispositionRetry {
				return fmt.Errorf("%w: disposition %q cannot authorize successors", ErrGovernanceAuthorization, decision.WinningDisposition)
			}
			if successorSetCommitment == "" || decision.WinningActionHash != successorSetCommitment {
				return fmt.Errorf("%w: successor set action_hash mismatch", ErrGovernanceAuthorization)
			}
			return nil
		default:
			return fmt.Errorf("%w: unsupported successor binding kind %q", ErrGovernanceAuthorization, decision.WinningBindingKind)
		}
	}

	if decision.WinningBindingKind != targetKind {
		return fmt.Errorf("%w: winning binding kind %q != requested %q", ErrGovernanceAuthorization, decision.WinningBindingKind, targetKind)
	}
	if candidateCommitment == "" || candidateCommitment != decision.WinningCommitment {
		return fmt.Errorf("%w: commitment mismatch", ErrGovernanceAuthorization)
	}
	return nil
}

// --- Pure translation helpers from AccordOption/OptionGuard to GovernanceOption ---

func optionGuardToGovernance(g OptionGuard) GovernanceGuard {
	var out GovernanceGuard
	if len(g.AllOf) > 0 {
		out.AllOf = make([]GovernancePredicate, len(g.AllOf))
		for i, p := range g.AllOf {
			out.AllOf[i] = GovernancePredicate{
				EvidenceID:    p.EvidenceID,
				Op:            p.Op,
				Outcomes:      slices.Clone(p.Outcomes),
				Slot:          p.Slot,
				Digest:        p.Digest,
				ActorID:       p.ActorID,
				Dispositions:  slices.Clone(p.Dispositions),
				MinGeneration: p.MinGeneration,
			}
		}
	}
	if len(g.AnyOf) > 0 {
		out.AnyOf = make([]GovernancePredicate, len(g.AnyOf))
		for i, p := range g.AnyOf {
			out.AnyOf[i] = GovernancePredicate{
				EvidenceID:    p.EvidenceID,
				Op:            p.Op,
				Outcomes:      slices.Clone(p.Outcomes),
				Slot:          p.Slot,
				Digest:        p.Digest,
				ActorID:       p.ActorID,
				Dispositions:  slices.Clone(p.Dispositions),
				MinGeneration: p.MinGeneration,
			}
		}
	}
	return out
}

func roleReqsToGovernance(reqs []RoleRequirement) []GovernanceRoleRequirement {
	if len(reqs) == 0 {
		return nil
	}
	out := make([]GovernanceRoleRequirement, len(reqs))
	for i, r := range reqs {
		out[i] = GovernanceRoleRequirement{
			Role:         r.Role,
			MinApprovals: r.MinApprovals,
			MinWeight:    r.MinWeight,
		}
	}
	return out
}

func accordOptionToGovernance(opt AccordOption) GovernanceOption {
	return GovernanceOption{
		ID:                  opt.ID,
		Title:               opt.Title,
		Priority:            opt.Priority,
		Guard:               optionGuardToGovernance(opt.Guard),
		ExtraMandatoryRoles: roleReqsToGovernance(opt.ExtraMandatoryRoles),
		BindingKind:         opt.Binding.Kind,
		BindingCommitment:   opt.Binding.Commitment(),
		BindingDisposition:  opt.Binding.Disposition,
		BindingActionHash:   opt.Binding.ActionHash,
	}
}
