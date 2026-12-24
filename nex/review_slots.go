package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex/internal/nexpolicy"
	"github.com/WillBeebe/nexum/v3/nex/internal/protov3"
	"github.com/WillBeebe/nexum/v3/nex/internal/reviewcore"
)

// ReviewSlotProfile identifies the single active P2A assignment-bound review-slot
// authenticated wire profile. Zero dual readers or silent fallbacks exist.
const (
	ReviewSlotProfile = "nexum/review-slot/v1"

	MaxReviewSlotEpoch          = 64
	MaxReviewSlots              = 64
	MaxReviewEligiblePrincipals = 256

	ReviewSubjectIDDomain            = "nexum/review-slot/subject-id/v1\x00"
	ReviewSubjectSignDomain          = "nexum/review-slot/subject-sign/v1\x00"
	ReviewSlotPolicyHashDomain       = "nexum/review-slot/policy/v1\x00"
	ReviewSlotEligibilityHashDomain  = "nexum/review-slot/eligibility/v1\x00"
	AssignmentTransitionIDDomain     = "nexum/review-slot/assignment-id/v1\x00"
	AssignmentTransitionSignDomain   = "nexum/review-slot/assignment-sign/v1\x00"
	ReviewSlotVerdictChallengeDomain = "nexum/review-slot/verdict-challenge/v1\x00"
	ReviewSlotVerdictSignDomain      = "nexum/review-slot/verdict-sign/v1\x00"
	ReviewSlotVerdictReceiptDomain   = "nexum/review-slot/verdict-receipt/v1\x00"
	ReviewSlotSettlementHashDomain   = "nexum/review-slot/settlement-digest/v1\x00"
	ReviewSlotSettlementSignDomain   = "nexum/review-slot/settlement-sign/v1\x00"
)

var (
	ErrReviewSlotProfile                 = errors.New("nex: unsupported or mismatched review-slot profile")
	ErrReviewSlotSubject                 = errors.New("nex: invalid review subject")
	ErrReviewSlotSubjectMismatch         = errors.New("nex: review subject mismatch")
	ErrReviewSlotTransition              = errors.New("nex: invalid slot assignment transition")
	ErrReviewSlotFork                    = errors.New("nex: forked slot assignment transition")
	ErrReviewSlotSkippedEpoch            = errors.New("nex: skipped slot assignment epoch")
	ErrReviewSlotStaleEpoch              = errors.New("nex: stale slot assignment epoch")
	ErrReviewSlotTransitionAfterVerdict  = errors.New("nex: assignment transition prohibited after counted verdict")
	ErrReviewSlotDuplicatePrincipal      = errors.New("nex: duplicate principal across review slots or verdicts")
	ErrReviewSlotUnauthorizedEligibility = errors.New("nex: unauthorized reviewer eligibility expansion")
	ErrReviewSlotEligibilityExhausted    = errors.New("nex: eligible reviewer pool exhausted")
	ErrReviewSlotGuidedPin               = errors.New("nex: slot is bound to a pinned principal")
	ErrReviewSlotVerdict                 = errors.New("nex: invalid review slot verdict")
	ErrReviewSlotVerdictConflict         = errors.New("nex: conflicting review slot verdict for slot assignment")
	ErrReviewSlotMissingDissent          = errors.New("nex: missing or suppressed dissenting review")
	ErrReviewSlotLateBlockingConcern     = errors.New("nex: unadjudicated late blocking concern blocks acceptance")
	ErrReviewSlotSettlement              = errors.New("nex: invalid review slot settlement")
	ErrReviewSlotDecisionMismatch        = errors.New("nex: settlement decision does not match verified quorum or policy")
	ErrReviewSlotStaleSubject            = errors.New("nex: valid historical review bundle does not match current subject")
)

var reviewErrSentinels = [...]error{
	1:  ErrWireUnsupportedGeneration,
	2:  ErrWireUnsupportedSchema,
	3:  ErrWireKindMismatch,
	4:  ErrReviewSlotProfile,
	5:  ErrReviewSlotSubject,
	6:  ErrReviewSlotSubjectMismatch,
	7:  ErrReviewSlotTransition,
	8:  ErrReviewSlotFork,
	9:  ErrReviewSlotSkippedEpoch,
	10: ErrReviewSlotStaleEpoch,
	11: ErrReviewSlotTransitionAfterVerdict,
	12: ErrReviewSlotDuplicatePrincipal,
	13: ErrReviewSlotUnauthorizedEligibility,
	14: ErrReviewSlotEligibilityExhausted,
	15: ErrReviewSlotGuidedPin,
	16: ErrReviewSlotVerdict,
	17: ErrReviewSlotVerdictConflict,
	18: ErrReviewSlotMissingDissent,
	19: ErrReviewSlotLateBlockingConcern,
	20: ErrReviewSlotSettlement,
	21: ErrReviewSlotDecisionMismatch,
	22: ErrReviewSlotStaleSubject,
	23: ErrProtocolV3SoD,
	24: ErrWireUnsafeNumber,
}

func reviewSentinel(code int64, fallback error) error {
	if code > 0 && int(code) < len(reviewErrSentinels) && reviewErrSentinels[code] != nil {
		return reviewErrSentinels[code]
	}
	return fallback
}

func mapReviewErr(re reviewcore.ReviewErr, fallback error) error {
	p := reviewSentinel(re.Primary, fallback)
	if re.Secondary == 0 {
		return p
	}
	return fmt.Errorf("%w: %w", p, reviewSentinel(re.Secondary, fallback))
}

func toReviewSlotItems(slots []ReviewSlotSpec) []reviewcore.ReviewSlotItem {
	out := make([]reviewcore.ReviewSlotItem, len(slots))
	for i, sl := range slots {
		out[i] = reviewcore.ReviewSlotItem{SlotId: sl.SlotID, PinnedPrincipalId: sl.PinnedPrincipalID, RequiredModelFamily: sl.RequiredModelFamily}
	}
	return out
}

func toEligiblePrincipalItems(eps []ReviewEligiblePrincipal) []reviewcore.EligiblePrincipalItem {
	out := make([]reviewcore.EligiblePrincipalItem, len(eps))
	for i, ep := range eps {
		out[i] = reviewcore.EligiblePrincipalItem{
			PrincipalId: ep.Principal.ID(), SigningKeyHex: hex.EncodeToString(ep.Principal.Signing),
			PrincipalValid: ep.Principal.Validate() == nil, ModelFamily: ep.ModelFamily,
		}
	}
	return out
}

func toReviewSubjectMeta(s ReviewSubject, subjectDigest string) reviewcore.ReviewSubjectMeta {
	return reviewcore.ReviewSubjectMeta{
		AuthorityId: s.AuthorityID, SubjectDigest: subjectDigest, ProtocolId: s.ProtocolID, StageId: s.StageID,
		WorkerId: s.WorkerID, SelectedReportDigest: s.SelectedReportDigest, MaxSlotEpoch: int64(s.MaxSlotEpoch),
		Slots: toReviewSlotItems(s.Slots), EligiblePrincipals: toEligiblePrincipalItems(s.EligiblePrincipals),
	}
}

func toTransitionSpec(t AssignmentTransition) reviewcore.AssignmentTransitionSpec {
	return reviewcore.AssignmentTransitionSpec{
		WireGeneration: int64(t.WireGeneration), WireSchema: t.WireSchema, WireProfile: t.WireProfile, WireKind: string(t.WireKind),
		SubjectDigest: t.SubjectDigest, SlotId: t.SlotID, PriorAssignmentDigest: t.PriorAssignmentDigest,
		PriorEpoch: t.PriorEpoch, NextEpoch: t.NextEpoch, PriorPrincipalId: t.PriorPrincipalID,
		PrincipalId: t.PrincipalID, AuthorityId: t.AuthorityID, ReasonCode: string(t.ReasonCode), Reason: t.Reason,
		HasEvidenceRef: t.EvidenceRef != nil, EvidenceRefValid: t.EvidenceRef != nil && t.EvidenceRef.Validate() == nil,
	}
}

func toVerdictSpec(v ReviewSlotVerdict) reviewcore.ReviewSlotVerdictSpec {
	isNaN, isInf := math.IsNaN(v.Score), math.IsInf(v.Score, 0)
	isNegZero := !isNaN && !isInf && math.Signbit(v.Score) && v.Score == 0
	score := v.Score
	if isNaN || isInf || isNegZero {
		score = 0
	}
	return reviewcore.ReviewSlotVerdictSpec{
		WireGeneration: int64(v.WireGeneration), WireSchema: v.WireSchema, WireProfile: v.WireProfile, WireKind: string(v.WireKind),
		SubjectDigest: v.SubjectDigest, SlotId: v.SlotID, AssignmentDigest: v.AssignmentDigest, AssignmentEpoch: v.AssignmentEpoch,
		ProtocolId: v.ProtocolID, StageId: v.StageID, TargetDigest: v.TargetDigest, ReviewerId: v.ReviewerID,
		ModelFamily: v.ModelFamily, Severity: string(v.Severity), Approve: v.Approve,
		ScoreIsNan: isNaN, ScoreIsInf: isInf, ScoreIsNegZero: isNegZero, Score: score,
		Assessment: v.Assessment, AssessmentDigest: v.AssessmentDigest, AssessmentStreamId: v.AssessmentStreamID, ChallengeDigest: v.ChallengeDigest,
	}
}

func validateReviewSlotWireHeader(gen int, schema, profile string, kind, expectedKind WireKind) error {
	if err := ValidateWireHeaderV3(gen, schema, kind, expectedKind); err != nil {
		return err
	}
	if profile != ReviewSlotProfile {
		return ErrReviewSlotProfile
	}
	return nil
}

// ReviewSlotSpec defines one immutable logical review obligation (e.g. "review-a")
// inside a ReviewSubject. It never carries an assignment epoch or mutable occupant.
type ReviewSlotSpec struct {
	SlotID              string `json:"slot_id"`
	PinnedPrincipalID   string `json:"pinned_principal_id,omitempty"`
	RequiredModelFamily string `json:"required_model_family,omitempty"`
}

// ReviewEligiblePrincipal binds one preauthorized candidate reviewer (primary or
// reserve alternate) into a ReviewSubject's finite eligibility universe.
type ReviewEligiblePrincipal struct {
	Principal   Public `json:"principal"`
	ModelFamily string `json:"model_family,omitempty"`
}

// ReviewSubject is the immutable, authority-signed review subject separated from
// reviewer assignment history. It contains NO assignment epoch and NO mutable
// slot occupants so replacing a dead reviewer on one slot never alters the
// subject or invalidates sibling slot approvals.
type ReviewSubject struct {
	WireGeneration       int                       `json:"wire_generation"`
	WireSchema           string                    `json:"wire_schema"`
	WireProfile          string                    `json:"wire_profile"`
	WireKind             WireKind                  `json:"wire_kind"`
	GoalID               string                    `json:"goal_id,omitempty"`
	TaskID               string                    `json:"task_id"`
	AuthorityID          string                    `json:"authority_id"`
	WorkGeneration       uint64                    `json:"work_generation"`
	ProtocolID           string                    `json:"protocol_id"`
	SpecDigest           string                    `json:"spec_digest"`
	StageID              string                    `json:"stage_id"`
	WorkerID             string                    `json:"worker_id"`
	WorkerModelFamily    string                    `json:"worker_model_family,omitempty"`
	SelectedReportDigest string                    `json:"selected_report_digest"`
	ReviewInputManifest  EvidenceManifest          `json:"review_input_manifest"`
	ResolvedDependencies []TaskDependency          `json:"resolved_dependencies,omitempty"`
	Slots                []ReviewSlotSpec          `json:"slots"`
	Quorum               WitnessQuorum             `json:"quorum"`
	ReviewPolicy         GradedReviewPolicy        `json:"review_policy"`
	MaxSlotEpoch         int                       `json:"max_slot_epoch,omitempty"`
	RequireCausalSoD     bool                      `json:"require_causal_sod,omitempty"`
	SoDPolicyDigest      string                    `json:"sod_policy_digest,omitempty"`
	PolicyDigest         string                    `json:"policy_digest"`
	EligiblePrincipals   []ReviewEligiblePrincipal `json:"eligible_principals"`
	EligibilityDigest    string                    `json:"eligibility_digest"`
	Signature            []byte                    `json:"signature"`
}

type reviewSubjectSignPayload struct {
	WireGeneration       int                       `json:"wire_generation"`
	WireSchema           string                    `json:"wire_schema"`
	WireProfile          string                    `json:"wire_profile"`
	WireKind             WireKind                  `json:"wire_kind"`
	GoalID               string                    `json:"goal_id,omitempty"`
	TaskID               string                    `json:"task_id"`
	AuthorityID          string                    `json:"authority_id"`
	WorkGeneration       uint64                    `json:"work_generation"`
	ProtocolID           string                    `json:"protocol_id"`
	SpecDigest           string                    `json:"spec_digest"`
	StageID              string                    `json:"stage_id"`
	WorkerID             string                    `json:"worker_id"`
	WorkerModelFamily    string                    `json:"worker_model_family,omitempty"`
	SelectedReportDigest string                    `json:"selected_report_digest"`
	ReviewInputManifest  EvidenceManifest          `json:"review_input_manifest"`
	ResolvedDependencies []TaskDependency          `json:"resolved_dependencies,omitempty"`
	Slots                []ReviewSlotSpec          `json:"slots"`
	Quorum               WitnessQuorum             `json:"quorum"`
	ReviewPolicy         GradedReviewPolicy        `json:"review_policy"`
	MaxSlotEpoch         int                       `json:"max_slot_epoch,omitempty"`
	RequireCausalSoD     bool                      `json:"require_causal_sod,omitempty"`
	SoDPolicyDigest      string                    `json:"sod_policy_digest,omitempty"`
	PolicyDigest         string                    `json:"policy_digest"`
	EligiblePrincipals   []ReviewEligiblePrincipal `json:"eligible_principals"`
	EligibilityDigest    string                    `json:"eligibility_digest"`
}

func reviewSubjectPayload(s ReviewSubject) reviewSubjectSignPayload {
	rp := s.ReviewPolicy
	rp.MinAverageScore = normalizeScore(rp.MinAverageScore)
	return reviewSubjectSignPayload{
		WireGeneration:       s.WireGeneration,
		WireSchema:           s.WireSchema,
		WireProfile:          s.WireProfile,
		WireKind:             s.WireKind,
		GoalID:               s.GoalID,
		TaskID:               s.TaskID,
		AuthorityID:          s.AuthorityID,
		WorkGeneration:       s.WorkGeneration,
		ProtocolID:           s.ProtocolID,
		SpecDigest:           s.SpecDigest,
		StageID:              s.StageID,
		WorkerID:             s.WorkerID,
		WorkerModelFamily:    s.WorkerModelFamily,
		SelectedReportDigest: s.SelectedReportDigest,
		ReviewInputManifest:  s.ReviewInputManifest,
		ResolvedDependencies: s.ResolvedDependencies,
		Slots:                s.Slots,
		Quorum:               s.Quorum,
		ReviewPolicy:         rp,
		MaxSlotEpoch:         s.MaxSlotEpoch,
		RequireCausalSoD:     s.RequireCausalSoD,
		SoDPolicyDigest:      s.SoDPolicyDigest,
		PolicyDigest:         s.PolicyDigest,
		EligiblePrincipals:   s.EligiblePrincipals,
		EligibilityDigest:    s.EligibilityDigest,
	}
}

func effectiveMaxSlotEpoch(s ReviewSubject) int {
	if s.MaxSlotEpoch > 0 {
		return s.MaxSlotEpoch
	}
	return MaxReviewSlotEpoch
}

func cloneEvidenceManifestPtr(m *EvidenceManifest) *EvidenceManifest {
	if m == nil {
		return nil
	}
	cp := cloneEvidenceManifestValue(*m)
	return &cp
}

func cloneEvidenceManifestValue(m EvidenceManifest) EvidenceManifest {
	return EvidenceManifest{
		Inputs:     slices.Clone(m.Inputs),
		Outputs:    slices.Clone(m.Outputs),
		MethodHash: m.MethodHash,
		Claims:     slices.Clone(m.Claims),
	}
}

func normalizeEvidenceManifest(m EvidenceManifest) EvidenceManifest {
	out := cloneEvidenceManifestValue(m)
	if len(out.Inputs) > 1 {
		slices.SortFunc(out.Inputs, func(a, b NamedArtifact) int {
			return strings.Compare(a.Name, b.Name)
		})
	}
	if len(out.Outputs) > 1 {
		slices.SortFunc(out.Outputs, func(a, b NamedArtifact) int {
			return strings.Compare(a.Name, b.Name)
		})
	}
	if len(out.Claims) > 1 {
		slices.Sort(out.Claims)
	}
	return out
}

func cloneReviewSubject(s ReviewSubject) ReviewSubject {
	out := s
	out.ReviewInputManifest = cloneEvidenceManifestValue(s.ReviewInputManifest)
	out.ResolvedDependencies = slices.Clone(s.ResolvedDependencies)
	out.Slots = slices.Clone(s.Slots)
	if len(s.EligiblePrincipals) > 0 {
		out.EligiblePrincipals = make([]ReviewEligiblePrincipal, len(s.EligiblePrincipals))
		for i, ep := range s.EligiblePrincipals {
			out.EligiblePrincipals[i] = ReviewEligiblePrincipal{
				Principal:   clonePublic(ep.Principal),
				ModelFamily: ep.ModelFamily,
			}
		}
	} else {
		out.EligiblePrincipals = nil
	}
	out.Signature = slices.Clone(s.Signature)
	return out
}

// ComputeReviewSubjectPolicyDigest returns the canonical domain-separated SHA-256
// commitment over s's slot policy, quorum, graded policy, epoch cap, and CausalSoD pin.
func ComputeReviewSubjectPolicyDigest(s ReviewSubject) (string, error) {
	rp := s.ReviewPolicy
	rp.MinAverageScore = normalizeScore(rp.MinAverageScore)
	raw, err := json.Marshal(struct {
		Domain           string             `json:"domain"`
		Slots            []ReviewSlotSpec   `json:"slots"`
		Quorum           WitnessQuorum      `json:"quorum"`
		ReviewPolicy     GradedReviewPolicy `json:"review_policy"`
		MaxSlotEpoch     int                `json:"max_slot_epoch,omitempty"`
		RequireCausalSoD bool               `json:"require_causal_sod,omitempty"`
		SoDPolicyDigest  string             `json:"sod_policy_digest,omitempty"`
	}{
		Domain:           ReviewSlotPolicyHashDomain,
		Slots:            s.Slots,
		Quorum:           s.Quorum,
		ReviewPolicy:     rp,
		MaxSlotEpoch:     s.MaxSlotEpoch,
		RequireCausalSoD: s.RequireCausalSoD,
		SoDPolicyDigest:  s.SoDPolicyDigest,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ComputeReviewSubjectEligibilityDigest returns the canonical domain-separated
// SHA-256 commitment over the preauthorized eligible principals slice.
func ComputeReviewSubjectEligibilityDigest(principals []ReviewEligiblePrincipal) (string, error) {
	raw, err := json.Marshal(struct {
		Domain             string                    `json:"domain"`
		EligiblePrincipals []ReviewEligiblePrincipal `json:"eligible_principals"`
	}{
		Domain:             ReviewSlotEligibilityHashDomain,
		EligiblePrincipals: principals,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func validateSortedEvidenceManifest(sentinel error, field string, m EvidenceManifest) error {
	if err := m.Validate(); err != nil {
		return fmt.Errorf("%w: %s: %w", sentinel, field, err)
	}
	ins := make([]string, len(m.Inputs))
	for i, a := range m.Inputs {
		ins[i] = a.Name
	}
	outs := make([]string, len(m.Outputs))
	for i, a := range m.Outputs {
		outs[i] = a.Name
	}
	ok, err := reviewcore.TryValidateSortedManifestNames(ins, outs, m.Claims)
	if err != nil || !ok {
		return fmt.Errorf("%w: %s entries must be canonically sorted", sentinel, field)
	}
	return nil
}

func validateReviewSubjectShape(s ReviewSubject) error {
	if err := validateSortedEvidenceManifest(ErrReviewSlotSubject, "review_input_manifest", s.ReviewInputManifest); err != nil {
		return err
	}
	if err := s.Quorum.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrReviewSlotSubject, err)
	}
	if err := s.ReviewPolicy.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrReviewSlotSubject, err)
	}
	wantPolicy, err := ComputeReviewSubjectPolicyDigest(s)
	if err != nil {
		return ErrReviewSlotSubject
	}
	wantElig, err := ComputeReviewSubjectEligibilityDigest(s.EligiblePrincipals)
	if err != nil {
		return ErrReviewSlotSubject
	}
	deps := make([]reviewcore.ResolvedDepItem, len(s.ResolvedDependencies))
	for i, d := range s.ResolvedDependencies {
		deps[i] = reviewcore.ResolvedDepItem{Input: d.Input, TaskId: d.TaskID, ProtocolId: d.ProtocolID, Head: d.Head, Slot: d.Slot, Digest: d.Digest, Outcome: string(d.Outcome)}
	}
	res, ferr := reviewcore.TryValidateReviewSubjectShape(reviewcore.ReviewSubjectSpec{
		WireGeneration: int64(s.WireGeneration), WireSchema: s.WireSchema, WireProfile: s.WireProfile, WireKind: string(s.WireKind),
		GoalId: s.GoalID, TaskId: s.TaskID, AuthorityId: s.AuthorityID, WorkGeneration: s.WorkGeneration,
		ProtocolId: s.ProtocolID, SpecDigest: s.SpecDigest, StageId: s.StageID, WorkerId: s.WorkerID,
		WorkerModelFamily: s.WorkerModelFamily, SelectedReportDigest: s.SelectedReportDigest, ResolvedDeps: deps,
		QuorumTotalN: int64(s.Quorum.TotalN), MinAvgScoreNegZero: math.Signbit(s.ReviewPolicy.MinAverageScore) && s.ReviewPolicy.MinAverageScore == 0,
		MaxSlotEpoch: int64(s.MaxSlotEpoch), SodPolicyDigest: s.SoDPolicyDigest, PolicyDigest: s.PolicyDigest,
		WantPolicyDigest: wantPolicy, EligibilityDigest: s.EligibilityDigest, WantEligibilityDigest: wantElig,
		Slots: toReviewSlotItems(s.Slots), EligiblePrincipals: toEligiblePrincipalItems(s.EligiblePrincipals),
	})
	if ferr != nil {
		return ErrReviewSlotSubject
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotSubject)
	}
	return nil
}

// Digest returns the canonical domain-separated SHA-256 identity of this
// ReviewSubject (independent of any assignment epoch or slot occupant).
func (s ReviewSubject) Digest() (string, error) {
	if err := validateReviewSubjectShape(s); err != nil {
		return "", err
	}
	if len(s.Signature) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: missing signature", ErrProtocolV3Signature)
	}
	raw, err := json.Marshal(struct {
		Domain  string                   `json:"domain"`
		Subject reviewSubjectSignPayload `json:"subject"`
	}{
		Domain:  ReviewSubjectIDDomain,
		Subject: reviewSubjectPayload(s),
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SignReviewSubject canonicalizes ReviewSubject sets, binds policy and
// eligibility commitments, and signs it with authority under ReviewSubjectSignDomain.
func SignReviewSubject(authority Identity, subj ReviewSubject) (ReviewSubject, error) {
	pub, err := authority.Public()
	if err != nil {
		return ReviewSubject{}, newValidationError(ErrProtocolV3Signature, "authority", err.Error(), "provide a valid Ed25519 authority Identity")
	}
	out := cloneReviewSubject(subj)
	out.WireGeneration = WireGenerationV3
	out.WireSchema = WireSchemaV3
	out.WireProfile = ReviewSlotProfile
	out.WireKind = WireKindReviewSubject
	if out.AuthorityID == "" {
		out.AuthorityID = pub.ID()
	} else if out.AuthorityID != pub.ID() {
		return ReviewSubject{}, newValidationError(ErrReviewSlotSubject, "authority_id", "authority_id does not match signing identity ID", "leave authority_id empty or match authority Public.ID()")
	}
	out.ReviewPolicy.MinAverageScore = normalizeScore(out.ReviewPolicy.MinAverageScore)
	out.ReviewInputManifest = normalizeEvidenceManifest(out.ReviewInputManifest)
	if len(out.ResolvedDependencies) > 1 {
		slices.SortFunc(out.ResolvedDependencies, func(a, b TaskDependency) int {
			return strings.Compare(a.Input, b.Input)
		})
	}
	if len(out.Slots) > 1 {
		slices.SortFunc(out.Slots, func(a, b ReviewSlotSpec) int {
			return strings.Compare(a.SlotID, b.SlotID)
		})
	}
	if len(out.EligiblePrincipals) > 1 {
		slices.SortFunc(out.EligiblePrincipals, func(a, b ReviewEligiblePrincipal) int {
			return strings.Compare(a.Principal.ID(), b.Principal.ID())
		})
	}

	policyDigest, err := ComputeReviewSubjectPolicyDigest(out)
	if err != nil {
		return ReviewSubject{}, err
	}
	if out.PolicyDigest == "" {
		out.PolicyDigest = policyDigest
	} else if out.PolicyDigest != policyDigest {
		return ReviewSubject{}, newValidationError(ErrReviewSlotSubject, "policy_digest", "provided policy_digest does not match canonical policy", "leave policy_digest empty or match ComputeReviewSubjectPolicyDigest")
	}
	eligDigest, err := ComputeReviewSubjectEligibilityDigest(out.EligiblePrincipals)
	if err != nil {
		return ReviewSubject{}, err
	}
	if out.EligibilityDigest == "" {
		out.EligibilityDigest = eligDigest
	} else if out.EligibilityDigest != eligDigest {
		return ReviewSubject{}, newValidationError(ErrReviewSlotSubject, "eligibility_digest", "provided eligibility_digest does not match canonical eligible_principals", "leave eligibility_digest empty or match ComputeReviewSubjectEligibilityDigest")
	}
	if err := validateReviewSubjectShape(out); err != nil {
		return ReviewSubject{}, err
	}
	sig, err := protocolV3Sign(authority, ReviewSubjectSignDomain, reviewSubjectPayload(out))
	if err != nil {
		return ReviewSubject{}, err
	}
	out.Signature = sig
	return out, nil
}

// VerifyReviewSubject validates s's P2A wire profile, canonical structure,
// policy/eligibility commitments, and Ed25519 signature against authorityPub.
func VerifyReviewSubject(authorityPub Public, s ReviewSubject) error {
	if err := authorityPub.Validate(); err != nil {
		return newValidationError(ErrProtocolV3Signature, "public_key", err.Error(), "provide a valid Ed25519 Public key")
	}
	if err := validateReviewSubjectShape(s); err != nil {
		return err
	}
	if s.AuthorityID != authorityPub.ID() {
		return newValidationError(ErrReviewSlotSubject, "authority_id", "authority_id does not match authority public key ID", "verify with the Public key matching subject.authority_id")
	}
	return protocolV3VerifyValidatedPub(authorityPub, ReviewSubjectSignDomain, reviewSubjectPayload(s), s.Signature)
}

// EncodeReviewSubjectCanonical encodes a validated ReviewSubject in strict canonical V3 JSON.
func EncodeReviewSubjectCanonical(s ReviewSubject) ([]byte, error) {
	if err := validateReviewSubjectShape(s); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(s, MaxWireSpecBytes)
}

// DecodeReviewSubjectStrict strictly decodes a ReviewSubject with zero dual readers or silent fallbacks.
func DecodeReviewSubjectStrict(raw []byte) (ReviewSubject, error) {
	var s ReviewSubject
	if err := DecodeStrictJSON(raw, MaxWireSpecBytes, &s); err != nil {
		return ReviewSubject{}, err
	}
	if err := validateReviewSubjectShape(s); err != nil {
		return ReviewSubject{}, err
	}
	return s, nil
}

// --- AssignmentTransition ---

// AssignmentTransitionReason classifies why a logical review slot transitioned
// to an assigned principal.
type AssignmentTransitionReason string

const (
	TransitionReasonInitialAssignment     AssignmentTransitionReason = "initial_assignment"
	TransitionReasonConfirmedTerminalLoss AssignmentTransitionReason = "confirmed_terminal_loss"
	TransitionReasonExplicitRelease       AssignmentTransitionReason = "explicit_release"
	TransitionReasonAuthorizedRevocation  AssignmentTransitionReason = "authorized_revocation"
)

func (r AssignmentTransitionReason) validForEpoch(nextEpoch uint64) bool {
	var pr nexpolicy.TransitionReasonV3
	switch r {
	case TransitionReasonInitialAssignment:
		pr = nexpolicy.TransitionReasonV3InitialAssignment
	case TransitionReasonConfirmedTerminalLoss:
		pr = nexpolicy.TransitionReasonV3ConfirmedTerminalLoss
	case TransitionReasonExplicitRelease:
		pr = nexpolicy.TransitionReasonV3ExplicitRelease
	case TransitionReasonAuthorizedRevocation:
		pr = nexpolicy.TransitionReasonV3AuthorizedRevocation
	default:
		return false
	}
	ok, err := nexpolicy.TransitionReasonValidForEpoch(pr, nextEpoch == 1)
	return err == nil && ok
}

// AssignmentTransition is an authority-signed, hash-chained record assigning
// one eligible principal to a logical review slot at a monotonic epoch.
// Epoch 1 records the initial assignment (PriorEpoch=0, PriorAssignmentDigest="").
// Replacement epochs (>=2) bind PriorAssignmentDigest, PriorPrincipalID,
// ReasonCode, Reason, and a mandatory objective EvidenceRef of loss or release.
type AssignmentTransition struct {
	WireGeneration        int                        `json:"wire_generation"`
	WireSchema            string                     `json:"wire_schema"`
	WireProfile           string                     `json:"wire_profile"`
	WireKind              WireKind                   `json:"wire_kind"`
	SubjectDigest         string                     `json:"subject_digest"`
	SlotID                string                     `json:"slot_id"`
	PriorAssignmentDigest string                     `json:"prior_assignment_digest,omitempty"`
	PriorEpoch            uint64                     `json:"prior_epoch"`
	NextEpoch             uint64                     `json:"next_epoch"`
	PriorPrincipalID      string                     `json:"prior_principal_id,omitempty"`
	PrincipalID           string                     `json:"principal_id"`
	AuthorityID           string                     `json:"authority_id"`
	ReasonCode            AssignmentTransitionReason `json:"reason_code"`
	Reason                string                     `json:"reason"`
	EvidenceRef           *ArtifactRef               `json:"evidence_ref,omitempty"`
	Signature             []byte                     `json:"signature"`
}

type assignmentTransitionSignPayload struct {
	WireGeneration        int                        `json:"wire_generation"`
	WireSchema            string                     `json:"wire_schema"`
	WireProfile           string                     `json:"wire_profile"`
	WireKind              WireKind                   `json:"wire_kind"`
	SubjectDigest         string                     `json:"subject_digest"`
	SlotID                string                     `json:"slot_id"`
	PriorAssignmentDigest string                     `json:"prior_assignment_digest,omitempty"`
	PriorEpoch            uint64                     `json:"prior_epoch"`
	NextEpoch             uint64                     `json:"next_epoch"`
	PriorPrincipalID      string                     `json:"prior_principal_id,omitempty"`
	PrincipalID           string                     `json:"principal_id"`
	AuthorityID           string                     `json:"authority_id"`
	ReasonCode            AssignmentTransitionReason `json:"reason_code"`
	Reason                string                     `json:"reason"`
	EvidenceRef           *ArtifactRef               `json:"evidence_ref,omitempty"`
}

func assignmentTransitionPayload(t AssignmentTransition) assignmentTransitionSignPayload {
	return assignmentTransitionSignPayload{
		WireGeneration:        t.WireGeneration,
		WireSchema:            t.WireSchema,
		WireProfile:           t.WireProfile,
		WireKind:              t.WireKind,
		SubjectDigest:         t.SubjectDigest,
		SlotID:                t.SlotID,
		PriorAssignmentDigest: t.PriorAssignmentDigest,
		PriorEpoch:            t.PriorEpoch,
		NextEpoch:             t.NextEpoch,
		PriorPrincipalID:      t.PriorPrincipalID,
		PrincipalID:           t.PrincipalID,
		AuthorityID:           t.AuthorityID,
		ReasonCode:            t.ReasonCode,
		Reason:                t.Reason,
		EvidenceRef:           t.EvidenceRef,
	}
}

func cloneAssignmentTransition(t AssignmentTransition) AssignmentTransition {
	out := t
	if t.EvidenceRef != nil {
		ref := *t.EvidenceRef
		out.EvidenceRef = &ref
	}
	out.Signature = slices.Clone(t.Signature)
	return out
}

func validateAssignmentTransitionShape(t AssignmentTransition) error {
	res, err := reviewcore.TryValidateAssignmentTransitionShape(toTransitionSpec(t))
	if err != nil {
		return ErrReviewSlotTransition
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotTransition)
	}
	return nil
}

// Digest returns the canonical domain-separated SHA-256 identity of this AssignmentTransition.
func (t AssignmentTransition) Digest() (string, error) {
	if err := validateAssignmentTransitionShape(t); err != nil {
		return "", err
	}
	if len(t.Signature) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: missing signature", ErrProtocolV3Signature)
	}
	raw, err := json.Marshal(struct {
		Domain     string                          `json:"domain"`
		Transition assignmentTransitionSignPayload `json:"transition"`
	}{
		Domain:     AssignmentTransitionIDDomain,
		Transition: assignmentTransitionPayload(t),
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SignAssignmentTransition populates P2A wire identity fields and signs t with
// authority under AssignmentTransitionSignDomain.
func SignAssignmentTransition(authority Identity, tr AssignmentTransition) (AssignmentTransition, error) {
	pub, err := authority.Public()
	if err != nil {
		return AssignmentTransition{}, newValidationError(ErrProtocolV3Signature, "authority", err.Error(), "provide a valid Ed25519 authority Identity")
	}
	out := cloneAssignmentTransition(tr)
	out.WireGeneration = WireGenerationV3
	out.WireSchema = WireSchemaV3
	out.WireProfile = ReviewSlotProfile
	out.WireKind = WireKindAssignmentTransition
	if out.AuthorityID == "" {
		out.AuthorityID = pub.ID()
	} else if out.AuthorityID != pub.ID() {
		return AssignmentTransition{}, newValidationError(ErrReviewSlotTransition, "authority_id", "authority_id does not match signer", "leave authority_id empty or match authority Public.ID()")
	}
	if out.NextEpoch == 0 {
		out.NextEpoch = out.PriorEpoch + 1
	}
	if out.NextEpoch == 1 && out.ReasonCode == "" {
		out.ReasonCode = TransitionReasonInitialAssignment
	}
	if err := validateAssignmentTransitionShape(out); err != nil {
		return AssignmentTransition{}, err
	}
	sig, err := protocolV3Sign(authority, AssignmentTransitionSignDomain, assignmentTransitionPayload(out))
	if err != nil {
		return AssignmentTransition{}, err
	}
	out.Signature = sig
	return out, nil
}

// VerifyAssignmentTransition verifies tr against authorityPub and subject without
// checking multi-transition sequence history.
func VerifyAssignmentTransition(authorityPub Public, subject ReviewSubject, tr AssignmentTransition) error {
	if err := authorityPub.Validate(); err != nil {
		return newValidationError(ErrProtocolV3Signature, "public_key", err.Error(), "provide a valid Ed25519 Public key")
	}
	if err := VerifyReviewSubject(authorityPub, subject); err != nil {
		return err
	}
	subjectDigest, err := subject.Digest()
	if err != nil {
		return err
	}
	return verifyAssignmentTransitionWithSubjectDigest(authorityPub, subject, subjectDigest, tr)
}

func verifyAssignmentTransitionWithSubjectDigest(authorityPub Public, subject ReviewSubject, subjectDigest string, tr AssignmentTransition) error {
	res, err := reviewcore.TryVerifyAssignmentTransitionAgainstSubject(authorityPub.ID(), toReviewSubjectMeta(subject, subjectDigest), toTransitionSpec(tr))
	if err != nil {
		return ErrReviewSlotTransition
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotTransition)
	}
	return protocolV3VerifyValidatedPub(authorityPub, AssignmentTransitionSignDomain, assignmentTransitionPayload(tr), tr.Signature)
}

// VerifyAssignmentTransitionHistory verifies an ordered sequence of
// AssignmentTransitions against authorityPub and subject, rejecting initial
// omissions, skipped epochs, stale/reordered epochs, forks, duplicate active
// principals, or reuse of terminals-lost/revoked principals.
func VerifyAssignmentTransitionHistory(
	authorityPub Public,
	subject ReviewSubject,
	transitions []AssignmentTransition,
) (map[string][]AssignmentTransition, map[string]AssignmentTransition, error) {
	if err := VerifyReviewSubject(authorityPub, subject); err != nil {
		return nil, nil, err
	}
	subjectDigest, err := subject.Digest()
	if err != nil {
		return nil, nil, err
	}
	maxTotal := len(subject.Slots) * effectiveMaxSlotEpoch(subject)
	if len(transitions) > maxTotal {
		return nil, nil, newBoundValidationError(ErrReviewSlotTransition, "transitions", int64(len(transitions)), int64(maxTotal), "transition history exceeds maximum slot*epoch bound", "bound assignment transitions per slot")
	}

	bySlot := make(map[string][]AssignmentTransition, len(subject.Slots))
	selected := make(map[string]AssignmentTransition, len(subject.Slots))
	pTrans := make([]protov3.AssignmentTransSpec, 0, len(transitions))

	for i, tr := range transitions {
		if err := verifyAssignmentTransitionWithSubjectDigest(authorityPub, subject, subjectDigest, tr); err != nil {
			return nil, nil, fmt.Errorf("transitions[%d]: %w", i, err)
		}
		cloned := cloneAssignmentTransition(tr)
		hist := bySlot[tr.SlotID]
		item := protov3.AssignmentTransSpec{
			SlotId:           tr.SlotID,
			PriorDigest:      tr.PriorAssignmentDigest,
			PriorEpoch:       tr.PriorEpoch,
			NextEpoch:        tr.NextEpoch,
			PriorPrincipalId: tr.PriorPrincipalID,
			PrincipalId:      tr.PrincipalID,
			ReasonCode:       string(tr.ReasonCode),
		}
		if len(hist) > 0 {
			prev := hist[len(hist)-1]
			prevDigest, err := prev.Digest()
			if err != nil {
				return nil, nil, err
			}
			item.HasPrev = true
			item.ExpectedPriorDigest = prevDigest
			item.ExpectedPriorEpoch = prev.NextEpoch
			item.ExpectedPriorPrincipalId = prev.PrincipalID
		}
		pTrans = append(pTrans, item)
		bySlot[tr.SlotID] = append(hist, cloned)
		selected[tr.SlotID] = cloned
	}

	declaredSlots := make([]string, len(subject.Slots))
	for i, sl := range subject.Slots {
		declaredSlots[i] = sl.SlotID
	}
	res, err := protov3.TryVerifyAssignmentTransitionChain(declaredSlots, pTrans)
	if err != nil {
		return nil, nil, newValidationError(ErrReviewSlotTransition, "transitions", err.Error(), "verify assignment chain invariants")
	}
	if !res.Ok {
		sentinel := ErrReviewSlotTransition
		switch res.Err.Sentinel {
		case "ErrReviewSlotSkippedEpoch":
			sentinel = ErrReviewSlotSkippedEpoch
		case "ErrReviewSlotStaleEpoch":
			sentinel = ErrReviewSlotStaleEpoch
		case "ErrReviewSlotFork":
			sentinel = ErrReviewSlotFork
		case "ErrReviewSlotDuplicatePrincipal":
			sentinel = ErrReviewSlotDuplicatePrincipal
		}
		return nil, nil, newValidationError(sentinel, res.Err.Field, res.Err.Reason, res.Err.Hint)
	}
	return bySlot, selected, nil
}

// EncodeAssignmentTransitionCanonical encodes t in strict canonical V3 JSON.
func EncodeAssignmentTransitionCanonical(t AssignmentTransition) ([]byte, error) {
	if err := validateAssignmentTransitionShape(t); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(t, MaxWireSmallBytes)
}

// DecodeAssignmentTransitionStrict strictly decodes an AssignmentTransition.
func DecodeAssignmentTransitionStrict(raw []byte) (AssignmentTransition, error) {
	var t AssignmentTransition
	if err := DecodeStrictJSON(raw, MaxWireSmallBytes, &t); err != nil {
		return AssignmentTransition{}, err
	}
	if err := validateAssignmentTransitionShape(t); err != nil {
		return AssignmentTransition{}, err
	}
	return t, nil
}

// --- ReviewSlotVerdict ---

// ReviewSlotVerdict is an assignment-bound, Ed25519-signed reviewer evaluation.
// It binds the reviewer's own AssignmentTransition and the immutable
// ReviewSubject, NEVER another slot's mutable head.
type ReviewSlotVerdict struct {
	WireGeneration     int            `json:"wire_generation"`
	WireSchema         string         `json:"wire_schema"`
	WireProfile        string         `json:"wire_profile"`
	WireKind           WireKind       `json:"wire_kind"`
	SubjectDigest      string         `json:"subject_digest"`
	SlotID             string         `json:"slot_id"`
	AssignmentDigest   string         `json:"assignment_digest"`
	AssignmentEpoch    uint64         `json:"assignment_epoch"`
	ProtocolID         string         `json:"protocol_id"`
	StageID            string         `json:"stage_id"`
	TargetDigest       string         `json:"target_digest"`
	ReviewerID         string         `json:"reviewer_id"`
	ModelFamily        string         `json:"model_family"`
	Severity           ReviewSeverity `json:"severity"`
	Approve            bool           `json:"approve"`
	Score              float64        `json:"score"`
	Assessment         string         `json:"assessment"`
	AssessmentDigest   string         `json:"assessment_digest,omitempty"`
	AssessmentStreamID string         `json:"assessment_stream_id,omitempty"`
	ChallengeDigest    string         `json:"challenge_digest"`
	Signature          []byte         `json:"signature"`
}

type reviewSlotVerdictSignPayload struct {
	WireGeneration     int            `json:"wire_generation"`
	WireSchema         string         `json:"wire_schema"`
	WireProfile        string         `json:"wire_profile"`
	WireKind           WireKind       `json:"wire_kind"`
	SubjectDigest      string         `json:"subject_digest"`
	SlotID             string         `json:"slot_id"`
	AssignmentDigest   string         `json:"assignment_digest"`
	AssignmentEpoch    uint64         `json:"assignment_epoch"`
	ProtocolID         string         `json:"protocol_id"`
	StageID            string         `json:"stage_id"`
	TargetDigest       string         `json:"target_digest"`
	ReviewerID         string         `json:"reviewer_id"`
	ModelFamily        string         `json:"model_family"`
	Severity           ReviewSeverity `json:"severity"`
	Approve            bool           `json:"approve"`
	Score              float64        `json:"score"`
	Assessment         string         `json:"assessment"`
	AssessmentDigest   string         `json:"assessment_digest,omitempty"`
	AssessmentStreamID string         `json:"assessment_stream_id,omitempty"`
	ChallengeDigest    string         `json:"challenge_digest"`
}

func reviewSlotVerdictPayload(v ReviewSlotVerdict) reviewSlotVerdictSignPayload {
	return reviewSlotVerdictSignPayload{
		WireGeneration:     v.WireGeneration,
		WireSchema:         v.WireSchema,
		WireProfile:        v.WireProfile,
		WireKind:           v.WireKind,
		SubjectDigest:      v.SubjectDigest,
		SlotID:             v.SlotID,
		AssignmentDigest:   v.AssignmentDigest,
		AssignmentEpoch:    v.AssignmentEpoch,
		ProtocolID:         v.ProtocolID,
		StageID:            v.StageID,
		TargetDigest:       v.TargetDigest,
		ReviewerID:         v.ReviewerID,
		ModelFamily:        v.ModelFamily,
		Severity:           v.Severity,
		Approve:            v.Approve,
		Score:              normalizeScore(v.Score),
		Assessment:         v.Assessment,
		AssessmentDigest:   v.AssessmentDigest,
		AssessmentStreamID: v.AssessmentStreamID,
		ChallengeDigest:    v.ChallengeDigest,
	}
}

func cloneReviewSlotVerdict(v ReviewSlotVerdict) ReviewSlotVerdict {
	out := v
	out.Signature = slices.Clone(v.Signature)
	return out
}

// ComputeReviewSlotVerdictChallenge derives the canonical challenge digest
// pinning a ReviewSlotVerdict solely to the immutable ReviewSubject and the
// reviewer's own AssignmentTransition (never to any sibling slot's mutable state).
func ComputeReviewSlotVerdictChallenge(subject ReviewSubject, assignment AssignmentTransition) (string, error) {
	subjectDigest, err := subject.Digest()
	if err != nil {
		return "", err
	}
	assignmentDigest, err := assignment.Digest()
	if err != nil {
		return "", err
	}
	if assignment.SubjectDigest != subjectDigest {
		return "", newValidationError(ErrReviewSlotSubjectMismatch, "subject_digest", "assignment subject_digest does not match subject", "bind assignment to subject.Digest()")
	}
	if !slices.ContainsFunc(subject.Slots, func(sl ReviewSlotSpec) bool { return sl.SlotID == assignment.SlotID }) {
		return "", newValidationError(ErrReviewSlotVerdict, "slot_id", fmt.Sprintf("unknown slot %q", assignment.SlotID), "target a declared subject slot")
	}
	return computeReviewSlotVerdictChallengeRaw(subjectDigest, assignment.SlotID, assignmentDigest, assignment.NextEpoch, assignment.PrincipalID, subject.SelectedReportDigest), nil
}

func computeReviewSlotVerdictChallengeRaw(subjectDigest, slotID, assignmentDigest string, epoch uint64, principalID, reportDigest string) string {
	var stackBuf [512]byte
	buf := append(stackBuf[:0], ReviewSlotVerdictChallengeDomain...)
	buf = appendProtocolV3LenField(buf, ReviewSlotProfile)
	buf = appendProtocolV3LenField(buf, subjectDigest)
	buf = appendProtocolV3LenField(buf, slotID)
	buf = appendProtocolV3LenField(buf, assignmentDigest)
	buf = binary.BigEndian.AppendUint64(buf, epoch)
	buf = appendProtocolV3LenField(buf, principalID)
	buf = appendProtocolV3LenField(buf, reportDigest)
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

func validateReviewSlotVerdictShape(v ReviewSlotVerdict) error {
	res, err := reviewcore.TryValidateReviewSlotVerdictShape(toVerdictSpec(v))
	if err != nil {
		return ErrReviewSlotVerdict
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotVerdict)
	}
	return nil
}

// SignReviewSlotVerdict binds verdict to subject and the reviewer's own assignment
// and signs it with reviewer under ReviewSlotVerdictSignDomain.
func SignReviewSlotVerdict(
	reviewer Identity,
	subject ReviewSubject,
	assignment AssignmentTransition,
	verdict ReviewSlotVerdict,
) (ReviewSlotVerdict, error) {
	pub, err := reviewer.Public()
	if err != nil {
		return ReviewSlotVerdict{}, newValidationError(ErrProtocolV3Signature, "reviewer", err.Error(), "provide a valid Ed25519 reviewer Identity")
	}
	subjectDigest, err := subject.Digest()
	if err != nil {
		return ReviewSlotVerdict{}, err
	}
	assignmentDigest, err := assignment.Digest()
	if err != nil {
		return ReviewSlotVerdict{}, err
	}
	if assignment.SubjectDigest != subjectDigest {
		return ReviewSlotVerdict{}, newValidationError(ErrReviewSlotSubjectMismatch, "subject_digest", "assignment subject_digest does not match subject", "pass matching subject and assignment")
	}
	if assignment.PrincipalID != pub.ID() {
		return ReviewSlotVerdict{}, newValidationError(ErrReviewSlotVerdict, "reviewer_id", "signing reviewer does not match assignment principal_id", "sign verdict using the assigned principal identity")
	}

	out := cloneReviewSlotVerdict(verdict)
	out.WireGeneration = WireGenerationV3
	out.WireSchema = WireSchemaV3
	out.WireProfile = ReviewSlotProfile
	out.WireKind = WireKindReviewSlotVerdict
	out.Score = normalizeScore(out.Score)

	if err := bindOrCheckStringField(ErrReviewSlotSubjectMismatch, "subject_digest", &out.SubjectDigest, subjectDigest); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if err := bindOrCheckStringField(ErrReviewSlotVerdict, "slot_id", &out.SlotID, assignment.SlotID); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if err := bindOrCheckStringField(ErrReviewSlotVerdict, "assignment_digest", &out.AssignmentDigest, assignmentDigest); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if out.AssignmentEpoch == 0 {
		out.AssignmentEpoch = assignment.NextEpoch
	} else if out.AssignmentEpoch != assignment.NextEpoch {
		return ReviewSlotVerdict{}, newValidationError(ErrReviewSlotStaleEpoch, "assignment_epoch", "verdict assignment_epoch does not match assignment next_epoch", "bind assignment_epoch to assignment.NextEpoch")
	}
	if err := bindOrCheckStringField(ErrReviewSlotVerdict, "protocol_id", &out.ProtocolID, subject.ProtocolID); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if err := bindOrCheckStringField(ErrReviewSlotVerdict, "stage_id", &out.StageID, subject.StageID); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if err := bindOrCheckStringField(ErrReviewSlotVerdict, "target_digest", &out.TargetDigest, subject.SelectedReportDigest); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if err := bindOrCheckStringField(ErrReviewSlotVerdict, "reviewer_id", &out.ReviewerID, pub.ID()); err != nil {
		return ReviewSlotVerdict{}, err
	}

	expectedChallenge := computeReviewSlotVerdictChallengeRaw(subjectDigest, assignment.SlotID, assignmentDigest, assignment.NextEpoch, assignment.PrincipalID, subject.SelectedReportDigest)
	if err := bindOrCheckStringField(ErrReviewSlotVerdict, "challenge_digest", &out.ChallengeDigest, expectedChallenge); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if err := checkVerdictAgainstSubjectSlot(subject, assignment, out); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if err := validateReviewSlotVerdictShape(out); err != nil {
		return ReviewSlotVerdict{}, err
	}
	sig, err := protocolV3Sign(reviewer, ReviewSlotVerdictSignDomain, reviewSlotVerdictPayload(out))
	if err != nil {
		return ReviewSlotVerdict{}, err
	}
	out.Signature = sig
	return out, nil
}

func bindOrCheckStringField(sentinel error, field string, dst *string, want string) error {
	if *dst == "" {
		*dst = want
		return nil
	}
	if *dst != want {
		return newValidationError(sentinel, field, fmt.Sprintf("%s mismatch: got %q, want %q", field, *dst, want), "leave field empty when signing or match target value")
	}
	return nil
}

func checkVerdictAgainstSubjectSlot(subject ReviewSubject, assignment AssignmentTransition, v ReviewSlotVerdict) error {
	res, err := reviewcore.TryCheckVerdictAgainstSubjectSlot(toReviewSubjectMeta(subject, v.SubjectDigest), assignment.SlotID, toVerdictSpec(v))
	if err != nil {
		return ErrReviewSlotVerdict
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotVerdict)
	}
	return nil
}

// VerifyReviewSlotVerdict verifies verdict against reviewerPub, immutable subject,
// and the reviewer's own AssignmentTransition.
func VerifyReviewSlotVerdict(
	reviewerPub Public,
	subject ReviewSubject,
	assignment AssignmentTransition,
	verdict ReviewSlotVerdict,
) error {
	if err := reviewerPub.Validate(); err != nil {
		return newValidationError(ErrProtocolV3Signature, "public_key", err.Error(), "provide a valid Ed25519 Public key")
	}
	subjectDigest, err := subject.Digest()
	if err != nil {
		return err
	}
	assignmentDigest, err := assignment.Digest()
	if err != nil {
		return err
	}
	return verifyReviewSlotVerdictPrecomputed(reviewerPub, subject, subjectDigest, assignment, assignmentDigest, verdict)
}

func verifyReviewSlotVerdictPrecomputed(
	reviewerPub Public,
	subject ReviewSubject,
	subjectDigest string,
	assignment AssignmentTransition,
	assignmentDigest string,
	verdict ReviewSlotVerdict,
) error {
	expectedChallenge := computeReviewSlotVerdictChallengeRaw(subjectDigest, assignment.SlotID, assignmentDigest, assignment.NextEpoch, assignment.PrincipalID, subject.SelectedReportDigest)
	res, err := reviewcore.TryVerifyVerdictPrecomputed(
		reviewerPub.ID(), toReviewSubjectMeta(subject, subjectDigest),
		assignment.SlotID, assignment.NextEpoch, assignmentDigest, assignment.PrincipalID, expectedChallenge, toVerdictSpec(verdict),
	)
	if err != nil {
		return ErrReviewSlotVerdict
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotVerdict)
	}
	return protocolV3VerifyValidatedPub(reviewerPub, ReviewSlotVerdictSignDomain, reviewSlotVerdictPayload(verdict), verdict.Signature)
}

func (v ReviewSlotVerdict) toGradedReview() GradedReview {
	return GradedReview{
		ProtocolID:         v.ProtocolID,
		StageID:            v.StageID,
		TargetDigest:       v.TargetDigest,
		ReviewerID:         v.ReviewerID,
		ModelFamily:        v.ModelFamily,
		Severity:           v.Severity,
		Approve:            v.Approve,
		Score:              normalizeScore(v.Score),
		Assessment:         v.Assessment,
		AssessmentDigest:   v.AssessmentDigest,
		AssessmentStreamID: v.AssessmentStreamID,
		ChallengeDigest:    v.ChallengeDigest,
		Signature:          slices.Clone(v.Signature),
	}
}

// EncodeReviewSlotVerdictCanonical encodes v in strict canonical V3 JSON.
func EncodeReviewSlotVerdictCanonical(v ReviewSlotVerdict) ([]byte, error) {
	if err := validateReviewSlotVerdictShape(v); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(v, MaxWireSmallBytes)
}

// DecodeReviewSlotVerdictStrict strictly decodes a ReviewSlotVerdict.
func DecodeReviewSlotVerdictStrict(raw []byte) (ReviewSlotVerdict, error) {
	var v ReviewSlotVerdict
	if err := DecodeStrictJSON(raw, MaxWireSmallBytes, &v); err != nil {
		return ReviewSlotVerdict{}, err
	}
	if err := validateReviewSlotVerdictShape(v); err != nil {
		return ReviewSlotVerdict{}, err
	}
	return v, nil
}

// ReviewSlotVerdictReceipt is the deterministic acknowledgement returned by
// ReviewSlotSession.SubmitVerdict (identical on exact retries).
type ReviewSlotVerdictReceipt struct {
	WireProfile      string         `json:"wire_profile"`
	SubjectDigest    string         `json:"subject_digest"`
	SlotID           string         `json:"slot_id"`
	AssignmentDigest string         `json:"assignment_digest"`
	AssignmentEpoch  uint64         `json:"assignment_epoch"`
	ReviewerID       string         `json:"reviewer_id"`
	VerdictDigest    string         `json:"verdict_digest"`
	ReceiptDigest    string         `json:"receipt_digest"`
	Approve          bool           `json:"approve"`
	Severity         ReviewSeverity `json:"severity"`
	Counted          bool           `json:"counted"`
}

func computeReviewSlotVerdictReceipt(subjectDigest string, v ReviewSlotVerdict, rawVerdict []byte, counted bool) ReviewSlotVerdictReceipt {
	vDigest := CanonicalJSONDigest(rawVerdict)
	var buf [512]byte
	msg := append(buf[:0], ReviewSlotVerdictReceiptDomain...)
	msg = appendProtocolV3LenField(msg, ReviewSlotProfile)
	msg = appendProtocolV3LenField(msg, subjectDigest)
	msg = appendProtocolV3LenField(msg, v.SlotID)
	msg = appendProtocolV3LenField(msg, v.AssignmentDigest)
	msg = binary.BigEndian.AppendUint64(msg, v.AssignmentEpoch)
	msg = appendProtocolV3LenField(msg, v.ReviewerID)
	msg = appendProtocolV3LenField(msg, vDigest)
	if counted {
		msg = append(msg, 1)
	} else {
		msg = append(msg, 0)
	}
	sum := sha256.Sum256(msg)
	return ReviewSlotVerdictReceipt{
		WireProfile:      ReviewSlotProfile,
		SubjectDigest:    subjectDigest,
		SlotID:           v.SlotID,
		AssignmentDigest: v.AssignmentDigest,
		AssignmentEpoch:  v.AssignmentEpoch,
		ReviewerID:       v.ReviewerID,
		VerdictDigest:    vDigest,
		ReceiptDigest:    hex.EncodeToString(sum[:]),
		Approve:          v.Approve,
		Severity:         v.Severity,
		Counted:          counted,
	}
}
