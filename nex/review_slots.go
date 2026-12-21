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

func validateReviewSlotWireHeader(gen int, schema, profile string, kind, expectedKind WireKind) error {
	if err := ValidateWireHeaderV3(gen, schema, kind, expectedKind); err != nil {
		return err
	}
	if profile != ReviewSlotProfile {
		return newValidationError(
			ErrReviewSlotProfile,
			"wire_profile",
			fmt.Sprintf("got %q, want %q", profile, ReviewSlotProfile),
			"use active P2A profile ReviewSlotProfile",
		)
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
	for i := 1; i < len(m.Inputs); i++ {
		if m.Inputs[i-1].Name >= m.Inputs[i].Name {
			return newValidationError(sentinel, field+".Inputs", "inputs must be unique and canonically sorted by name", "sort manifest inputs by Name")
		}
	}
	for i := 1; i < len(m.Outputs); i++ {
		if m.Outputs[i-1].Name >= m.Outputs[i].Name {
			return newValidationError(sentinel, field+".Outputs", "outputs must be unique and canonically sorted by name", "sort manifest outputs by Name")
		}
	}
	for i := 1; i < len(m.Claims); i++ {
		if m.Claims[i-1] >= m.Claims[i] {
			return newValidationError(sentinel, field+".Claims", "claims must be unique and canonically sorted", "sort manifest claims ascending")
		}
	}
	return nil
}

func validateReviewSubjectShape(s ReviewSubject) error {
	if err := validateReviewSlotWireHeader(s.WireGeneration, s.WireSchema, s.WireProfile, s.WireKind, WireKindReviewSubject); err != nil {
		return fmt.Errorf("%w: %w", ErrReviewSlotSubject, err)
	}
	if s.GoalID != "" {
		if err := validateProtocolHashField(ErrReviewSlotSubject, "goal_id", s.GoalID, "set goal_id to a 64-char hex SHA-256 or leave empty"); err != nil {
			return err
		}
	}
	for _, f := range []struct{ name, val string }{
		{"task_id", s.TaskID},
		{"authority_id", s.AuthorityID},
		{"spec_digest", s.SpecDigest},
		{"worker_id", s.WorkerID},
		{"selected_report_digest", s.SelectedReportDigest},
		{"policy_digest", s.PolicyDigest},
		{"eligibility_digest", s.EligibilityDigest},
	} {
		if err := validateProtocolHashField(ErrReviewSlotSubject, f.name, f.val, "provide a 64-char lowercase hex SHA-256 digest"); err != nil {
			return err
		}
	}
	if s.WorkGeneration == 0 || s.WorkGeneration > MaxSafeJSONUint {
		return newBoundValidationError(ErrReviewSlotSubject, "work_generation", int64(s.WorkGeneration), int64(MaxSafeJSONUint), "work_generation must be in [1, 2^53-1]", "set work_generation >= 1")
	}
	if err := validateAccordIDField(ErrReviewSlotSubject, "protocol_id", s.ProtocolID, "provide a valid protocol_id"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrReviewSlotSubject, "stage_id", s.StageID, "provide a valid stage_id"); err != nil {
		return err
	}
	if err := validateModelFamilyField(ErrReviewSlotSubject, "worker_model_family", s.WorkerModelFamily); err != nil {
		return err
	}
	if err := validateSortedEvidenceManifest(ErrReviewSlotSubject, "review_input_manifest", s.ReviewInputManifest); err != nil {
		return err
	}
	if len(s.ResolvedDependencies) > 64 {
		return newBoundValidationError(ErrReviewSlotSubject, "resolved_dependencies", int64(len(s.ResolvedDependencies)), 64, "exceeds max resolved dependencies", "keep resolved_dependencies <= 64")
	}
	for i, dep := range s.ResolvedDependencies {
		if !coordinationName(dep.Input) || !coordinationName(dep.Slot) ||
			!protocolHash(dep.TaskID) || !validAccordID(dep.ProtocolID) ||
			!protocolHash(dep.Head) || !protocolHash(dep.Digest) ||
			(dep.Outcome != TaskAccepted && dep.Outcome != TaskRejected && dep.Outcome != TaskIncomplete) {
			return newValidationError(ErrReviewSlotSubject, fmt.Sprintf("resolved_dependencies[%d]", i), "invalid resolved dependency", "provide valid TaskDependency identifiers and outcome")
		}
		if i > 0 && s.ResolvedDependencies[i-1].Input >= dep.Input {
			return newValidationError(ErrReviewSlotSubject, fmt.Sprintf("resolved_dependencies[%d].Input", i), "resolved_dependencies must be unique and canonically sorted by Input", "sort resolved_dependencies by Input")
		}
	}
	if err := s.Quorum.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrReviewSlotSubject, err)
	}
	if err := s.ReviewPolicy.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrReviewSlotSubject, err)
	}
	if math.Signbit(s.ReviewPolicy.MinAverageScore) && s.ReviewPolicy.MinAverageScore == 0 {
		return fmt.Errorf("%w: %w: negative zero min_average_score", ErrReviewSlotSubject, ErrWireUnsafeNumber)
	}
	if s.MaxSlotEpoch < 0 || s.MaxSlotEpoch > MaxReviewSlotEpoch {
		return newBoundValidationError(ErrReviewSlotSubject, "max_slot_epoch", int64(s.MaxSlotEpoch), MaxReviewSlotEpoch, "max_slot_epoch must be in [0, 64]", "set max_slot_epoch <= 64")
	}
	if s.SoDPolicyDigest != "" {
		if err := validateProtocolHashField(ErrReviewSlotSubject, "sod_policy_digest", s.SoDPolicyDigest, "compute sod_policy_digest via ComputeSoDPolicyDigest"); err != nil {
			return err
		}
	}
	if len(s.Slots) == 0 || len(s.Slots) > MaxReviewSlots {
		return newBoundValidationError(ErrReviewSlotSubject, "slots", int64(len(s.Slots)), MaxReviewSlots, "must declare 1..64 review slots", "declare logical review slots matching quorum.total_n")
	}
	if len(s.Slots) != s.Quorum.TotalN {
		return newBoundValidationError(ErrReviewSlotSubject, "slots", int64(len(s.Slots)), int64(s.Quorum.TotalN), "slot count must equal quorum.total_n", "align declared review slots with quorum.total_n")
	}
	if len(s.EligiblePrincipals) < len(s.Slots) || len(s.EligiblePrincipals) > MaxReviewEligiblePrincipals {
		return newBoundValidationError(ErrReviewSlotSubject, "eligible_principals", int64(len(s.EligiblePrincipals)), MaxReviewEligiblePrincipals, "eligible_principals must be in [len(slots), 256]", "include at least quorum.total_n preauthorized principals")
	}

	eligibleByID := make(map[string]ReviewEligiblePrincipal, len(s.EligiblePrincipals))
	signingKeys := make(map[string]bool, len(s.EligiblePrincipals))
	for i, ep := range s.EligiblePrincipals {
		if err := ep.Principal.Validate(); err != nil {
			return newValidationError(ErrReviewSlotSubject, fmt.Sprintf("eligible_principals[%d].principal", i), err.Error(), "provide a valid Ed25519 Public identity")
		}
		pid := ep.Principal.ID()
		if pid == s.WorkerID {
			return fmt.Errorf("%w: %w", ErrProtocolV3SoD, newValidationError(ErrReviewSlotSubject, fmt.Sprintf("eligible_principals[%d].principal", i), fmt.Sprintf("worker %s cannot appear in eligible_principals", pid), "enforce worker/reviewer separation of duties"))
		}
		if _, dup := eligibleByID[pid]; dup {
			return newValidationError(ErrReviewSlotDuplicatePrincipal, fmt.Sprintf("eligible_principals[%d]", i), fmt.Sprintf("duplicate eligible principal %s", pid), "deduplicate eligible_principals")
		}
		if signingKeys[string(ep.Principal.Signing)] {
			return newValidationError(ErrReviewSlotDuplicatePrincipal, fmt.Sprintf("eligible_principals[%d].principal", i), "duplicate signing key in eligible_principals", "assign unique signing keys")
		}
		if err := validateModelFamilyField(ErrReviewSlotSubject, fmt.Sprintf("eligible_principals[%d].model_family", i), ep.ModelFamily); err != nil {
			return err
		}
		if i > 0 && s.EligiblePrincipals[i-1].Principal.ID() >= pid {
			return newValidationError(ErrReviewSlotSubject, fmt.Sprintf("eligible_principals[%d]", i), "eligible_principals must be canonically sorted by principal ID", "sort eligible_principals by Principal.ID()")
		}
		eligibleByID[pid] = ep
		signingKeys[string(ep.Principal.Signing)] = true
	}

	pinnedUsed := make(map[string]bool, len(s.Slots))
	for i, slot := range s.Slots {
		if err := validateAccordIDField(ErrReviewSlotSubject, fmt.Sprintf("slots[%d].slot_id", i), slot.SlotID, "provide a valid slot_id"); err != nil {
			return err
		}
		if i > 0 && s.Slots[i-1].SlotID >= slot.SlotID {
			return newValidationError(ErrReviewSlotSubject, fmt.Sprintf("slots[%d].slot_id", i), "slots must be unique and canonically sorted by slot_id", "sort slots by SlotID")
		}
		if err := validateModelFamilyField(ErrReviewSlotSubject, fmt.Sprintf("slots[%d].required_model_family", i), slot.RequiredModelFamily); err != nil {
			return err
		}
		if slot.PinnedPrincipalID != "" {
			if err := validateProtocolHashField(ErrReviewSlotSubject, fmt.Sprintf("slots[%d].pinned_principal_id", i), slot.PinnedPrincipalID, "set pinned_principal_id to a valid Public.ID()"); err != nil {
				return err
			}
			ep, ok := eligibleByID[slot.PinnedPrincipalID]
			if !ok {
				return newValidationError(ErrReviewSlotUnauthorizedEligibility, fmt.Sprintf("slots[%d].pinned_principal_id", i), fmt.Sprintf("pinned principal %s is not in eligible_principals", slot.PinnedPrincipalID), "include pinned principal in eligible_principals")
			}
			if pinnedUsed[slot.PinnedPrincipalID] {
				return newValidationError(ErrReviewSlotDuplicatePrincipal, fmt.Sprintf("slots[%d].pinned_principal_id", i), fmt.Sprintf("principal %s pinned to multiple slots", slot.PinnedPrincipalID), "pin distinct principals per slot")
			}
			pinnedUsed[slot.PinnedPrincipalID] = true
			if slot.RequiredModelFamily != "" && ep.ModelFamily != slot.RequiredModelFamily {
				return newValidationError(ErrReviewSlotSubject, fmt.Sprintf("slots[%d].required_model_family", i), "pinned principal model_family does not match required_model_family", "align pinned principal model_family with slot policy")
			}
		}
	}

	wantPolicy, err := ComputeReviewSubjectPolicyDigest(s)
	if err != nil || s.PolicyDigest != wantPolicy {
		return newValidationError(ErrReviewSlotSubject, "policy_digest", "policy_digest does not match canonical policy fields", "compute policy_digest via ComputeReviewSubjectPolicyDigest")
	}
	wantElig, err := ComputeReviewSubjectEligibilityDigest(s.EligiblePrincipals)
	if err != nil || s.EligibilityDigest != wantElig {
		return newValidationError(ErrReviewSlotSubject, "eligibility_digest", "eligibility_digest does not match canonical eligible_principals", "compute eligibility_digest via ComputeReviewSubjectEligibilityDigest")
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
	if nextEpoch == 1 {
		return r == TransitionReasonInitialAssignment
	}
	switch r {
	case TransitionReasonConfirmedTerminalLoss, TransitionReasonExplicitRelease, TransitionReasonAuthorizedRevocation:
		return true
	default:
		return false
	}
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
	if err := validateReviewSlotWireHeader(t.WireGeneration, t.WireSchema, t.WireProfile, t.WireKind, WireKindAssignmentTransition); err != nil {
		return fmt.Errorf("%w: %w", ErrReviewSlotTransition, err)
	}
	if err := validateProtocolHashField(ErrReviewSlotTransition, "subject_digest", t.SubjectDigest, "bind subject_digest to subject.Digest()"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrReviewSlotTransition, "slot_id", t.SlotID, "provide a valid slot_id"); err != nil {
		return err
	}
	if err := validateProtocolHashField(ErrReviewSlotTransition, "principal_id", t.PrincipalID, "set principal_id to eligible reviewer's Public.ID()"); err != nil {
		return err
	}
	if err := validateProtocolHashField(ErrReviewSlotTransition, "authority_id", t.AuthorityID, "set authority_id to subject authority Public.ID()"); err != nil {
		return err
	}
	if t.NextEpoch == 0 || t.NextEpoch > MaxReviewSlotEpoch || t.PriorEpoch > MaxReviewSlotEpoch || t.NextEpoch != t.PriorEpoch+1 {
		sentinel := ErrReviewSlotTransition
		if t.NextEpoch > t.PriorEpoch+1 {
			sentinel = ErrReviewSlotSkippedEpoch
		}
		return newBoundValidationError(sentinel, "next_epoch", int64(t.NextEpoch), MaxReviewSlotEpoch, "next_epoch must equal prior_epoch+1 in [1, 64]", "increment assignment epoch strictly by 1")
	}
	if t.NextEpoch == 1 {
		if t.PriorAssignmentDigest != "" || t.PriorPrincipalID != "" || t.PriorEpoch != 0 {
			return newValidationError(ErrReviewSlotTransition, "prior_assignment_digest", "initial assignment (epoch 1) must have empty prior fields", "clear prior_assignment_digest and prior_principal_id for initial assignment")
		}
		if t.EvidenceRef != nil {
			if err := t.EvidenceRef.Validate(); err != nil {
				return fmt.Errorf("%w: %w", ErrReviewSlotTransition, err)
			}
		}
	} else {
		if err := validateProtocolHashField(ErrReviewSlotTransition, "prior_assignment_digest", t.PriorAssignmentDigest, "bind prior_assignment_digest to prior AssignmentTransition.Digest()"); err != nil {
			return err
		}
		if err := validateProtocolHashField(ErrReviewSlotTransition, "prior_principal_id", t.PriorPrincipalID, "bind prior_principal_id to prior principal ID"); err != nil {
			return err
		}
		if t.PrincipalID == t.PriorPrincipalID {
			return newValidationError(ErrReviewSlotDuplicatePrincipal, "principal_id", "replacement transition must assign a new eligible principal", "assign an eligible alternate distinct from prior_principal_id")
		}
		if t.EvidenceRef == nil {
			return newValidationError(ErrReviewSlotTransition, "evidence_ref", "replacement transition requires objective evidence_ref of release or loss", "attach validated ArtifactRef evidence of release or terminal loss")
		}
		if err := t.EvidenceRef.Validate(); err != nil {
			return fmt.Errorf("%w: %w", ErrReviewSlotTransition, err)
		}
	}
	if !t.ReasonCode.validForEpoch(t.NextEpoch) {
		return newValidationError(ErrReviewSlotTransition, "reason_code", fmt.Sprintf("invalid reason_code %q for epoch %d", t.ReasonCode, t.NextEpoch), "use initial_assignment for epoch 1 and confirmed_terminal_loss/explicit_release/authorized_revocation for replacements")
	}
	if err := validateAccordTextField(ErrReviewSlotTransition, "reason", t.Reason, "provide a non-empty trimmed reason <= 4096 bytes"); err != nil {
		return err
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
	if err := validateAssignmentTransitionShape(tr); err != nil {
		return err
	}
	if tr.AuthorityID != authorityPub.ID() || tr.AuthorityID != subject.AuthorityID {
		return newValidationError(ErrReviewSlotTransition, "authority_id", "transition authority_id does not match subject authority", "sign transition with subject authority")
	}
	if tr.SubjectDigest != subjectDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "subject_digest", "transition subject_digest does not match subject", "bind transition to subject.Digest()")
	}
	if int(tr.NextEpoch) > effectiveMaxSlotEpoch(subject) {
		return newBoundValidationError(ErrReviewSlotTransition, "next_epoch", int64(tr.NextEpoch), int64(effectiveMaxSlotEpoch(subject)), "exceeds subject max_slot_epoch", "keep assignment epoch within subject limit")
	}
	slotIdx := slices.IndexFunc(subject.Slots, func(sl ReviewSlotSpec) bool { return sl.SlotID == tr.SlotID })
	if slotIdx < 0 {
		return newValidationError(ErrReviewSlotTransition, "slot_id", fmt.Sprintf("unknown logical slot %q", tr.SlotID), "target a slot declared in subject.slots")
	}
	slotSpec := subject.Slots[slotIdx]
	if tr.PrincipalID == subject.WorkerID {
		return fmt.Errorf("%w: %w", ErrProtocolV3SoD, newValidationError(ErrReviewSlotTransition, "principal_id", "worker cannot be assigned to review own report", "assign an independent eligible reviewer"))
	}
	eligIdx := slices.IndexFunc(subject.EligiblePrincipals, func(ep ReviewEligiblePrincipal) bool { return ep.Principal.ID() == tr.PrincipalID })
	if eligIdx < 0 {
		return newValidationError(ErrReviewSlotUnauthorizedEligibility, "principal_id", fmt.Sprintf("principal %s is not in subject.eligible_principals", tr.PrincipalID), "assign only preauthorized principals from subject.eligible_principals")
	}
	ep := subject.EligiblePrincipals[eligIdx]
	if slotSpec.PinnedPrincipalID != "" && tr.PrincipalID != slotSpec.PinnedPrincipalID {
		return newValidationError(ErrReviewSlotGuidedPin, "principal_id", fmt.Sprintf("slot %q is pinned to principal %s, cannot assign %s", tr.SlotID, slotSpec.PinnedPrincipalID, tr.PrincipalID), "respect guided slot principal pin")
	}
	if slotSpec.RequiredModelFamily != "" && ep.ModelFamily != slotSpec.RequiredModelFamily {
		return newValidationError(ErrReviewSlotTransition, "principal_id", fmt.Sprintf("principal %s model_family %q does not match slot required_model_family %q", tr.PrincipalID, ep.ModelFamily, slotSpec.RequiredModelFamily), "assign a principal matching slot required_model_family")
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
	disqualified := make(map[string]bool)

	for i, tr := range transitions {
		if err := verifyAssignmentTransitionWithSubjectDigest(authorityPub, subject, subjectDigest, tr); err != nil {
			return nil, nil, fmt.Errorf("transitions[%d]: %w", i, err)
		}
		if disqualified[tr.PrincipalID] {
			return nil, nil, newValidationError(ErrReviewSlotDuplicatePrincipal, fmt.Sprintf("transitions[%d].principal_id", i), fmt.Sprintf("principal %s was already lost/revoked on a prior transition", tr.PrincipalID), "do not reassign a terminated or revoked principal")
		}
		hist := bySlot[tr.SlotID]
		if len(hist) == 0 {
			if tr.NextEpoch != 1 {
				return nil, nil, newValidationError(ErrReviewSlotSkippedEpoch, fmt.Sprintf("transitions[%d].next_epoch", i), fmt.Sprintf("slot %q started at epoch %d without initial epoch 1", tr.SlotID, tr.NextEpoch), "record initial assignment at epoch 1 first")
			}
		} else {
			prev := hist[len(hist)-1]
			if tr.NextEpoch == prev.NextEpoch {
				return nil, nil, newValidationError(ErrReviewSlotFork, fmt.Sprintf("transitions[%d].next_epoch", i), fmt.Sprintf("forked or duplicate transition at slot %q epoch %d", tr.SlotID, tr.NextEpoch), "allow at most one transition per (slot_id, next_epoch)")
			}
			if tr.NextEpoch < prev.NextEpoch {
				return nil, nil, newValidationError(ErrReviewSlotStaleEpoch, fmt.Sprintf("transitions[%d].next_epoch", i), fmt.Sprintf("stale or out-of-order epoch %d after %d on slot %q", tr.NextEpoch, prev.NextEpoch, tr.SlotID), "order slot transitions strictly ascending")
			}
			if tr.NextEpoch != prev.NextEpoch+1 {
				return nil, nil, newValidationError(ErrReviewSlotSkippedEpoch, fmt.Sprintf("transitions[%d].next_epoch", i), fmt.Sprintf("skipped epoch on slot %q: got %d after %d", tr.SlotID, tr.NextEpoch, prev.NextEpoch), "advance epoch monotonically by 1")
			}
			prevDigest, err := prev.Digest()
			if err != nil {
				return nil, nil, err
			}
			if tr.PriorAssignmentDigest != prevDigest || tr.PriorEpoch != prev.NextEpoch || tr.PriorPrincipalID != prev.PrincipalID {
				return nil, nil, newValidationError(ErrReviewSlotFork, fmt.Sprintf("transitions[%d].prior_assignment_digest", i), fmt.Sprintf("transition on slot %q epoch %d forks from prior assignment chain", tr.SlotID, tr.NextEpoch), "chain prior_assignment_digest and prior_principal_id strictly from previous epoch")
			}
			if tr.ReasonCode == TransitionReasonConfirmedTerminalLoss || tr.ReasonCode == TransitionReasonAuthorizedRevocation {
				disqualified[prev.PrincipalID] = true
			}
		}
		cloned := cloneAssignmentTransition(tr)
		bySlot[tr.SlotID] = append(hist, cloned)
		selected[tr.SlotID] = cloned
	}

	activePrincipals := make(map[string]string, len(selected))
	for _, slot := range subject.Slots {
		sel, ok := selected[slot.SlotID]
		if !ok {
			continue
		}
		if otherSlot, dup := activePrincipals[sel.PrincipalID]; dup {
			return nil, nil, newValidationError(ErrReviewSlotDuplicatePrincipal, "selected_assignments", fmt.Sprintf("principal %s assigned simultaneously to slots %q and %q", sel.PrincipalID, otherSlot, slot.SlotID), "assign distinct principals across logical review slots")
		}
		if disqualified[sel.PrincipalID] {
			return nil, nil, newValidationError(ErrReviewSlotDuplicatePrincipal, "selected_assignments", fmt.Sprintf("selected principal %s was terminated or revoked", sel.PrincipalID), "cannot select a previously lost/revoked principal")
		}
		activePrincipals[sel.PrincipalID] = slot.SlotID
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
	if err := validateReviewSlotWireHeader(v.WireGeneration, v.WireSchema, v.WireProfile, v.WireKind, WireKindReviewSlotVerdict); err != nil {
		return fmt.Errorf("%w: %w", ErrReviewSlotVerdict, err)
	}
	for _, f := range []struct{ name, val string }{
		{"subject_digest", v.SubjectDigest},
		{"assignment_digest", v.AssignmentDigest},
		{"target_digest", v.TargetDigest},
		{"reviewer_id", v.ReviewerID},
		{"challenge_digest", v.ChallengeDigest},
	} {
		if err := validateProtocolHashField(ErrReviewSlotVerdict, f.name, f.val, "provide a 64-char lowercase hex SHA-256 digest"); err != nil {
			return err
		}
	}
	if err := validateAccordIDField(ErrReviewSlotVerdict, "slot_id", v.SlotID, "provide a valid slot_id"); err != nil {
		return err
	}
	if v.AssignmentEpoch == 0 || v.AssignmentEpoch > MaxReviewSlotEpoch {
		return newBoundValidationError(ErrReviewSlotVerdict, "assignment_epoch", int64(v.AssignmentEpoch), MaxReviewSlotEpoch, "assignment_epoch must be in [1, 64]", "bind verdict to a valid assignment epoch")
	}
	if err := validateAccordIDField(ErrReviewSlotVerdict, "protocol_id", v.ProtocolID, "provide a valid protocol_id"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrReviewSlotVerdict, "stage_id", v.StageID, "provide a valid stage_id"); err != nil {
		return err
	}
	if err := validateModelFamilyField(ErrReviewSlotVerdict, "model_family", v.ModelFamily); err != nil {
		return err
	}
	if !v.Severity.Valid() {
		return newValidationError(ErrReviewSlotVerdict, "severity", fmt.Sprintf("invalid review severity %q", v.Severity), "use advisory, minor, major, critical, or blocking")
	}
	if v.Severity == SeverityBlocking && v.Approve {
		return newValidationError(ErrReviewSlotVerdict, "approve", "blocking severity cannot set approve=true", "set approve=false for blocking severity")
	}
	if err := validateScoreField(ErrReviewSlotVerdict, "score", v.Score); err != nil {
		return err
	}
	if math.Signbit(v.Score) && v.Score == 0 {
		return fmt.Errorf("%w: %w: negative zero score", ErrReviewSlotVerdict, ErrWireUnsafeNumber)
	}
	if err := validateUTF8TextField(ErrReviewSlotVerdict, "assessment", v.Assessment, false, maxProtocolV3TextBytes, "provide a non-empty assessment <= 4096 bytes", "keep assessment <= 4096 bytes"); err != nil {
		return err
	}
	if v.AssessmentDigest != "" {
		if err := validateProtocolHashField(ErrReviewSlotVerdict, "assessment_digest", v.AssessmentDigest, "provide a 64-char SHA-256 digest"); err != nil {
			return err
		}
	}
	if v.AssessmentStreamID != "" {
		if err := validateAccordIDField(ErrReviewSlotVerdict, "assessment_stream_id", v.AssessmentStreamID, "provide a valid stream ID"); err != nil {
			return err
		}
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
	slotIdx := slices.IndexFunc(subject.Slots, func(sl ReviewSlotSpec) bool { return sl.SlotID == assignment.SlotID })
	if slotIdx < 0 {
		return newValidationError(ErrReviewSlotVerdict, "slot_id", fmt.Sprintf("unknown slot %q", assignment.SlotID), "target a declared subject slot")
	}
	slotSpec := subject.Slots[slotIdx]
	if v.ReviewerID == subject.WorkerID {
		return fmt.Errorf("%w: %w", ErrProtocolV3SoD, newValidationError(ErrReviewSlotVerdict, "reviewer_id", "worker cannot submit review verdict", "enforce worker/reviewer separation of duties"))
	}
	eligIdx := slices.IndexFunc(subject.EligiblePrincipals, func(ep ReviewEligiblePrincipal) bool { return ep.Principal.ID() == v.ReviewerID })
	if eligIdx < 0 {
		return newValidationError(ErrReviewSlotUnauthorizedEligibility, "reviewer_id", fmt.Sprintf("reviewer %s is not in subject.eligible_principals", v.ReviewerID), "only preauthorized eligible principals may submit verdicts")
	}
	ep := subject.EligiblePrincipals[eligIdx]
	if ep.ModelFamily != "" && v.ModelFamily != ep.ModelFamily {
		return newValidationError(ErrReviewSlotVerdict, "model_family", fmt.Sprintf("verdict model_family %q does not match pinned eligible principal model_family %q", v.ModelFamily, ep.ModelFamily), "preserve pinned model_family")
	}
	if slotSpec.PinnedPrincipalID != "" && v.ReviewerID != slotSpec.PinnedPrincipalID {
		return newValidationError(ErrReviewSlotGuidedPin, "reviewer_id", fmt.Sprintf("slot %q is pinned to %s", assignment.SlotID, slotSpec.PinnedPrincipalID), "respect guided slot principal pin")
	}
	if slotSpec.RequiredModelFamily != "" && ep.ModelFamily != slotSpec.RequiredModelFamily {
		return newValidationError(ErrReviewSlotVerdict, "model_family", fmt.Sprintf("eligible principal %s model_family %q does not match slot required_model_family %q", v.ReviewerID, ep.ModelFamily, slotSpec.RequiredModelFamily), "assign a principal matching slot required_model_family")
	}
	if slotSpec.RequiredModelFamily != "" && v.ModelFamily != slotSpec.RequiredModelFamily {
		return newValidationError(ErrReviewSlotVerdict, "model_family", fmt.Sprintf("verdict model_family %q does not match slot required_model_family %q", v.ModelFamily, slotSpec.RequiredModelFamily), "match slot required_model_family")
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
	if err := validateReviewSlotVerdictShape(verdict); err != nil {
		return err
	}
	if verdict.SubjectDigest != subjectDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "subject_digest", "verdict subject_digest does not match subject", "bind verdict to subject.Digest()")
	}
	if verdict.SlotID != assignment.SlotID {
		return newValidationError(ErrReviewSlotVerdict, "slot_id", fmt.Sprintf("verdict slot_id %q does not match assignment slot %q", verdict.SlotID, assignment.SlotID), "bind verdict to assigned slot")
	}
	if verdict.AssignmentEpoch != assignment.NextEpoch {
		if verdict.AssignmentEpoch < assignment.NextEpoch {
			return newValidationError(ErrReviewSlotStaleEpoch, "assignment_epoch", fmt.Sprintf("verdict epoch %d is stale (current assignment epoch %d)", verdict.AssignmentEpoch, assignment.NextEpoch), "submit verdict against current assignment epoch")
		}
		return newValidationError(ErrReviewSlotSkippedEpoch, "assignment_epoch", fmt.Sprintf("verdict epoch %d exceeds assignment epoch %d", verdict.AssignmentEpoch, assignment.NextEpoch), "bind verdict to active assignment epoch")
	}
	if verdict.AssignmentDigest != assignmentDigest {
		return newValidationError(ErrReviewSlotFork, "assignment_digest", "verdict assignment_digest does not match assignment", "bind verdict to exact AssignmentTransition.Digest()")
	}
	if verdict.ReviewerID != reviewerPub.ID() || verdict.ReviewerID != assignment.PrincipalID {
		return newValidationError(ErrReviewSlotVerdict, "reviewer_id", "verdict reviewer_id does not match assignment principal or signer key", "sign verdict with assigned principal identity")
	}
	if verdict.ProtocolID != subject.ProtocolID || verdict.StageID != subject.StageID || verdict.TargetDigest != subject.SelectedReportDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "target_digest", "verdict protocol/stage/target_digest does not match subject", "bind verdict to subject protocol, stage, and selected report")
	}
	expectedChallenge := computeReviewSlotVerdictChallengeRaw(subjectDigest, assignment.SlotID, assignmentDigest, assignment.NextEpoch, assignment.PrincipalID, subject.SelectedReportDigest)
	if verdict.ChallengeDigest != expectedChallenge {
		return newValidationError(ErrReviewSlotVerdict, "challenge_digest", "verdict challenge_digest does not match subject and assignment", "compute challenge via ComputeReviewSlotVerdictChallenge")
	}
	if err := checkVerdictAgainstSubjectSlot(subject, assignment, verdict); err != nil {
		return err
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
