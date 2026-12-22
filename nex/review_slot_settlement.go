package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

// ReviewSlotTerminalResult commits the canonical task/stage outcome, artifacts,
// reviewing/dissenting principal sets, and logical finalization height derived
// from a verified ReviewSlotSettlement.
type ReviewSlotTerminalResult struct {
	GoalID               string         `json:"goal_id,omitempty"`
	TaskID               string         `json:"task_id"`
	WorkGeneration       uint64         `json:"work_generation"`
	ProtocolID           string         `json:"protocol_id"`
	SpecDigest           string         `json:"spec_digest"`
	StageID              string         `json:"stage_id"`
	SubjectDigest        string         `json:"subject_digest"`
	SelectedReportDigest string         `json:"selected_report_digest"`
	Outcome              TaskOutcome    `json:"outcome"`
	ProtocolPhase        string         `json:"protocol_phase"`
	WorkOutcome          WorkOutcome    `json:"work_outcome"`
	ResolutionOutcome    string         `json:"resolution_outcome"`
	Disposition          string         `json:"disposition,omitempty"`
	Artifacts            []TaskArtifact `json:"artifacts,omitempty"`
	HasWitnessDissent    bool           `json:"has_witness_dissent,omitempty"`
	DissentingWitnesses  []string       `json:"dissenting_witnesses,omitempty"`
	ReviewingWitnesses   []string       `json:"reviewing_witnesses,omitempty"`
	MissingSlots         []string       `json:"missing_slots,omitempty"`
	ReasonHash           string         `json:"reason_hash"`
	FinalizedAtHeight    uint64         `json:"finalized_at_height"`
}

// ReviewSlotSettlement is the self-contained, cold-offline-verifiable settlement
// bundle committing the immutable ReviewSubject, ordered AssignmentTransitions,
// selected assignments, assignment-bound ReviewSlotVerdicts, quorum/severity/
// diversity/CausalSoD decision, output manifest, and terminal result.
type ReviewSlotSettlement struct {
	WireGeneration      int                      `json:"wire_generation"`
	WireSchema          string                   `json:"wire_schema"`
	WireProfile         string                   `json:"wire_profile"`
	WireKind            WireKind                 `json:"wire_kind"`
	Authority           Public                   `json:"authority"`
	Subject             ReviewSubject            `json:"subject"`
	Spec                *ProtocolSpecV3          `json:"spec,omitempty"`
	WorkerPublic        *Public                  `json:"worker_public,omitempty"`
	Report              *StageReport             `json:"report,omitempty"`
	Transitions         []AssignmentTransition   `json:"transitions"`
	SelectedAssignments []AssignmentTransition   `json:"selected_assignments"`
	Verdicts            []ReviewSlotVerdict      `json:"verdicts"`
	LateAuditVerdicts   []ReviewSlotVerdict      `json:"late_audit_verdicts,omitempty"`
	QuorumDecision      QuorumEvaluation         `json:"quorum_decision"`
	SoDProof            *CausalSoDProofBundle    `json:"sod_proof,omitempty"`
	SoDVerified         bool                     `json:"sod_verified,omitempty"`
	OutputManifest      *EvidenceManifest        `json:"output_manifest,omitempty"`
	TerminalResult      ReviewSlotTerminalResult `json:"terminal_result"`
	Signature           []byte                   `json:"signature"`
}

type reviewSlotSettlementSignPayload struct {
	WireGeneration      int                      `json:"wire_generation"`
	WireSchema          string                   `json:"wire_schema"`
	WireProfile         string                   `json:"wire_profile"`
	WireKind            WireKind                 `json:"wire_kind"`
	Authority           Public                   `json:"authority"`
	Subject             ReviewSubject            `json:"subject"`
	Spec                *ProtocolSpecV3          `json:"spec,omitempty"`
	WorkerPublic        *Public                  `json:"worker_public,omitempty"`
	Report              *StageReport             `json:"report,omitempty"`
	Transitions         []AssignmentTransition   `json:"transitions"`
	SelectedAssignments []AssignmentTransition   `json:"selected_assignments"`
	Verdicts            []ReviewSlotVerdict      `json:"verdicts"`
	LateAuditVerdicts   []ReviewSlotVerdict      `json:"late_audit_verdicts,omitempty"`
	QuorumDecision      QuorumEvaluation         `json:"quorum_decision"`
	SoDProof            *CausalSoDProofBundle    `json:"sod_proof,omitempty"`
	SoDVerified         bool                     `json:"sod_verified,omitempty"`
	OutputManifest      *EvidenceManifest        `json:"output_manifest,omitempty"`
	TerminalResult      ReviewSlotTerminalResult `json:"terminal_result"`
}

func reviewSlotSettlementPayload(s ReviewSlotSettlement) reviewSlotSettlementSignPayload {
	qd := s.QuorumDecision
	qd.AverageScore = normalizeScore(qd.AverageScore)
	qd.ApprovingAverageScore = normalizeScore(qd.ApprovingAverageScore)
	return reviewSlotSettlementSignPayload{
		WireGeneration:      s.WireGeneration,
		WireSchema:          s.WireSchema,
		WireProfile:         s.WireProfile,
		WireKind:            s.WireKind,
		Authority:           s.Authority,
		Subject:             s.Subject,
		Spec:                s.Spec,
		WorkerPublic:        s.WorkerPublic,
		Report:              s.Report,
		Transitions:         s.Transitions,
		SelectedAssignments: s.SelectedAssignments,
		Verdicts:            s.Verdicts,
		LateAuditVerdicts:   s.LateAuditVerdicts,
		QuorumDecision:      qd,
		SoDProof:            s.SoDProof,
		SoDVerified:         s.SoDVerified,
		OutputManifest:      s.OutputManifest,
		TerminalResult:      s.TerminalResult,
	}
}

func cloneReviewSlotSettlement(s ReviewSlotSettlement) ReviewSlotSettlement {
	out := s
	out.Authority = clonePublic(s.Authority)
	out.Subject = cloneReviewSubject(s.Subject)
	if s.Spec != nil {
		sp := cloneProtocolSpecV3(*s.Spec)
		out.Spec = &sp
	}
	if s.WorkerPublic != nil {
		wp := clonePublic(*s.WorkerPublic)
		out.WorkerPublic = &wp
	}
	if s.Report != nil {
		rp := *s.Report
		rp.Signature = slices.Clone(s.Report.Signature)
		out.Report = &rp
	}
	if len(s.Transitions) > 0 {
		out.Transitions = make([]AssignmentTransition, len(s.Transitions))
		for i, tr := range s.Transitions {
			out.Transitions[i] = cloneAssignmentTransition(tr)
		}
	}
	if len(s.SelectedAssignments) > 0 {
		out.SelectedAssignments = make([]AssignmentTransition, len(s.SelectedAssignments))
		for i, tr := range s.SelectedAssignments {
			out.SelectedAssignments[i] = cloneAssignmentTransition(tr)
		}
	}
	if len(s.Verdicts) > 0 {
		out.Verdicts = make([]ReviewSlotVerdict, len(s.Verdicts))
		for i, v := range s.Verdicts {
			out.Verdicts[i] = cloneReviewSlotVerdict(v)
		}
	}
	if len(s.LateAuditVerdicts) > 0 {
		out.LateAuditVerdicts = make([]ReviewSlotVerdict, len(s.LateAuditVerdicts))
		for i, v := range s.LateAuditVerdicts {
			out.LateAuditVerdicts[i] = cloneReviewSlotVerdict(v)
		}
	}
	out.QuorumDecision.DistinctFamilies = slices.Clone(s.QuorumDecision.DistinctFamilies)
	out.SoDProof = cloneCausalSoDProofBundle(s.SoDProof)
	out.OutputManifest = cloneEvidenceManifestPtr(s.OutputManifest)
	out.TerminalResult.Artifacts = slices.Clone(s.TerminalResult.Artifacts)
	out.TerminalResult.DissentingWitnesses = slices.Clone(s.TerminalResult.DissentingWitnesses)
	out.TerminalResult.ReviewingWitnesses = slices.Clone(s.TerminalResult.ReviewingWitnesses)
	out.TerminalResult.MissingSlots = slices.Clone(s.TerminalResult.MissingSlots)
	out.Signature = slices.Clone(s.Signature)
	return out
}

// ReviewSlotSettlementPins carries independently obtained trust pins for
// cold offline verification via VerifyReviewSlotSettlement.
type ReviewSlotSettlementPins struct {
	ExpectedProfile           string
	ExpectedAuthority         string
	ExpectedTaskID            string
	ExpectedGoalID            string
	ExpectedProtocolID        string
	ExpectedSpecDigest        string
	ExpectedWorkGeneration    uint64
	ExpectedSubjectDigest     string
	ExpectedReportDigest      string
	ExpectedPolicyDigest      string
	ExpectedEligibilityDigest string
	ExpectedHead              string
	ExpectedResultHash        string
	SoDContext                TrustedSoDContextV3
}

// ReviewSlotVerificationResult summarizes the independently reproduced decision
// returned by VerifyReviewSlotSettlement. Note that HistoricalValid=true does
// not establish current freshness unless FreshnessChecked=true (or
// ExpectedSubjectDigest was pinned to the current live subject).
type ReviewSlotVerificationResult struct {
	WireProfile            string
	SubjectDigest          string
	SettlementDigest       string
	ResultHash             string
	TaskID                 string
	WorkGeneration         uint64
	SelectedReportDigest   string
	Outcome                TaskOutcome
	QuorumEvaluation       QuorumEvaluation
	SelectedAssignments    []AssignmentTransition
	CountedReceipts        []ReviewSlotVerdictReceipt
	ReviewingPrincipals    []string
	DissentingPrincipals   []string
	MissingSlots           []string
	HasWitnessDissent      bool
	HasLateBlockingConcern bool
	LateBlockingPrincipals []string
	SoDVerified            bool
	HistoricalValid        bool
	FreshnessChecked       bool
}

// ReviewSlotSettlementParams configures BuildSettlement on a ReviewSlotSession.
type ReviewSlotSettlementParams struct {
	Spec              *ProtocolSpecV3
	WorkerPublic      *Public
	Report            *StageReport
	SoDProof          *CausalSoDProofBundle
	SoDContext        TrustedSoDContextV3
	OutputManifest    *EvidenceManifest
	Outcome           TaskOutcome
	WorkOutcome       WorkOutcome
	ResolutionOutcome string
	Disposition       string
	Artifacts         []TaskArtifact
	ReasonHash        string
	FinalizedAtHeight uint64
}

// BuildSettlement constructs, signs, and self-verifies a ReviewSlotSettlement
// from the session's immutable ReviewSubject, ordered transition history,
// counted verdicts, late audit verdicts, and deterministic quorum evaluation.
func (s *ReviewSlotSession) BuildSettlement(authority Identity, params ReviewSlotSettlementParams) (ReviewSlotSettlement, error) {
	if params.Outcome != "" && !ValidTaskOutcome(params.Outcome) {
		return ReviewSlotSettlement{}, newValidationError(ErrReviewSlotSettlement, "outcome", fmt.Sprintf("invalid outcome %q", params.Outcome), "use accepted, rejected, or incomplete")
	}
	if params.WorkOutcome != "" && !ValidWorkOutcome(params.WorkOutcome) {
		return ReviewSlotSettlement{}, newValidationError(ErrReviewSlotSettlement, "work_outcome", fmt.Sprintf("invalid work_outcome %q", params.WorkOutcome), "provide a valid canonical WorkOutcome")
	}
	s.mu.Lock()
	subject := cloneReviewSubject(s.subject)
	subjectDigest := s.subjectDigest
	authorityPub := clonePublic(s.authorityPub)
	transitions := s.transitionsLocked()
	selected := s.selectedAssignmentsLocked()
	verdicts := s.verdictsLocked()
	lateAudit := s.lateAuditVerdictsLocked()
	eval, err := s.evaluateLocked()
	s.mu.Unlock()
	if err != nil {
		return ReviewSlotSettlement{}, err
	}

	outcome := params.Outcome
	if outcome == "" {
		switch eval.Status {
		case QuorumAccepted:
			outcome = TaskAccepted
		case QuorumRejected:
			outcome = TaskRejected
		default:
			outcome = TaskIncomplete
		}
	}
	workOutcome := params.WorkOutcome
	resolutionOutcome := params.ResolutionOutcome
	disposition := params.Disposition
	switch outcome {
	case TaskAccepted:
		if workOutcome == "" {
			workOutcome = WorkCompleted
		}
		if resolutionOutcome == "" {
			resolutionOutcome = "accept"
		}
		if disposition == "" {
			disposition = DispositionContinue
		}
	case TaskRejected:
		if workOutcome == "" {
			workOutcome = WorkRejected
		}
		if resolutionOutcome == "" {
			resolutionOutcome = "reject"
		}
		if disposition == "" {
			disposition = DispositionRetry
		}
	case TaskIncomplete:
		if workOutcome == "" {
			workOutcome = WorkAttempted
		}
		if resolutionOutcome == "" {
			resolutionOutcome = "incomplete"
		}
		disposition = ""
	default:
		return ReviewSlotSettlement{}, newValidationError(ErrReviewSlotSettlement, "outcome", fmt.Sprintf("invalid outcome %q", outcome), "use accepted, rejected, or incomplete")
	}

	votedSlots := make(map[string]bool, len(verdicts))
	reviewing := make([]string, 0, len(verdicts))
	dissenting := make([]string, 0)
	for _, v := range verdicts {
		votedSlots[v.SlotID] = true
		reviewing = append(reviewing, v.ReviewerID)
		if !v.Approve || v.Severity.IsBlocking(subject.ReviewPolicy) {
			dissenting = append(dissenting, v.ReviewerID)
		}
	}
	slices.Sort(reviewing)
	slices.Sort(dissenting)
	var missingSlots []string
	for _, sl := range subject.Slots {
		if !votedSlots[sl.SlotID] {
			missingSlots = append(missingSlots, sl.SlotID)
		}
	}
	slices.Sort(missingSlots)

	reasonHash := params.ReasonHash
	if reasonHash == "" {
		reasonHash = Hash("review-slot-settlement:" + subjectDigest + ":" + string(outcome))
	}
	height := params.FinalizedAtHeight
	if height == 0 {
		height = 1
	}

	requireSoD := subject.RequireCausalSoD || params.SoDContext.RequireCausalSoD || subject.SoDPolicyDigest != "" || params.SoDContext.ExpectedPolicyDigest != "" || params.SoDProof != nil || params.SoDContext.FallbackValidator != nil

	var outputManifest *EvidenceManifest
	if params.OutputManifest != nil {
		m := normalizeEvidenceManifest(*params.OutputManifest)
		outputManifest = &m
	} else if outcome == TaskAccepted {
		m := normalizeEvidenceManifest(subject.ReviewInputManifest)
		outputManifest = &m
	}

	var specCopy *ProtocolSpecV3
	if params.Spec != nil {
		sp := cloneProtocolSpecV3(*params.Spec)
		specCopy = &sp
	}
	var workerPubCopy *Public
	if params.WorkerPublic != nil {
		wp := clonePublic(*params.WorkerPublic)
		workerPubCopy = &wp
	}
	var reportCopy *StageReport
	if params.Report != nil {
		rp := *params.Report
		rp.Signature = slices.Clone(params.Report.Signature)
		reportCopy = &rp
	}

	settlement := ReviewSlotSettlement{
		WireGeneration:      WireGenerationV3,
		WireSchema:          WireSchemaV3,
		WireProfile:         ReviewSlotProfile,
		WireKind:            WireKindReviewSlotSettlement,
		Authority:           authorityPub,
		Subject:             subject,
		Spec:                specCopy,
		WorkerPublic:        workerPubCopy,
		Report:              reportCopy,
		Transitions:         transitions,
		SelectedAssignments: selected,
		Verdicts:            verdicts,
		LateAuditVerdicts:   lateAudit,
		QuorumDecision:      eval,
		SoDProof:            cloneCausalSoDProofBundle(params.SoDProof),
		SoDVerified:         requireSoD,
		OutputManifest:      outputManifest,
		TerminalResult: ReviewSlotTerminalResult{
			GoalID:               subject.GoalID,
			TaskID:               subject.TaskID,
			WorkGeneration:       subject.WorkGeneration,
			ProtocolID:           subject.ProtocolID,
			SpecDigest:           subject.SpecDigest,
			StageID:              subject.StageID,
			SubjectDigest:        subjectDigest,
			SelectedReportDigest: subject.SelectedReportDigest,
			Outcome:              outcome,
			ProtocolPhase:        "complete",
			WorkOutcome:          workOutcome,
			ResolutionOutcome:    resolutionOutcome,
			Disposition:          disposition,
			Artifacts:            slices.Clone(params.Artifacts),
			HasWitnessDissent:    len(dissenting) > 0,
			DissentingWitnesses:  dissenting,
			ReviewingWitnesses:   reviewing,
			MissingSlots:         missingSlots,
			ReasonHash:           reasonHash,
			FinalizedAtHeight:    height,
		},
	}
	if outcome == TaskIncomplete {
		settlement.TerminalResult.ProtocolPhase = "incomplete"
	}
	if len(settlement.TerminalResult.Artifacts) == 0 && outcome == TaskAccepted && outputManifest != nil {
		for _, na := range outputManifest.Outputs {
			settlement.TerminalResult.Artifacts = append(settlement.TerminalResult.Artifacts, TaskArtifact{
				Slot:   na.Name,
				Digest: na.Ref.Digest,
			})
		}
	}

	signed, err := SignReviewSlotSettlement(authority, settlement)
	if err != nil {
		return ReviewSlotSettlement{}, err
	}
	head, err := signed.Digest()
	if err != nil {
		return ReviewSlotSettlement{}, err
	}
	if _, err := VerifyReviewSlotSettlement(signed, ReviewSlotSettlementPins{
		ExpectedProfile:       ReviewSlotProfile,
		ExpectedAuthority:     authorityPub.ID(),
		ExpectedTaskID:        subject.TaskID,
		ExpectedSubjectDigest: subjectDigest,
		ExpectedHead:          head,
		ExpectedResultHash:    Hash(signed.TerminalResult),
		SoDContext:            params.SoDContext,
	}); err != nil {
		return ReviewSlotSettlement{}, err
	}
	return signed, nil
}

// SignReviewSlotSettlement canonicalizes slices, binds P2A wire headers,
// and signs settlement with authority under ReviewSlotSettlementSignDomain.
func SignReviewSlotSettlement(authority Identity, settlement ReviewSlotSettlement) (ReviewSlotSettlement, error) {
	pub, err := authority.Public()
	if err != nil {
		return ReviewSlotSettlement{}, newValidationError(ErrProtocolV3Signature, "authority", err.Error(), "provide a valid Ed25519 authority Identity")
	}
	out := cloneReviewSlotSettlement(settlement)
	out.WireGeneration = WireGenerationV3
	out.WireSchema = WireSchemaV3
	out.WireProfile = ReviewSlotProfile
	out.WireKind = WireKindReviewSlotSettlement
	if len(out.Authority.Signing) == 0 {
		out.Authority = pub
	} else if out.Authority.ID() != pub.ID() {
		return ReviewSlotSettlement{}, newValidationError(ErrReviewSlotSettlement, "authority", "settlement authority does not match signing identity", "match settlement.authority with signing identity")
	}
	if len(out.SelectedAssignments) > 1 {
		slices.SortFunc(out.SelectedAssignments, func(a, b AssignmentTransition) int {
			return strings.Compare(a.SlotID, b.SlotID)
		})
	}
	if len(out.Verdicts) > 1 {
		slices.SortFunc(out.Verdicts, func(a, b ReviewSlotVerdict) int {
			return strings.Compare(a.SlotID, b.SlotID)
		})
	}
	if len(out.LateAuditVerdicts) > 1 {
		slices.SortFunc(out.LateAuditVerdicts, func(a, b ReviewSlotVerdict) int {
			if c := strings.Compare(a.SlotID, b.SlotID); c != 0 {
				return c
			}
			if a.AssignmentEpoch < b.AssignmentEpoch {
				return -1
			}
			if a.AssignmentEpoch > b.AssignmentEpoch {
				return 1
			}
			return 0
		})
	}
	out.QuorumDecision.AverageScore = normalizeScore(out.QuorumDecision.AverageScore)
	out.QuorumDecision.ApprovingAverageScore = normalizeScore(out.QuorumDecision.ApprovingAverageScore)
	if len(out.QuorumDecision.DistinctFamilies) > 1 {
		slices.Sort(out.QuorumDecision.DistinctFamilies)
	}
	if out.QuorumDecision.DistinctFamilies == nil {
		out.QuorumDecision.DistinctFamilies = []string{}
	}
	if out.OutputManifest != nil {
		m := normalizeEvidenceManifest(*out.OutputManifest)
		out.OutputManifest = &m
	}
	if len(out.TerminalResult.Artifacts) > 1 {
		slices.SortFunc(out.TerminalResult.Artifacts, func(a, b TaskArtifact) int {
			if c := strings.Compare(a.Slot, b.Slot); c != 0 {
				return c
			}
			return strings.Compare(a.Digest, b.Digest)
		})
	}
	if len(out.TerminalResult.DissentingWitnesses) > 1 {
		slices.Sort(out.TerminalResult.DissentingWitnesses)
	}
	if len(out.TerminalResult.ReviewingWitnesses) > 1 {
		slices.Sort(out.TerminalResult.ReviewingWitnesses)
	}
	if len(out.TerminalResult.MissingSlots) > 1 {
		slices.Sort(out.TerminalResult.MissingSlots)
	}

	if err := validateReviewSlotSettlementShape(out); err != nil {
		return ReviewSlotSettlement{}, err
	}
	sig, err := protocolV3Sign(authority, ReviewSlotSettlementSignDomain, reviewSlotSettlementPayload(out))
	if err != nil {
		return ReviewSlotSettlement{}, err
	}
	out.Signature = sig
	return out, nil
}

// Digest returns the canonical domain-separated SHA-256 terminal head of s.
func (s ReviewSlotSettlement) Digest() (string, error) {
	if err := validateReviewSlotSettlementShape(s); err != nil {
		return "", err
	}
	if len(s.Signature) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: missing signature", ErrProtocolV3Signature)
	}
	raw, err := json.Marshal(struct {
		Domain     string               `json:"domain"`
		Settlement ReviewSlotSettlement `json:"settlement"`
	}{
		Domain:     ReviewSlotSettlementHashDomain,
		Settlement: s,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func validateReviewSlotSettlementShape(s ReviewSlotSettlement) error {
	if err := validateReviewSlotWireHeader(s.WireGeneration, s.WireSchema, s.WireProfile, s.WireKind, WireKindReviewSlotSettlement); err != nil {
		return fmt.Errorf("%w: %w", ErrReviewSlotSettlement, err)
	}
	if err := s.Authority.Validate(); err != nil {
		return newValidationError(ErrReviewSlotSettlement, "authority", err.Error(), "provide a valid Ed25519 authority Public key")
	}
	if err := validateReviewSubjectShape(s.Subject); err != nil {
		return err
	}
	if s.Subject.AuthorityID != s.Authority.ID() {
		return newValidationError(ErrReviewSlotSettlement, "authority", "settlement authority does not match subject.authority_id", "align settlement.authority with subject.authority_id")
	}
	if s.Spec != nil {
		if s.Spec.Version != ProtocolVersionV3 {
			return fmt.Errorf("%w: spec.version=%d want %d", ErrWireUnsupportedGeneration, s.Spec.Version, ProtocolVersionV3)
		}
		if err := s.Spec.Validate(); err != nil {
			return err
		}
	}
	if s.WorkerPublic != nil {
		if err := s.WorkerPublic.Validate(); err != nil {
			return newValidationError(ErrReviewSlotSettlement, "worker_public", err.Error(), "provide a valid worker Public key")
		}
		if s.WorkerPublic.ID() != s.Subject.WorkerID {
			return newValidationError(ErrReviewSlotSettlement, "worker_public", "worker_public does not match subject.worker_id", "provide Public key matching subject.worker_id")
		}
	}
	if s.Report != nil {
		if err := validateStageReportFields(*s.Report); err != nil {
			return err
		}
	}
	for i, tr := range s.Transitions {
		if err := validateAssignmentTransitionShape(tr); err != nil {
			return fmt.Errorf("transitions[%d]: %w", i, err)
		}
	}
	for i, tr := range s.SelectedAssignments {
		if err := validateAssignmentTransitionShape(tr); err != nil {
			return fmt.Errorf("selected_assignments[%d]: %w", i, err)
		}
		if i > 0 && s.SelectedAssignments[i-1].SlotID >= tr.SlotID {
			return newValidationError(ErrReviewSlotSettlement, fmt.Sprintf("selected_assignments[%d].slot_id", i), "selected_assignments must be unique and sorted by slot_id", "sort selected_assignments by SlotID")
		}
	}
	for i, v := range s.Verdicts {
		if err := validateReviewSlotVerdictShape(v); err != nil {
			return fmt.Errorf("verdicts[%d]: %w", i, err)
		}
		if i > 0 && s.Verdicts[i-1].SlotID >= v.SlotID {
			sentinel := ErrReviewSlotSettlement
			if s.Verdicts[i-1].SlotID == v.SlotID {
				sentinel = ErrReviewSlotVerdictConflict
			}
			return newValidationError(sentinel, fmt.Sprintf("verdicts[%d].slot_id", i), "verdicts must have unique slot_id and be sorted by slot_id", "include at most one counted verdict per slot sorted by SlotID")
		}
	}
	for i, lv := range s.LateAuditVerdicts {
		if err := validateReviewSlotVerdictShape(lv); err != nil {
			return fmt.Errorf("late_audit_verdicts[%d]: %w", i, err)
		}
		if i > 0 {
			prev := s.LateAuditVerdicts[i-1]
			if prev.SlotID > lv.SlotID || (prev.SlotID == lv.SlotID && prev.AssignmentEpoch >= lv.AssignmentEpoch) {
				return newValidationError(ErrReviewSlotSettlement, fmt.Sprintf("late_audit_verdicts[%d]", i), "late_audit_verdicts must be unique and sorted by (slot_id, assignment_epoch)", "sort late_audit_verdicts canonically")
			}
		}
	}
	if err := validateQuorumEvalFields(s.QuorumDecision); err != nil {
		return err
	}
	if s.OutputManifest != nil {
		if err := validateSortedEvidenceManifest(ErrReviewSlotSettlement, "output_manifest", *s.OutputManifest); err != nil {
			return err
		}
	}
	if err := validateReviewSlotTerminalResultShape(s.TerminalResult); err != nil {
		return err
	}
	if s.Report != nil && s.TerminalResult.Outcome == TaskAccepted && !acceptedReportWorkOutcomeOK(s.Report.WorkOutcome) {
		return newValidationError(
			ErrReviewSlotDecisionMismatch,
			"report.work_outcome",
			fmt.Sprintf("accepted settlement conflicts with stage report work_outcome %q", s.Report.WorkOutcome),
			"do not settle non-completed report as accepted",
		)
	}
	return nil
}

func validateQuorumEvalFields(q QuorumEvaluation) error {
	switch q.Status {
	case QuorumPending, QuorumAccepted, QuorumRejected:
	default:
		return newValidationError(ErrReviewSlotDecisionMismatch, "quorum_decision.status", fmt.Sprintf("invalid quorum status %q", q.Status), "use pending, accepted, or rejected")
	}
	if err := validateScoreField(ErrReviewSlotDecisionMismatch, "quorum_decision.average_score", q.AverageScore); err != nil {
		return err
	}
	if err := validateScoreField(ErrReviewSlotDecisionMismatch, "quorum_decision.approving_average_score", q.ApprovingAverageScore); err != nil {
		return err
	}
	if (math.Signbit(q.AverageScore) && q.AverageScore == 0) || (math.Signbit(q.ApprovingAverageScore) && q.ApprovingAverageScore == 0) {
		return fmt.Errorf("%w: %w: negative zero in quorum scores", ErrReviewSlotDecisionMismatch, ErrWireUnsafeNumber)
	}
	for i, fam := range q.DistinctFamilies {
		if err := validateModelFamilyField(ErrReviewSlotDecisionMismatch, fmt.Sprintf("quorum_decision.distinct_families[%d]", i), fam); err != nil {
			return err
		}
		if i > 0 && q.DistinctFamilies[i-1] >= fam {
			return newValidationError(ErrReviewSlotDecisionMismatch, "quorum_decision.distinct_families", "distinct_families must be unique and sorted", "sort distinct_families ascending")
		}
	}
	return nil
}

func validateReviewSlotTerminalResultShape(tr ReviewSlotTerminalResult) error {
	if tr.GoalID != "" {
		if err := validateProtocolHashField(ErrReviewSlotSettlement, "terminal_result.goal_id", tr.GoalID, "set goal_id to a 64-char SHA-256 or leave empty"); err != nil {
			return err
		}
	}
	for _, f := range []struct{ name, val string }{
		{"terminal_result.task_id", tr.TaskID},
		{"terminal_result.spec_digest", tr.SpecDigest},
		{"terminal_result.subject_digest", tr.SubjectDigest},
		{"terminal_result.selected_report_digest", tr.SelectedReportDigest},
		{"terminal_result.reason_hash", tr.ReasonHash},
	} {
		if err := validateProtocolHashField(ErrReviewSlotSettlement, f.name, f.val, "provide a 64-char lowercase hex SHA-256 digest"); err != nil {
			return err
		}
	}
	if tr.WorkGeneration == 0 || tr.WorkGeneration > MaxSafeJSONUint {
		return newBoundValidationError(ErrReviewSlotSettlement, "terminal_result.work_generation", int64(tr.WorkGeneration), int64(MaxSafeJSONUint), "work_generation must be in [1, 2^53-1]", "set work_generation >= 1")
	}
	if err := validateAccordIDField(ErrReviewSlotSettlement, "terminal_result.protocol_id", tr.ProtocolID, "provide a valid protocol_id"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrReviewSlotSettlement, "terminal_result.stage_id", tr.StageID, "provide a valid stage_id"); err != nil {
		return err
	}
	if tr.FinalizedAtHeight == 0 || tr.FinalizedAtHeight > MaxSafeJSONUint {
		return newBoundValidationError(ErrReviewSlotSettlement, "terminal_result.finalized_at_height", int64(tr.FinalizedAtHeight), int64(MaxSafeJSONUint), "finalized_at_height must be in [1, 2^53-1]", "set finalized_at_height >= 1")
	}
	if !ValidWorkOutcome(tr.WorkOutcome) {
		return newValidationError(ErrReviewSlotSettlement, "terminal_result.work_outcome", fmt.Sprintf("invalid work_outcome %q", tr.WorkOutcome), "provide a valid WorkOutcome")
	}
	if len(tr.Artifacts) > 64 {
		return newBoundValidationError(ErrReviewSlotSettlement, "terminal_result.artifacts", int64(len(tr.Artifacts)), 64, "artifacts count exceeds 64", "keep artifacts <= 64")
	}
	for i, a := range tr.Artifacts {
		if !coordinationName(a.Slot) || !protocolHash(a.Digest) {
			return newValidationError(ErrReviewSlotSettlement, fmt.Sprintf("terminal_result.artifacts[%d]", i), "invalid artifact slot or digest", "use valid slot name and 64-char SHA-256 digest")
		}
		if i > 0 {
			if tr.Artifacts[i-1].Slot > a.Slot || (tr.Artifacts[i-1].Slot == a.Slot && tr.Artifacts[i-1].Digest >= a.Digest) {
				return newValidationError(ErrReviewSlotSettlement, fmt.Sprintf("terminal_result.artifacts[%d]", i), "artifacts must be unique and sorted by (slot, digest)", "sort artifacts canonically")
			}
		}
	}
	if err := validateUniqueSortedStrings(ErrReviewSlotSettlement, "terminal_result.dissenting_witnesses", tr.DissentingWitnesses, protocolHash); err != nil {
		return err
	}
	if err := validateUniqueSortedStrings(ErrReviewSlotSettlement, "terminal_result.reviewing_witnesses", tr.ReviewingWitnesses, protocolHash); err != nil {
		return err
	}
	if err := validateUniqueSortedStrings(ErrReviewSlotSettlement, "terminal_result.missing_slots", tr.MissingSlots, validAccordID); err != nil {
		return err
	}
	switch tr.Outcome {
	case TaskAccepted:
		if tr.ProtocolPhase != "complete" || tr.ResolutionOutcome != "accept" || tr.WorkOutcome != WorkCompleted {
			return newValidationError(ErrReviewSlotSettlement, "terminal_result.outcome", "accepted outcome requires complete/accept/completed", "align phase, resolution_outcome, and work_outcome")
		}
		if !allowedProtocolDisposition(tr.Disposition) {
			return newValidationError(ErrReviewSlotSettlement, "terminal_result.disposition", fmt.Sprintf("invalid disposition %q", tr.Disposition), "use continue, retry, renegotiate, or refuse")
		}
	case TaskRejected:
		if tr.ProtocolPhase != "complete" || (tr.ResolutionOutcome != "reject" && tr.ResolutionOutcome != "breach") {
			return newValidationError(ErrReviewSlotSettlement, "terminal_result.outcome", "rejected outcome requires complete + reject|breach", "align phase and resolution_outcome")
		}
		if !allowedProtocolDisposition(tr.Disposition) {
			return newValidationError(ErrReviewSlotSettlement, "terminal_result.disposition", fmt.Sprintf("invalid disposition %q", tr.Disposition), "use continue, retry, renegotiate, or refuse")
		}
	case TaskIncomplete:
		if tr.ProtocolPhase != "incomplete" || tr.ResolutionOutcome != "incomplete" || tr.Disposition != "" {
			return newValidationError(ErrReviewSlotSettlement, "terminal_result.outcome", "incomplete outcome requires incomplete/incomplete and empty disposition", "clear disposition on incomplete outcome")
		}
	default:
		return newValidationError(ErrReviewSlotSettlement, "terminal_result.outcome", fmt.Sprintf("invalid outcome %q", tr.Outcome), "use accepted, rejected, or incomplete")
	}
	return nil
}

func validateUniqueSortedStrings(sentinel error, field string, ss []string, valid func(string) bool) error {
	for i, s := range ss {
		if !valid(s) {
			return newValidationError(sentinel, fmt.Sprintf("%s[%d]", field, i), fmt.Sprintf("invalid entry %q", s), "provide valid canonical identifiers")
		}
		if i > 0 && ss[i-1] >= s {
			return newValidationError(sentinel, fmt.Sprintf("%s[%d]", field, i), "entries must be unique and sorted ascending", "deduplicate and sort ascending")
		}
	}
	return nil
}

// VerifyReviewSlotSettlement performs pure cold offline verification of s against
// independently trusted pins without touching live Eventum or Nectere state.
// Reproduces the complete assignment history, verdict bindings, quorum/severity/
// family-diversity/CausalSoD decision, output manifest, and terminal result.
func VerifyReviewSlotSettlement(s ReviewSlotSettlement, pins ReviewSlotSettlementPins) (ReviewSlotVerificationResult, error) {
	if pins.ExpectedProfile != "" && pins.ExpectedProfile != ReviewSlotProfile {
		return ReviewSlotVerificationResult{}, newValidationError(ErrReviewSlotProfile, "expected_profile", fmt.Sprintf("unsupported profile pin %q", pins.ExpectedProfile), "pin ReviewSlotProfile")
	}
	if err := validateProtocolHashField(ErrReviewSlotSettlement, "expected_authority", pins.ExpectedAuthority, "pin ExpectedAuthority to a 64-char Public.ID()"); err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if err := validateProtocolHashField(ErrReviewSlotSettlement, "expected_task_id", pins.ExpectedTaskID, "pin ExpectedTaskID to a 64-char TaskID"); err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if err := validateReviewSlotSettlementShape(s); err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if s.Authority.ID() != pins.ExpectedAuthority || s.Subject.AuthorityID != pins.ExpectedAuthority {
		return ReviewSlotVerificationResult{}, newValidationError(ErrReviewSlotSettlement, "authority", "settlement authority does not match pinned ExpectedAuthority", "verify with independently pinned authority")
	}
	if err := VerifyReviewSubject(s.Authority, s.Subject); err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	subjectDigest, err := s.Subject.Digest()
	if err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if err := checkSettlementPins(s, subjectDigest, pins); err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if err := checkSettlementSpecAndReport(s); err != nil {
		return ReviewSlotVerificationResult{}, err
	}

	bySlot, selectedMap, err := VerifyAssignmentTransitionHistory(s.Authority, s.Subject, s.Transitions)
	if err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if err := checkSelectedAssignmentsMatch(s.Subject, s.SelectedAssignments, selectedMap); err != nil {
		return ReviewSlotVerificationResult{}, err
	}

	eligibleByID := make(map[string]ReviewEligiblePrincipal, len(s.Subject.EligiblePrincipals))
	for _, ep := range s.Subject.EligiblePrincipals {
		eligibleByID[ep.Principal.ID()] = ep
	}

	gradedReviews, countedReceipts, reviewing, dissenting, missingSlots, err := verifyCountedSlotVerdicts(s, subjectDigest, selectedMap, eligibleByID)
	if err != nil {
		return ReviewSlotVerificationResult{}, err
	}

	hasLateBlocking, lateBlockingPrincipals, err := verifyLateAuditSlotVerdicts(s, subjectDigest, bySlot, selectedMap, eligibleByID)
	if err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if hasLateBlocking && s.TerminalResult.Outcome == TaskAccepted {
		return ReviewSlotVerificationResult{}, newValidationError(ErrReviewSlotLateBlockingConcern, "late_audit_verdicts", "authenticated late blocking concern prevents accepted settlement", "hold settlement (incomplete) or adjudicate under a new subject")
	}

	eval, err := s.Subject.Quorum.EvaluateQuorumWithContext(gradedReviews, s.Subject.ReviewPolicy, s.Subject.WorkerModelFamily)
	if err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	eval.AverageScore = normalizeScore(eval.AverageScore)
	eval.ApprovingAverageScore = normalizeScore(eval.ApprovingAverageScore)
	if !quorumEvalEqual(eval, s.QuorumDecision) {
		return ReviewSlotVerificationResult{}, newValidationError(ErrReviewSlotDecisionMismatch, "quorum_decision", fmt.Sprintf("recorded quorum_decision %+v does not match cold replay %+v", s.QuorumDecision, eval), "do not alter quorum evaluation")
	}

	if err := verifySettlementOutcomeAndTerminal(s, subjectDigest, eval, reviewing, dissenting, missingSlots, hasLateBlocking); err != nil {
		return ReviewSlotVerificationResult{}, err
	}

	sodVerified, err := verifyReviewSlotSettlementSoD(s, pins)
	if err != nil {
		return ReviewSlotVerificationResult{}, err
	}

	head, err := s.Digest()
	if err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if pins.ExpectedHead != "" && head != pins.ExpectedHead {
		return ReviewSlotVerificationResult{}, newValidationError(ErrReviewSlotSettlement, "expected_head", fmt.Sprintf("settlement digest %s does not match pinned head %s", head, pins.ExpectedHead), "verify against pinned settlement head")
	}
	resHash := Hash(s.TerminalResult)
	if pins.ExpectedResultHash != "" && resHash != pins.ExpectedResultHash {
		return ReviewSlotVerificationResult{}, newValidationError(ErrReviewSlotSettlement, "expected_result_hash", fmt.Sprintf("terminal result hash %s does not match pin %s", resHash, pins.ExpectedResultHash), "verify against pinned terminal result hash")
	}
	if err := protocolV3VerifyValidatedPub(s.Authority, ReviewSlotSettlementSignDomain, reviewSlotSettlementPayload(s), s.Signature); err != nil {
		return ReviewSlotVerificationResult{}, err
	}

	selectedCopy := make([]AssignmentTransition, len(s.SelectedAssignments))
	for i, tr := range s.SelectedAssignments {
		selectedCopy[i] = cloneAssignmentTransition(tr)
	}
	return ReviewSlotVerificationResult{
		WireProfile:            s.WireProfile,
		SubjectDigest:          subjectDigest,
		SettlementDigest:       head,
		ResultHash:             resHash,
		TaskID:                 s.Subject.TaskID,
		WorkGeneration:         s.Subject.WorkGeneration,
		SelectedReportDigest:   s.Subject.SelectedReportDigest,
		Outcome:                s.TerminalResult.Outcome,
		QuorumEvaluation:       eval,
		SelectedAssignments:    selectedCopy,
		CountedReceipts:        countedReceipts,
		ReviewingPrincipals:    reviewing,
		DissentingPrincipals:   dissenting,
		MissingSlots:           missingSlots,
		HasWitnessDissent:      len(dissenting) > 0,
		HasLateBlockingConcern: hasLateBlocking,
		LateBlockingPrincipals: lateBlockingPrincipals,
		SoDVerified:            sodVerified,
		HistoricalValid:        true,
		FreshnessChecked:       pins.ExpectedSubjectDigest != "",
	}, nil
}

// VerifyReviewSlotSettlementFreshness checks both historical validity and that
// the settlement's ReviewSubject matches currentSubjectDigest (preventing a
// historically valid bundle for old inputs/policy from discharging a new subject).
func VerifyReviewSlotSettlementFreshness(
	s ReviewSlotSettlement,
	pins ReviewSlotSettlementPins,
	currentSubjectDigest string,
) (ReviewSlotVerificationResult, error) {
	if err := validateProtocolHashField(ErrReviewSlotStaleSubject, "current_subject_digest", currentSubjectDigest, "provide current 64-char ReviewSubject.Digest()"); err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	if pins.ExpectedSubjectDigest != "" && pins.ExpectedSubjectDigest != currentSubjectDigest {
		return ReviewSlotVerificationResult{}, newValidationError(ErrReviewSlotStaleSubject, "expected_subject_digest", "pinned expected_subject_digest conflicts with current_subject_digest", "align expected_subject_digest with current subject")
	}
	pins.ExpectedSubjectDigest = currentSubjectDigest
	res, err := VerifyReviewSlotSettlement(s, pins)
	if err != nil {
		return ReviewSlotVerificationResult{}, err
	}
	res.FreshnessChecked = true
	return res, nil
}

func checkSettlementPins(s ReviewSlotSettlement, subjectDigest string, pins ReviewSlotSettlementPins) error {
	if s.Subject.TaskID != pins.ExpectedTaskID {
		return newValidationError(ErrReviewSlotSubjectMismatch, "task_id", "subject task_id does not match ExpectedTaskID", "verify against matching task")
	}
	if pins.ExpectedGoalID != "" && s.Subject.GoalID != pins.ExpectedGoalID {
		return newValidationError(ErrReviewSlotSubjectMismatch, "goal_id", "subject goal_id does not match ExpectedGoalID", "verify against matching goal")
	}
	if pins.ExpectedProtocolID != "" && s.Subject.ProtocolID != pins.ExpectedProtocolID {
		return newValidationError(ErrReviewSlotSubjectMismatch, "protocol_id", "subject protocol_id does not match ExpectedProtocolID", "verify against matching protocol")
	}
	if pins.ExpectedSpecDigest != "" && s.Subject.SpecDigest != pins.ExpectedSpecDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "spec_digest", "subject spec_digest does not match ExpectedSpecDigest", "verify against matching spec")
	}
	if pins.ExpectedWorkGeneration != 0 && s.Subject.WorkGeneration != pins.ExpectedWorkGeneration {
		return newValidationError(ErrReviewSlotSubjectMismatch, "work_generation", fmt.Sprintf("work_generation %d != pinned %d", s.Subject.WorkGeneration, pins.ExpectedWorkGeneration), "verify against matching work_generation")
	}
	if pins.ExpectedSubjectDigest != "" && subjectDigest != pins.ExpectedSubjectDigest {
		return newValidationError(ErrReviewSlotStaleSubject, "subject_digest", fmt.Sprintf("historical subject %s does not match current expected subject %s", subjectDigest, pins.ExpectedSubjectDigest), "re-verify against current subject")
	}
	if pins.ExpectedReportDigest != "" && s.Subject.SelectedReportDigest != pins.ExpectedReportDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "selected_report_digest", "selected_report_digest does not match ExpectedReportDigest", "verify against matching report")
	}
	if pins.ExpectedPolicyDigest != "" && s.Subject.PolicyDigest != pins.ExpectedPolicyDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "policy_digest", "policy_digest does not match ExpectedPolicyDigest", "verify against matching policy")
	}
	if pins.ExpectedEligibilityDigest != "" && s.Subject.EligibilityDigest != pins.ExpectedEligibilityDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "eligibility_digest", "eligibility_digest does not match ExpectedEligibilityDigest", "verify against matching eligibility set")
	}
	return nil
}

func checkSettlementSpecAndReport(s ReviewSlotSettlement) error {
	var specWorkerPub *Public
	if s.Spec != nil {
		spec := *s.Spec
		specDigest, err := spec.Digest()
		if err != nil {
			return err
		}
		if spec.ProtocolID != s.Subject.ProtocolID || specDigest != s.Subject.SpecDigest {
			return newValidationError(ErrReviewSlotSubjectMismatch, "spec", "attached ProtocolSpecV3 does not match subject protocol_id/spec_digest", "attach matching ProtocolSpecV3")
		}
		var stSpec *StageSpec
		for i := range spec.Stages {
			if spec.Stages[i].ID == s.Subject.StageID {
				stSpec = &spec.Stages[i]
				break
			}
		}
		if stSpec == nil {
			return newValidationError(ErrReviewSlotSubjectMismatch, "stage_id", fmt.Sprintf("stage %q not declared in attached ProtocolSpecV3", s.Subject.StageID), "reference declared stage")
		}
		if len(stSpec.AllowedWorkers) > 0 && !slices.Contains(stSpec.AllowedWorkers, s.Subject.WorkerID) {
			return newValidationError(ErrReviewSlotSubjectMismatch, "worker_id", "subject worker_id not in stage allowed_workers", "use allowed worker")
		}
		if stSpec.Quorum != nil && *stSpec.Quorum != s.Subject.Quorum {
			return newValidationError(ErrReviewSlotDecisionMismatch, "quorum", "subject quorum does not match stage quorum", "preserve signed spec quorum")
		}
		specPolicy := spec.ReviewPolicy
		if stSpec.ReviewPolicy != nil {
			specPolicy = *stSpec.ReviewPolicy
		}
		specPolicy.MinAverageScore = normalizeScore(specPolicy.MinAverageScore)
		if specPolicy != s.Subject.ReviewPolicy {
			return newValidationError(ErrReviewSlotDecisionMismatch, "review_policy", "subject review_policy does not match stage policy", "preserve signed spec review policy")
		}

		partByID := make(map[string]Public, len(spec.Participants))
		for _, p := range spec.Participants {
			partByID[p.ID()] = p
		}
		if wp, ok := partByID[s.Subject.WorkerID]; ok {
			specWorkerPub = &wp
		}
		for _, ep := range s.Subject.EligiblePrincipals {
			pid := ep.Principal.ID()
			if len(stSpec.AllowedWitnesses) > 0 && !slices.Contains(stSpec.AllowedWitnesses, pid) {
				return newValidationError(ErrReviewSlotUnauthorizedEligibility, "eligible_principals", fmt.Sprintf("eligible principal %s not in spec stage allowed_witnesses", pid), "do not expand eligibility beyond spec allowed_witnesses")
			}
			if len(partByID) > 0 {
				spPub, ok := partByID[pid]
				if !ok || !slices.Equal(spPub.Signing, ep.Principal.Signing) {
					return newValidationError(ErrReviewSlotUnauthorizedEligibility, "eligible_principals", fmt.Sprintf("eligible principal %s missing or mismatched in spec.participants", pid), "bind eligible principals to spec participants")
				}
			}
		}
	}

	if s.WorkerPublic != nil && specWorkerPub != nil && !slices.Equal(s.WorkerPublic.Signing, specWorkerPub.Signing) {
		return newValidationError(ErrReviewSlotSettlement, "worker_public", "worker_public conflicts with spec participant key", "align worker public keys")
	}

	if s.Report != nil {
		rep := *s.Report
		if rep.ProtocolID != s.Subject.ProtocolID || rep.SpecDigest != s.Subject.SpecDigest ||
			rep.StageID != s.Subject.StageID || rep.WorkerID != s.Subject.WorkerID ||
			rep.Digest != s.Subject.SelectedReportDigest {
			return newValidationError(ErrReviewSlotSubjectMismatch, "report", "attached StageReport metadata or digest does not match ReviewSubject", "bind report to subject selected_report_digest")
		}
		if s.Subject.WorkerModelFamily != "" && rep.ModelFamily != "" && rep.ModelFamily != s.Subject.WorkerModelFamily {
			return newValidationError(ErrReviewSlotSubjectMismatch, "report.model_family", "report model_family conflicts with subject worker_model_family", "preserve worker model family")
		}
		var workerPub Public
		switch {
		case s.WorkerPublic != nil:
			workerPub = *s.WorkerPublic
		case specWorkerPub != nil:
			workerPub = *specWorkerPub
		default:
			return newValidationError(ErrReviewSlotSettlement, "worker_public", "attached StageReport requires worker_public or spec.participants entry", "supply worker Public key to verify report")
		}
		if err := VerifyStageReport(workerPub, rep); err != nil {
			return err
		}
		if s.TerminalResult.Outcome == TaskAccepted && !acceptedReportWorkOutcomeOK(rep.WorkOutcome) {
			return newValidationError(ErrReviewSlotDecisionMismatch, "report.work_outcome", fmt.Sprintf("accepted settlement conflicts with stage report work_outcome %q", rep.WorkOutcome), "do not settle non-completed report as accepted")
		}
	}
	return nil
}

func checkSelectedAssignmentsMatch(subject ReviewSubject, selectedSlice []AssignmentTransition, selectedMap map[string]AssignmentTransition) error {
	if len(selectedSlice) != len(selectedMap) {
		return newValidationError(ErrReviewSlotSettlement, "selected_assignments", fmt.Sprintf("selected_assignments count %d does not match transition slot count %d", len(selectedSlice), len(selectedMap)), "include exact terminal selected assignment for every assigned slot")
	}
	for i, sel := range selectedSlice {
		want, ok := selectedMap[sel.SlotID]
		if !ok {
			return newValidationError(ErrReviewSlotSettlement, fmt.Sprintf("selected_assignments[%d]", i), fmt.Sprintf("selected assignment for slot %q has no transition history", sel.SlotID), "record initial and replacement transitions")
		}
		selDigest, err := sel.Digest()
		if err != nil {
			return err
		}
		wantDigest, err := want.Digest()
		if err != nil {
			return err
		}
		if selDigest != wantDigest {
			return newValidationError(ErrReviewSlotFork, fmt.Sprintf("selected_assignments[%d]", i), fmt.Sprintf("selected assignment for slot %q (epoch %d) does not match latest transition (epoch %d)", sel.SlotID, sel.NextEpoch, want.NextEpoch), "select the terminal assignment from ordered transitions")
		}
	}
	return nil
}

func verifyCountedSlotVerdicts(
	s ReviewSlotSettlement,
	subjectDigest string,
	selectedMap map[string]AssignmentTransition,
	eligibleByID map[string]ReviewEligiblePrincipal,
) (
	graded []GradedReview,
	receipts []ReviewSlotVerdictReceipt,
	reviewing []string,
	dissenting []string,
	missingSlots []string,
	err error,
) {
	graded = make([]GradedReview, 0, len(s.Verdicts))
	receipts = make([]ReviewSlotVerdictReceipt, 0, len(s.Verdicts))
	seenReviewers := make(map[string]string, len(s.Verdicts))
	votedSlots := make(map[string]bool, len(s.Verdicts))

	for i, v := range s.Verdicts {
		sel, ok := selectedMap[v.SlotID]
		if !ok {
			return nil, nil, nil, nil, nil, newValidationError(ErrReviewSlotTransition, fmt.Sprintf("verdicts[%d].slot_id", i), fmt.Sprintf("verdict references slot %q without selected assignment", v.SlotID), "record assignment transition before verdict")
		}
		if v.AssignmentEpoch != sel.NextEpoch {
			if v.AssignmentEpoch < sel.NextEpoch {
				return nil, nil, nil, nil, nil, newValidationError(ErrReviewSlotStaleEpoch, fmt.Sprintf("verdicts[%d].assignment_epoch", i), fmt.Sprintf("counted verdict on slot %q binds stale epoch %d (selected epoch %d)", v.SlotID, v.AssignmentEpoch, sel.NextEpoch), "reject stale-epoch votes and transitions after counted verdicts")
			}
			return nil, nil, nil, nil, nil, newValidationError(ErrReviewSlotSkippedEpoch, fmt.Sprintf("verdicts[%d].assignment_epoch", i), fmt.Sprintf("counted verdict epoch %d exceeds selected epoch %d", v.AssignmentEpoch, sel.NextEpoch), "bind verdict to selected assignment epoch")
		}
		selDigest, err := sel.Digest()
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		ep, ok := eligibleByID[v.ReviewerID]
		if !ok {
			return nil, nil, nil, nil, nil, newValidationError(ErrReviewSlotUnauthorizedEligibility, fmt.Sprintf("verdicts[%d].reviewer_id", i), fmt.Sprintf("reviewer %s not in subject.eligible_principals", v.ReviewerID), "use preauthorized principal")
		}
		if prevSlot, dup := seenReviewers[v.ReviewerID]; dup {
			return nil, nil, nil, nil, nil, newValidationError(ErrReviewSlotDuplicatePrincipal, fmt.Sprintf("verdicts[%d].reviewer_id", i), fmt.Sprintf("principal %s voted on both %q and %q", v.ReviewerID, prevSlot, v.SlotID), "reject duplicate principals across slots")
		}
		if err := verifyReviewSlotVerdictPrecomputed(ep.Principal, s.Subject, subjectDigest, sel, selDigest, v); err != nil {
			return nil, nil, nil, nil, nil, fmt.Errorf("verdicts[%d]: %w", i, err)
		}
		rawV, err := EncodeReviewSlotVerdictCanonical(v)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		seenReviewers[v.ReviewerID] = v.SlotID
		votedSlots[v.SlotID] = true
		graded = append(graded, v.toGradedReview())
		receipts = append(receipts, computeReviewSlotVerdictReceipt(subjectDigest, v, rawV, true))
		reviewing = append(reviewing, v.ReviewerID)
		if !v.Approve || v.Severity.IsBlocking(s.Subject.ReviewPolicy) {
			dissenting = append(dissenting, v.ReviewerID)
		}
	}

	slices.Sort(reviewing)
	slices.Sort(dissenting)
	for _, sl := range s.Subject.Slots {
		if !votedSlots[sl.SlotID] {
			missingSlots = append(missingSlots, sl.SlotID)
		}
	}
	slices.Sort(missingSlots)
	return graded, receipts, reviewing, dissenting, missingSlots, nil
}

func verifyLateAuditSlotVerdicts(
	s ReviewSlotSettlement,
	subjectDigest string,
	bySlot map[string][]AssignmentTransition,
	selectedMap map[string]AssignmentTransition,
	eligibleByID map[string]ReviewEligiblePrincipal,
) (bool, []string, error) {
	if len(s.LateAuditVerdicts) == 0 {
		return false, nil, nil
	}
	var hasBlocking bool
	var blockingPrincipals []string
	for i, lv := range s.LateAuditVerdicts {
		sel, ok := selectedMap[lv.SlotID]
		if !ok {
			return false, nil, newValidationError(ErrReviewSlotTransition, fmt.Sprintf("late_audit_verdicts[%d].slot_id", i), "late audit verdict references unassigned slot", "reference assigned slot")
		}
		if lv.AssignmentEpoch >= sel.NextEpoch {
			return false, nil, newValidationError(ErrReviewSlotStaleEpoch, fmt.Sprintf("late_audit_verdicts[%d].assignment_epoch", i), fmt.Sprintf("late audit epoch %d must be strictly less than selected epoch %d", lv.AssignmentEpoch, sel.NextEpoch), "only fenced prior-epoch verdicts belong in late_audit_verdicts")
		}
		hist := bySlot[lv.SlotID]
		idx := slices.IndexFunc(hist, func(t AssignmentTransition) bool { return t.NextEpoch == lv.AssignmentEpoch })
		if idx < 0 {
			return false, nil, newValidationError(ErrReviewSlotTransition, fmt.Sprintf("late_audit_verdicts[%d].assignment_epoch", i), "historical transition missing for late audit verdict", "include complete transition history")
		}
		histTr := hist[idx]
		histDigest, err := histTr.Digest()
		if err != nil {
			return false, nil, err
		}
		ep, ok := eligibleByID[lv.ReviewerID]
		if !ok {
			return false, nil, newValidationError(ErrReviewSlotUnauthorizedEligibility, fmt.Sprintf("late_audit_verdicts[%d].reviewer_id", i), "late reviewer not in subject.eligible_principals", "use preauthorized principal")
		}
		if err := verifyReviewSlotVerdictPrecomputed(ep.Principal, s.Subject, subjectDigest, histTr, histDigest, lv); err != nil {
			return false, nil, fmt.Errorf("late_audit_verdicts[%d]: %w", i, err)
		}
		if !lv.Approve || lv.Severity.IsBlocking(s.Subject.ReviewPolicy) {
			hasBlocking = true
			if !slices.Contains(blockingPrincipals, lv.ReviewerID) {
				blockingPrincipals = append(blockingPrincipals, lv.ReviewerID)
			}
		}
	}
	slices.Sort(blockingPrincipals)
	return hasBlocking, blockingPrincipals, nil
}

func quorumEvalEqual(a, b QuorumEvaluation) bool {
	if a.Status != b.Status || a.Reason != b.Reason ||
		a.ApprovalCount != b.ApprovalCount || a.BlockingCount != b.BlockingCount ||
		a.MajorCount != b.MajorCount || a.RemainingCapacity != b.RemainingCapacity ||
		!slices.Equal(a.DistinctFamilies, b.DistinctFamilies) {
		return false
	}
	if math.Abs(a.AverageScore-b.AverageScore) > 1e-12 {
		return false
	}
	if math.Abs(a.ApprovingAverageScore-b.ApprovingAverageScore) > 1e-12 {
		return false
	}
	return true
}

func verifySettlementOutcomeAndTerminal(
	s ReviewSlotSettlement,
	subjectDigest string,
	eval QuorumEvaluation,
	reviewing, dissenting, missingSlots []string,
	hasLateBlocking bool,
) error {
	tr := s.TerminalResult
	if tr.GoalID != s.Subject.GoalID || tr.TaskID != s.Subject.TaskID ||
		tr.WorkGeneration != s.Subject.WorkGeneration || tr.ProtocolID != s.Subject.ProtocolID ||
		tr.SpecDigest != s.Subject.SpecDigest || tr.StageID != s.Subject.StageID ||
		tr.SubjectDigest != subjectDigest || tr.SelectedReportDigest != s.Subject.SelectedReportDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "terminal_result", "terminal_result metadata does not match ReviewSubject", "bind terminal_result to subject")
	}

	hasDissent := len(dissenting) > 0
	if tr.HasWitnessDissent != hasDissent || !slices.Equal(tr.DissentingWitnesses, dissenting) {
		return newValidationError(ErrReviewSlotMissingDissent, "terminal_result.dissenting_witnesses", "terminal_result dissent summary omits or mismatches verified dissenting verdicts", "preserve exact dissenting witness IDs")
	}
	if !slices.Equal(tr.ReviewingWitnesses, reviewing) {
		return newValidationError(ErrReviewSlotSettlement, "terminal_result.reviewing_witnesses", "terminal_result.reviewing_witnesses does not match counted verdicts", "list all counted reviewing principals")
	}
	if !slices.Equal(tr.MissingSlots, missingSlots) {
		return newValidationError(ErrReviewSlotSettlement, "terminal_result.missing_slots", "terminal_result.missing_slots does not match unreviewed subject slots", "record exact missing slots")
	}

	switch tr.Outcome {
	case TaskAccepted:
		if eval.Status != QuorumAccepted {
			return newValidationError(ErrReviewSlotDecisionMismatch, "terminal_result.outcome", fmt.Sprintf("accepted outcome conflicts with quorum status %q (%s)", eval.Status, eval.Reason), "set outcome=accepted only when QuorumAccepted holds")
		}
		if s.Subject.Quorum.RequiredM == s.Subject.Quorum.TotalN && len(missingSlots) > 0 {
			return newValidationError(ErrReviewSlotSettlement, "verdicts", fmt.Sprintf("unanimous quorum missing slot verdicts: %v", missingSlots), "include all required slot verdicts")
		}
		if s.OutputManifest == nil {
			return newValidationError(ErrReviewSlotSettlement, "output_manifest", "accepted settlement requires output_manifest", "attach validated EvidenceManifest")
		}
		inManifest := normalizeEvidenceManifest(s.Subject.ReviewInputManifest)
		if s.OutputManifest.MethodHash != inManifest.MethodHash ||
			!slices.Equal(s.OutputManifest.Inputs, inManifest.Inputs) ||
			!slices.Equal(s.OutputManifest.Claims, inManifest.Claims) {
			return newValidationError(ErrReviewSlotSubjectMismatch, "output_manifest", "output_manifest method/inputs/claims diverge from reviewed ReviewInputManifest", "do not mutate reviewed manifest inputs or method")
		}
		if len(inManifest.Outputs) > 0 && !slices.Equal(s.OutputManifest.Outputs, inManifest.Outputs) {
			return newValidationError(ErrReviewSlotSubjectMismatch, "output_manifest.Outputs", "output_manifest outputs diverge from reviewed ReviewInputManifest.Outputs", "cannot swap unreviewed outputs after review")
		}
		for _, art := range tr.Artifacts {
			if !slices.ContainsFunc(s.OutputManifest.Outputs, func(na NamedArtifact) bool {
				return na.Name == art.Slot && na.Ref.Digest == art.Digest
			}) {
				return newValidationError(ErrReviewSlotSettlement, "terminal_result.artifacts", fmt.Sprintf("artifact %q not backed by output_manifest.Outputs", art.Slot), "back every returned artifact in output_manifest")
			}
		}

	case TaskRejected:
		if eval.Status != QuorumRejected {
			return newValidationError(ErrReviewSlotDecisionMismatch, "terminal_result.outcome", fmt.Sprintf("rejected outcome conflicts with quorum status %q (%s)", eval.Status, eval.Reason), "set outcome=rejected only when QuorumRejected holds")
		}
		if len(tr.Artifacts) > 0 {
			if s.OutputManifest == nil {
				return newValidationError(ErrReviewSlotSettlement, "output_manifest", "rejected artifacts require output_manifest", "attach output_manifest backing failure artifacts")
			}
			for _, art := range tr.Artifacts {
				if !slices.ContainsFunc(s.OutputManifest.Outputs, func(na NamedArtifact) bool {
					return na.Name == art.Slot && na.Ref.Digest == art.Digest
				}) {
					return newValidationError(ErrReviewSlotSettlement, "terminal_result.artifacts", fmt.Sprintf("rejected artifact %q not backed by output_manifest.Outputs", art.Slot), "back every artifact in output_manifest")
				}
			}
		}

	case TaskIncomplete:
		if eval.Status != QuorumPending && (!hasLateBlocking || eval.Status == QuorumRejected) {
			return newValidationError(ErrReviewSlotDecisionMismatch, "terminal_result.outcome", fmt.Sprintf("incomplete outcome conflicts with quorum status %q (%s)", eval.Status, eval.Reason), "use incomplete only for pending quorum or late-blocking hold")
		}
		if len(tr.Artifacts) > 0 {
			return newValidationError(ErrReviewSlotSettlement, "terminal_result.artifacts", "incomplete review-slot settlement must not publish terminal artifacts", "clear terminal artifacts when incomplete")
		}
	}
	return nil
}

func verifyReviewSlotSettlementSoD(s ReviewSlotSettlement, pins ReviewSlotSettlementPins) (bool, error) {
	requireSoD := s.Subject.RequireCausalSoD || pins.SoDContext.RequireCausalSoD ||
		s.Subject.SoDPolicyDigest != "" || pins.SoDContext.ExpectedPolicyDigest != ""

	sodVal, causalVal, err := ReconstructSoDValidatorV3(s.SoDProof, requireSoD, s.Subject.SoDPolicyDigest, pins.SoDContext)
	if err != nil {
		return false, err
	}
	if requireSoD && !s.SoDVerified {
		return false, newValidationError(ErrReviewSlotSettlement, "sod_verified", "causal SoD is required but settlement sod_verified=false", "verify and mark sod_verified=true")
	}
	if s.SoDVerified && sodVal == nil {
		return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, ErrSoDContextMissingV3)
	}
	if sodVal == nil {
		return false, nil
	}

	var evalSpec ProtocolSpecV3
	if s.Spec != nil {
		evalSpec = cloneProtocolSpecV3(*s.Spec)
	} else {
		partMap := make(map[string]Public, len(s.Subject.EligiblePrincipals)+2)
		partMap[s.Authority.ID()] = clonePublic(s.Authority)
		if s.WorkerPublic != nil {
			partMap[s.WorkerPublic.ID()] = clonePublic(*s.WorkerPublic)
		}
		witnessIDs := make([]string, len(s.Subject.EligiblePrincipals))
		for i, ep := range s.Subject.EligiblePrincipals {
			pid := ep.Principal.ID()
			partMap[pid] = clonePublic(ep.Principal)
			witnessIDs[i] = pid
		}
		var parts []Public
		for _, p := range partMap {
			parts = append(parts, p)
		}
		slices.SortFunc(parts, func(a, b Public) int { return strings.Compare(a.ID(), b.ID()) })
		var workers []string
		if _, ok := partMap[s.Subject.WorkerID]; ok {
			workers = []string{s.Subject.WorkerID}
		}
		q := s.Subject.Quorum
		rp := s.Subject.ReviewPolicy
		evalSpec = ProtocolSpecV3{
			Version:      ProtocolVersionV3,
			ProtocolID:   s.Subject.ProtocolID,
			Participants: parts,
			Stages: []StageSpec{{
				ID:               s.Subject.StageID,
				Entry:            true,
				Terminal:         true,
				Kind:             StageKindWork,
				AllowedWorkers:   workers,
				AllowedWitnesses: witnessIDs,
				Quorum:           &q,
				ReviewPolicy:     &rp,
			}},
			ReviewPolicy: rp,
		}
	}
	if prep, ok := sodVal.(preparedSoDValidator); ok {
		sodVal = prep.PrepareSoD(evalSpec)
	}

	if causalVal != nil {
		bundle, err := causalVal.Graph().ExportProofBundle()
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
		replay := NewEmptyCausalSoDGraph(bundle.Policy)
		actorSet := make(map[string]bool, len(bundle.Actors))
		for _, a := range bundle.Actors {
			actorSet[a.ID] = true
			if err := replay.RegisterActor(a); err != nil {
				return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
			}
		}
		stageExists := false
		for _, st := range bundle.Stages {
			if st.StageID == s.Subject.StageID {
				stageExists = true
			}
			if err := replay.AddStage(st); err != nil {
				return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
			}
		}
		if !stageExists {
			if err := replay.AddStage(StageArtifactEvent{
				StageID:    s.Subject.StageID,
				Generation: int(min(s.Subject.WorkGeneration, uint64(MaxSafeJSONInt))),
				WorkerID:   s.Subject.WorkerID,
			}); err != nil {
				return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
			}
		}
		for _, edge := range bundle.Edges {
			if err := replay.AddSubLeaseEdge(edge); err != nil {
				return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
			}
		}
		if err := replay.AdmitStageAction(s.Subject.StageID, s.Subject.WorkerID, StageRoleWorker); err != nil {
			return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
		for _, v := range s.Verdicts {
			role := StageRoleReviewer
			if !v.Approve || v.Severity.IsBlocking(s.Subject.ReviewPolicy) {
				role = StageRoleBlockingDissenter
			}
			if err := replay.AdmitStageAction(s.Subject.StageID, v.ReviewerID, role); err != nil {
				return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
			}
		}
		for _, lv := range s.LateAuditVerdicts {
			if !lv.Approve || lv.Severity.IsBlocking(s.Subject.ReviewPolicy) {
				if err := replay.RecordBlockingDissent(s.Subject.StageID, lv.ReviewerID); err != nil {
					return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
		}
		if actorSet[s.Authority.ID()] {
			if err := replay.AdmitStageAction(s.Subject.StageID, s.Authority.ID(), StageRoleDecider); err != nil {
				return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
			}
		}
		rebuilt, err := replay.ExportProofBundle()
		if err != nil {
			return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
		if err := VerifyCausalSoDProof(rebuilt); err != nil {
			return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}

	if err := sodVal.ValidateSoD(evalSpec, SoDAction{
		ProtocolID:  s.Subject.ProtocolID,
		StageID:     s.Subject.StageID,
		ActorID:     s.Subject.WorkerID,
		Role:        "worker",
		ModelFamily: s.Subject.WorkerModelFamily,
	}); err != nil {
		return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
	}

	eligFam := make(map[string]string, len(s.Subject.EligiblePrincipals))
	for _, ep := range s.Subject.EligiblePrincipals {
		eligFam[ep.Principal.ID()] = ep.ModelFamily
	}
	for _, tr := range s.Transitions {
		if err := sodVal.ValidateSoD(evalSpec, SoDAction{
			ProtocolID:  s.Subject.ProtocolID,
			StageID:     s.Subject.StageID,
			ActorID:     tr.PrincipalID,
			Role:        "witness",
			ModelFamily: eligFam[tr.PrincipalID],
		}); err != nil {
			return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}
	for _, v := range s.Verdicts {
		if err := sodVal.ValidateSoD(evalSpec, SoDAction{
			ProtocolID:  s.Subject.ProtocolID,
			StageID:     s.Subject.StageID,
			ActorID:     v.ReviewerID,
			Role:        "witness",
			ModelFamily: v.ModelFamily,
		}); err != nil {
			return false, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}
	return true, nil
}

// EncodeReviewSlotSettlementCanonical encodes s in strict canonical V3 JSON.
func EncodeReviewSlotSettlementCanonical(s ReviewSlotSettlement) ([]byte, error) {
	if err := validateReviewSlotSettlementShape(s); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(s, MaxWireBundleBytes)
}

// DecodeReviewSlotSettlementStrict strictly decodes a ReviewSlotSettlement
// with zero dual readers or silent fallbacks.
func DecodeReviewSlotSettlementStrict(raw []byte) (ReviewSlotSettlement, error) {
	var s ReviewSlotSettlement
	if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &s); err != nil {
		return ReviewSlotSettlement{}, err
	}
	if err := validateReviewSlotSettlementShape(s); err != nil {
		return ReviewSlotSettlement{}, err
	}
	return s, nil
}
