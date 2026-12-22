package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Domain separation prefixes for native V3 task claims, terminal bindings,
// task handoffs, and protocol evidence bundles.
const (
	TaskClaimV3SignDomain             = "nexum/v3/task-claim/v3\x00"
	TaskTerminalBindingV3SignDomain   = "nexum/v3/task-terminal-binding/v3\x00"
	TaskTerminalBindingV3HashDomain   = "nexum/v3/task-terminal-binding-digest/v3\x00"
	TaskHandoffV3HashDomain           = "nexum/v3/task-handoff/v3\x00"
	ProtocolV3EvidenceProofHashDomain = "nexum/v3/evidence-proof/v3\x00"
	SoDPolicyV3DigestDomain           = "nexum/v3/sod-policy/v3\x00"
)

var (
	ErrTaskHandoffV3           = errors.New("nex: invalid v3 task handoff")
	ErrProtocolV3Evidence      = errors.New("nex: invalid v3 protocol evidence bundle")
	ErrSoDContextMissingV3     = errors.New("nex: missing required trusted causal SoD policy context")
	ErrSoDPolicyMismatchV3     = errors.New("nex: causal SoD policy mismatch against trusted context")
	ErrTerminalBindingMismatch = errors.New("nex: v3 terminal binding does not match verified transcript")
)

// --- Native V3 Task Claim ---

// TaskClaimV3 is an authority-signed V3 task lease claim pinning GoalID,
// TaskID, AuthorityID, WorkerID, ProtocolID, SpecDigest, monotonic attempt
// Generation, LeaseUntilHeight, resolved dependencies, and optional SoD policy.
type TaskClaimV3 struct {
	WireGeneration       int                 `json:"wire_generation"`
	WireSchema           string              `json:"wire_schema"`
	WireKind             WireKind            `json:"wire_kind"`
	GoalID               string              `json:"goal_id"`
	TaskID               string              `json:"task_id"`
	AuthorityID          string              `json:"authority_id"`
	WorkerID             string              `json:"worker_id"`
	RequestID            string              `json:"request_id"`
	ProtocolID           string              `json:"protocol_id"`
	SpecDigest           string              `json:"spec_digest"`
	ExpectedGeneration   uint64              `json:"expected_generation"`
	Generation           uint64              `json:"generation"`
	LeaseUntilHeight     uint64              `json:"lease_until_height"`
	ResolvedDependencies []TaskDependency    `json:"resolved_dependencies,omitempty"`
	ParentLease          *ParentLeaseRef     `json:"parent_lease,omitempty"`
	Envelope             *AttenuatedEnvelope `json:"attenuated_envelope,omitempty"`
	RequireCausalSoD     bool                `json:"require_causal_sod,omitempty"`
	SoDPolicyDigest      string              `json:"sod_policy_digest,omitempty"`
	Signature            []byte              `json:"signature"`
}

type taskClaimV3SignPayload struct {
	WireGeneration       int                 `json:"wire_generation"`
	WireSchema           string              `json:"wire_schema"`
	WireKind             WireKind            `json:"wire_kind"`
	GoalID               string              `json:"goal_id"`
	TaskID               string              `json:"task_id"`
	AuthorityID          string              `json:"authority_id"`
	WorkerID             string              `json:"worker_id"`
	RequestID            string              `json:"request_id"`
	ProtocolID           string              `json:"protocol_id"`
	SpecDigest           string              `json:"spec_digest"`
	ExpectedGeneration   uint64              `json:"expected_generation"`
	Generation           uint64              `json:"generation"`
	LeaseUntilHeight     uint64              `json:"lease_until_height"`
	ResolvedDependencies []TaskDependency    `json:"resolved_dependencies,omitempty"`
	ParentLease          *ParentLeaseRef     `json:"parent_lease,omitempty"`
	Envelope             *AttenuatedEnvelope `json:"attenuated_envelope,omitempty"`
	RequireCausalSoD     bool                `json:"require_causal_sod,omitempty"`
	SoDPolicyDigest      string              `json:"sod_policy_digest,omitempty"`
}

func taskClaimV3Payload(c TaskClaimV3) taskClaimV3SignPayload {
	return taskClaimV3SignPayload{
		WireGeneration:       c.WireGeneration,
		WireSchema:           c.WireSchema,
		WireKind:             c.WireKind,
		GoalID:               c.GoalID,
		TaskID:               c.TaskID,
		AuthorityID:          c.AuthorityID,
		WorkerID:             c.WorkerID,
		RequestID:            c.RequestID,
		ProtocolID:           c.ProtocolID,
		SpecDigest:           c.SpecDigest,
		ExpectedGeneration:   c.ExpectedGeneration,
		Generation:           c.Generation,
		LeaseUntilHeight:     c.LeaseUntilHeight,
		ResolvedDependencies: c.ResolvedDependencies,
		ParentLease:          c.ParentLease,
		Envelope:             c.Envelope,
		RequireCausalSoD:     c.RequireCausalSoD,
		SoDPolicyDigest:      c.SoDPolicyDigest,
	}
}

func validateTaskClaimV3Shape(c TaskClaimV3) error {
	if err := ValidateWireHeaderV3(c.WireGeneration, c.WireSchema, c.WireKind, WireKindTaskClaimV3); err != nil {
		return fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}
	if !protocolHash(c.GoalID) || !protocolHash(c.TaskID) || !protocolHash(c.AuthorityID) ||
		!protocolHash(c.WorkerID) || !protocolHash(c.SpecDigest) || !validAccordID(c.ProtocolID) ||
		validateOperationID(c.RequestID) != nil {
		return fmt.Errorf("%w: invalid claim identifiers", ErrTaskHandoffV3)
	}
	if c.Generation == 0 || c.Generation != c.ExpectedGeneration+1 || c.LeaseUntilHeight < 2 {
		return fmt.Errorf("%w: invalid generation or lease_until_height", ErrTaskHandoffV3)
	}
	if c.Generation > MaxSafeJSONUint || c.ExpectedGeneration > MaxSafeJSONUint || c.LeaseUntilHeight > MaxSafeJSONUint {
		return fmt.Errorf("%w: %w", ErrTaskHandoffV3, ErrWireUnsafeNumber)
	}
	if c.SoDPolicyDigest != "" && !protocolHash(c.SoDPolicyDigest) {
		return fmt.Errorf("%w: invalid sod_policy_digest", ErrTaskHandoffV3)
	}
	if len(c.ResolvedDependencies) > 64 {
		return fmt.Errorf("%w: resolved_dependencies exceeds 64", ErrTaskHandoffV3)
	}
	if !validSubLeaseStrings(c.ParentLease, c.Envelope) {
		return fmt.Errorf("%w: invalid sublease strings", ErrTaskHandoffV3)
	}
	return nil
}

// SignTaskClaimV3 populates V3 wire identity fields and signs claim with
// taskAuthority under TaskClaimV3SignDomain.
func SignTaskClaimV3(taskAuthority Identity, claim TaskClaimV3) (TaskClaimV3, error) {
	pub, err := taskAuthority.Public()
	if err != nil {
		return TaskClaimV3{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	out := cloneTaskClaimV3(claim)
	out.WireGeneration = WireGenerationV3
	out.WireSchema = WireSchemaV3
	out.WireKind = WireKindTaskClaimV3
	if out.AuthorityID == "" {
		out.AuthorityID = pub.ID()
	} else if out.AuthorityID != pub.ID() {
		return TaskClaimV3{}, fmt.Errorf("%w: authority_id does not match signer", ErrTaskHandoffV3)
	}
	if out.Generation == 0 {
		out.Generation = out.ExpectedGeneration + 1
	}
	if err := validateTaskClaimV3Shape(out); err != nil {
		return TaskClaimV3{}, err
	}
	sig, err := protocolV3Sign(taskAuthority, TaskClaimV3SignDomain, taskClaimV3Payload(out))
	if err != nil {
		return TaskClaimV3{}, err
	}
	out.Signature = sig
	return out, nil
}

// VerifyTaskClaimV3 verifies claim's V3 wire identity, shape, and Ed25519
// signature against authorityPub.
func VerifyTaskClaimV3(authorityPub Public, claim TaskClaimV3) error {
	if err := authorityPub.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if err := validateTaskClaimV3Shape(claim); err != nil {
		return err
	}
	if claim.AuthorityID != authorityPub.ID() {
		return fmt.Errorf("%w: claim authority_id mismatch", ErrTaskHandoffV3)
	}
	return protocolV3VerifyValidatedPub(authorityPub, TaskClaimV3SignDomain, taskClaimV3Payload(claim), claim.Signature)
}

// --- Native V3 Terminal Result Binding ---

// TaskTerminalBindingV3 is the authority-signed terminal commitment binding a
// verified ProtocolV3Transcript to task/protocol metadata not carried inside
// the stage transcript itself: goal/task, authority, worker, attempt
// generation, selected report/stage, artifact manifest, terminal outcome,
// disposition, and proposed V3 successor commitments.
type TaskTerminalBindingV3 struct {
	WireGeneration       int               `json:"wire_generation"`
	WireSchema           string            `json:"wire_schema"`
	WireKind             WireKind          `json:"wire_kind"`
	GoalID               string            `json:"goal_id,omitempty"`
	TaskID               string            `json:"task_id,omitempty"`
	AuthorityID          string            `json:"authority_id"`
	WorkerID             string            `json:"worker_id,omitempty"`
	ProtocolID           string            `json:"protocol_id"`
	SpecDigest           string            `json:"spec_digest"`
	TranscriptDigest     string            `json:"transcript_digest"`
	Generation           uint64            `json:"generation,omitempty"`
	FinalizedAtHeight    uint64            `json:"finalized_at_height"`
	SelectedStageID      string            `json:"selected_stage_id,omitempty"`
	SelectedReportDigest string            `json:"selected_report_digest,omitempty"`
	WorkOutcome          WorkOutcome       `json:"work_outcome,omitempty"`
	ResolutionOutcome    string            `json:"resolution_outcome"`
	Outcome              TaskOutcome       `json:"outcome"`
	ProtocolPhase        string            `json:"protocol_phase"`
	Disposition          string            `json:"disposition,omitempty"`
	Manifest             *EvidenceManifest `json:"manifest,omitempty"`
	IncompleteArtifacts  []NamedArtifact   `json:"incomplete_artifacts,omitempty"`
	Artifacts            []TaskArtifact    `json:"artifacts,omitempty"`
	SuccessorSpecDigests []string          `json:"successor_spec_digests,omitempty"`
	ReasonHash           string            `json:"reason_hash"`
	RequireCausalSoD     bool              `json:"require_causal_sod,omitempty"`
	SoDPolicyDigest      string            `json:"sod_policy_digest,omitempty"`
	Signature            []byte            `json:"signature"`
}

type taskTerminalBindingV3SignPayload struct {
	WireGeneration       int               `json:"wire_generation"`
	WireSchema           string            `json:"wire_schema"`
	WireKind             WireKind          `json:"wire_kind"`
	GoalID               string            `json:"goal_id,omitempty"`
	TaskID               string            `json:"task_id,omitempty"`
	AuthorityID          string            `json:"authority_id"`
	WorkerID             string            `json:"worker_id,omitempty"`
	ProtocolID           string            `json:"protocol_id"`
	SpecDigest           string            `json:"spec_digest"`
	TranscriptDigest     string            `json:"transcript_digest"`
	Generation           uint64            `json:"generation,omitempty"`
	FinalizedAtHeight    uint64            `json:"finalized_at_height"`
	SelectedStageID      string            `json:"selected_stage_id,omitempty"`
	SelectedReportDigest string            `json:"selected_report_digest,omitempty"`
	WorkOutcome          WorkOutcome       `json:"work_outcome,omitempty"`
	ResolutionOutcome    string            `json:"resolution_outcome"`
	Outcome              TaskOutcome       `json:"outcome"`
	ProtocolPhase        string            `json:"protocol_phase"`
	Disposition          string            `json:"disposition,omitempty"`
	Manifest             *EvidenceManifest `json:"manifest,omitempty"`
	IncompleteArtifacts  []NamedArtifact   `json:"incomplete_artifacts,omitempty"`
	Artifacts            []TaskArtifact    `json:"artifacts,omitempty"`
	SuccessorSpecDigests []string          `json:"successor_spec_digests,omitempty"`
	ReasonHash           string            `json:"reason_hash"`
	RequireCausalSoD     bool              `json:"require_causal_sod,omitempty"`
	SoDPolicyDigest      string            `json:"sod_policy_digest,omitempty"`
}

func taskTerminalBindingV3Payload(b TaskTerminalBindingV3) taskTerminalBindingV3SignPayload {
	return taskTerminalBindingV3SignPayload{
		WireGeneration:       b.WireGeneration,
		WireSchema:           b.WireSchema,
		WireKind:             b.WireKind,
		GoalID:               b.GoalID,
		TaskID:               b.TaskID,
		AuthorityID:          b.AuthorityID,
		WorkerID:             b.WorkerID,
		ProtocolID:           b.ProtocolID,
		SpecDigest:           b.SpecDigest,
		TranscriptDigest:     b.TranscriptDigest,
		Generation:           b.Generation,
		FinalizedAtHeight:    b.FinalizedAtHeight,
		SelectedStageID:      b.SelectedStageID,
		SelectedReportDigest: b.SelectedReportDigest,
		WorkOutcome:          b.WorkOutcome,
		ResolutionOutcome:    b.ResolutionOutcome,
		Outcome:              b.Outcome,
		ProtocolPhase:        b.ProtocolPhase,
		Disposition:          b.Disposition,
		Manifest:             b.Manifest,
		IncompleteArtifacts:  b.IncompleteArtifacts,
		Artifacts:            b.Artifacts,
		SuccessorSpecDigests: b.SuccessorSpecDigests,
		ReasonHash:           b.ReasonHash,
		RequireCausalSoD:     b.RequireCausalSoD,
		SoDPolicyDigest:      b.SoDPolicyDigest,
	}
}

// Digest returns the canonical domain-separated SHA-256 terminal head digest.
func (b TaskTerminalBindingV3) Digest() (string, error) {
	if err := validateTaskTerminalBindingV3Shape(b); err != nil {
		return "", err
	}
	if len(b.Signature) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: missing signature", ErrProtocolV3Signature)
	}
	raw, err := json.Marshal(struct {
		Domain  string                `json:"domain"`
		Binding TaskTerminalBindingV3 `json:"binding"`
	}{
		Domain:  TaskTerminalBindingV3HashDomain,
		Binding: b,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func validWorkOutcomeV3(w WorkOutcome) bool {
	return w == "" || ValidWorkOutcome(w)
}

func validateTaskTerminalBindingV3Shape(b TaskTerminalBindingV3) error {
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindTaskTerminalBindingV3); err != nil {
		return fmt.Errorf("%w: %w", ErrTerminalBindingMismatch, err)
	}
	if !protocolHash(b.AuthorityID) || !validAccordID(b.ProtocolID) ||
		!protocolHash(b.SpecDigest) || !protocolHash(b.TranscriptDigest) ||
		!protocolHash(b.ReasonHash) {
		return fmt.Errorf("%w: invalid terminal binding identifiers", ErrTerminalBindingMismatch)
	}
	if b.GoalID != "" && !protocolHash(b.GoalID) {
		return fmt.Errorf("%w: invalid goal_id", ErrTerminalBindingMismatch)
	}
	if b.TaskID != "" && !protocolHash(b.TaskID) {
		return fmt.Errorf("%w: invalid task_id", ErrTerminalBindingMismatch)
	}
	if b.WorkerID != "" && !protocolHash(b.WorkerID) {
		return fmt.Errorf("%w: invalid worker_id", ErrTerminalBindingMismatch)
	}
	if b.FinalizedAtHeight == 0 || b.FinalizedAtHeight > MaxSafeJSONUint || b.Generation > MaxSafeJSONUint {
		return fmt.Errorf("%w: invalid finalized_at_height or generation", ErrTerminalBindingMismatch)
	}
	if b.SelectedStageID != "" && !validAccordID(b.SelectedStageID) {
		return fmt.Errorf("%w: invalid selected_stage_id", ErrTerminalBindingMismatch)
	}
	if b.SelectedReportDigest != "" && !protocolHash(b.SelectedReportDigest) {
		return fmt.Errorf("%w: invalid selected_report_digest", ErrTerminalBindingMismatch)
	}
	if !validWorkOutcomeV3(b.WorkOutcome) {
		return newValidationError(
			ErrTerminalBindingMismatch,
			"work_outcome",
			fmt.Sprintf("invalid work_outcome %q", b.WorkOutcome),
			"use completed, attempted, rejected, failed_safely, violation_reported, specification_defect_reported, or unreported_at_deadline",
		)
	}
	if b.SoDPolicyDigest != "" && !protocolHash(b.SoDPolicyDigest) {
		return fmt.Errorf("%w: invalid sod_policy_digest", ErrTerminalBindingMismatch)
	}
	if len(b.Artifacts) > 64 {
		return fmt.Errorf("%w: artifacts count exceeds 64", ErrTerminalBindingMismatch)
	}
	seenArtifactSlot := make(map[string]bool, len(b.Artifacts))
	for i, a := range b.Artifacts {
		if !coordinationName(a.Slot) || !protocolHash(a.Digest) || seenArtifactSlot[a.Slot] {
			return fmt.Errorf("%w: invalid or duplicate artifact slot %q", ErrTerminalBindingMismatch, a.Slot)
		}
		if i > 0 && b.Artifacts[i-1].Slot > a.Slot {
			return fmt.Errorf("%w: artifacts must be canonically sorted by slot", ErrTerminalBindingMismatch)
		}
		seenArtifactSlot[a.Slot] = true
	}
	if b.Manifest != nil {
		if err := b.Manifest.Validate(); err != nil {
			return fmt.Errorf("%w: manifest: %w", ErrTerminalBindingMismatch, err)
		}
	}
	if len(b.IncompleteArtifacts) > 0 {
		if err := validateNamedArtifacts("TaskTerminalBindingV3.IncompleteArtifacts", b.IncompleteArtifacts); err != nil {
			return fmt.Errorf("%w: %w", ErrTerminalBindingMismatch, err)
		}
	}
	if len(b.SuccessorSpecDigests) > 0 {
		if !uniqueStrings(b.SuccessorSpecDigests, maxReturnSuccessorSpecs, protocolHash) {
			return fmt.Errorf("%w: invalid or duplicate successor_spec_digests", ErrTerminalBindingMismatch)
		}
		for i := 1; i < len(b.SuccessorSpecDigests); i++ {
			if b.SuccessorSpecDigests[i-1] > b.SuccessorSpecDigests[i] {
				return fmt.Errorf("%w: successor_spec_digests must be canonically sorted", ErrTerminalBindingMismatch)
			}
		}
	}

	switch b.Outcome {
	case TaskAccepted:
		if b.ProtocolPhase != "complete" || b.ResolutionOutcome != "accept" || b.WorkOutcome != WorkCompleted {
			return fmt.Errorf("%w: accepted outcome requires complete/accept/completed", ErrTerminalBindingMismatch)
		}
		if !allowedProtocolDisposition(b.Disposition) {
			return fmt.Errorf("%w: invalid disposition %q", ErrTerminalBindingMismatch, b.Disposition)
		}
		if b.SelectedStageID == "" || b.SelectedReportDigest == "" {
			return fmt.Errorf("%w: accepted outcome requires selected_stage_id and selected_report_digest", ErrTerminalBindingMismatch)
		}
		if b.Manifest == nil || len(b.IncompleteArtifacts) != 0 {
			return fmt.Errorf("%w: accepted outcome requires manifest and no incomplete_artifacts", ErrTerminalBindingMismatch)
		}
		// Every returned artifact must match a reviewed (Name, Digest) in Manifest.Outputs.
		for _, art := range b.Artifacts {
			idx := slices.IndexFunc(b.Manifest.Outputs, func(na NamedArtifact) bool {
				return na.Name == art.Slot && na.Ref.Digest == art.Digest
			})
			if idx < 0 {
				return fmt.Errorf("%w: artifact %q not backed by manifest.outputs", ErrTerminalBindingMismatch, art.Slot)
			}
		}
	case TaskRejected:
		if b.ProtocolPhase != "complete" || (b.ResolutionOutcome != "reject" && b.ResolutionOutcome != "breach") {
			return fmt.Errorf("%w: rejected outcome requires complete + reject|breach", ErrTerminalBindingMismatch)
		}
		if !allowedProtocolDisposition(b.Disposition) || len(b.IncompleteArtifacts) != 0 {
			return fmt.Errorf("%w: invalid disposition or incomplete_artifacts on rejected outcome", ErrTerminalBindingMismatch)
		}
	case TaskIncomplete:
		if b.ProtocolPhase != "incomplete" || b.ResolutionOutcome != "incomplete" || b.Disposition != "" {
			return fmt.Errorf("%w: incomplete outcome requires phase=incomplete, resolution=incomplete, empty disposition", ErrTerminalBindingMismatch)
		}
		if len(b.SuccessorSpecDigests) != 0 {
			return fmt.Errorf("%w: incomplete outcome cannot propose successors", ErrTerminalBindingMismatch)
		}
		// Every artifact must correspond to IncompleteArtifacts.
		if len(b.Artifacts) != len(b.IncompleteArtifacts) {
			return fmt.Errorf("%w: incomplete artifacts count mismatch", ErrTerminalBindingMismatch)
		}
		for _, art := range b.Artifacts {
			idx := slices.IndexFunc(b.IncompleteArtifacts, func(na NamedArtifact) bool {
				return na.Name == art.Slot && na.Ref.Digest == art.Digest
			})
			if idx < 0 {
				return fmt.Errorf("%w: incomplete artifact %q missing from incomplete_artifacts", ErrTerminalBindingMismatch, art.Slot)
			}
		}
	default:
		return fmt.Errorf("%w: invalid outcome %q", ErrTerminalBindingMismatch, b.Outcome)
	}
	return nil
}

// SignTaskTerminalBindingV3 canonicalizes sorted sets (Artifacts,
// SuccessorSpecDigests), populates V3 wire headers, and signs binding with
// authority under TaskTerminalBindingV3SignDomain.
func SignTaskTerminalBindingV3(authority Identity, binding TaskTerminalBindingV3) (TaskTerminalBindingV3, error) {
	pub, err := authority.Public()
	if err != nil {
		return TaskTerminalBindingV3{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	out := cloneTaskTerminalBindingV3(binding)
	out.WireGeneration = WireGenerationV3
	out.WireSchema = WireSchemaV3
	out.WireKind = WireKindTaskTerminalBindingV3
	if out.AuthorityID == "" {
		out.AuthorityID = pub.ID()
	} else if out.AuthorityID != pub.ID() {
		return TaskTerminalBindingV3{}, fmt.Errorf("%w: authority_id does not match signer", ErrTerminalBindingMismatch)
	}
	if len(out.Artifacts) > 0 {
		slices.SortFunc(out.Artifacts, func(a, b TaskArtifact) int {
			if c := strings.Compare(a.Slot, b.Slot); c != 0 {
				return c
			}
			return strings.Compare(a.Digest, b.Digest)
		})
	}
	if len(out.SuccessorSpecDigests) > 0 {
		slices.Sort(out.SuccessorSpecDigests)
	}
	if err := validateTaskTerminalBindingV3Shape(out); err != nil {
		return TaskTerminalBindingV3{}, err
	}
	sig, err := protocolV3Sign(authority, TaskTerminalBindingV3SignDomain, taskTerminalBindingV3Payload(out))
	if err != nil {
		return TaskTerminalBindingV3{}, err
	}
	out.Signature = sig
	return out, nil
}

// VerifyTaskTerminalBindingV3 verifies binding's V3 wire identity, shape, and
// Ed25519 signature against authorityPub.
func VerifyTaskTerminalBindingV3(authorityPub Public, binding TaskTerminalBindingV3) error {
	if err := authorityPub.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if err := validateTaskTerminalBindingV3Shape(binding); err != nil {
		return err
	}
	if binding.AuthorityID != authorityPub.ID() {
		return fmt.Errorf("%w: terminal binding authority_id mismatch", ErrTerminalBindingMismatch)
	}
	return protocolV3VerifyValidatedPub(authorityPub, TaskTerminalBindingV3SignDomain, taskTerminalBindingV3Payload(binding), binding.Signature)
}

// --- Native V3 Task Handoff & Protocol Evidence Bundle ---

// TaskHandoffV3 is the self-contained native V3 proof of one finalized task
// attempt built on ProtocolSpecV3 + ProtocolV3Transcript + TaskClaimV3 +
// TaskTerminalBindingV3 (with zero V2 ProtocolBundle dependency).
type TaskHandoffV3 struct {
	WireGeneration int                   `json:"wire_generation"`
	WireSchema     string                `json:"wire_schema"`
	WireKind       WireKind              `json:"wire_kind"`
	Task           TaskSpec              `json:"task"`
	Claim          TaskClaimV3           `json:"claim"`
	Spec           ProtocolSpecV3        `json:"spec"`
	Transcript     ProtocolV3Transcript  `json:"transcript"`
	Terminal       TaskTerminalBindingV3 `json:"terminal"`
	SoDProof       *CausalSoDProofBundle `json:"sod_proof,omitempty"`
	Result         TaskResult            `json:"result"`
}

// TaskHandoffV3Pins carries the independently obtained trust pins required by
// VerifyTaskHandoffV3.
type TaskHandoffV3Pins struct {
	ExpectedTaskID     string
	ExpectedResultHash string
	ExpectedGoalID     string // optional extra pin; checked when non-empty
	ExpectedAuthority  string // optional extra pin; checked when non-empty
	ExpectedSpecDigest string // optional extra pin; checked when non-empty
	MinGeneration      uint64 // optional minimum attempt generation
	SoDContext         TrustedSoDContextV3
}

// ProtocolV3EvidenceBundle is the native V3 replacement for EvidenceProtocolBundle
// for standalone protocol executions without a GoalPlan TaskSpec wrapper.
type ProtocolV3EvidenceBundle struct {
	WireGeneration int                   `json:"wire_generation"`
	WireSchema     string                `json:"wire_schema"`
	WireKind       WireKind              `json:"wire_kind"`
	Authority      Public                `json:"authority"`
	Spec           ProtocolSpecV3        `json:"spec"`
	Transcript     ProtocolV3Transcript  `json:"transcript"`
	Terminal       TaskTerminalBindingV3 `json:"terminal"`
	SoDProof       *CausalSoDProofBundle `json:"sod_proof,omitempty"`
}

// ProtocolV3EvidencePins carries the independently obtained trust pins for
// VerifyProtocolV3EvidenceBundle.
type ProtocolV3EvidencePins struct {
	ExpectedProtocolID string
	ExpectedAuthority  string
	ExpectedHead       string // optional when caller delegates finalized head to an attested authority
	ExpectedSpecDigest string // optional
	SoDContext         TrustedSoDContextV3
}

// BuildTaskHandoffV3 constructs and self-verifies a native V3 TaskHandoffV3
// from a verified task, signed claim, V3 spec+transcript, signed terminal
// binding, and optional CausalSoDProofBundle.
func BuildTaskHandoffV3(
	task TaskSpec,
	claim TaskClaimV3,
	spec ProtocolSpecV3,
	transcript ProtocolV3Transcript,
	terminal TaskTerminalBindingV3,
	sodProof *CausalSoDProofBundle,
	sodCtx TrustedSoDContextV3,
) (TaskHandoffV3, error) {
	head, err := terminal.Digest()
	if err != nil {
		return TaskHandoffV3{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}
	lease := TaskLease{
		GoalID:           claim.GoalID,
		TaskID:           claim.TaskID,
		ProtocolID:       claim.ProtocolID,
		WorkerID:         claim.WorkerID,
		RequestID:        claim.RequestID,
		Generation:       claim.Generation,
		LeaseUntilHeight: claim.LeaseUntilHeight,
		ParentLease:      cloneParentLeaseRef(claim.ParentLease),
		Envelope:         cloneAttenuatedEnvelope(claim.Envelope),
	}
	res := TaskResult{
		Lease:     lease,
		Head:      head,
		Outcome:   terminal.Outcome,
		Artifacts: slices.Clone(terminal.Artifacts),
	}
	h := TaskHandoffV3{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindTaskHandoffV3,
		Task:           cloneTaskSpec(task),
		Claim:          cloneTaskClaimV3(claim),
		Spec:           cloneProtocolSpecV3(spec),
		Transcript:     cloneProtocolV3Transcript(transcript),
		Terminal:       cloneTaskTerminalBindingV3(terminal),
		SoDProof:       cloneCausalSoDProofBundle(sodProof),
		Result:         res,
	}
	if _, _, err := VerifyTaskHandoffV3(h, TaskHandoffV3Pins{
		ExpectedTaskID:     task.ID(),
		ExpectedResultHash: Hash(res),
		ExpectedGoalID:     task.GoalID,
		ExpectedAuthority:  task.Authority.ID(),
		SoDContext:         sodCtx,
	}); err != nil {
		return TaskHandoffV3{}, err
	}
	return h, nil
}

// BuildProtocolV3EvidenceBundle constructs and self-verifies a native V3
// ProtocolV3EvidenceBundle.
func BuildProtocolV3EvidenceBundle(
	authority Public,
	spec ProtocolSpecV3,
	transcript ProtocolV3Transcript,
	terminal TaskTerminalBindingV3,
	sodProof *CausalSoDProofBundle,
	sodCtx TrustedSoDContextV3,
) (ProtocolV3EvidenceBundle, error) {
	head, err := terminal.Digest()
	if err != nil {
		return ProtocolV3EvidenceBundle{}, fmt.Errorf("%w: %w", ErrProtocolV3Evidence, err)
	}
	b := ProtocolV3EvidenceBundle{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindProtocolV3Bundle,
		Authority:      clonePublic(authority),
		Spec:           cloneProtocolSpecV3(spec),
		Transcript:     cloneProtocolV3Transcript(transcript),
		Terminal:       cloneTaskTerminalBindingV3(terminal),
		SoDProof:       cloneCausalSoDProofBundle(sodProof),
	}
	if _, err := VerifyProtocolV3EvidenceBundle(b, ProtocolV3EvidencePins{
		ExpectedProtocolID: spec.ProtocolID,
		ExpectedAuthority:  authority.ID(),
		ExpectedHead:       head,
		SoDContext:         sodCtx,
	}); err != nil {
		return ProtocolV3EvidenceBundle{}, err
	}
	return b, nil
}

// derivedTranscriptFacts holds kernel-replayed transcript state used to check
// TaskTerminalBindingV3 and project VerifiedEvidenceFact.
type derivedTranscriptFacts struct {
	specDigest          string
	transcriptDigest    string
	participants        []string
	reviewingWitnesses  []string
	dissentingWitnesses []string
	missingWitnesses    []string
	stageStates         map[string]derivedStageFact
}

type derivedStageFact struct {
	executed            bool
	hasReport           bool
	hasWinner           bool
	workerID            string
	targetDigest        string
	reportWorkOutcome   WorkOutcome
	quorumStatus        QuorumStatus
	hasQuorumOrReviews  bool
	reviewingWitnesses  []string
	dissentingWitnesses []string
	missingWitnesses    []string
}

func verifyAndDeriveTranscriptV3(
	spec ProtocolSpecV3,
	transcript ProtocolV3Transcript,
	sodProof *CausalSoDProofBundle,
	requireSoD bool,
	expectedSoDPolicyDigest string,
	sodCtx TrustedSoDContextV3,
) (derivedTranscriptFacts, error) {
	if spec.Version != ProtocolVersionV3 {
		return derivedTranscriptFacts{}, fmt.Errorf("%w: spec.version=%d want %d", ErrWireUnsupportedGeneration, spec.Version, ProtocolVersionV3)
	}
	sodVal, causalVal, err := ReconstructSoDValidatorV3(sodProof, requireSoD, expectedSoDPolicyDigest, sodCtx)
	if err != nil {
		return derivedTranscriptFacts{}, err
	}
	specWithSoD := cloneProtocolSpecV3(spec)
	specWithSoD.SoDValidator = sodVal

	if causalVal != nil {
		if err := causalVal.VerifyTranscriptAndProof(specWithSoD, transcript); err != nil {
			return derivedTranscriptFacts{}, err
		}
	} else {
		if err := VerifyProtocolV3Transcript(specWithSoD, transcript); err != nil {
			return derivedTranscriptFacts{}, err
		}
	}

	specDigest, err := spec.Digest()
	if err != nil {
		return derivedTranscriptFacts{}, err
	}
	trDigest, err := ComputeProtocolV3TranscriptDigest(spec, transcript)
	if err != nil {
		return derivedTranscriptFacts{}, err
	}

	stageSpecByID := make(map[string]StageSpec, len(spec.Stages))
	for _, st := range spec.Stages {
		stageSpecByID[st.ID] = st
	}

	participants := make([]string, len(spec.Participants))
	for i, p := range spec.Participants {
		participants[i] = p.ID()
	}
	slices.Sort(participants)

	allReviewing := make(map[string]bool)
	allDissenting := make(map[string]bool)
	allMissing := make(map[string]bool)
	stageStates := make(map[string]derivedStageFact, len(transcript.Stages))

	for _, se := range transcript.Stages {
		stSpec := stageSpecByID[se.StageID]
		policy := spec.ReviewPolicy
		if stSpec.ReviewPolicy != nil {
			policy = *stSpec.ReviewPolicy
		}
		sf := derivedStageFact{executed: true}
		var workerFamily string
		if se.Report != nil {
			sf.hasReport = true
			sf.workerID = se.Report.WorkerID
			workerFamily = se.Report.ModelFamily
			sf.targetDigest = se.Report.Digest
			sf.reportWorkOutcome = se.Report.WorkOutcome
		}
		if se.Speculative != nil && se.Speculative.Winner != nil {
			sf.hasWinner = true
			sf.workerID = se.Speculative.Winner.WorkerID
			sf.targetDigest = se.Speculative.Winner.ReportDigest
			for _, att := range se.Speculative.Attempts {
				if att.AttemptID == se.Speculative.Winner.AttemptID {
					workerFamily = att.ModelFamily
					break
				}
			}
		}

		reviewedSet := make(map[string]bool, len(se.Reviews))
		for _, rev := range se.Reviews {
			reviewedSet[rev.ReviewerID] = true
			allReviewing[rev.ReviewerID] = true
			sf.reviewingWitnesses = append(sf.reviewingWitnesses, rev.ReviewerID)
			if !rev.Approve || rev.Severity.IsBlocking(policy) {
				allDissenting[rev.ReviewerID] = true
				sf.dissentingWitnesses = append(sf.dissentingWitnesses, rev.ReviewerID)
			}
		}
		slices.Sort(sf.reviewingWitnesses)
		slices.Sort(sf.dissentingWitnesses)

		if stSpec.Quorum != nil {
			eval, err := stSpec.Quorum.EvaluateQuorumWithContext(se.Reviews, policy, workerFamily)
			if err != nil {
				return derivedTranscriptFacts{}, err
			}
			sf.quorumStatus = eval.Status
			sf.hasQuorumOrReviews = true
		} else if len(se.Reviews) > 0 {
			q := WitnessQuorum{RequiredM: len(se.Reviews), TotalN: len(se.Reviews)}
			eval, err := q.EvaluateQuorumWithContext(se.Reviews, policy, workerFamily)
			if err != nil {
				return derivedTranscriptFacts{}, err
			}
			sf.quorumStatus = eval.Status
			sf.hasQuorumOrReviews = true
		}

		for _, wID := range stSpec.AllowedWitnesses {
			if !reviewedSet[wID] {
				sf.missingWitnesses = append(sf.missingWitnesses, wID)
				if sf.quorumStatus != QuorumAccepted {
					allMissing[wID] = true
				}
			}
		}
		slices.Sort(sf.missingWitnesses)
		stageStates[se.StageID] = sf
	}

	// Include unexecuted stages with AllowedWitnesses for incomplete closeouts.
	for _, stSpec := range spec.Stages {
		if _, executed := stageStates[stSpec.ID]; !executed {
			for _, wID := range stSpec.AllowedWitnesses {
				if !allReviewing[wID] {
					allMissing[wID] = true
				}
			}
		}
	}

	reviewing := sortedKeys(allReviewing)
	dissenting := sortedKeys(allDissenting)
	missing := sortedKeys(allMissing)

	return derivedTranscriptFacts{
		specDigest:          specDigest,
		transcriptDigest:    trDigest,
		participants:        participants,
		reviewingWitnesses:  reviewing,
		dissentingWitnesses: dissenting,
		missingWitnesses:    missing,
		stageStates:         stageStates,
	}, nil
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func verifyTerminalAgainstTranscript(
	terminal TaskTerminalBindingV3,
	derived derivedTranscriptFacts,
	task *TaskSpec,
	claim *TaskClaimV3,
) error {
	if terminal.SpecDigest != derived.specDigest {
		return fmt.Errorf("%w: spec_digest mismatch", ErrTerminalBindingMismatch)
	}
	if terminal.TranscriptDigest != derived.transcriptDigest {
		return fmt.Errorf("%w: transcript_digest mismatch", ErrTerminalBindingMismatch)
	}

	if terminal.SelectedStageID != "" {
		sf, ok := derived.stageStates[terminal.SelectedStageID]
		if !ok || !sf.executed {
			return fmt.Errorf("%w: selected_stage_id %q was not executed in transcript", ErrTerminalBindingMismatch, terminal.SelectedStageID)
		}
		if terminal.SelectedReportDigest != "" {
			if (!sf.hasReport && !sf.hasWinner) || sf.targetDigest != terminal.SelectedReportDigest {
				return fmt.Errorf("%w: selected_report_digest does not match verified stage report/winner", ErrTerminalBindingMismatch)
			}
		}
		if terminal.WorkerID != "" && sf.workerID != "" && sf.workerID != terminal.WorkerID {
			return fmt.Errorf("%w: worker_id %q does not match stage worker %q", ErrTerminalBindingMismatch, terminal.WorkerID, sf.workerID)
		}
		if terminal.Outcome == TaskAccepted {
			if !sf.hasReport && !sf.hasWinner {
				return fmt.Errorf("%w: accepted outcome requires verified report or speculative winner on selected stage", ErrTerminalBindingMismatch)
			}
			if sf.reportWorkOutcome != "" && sf.reportWorkOutcome != WorkCompleted {
				return fmt.Errorf("%w: accepted outcome conflicts with stage report work_outcome %q", ErrTerminalBindingMismatch, sf.reportWorkOutcome)
			}
			if sf.hasQuorumOrReviews && sf.quorumStatus != QuorumAccepted {
				return fmt.Errorf("%w: accepted outcome conflicts with stage quorum status %q", ErrTerminalBindingMismatch, sf.quorumStatus)
			}
		}
	}

	if task != nil && claim != nil {
		if terminal.GoalID != task.GoalID || terminal.TaskID != claim.TaskID ||
			terminal.AuthorityID != task.Authority.ID() || terminal.WorkerID != claim.WorkerID ||
			terminal.ProtocolID != claim.ProtocolID || terminal.Generation != claim.Generation {
			return fmt.Errorf("%w: terminal binding metadata does not match task/claim", ErrTerminalBindingMismatch)
		}
		if terminal.FinalizedAtHeight >= claim.LeaseUntilHeight {
			return fmt.Errorf("%w: finalized_at_height (%d) >= lease_until_height (%d)", ErrTerminalBindingMismatch, terminal.FinalizedAtHeight, claim.LeaseUntilHeight)
		}
		switch terminal.Outcome {
		case TaskAccepted:
			for _, reqSlot := range task.Outputs {
				if !slices.ContainsFunc(terminal.Manifest.Outputs, func(na NamedArtifact) bool { return na.Name == reqSlot }) {
					return fmt.Errorf("%w: manifest.outputs missing required task output slot %q", ErrTerminalBindingMismatch, reqSlot)
				}
				if !slices.ContainsFunc(terminal.Artifacts, func(a TaskArtifact) bool { return a.Slot == reqSlot }) {
					return fmt.Errorf("%w: artifacts missing required task output slot %q", ErrTerminalBindingMismatch, reqSlot)
				}
			}
		case TaskRejected:
			for _, reqSlot := range task.FailureOutputs {
				if !slices.ContainsFunc(terminal.Artifacts, func(a TaskArtifact) bool { return a.Slot == reqSlot }) {
					return fmt.Errorf("%w: rejected artifacts missing required failure output slot %q", ErrTerminalBindingMismatch, reqSlot)
				}
			}
		}
	}
	return nil
}

func projectVerifiedFactFromV3(
	evidenceID string,
	kind EvidenceKind,
	proofHash string,
	terminal TaskTerminalBindingV3,
	head string,
	resultHash string,
	derived derivedTranscriptFacts,
	attester string,
	height uint64,
) VerifiedEvidenceFact {
	fact := VerifiedEvidenceFact{
		EvidenceID:          evidenceID,
		Kind:                kind,
		Assurance:           EvidenceFactsVerified,
		ProofHash:           proofHash,
		GoalID:              terminal.GoalID,
		TaskID:              terminal.TaskID,
		AuthorityID:         terminal.AuthorityID,
		WorkerID:            terminal.WorkerID,
		ProtocolID:          terminal.ProtocolID,
		ProtocolHead:        head,
		Generation:          terminal.Generation,
		ResultHash:          resultHash,
		Outcome:             terminal.Outcome,
		ProtocolPhase:       terminal.ProtocolPhase,
		WorkOutcome:         terminal.WorkOutcome,
		ResolutionOutcome:   terminal.ResolutionOutcome,
		Disposition:         terminal.Disposition,
		HasWitnessDissent:   len(derived.dissentingWitnesses) > 0,
		DissentingWitnesses: slices.Clone(derived.dissentingWitnesses),
		ReviewingWitnesses:  slices.Clone(derived.reviewingWitnesses),
		Participants:        slices.Clone(derived.participants),
		Artifacts:           slices.Clone(terminal.Artifacts),
		SuccessorSpecs:      slices.Clone(terminal.SuccessorSpecDigests),
		AttestedBy:          attester,
		AttestedAtHeight:    height,
	}
	if terminal.ProtocolPhase == "incomplete" && len(derived.missingWitnesses) > 0 {
		fact.MissingWitnesses = slices.Clone(derived.missingWitnesses)
	}
	var candidateRefs []NamedArtifact
	switch terminal.Outcome {
	case TaskAccepted, TaskRejected:
		if terminal.Manifest != nil {
			candidateRefs = terminal.Manifest.Outputs
		}
	case TaskIncomplete:
		candidateRefs = terminal.IncompleteArtifacts
	}
	if len(candidateRefs) > 0 && len(fact.Artifacts) > 0 {
		for _, a := range candidateRefs {
			if slices.Contains(fact.Artifacts, TaskArtifact{Slot: a.Name, Digest: a.Ref.Digest}) {
				fact.ArtifactRefs = append(fact.ArtifactRefs, a)
			}
		}
		if len(fact.ArtifactRefs) > 0 {
			slices.SortFunc(fact.ArtifactRefs, func(a, b NamedArtifact) int {
				return strings.Compare(a.Name, b.Name)
			})
		}
	}
	return fact
}

// VerifyTaskHandoffV3 performs pure offline cryptographic verification of a
// native V3 TaskHandoffV3 against independently trusted pins and reconstructed
// SoD policy context. Returns the verified TaskResult and fully derived
// VerifiedEvidenceFact.
func VerifyTaskHandoffV3(h TaskHandoffV3, pins TaskHandoffV3Pins) (TaskResult, VerifiedEvidenceFact, error) {
	if err := ValidateWireHeaderV3(h.WireGeneration, h.WireSchema, h.WireKind, WireKindTaskHandoffV3); err != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}
	if !protocolHash(pins.ExpectedTaskID) || !protocolHash(pins.ExpectedResultHash) {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: invalid required task/result pins", ErrTaskHandoffV3)
	}
	if !validTaskSpecStrings(h.Task) || !protocolHash(h.Task.GoalID) || h.Task.validate(h.Task.GoalID) != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: invalid task spec", ErrTaskHandoffV3)
	}
	if h.Task.ID() != pins.ExpectedTaskID {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: task ID mismatch", ErrTaskHandoffV3)
	}
	if pins.ExpectedGoalID != "" && h.Task.GoalID != pins.ExpectedGoalID {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: goal ID mismatch", ErrTaskHandoffV3)
	}
	if pins.ExpectedAuthority != "" && h.Task.Authority.ID() != pins.ExpectedAuthority {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: authority mismatch", ErrTaskHandoffV3)
	}
	if err := VerifyTaskClaimV3(h.Task.Authority, h.Claim); err != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}
	if h.Claim.GoalID != h.Task.GoalID || h.Claim.TaskID != pins.ExpectedTaskID {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: claim task/goal mismatch", ErrTaskHandoffV3)
	}
	if pins.MinGeneration > 0 && h.Claim.Generation < pins.MinGeneration {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: generation %d < min %d", ErrTaskHandoffV3, h.Claim.Generation, pins.MinGeneration)
	}
	if err := matchPlannedDependencies(h.Task.PlannedDependencies, h.Claim.ResolvedDependencies); err != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: planned dependencies: %w", ErrTaskHandoffV3, err)
	}
	if h.Spec.ProtocolID != h.Claim.ProtocolID {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: spec protocol_id mismatch", ErrTaskHandoffV3)
	}
	if err := checkSubLeaseAttempt(ClaimRequest{
		GoalID:             h.Claim.GoalID,
		TaskID:             h.Claim.TaskID,
		WorkerID:           h.Claim.WorkerID,
		RequestID:          h.Claim.RequestID,
		ProtocolID:         h.Claim.ProtocolID,
		ExpectedGeneration: h.Claim.ExpectedGeneration,
		LeaseUntilHeight:   h.Claim.LeaseUntilHeight,
		ParentLease:        h.Claim.ParentLease,
		Envelope:           h.Claim.Envelope,
	}, h.Spec); err != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}
	if err := VerifyTaskTerminalBindingV3(h.Task.Authority, h.Terminal); err != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}

	requireSoD := h.Claim.RequireCausalSoD || h.Terminal.RequireCausalSoD || pins.SoDContext.RequireCausalSoD
	policyDigestPin := h.Terminal.SoDPolicyDigest
	if h.Claim.SoDPolicyDigest != "" {
		if policyDigestPin != "" && policyDigestPin != h.Claim.SoDPolicyDigest {
			return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, ErrSoDPolicyMismatchV3)
		}
		policyDigestPin = h.Claim.SoDPolicyDigest
	}

	derived, err := verifyAndDeriveTranscriptV3(h.Spec, h.Transcript, h.SoDProof, requireSoD, policyDigestPin, pins.SoDContext)
	if err != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}
	if derived.specDigest != h.Claim.SpecDigest {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: claim spec_digest mismatch", ErrTaskHandoffV3)
	}
	if pins.ExpectedSpecDigest != "" && derived.specDigest != pins.ExpectedSpecDigest {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: pinned spec_digest mismatch", ErrTaskHandoffV3)
	}
	if err := verifyTerminalAgainstTranscript(h.Terminal, derived, &h.Task, &h.Claim); err != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}

	head, err := h.Terminal.Digest()
	if err != nil {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrTaskHandoffV3, err)
	}
	expectedLease := TaskLease{
		GoalID:           h.Claim.GoalID,
		TaskID:           h.Claim.TaskID,
		ProtocolID:       h.Claim.ProtocolID,
		WorkerID:         h.Claim.WorkerID,
		RequestID:        h.Claim.RequestID,
		Generation:       h.Claim.Generation,
		LeaseUntilHeight: h.Claim.LeaseUntilHeight,
		ParentLease:      cloneParentLeaseRef(h.Claim.ParentLease),
		Envelope:         cloneAttenuatedEnvelope(h.Claim.Envelope),
	}
	derivedResult := TaskResult{
		Lease:     expectedLease,
		Head:      head,
		Outcome:   h.Terminal.Outcome,
		Artifacts: slices.Clone(h.Terminal.Artifacts),
	}
	if !TaskLeasesEqual(expectedLease, h.Result.Lease) || h.Result.Head != head || h.Result.Outcome != derivedResult.Outcome {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: result does not match terminal binding", ErrTaskHandoffV3)
	}
	if Hash(h.Result) != pins.ExpectedResultHash || Hash(derivedResult) != pins.ExpectedResultHash {
		return TaskResult{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: result hash pin mismatch", ErrTaskHandoffV3)
	}

	proofHash := Hash(struct {
		Domain  string        `json:"domain"`
		Handoff TaskHandoffV3 `json:"handoff"`
	}{TaskHandoffV3HashDomain, h})

	fact := projectVerifiedFactFromV3(
		"",
		EvidenceTaskHandoffV3,
		proofHash,
		h.Terminal,
		head,
		Hash(derivedResult),
		derived,
		"",
		0,
	)
	return derivedResult, fact, nil
}

// VerifyTaskHandoffsV3 verifies a batch of V3 handoffs in parallel with exact
// lowest-index error determinism.
func VerifyTaskHandoffsV3(handoffs []TaskHandoffV3, pins []TaskHandoffV3Pins, workers int) ([]TaskResult, error) {
	if len(handoffs) != len(pins) {
		return nil, ErrTaskHandoffV3
	}
	if len(handoffs) == 0 {
		return nil, nil
	}
	results := make([]TaskResult, len(handoffs))
	err := runParallelOrdered(len(handoffs), workers, func(i int) error {
		res, _, err := VerifyTaskHandoffV3(handoffs[i], pins[i])
		if err != nil {
			return err
		}
		results[i] = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

// VerifyProtocolV3EvidenceBundle performs pure offline verification of a
// standalone native V3 ProtocolV3EvidenceBundle against independently trusted
// pins and reconstructed SoD context, deriving all VerifiedEvidenceFact fields.
func VerifyProtocolV3EvidenceBundle(b ProtocolV3EvidenceBundle, pins ProtocolV3EvidencePins) (VerifiedEvidenceFact, error) {
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindProtocolV3Bundle); err != nil {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrProtocolV3Evidence, err)
	}
	if !validAccordID(pins.ExpectedProtocolID) || !protocolHash(pins.ExpectedAuthority) {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: invalid required protocol/authority pins", ErrProtocolV3Evidence)
	}
	if err := b.Authority.Validate(); err != nil || b.Authority.ID() != pins.ExpectedAuthority {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: authority public key mismatch", ErrProtocolV3Evidence)
	}
	if b.Spec.ProtocolID != pins.ExpectedProtocolID || b.Terminal.ProtocolID != pins.ExpectedProtocolID {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: protocol_id mismatch", ErrProtocolV3Evidence)
	}
	if err := VerifyTaskTerminalBindingV3(b.Authority, b.Terminal); err != nil {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrProtocolV3Evidence, err)
	}
	head, err := b.Terminal.Digest()
	if err != nil {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrProtocolV3Evidence, err)
	}
	if pins.ExpectedHead != "" && head != pins.ExpectedHead {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: terminal head pin mismatch", ErrProtocolV3Evidence)
	}
	requireSoD := b.Terminal.RequireCausalSoD || pins.SoDContext.RequireCausalSoD
	derived, err := verifyAndDeriveTranscriptV3(b.Spec, b.Transcript, b.SoDProof, requireSoD, b.Terminal.SoDPolicyDigest, pins.SoDContext)
	if err != nil {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrProtocolV3Evidence, err)
	}
	if pins.ExpectedSpecDigest != "" && derived.specDigest != pins.ExpectedSpecDigest {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: pinned spec_digest mismatch", ErrProtocolV3Evidence)
	}
	if err := verifyTerminalAgainstTranscript(b.Terminal, derived, nil, nil); err != nil {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrProtocolV3Evidence, err)
	}
	proofHash := Hash(struct {
		Domain string                   `json:"domain"`
		Bundle ProtocolV3EvidenceBundle `json:"bundle"`
	}{ProtocolV3EvidenceProofHashDomain, b})
	return projectVerifiedFactFromV3(
		"",
		EvidenceProtocolV3,
		proofHash,
		b.Terminal,
		head,
		"",
		derived,
		"",
		0,
	), nil
}
