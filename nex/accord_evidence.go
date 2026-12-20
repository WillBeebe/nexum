package nex

// EvidenceKind identifies the native V3 cryptographic proof format bound to an EvidenceSlot.
type EvidenceKind string

const (
	EvidenceTaskHandoffV3 EvidenceKind = "task_handoff_v3"    // Native V3 task handoff
	EvidenceProtocolV3    EvidenceKind = "protocol_v3_bundle" // Native V3 protocol transcript + terminal binding
)

// EvidenceAssurance records that a fact was cryptographically replayed inside the kernel.
type EvidenceAssurance string

const (
	EvidenceFactsVerified EvidenceAssurance = "verified"
)

// EvidenceSlot declares a trust-pinned upstream native V3 artifact source.
// Omitting ExpectedResultHash (on task_handoff_v3) or ExpectedHead (on protocol_v3_bundle)
// delegates finalized-generation selection to RequiredAttester, bounded by
// ExpectedAuthority, MinGeneration, and full native V3 cryptographic replay.
type EvidenceSlot struct {
	ID                    string       `json:"id"`
	Kind                  EvidenceKind `json:"kind"`
	GoalID                string       `json:"goal_id,omitempty"`
	TaskID                string       `json:"task_id,omitempty"`
	ExpectedAuthority     string       `json:"expected_authority,omitempty"`
	ExpectedResultHash    string       `json:"expected_result_hash,omitempty"`
	MinGeneration         uint64       `json:"min_generation,omitempty"`
	ProtocolID            string       `json:"protocol_id,omitempty"`
	ExpectedHead          string       `json:"expected_head,omitempty"`
	ExpectedSpecDigest    string       `json:"expected_spec_digest,omitempty"`
	RequireCausalSoD      bool         `json:"require_causal_sod,omitempty"`
	ExpectedSoDPolicyHash string       `json:"expected_sod_policy_hash,omitempty"`
	RequiredAttester      string       `json:"required_attester,omitempty"`
}

// VerifiedEvidenceFact is 100% kernel-derived by cryptographically replaying a
// pinned native V3 TaskHandoffV3 or ProtocolV3EvidenceBundle.
type VerifiedEvidenceFact struct {
	EvidenceID          string            `json:"evidence_id"`
	Kind                EvidenceKind      `json:"kind"`
	Assurance           EvidenceAssurance `json:"assurance"`
	ProofHash           string            `json:"proof_hash"`
	GoalID              string            `json:"goal_id,omitempty"`
	TaskID              string            `json:"task_id,omitempty"`
	AuthorityID         string            `json:"authority_id"`
	WorkerID            string            `json:"worker_id,omitempty"`
	ProtocolID          string            `json:"protocol_id"`
	ProtocolHead        string            `json:"protocol_head"`
	Generation          uint64            `json:"generation,omitempty"`
	ResultHash          string            `json:"result_hash,omitempty"`
	Outcome             TaskOutcome       `json:"outcome"`
	ProtocolPhase       string            `json:"protocol_phase"`
	WorkOutcome         WorkOutcome       `json:"work_outcome,omitempty"`
	ResolutionOutcome   string            `json:"resolution_outcome,omitempty"`
	Disposition         string            `json:"disposition,omitempty"`
	HasWitnessDissent   bool              `json:"has_witness_dissent"`
	DissentingWitnesses []string          `json:"dissenting_witnesses,omitempty"`
	ReviewingWitnesses  []string          `json:"reviewing_witnesses,omitempty"`
	MissingWitnesses    []string          `json:"missing_witnesses,omitempty"`
	Participants        []string          `json:"participants,omitempty"`
	Artifacts           []TaskArtifact    `json:"artifacts,omitempty"`
	ArtifactRefs        []NamedArtifact   `json:"artifact_refs,omitempty"`
	SuccessorSpecs      []string          `json:"successor_specs,omitempty"`
	AttestedBy          string            `json:"attested_by"`
	AttestedAtHeight    uint64            `json:"attested_at_height"`
}

// GuardOp enumerates kernel-evaluated predicates over verified upstream evidence.
type GuardOp string

const (
	GuardAttested           GuardOp = "attested"
	GuardNotAttested        GuardOp = "not_attested"
	GuardOutcomeIn          GuardOp = "outcome_in"
	GuardArtifactSlot       GuardOp = "artifact_slot"
	GuardNoWitnessDissent   GuardOp = "no_witness_dissent"
	GuardHasWitnessDissent  GuardOp = "has_witness_dissent"
	GuardWitnessReviewed    GuardOp = "witness_reviewed"
	GuardWitnessApproved    GuardOp = "witness_approved"
	GuardParticipantPresent GuardOp = "participant_present"
	GuardAuthorityMatch     GuardOp = "authority_match"
	GuardDispositionIn      GuardOp = "disposition_in"
	GuardMinGeneration      GuardOp = "min_generation"
)

// EvidencePredicate evaluates one verified property of a declared EvidenceSlot.
// Unused fields MUST be zero/empty. Missing evidence fails closed (false) on
// every operator except GuardNotAttested.
//
// For GuardDispositionIn, Dispositions permits only the four protocol
// dispositions: DispositionContinue, DispositionRetry, DispositionRenegotiate,
// and DispositionRefuse.
type EvidencePredicate struct {
	EvidenceID    string        `json:"evidence_id"`
	Op            GuardOp       `json:"op"`
	Outcomes      []TaskOutcome `json:"outcomes,omitempty"`
	Slot          string        `json:"slot,omitempty"`
	Digest        string        `json:"digest,omitempty"`
	ActorID       string        `json:"actor_id,omitempty"`
	Dispositions  []string      `json:"dispositions,omitempty"`
	MinGeneration uint64        `json:"min_generation,omitempty"`
}

// OptionGuard is satisfied iff every AllOf predicate holds AND (when AnyOf is
// non-empty) at least one AnyOf predicate holds.
type OptionGuard struct {
	AllOf []EvidencePredicate `json:"all_of,omitempty"`
	AnyOf []EvidencePredicate `json:"any_of,omitempty"`
}

// PredicateFailure records one deterministic guard predicate failure.
type PredicateFailure struct {
	Clause     string  `json:"clause"`
	Index      int     `json:"index"`
	EvidenceID string  `json:"evidence_id"`
	Op         GuardOp `json:"op"`
	Reason     string  `json:"reason"`
}

// OptionGuardStatus summarizes guard evaluation for one candidate option.
type OptionGuardStatus struct {
	OptionID             string             `json:"option_id"`
	Passed               bool               `json:"passed"`
	SatisfiedEvidenceIDs []string           `json:"satisfied_evidence_ids,omitempty"`
	FailedPredicates     []PredicateFailure `json:"failed_predicates,omitempty"`
}

func validateEvidenceSlot(slot EvidenceSlot, attesterActors map[string]bool) error {
	if !validAccordID(slot.ID) {
		return ErrAccordSpec
	}
	if slot.RequiredAttester != "" && !attesterActors[slot.RequiredAttester] {
		return ErrAccordSpec
	}
	switch slot.Kind {
	case EvidenceTaskHandoffV3:
		if !protocolHash(slot.GoalID) || !protocolHash(slot.TaskID) || !protocolHash(slot.ExpectedAuthority) {
			return ErrAccordSpec
		}
		if slot.ProtocolID != "" || slot.ExpectedHead != "" {
			return ErrAccordSpec
		}
		if slot.ExpectedSpecDigest != "" && !protocolHash(slot.ExpectedSpecDigest) {
			return ErrAccordSpec
		}
		if slot.ExpectedSoDPolicyHash != "" && !protocolHash(slot.ExpectedSoDPolicyHash) {
			return ErrAccordSpec
		}
		if slot.ExpectedResultHash != "" {
			if !protocolHash(slot.ExpectedResultHash) {
				return ErrAccordSpec
			}
		} else if slot.RequiredAttester == "" {
			return ErrAccordSpec
		}
		return nil

	case EvidenceProtocolV3:
		if !validAccordID(slot.ProtocolID) || !protocolHash(slot.ExpectedAuthority) {
			return ErrAccordSpec
		}
		if slot.GoalID != "" || slot.TaskID != "" || slot.ExpectedResultHash != "" || slot.MinGeneration != 0 {
			return ErrAccordSpec
		}
		if slot.ExpectedSpecDigest != "" && !protocolHash(slot.ExpectedSpecDigest) {
			return ErrAccordSpec
		}
		if slot.ExpectedSoDPolicyHash != "" && !protocolHash(slot.ExpectedSoDPolicyHash) {
			return ErrAccordSpec
		}
		if slot.ExpectedHead != "" {
			if !protocolHash(slot.ExpectedHead) {
				return ErrAccordSpec
			}
		} else if slot.RequiredAttester == "" {
			return ErrAccordSpec
		}
		return nil

	default:
		return ErrAccordSpec
	}
}

func validTaskOutcomes(outcomes []TaskOutcome) bool {
	if len(outcomes) == 0 || len(outcomes) > 3 {
		return false
	}
	seen := make(map[TaskOutcome]bool, len(outcomes))
	for _, o := range outcomes {
		switch o {
		case TaskAccepted, TaskRejected, TaskIncomplete:
		default:
			return false
		}
		if seen[o] {
			return false
		}
		seen[o] = true
	}
	return true
}

func validProtocolDispositions(dispositions []string) bool {
	if len(dispositions) == 0 || len(dispositions) > 4 {
		return false
	}
	seen := make(map[string]bool, len(dispositions))
	for _, d := range dispositions {
		if !allowedProtocolDisposition(d) || seen[d] {
			return false
		}
		seen[d] = true
	}
	return true
}

func validateEvidencePredicate(p EvidencePredicate, evidenceByID map[string]EvidenceSlot) error {
	if !validAccordID(p.EvidenceID) {
		return ErrAccordSpec
	}
	slot, ok := evidenceByID[p.EvidenceID]
	if !ok {
		return ErrAccordSpec
	}
	switch p.Op {
	case GuardAttested, GuardNotAttested, GuardNoWitnessDissent, GuardHasWitnessDissent:
		if len(p.Outcomes) != 0 || p.Slot != "" || p.Digest != "" || p.ActorID != "" || len(p.Dispositions) != 0 || p.MinGeneration != 0 {
			return ErrAccordSpec
		}
		return nil

	case GuardOutcomeIn:
		if !validTaskOutcomes(p.Outcomes) || p.Slot != "" || p.Digest != "" || p.ActorID != "" || len(p.Dispositions) != 0 || p.MinGeneration != 0 {
			return ErrAccordSpec
		}
		return nil

	case GuardArtifactSlot:
		if !validTaskOutcomes(p.Outcomes) || !validAccordSlotName(p.Slot) || p.ActorID != "" || len(p.Dispositions) != 0 || p.MinGeneration != 0 {
			return ErrAccordSpec
		}
		if p.Digest != "" && !protocolHash(p.Digest) {
			return ErrAccordSpec
		}
		return nil

	case GuardWitnessReviewed, GuardWitnessApproved, GuardParticipantPresent, GuardAuthorityMatch:
		if !protocolHash(p.ActorID) || len(p.Outcomes) != 0 || p.Slot != "" || p.Digest != "" || len(p.Dispositions) != 0 || p.MinGeneration != 0 {
			return ErrAccordSpec
		}
		return nil

	case GuardDispositionIn:
		if !validProtocolDispositions(p.Dispositions) || len(p.Outcomes) != 0 || p.Slot != "" || p.Digest != "" || p.ActorID != "" || p.MinGeneration != 0 {
			return ErrAccordSpec
		}
		return nil

	case GuardMinGeneration:
		if slot.Kind != EvidenceTaskHandoffV3 || p.MinGeneration < 1 ||
			len(p.Outcomes) != 0 || p.Slot != "" || p.Digest != "" || p.ActorID != "" || len(p.Dispositions) != 0 {
			return ErrAccordSpec
		}
		return nil

	default:
		return ErrAccordSpec
	}
}

func validateOptionGuard(g OptionGuard, evidenceByID map[string]EvidenceSlot) error {
	if len(g.AllOf) > maxAccordPredicates || len(g.AnyOf) > maxAccordPredicates {
		return ErrAccordSpec
	}
	for _, p := range g.AllOf {
		if err := validateEvidencePredicate(p, evidenceByID); err != nil {
			return err
		}
	}
	for _, p := range g.AnyOf {
		if err := validateEvidencePredicate(p, evidenceByID); err != nil {
			return err
		}
	}
	return nil
}
