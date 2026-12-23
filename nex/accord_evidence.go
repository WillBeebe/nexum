package nex

import (
	"slices"

	"github.com/WillBeebe/nexum/v3/nex/internal/govcore"
)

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

func toGovEvidenceSlot(slot EvidenceSlot) govcore.GovEvidenceSlot {
	return govcore.GovEvidenceSlot{
		Id:                    slot.ID,
		Kind:                  string(slot.Kind),
		GoalId:                slot.GoalID,
		TaskId:                slot.TaskID,
		ExpectedAuthority:     slot.ExpectedAuthority,
		ExpectedResultHash:    slot.ExpectedResultHash,
		MinGeneration:         slot.MinGeneration,
		ProtocolId:            slot.ProtocolID,
		ExpectedHead:          slot.ExpectedHead,
		ExpectedSpecDigest:    slot.ExpectedSpecDigest,
		RequireCausalSod:      slot.RequireCausalSoD,
		ExpectedSodPolicyHash: slot.ExpectedSoDPolicyHash,
		RequiredAttester:      slot.RequiredAttester,
	}
}

func toF5SetStrings(m map[string]bool) govcore.F5Set[string] {
	items := make([]string, 0, len(m))
	for k, ok := range m {
		if ok {
			items = append(items, k)
		}
	}
	slices.Sort(items)
	return govcore.F5Set[string]{Items: items}
}

func toF5EvidenceSlotMap(m map[string]EvidenceSlot) govcore.F5Map[string, govcore.GovEvidenceSlot] {
	entries := make([]govcore.F5MapEntry[string, govcore.GovEvidenceSlot], 0, len(m))
	for k, v := range m {
		entries = append(entries, govcore.F5MapEntry[string, govcore.GovEvidenceSlot]{
			Key: k,
			Val: toGovEvidenceSlot(v),
		})
	}
	slices.SortFunc(entries, func(a, b govcore.F5MapEntry[string, govcore.GovEvidenceSlot]) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	return govcore.F5Map[string, govcore.GovEvidenceSlot]{Entries: entries}
}

func toGovPredicate(p EvidencePredicate) govcore.GovPredicate {
	outcomes := make([]string, len(p.Outcomes))
	for i, o := range p.Outcomes {
		outcomes[i] = string(o)
	}
	return govcore.GovPredicate{
		EvidenceId:    p.EvidenceID,
		Op:            string(p.Op),
		Outcomes:      outcomes,
		Slot:          p.Slot,
		Digest:        p.Digest,
		ActorId:       p.ActorID,
		Dispositions:  slices.Clone(p.Dispositions),
		MinGeneration: p.MinGeneration,
	}
}

func validateEvidenceSlot(slot EvidenceSlot, attesterActors map[string]bool) error {
	if len(attesterActors) > 256 || len(slot.ID) > 128 || len(slot.Kind) > 64 ||
		len(slot.GoalID) > 64 || len(slot.TaskID) > 64 || len(slot.ExpectedAuthority) > 64 ||
		len(slot.ExpectedResultHash) > 64 || len(slot.ProtocolID) > 128 ||
		len(slot.ExpectedHead) > 64 || len(slot.ExpectedSpecDigest) > 64 ||
		len(slot.ExpectedSoDPolicyHash) > 64 || len(slot.RequiredAttester) > 128 {
		return ErrAccordSpec
	}
	for a := range attesterActors {
		if len(a) > 128 {
			return ErrAccordSpec
		}
	}
	if !govcore.ValidateEvidenceSlot(toGovEvidenceSlot(slot), toF5SetStrings(attesterActors)) {
		return ErrAccordSpec
	}
	return nil
}

func validTaskOutcomes(outcomes []TaskOutcome) bool {
	if len(outcomes) == 0 || len(outcomes) > 3 {
		return false
	}
	strs := make([]string, len(outcomes))
	for i, o := range outcomes {
		if len(o) > 64 {
			return false
		}
		strs[i] = string(o)
	}
	return govcore.ValidTaskOutcomes(strs)
}

func validProtocolDispositions(dispositions []string) bool {
	if len(dispositions) == 0 || len(dispositions) > 4 {
		return false
	}
	for _, d := range dispositions {
		if len(d) > 64 {
			return false
		}
	}
	return govcore.ValidProtocolDispositions(dispositions)
}

func validateEvidencePredicate(p EvidencePredicate, evidenceByID map[string]EvidenceSlot) error {
	if len(evidenceByID) > 32 || len(p.EvidenceID) > 128 || len(p.Op) > 64 ||
		len(p.Outcomes) > 16 || len(p.Slot) > 128 || len(p.Digest) > 64 ||
		len(p.ActorID) > 64 || len(p.Dispositions) > 16 {
		return ErrAccordSpec
	}
	for _, o := range p.Outcomes {
		if len(o) > 64 {
			return ErrAccordSpec
		}
	}
	for _, d := range p.Dispositions {
		if len(d) > 64 {
			return ErrAccordSpec
		}
	}
	if !govcore.ValidateEvidencePredicate(toGovPredicate(p), toF5EvidenceSlotMap(evidenceByID)) {
		return ErrAccordSpec
	}
	return nil
}

func validateOptionGuard(g OptionGuard, evidenceByID map[string]EvidenceSlot) error {
	if len(g.AllOf) > maxAccordPredicates || len(g.AnyOf) > maxAccordPredicates || len(evidenceByID) > 32 {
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
