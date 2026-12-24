package nex

import (
	"errors"
	"slices"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
)

const (
	AccordBindingHashDomain = "accord-binding/v1"

	maxAccordParticipants = 256
	maxAccordDomainRoles  = 16
	maxAccordEvidence     = 16
	maxAccordOptions      = 32
	maxAccordPredicates   = 32
	maxAccordVetoEvidence = 16
	maxAccordTotalWeight  = uint64(1) << 50
)

var (
	ErrAccordSpec         = errors.New("nex: invalid accord specification")
	ErrAccordAuthority    = errors.New("nex: accord permission outside declared role, scope, or expiry")
	ErrAccordPhase        = errors.New("nex: illegal accord transition or height window")
	ErrAccordEvidence     = errors.New("nex: invalid, unpinned, or mismatched accord evidence")
	ErrAccordStale        = errors.New("nex: stale or foreign accord command")
	ErrAccordEquivocation = errors.New("nex: conflicting or duplicate accord ballot")
	ErrAccordBinding      = errors.New("nex: downstream artifact does not match decided accord binding")
)

// AccordPhase is the lifecycle state of an Accord.
type AccordPhase string

const (
	AccordPhaseOpen       AccordPhase = "open"
	AccordPhaseDecided    AccordPhase = "decided"
	AccordPhaseDeadlocked AccordPhase = "deadlocked"
	AccordPhaseExpired    AccordPhase = "expired"
)

// BindingKind identifies what concrete downstream artifact an option authorizes.
type BindingKind string

const (
	BindingProtocolSpecV3 BindingKind = "protocol_spec_v3" // Native V3 ProtocolSpecV3 binding
	BindingTaskSpec       BindingKind = "task_spec"
	BindingDisposition    BindingKind = "disposition"
)

// OptionBinding commits an option to an enforceable downstream ProtocolSpecV3,
// TaskSpec, or policy disposition.
//
// When Kind is BindingDisposition, Disposition accepts all six named
// disposition constants: DispositionContinue, DispositionRetry,
// DispositionRenegotiate, DispositionRefuse, DispositionHold, and
// DispositionRemediate (unlike terminal protocol dispositions and
// GuardDispositionIn, which accept only the first four protocol dispositions).
type OptionBinding struct {
	Kind           BindingKind     `json:"kind"`
	ProtocolSpecV3 *ProtocolSpecV3 `json:"protocol_spec_v3,omitempty"` // Native V3
	TaskSpec       *TaskSpec       `json:"task_spec,omitempty"`
	Disposition    string          `json:"disposition,omitempty"`
	ActionHash     string          `json:"action_hash,omitempty"`
	ParametersHash string          `json:"parameters_hash,omitempty"`
}

// Commitment returns the canonical downstream commitment for a valid binding,
// or "" if the binding is invalid or zero.
func (b OptionBinding) Commitment() string {
	if !validOptionBindingStrings(b) || b.validate() != nil {
		return ""
	}
	switch b.Kind {
	case BindingProtocolSpecV3:
		d, err := b.ProtocolSpecV3.Digest()
		if err != nil {
			return ""
		}
		return d
	case BindingTaskSpec:
		return b.TaskSpec.ID()
	case BindingDisposition:
		return Hash(struct {
			Domain  string        `json:"domain"`
			Binding OptionBinding `json:"binding"`
		}{AccordBindingHashDomain, b})
	default:
		return ""
	}
}

// AccordOption defines one competing candidate decision with verified evidence
// guards, optional extra mandatory roles, and a concrete downstream binding.
type AccordOption struct {
	ID                  string            `json:"id"`
	Title               string            `json:"title"`
	Priority            uint32            `json:"priority,omitempty"`
	Guard               OptionGuard       `json:"guard,omitempty"`
	ExtraMandatoryRoles []RoleRequirement `json:"extra_mandatory_roles,omitempty"`
	Binding             OptionBinding     `json:"binding"`
}

// AttestPayload supplies a pinned upstream native V3 TaskHandoffV3 or
// ProtocolV3EvidenceBundle proof.
type AttestPayload struct {
	EvidenceID string                    `json:"evidence_id"`
	HandoffV3  *TaskHandoffV3            `json:"handoff_v3,omitempty"`
	ProtocolV3 *ProtocolV3EvidenceBundle `json:"protocol_v3,omitempty"`
}

// RecordedVote preserves one participant's verified ballot and rationale digest
// on a PublicAccordV3Outcome.
type RecordedVote struct {
	Actor         string         `json:"actor"`
	GrantID       string         `json:"grant_id"`
	OptionID      string         `json:"option_id"`
	Position      BallotPosition `json:"position"`
	Weight        uint64         `json:"weight"`
	DomainRoles   []string       `json:"domain_roles,omitempty"`
	RationaleHash string         `json:"rationale_hash"`
	Height        uint64         `json:"height"`
	ReceiptHash   string         `json:"receipt_hash"`
}

// RecordedVeto preserves one participant's verified veto, reason digest, and
// cited evidence on a PublicAccordV3Outcome.
type RecordedVeto struct {
	Actor       string   `json:"actor"`
	GrantID     string   `json:"grant_id"`
	OptionID    string   `json:"option_id"`
	DomainRoles []string `json:"domain_roles,omitempty"`
	ReasonHash  string   `json:"reason_hash"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
	Height      uint64   `json:"height"`
	ReceiptHash string   `json:"receipt_hash"`
}

func slicesIntersect(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	if len(a) <= 64 && len(b) <= 64 {
		if ok, err := nexw5.TrySlicesIntersect(a, b); err == nil {
			return ok
		}
	}
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func sortVerifiedEvidenceFacts(facts []VerifiedEvidenceFact) {
	slices.SortFunc(facts, func(a, b VerifiedEvidenceFact) int {
		return strings.Compare(a.EvidenceID, b.EvidenceID)
	})
}
