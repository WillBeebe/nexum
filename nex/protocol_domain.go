package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex/internal/govcore"
	"github.com/WillBeebe/nexum/v3/nex/internal/nexpolicy"
)

// Disposition values identify allowed post-protocol return dispositions and
// Accord OptionBinding policy dispositions.
//
// Protocol terminal bindings and Accord GuardDispositionIn predicates permit
// only the four protocol dispositions: DispositionContinue, DispositionRetry,
// DispositionRenegotiate, and DispositionRefuse.
//
// Accord policy bindings (OptionBinding.Disposition and
// AuthorizeDispositionFromV3Accord) permit all six dispositions, adding
// DispositionHold and DispositionRemediate.
const (
	DispositionContinue    = "continue"
	DispositionRetry       = "retry"
	DispositionRenegotiate = "renegotiate"
	DispositionRefuse      = "refuse"
	DispositionHold        = "hold"
	DispositionRemediate   = "remediate"

	maxReturnSuccessorSpecs = 16
)

// WorkOutcome records the worker-reported execution outcome in a terminal V3 binding.
type WorkOutcome string

const (
	WorkCompleted    WorkOutcome = "completed"
	WorkAttempted    WorkOutcome = "attempted"
	WorkRejected     WorkOutcome = "rejected"
	WorkFailedSafely WorkOutcome = "failed_safely"
	WorkViolated     WorkOutcome = "violation_reported"
	WorkSpecDefect   WorkOutcome = "specification_defect_reported"
	WorkUnreported   WorkOutcome = "unreported_at_deadline"
)

// ValidWorkOutcome reports whether w is one of the canonical non-empty WorkOutcome values.
func ValidWorkOutcome(w WorkOutcome) bool {
	var pw nexpolicy.WorkOutcomeV3
	switch w {
	case WorkCompleted:
		pw = nexpolicy.WorkOutcomeV3Completed
	case WorkAttempted:
		pw = nexpolicy.WorkOutcomeV3Attempted
	case WorkRejected:
		pw = nexpolicy.WorkOutcomeV3WorkRejected
	case WorkFailedSafely:
		pw = nexpolicy.WorkOutcomeV3FailedSafely
	case WorkViolated:
		pw = nexpolicy.WorkOutcomeV3ViolationReported
	case WorkSpecDefect:
		pw = nexpolicy.WorkOutcomeV3SpecDefectReported
	case WorkUnreported:
		pw = nexpolicy.WorkOutcomeV3UnreportedAtDeadline
	default:
		return false
	}
	ok, err := nexpolicy.ValidWorkOutcome(pw)
	return err == nil && ok
}

// ValidateWorkOutcome verifies that w is a valid non-empty canonical WorkOutcome,
// rejecting malformed or concatenated strings before signing or submission.
func ValidateWorkOutcome(w WorkOutcome) error {
	if ValidWorkOutcome(w) {
		return nil
	}
	return newValidationError(
		ErrProtocolEvidence,
		"work_outcome",
		fmt.Sprintf("invalid work_outcome %q", w),
		"use completed, attempted, rejected, failed_safely, violation_reported, specification_defect_reported, or unreported_at_deadline",
	)
}

// Validate checks that w is a valid non-empty canonical WorkOutcome.
func (w WorkOutcome) Validate() error {
	return ValidateWorkOutcome(w)
}

// ValidateTerminalOutcome verifies that outcome is a canonical TaskOutcome,
// that any non-empty workOutcome is a canonical WorkOutcome, and that an
// accepted terminal outcome requires WorkCompleted. Omitting workOutcome ("")
// remains valid for legacy TaskRejected and TaskIncomplete terminal bindings.
func ValidateTerminalOutcome(outcome TaskOutcome, workOutcome WorkOutcome) error {
	if err := ValidateTaskOutcome(outcome); err != nil {
		return err
	}
	if workOutcome != "" {
		if err := ValidateWorkOutcome(workOutcome); err != nil {
			return err
		}
	}
	var po nexpolicy.TaskOutcomeV3
	switch outcome {
	case TaskAccepted:
		po = nexpolicy.TaskOutcomeV3Accepted
	case TaskRejected:
		po = nexpolicy.TaskOutcomeV3Rejected
	case TaskIncomplete:
		po = nexpolicy.TaskOutcomeV3Incomplete
	default:
		po = nexpolicy.TaskOutcomeV3OtherOutcome
	}
	var pw nexpolicy.WorkOutcomeV3
	switch workOutcome {
	case "":
		pw = nexpolicy.WorkOutcomeV3EmptyWorkOutcome
	case WorkCompleted:
		pw = nexpolicy.WorkOutcomeV3Completed
	case WorkAttempted:
		pw = nexpolicy.WorkOutcomeV3Attempted
	case WorkRejected:
		pw = nexpolicy.WorkOutcomeV3WorkRejected
	case WorkFailedSafely:
		pw = nexpolicy.WorkOutcomeV3FailedSafely
	case WorkViolated:
		pw = nexpolicy.WorkOutcomeV3ViolationReported
	case WorkSpecDefect:
		pw = nexpolicy.WorkOutcomeV3SpecDefectReported
	case WorkUnreported:
		pw = nexpolicy.WorkOutcomeV3UnreportedAtDeadline
	default:
		pw = nexpolicy.WorkOutcomeV3OtherWorkOutcome
	}
	if ok, err := nexpolicy.ValidTerminalOutcome(po, pw); err != nil || !ok {
		return newValidationError(
			ErrTerminalBindingMismatch,
			"work_outcome",
			fmt.Sprintf("accepted outcome requires work_outcome %q, got %q", WorkCompleted, workOutcome),
			"set work_outcome to completed for accepted terminal bindings",
		)
	}
	return nil
}

func acceptedReportWorkOutcomeOK(w WorkOutcome) bool {
	return w == "" || w == WorkCompleted
}

// ExecutionAttestation optionally binds non-authoritative runtime provenance
// (provider family, model ID, cost tier, escalation rung, or metadata hash)
// so offline verification can audit cross-family diversity and escalation history.
type ExecutionAttestation struct {
	ProviderFamily string `json:"provider_family,omitempty"`
	ModelID        string `json:"model_id,omitempty"`
	CostTier       string `json:"cost_tier,omitempty"`
	EscalationRung uint32 `json:"escalation_rung,omitempty"`
	MetadataHash   string `json:"metadata_hash,omitempty"`
}

func validAttestationField(s string) bool {
	if len(s) > 128 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validateExecutionAttestation(att *ExecutionAttestation) error {
	if att == nil {
		return nil
	}
	if !validAttestationField(att.ProviderFamily) {
		return fmt.Errorf("%w: ExecutionAttestation.ProviderFamily must be <= 128 printable valid UTF-8 bytes", ErrProtocolEvidence)
	}
	if !validAttestationField(att.ModelID) {
		return fmt.Errorf("%w: ExecutionAttestation.ModelID must be <= 128 printable valid UTF-8 bytes", ErrProtocolEvidence)
	}
	if !validAttestationField(att.CostTier) {
		return fmt.Errorf("%w: ExecutionAttestation.CostTier must be <= 128 printable valid UTF-8 bytes", ErrProtocolEvidence)
	}
	if !validAttestationField(att.MetadataHash) {
		return fmt.Errorf("%w: ExecutionAttestation.MetadataHash must be <= 128 printable valid UTF-8 bytes", ErrProtocolEvidence)
	}
	if att.MetadataHash != "" && !protocolHash(att.MetadataHash) {
		return fmt.Errorf("%w: ExecutionAttestation.MetadataHash must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence)
	}
	return nil
}

func cloneExecutionAttestationPtr(att *ExecutionAttestation) *ExecutionAttestation {
	if att == nil {
		return nil
	}
	cp := *att
	return &cp
}

// ArtifactRef commits to a byte sequence using a lowercase hex SHA-256 digest.
// Artifact access and storage belong to the application.
type ArtifactRef struct {
	Digest    string
	Size      uint64
	MediaType string
}

func validateArtifactRefReason(a ArtifactRef) string {
	if !protocolHash(a.Digest) {
		return "ArtifactRef.Digest must be a 64-char lowercase hex SHA-256"
	}
	if a.Size >= math.MaxInt64 {
		return fmt.Sprintf("ArtifactRef.Size (%d) exceeds maximum", a.Size)
	}
	if len(a.MediaType) > 255 || !utf8.ValidString(a.MediaType) {
		return "ArtifactRef.MediaType must be <= 255 valid UTF-8 bytes"
	}
	mediaType, _, err := mime.ParseMediaType(a.MediaType)
	if err != nil || !strings.Contains(mediaType, "/") {
		return fmt.Sprintf("ArtifactRef.MediaType %s is not a valid MIME type", shortQuote(a.MediaType))
	}
	return ""
}

// Validate checks structural invariants on a.
func (a ArtifactRef) Validate() error {
	if reason := validateArtifactRefReason(a); reason != "" {
		return fmt.Errorf("%w: %s", ErrProtocolEvidence, reason)
	}
	return nil
}

// Verify checks the size and digest of bytes from an artifact source. Any later
// use must read the same verified bytes or independently verify them again.
func (a ArtifactRef) Verify(r io.Reader) error {
	if err := a.Validate(); err != nil {
		return err
	}
	h := sha256.New()
	size, err := io.Copy(h, io.LimitReader(r, int64(a.Size)+1))
	if err != nil {
		return err
	}
	if uint64(size) != a.Size {
		if uint64(size) > a.Size {
			return fmt.Errorf("%w: ArtifactRef content exceeds declared Size (%d bytes)", ErrProtocolEvidence, a.Size)
		}
		return fmt.Errorf("%w: ArtifactRef size mismatch (got %d bytes, want %d)", ErrProtocolEvidence, size, a.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.Digest {
		return fmt.Errorf("%w: ArtifactRef digest mismatch (got %s, want %s)", ErrProtocolEvidence, got, a.Digest)
	}
	return nil
}

// NamedArtifact pairs an artifact slot name with its content-addressed ArtifactRef.
type NamedArtifact struct {
	Name string
	Ref  ArtifactRef
}

// EvidenceManifest names the artifacts and commitments examined during review.
// MethodHash and Claims refer to application-defined content.
type EvidenceManifest struct {
	Inputs, Outputs []NamedArtifact
	MethodHash      string
	Claims          []string
}

// Validate checks structural invariants on m.
func (m EvidenceManifest) Validate() error {
	if !protocolHash(m.MethodHash) {
		return fmt.Errorf("%w: EvidenceManifest.MethodHash must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence)
	}
	if !uniqueStrings(m.Claims, 64, protocolHash) {
		return fmt.Errorf("%w: EvidenceManifest.Claims must contain at most 64 unique SHA-256 hashes", ErrProtocolEvidence)
	}
	if err := validateNamedArtifacts("EvidenceManifest.Inputs", m.Inputs); err != nil {
		return err
	}
	if err := validateNamedArtifacts("EvidenceManifest.Outputs", m.Outputs); err != nil {
		return err
	}
	return nil
}

func validateNamedArtifacts(field string, artifacts []NamedArtifact) error {
	if len(artifacts) > 64 {
		return fmt.Errorf("%w: %s count (%d) exceeds maximum 64", ErrProtocolEvidence, field, len(artifacts))
	}
	names := map[string]bool{}
	for i, a := range artifacts {
		if len(a.Name) == 0 || len(a.Name) > 128 || !utf8.ValidString(a.Name) {
			return fmt.Errorf("%w: %s[%d].Name must be 1..128 valid UTF-8 bytes", ErrProtocolEvidence, field, i)
		}
		if names[a.Name] {
			return fmt.Errorf("%w: duplicate artifact name %q in %s", ErrProtocolEvidence, a.Name, field)
		}
		if reason := validateArtifactRefReason(a.Ref); reason != "" {
			return fmt.Errorf("%w: %s[%q]: %s", ErrProtocolEvidence, field, a.Name, reason)
		}
		names[a.Name] = true
	}
	return nil
}

var (
	ErrProtocolSpec      = errors.New("nex: invalid agreement specification")
	ErrProtocolAuthority = errors.New("nex: permission outside declared role, scope or expiry")
	ErrProtocolPhase     = errors.New("nex: illegal agreement transition")
	ErrProtocolEvidence  = errors.New("nex: required evidence or return obligation missing")
	ErrProtocolStale     = errors.New("nex: stale or foreign agreement command")
)

func protocolHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func small(s string) bool { return len(s) > 0 && len(s) <= 4096 && utf8.ValidString(s) }

func shortQuote(s string) string {
	if len(s) <= 64 {
		return fmt.Sprintf("%q", s)
	}
	return fmt.Sprintf("(len=%d)", len(s))
}

func uniqueStrings(ss []string, max int, valid func(string) bool) bool {
	if len(ss) > max {
		return false
	}
	seen := map[string]bool{}
	for _, s := range ss {
		if !valid(s) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

func allowedProtocolDisposition(d string) bool {
	return len(d) <= 128 && govcore.AllowedProtocolDisposition(d)
}
