package nex

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"unicode/utf8"
)

// Protocol is an agreement/delegation language with no amount or token field.
// It uses existing Nexum identities and signed, hash-linked commands. The local
// host supplies authoritative heights; it is not a distributed consensus engine.
// Evidence fields commit private artifacts; a hash does not verify their truth.
const ProtocolVersion = 1

// ProtocolVersionV2 adds reviewed artifacts and explicit incomplete returns.
const ProtocolVersionV2 = 2

type ProtocolPermission string

const (
	PermitCommit ProtocolPermission = "commit"
	PermitWork   ProtocolPermission = "work"
	PermitReview ProtocolPermission = "review"
	PermitDecide ProtocolPermission = "decide"
	PermitReturn ProtocolPermission = "return"
)

type RoleGrant struct {
	ID, Actor, Label, Scope        string
	Permissions                    []ProtocolPermission
	ExpiresAtHeight                uint64
	LimitsHash, EvidenceObligation string
}
type ResourceLimit struct {
	Resource string
	Maximum  uint64
}
type ResourceUse struct {
	Resource string
	Used     uint64
	Unknown  bool // Unknown usage is evidence of uncertainty, never a fresh allowance.
}

// Disposition values identify allowed post-protocol return dispositions and
// Accord OptionBinding policy dispositions.
//
// Protocol return requirements (ReturnRequirements.AllowedDisposition,
// ReturnManifest.Disposition, and Accord GuardDispositionIn predicates) permit
// only the four protocol dispositions: DispositionContinue, DispositionRetry,
// DispositionRenegotiate, and DispositionRefuse.
//
// Accord policy bindings (OptionBinding.Disposition and
// AuthorizeDispositionFromAccord) permit all six dispositions, adding
// DispositionHold and DispositionRemediate.
const (
	DispositionContinue    = "continue"
	DispositionRetry       = "retry"
	DispositionRenegotiate = "renegotiate"
	DispositionRefuse      = "refuse"
	DispositionHold        = "hold"
	DispositionRemediate   = "remediate"
)

// ReturnRequirements declares required artifact slots and allowed dispositions
// for closing out a Protocol agreement.
//
// In ProtocolVersionV2, a WorkCompleted report must declare every slot in
// SuccessArtifacts in WorkReport.Manifest.Outputs prior to review. When
// Resolution.Outcome is "accept", ReturnManifest.Artifacts must supply every
// SuccessArtifacts slot and every returned artifact must match a reviewed
// (Name, Digest) entry in WorkReport.Manifest.Outputs. When Resolution.Outcome
// is "reject" or "breach" (including when a WorkCompleted report is rejected),
// ReturnManifest.Artifacts must instead supply every FailureArtifacts slot and
// is not restricted to WorkReport.Manifest.Outputs; CoordinationStore.Finalize
// projects TaskRejected handoffs strictly to TaskSpec.FailureOutputs.
//
// AllowedDisposition permits only the four protocol dispositions:
// DispositionContinue, DispositionRetry, DispositionRenegotiate, and
// DispositionRefuse. Accord-only dispositions (DispositionHold and
// DispositionRemediate) are rejected in ProtocolSpec validation.
type ReturnRequirements struct {
	SuccessArtifacts, FailureArtifacts []string
	AllowedDisposition                 []string // DispositionContinue | DispositionRetry | DispositionRenegotiate | DispositionRefuse
	AllowSuccessors                    bool
}
type ProtocolSpec struct {
	Version                                              int
	Nonce, Purpose, IntendedOutcome                      string
	Scope                                                string
	SpecificationHash, AcceptanceHash, FailurePolicyHash string
	Initiator                                            string
	Participants                                         []Public
	Roles                                                []RoleGrant
	Resources                                            []ResourceLimit
	WorkByHeight, ReturnByHeight                         uint64
	RequiredWitnesses                                    []string
	DissentPolicy                                        string // record | block | block_fast
	Return                                               ReturnRequirements
	MaxEvents                                            uint32
	// TaskID and Generation optionally bind a v2 protocol to a task lease.
	TaskID     string `json:",omitempty"`
	Generation uint64 `json:",omitempty"`
}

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

// ExecutionAttestation optionally binds non-authoritative runtime provenance
// (provider family, model ID, cost tier, escalation rung, or metadata hash)
// into a signed WorkReport or WitnessReview so offline TaskHandoff verification
// can audit cross-family diversity and model escalation history.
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

type BreachClaim struct{ Actor, EvidenceHash string }
type WorkReport struct {
	Outcome           WorkOutcome
	Stage, ReasonHash string
	Evidence          []string
	Resources         []ResourceUse
	BreachClaims      []BreachClaim
	Manifest          *EvidenceManifest     `json:",omitempty"`
	Attestation       *ExecutionAttestation `json:"attestation,omitempty"`
}
type WitnessReview struct {
	ReportHash     string
	AssessmentHash string
	Dissent        bool
	Attestation    *ExecutionAttestation `json:"attestation,omitempty"`
}
type Resolution struct {
	ReportHash string
	Outcome    string // accept | reject | breach
	ReasonHash string
}
type ReturnArtifact struct{ ID, Commitment, ReuseRestrictions string }

// ReturnManifest closes out a resolved Protocol agreement with commitments to
// the resolution, recorded reviews, evidence, resource use, required artifacts,
// and an allowed protocol disposition (DispositionContinue, DispositionRetry,
// DispositionRenegotiate, or DispositionRefuse).
//
// Artifacts must cover ProtocolSpec.Return.SuccessArtifacts when
// Resolution.Outcome is "accept" (and in ProtocolVersionV2, every entry must
// match WorkReport.Manifest.Outputs), or ProtocolSpec.Return.FailureArtifacts
// when Resolution.Outcome is "reject" or "breach" (without requiring those
// failure slots to have appeared in WorkReport.Manifest.Outputs).
type ReturnManifest struct {
	ResolutionHash, ReviewsHash string
	Evidence                    []string
	Resources                   []ResourceUse
	Uncertainty                 string
	SafeAssumptions             []string
	Artifacts                   []ReturnArtifact
	Disposition                 string
	SuccessorSpecs              []string // proposals only: no admission or inherited authority
}

type ProtocolCommand struct {
	RequestID, ProtocolID, Head, Actor, GrantID, Scope, Action string
	Height                                                     uint64
	Report                                                     *WorkReport
	Review                                                     *WitnessReview
	Resolution                                                 *Resolution
	Return                                                     *ReturnManifest
	Incomplete                                                 *IncompleteReturn `json:",omitempty"`
}
type ProtocolEvent struct {
	Command     ProtocolCommand
	Signature   []byte
	ReceiptHash string
}
type ProtocolBundle struct {
	Spec   ProtocolSpec
	Events []ProtocolEvent
}
type RecordedReview struct {
	Actor  string
	Review WitnessReview
}
type ProtocolView struct {
	ID, Head, Phase string
	Height          uint64
	Admitted        []string
	Report          *WorkReport
	Reviews         []RecordedReview
	Resolution      *Resolution
	Return          *ReturnManifest
	Incomplete      *IncompleteState `json:",omitempty"`
}

type Protocol struct {
	mu     sync.Mutex
	spec   ProtocolSpec
	events []ProtocolEvent
	view   ProtocolView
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

func validNamedArtifactsUTF8(arts []NamedArtifact) bool {
	for _, a := range arts {
		if !utf8.ValidString(a.Name) || !utf8.ValidString(a.Ref.Digest) || !utf8.ValidString(a.Ref.MediaType) {
			return false
		}
	}
	return true
}

func validProtocolSpecUTF8(s ProtocolSpec) bool {
	if !utf8.ValidString(s.Nonce) || !utf8.ValidString(s.Purpose) || !utf8.ValidString(s.IntendedOutcome) ||
		!utf8.ValidString(s.Scope) || !utf8.ValidString(s.SpecificationHash) || !utf8.ValidString(s.AcceptanceHash) ||
		!utf8.ValidString(s.FailurePolicyHash) || !utf8.ValidString(s.Initiator) || !utf8.ValidString(s.DissentPolicy) ||
		!utf8.ValidString(s.TaskID) {
		return false
	}
	for _, g := range s.Roles {
		if !utf8.ValidString(g.ID) || !utf8.ValidString(g.Actor) || !utf8.ValidString(g.Label) ||
			!utf8.ValidString(g.Scope) || !utf8.ValidString(g.LimitsHash) || !utf8.ValidString(g.EvidenceObligation) {
			return false
		}
		for _, perm := range g.Permissions {
			if !utf8.ValidString(string(perm)) {
				return false
			}
		}
	}
	for _, r := range s.Resources {
		if !utf8.ValidString(r.Resource) {
			return false
		}
	}
	for _, w := range s.RequiredWitnesses {
		if !utf8.ValidString(w) {
			return false
		}
	}
	for _, a := range s.Return.SuccessArtifacts {
		if !utf8.ValidString(a) {
			return false
		}
	}
	for _, a := range s.Return.FailureArtifacts {
		if !utf8.ValidString(a) {
			return false
		}
	}
	for _, d := range s.Return.AllowedDisposition {
		if !utf8.ValidString(d) {
			return false
		}
	}
	return true
}

func validProtocolCommandUTF8(c ProtocolCommand) bool {
	if !utf8.ValidString(c.RequestID) || !utf8.ValidString(c.ProtocolID) || !utf8.ValidString(c.Head) ||
		!utf8.ValidString(c.Actor) || !utf8.ValidString(c.GrantID) || !utf8.ValidString(c.Scope) ||
		!utf8.ValidString(c.Action) {
		return false
	}
	if c.Report != nil {
		if !utf8.ValidString(string(c.Report.Outcome)) || !utf8.ValidString(c.Report.Stage) || !utf8.ValidString(c.Report.ReasonHash) {
			return false
		}
		for _, ev := range c.Report.Evidence {
			if !utf8.ValidString(ev) {
				return false
			}
		}
		for _, r := range c.Report.Resources {
			if !utf8.ValidString(r.Resource) {
				return false
			}
		}
		for _, bc := range c.Report.BreachClaims {
			if !utf8.ValidString(bc.Actor) || !utf8.ValidString(bc.EvidenceHash) {
				return false
			}
		}
		if c.Report.Manifest != nil {
			if !utf8.ValidString(c.Report.Manifest.MethodHash) ||
				!validNamedArtifactsUTF8(c.Report.Manifest.Inputs) ||
				!validNamedArtifactsUTF8(c.Report.Manifest.Outputs) {
				return false
			}
			for _, cl := range c.Report.Manifest.Claims {
				if !utf8.ValidString(cl) {
					return false
				}
			}
		}
		if c.Report.Attestation != nil {
			if validateExecutionAttestation(c.Report.Attestation) != nil {
				return false
			}
		}
	}
	if c.Review != nil {
		if !utf8.ValidString(c.Review.ReportHash) || !utf8.ValidString(c.Review.AssessmentHash) {
			return false
		}
		if c.Review.Attestation != nil {
			if validateExecutionAttestation(c.Review.Attestation) != nil {
				return false
			}
		}
	}
	if c.Resolution != nil {
		if !utf8.ValidString(c.Resolution.ReportHash) || !utf8.ValidString(c.Resolution.Outcome) || !utf8.ValidString(c.Resolution.ReasonHash) {
			return false
		}
	}
	if c.Return != nil {
		if !utf8.ValidString(c.Return.ResolutionHash) || !utf8.ValidString(c.Return.ReviewsHash) ||
			!utf8.ValidString(c.Return.Uncertainty) || !utf8.ValidString(c.Return.Disposition) {
			return false
		}
		for _, ev := range c.Return.Evidence {
			if !utf8.ValidString(ev) {
				return false
			}
		}
		for _, r := range c.Return.Resources {
			if !utf8.ValidString(r.Resource) {
				return false
			}
		}
		for _, sa := range c.Return.SafeAssumptions {
			if !utf8.ValidString(sa) {
				return false
			}
		}
		for _, a := range c.Return.Artifacts {
			if !utf8.ValidString(a.ID) || !utf8.ValidString(a.Commitment) || !utf8.ValidString(a.ReuseRestrictions) {
				return false
			}
		}
		for _, ss := range c.Return.SuccessorSpecs {
			if !utf8.ValidString(ss) {
				return false
			}
		}
	}
	if c.Incomplete != nil {
		if !utf8.ValidString(c.Incomplete.ReasonHash) || !validNamedArtifactsUTF8(c.Incomplete.Artifacts) {
			return false
		}
		for _, ev := range c.Incomplete.Evidence {
			if !utf8.ValidString(ev) {
				return false
			}
		}
	}
	return true
}

func sameResourceUse(a, b []ResourceUse) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	expected := make(map[string]ResourceUse, len(b))
	for _, u := range b {
		if _, dup := expected[u.Resource]; dup {
			return false
		}
		expected[u.Resource] = u
	}
	seen := make(map[string]bool, len(a))
	for _, u := range a {
		want, ok := expected[u.Resource]
		if !ok || seen[u.Resource] || u != want {
			return false
		}
		seen[u.Resource] = true
	}
	return len(seen) == len(expected)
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
func allowedPermission(p ProtocolPermission) bool {
	return p == PermitCommit || p == PermitWork || p == PermitReview || p == PermitDecide || p == PermitReturn
}
func allowedProtocolDisposition(d string) bool {
	switch d {
	case DispositionContinue, DispositionRetry, DispositionRenegotiate, DispositionRefuse:
		return true
	default:
		return false
	}
}
func hasPermission(g RoleGrant, p ProtocolPermission) bool {
	for _, v := range g.Permissions {
		if v == p {
			return true
		}
	}
	return false
}
func (s ProtocolSpec) validate() error {
	if !validProtocolSpecUTF8(s) {
		return fmt.Errorf("%w: invalid UTF-8 in ProtocolSpec", ErrProtocolSpec)
	}
	if !small(s.Scope) {
		return fmt.Errorf("%w: Scope must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec)
	}
	v2 := s.Version == ProtocolVersionV2
	if s.Version != ProtocolVersion && !v2 {
		return fmt.Errorf("%w: unsupported Version %d (want %d or %d)", ErrProtocolSpec, s.Version, ProtocolVersion, ProtocolVersionV2)
	}
	if !small(s.Nonce) {
		return fmt.Errorf("%w: Nonce must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec)
	}
	if !small(s.Purpose) {
		return fmt.Errorf("%w: Purpose must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec)
	}
	if !small(s.IntendedOutcome) {
		return fmt.Errorf("%w: IntendedOutcome must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec)
	}
	if !protocolHash(s.SpecificationHash) {
		return fmt.Errorf("%w: SpecificationHash must be a 64-char lowercase hex SHA-256", ErrProtocolSpec)
	}
	if !protocolHash(s.AcceptanceHash) {
		return fmt.Errorf("%w: AcceptanceHash must be a 64-char lowercase hex SHA-256", ErrProtocolSpec)
	}
	if !protocolHash(s.FailurePolicyHash) {
		return fmt.Errorf("%w: FailurePolicyHash must be a 64-char lowercase hex SHA-256", ErrProtocolSpec)
	}
	if s.WorkByHeight == 0 {
		return fmt.Errorf("%w: WorkByHeight must be > 0", ErrProtocolSpec)
	}
	if s.ReturnByHeight <= s.WorkByHeight {
		return fmt.Errorf("%w: ReturnByHeight (%d) must be > WorkByHeight (%d)", ErrProtocolSpec, s.ReturnByHeight, s.WorkByHeight)
	}
	if s.MaxEvents < 8 || s.MaxEvents > 1024 {
		return fmt.Errorf("%w: MaxEvents (%d) must be in [8, 1024]", ErrProtocolSpec, s.MaxEvents)
	}
	if len(s.Participants) < 2 || len(s.Participants) > 16 {
		return fmt.Errorf("%w: Participants count (%d) must be in [2, 16]", ErrProtocolSpec, len(s.Participants))
	}
	if len(s.Roles) == 0 || len(s.Roles) > 64 {
		return fmt.Errorf("%w: Roles count (%d) must be in [1, 64]", ErrProtocolSpec, len(s.Roles))
	}
	if len(s.Resources) > 16 {
		return fmt.Errorf("%w: Resources count (%d) exceeds maximum 16", ErrProtocolSpec, len(s.Resources))
	}
	if s.TaskID != "" || s.Generation != 0 {
		if !v2 {
			return fmt.Errorf("%w: TaskID/Generation binding requires ProtocolVersionV2", ErrProtocolSpec)
		}
		if !protocolHash(s.TaskID) {
			return fmt.Errorf("%w: TaskID must be a 64-char lowercase hex SHA-256 when task-bound", ErrProtocolSpec)
		}
		if s.Generation == 0 {
			return fmt.Errorf("%w: Generation must be > 0 when TaskID is set", ErrProtocolSpec)
		}
	}
	if v2 && s.WorkByHeight < 2 {
		return fmt.Errorf("%w: v2 WorkByHeight (%d) must be >= 2", ErrProtocolSpec, s.WorkByHeight)
	}
	if s.DissentPolicy != "record" && s.DissentPolicy != "block" && s.DissentPolicy != "block_fast" {
		return fmt.Errorf("%w: DissentPolicy %s must be \"record\", \"block\", or \"block_fast\"", ErrProtocolSpec, shortQuote(s.DissentPolicy))
	}
	parties := map[string]bool{}
	signingKeys := map[string]bool{}
	for i, p := range s.Participants {
		if p.Validate() != nil {
			return fmt.Errorf("%w: Participants[%d] invalid public key", ErrProtocolSpec, i)
		}
		if parties[p.ID()] {
			return fmt.Errorf("%w: duplicate participant ID at Participants[%d]", ErrProtocolSpec, i)
		}
		if v2 && signingKeys[string(p.Signing)] {
			return fmt.Errorf("%w: duplicate participant signing key at Participants[%d]", ErrProtocolSpec, i)
		}
		parties[p.ID()] = true
		if v2 {
			signingKeys[string(p.Signing)] = true
		}
	}
	if !parties[s.Initiator] {
		return fmt.Errorf("%w: Initiator must be listed in Participants", ErrProtocolSpec)
	}
	ids := map[string]bool{}
	workers := map[string]bool{}
	reviewers := map[string]bool{}
	deciders := map[string]bool{}
	canCommit, canReturn, canClose := false, false, false
	for i, g := range s.Roles {
		if g.Scope != s.Scope {
			return fmt.Errorf("%w: Roles[%d].Scope does not match ProtocolSpec.Scope", ErrProtocolSpec, i)
		}
		if !small(g.ID) {
			return fmt.Errorf("%w: Roles[%d].ID must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec, i)
		}
		if ids[g.ID] {
			return fmt.Errorf("%w: duplicate RoleGrant.ID %s at Roles[%d]", ErrProtocolSpec, shortQuote(g.ID), i)
		}
		if !parties[g.Actor] {
			return fmt.Errorf("%w: RoleGrant %s Actor is not in Participants", ErrProtocolSpec, shortQuote(g.ID))
		}
		if !small(g.Label) {
			return fmt.Errorf("%w: RoleGrant %s Label must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec, shortQuote(g.ID))
		}
		if !small(g.Scope) {
			return fmt.Errorf("%w: RoleGrant %s Scope must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec, shortQuote(g.ID))
		}
		if g.ExpiresAtHeight == 0 {
			return fmt.Errorf("%w: RoleGrant %s ExpiresAtHeight must be > 0", ErrProtocolSpec, shortQuote(g.ID))
		}
		if v2 && g.ExpiresAtHeight < 2 {
			return fmt.Errorf("%w: RoleGrant %s ExpiresAtHeight (%d) must be >= 2 for v2", ErrProtocolSpec, shortQuote(g.ID), g.ExpiresAtHeight)
		}
		if g.ExpiresAtHeight > s.ReturnByHeight {
			return fmt.Errorf("%w: RoleGrant %s ExpiresAtHeight (%d) > ReturnByHeight (%d)", ErrProtocolSpec, shortQuote(g.ID), g.ExpiresAtHeight, s.ReturnByHeight)
		}
		if !protocolHash(g.LimitsHash) {
			return fmt.Errorf("%w: RoleGrant %s LimitsHash must be a 64-char lowercase hex SHA-256", ErrProtocolSpec, shortQuote(g.ID))
		}
		if !protocolHash(g.EvidenceObligation) {
			return fmt.Errorf("%w: RoleGrant %s EvidenceObligation must be a 64-char lowercase hex SHA-256", ErrProtocolSpec, shortQuote(g.ID))
		}
		if len(g.Permissions) == 0 || len(g.Permissions) > 5 {
			return fmt.Errorf("%w: RoleGrant %s Permissions count (%d) must be in [1, 5]", ErrProtocolSpec, shortQuote(g.ID), len(g.Permissions))
		}
		ids[g.ID] = true
		seen := map[ProtocolPermission]bool{}
		for _, p := range g.Permissions {
			if !allowedPermission(p) {
				return fmt.Errorf("%w: RoleGrant %s has unknown permission %s", ErrProtocolSpec, shortQuote(g.ID), shortQuote(string(p)))
			}
			if seen[p] {
				return fmt.Errorf("%w: RoleGrant %s has duplicate permission %q", ErrProtocolSpec, shortQuote(g.ID), p)
			}
			seen[p] = true
		}
		if hasPermission(g, PermitWork) {
			workers[g.Actor] = true
		}
		if hasPermission(g, PermitReview) {
			reviewers[g.Actor] = true
		}
		if hasPermission(g, PermitDecide) {
			deciders[g.Actor] = true
		}
		if hasPermission(g, PermitCommit) && g.Actor == s.Initiator {
			canCommit = true
		}
		if hasPermission(g, PermitReturn) {
			canReturn = true
			canClose = canClose || g.ExpiresAtHeight == s.ReturnByHeight
		}
	}
	if !canCommit {
		return fmt.Errorf("%w: Initiator must hold a RoleGrant with PermitCommit", ErrProtocolSpec)
	}
	if !canReturn {
		return fmt.Errorf("%w: at least one RoleGrant must have PermitReturn", ErrProtocolSpec)
	}
	if v2 && !canClose {
		return fmt.Errorf("%w: v2 requires a PermitReturn RoleGrant with ExpiresAtHeight == ReturnByHeight (%d)", ErrProtocolSpec, s.ReturnByHeight)
	}
	if len(workers) == 0 {
		return fmt.Errorf("%w: at least one RoleGrant must have PermitWork", ErrProtocolSpec)
	}
	if len(deciders) == 0 {
		return fmt.Errorf("%w: at least one RoleGrant must have PermitDecide", ErrProtocolSpec)
	}
	if minEvents := len(s.Participants) + len(reviewers) + 4; int(s.MaxEvents) < minEvents {
		return fmt.Errorf("%w: MaxEvents (%d) must be >= %d (participants + reviewers + 4)", ErrProtocolSpec, s.MaxEvents, minEvents)
	}
	// Labels never supply authority. Review/decision independence is identity based.
	for p := range workers {
		if reviewers[p] || deciders[p] {
			return fmt.Errorf("%w: worker actor cannot also hold PermitReview or PermitDecide", ErrProtocolSpec)
		}
	}
	if !uniqueStrings(s.RequiredWitnesses, 16, func(p string) bool { return reviewers[p] }) {
		return fmt.Errorf("%w: RequiredWitnesses must contain at most 16 unique actors holding PermitReview", ErrProtocolSpec)
	}
	resources := map[string]bool{}
	for i, r := range s.Resources {
		if !small(r.Resource) {
			return fmt.Errorf("%w: Resources[%d].Resource must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec, i)
		}
		if r.Maximum == 0 {
			return fmt.Errorf("%w: Resources[%d] (%s) Maximum must be > 0", ErrProtocolSpec, i, shortQuote(r.Resource))
		}
		if resources[r.Resource] {
			return fmt.Errorf("%w: duplicate resource limit %s", ErrProtocolSpec, shortQuote(r.Resource))
		}
		resources[r.Resource] = true
	}
	validID := func(v string) bool { return len(v) > 0 && len(v) <= 128 && utf8.ValidString(v) }
	if !uniqueStrings(s.Return.SuccessArtifacts, 32, validID) {
		return fmt.Errorf("%w: Return.SuccessArtifacts must contain at most 32 unique 1..128-byte UTF-8 slot names", ErrProtocolSpec)
	}
	if !uniqueStrings(s.Return.FailureArtifacts, 32, validID) {
		return fmt.Errorf("%w: Return.FailureArtifacts must contain at most 32 unique 1..128-byte UTF-8 slot names", ErrProtocolSpec)
	}
	if len(s.Return.AllowedDisposition) == 0 {
		return fmt.Errorf("%w: Return.AllowedDisposition must not be empty", ErrProtocolSpec)
	}
	if !uniqueStrings(s.Return.AllowedDisposition, 4, allowedProtocolDisposition) {
		return fmt.Errorf("%w: Return.AllowedDisposition entries must be unique values in {continue, retry, renegotiate, refuse}", ErrProtocolSpec)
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

func cloneWorkReportPtr(r *WorkReport) *WorkReport {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Evidence = slices.Clone(r.Evidence)
	cp.Resources = slices.Clone(r.Resources)
	cp.BreachClaims = slices.Clone(r.BreachClaims)
	if r.Manifest != nil {
		m := *r.Manifest
		m.Inputs = slices.Clone(r.Manifest.Inputs)
		m.Outputs = slices.Clone(r.Manifest.Outputs)
		m.Claims = slices.Clone(r.Manifest.Claims)
		cp.Manifest = &m
	}
	cp.Attestation = cloneExecutionAttestationPtr(r.Attestation)
	return &cp
}

func cloneWitnessReview(rv WitnessReview) WitnessReview {
	rv.Attestation = cloneExecutionAttestationPtr(rv.Attestation)
	return rv
}

func cloneWitnessReviewPtr(rv *WitnessReview) *WitnessReview {
	if rv == nil {
		return nil
	}
	cp := cloneWitnessReview(*rv)
	return &cp
}

func cloneResolutionPtr(res *Resolution) *Resolution {
	if res == nil {
		return nil
	}
	cp := *res
	return &cp
}

func cloneReturnManifestPtr(ret *ReturnManifest) *ReturnManifest {
	if ret == nil {
		return nil
	}
	cp := *ret
	cp.Evidence = slices.Clone(ret.Evidence)
	cp.Resources = slices.Clone(ret.Resources)
	cp.SafeAssumptions = slices.Clone(ret.SafeAssumptions)
	cp.Artifacts = slices.Clone(ret.Artifacts)
	cp.SuccessorSpecs = slices.Clone(ret.SuccessorSpecs)
	return &cp
}

func cloneIncompleteReturn(inc IncompleteReturn) IncompleteReturn {
	inc.Evidence = slices.Clone(inc.Evidence)
	inc.Artifacts = slices.Clone(inc.Artifacts)
	return inc
}

func cloneIncompleteReturnPtr(inc *IncompleteReturn) *IncompleteReturn {
	if inc == nil {
		return nil
	}
	cp := cloneIncompleteReturn(*inc)
	return &cp
}

func cloneIncompleteStatePtr(inc *IncompleteState) *IncompleteState {
	if inc == nil {
		return nil
	}
	cp := *inc
	cp.IncompleteReturn = cloneIncompleteReturn(inc.IncompleteReturn)
	cp.MissingAdmissions = slices.Clone(inc.MissingAdmissions)
	cp.MissingWitnesses = slices.Clone(inc.MissingWitnesses)
	cp.MissingObligations = slices.Clone(inc.MissingObligations)
	return &cp
}

func cloneProtocolCommand(c ProtocolCommand) ProtocolCommand {
	cp := c
	cp.Report = cloneWorkReportPtr(c.Report)
	cp.Review = cloneWitnessReviewPtr(c.Review)
	cp.Resolution = cloneResolutionPtr(c.Resolution)
	cp.Return = cloneReturnManifestPtr(c.Return)
	cp.Incomplete = cloneIncompleteReturnPtr(c.Incomplete)
	return cp
}

func cloneProtocolEvents(events []ProtocolEvent) []ProtocolEvent {
	if events == nil {
		return nil
	}
	out := make([]ProtocolEvent, len(events))
	for i, e := range events {
		out[i] = ProtocolEvent{
			Command:     cloneProtocolCommand(e.Command),
			Signature:   slices.Clone(e.Signature),
			ReceiptHash: e.ReceiptHash,
		}
	}
	return out
}

func cloneProtocolView(v ProtocolView) ProtocolView {
	cp := v
	cp.Admitted = slices.Clone(v.Admitted)
	cp.Report = cloneWorkReportPtr(v.Report)
	if v.Reviews != nil {
		cp.Reviews = make([]RecordedReview, len(v.Reviews))
		for i, r := range v.Reviews {
			cp.Reviews[i] = RecordedReview{
				Actor:  r.Actor,
				Review: cloneWitnessReview(r.Review),
			}
		}
	}
	cp.Resolution = cloneResolutionPtr(v.Resolution)
	cp.Return = cloneReturnManifestPtr(v.Return)
	cp.Incomplete = cloneIncompleteStatePtr(v.Incomplete)
	return cp
}

func cloneProtocol[T any](v T) T {
	switch x := any(v).(type) {
	case ProtocolSpec:
		return any(cloneProtocolSpec(x)).(T)
	case ProtocolView:
		return any(cloneProtocolView(x)).(T)
	case ProtocolBundle:
		return any(cloneProtocolBundle(x)).(T)
	case ProtocolCommand:
		return any(cloneProtocolCommand(x)).(T)
	case []ProtocolEvent:
		return any(cloneProtocolEvents(x)).(T)
	case TaskHandoff:
		return any(cloneTaskHandoff(x)).(T)
	}
	raw, _ := json.Marshal(v)
	var out T
	json.Unmarshal(raw, &out)
	return out
}
func NewProtocol(spec ProtocolSpec) (*Protocol, error) {
	if err := spec.validate(); err != nil {
		return nil, err
	}
	spec = cloneProtocolSpec(spec)
	if err := spec.validate(); err != nil {
		return nil, err
	}
	id := Hash(spec)
	return &Protocol{spec: spec, view: ProtocolView{ID: id, Head: id, Phase: "admission"}}, nil
}
func (p *Protocol) View() ProtocolView {
	p.mu.Lock()
	defer p.mu.Unlock()
	return cloneProtocolView(p.view)
}
func (p *Protocol) Bundle() ProtocolBundle {
	p.mu.Lock()
	defer p.mu.Unlock()
	return ProtocolBundle{Spec: cloneProtocolSpec(p.spec), Events: cloneProtocolEvents(p.events)}
}
func (p *Protocol) Prepare(actor, grant, scope, action, request string, height uint64) ProtocolCommand {
	p.mu.Lock()
	defer p.mu.Unlock()
	return ProtocolCommand{RequestID: request, ProtocolID: p.view.ID, Head: p.view.Head, Actor: actor, GrantID: grant, Scope: scope, Action: action, Height: height}
}
func protocolPermission(action string) ProtocolPermission {
	switch action {
	case "commit":
		return PermitCommit
	case "report":
		return PermitWork
	case "review":
		return PermitReview
	case "resolve", "failure":
		return PermitDecide
	case "return", "incomplete":
		return PermitReturn
	}
	return ""
}
func (p *Protocol) public(actor string) (Public, bool) {
	for _, v := range p.spec.Participants {
		if v.ID() == actor {
			return v, true
		}
	}
	return Public{}, false
}
func (p *Protocol) authorize(c ProtocolCommand) error {
	if c.Action == "admit" {
		if c.GrantID != "" || c.Scope != "" {
			return ErrProtocolAuthority
		}
		return nil
	}
	permission := protocolPermission(c.Action)
	if permission == "" || c.Scope != p.spec.Scope {
		return ErrProtocolAuthority
	}
	for _, g := range p.spec.Roles {
		if g.ID != c.GrantID || g.Actor != c.Actor || g.Scope != c.Scope || !hasPermission(g, permission) {
			continue
		}
		if c.Action == "incomplete" {
			// A return grant that reaches the deadline includes administrative
			// closeout after it. This never extends authority for a normal return.
			if p.spec.Version == ProtocolVersionV2 && c.Height >= p.spec.ReturnByHeight && g.ExpiresAtHeight == p.spec.ReturnByHeight && slices.Contains(p.view.Admitted, c.Actor) {
				return nil
			}
			return ErrProtocolAuthority
		}
		if c.Height < g.ExpiresAtHeight {
			return nil
		}
	}
	return ErrProtocolAuthority
}
func validateReport(r WorkReport, s ProtocolSpec) error {
	if err := validateReportManifest(r, s); err != nil {
		return err
	}
	switch r.Outcome {
	case WorkCompleted, WorkAttempted, WorkRejected, WorkFailedSafely, WorkViolated, WorkSpecDefect, WorkUnreported:
	default:
		return fmt.Errorf("%w: unknown WorkReport.Outcome %s", ErrProtocolEvidence, shortQuote(string(r.Outcome)))
	}
	if !small(r.Stage) {
		return fmt.Errorf("%w: WorkReport.Stage must be 1..4096 valid UTF-8 bytes", ErrProtocolEvidence)
	}
	if !protocolHash(r.ReasonHash) {
		return fmt.Errorf("%w: WorkReport.ReasonHash must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence)
	}
	if len(r.Evidence) == 0 || !uniqueStrings(r.Evidence, 64, protocolHash) {
		return fmt.Errorf("%w: WorkReport.Evidence must contain 1..64 unique SHA-256 hashes", ErrProtocolEvidence)
	}
	if len(r.Resources) != len(s.Resources) {
		return fmt.Errorf("%w: WorkReport.Resources count (%d) does not match spec Resources count (%d)", ErrProtocolEvidence, len(r.Resources), len(s.Resources))
	}
	if len(r.BreachClaims) > 16 {
		return fmt.Errorf("%w: WorkReport.BreachClaims count (%d) exceeds maximum 16", ErrProtocolEvidence, len(r.BreachClaims))
	}
	used := map[string]uint64{}
	for _, u := range r.Resources {
		if u.Unknown && u.Used != 0 {
			return fmt.Errorf("%w: WorkReport.Resources %s with Unknown=true must have Used == 0", ErrProtocolEvidence, shortQuote(u.Resource))
		}
		if u.Unknown && r.Outcome == WorkCompleted {
			return fmt.Errorf("%w: WorkReport.Resources %s cannot be Unknown on completed outcome", ErrProtocolEvidence, shortQuote(u.Resource))
		}
		if _, ok := used[u.Resource]; ok {
			return fmt.Errorf("%w: duplicate WorkReport.Resources entry %s", ErrProtocolEvidence, shortQuote(u.Resource))
		}
		used[u.Resource] = u.Used
	}
	for _, limit := range s.Resources {
		n, ok := used[limit.Resource]
		if !ok {
			return fmt.Errorf("%w: WorkReport.Resources missing declared resource %s", ErrProtocolEvidence, shortQuote(limit.Resource))
		}
		if n > limit.Maximum {
			return fmt.Errorf("%w: WorkReport.Resources %s Used (%d) exceeds Maximum (%d)", ErrProtocolEvidence, shortQuote(limit.Resource), n, limit.Maximum)
		}
	}
	for i, claim := range r.BreachClaims {
		if !protocolHash(claim.EvidenceHash) {
			return fmt.Errorf("%w: WorkReport.BreachClaims[%d].EvidenceHash must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence, i)
		}
		found := false
		for _, actor := range s.Participants {
			if actor.ID() == claim.Actor {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%w: WorkReport.BreachClaims[%d].Actor is not in Participants", ErrProtocolEvidence, i)
		}
	}
	if err := validateExecutionAttestation(r.Attestation); err != nil {
		return err
	}
	return nil
}
func validateReturn(m ReturnManifest, v ProtocolView, s ProtocolSpec) error {
	if m.ResolutionHash != Hash(v.Resolution) {
		return fmt.Errorf("%w: ReturnManifest.ResolutionHash does not match recorded resolution", ErrProtocolEvidence)
	}
	if m.ReviewsHash != Hash(v.Reviews) {
		return fmt.Errorf("%w: ReturnManifest.ReviewsHash does not match recorded reviews", ErrProtocolEvidence)
	}
	if !small(m.Uncertainty) {
		return fmt.Errorf("%w: ReturnManifest.Uncertainty must be 1..4096 valid UTF-8 bytes", ErrProtocolEvidence)
	}
	if len(m.SafeAssumptions) == 0 || !uniqueStrings(m.SafeAssumptions, 32, small) {
		return fmt.Errorf("%w: ReturnManifest.SafeAssumptions must contain 1..32 unique non-empty strings", ErrProtocolEvidence)
	}
	if !uniqueStrings(m.Evidence, 128, protocolHash) {
		return fmt.Errorf("%w: ReturnManifest.Evidence must contain at most 128 unique SHA-256 hashes", ErrProtocolEvidence)
	}
	if !sameResourceUse(m.Resources, v.Report.Resources) {
		return fmt.Errorf("%w: ReturnManifest.Resources must match WorkReport.Resources", ErrProtocolEvidence)
	}
	if len(m.Artifacts) > 64 {
		return fmt.Errorf("%w: ReturnManifest.Artifacts count (%d) exceeds maximum 64", ErrProtocolEvidence, len(m.Artifacts))
	}
	evidence := map[string]bool{}
	for _, h := range m.Evidence {
		evidence[h] = true
	}
	for _, h := range v.Report.Evidence {
		if !evidence[h] {
			return fmt.Errorf("%w: ReturnManifest.Evidence missing WorkReport.Evidence entry %s", ErrProtocolEvidence, h)
		}
	}
	artifacts := map[string]bool{}
	for i, a := range m.Artifacts {
		if !small(a.ID) {
			return fmt.Errorf("%w: ReturnManifest.Artifacts[%d].ID must be 1..4096 valid UTF-8 bytes", ErrProtocolEvidence, i)
		}
		if artifacts[a.ID] {
			return fmt.Errorf("%w: duplicate ReturnManifest.Artifacts ID %s", ErrProtocolEvidence, shortQuote(a.ID))
		}
		if !protocolHash(a.Commitment) {
			return fmt.Errorf("%w: ReturnManifest.Artifacts %s Commitment must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence, shortQuote(a.ID))
		}
		if !small(a.ReuseRestrictions) {
			return fmt.Errorf("%w: ReturnManifest.Artifacts %s ReuseRestrictions must be 1..4096 valid UTF-8 bytes", ErrProtocolEvidence, shortQuote(a.ID))
		}
		artifacts[a.ID] = true
	}
	slotField := "FailureArtifacts"
	required := s.Return.FailureArtifacts
	if v.Resolution.Outcome == "accept" {
		slotField = "SuccessArtifacts"
		required = s.Return.SuccessArtifacts
	}
	for _, a := range required {
		if !artifacts[a] {
			return fmt.Errorf("%w: ReturnManifest.Artifacts missing required %s slot %q", ErrProtocolEvidence, slotField, a)
		}
	}
	// On "accept" in v2, every returned artifact must match a reviewed (Name, Digest)
	// in WorkReport.Manifest.Outputs. On "reject" or "breach", validateReturnedOutputs
	// is intentionally skipped because non-completed reports may have Manifest == nil
	// and a rejected WorkCompleted report committed SuccessArtifacts before review,
	// whereas reject/breach closeouts must supply FailureArtifacts.
	if s.Version == ProtocolVersionV2 && v.Resolution.Outcome == "accept" {
		if err := validateReturnedOutputs(m, v.Report.Manifest); err != nil {
			return err
		}
	}
	allowed := false
	for _, d := range s.Return.AllowedDisposition {
		if d == m.Disposition {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("%w: ReturnManifest.Disposition %s not in AllowedDisposition", ErrProtocolEvidence, shortQuote(m.Disposition))
	}
	if !s.Return.AllowSuccessors && len(m.SuccessorSpecs) > 0 {
		return fmt.Errorf("%w: ReturnManifest.SuccessorSpecs not permitted when AllowSuccessors is false", ErrProtocolEvidence)
	}
	if !uniqueStrings(m.SuccessorSpecs, 16, protocolHash) {
		return fmt.Errorf("%w: ReturnManifest.SuccessorSpecs must contain at most 16 unique SHA-256 hashes", ErrProtocolEvidence)
	}
	return nil
}
func validateProtocolCommandShape(c ProtocolCommand) error {
	if !small(c.RequestID) {
		return fmt.Errorf("%w: ProtocolCommand.RequestID must be 1..4096 valid UTF-8 bytes", ErrProtocolSpec)
	}
	if c.Height == 0 {
		return fmt.Errorf("%w: ProtocolCommand.Height must be > 0", ErrProtocolSpec)
	}
	n := 0
	if c.Report != nil {
		n++
	}
	if c.Review != nil {
		n++
	}
	if c.Resolution != nil {
		n++
	}
	if c.Return != nil {
		n++
	}
	if c.Incomplete != nil {
		n++
	}
	switch c.Action {
	case "admit", "commit":
		if n != 0 {
			return fmt.Errorf("%w: action %q must not include a payload", ErrProtocolSpec, c.Action)
		}
		return nil
	case "report", "failure":
		if c.Report == nil {
			return fmt.Errorf("%w: action %q requires Report payload", ErrProtocolSpec, c.Action)
		}
		if n != 1 {
			return fmt.Errorf("%w: action %q must set only Report payload (got %d payloads)", ErrProtocolSpec, c.Action, n)
		}
		return nil
	case "review":
		if c.Review == nil {
			return fmt.Errorf("%w: action \"review\" requires Review payload", ErrProtocolSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"review\" must set only Review payload (got %d payloads)", ErrProtocolSpec, n)
		}
		return nil
	case "resolve":
		if c.Resolution == nil {
			return fmt.Errorf("%w: action \"resolve\" requires Resolution payload", ErrProtocolSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"resolve\" must set only Resolution payload (got %d payloads)", ErrProtocolSpec, n)
		}
		return nil
	case "return":
		if c.Return == nil {
			return fmt.Errorf("%w: action \"return\" requires Return payload", ErrProtocolSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"return\" must set only Return payload (got %d payloads)", ErrProtocolSpec, n)
		}
		return nil
	case "incomplete":
		if c.Incomplete == nil {
			return fmt.Errorf("%w: action \"incomplete\" requires Incomplete payload", ErrProtocolSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"incomplete\" must set only Incomplete payload (got %d payloads)", ErrProtocolSpec, n)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown ProtocolCommand.Action %s", ErrProtocolSpec, shortQuote(c.Action))
	}
}

// Apply verifies identity and declared scope before mutation. Hosts serialize
// authoritative heights; callers sign with Sign(identity,"protocol",command).
// Exact signed retries return the original receipt, even after completion.
func (p *Protocol) Apply(c ProtocolCommand, signature []byte, height uint64) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !validProtocolCommandUTF8(c) {
		return "", fmt.Errorf("%w: invalid UTF-8 in ProtocolCommand", ErrProtocolSpec)
	}
	if err := validateProtocolCommandShape(c); err != nil {
		return "", err
	}
	c = cloneProtocolCommand(c)
	if !validProtocolCommandUTF8(c) {
		return "", fmt.Errorf("%w: invalid UTF-8 in ProtocolCommand", ErrProtocolSpec)
	}
	if err := validateProtocolCommandShape(c); err != nil {
		return "", err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("%w: failed to encode ProtocolCommand: %v", ErrProtocolSpec, err)
	}
	if len(raw) > 64<<10 {
		return "", fmt.Errorf("%w: encoded ProtocolCommand size (%d) exceeds 65536 bytes", ErrProtocolSpec, len(raw))
	}
	signature = append([]byte(nil), signature...)
	actor, ok := p.public(c.Actor)
	if !ok {
		return "", ErrProtocolAuthority
	}
	if err := Verify(actor, "protocol", c, signature); err != nil {
		return "", err
	}
	if c.ProtocolID != p.view.ID {
		return "", ErrProtocolStale
	}
	for _, e := range p.events {
		if e.Command.Actor == c.Actor && e.Command.RequestID == c.RequestID {
			if Hash(e.Command) != Hash(c) {
				return "", ErrOperationConflict
			}
			return e.ReceiptHash, nil
		}
	}
	if c.Head != p.view.Head || c.Height != height || height < p.view.Height {
		return "", ErrProtocolStale
	}
	if err := p.authorize(c); err != nil {
		return "", err
	}
	if uint32(len(p.events)) >= p.spec.MaxEvents {
		return "", ErrProtocolPhase
	}
	if p.view.Phase == "complete" || p.view.Phase == "incomplete" {
		return "", ErrProtocolPhase
	}
	if height >= p.spec.ReturnByHeight && c.Action != "incomplete" {
		return "", ErrProtocolAuthority
	}
	v := cloneProtocolView(p.view)
	switch c.Action {
	case "admit":
		if v.Phase != "admission" || height >= p.spec.WorkByHeight {
			return "", ErrProtocolPhase
		}
		for _, a := range v.Admitted {
			if a == c.Actor {
				return "", ErrProtocolPhase
			}
		}
		v.Admitted = append(v.Admitted, c.Actor)
	case "commit":
		if v.Phase != "admission" || c.Actor != p.spec.Initiator || len(v.Admitted) != len(p.spec.Participants) || height >= p.spec.WorkByHeight {
			return "", ErrProtocolPhase
		}
		v.Phase = "working"
	case "report", "failure":
		if v.Phase != "working" {
			return "", ErrProtocolPhase
		}
		if c.Action == "failure" && (height < p.spec.WorkByHeight || c.Report.Outcome != WorkUnreported) {
			return "", ErrProtocolPhase
		}
		if c.Action == "report" && c.Report.Outcome == WorkUnreported {
			return "", ErrProtocolPhase
		}
		if height >= p.spec.WorkByHeight && c.Report.Outcome == WorkCompleted {
			return "", ErrProtocolPhase
		}
		if err := validateReport(*c.Report, p.spec); err != nil {
			return "", err
		}
		v.Report = c.Report
		v.Phase = "review"
	case "review":
		if v.Phase != "review" {
			return "", ErrProtocolPhase
		}
		if c.Review.ReportHash != Hash(v.Report) {
			return "", fmt.Errorf("%w: WitnessReview.ReportHash does not match recorded report", ErrProtocolEvidence)
		}
		if !protocolHash(c.Review.AssessmentHash) {
			return "", fmt.Errorf("%w: WitnessReview.AssessmentHash must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence)
		}
		if err := validateExecutionAttestation(c.Review.Attestation); err != nil {
			return "", err
		}
		for _, r := range v.Reviews {
			if r.Actor == c.Actor {
				return "", ErrProtocolPhase
			}
		}
		v.Reviews = append(v.Reviews, RecordedReview{c.Actor, *c.Review})
	case "resolve":
		if v.Phase != "review" {
			return "", ErrProtocolPhase
		}
		if c.Resolution.ReportHash != Hash(v.Report) {
			return "", fmt.Errorf("%w: Resolution.ReportHash does not match recorded report", ErrProtocolEvidence)
		}
		if !protocolHash(c.Resolution.ReasonHash) {
			return "", fmt.Errorf("%w: Resolution.ReasonHash must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence)
		}
		outcome := c.Resolution.Outcome
		if outcome != "accept" && outcome != "reject" && outcome != "breach" {
			return "", fmt.Errorf("%w: Resolution.Outcome %s must be \"accept\", \"reject\", or \"breach\"", ErrProtocolEvidence, shortQuote(outcome))
		}
		if outcome == "accept" && v.Report.Outcome != WorkCompleted {
			return "", fmt.Errorf("%w: Resolution.Outcome \"accept\" requires WorkReport.Outcome %q (got %q)", ErrProtocolEvidence, WorkCompleted, v.Report.Outcome)
		}
		seen := map[string]bool{}
		hasRequiredDissent := false
		for _, r := range v.Reviews {
			seen[r.Actor] = true
			if r.Review.Dissent {
				if (p.spec.DissentPolicy == "block" || p.spec.DissentPolicy == "block_fast") && outcome == "accept" {
					return "", fmt.Errorf("%w: Resolution.Outcome \"accept\" blocked by witness dissent under DissentPolicy %q", ErrProtocolEvidence, p.spec.DissentPolicy)
				}
				if slices.Contains(p.spec.RequiredWitnesses, r.Actor) {
					hasRequiredDissent = true
				}
			}
		}
		if !(p.spec.DissentPolicy == "block_fast" && (outcome == "reject" || outcome == "breach") && hasRequiredDissent) {
			for _, a := range p.spec.RequiredWitnesses {
				if !seen[a] {
					return "", fmt.Errorf("%w: missing required witness review from actor %s", ErrProtocolEvidence, a)
				}
			}
		}
		v.Resolution = c.Resolution
		v.Phase = "return_due"
	case "return":
		if v.Phase != "return_due" {
			return "", ErrProtocolPhase
		}
		if err := validateReturn(*c.Return, v, p.spec); err != nil {
			return "", err
		}
		v.Return = c.Return
		v.Phase = "complete"
	case "incomplete":
		if err := c.Incomplete.validate(); err != nil {
			return "", err
		}
		v.Incomplete = incompleteState(*c.Incomplete, v, p.spec)
		v.Phase = "incomplete"
	default:
		return "", ErrProtocolPhase
	}
	// Evidence and resource reports are claims unless separately verified by a
	// declared verifier. The signed resolution records who made that decision.
	receipt := Hash(struct {
		Command   ProtocolCommand
		Signature []byte
	}{c, signature})
	v.Head = receipt
	v.Height = height
	p.events = append(p.events, ProtocolEvent{c, signature, receipt})
	p.view = v
	return receipt, nil
}

// VerifyProtocolBundle replays signatures, admission, authority, evidence,
// dissent and return requirements. Pins prevent substitution and truncation.
func VerifyProtocolBundle(b ProtocolBundle, expectedID, expectedHead string) (ProtocolView, error) {
	p, err := replayProtocolBundle(b, expectedID, expectedHead)
	if err != nil {
		return ProtocolView{}, err
	}
	return p.View(), nil
}

func replayProtocolBundle(b ProtocolBundle, expectedID, expectedHead string) (*Protocol, error) {
	p, err := NewProtocol(b.Spec)
	if err != nil {
		return nil, err
	}
	if p.view.ID != expectedID || len(b.Events) > int(b.Spec.MaxEvents) {
		return nil, ErrProtocolStale
	}
	for _, e := range b.Events {
		before := len(p.events)
		head, err := p.Apply(e.Command, e.Signature, e.Command.Height)
		if err != nil {
			return nil, err
		}
		if head != e.ReceiptHash || len(p.events) != before+1 {
			return nil, ErrProtocolStale
		}
	}
	if p.view.Head != expectedHead {
		return nil, ErrProtocolStale
	}
	return p, nil
}
