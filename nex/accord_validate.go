package nex

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

func validAccordID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
		if c >= 0x80 {
			if !utf8.ValidString(s[i:]) {
				return false
			}
			for _, r := range s[i:] {
				if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) {
					return false
				}
			}
			return true
		}
	}
	return true
}

func validAccordText(s string) bool {
	if !utf8.ValidString(s) || len(s) < 1 || len(s) > 4096 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validAccordSlotName(s string) bool {
	if !utf8.ValidString(s) || !coordinationName(s) {
		return false
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validUTF8NoControl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
		if c >= 0x80 {
			if !utf8.ValidString(s[i:]) {
				return false
			}
			for _, r := range s[i:] {
				if r == 0 || unicode.IsControl(r) {
					return false
				}
			}
			return true
		}
	}
	return true
}

func validUTF8NoNUL(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsRune(s, 0)
}

func allowedBindingDisposition(d string) bool {
	if allowedProtocolDisposition(d) {
		return true
	}
	switch d {
	case DispositionHold, DispositionRemediate:
		return true
	default:
		return false
	}
}

func (b OptionBinding) validateReason() string {
	switch b.Kind {
	case BindingProtocolSpecV3:
		if b.ProtocolSpecV3 == nil {
			return "OptionBinding(protocol_spec_v3) requires ProtocolSpecV3"
		}
		if b.TaskSpec != nil || b.Disposition != "" || b.ActionHash != "" || b.ParametersHash != "" {
			return "OptionBinding(protocol_spec_v3) must not set TaskSpec, Disposition, ActionHash, or ParametersHash"
		}
		if b.ProtocolSpecV3.Version != ProtocolVersionV3 {
			return fmt.Sprintf("OptionBinding(protocol_spec_v3) requires ProtocolVersionV3 (got %d)", b.ProtocolSpecV3.Version)
		}
		if err := b.ProtocolSpecV3.Validate(); err != nil {
			return fmt.Sprintf("invalid embedded ProtocolSpecV3: %v", err)
		}
		return ""
	case BindingTaskSpec:
		if b.TaskSpec == nil {
			return "OptionBinding(task_spec) requires TaskSpec"
		}
		if b.ProtocolSpecV3 != nil || b.Disposition != "" || b.ActionHash != "" || b.ParametersHash != "" {
			return "OptionBinding(task_spec) must not set ProtocolSpecV3, Disposition, ActionHash, or ParametersHash"
		}
		if !validTaskSpecStrings(*b.TaskSpec) {
			return "OptionBinding(task_spec) contains invalid UTF-8 or NUL bytes"
		}
		if !protocolHash(b.TaskSpec.GoalID) {
			return "OptionBinding(task_spec) TaskSpec.GoalID must be a 64-char lowercase hex SHA-256"
		}
		if err := b.TaskSpec.validate(b.TaskSpec.GoalID); err != nil {
			return fmt.Sprintf("invalid embedded TaskSpec: %v", err)
		}
		return ""
	case BindingDisposition:
		if b.ProtocolSpecV3 != nil || b.TaskSpec != nil {
			return "OptionBinding(disposition) must not set ProtocolSpecV3 or TaskSpec"
		}
		if !allowedBindingDisposition(b.Disposition) {
			return fmt.Sprintf("invalid OptionBinding.Disposition %s (allowed: continue, retry, renegotiate, refuse, hold, remediate)", shortQuote(b.Disposition))
		}
		if !protocolHash(b.ActionHash) {
			return "OptionBinding(disposition) ActionHash must be a 64-char lowercase hex SHA-256"
		}
		if b.ParametersHash != "" && !protocolHash(b.ParametersHash) {
			return "OptionBinding(disposition) ParametersHash must be a 64-char lowercase hex SHA-256 when set"
		}
		return ""
	default:
		return fmt.Sprintf("unknown OptionBinding.Kind %s", shortQuote(string(b.Kind)))
	}
}

// validateOptionBindingV3Only validates native V3 option bindings
// (BindingProtocolSpecV3, BindingTaskSpec, BindingDisposition), rejecting
// retired or unknown binding kinds fail-closed.
func validateOptionBindingV3Only(b OptionBinding) error {
	if b.Kind == BindingKind("protocol_spec") {
		return fmt.Errorf("%w: V2 protocol_spec binding is retired on V3", ErrAccordBinding)
	}
	return b.validate()
}

func validateAccordOptionV3Only(opt AccordOption, evidenceByID map[string]EvidenceSlot, roleVoterCount, roleVoterWeight map[string]uint64) error {
	if err := validateOptionBindingV3Only(opt.Binding); err != nil {
		return err
	}
	return validateAccordOption(opt, evidenceByID, roleVoterCount, roleVoterWeight)
}

func (b OptionBinding) validate() error {
	if reason := b.validateReason(); reason != "" {
		return fmt.Errorf("%w: %s", ErrAccordSpec, reason)
	}
	return nil
}

func validateAccordOption(opt AccordOption, evidenceByID map[string]EvidenceSlot, roleVoterCount, roleVoterWeight map[string]uint64) error {
	if !validAccordOptionStrings(opt) {
		return fmt.Errorf("%w: invalid UTF-8 or control character in AccordOption", ErrAccordSpec)
	}
	if !validAccordID(opt.ID) {
		return fmt.Errorf("%w: AccordOption.ID must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec)
	}
	if !validAccordText(opt.Title) {
		return fmt.Errorf("%w: AccordOption %q Title must be 1..4096 trimmed valid UTF-8 bytes", ErrAccordSpec, opt.ID)
	}
	if err := validateOptionGuard(opt.Guard, evidenceByID); err != nil {
		return fmt.Errorf("%w: invalid AccordOption %q Guard", err, opt.ID)
	}
	if err := validateRoleRequirements(opt.ExtraMandatoryRoles, roleVoterCount, roleVoterWeight); err != nil {
		return fmt.Errorf("%w: invalid AccordOption %q ExtraMandatoryRoles", err, opt.ID)
	}
	if reason := opt.Binding.validateReason(); reason != "" {
		return fmt.Errorf("%w: AccordOption %q: %s", ErrAccordSpec, opt.ID, reason)
	}
	return nil
}

func validAccordOptionStrings(opt AccordOption) bool {
	if !validUTF8NoControl(opt.ID) || !validUTF8NoControl(opt.Title) {
		return false
	}
	for _, p := range opt.Guard.AllOf {
		if !validEvidencePredicateStrings(p) {
			return false
		}
	}
	for _, p := range opt.Guard.AnyOf {
		if !validEvidencePredicateStrings(p) {
			return false
		}
	}
	for _, mr := range opt.ExtraMandatoryRoles {
		if !validUTF8NoControl(mr.Role) {
			return false
		}
	}
	return validOptionBindingStrings(opt.Binding)
}

func validEvidencePredicateStrings(p EvidencePredicate) bool {
	if !validUTF8NoControl(p.EvidenceID) || !validUTF8NoControl(string(p.Op)) ||
		!validUTF8NoControl(p.Slot) || !validUTF8NoControl(p.Digest) || !validUTF8NoControl(p.ActorID) {
		return false
	}
	for _, o := range p.Outcomes {
		if !validUTF8NoControl(string(o)) {
			return false
		}
	}
	for _, d := range p.Dispositions {
		if !validUTF8NoControl(d) {
			return false
		}
	}
	return true
}

func validOptionBindingStrings(b OptionBinding) bool {
	if !validUTF8NoControl(string(b.Kind)) || !validUTF8NoControl(b.Disposition) ||
		!validUTF8NoControl(b.ActionHash) || !validUTF8NoControl(b.ParametersHash) {
		return false
	}
	if b.ProtocolSpecV3 != nil {
		if !validUTF8NoControl(b.ProtocolSpecV3.ProtocolID) || !validUTF8NoControl(b.ProtocolSpecV3.Nonce) || !validUTF8NoNUL(b.ProtocolSpecV3.Purpose) {
			return false
		}
	}
	if b.TaskSpec != nil && !validTaskSpecStrings(*b.TaskSpec) {
		return false
	}
	return true
}

func validTaskSpecStrings(t TaskSpec) bool {
	if !validUTF8NoNUL(t.GoalID) || !validUTF8NoNUL(t.Nonce) || !validUTF8NoNUL(t.Purpose) || !validUTF8NoNUL(t.Scope) ||
		!validUTF8NoNUL(t.SpecificationHash) || !validUTF8NoNUL(t.AcceptanceHash) || !validUTF8NoNUL(t.FailurePolicyHash) {
		return false
	}
	for _, o := range t.Outputs {
		if !validUTF8NoNUL(o) {
			return false
		}
	}
	for _, o := range t.FailureOutputs {
		if !validUTF8NoNUL(o) {
			return false
		}
	}
	for _, d := range t.Dependencies {
		if !validUTF8NoNUL(d.Input) || !validUTF8NoNUL(d.TaskID) || !validUTF8NoNUL(d.ProtocolID) ||
			!validUTF8NoNUL(d.Head) || !validUTF8NoNUL(d.Slot) || !validUTF8NoNUL(d.Digest) || !validUTF8NoNUL(string(d.Outcome)) {
			return false
		}
	}
	for _, d := range t.PlannedDependencies {
		if !validUTF8NoNUL(d.Input) || !validUTF8NoNUL(d.TaskID) || !validUTF8NoNUL(d.Slot) || !validUTF8NoNUL(string(d.Outcome)) {
			return false
		}
	}
	if !validTaskGateDependenciesStrings(t.GateDependencies) {
		return false
	}
	return true
}
