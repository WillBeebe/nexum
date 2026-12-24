package nex

import (
	"fmt"

	"github.com/WillBeebe/nexum/v3/nex/internal/govcore"
	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
)

func validAccordID(s string) bool {
	return len(s) >= 1 && len(s) <= 128 && govcore.ValidAccordIdBytes([]byte(s))
}

func validAccordText(s string) bool {
	return len(s) >= 1 && len(s) <= 4096 && govcore.ValidAccordTextBytes([]byte(s))
}

func validAccordSlotName(s string) bool {
	return len(s) >= 1 && len(s) <= 128 && govcore.ValidOperationIdBytes([]byte(s))
}

func validUTF8NoControl(s string) bool {
	return len(s) <= 65536 && govcore.ValidUtf8NoControlBytes([]byte(s))
}

func validUTF8NoNUL(s string) bool {
	return len(s) <= 65536 && govcore.ValidUtf8NoNulBytes([]byte(s))
}

func allowedBindingDisposition(d string) bool {
	return len(d) <= 128 && govcore.AllowedBindingDisposition(d)
}

func (b OptionBinding) evalBinding(v3Only bool) (nexw5.ReasonResult, error) {
	kind := string(b.Kind)
	if len(kind) > 64 {
		kind = "__oversize__"
	}
	req := nexw5.OptionBindingReq{
		V3Only: v3Only, Kind: kind, HasProtocolSpecV3: b.ProtocolSpecV3 != nil, HasTaskSpec: b.TaskSpec != nil,
		DispositionEmpty: b.Disposition == "", ActionHashEmpty: b.ActionHash == "", ParametersHashEmpty: b.ParametersHash == "",
		DispositionAllowed: allowedBindingDisposition(b.Disposition), ActionHashOk: protocolHash(b.ActionHash), ParametersHashOk: protocolHash(b.ParametersHash),
	}
	var embeddedErr error
	if b.Kind == BindingProtocolSpecV3 && b.ProtocolSpecV3 != nil {
		req.ProtocolV3Version = int64(b.ProtocolSpecV3.Version)
		if b.TaskSpec == nil && b.Disposition == "" && b.ActionHash == "" && b.ParametersHash == "" && b.ProtocolSpecV3.Version == ProtocolVersionV3 {
			embeddedErr = b.ProtocolSpecV3.Validate()
			req.ProtocolV3Valid = embeddedErr == nil
		}
	}
	if b.Kind == BindingTaskSpec && b.TaskSpec != nil {
		req.TaskSpecStringsOk, req.TaskSpecGoalIdOk = validTaskSpecStrings(*b.TaskSpec), protocolHash(b.TaskSpec.GoalID)
		if b.ProtocolSpecV3 == nil && b.Disposition == "" && b.ActionHash == "" && b.ParametersHash == "" && req.TaskSpecStringsOk && req.TaskSpecGoalIdOk {
			embeddedErr = b.TaskSpec.validate(b.TaskSpec.GoalID)
			req.TaskSpecValid = embeddedErr == nil
		}
	}
	res, err := nexw5.TryValidateOptionBinding(req)
	if err != nil {
		return nexw5.ReasonResult{Code: 15}, nil
	}
	return res, embeddedErr
}

func (b OptionBinding) reasonForResult(res nexw5.ReasonResult, embeddedErr error) string {
	if res.Ok {
		return ""
	}
	if res.Reason != "" {
		return res.Reason
	}
	switch res.Code {
	case 4:
		return fmt.Sprintf("OptionBinding(protocol_spec_v3) requires ProtocolVersionV3 (got %d)", b.ProtocolSpecV3.Version)
	case 5:
		return fmt.Sprintf("invalid embedded ProtocolSpecV3: %v", embeddedErr)
	case 10:
		return fmt.Sprintf("invalid embedded TaskSpec: %v", embeddedErr)
	case 12:
		return fmt.Sprintf("invalid OptionBinding.Disposition %s (allowed: continue, retry, renegotiate, refuse, hold, remediate)", shortQuote(b.Disposition))
	default:
		return fmt.Sprintf("unknown OptionBinding.Kind %s", shortQuote(string(b.Kind)))
	}
}

func (b OptionBinding) validateReason() string {
	res, embeddedErr := b.evalBinding(false)
	return b.reasonForResult(res, embeddedErr)
}

// validateOptionBindingV3Only validates native V3 option bindings
// (BindingProtocolSpecV3, BindingTaskSpec, BindingDisposition), rejecting
// retired or unknown binding kinds fail-closed.
func validateOptionBindingV3Only(b OptionBinding) error {
	res, embeddedErr := b.evalBinding(true)
	if res.Ok {
		return nil
	}
	if res.Code == 1 {
		return fmt.Errorf("%w: %s", ErrAccordBinding, res.Reason)
	}
	return fmt.Errorf("%w: %s", ErrAccordSpec, b.reasonForResult(res, embeddedErr))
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
