package nex

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Validate checks every structural, cryptographic-key, liveness, UTF-8, and
// size invariant on s before canonicalization or hashing.
func (s AccordSpec) Validate() error {
	if !validAccordSpecStrings(s) {
		return fmt.Errorf("%w: invalid UTF-8 or control character in AccordSpec", ErrAccordSpec)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("%w: failed to encode AccordSpec: %v", ErrAccordSpec, err)
	}
	if len(raw) > maxAccordSpecBytes {
		return fmt.Errorf("%w: encoded AccordSpec size (%d) exceeds maximum %d bytes", ErrAccordSpec, len(raw), maxAccordSpecBytes)
	}
	if s.Version != AccordVersion {
		return fmt.Errorf("%w: unsupported Version %d (want %d)", ErrAccordSpec, s.Version, AccordVersion)
	}
	if !validAccordID(s.Nonce) {
		return fmt.Errorf("%w: Nonce must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec)
	}
	if !validAccordText(s.Purpose) {
		return fmt.Errorf("%w: Purpose must be 1..4096 trimmed valid UTF-8 bytes", ErrAccordSpec)
	}
	if !validAccordID(s.Scope) {
		return fmt.Errorf("%w: Scope must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec)
	}
	if !protocolHash(s.PolicyHash) {
		return fmt.Errorf("%w: PolicyHash must be a 64-char lowercase hex SHA-256", ErrAccordSpec)
	}
	if s.AllowProposals {
		if s.ProposalByHeight < 2 {
			return fmt.Errorf("%w: ProposalByHeight (%d) must be >= 2 when AllowProposals is true", ErrAccordSpec, s.ProposalByHeight)
		}
		if s.VoteByHeight <= s.ProposalByHeight {
			return fmt.Errorf("%w: VoteByHeight (%d) must be > ProposalByHeight (%d)", ErrAccordSpec, s.VoteByHeight, s.ProposalByHeight)
		}
		if s.ResolveByHeight <= s.VoteByHeight {
			return fmt.Errorf("%w: ResolveByHeight (%d) must be > VoteByHeight (%d)", ErrAccordSpec, s.ResolveByHeight, s.VoteByHeight)
		}
	} else {
		if s.ProposalByHeight != 0 {
			return fmt.Errorf("%w: ProposalByHeight (%d) must be 0 when AllowProposals is false", ErrAccordSpec, s.ProposalByHeight)
		}
		if s.VoteByHeight < 2 {
			return fmt.Errorf("%w: VoteByHeight (%d) must be >= 2", ErrAccordSpec, s.VoteByHeight)
		}
		if s.ResolveByHeight <= s.VoteByHeight {
			return fmt.Errorf("%w: ResolveByHeight (%d) must be > VoteByHeight (%d)", ErrAccordSpec, s.ResolveByHeight, s.VoteByHeight)
		}
		if len(s.Options) < 1 {
			return fmt.Errorf("%w: Options must not be empty when AllowProposals is false", ErrAccordSpec)
		}
	}
	if len(s.Participants) < 2 || len(s.Participants) > maxAccordParticipants {
		return fmt.Errorf("%w: Participants count (%d) must be in [2, %d]", ErrAccordSpec, len(s.Participants), maxAccordParticipants)
	}
	if len(s.Roles) < 1 || len(s.Roles) > maxAccordRoles {
		return fmt.Errorf("%w: Roles count (%d) must be in [1, %d]", ErrAccordSpec, len(s.Roles), maxAccordRoles)
	}
	if len(s.Evidence) > maxAccordEvidence {
		return fmt.Errorf("%w: Evidence count (%d) exceeds maximum %d", ErrAccordSpec, len(s.Evidence), maxAccordEvidence)
	}
	if len(s.Options) > maxAccordOptions {
		return fmt.Errorf("%w: Options count (%d) exceeds maximum %d", ErrAccordSpec, len(s.Options), maxAccordOptions)
	}
	if s.MaxEvents < minAccordEvents || s.MaxEvents > maxAccordEvents {
		return fmt.Errorf("%w: MaxEvents (%d) must be in [%d, %d]", ErrAccordSpec, s.MaxEvents, minAccordEvents, maxAccordEvents)
	}
	if int(s.MaxEvents) < len(s.Evidence)+2 {
		return fmt.Errorf("%w: MaxEvents (%d) must be >= %d (len(Evidence) + 2)", ErrAccordSpec, s.MaxEvents, len(s.Evidence)+2)
	}

	parties := make(map[string]bool, len(s.Participants))
	signingKeys := make(map[string]bool, len(s.Participants))
	for i, p := range s.Participants {
		if p.Validate() != nil {
			return fmt.Errorf("%w: Participants[%d] invalid public key", ErrAccordSpec, i)
		}
		if parties[p.ID()] {
			return fmt.Errorf("%w: duplicate participant ID at Participants[%d]", ErrAccordSpec, i)
		}
		if signingKeys[string(p.Signing)] {
			return fmt.Errorf("%w: duplicate participant signing key at Participants[%d]", ErrAccordSpec, i)
		}
		parties[p.ID()] = true
		signingKeys[string(p.Signing)] = true
	}

	if err := validateVetoPolicyBasic(s.Rules.Veto, len(s.Evidence)); err != nil {
		return fmt.Errorf("%w: invalid Rules.Veto policy", err)
	}

	grantIDs := make(map[string]bool, len(s.Roles))
	actorPerms := make(map[string]map[AccordPermission]bool, len(s.Participants))
	voters := make(map[string]uint64)
	roleVoterCount := make(map[string]uint64)
	roleVoterWeight := make(map[string]uint64)
	attesterActors := make(map[string]bool)
	resolverActors := make(map[string]bool)
	proposerGrants := 0
	eligibleVetoGrants := 0
	canExpire := false
	var totalWeight uint64

	for i, g := range s.Roles {
		if !validAccordID(g.ID) {
			return fmt.Errorf("%w: Roles[%d].ID must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec, i)
		}
		if grantIDs[g.ID] {
			return fmt.Errorf("%w: duplicate AccordRoleGrant.ID %q at Roles[%d]", ErrAccordSpec, g.ID, i)
		}
		if !parties[g.Actor] {
			return fmt.Errorf("%w: AccordRoleGrant %q Actor is not in Participants", ErrAccordSpec, g.ID)
		}
		if g.Scope != s.Scope {
			return fmt.Errorf("%w: AccordRoleGrant %q Scope does not match AccordSpec.Scope", ErrAccordSpec, g.ID)
		}
		if !protocolHash(g.LimitsHash) {
			return fmt.Errorf("%w: AccordRoleGrant %q LimitsHash must be a 64-char lowercase hex SHA-256", ErrAccordSpec, g.ID)
		}
		if g.ExpiresAtHeight < 2 {
			return fmt.Errorf("%w: AccordRoleGrant %q ExpiresAtHeight (%d) must be >= 2", ErrAccordSpec, g.ID, g.ExpiresAtHeight)
		}
		if g.ExpiresAtHeight > s.ResolveByHeight {
			return fmt.Errorf("%w: AccordRoleGrant %q ExpiresAtHeight (%d) > ResolveByHeight (%d)", ErrAccordSpec, g.ID, g.ExpiresAtHeight, s.ResolveByHeight)
		}
		if !uniqueStrings(g.DomainRoles, maxAccordDomainRoles, validAccordID) {
			return fmt.Errorf("%w: AccordRoleGrant %q DomainRoles must contain at most %d unique valid IDs", ErrAccordSpec, g.ID, maxAccordDomainRoles)
		}
		if len(g.Permissions) == 0 || len(g.Permissions) > 5 {
			return fmt.Errorf("%w: AccordRoleGrant %q Permissions count (%d) must be in [1, 5]", ErrAccordSpec, g.ID, len(g.Permissions))
		}
		grantIDs[g.ID] = true
		if actorPerms[g.Actor] == nil {
			actorPerms[g.Actor] = make(map[AccordPermission]bool, 5)
		}
		seenPerm := make(map[AccordPermission]bool, len(g.Permissions))
		for _, perm := range g.Permissions {
			if !allowedAccordPermission(perm) {
				return fmt.Errorf("%w: AccordRoleGrant %q has unknown permission %s", ErrAccordSpec, g.ID, shortQuote(string(perm)))
			}
			if seenPerm[perm] {
				return fmt.Errorf("%w: AccordRoleGrant %q has duplicate permission %q", ErrAccordSpec, g.ID, perm)
			}
			if actorPerms[g.Actor][perm] {
				return fmt.Errorf("%w: AccordRoleGrant %q duplicates permission %q already granted to actor", ErrAccordSpec, g.ID, perm)
			}
			seenPerm[perm] = true
			actorPerms[g.Actor][perm] = true
		}

		if seenPerm[AccordPermitVote] {
			if g.Weight == 0 {
				return fmt.Errorf("%w: AccordRoleGrant %q with AccordPermitVote must have Weight > 0", ErrAccordSpec, g.ID)
			}
			if g.ExpiresAtHeight <= s.ProposalByHeight {
				return fmt.Errorf("%w: AccordRoleGrant %q ExpiresAtHeight (%d) must be > ProposalByHeight (%d) for AccordPermitVote", ErrAccordSpec, g.ID, g.ExpiresAtHeight, s.ProposalByHeight)
			}
			if g.Weight > maxAccordTotalWeight || totalWeight > maxAccordTotalWeight-g.Weight {
				return fmt.Errorf("%w: AccordRoleGrant %q Weight (%d) exceeds maximum total voting weight", ErrAccordSpec, g.ID, g.Weight)
			}
			totalWeight += g.Weight
			voters[g.Actor] = g.Weight
			for _, dr := range g.DomainRoles {
				roleVoterCount[dr]++
				roleVoterWeight[dr] += g.Weight
			}
		} else if g.Weight != 0 {
			return fmt.Errorf("%w: AccordRoleGrant %q without AccordPermitVote must have Weight == 0 (got %d)", ErrAccordSpec, g.ID, g.Weight)
		}

		if seenPerm[AccordPermitPropose] {
			if !s.AllowProposals {
				return fmt.Errorf("%w: AccordRoleGrant %q grants AccordPermitPropose when AllowProposals is false", ErrAccordSpec, g.ID)
			}
			proposerGrants++
		}
		if seenPerm[AccordPermitAttest] {
			if len(s.Evidence) == 0 {
				return fmt.Errorf("%w: AccordRoleGrant %q grants AccordPermitAttest when Evidence is empty", ErrAccordSpec, g.ID)
			}
			attesterActors[g.Actor] = true
		}
		if seenPerm[AccordPermitVeto] {
			if s.Rules.Veto.Mode == VetoDisabled {
				return fmt.Errorf("%w: AccordRoleGrant %q grants AccordPermitVeto when Rules.Veto.Mode is disabled", ErrAccordSpec, g.ID)
			}
			if g.ExpiresAtHeight <= s.ProposalByHeight {
				return fmt.Errorf("%w: AccordRoleGrant %q ExpiresAtHeight (%d) must be > ProposalByHeight (%d) for AccordPermitVeto", ErrAccordSpec, g.ID, g.ExpiresAtHeight, s.ProposalByHeight)
			}
			if len(s.Rules.Veto.AllowedDomainRoles) == 0 || slicesIntersect(g.DomainRoles, s.Rules.Veto.AllowedDomainRoles) {
				eligibleVetoGrants++
			}
		}
		if seenPerm[AccordPermitResolve] {
			if g.ExpiresAtHeight <= s.VoteByHeight {
				return fmt.Errorf("%w: AccordRoleGrant %q ExpiresAtHeight (%d) must be > VoteByHeight (%d) for AccordPermitResolve", ErrAccordSpec, g.ID, g.ExpiresAtHeight, s.VoteByHeight)
			}
			if g.ExpiresAtHeight == s.ResolveByHeight {
				canExpire = true
			}
			resolverActors[g.Actor] = true
		}
	}

	if len(voters) == 0 {
		return fmt.Errorf("%w: at least one AccordRoleGrant must have AccordPermitVote", ErrAccordSpec)
	}
	if !canExpire {
		return fmt.Errorf("%w: at least one AccordPermitResolve grant must have ExpiresAtHeight == ResolveByHeight (%d)", ErrAccordSpec, s.ResolveByHeight)
	}
	if s.AllowProposals && proposerGrants == 0 {
		return fmt.Errorf("%w: AllowProposals is true but no AccordRoleGrant has AccordPermitPropose", ErrAccordSpec)
	}
	if len(s.Evidence) > 0 && len(attesterActors) == 0 {
		return fmt.Errorf("%w: Evidence is non-empty but no AccordRoleGrant has AccordPermitAttest", ErrAccordSpec)
	}
	if s.Rules.Veto.Mode != VetoDisabled && eligibleVetoGrants == 0 {
		return fmt.Errorf("%w: Rules.Veto is enabled but no eligible AccordPermitVeto grant matches AllowedDomainRoles", ErrAccordSpec)
	}
	if s.Rules.RequireIndependentResolver {
		for actor := range resolverActors {
			perms := actorPerms[actor]
			if perms[AccordPermitPropose] || perms[AccordPermitVote] || perms[AccordPermitVeto] {
				return fmt.Errorf("%w: RequireIndependentResolver violated: resolver actor also holds propose, vote, or veto permission", ErrAccordSpec)
			}
		}
	}

	evidenceByID := make(map[string]EvidenceSlot, len(s.Evidence))
	for i, slot := range s.Evidence {
		if !validAccordID(slot.ID) {
			return fmt.Errorf("%w: Evidence[%d].ID must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec, i)
		}
		if _, dup := evidenceByID[slot.ID]; dup {
			return fmt.Errorf("%w: duplicate EvidenceSlot.ID %q", ErrAccordSpec, slot.ID)
		}
		if err := validateEvidenceSlot(slot, attesterActors); err != nil {
			return fmt.Errorf("%w: invalid EvidenceSlot %q", err, slot.ID)
		}
		evidenceByID[slot.ID] = slot
	}

	if err := validateDecisionRules(s.Rules, uint64(len(voters)), totalWeight, roleVoterCount, roleVoterWeight); err != nil {
		return fmt.Errorf("%w: invalid DecisionRules", err)
	}
	if err := validateSealedAccordSpec(s, parties, actorPerms); err != nil {
		return fmt.Errorf("%w: invalid SealedTally configuration", err)
	}

	optionIDs := make(map[string]bool, len(s.Options))
	for i, opt := range s.Options {
		if !validAccordID(opt.ID) {
			return fmt.Errorf("%w: Options[%d].ID must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec, i)
		}
		if optionIDs[opt.ID] {
			return fmt.Errorf("%w: duplicate AccordOption.ID %q", ErrAccordSpec, opt.ID)
		}
		if err := validateAccordOption(opt, evidenceByID, roleVoterCount, roleVoterWeight); err != nil {
			return err
		}
		optionIDs[opt.ID] = true
	}
	return nil
}

func validateAccordCommandShape(cmd AccordCommand) error {
	if !validAccordID(cmd.RequestID) {
		return fmt.Errorf("%w: AccordCommand.RequestID must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec)
	}
	if cmd.Height == 0 {
		return fmt.Errorf("%w: AccordCommand.Height must be > 0", ErrAccordSpec)
	}
	n := 0
	for _, set := range []bool{
		cmd.Propose != nil,
		cmd.Attest != nil,
		cmd.Vote != nil,
		cmd.Veto != nil,
		cmd.Resolve != nil,
		cmd.Expire != nil,
	} {
		if set {
			n++
		}
	}
	switch cmd.Action {
	case "propose":
		if cmd.Propose == nil {
			return fmt.Errorf("%w: action \"propose\" requires ProposePayload", ErrAccordSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"propose\" must set only ProposePayload (got %d payloads)", ErrAccordSpec, n)
		}
		return nil
	case "attest":
		if cmd.Attest == nil {
			return fmt.Errorf("%w: action \"attest\" requires AttestPayload", ErrAccordSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"attest\" must set only AttestPayload (got %d payloads)", ErrAccordSpec, n)
		}
		if !validAccordID(cmd.Attest.EvidenceID) {
			return fmt.Errorf("%w: AttestPayload.EvidenceID must be 1..128 non-whitespace valid UTF-8 bytes", ErrAccordSpec)
		}
		if (cmd.Attest.Handoff != nil) == (cmd.Attest.Protocol != nil) {
			return fmt.Errorf("%w: AttestPayload must set exactly one of Handoff or Protocol", ErrAccordSpec)
		}
		return nil
	case "vote":
		if cmd.Vote == nil {
			return fmt.Errorf("%w: action \"vote\" requires VotePayload", ErrAccordSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"vote\" must set only VotePayload (got %d payloads)", ErrAccordSpec, n)
		}
		return nil
	case "veto":
		if cmd.Veto == nil {
			return fmt.Errorf("%w: action \"veto\" requires VetoPayload", ErrAccordSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"veto\" must set only VetoPayload (got %d payloads)", ErrAccordSpec, n)
		}
		return nil
	case "resolve":
		if cmd.Resolve == nil {
			return fmt.Errorf("%w: action \"resolve\" requires ResolvePayload", ErrAccordSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"resolve\" must set only ResolvePayload (got %d payloads)", ErrAccordSpec, n)
		}
		return nil
	case "expire":
		if cmd.Expire == nil {
			return fmt.Errorf("%w: action \"expire\" requires ExpirePayload", ErrAccordSpec)
		}
		if n != 1 {
			return fmt.Errorf("%w: action \"expire\" must set only ExpirePayload (got %d payloads)", ErrAccordSpec, n)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown AccordCommand.Action %s", ErrAccordSpec, shortQuote(cmd.Action))
	}
}

func checkAccordCommandSize(cmd AccordCommand) error {
	raw, err := json.Marshal(cmd)
	if err != nil {
		return fmt.Errorf("%w: failed to encode AccordCommand: %v", ErrAccordSpec, err)
	}
	limit := maxAccordCommandBytes
	switch cmd.Action {
	case "attest":
		limit = maxAttestCommandBytes
	case "vote":
		if cmd.Vote != nil && cmd.Vote.Sealed != nil {
			limit = maxSealedCommandBytes
		}
	case "resolve":
		if cmd.Resolve != nil && cmd.Resolve.SealedTally != nil {
			limit = maxSealedCommandBytes
		}
	}
	if len(raw) > limit {
		return fmt.Errorf("%w: encoded %q AccordCommand size (%d) exceeds limit %d bytes", ErrAccordSpec, cmd.Action, len(raw), limit)
	}
	return nil
}

func validAccordID(s string) bool {
	if !utf8.ValidString(s) || len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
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
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return false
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
	case BindingProtocolSpec:
		if b.ProtocolSpec == nil {
			return "OptionBinding(protocol_spec) requires ProtocolSpec"
		}
		if b.TaskSpec != nil || b.Disposition != "" || b.ActionHash != "" || b.ParametersHash != "" {
			return "OptionBinding(protocol_spec) must not set TaskSpec, Disposition, ActionHash, or ParametersHash"
		}
		if b.ProtocolSpec.Version != ProtocolVersionV2 {
			return fmt.Sprintf("OptionBinding(protocol_spec) requires ProtocolVersionV2 (got %d)", b.ProtocolSpec.Version)
		}
		if !validProtocolSpecStrings(*b.ProtocolSpec) {
			return "OptionBinding(protocol_spec) contains invalid UTF-8 or NUL bytes"
		}
		if err := b.ProtocolSpec.validate(); err != nil {
			return fmt.Sprintf("invalid embedded ProtocolSpec: %v", err)
		}
		return ""
	case BindingTaskSpec:
		if b.TaskSpec == nil {
			return "OptionBinding(task_spec) requires TaskSpec"
		}
		if b.ProtocolSpec != nil || b.Disposition != "" || b.ActionHash != "" || b.ParametersHash != "" {
			return "OptionBinding(task_spec) must not set ProtocolSpec, Disposition, ActionHash, or ParametersHash"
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
		if b.ProtocolSpec != nil || b.TaskSpec != nil {
			return "OptionBinding(disposition) must not set ProtocolSpec or TaskSpec"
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

// --- Recursive UTF-8 & NUL/control validators (run BEFORE len/uniqueness/json.Marshal) ---

func validAccordSpecStrings(s AccordSpec) bool {
	if !validUTF8NoControl(s.Nonce) || !validUTF8NoControl(s.Purpose) ||
		!validUTF8NoControl(s.Scope) || !validUTF8NoControl(s.PolicyHash) {
		return false
	}
	for _, g := range s.Roles {
		if !validUTF8NoControl(g.ID) || !validUTF8NoControl(g.Actor) || !validUTF8NoControl(g.Scope) || !validUTF8NoControl(g.LimitsHash) {
			return false
		}
		for _, dr := range g.DomainRoles {
			if !validUTF8NoControl(dr) {
				return false
			}
		}
		for _, perm := range g.Permissions {
			if !validUTF8NoControl(string(perm)) {
				return false
			}
		}
	}
	for _, slot := range s.Evidence {
		if !validUTF8NoControl(slot.ID) || !validUTF8NoControl(string(slot.Kind)) ||
			!validUTF8NoControl(slot.GoalID) || !validUTF8NoControl(slot.TaskID) ||
			!validUTF8NoControl(slot.ExpectedAuthority) || !validUTF8NoControl(slot.ExpectedResultHash) ||
			!validUTF8NoControl(slot.ProtocolID) || !validUTF8NoControl(slot.ExpectedHead) ||
			!validUTF8NoControl(slot.RequiredAttester) {
			return false
		}
	}
	for _, opt := range s.Options {
		if !validAccordOptionStrings(opt) {
			return false
		}
	}
	if !validUTF8NoControl(string(s.Rules.BallotMode)) || !validUTF8NoControl(string(s.Rules.BallotPrivacy)) ||
		!validUTF8NoControl(string(s.Rules.Veto.Mode)) || !validUTF8NoControl(string(s.Rules.TieBreak)) {
		return false
	}
	if !validSealedTallyConfigStrings(s.SealedTally) {
		return false
	}
	for _, mr := range s.Rules.MandatoryRoles {
		if !validUTF8NoControl(mr.Role) {
			return false
		}
	}
	for _, dr := range s.Rules.Veto.AllowedDomainRoles {
		if !validUTF8NoControl(dr) {
			return false
		}
	}
	return true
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
	if b.ProtocolSpec != nil && !validProtocolSpecStrings(*b.ProtocolSpec) {
		return false
	}
	if b.TaskSpec != nil && !validTaskSpecStrings(*b.TaskSpec) {
		return false
	}
	return true
}

func validAccordCommandStrings(cmd AccordCommand) bool {
	if !validUTF8NoControl(cmd.RequestID) || !validUTF8NoControl(cmd.AccordID) || !validUTF8NoControl(cmd.Head) ||
		!validUTF8NoControl(cmd.Actor) || !validUTF8NoControl(cmd.GrantID) || !validUTF8NoControl(cmd.Scope) ||
		!validUTF8NoControl(cmd.Action) {
		return false
	}
	if cmd.Propose != nil && !validAccordOptionStrings(cmd.Propose.Option) {
		return false
	}
	if cmd.Attest != nil {
		if !validUTF8NoControl(cmd.Attest.EvidenceID) {
			return false
		}
		if cmd.Attest.Handoff != nil && !validTaskHandoffStrings(*cmd.Attest.Handoff) {
			return false
		}
		if cmd.Attest.Protocol != nil && !validProtocolBundleStrings(*cmd.Attest.Protocol) {
			return false
		}
	}
	if cmd.Vote != nil {
		if !validUTF8NoControl(cmd.Vote.OptionID) || !validUTF8NoControl(string(cmd.Vote.Position)) || !validUTF8NoControl(cmd.Vote.RationaleHash) {
			return false
		}
		if !validSealedBallotStrings(cmd.Vote.Sealed) {
			return false
		}
	}
	if cmd.Veto != nil {
		if !validUTF8NoControl(cmd.Veto.OptionID) || !validUTF8NoControl(cmd.Veto.ReasonHash) {
			return false
		}
		for _, ev := range cmd.Veto.EvidenceIDs {
			if !validUTF8NoControl(ev) {
				return false
			}
		}
	}
	if cmd.Resolve != nil {
		if !validUTF8NoControl(cmd.Resolve.ReasonHash) || !validSealedTallyProofStrings(cmd.Resolve.SealedTally) {
			return false
		}
	}
	if cmd.Expire != nil && !validUTF8NoControl(cmd.Expire.ReasonHash) {
		return false
	}
	return true
}

func validAccordBundleStrings(b AccordBundle) bool {
	if !validAccordSpecStrings(b.Spec) {
		return false
	}
	for _, e := range b.Events {
		if !validUTF8NoControl(e.ReceiptHash) || !validAccordCommandStrings(e.Command) {
			return false
		}
	}
	return true
}

func validProtocolSpecStrings(s ProtocolSpec) bool {
	if !validUTF8NoNUL(s.Nonce) || !validUTF8NoNUL(s.Purpose) || !validUTF8NoNUL(s.IntendedOutcome) ||
		!validUTF8NoNUL(s.Scope) || !validUTF8NoNUL(s.SpecificationHash) || !validUTF8NoNUL(s.AcceptanceHash) ||
		!validUTF8NoNUL(s.FailurePolicyHash) || !validUTF8NoNUL(s.Initiator) || !validUTF8NoNUL(s.DissentPolicy) ||
		!validUTF8NoNUL(s.TaskID) {
		return false
	}
	for _, g := range s.Roles {
		if !validUTF8NoNUL(g.ID) || !validUTF8NoNUL(g.Actor) || !validUTF8NoNUL(g.Label) ||
			!validUTF8NoNUL(g.Scope) || !validUTF8NoNUL(g.LimitsHash) || !validUTF8NoNUL(g.EvidenceObligation) {
			return false
		}
		for _, perm := range g.Permissions {
			if !validUTF8NoNUL(string(perm)) {
				return false
			}
		}
	}
	for _, r := range s.Resources {
		if !validUTF8NoNUL(r.Resource) {
			return false
		}
	}
	for _, w := range s.RequiredWitnesses {
		if !validUTF8NoNUL(w) {
			return false
		}
	}
	for _, a := range s.Return.SuccessArtifacts {
		if !validUTF8NoNUL(a) {
			return false
		}
	}
	for _, a := range s.Return.FailureArtifacts {
		if !validUTF8NoNUL(a) {
			return false
		}
	}
	for _, d := range s.Return.AllowedDisposition {
		if !validUTF8NoNUL(d) {
			return false
		}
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
	if !validTaskGateDependenciesStrings(t.GateDependencies) {
		return false
	}
	return true
}

func validNamedArtifactsStrings(arts []NamedArtifact) bool {
	for _, a := range arts {
		if !validUTF8NoNUL(a.Name) || !validUTF8NoNUL(a.Ref.Digest) || !validUTF8NoNUL(a.Ref.MediaType) {
			return false
		}
	}
	return true
}

func validProtocolBundleStrings(b ProtocolBundle) bool {
	if !validProtocolSpecStrings(b.Spec) {
		return false
	}
	for _, e := range b.Events {
		if !validUTF8NoNUL(e.ReceiptHash) {
			return false
		}
		c := e.Command
		if !validUTF8NoNUL(c.RequestID) || !validUTF8NoNUL(c.ProtocolID) || !validUTF8NoNUL(c.Head) ||
			!validUTF8NoNUL(c.Actor) || !validUTF8NoNUL(c.GrantID) || !validUTF8NoNUL(c.Scope) || !validUTF8NoNUL(c.Action) {
			return false
		}
		if c.Report != nil {
			if !validUTF8NoNUL(string(c.Report.Outcome)) || !validUTF8NoNUL(c.Report.Stage) || !validUTF8NoNUL(c.Report.ReasonHash) {
				return false
			}
			for _, ev := range c.Report.Evidence {
				if !validUTF8NoNUL(ev) {
					return false
				}
			}
			for _, r := range c.Report.Resources {
				if !validUTF8NoNUL(r.Resource) {
					return false
				}
			}
			for _, bc := range c.Report.BreachClaims {
				if !validUTF8NoNUL(bc.Actor) || !validUTF8NoNUL(bc.EvidenceHash) {
					return false
				}
			}
			if c.Report.Manifest != nil {
				if !validUTF8NoNUL(c.Report.Manifest.MethodHash) ||
					!validNamedArtifactsStrings(c.Report.Manifest.Inputs) ||
					!validNamedArtifactsStrings(c.Report.Manifest.Outputs) {
					return false
				}
				for _, cl := range c.Report.Manifest.Claims {
					if !validUTF8NoNUL(cl) {
						return false
					}
				}
			}
		}
		if c.Review != nil {
			if !validUTF8NoNUL(c.Review.ReportHash) || !validUTF8NoNUL(c.Review.AssessmentHash) {
				return false
			}
		}
		if c.Resolution != nil {
			if !validUTF8NoNUL(c.Resolution.ReportHash) || !validUTF8NoNUL(c.Resolution.Outcome) || !validUTF8NoNUL(c.Resolution.ReasonHash) {
				return false
			}
		}
		if c.Return != nil {
			if !validUTF8NoNUL(c.Return.ResolutionHash) || !validUTF8NoNUL(c.Return.ReviewsHash) ||
				!validUTF8NoNUL(c.Return.Uncertainty) || !validUTF8NoNUL(c.Return.Disposition) {
				return false
			}
			for _, ev := range c.Return.Evidence {
				if !validUTF8NoNUL(ev) {
					return false
				}
			}
			for _, r := range c.Return.Resources {
				if !validUTF8NoNUL(r.Resource) {
					return false
				}
			}
			for _, sa := range c.Return.SafeAssumptions {
				if !validUTF8NoNUL(sa) {
					return false
				}
			}
			for _, art := range c.Return.Artifacts {
				if !validUTF8NoNUL(art.ID) || !validUTF8NoNUL(art.Commitment) || !validUTF8NoNUL(art.ReuseRestrictions) {
					return false
				}
			}
			for _, ss := range c.Return.SuccessorSpecs {
				if !validUTF8NoNUL(ss) {
					return false
				}
			}
		}
		if c.Incomplete != nil {
			if !validUTF8NoNUL(c.Incomplete.ReasonHash) || !validNamedArtifactsStrings(c.Incomplete.Artifacts) {
				return false
			}
			for _, ev := range c.Incomplete.Evidence {
				if !validUTF8NoNUL(ev) {
					return false
				}
			}
		}
	}
	return true
}

func validTaskHandoffStrings(h TaskHandoff) bool {
	if !validTaskSpecStrings(h.Task) || !validProtocolBundleStrings(h.Protocol) {
		return false
	}
	if !validUTF8NoNUL(h.Claim.GoalID) || !validUTF8NoNUL(h.Claim.TaskID) || !validUTF8NoNUL(h.Claim.WorkerID) ||
		!validUTF8NoNUL(h.Claim.RequestID) || !validUTF8NoNUL(h.Claim.ProtocolID) {
		return false
	}
	if !validUTF8NoNUL(h.Result.Lease.GoalID) || !validUTF8NoNUL(h.Result.Lease.TaskID) ||
		!validUTF8NoNUL(h.Result.Lease.ProtocolID) || !validUTF8NoNUL(h.Result.Lease.WorkerID) ||
		!validUTF8NoNUL(h.Result.Lease.RequestID) || !validUTF8NoNUL(h.Result.Head) ||
		!validUTF8NoNUL(string(h.Result.Outcome)) {
		return false
	}
	for _, a := range h.Result.Artifacts {
		if !validUTF8NoNUL(a.Slot) || !validUTF8NoNUL(a.Digest) {
			return false
		}
	}
	return true
}
