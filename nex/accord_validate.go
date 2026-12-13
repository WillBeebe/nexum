package nex

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	accordPermBitPropose uint8 = 1 << iota
	accordPermBitAttest
	accordPermBitVote
	accordPermBitVeto
	accordPermBitResolve
)

func accordPermissionBit(p AccordPermission) uint8 {
	switch p {
	case AccordPermitPropose:
		return accordPermBitPropose
	case AccordPermitAttest:
		return accordPermBitAttest
	case AccordPermitVote:
		return accordPermBitVote
	case AccordPermitVeto:
		return accordPermBitVeto
	case AccordPermitResolve:
		return accordPermBitResolve
	default:
		return 0
	}
}

type accordSpecIndex struct {
	specID           string
	participantsByID map[string]int
	rolesByID        map[string]int
	evidenceByID     map[string]EvidenceSlot
	roleVoterCount   map[string]uint64
	roleVoterWeight  map[string]uint64
}

// Validate checks every structural, cryptographic-key, liveness, UTF-8, and
// size invariant on s before canonicalization or hashing.
func (s AccordSpec) Validate() error {
	_, err := s.validateAndIndex(false)
	return err
}

func (s AccordSpec) validateAndIndex(needIndex bool) (accordSpecIndex, error) {
	if !validAccordSpecStrings(s) {
		return accordSpecIndex{}, ErrAccordSpec
	}
	raw, err := json.Marshal(s)
	if err != nil || len(raw) > maxAccordSpecBytes {
		return accordSpecIndex{}, ErrAccordSpec
	}
	if s.Version != AccordVersion || !validAccordID(s.Nonce) || !validAccordText(s.Purpose) ||
		!validAccordID(s.Scope) || !protocolHash(s.PolicyHash) {
		return accordSpecIndex{}, ErrAccordSpec
	}
	if s.AllowProposals {
		if s.ProposalByHeight < 2 || s.VoteByHeight <= s.ProposalByHeight || s.ResolveByHeight <= s.VoteByHeight {
			return accordSpecIndex{}, ErrAccordSpec
		}
	} else {
		if s.ProposalByHeight != 0 || s.VoteByHeight < 2 || s.ResolveByHeight <= s.VoteByHeight || len(s.Options) < 1 {
			return accordSpecIndex{}, ErrAccordSpec
		}
	}
	if len(s.Participants) < 2 || len(s.Participants) > maxAccordParticipants ||
		len(s.Roles) < 1 || len(s.Roles) > maxAccordRoles ||
		len(s.Evidence) > maxAccordEvidence || len(s.Options) > maxAccordOptions {
		return accordSpecIndex{}, ErrAccordSpec
	}
	if s.MaxEvents < minAccordEvents || s.MaxEvents > maxAccordEvents || int(s.MaxEvents) < len(s.Evidence)+2 {
		return accordSpecIndex{}, ErrAccordSpec
	}

	parties := make(map[string]int, len(s.Participants))
	signingKeys := make(map[[ed25519.PublicKeySize]byte]struct{}, len(s.Participants))
	for i, p := range s.Participants {
		if p.Validate() != nil {
			return accordSpecIndex{}, ErrAccordSpec
		}
		pid := p.ID()
		var sk [ed25519.PublicKeySize]byte
		copy(sk[:], p.Signing)
		if _, dup := parties[pid]; dup {
			return accordSpecIndex{}, ErrAccordSpec
		}
		if _, dup := signingKeys[sk]; dup {
			return accordSpecIndex{}, ErrAccordSpec
		}
		parties[pid] = i
		signingKeys[sk] = struct{}{}
	}

	if err := validateVetoPolicyBasic(s.Rules.Veto, len(s.Evidence)); err != nil {
		return accordSpecIndex{}, err
	}

	grantIDs := make(map[string]int, len(s.Roles))
	actorPerms := make(map[string]uint8, len(s.Participants))
	roleVoterCount := make(map[string]uint64)
	roleVoterWeight := make(map[string]uint64)
	var attesterActors map[string]bool
	if len(s.Evidence) > 0 {
		attesterActors = make(map[string]bool)
	}
	var voterCount uint64
	proposerGrants := 0
	eligibleVetoGrants := 0
	canExpire := false
	var totalWeight uint64

	for i, g := range s.Roles {
		if !validAccordID(g.ID) || g.Scope != s.Scope ||
			!protocolHash(g.LimitsHash) || g.ExpiresAtHeight < 2 || g.ExpiresAtHeight > s.ResolveByHeight ||
			!uniqueStrings(g.DomainRoles, maxAccordDomainRoles, validAccordID) ||
			len(g.Permissions) == 0 || len(g.Permissions) > 5 {
			return accordSpecIndex{}, ErrAccordSpec
		}
		if _, dup := grantIDs[g.ID]; dup {
			return accordSpecIndex{}, ErrAccordSpec
		}
		if _, ok := parties[g.Actor]; !ok {
			return accordSpecIndex{}, ErrAccordSpec
		}
		grantIDs[g.ID] = i

		var seenPerm uint8
		ap := actorPerms[g.Actor]
		for _, perm := range g.Permissions {
			bit := accordPermissionBit(perm)
			if bit == 0 || (seenPerm&bit) != 0 || (ap&bit) != 0 {
				return accordSpecIndex{}, ErrAccordSpec
			}
			seenPerm |= bit
			ap |= bit
		}
		actorPerms[g.Actor] = ap

		if (seenPerm & accordPermBitVote) != 0 {
			if g.Weight == 0 || g.ExpiresAtHeight <= s.ProposalByHeight {
				return accordSpecIndex{}, ErrAccordSpec
			}
			if g.Weight > maxAccordTotalWeight || totalWeight > maxAccordTotalWeight-g.Weight {
				return accordSpecIndex{}, ErrAccordSpec
			}
			totalWeight += g.Weight
			voterCount++
			for _, dr := range g.DomainRoles {
				roleVoterCount[dr]++
				roleVoterWeight[dr] += g.Weight
			}
		} else if g.Weight != 0 {
			return accordSpecIndex{}, ErrAccordSpec
		}

		if (seenPerm & accordPermBitPropose) != 0 {
			if !s.AllowProposals {
				return accordSpecIndex{}, ErrAccordSpec
			}
			proposerGrants++
		}
		if (seenPerm & accordPermBitAttest) != 0 {
			if len(s.Evidence) == 0 {
				return accordSpecIndex{}, ErrAccordSpec
			}
			attesterActors[g.Actor] = true
		}
		if (seenPerm & accordPermBitVeto) != 0 {
			if s.Rules.Veto.Mode == VetoDisabled || g.ExpiresAtHeight <= s.ProposalByHeight {
				return accordSpecIndex{}, ErrAccordSpec
			}
			if len(s.Rules.Veto.AllowedDomainRoles) == 0 || slicesIntersect(g.DomainRoles, s.Rules.Veto.AllowedDomainRoles) {
				eligibleVetoGrants++
			}
		}
		if (seenPerm & accordPermBitResolve) != 0 {
			if g.ExpiresAtHeight <= s.VoteByHeight {
				return accordSpecIndex{}, ErrAccordSpec
			}
			if g.ExpiresAtHeight == s.ResolveByHeight {
				canExpire = true
			}
		}
	}

	if voterCount == 0 || !canExpire {
		return accordSpecIndex{}, ErrAccordSpec
	}
	if s.AllowProposals && proposerGrants == 0 {
		return accordSpecIndex{}, ErrAccordSpec
	}
	if len(s.Evidence) > 0 && len(attesterActors) == 0 {
		return accordSpecIndex{}, ErrAccordSpec
	}
	if s.Rules.Veto.Mode != VetoDisabled && eligibleVetoGrants == 0 {
		return accordSpecIndex{}, ErrAccordSpec
	}
	if s.Rules.RequireIndependentResolver {
		const conflictMask = accordPermBitPropose | accordPermBitVote | accordPermBitVeto
		for _, perms := range actorPerms {
			if (perms&accordPermBitResolve) != 0 && (perms&conflictMask) != 0 {
				return accordSpecIndex{}, ErrAccordSpec
			}
		}
	}

	evidenceByID := make(map[string]EvidenceSlot, len(s.Evidence))
	for _, slot := range s.Evidence {
		if !validAccordID(slot.ID) {
			return accordSpecIndex{}, ErrAccordSpec
		}
		if _, dup := evidenceByID[slot.ID]; dup {
			return accordSpecIndex{}, ErrAccordSpec
		}
		if err := validateEvidenceSlot(slot, attesterActors); err != nil {
			return accordSpecIndex{}, err
		}
		evidenceByID[slot.ID] = slot
	}

	if err := validateDecisionRules(s.Rules, voterCount, totalWeight, roleVoterCount, roleVoterWeight); err != nil {
		return accordSpecIndex{}, err
	}
	if s.Rules.BallotPrivacy == BallotPrivacySealedPaillier {
		var partiesBool map[string]bool
		var actorPermsMap map[string]map[AccordPermission]bool
		if s.SealedTally != nil {
			ta := s.SealedTally.TallyAuthority
			if _, ok := parties[ta]; ok {
				partiesBool = map[string]bool{ta: true}
			}
			if (actorPerms[ta] & accordPermBitResolve) != 0 {
				actorPermsMap = map[string]map[AccordPermission]bool{
					ta: {AccordPermitResolve: true},
				}
			}
		}
		if err := validateSealedAccordSpec(s, partiesBool, actorPermsMap); err != nil {
			return accordSpecIndex{}, err
		}
	} else if err := validateSealedAccordSpec(s, nil, nil); err != nil {
		return accordSpecIndex{}, err
	}

	optionIDs := make(map[string]bool, len(s.Options))
	for _, opt := range s.Options {
		if !validAccordID(opt.ID) || optionIDs[opt.ID] {
			return accordSpecIndex{}, ErrAccordSpec
		}
		if err := validateAccordOption(opt, evidenceByID, roleVoterCount, roleVoterWeight); err != nil {
			return accordSpecIndex{}, err
		}
		optionIDs[opt.ID] = true
	}

	if !needIndex {
		return accordSpecIndex{}, nil
	}
	return accordSpecIndex{
		specID:           accordSpecIDFromRaw(raw),
		participantsByID: parties,
		rolesByID:        grantIDs,
		evidenceByID:     evidenceByID,
		roleVoterCount:   roleVoterCount,
		roleVoterWeight:  roleVoterWeight,
	}, nil
}

func accordCommandShape(cmd AccordCommand) bool {
	if !validAccordID(cmd.RequestID) || cmd.Height == 0 {
		return false
	}
	n := 0
	if cmd.Propose != nil {
		n++
	}
	if cmd.Attest != nil {
		n++
	}
	if cmd.Vote != nil {
		n++
	}
	if cmd.Veto != nil {
		n++
	}
	if cmd.Resolve != nil {
		n++
	}
	if cmd.Expire != nil {
		n++
	}
	if n != 1 {
		return false
	}
	switch cmd.Action {
	case "propose":
		return cmd.Propose != nil
	case "attest":
		return cmd.Attest != nil && validAccordID(cmd.Attest.EvidenceID) && ((cmd.Attest.Handoff != nil) != (cmd.Attest.Protocol != nil))
	case "vote":
		return cmd.Vote != nil
	case "veto":
		return cmd.Veto != nil
	case "resolve":
		return cmd.Resolve != nil
	case "expire":
		return cmd.Expire != nil
	default:
		return false
	}
}

func accordCommandSizeLimit(cmd AccordCommand) int {
	switch cmd.Action {
	case "attest":
		return maxAttestCommandBytes
	case "vote":
		if cmd.Vote != nil && cmd.Vote.Sealed != nil {
			return maxSealedCommandBytes
		}
	case "resolve":
		if cmd.Resolve != nil && cmd.Resolve.SealedTally != nil {
			return maxSealedCommandBytes
		}
	}
	return maxAccordCommandBytes
}

func checkAccordCommandSize(cmd AccordCommand) error {
	s := getAccordDigestScratch()
	defer putAccordDigestScratch(s)
	raw, err := appendAccordCommandJSON(s.buf[:0], cmd)
	if err != nil {
		return ErrAccordSpec
	}
	s.buf = raw
	if len(raw) > accordCommandSizeLimit(cmd) {
		return ErrAccordSpec
	}
	return nil
}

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
	switch d {
	case "continue", "retry", "renegotiate", "refuse", "hold", "remediate":
		return true
	default:
		return false
	}
}

func (b OptionBinding) validate() error {
	switch b.Kind {
	case BindingProtocolSpec:
		if b.ProtocolSpec == nil || b.TaskSpec != nil || b.Disposition != "" || b.ActionHash != "" || b.ParametersHash != "" {
			return ErrAccordSpec
		}
		if b.ProtocolSpec.Version != ProtocolVersionV2 || !validProtocolSpecStrings(*b.ProtocolSpec) || b.ProtocolSpec.validate() != nil {
			return ErrAccordSpec
		}
		return nil
	case BindingTaskSpec:
		if b.TaskSpec == nil || b.ProtocolSpec != nil || b.Disposition != "" || b.ActionHash != "" || b.ParametersHash != "" {
			return ErrAccordSpec
		}
		if !validTaskSpecStrings(*b.TaskSpec) || !protocolHash(b.TaskSpec.GoalID) || b.TaskSpec.validate(b.TaskSpec.GoalID) != nil {
			return ErrAccordSpec
		}
		return nil
	case BindingDisposition:
		if b.ProtocolSpec != nil || b.TaskSpec != nil || !allowedBindingDisposition(b.Disposition) || !protocolHash(b.ActionHash) {
			return ErrAccordSpec
		}
		if b.ParametersHash != "" && !protocolHash(b.ParametersHash) {
			return ErrAccordSpec
		}
		return nil
	default:
		return ErrAccordSpec
	}
}

func validateAccordOption(opt AccordOption, evidenceByID map[string]EvidenceSlot, roleVoterCount, roleVoterWeight map[string]uint64) error {
	if !validAccordOptionStrings(opt) || !validAccordID(opt.ID) || !validAccordText(opt.Title) {
		return ErrAccordSpec
	}
	if err := validateOptionGuard(opt.Guard, evidenceByID); err != nil {
		return err
	}
	if err := validateRoleRequirements(opt.ExtraMandatoryRoles, roleVoterCount, roleVoterWeight); err != nil {
		return err
	}
	return opt.Binding.validate()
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
		!validUTF8NoNUL(h.Claim.RequestID) || !validUTF8NoNUL(h.Claim.ProtocolID) ||
		!validSubLeaseStrings(h.Claim.ParentLease, h.Claim.Envelope) {
		return false
	}
	if !validUTF8NoNUL(h.Result.Lease.GoalID) || !validUTF8NoNUL(h.Result.Lease.TaskID) ||
		!validUTF8NoNUL(h.Result.Lease.ProtocolID) || !validUTF8NoNUL(h.Result.Lease.WorkerID) ||
		!validUTF8NoNUL(h.Result.Lease.RequestID) || !validUTF8NoNUL(h.Result.Head) ||
		!validUTF8NoNUL(string(h.Result.Outcome)) ||
		!validSubLeaseStrings(h.Result.Lease.ParentLease, h.Result.Lease.Envelope) {
		return false
	}
	for _, a := range h.Result.Artifacts {
		if !validUTF8NoNUL(a.Slot) || !validUTF8NoNUL(a.Digest) {
			return false
		}
	}
	return true
}
