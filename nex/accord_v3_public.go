package nex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// Domain separation prefixes for native V3 Public Accords.
// Public Accords carry plaintext signed ballots with zero HE/Paillier dependency.
const (
	PublicAccordV3SpecDomain         = "nexum/v3/accord-public/spec/v3\x00"
	PublicAccordV3ProposalSignDomain = "nexum/v3/accord-public/propose/v3\x00"
	PublicAccordV3AttestSignDomain   = "nexum/v3/accord-public/attest/v3\x00"
	PublicAccordV3FreezeHashDomain   = "nexum/v3/accord-public/freeze-commitment/v3\x00"
	PublicAccordV3FreezeSignDomain   = "nexum/v3/accord-public/freeze/v3\x00"
	PublicAccordV3BallotSignDomain   = "nexum/v3/accord-public/ballot/v3\x00"
	PublicAccordV3VetoSignDomain     = "nexum/v3/accord-public/veto/v3\x00"
	PublicAccordV3ResolveSignDomain  = "nexum/v3/accord-public/resolve/v3\x00"
	PublicAccordV3ExpireSignDomain   = "nexum/v3/accord-public/expire/v3\x00"
	PublicAccordV3HeadDomain         = "nexum/v3/accord-public/head/v3\x00"
	PublicAccordV3OutcomeHashDomain  = "nexum/v3/accord-public/outcome/v3\x00"
)

var (
	ErrPublicAccordV3Spec      = errors.New("nex: invalid v3 public accord specification")
	ErrPublicAccordV3Phase     = errors.New("nex: illegal v3 public accord phase transition")
	ErrPublicAccordV3Authority = errors.New("nex: unauthorized v3 public accord actor")
	ErrPublicAccordV3Signature = errors.New("nex: invalid v3 public accord signature")
	ErrPublicAccordV3Ballot    = errors.New("nex: invalid v3 public accord ballot")
	ErrPublicAccordV3Veto      = errors.New("nex: invalid v3 public accord veto")
)

// PublicAccordV3Spec configures a native V3 public Accord with attributable
// Ed25519-signed ballots, optional dynamic proposals + freeze commitment,
// native V3 evidence attestations, weighted quorum/margin rules, optional
// bounded vetoes, TieBreakDeadlock default, expiry, and zero sealed provider
// requirement.
type PublicAccordV3Spec struct {
	WireGeneration             int               `json:"wire_generation"`
	WireSchema                 string            `json:"wire_schema"`
	WireKind                   WireKind          `json:"wire_kind"`
	AccordID                   string            `json:"accord_id"`
	Nonce                      string            `json:"nonce,omitempty"`
	Purpose                    string            `json:"purpose"`
	Scope                      string            `json:"scope"`
	PolicyHash                 string            `json:"policy_hash"`
	Privacy                    BallotPrivacy     `json:"privacy,omitempty"`
	Participants               []Public          `json:"participants"`
	AuthorizedProposers        []string          `json:"authorized_proposers,omitempty"`
	AuthorizedAttesters        []string          `json:"authorized_attesters,omitempty"`
	AuthorizedVetoers          []string          `json:"authorized_vetoers,omitempty"`
	FreezeAuthority            string            `json:"freeze_authority,omitempty"`
	ResolveAuthorities         []string          `json:"resolve_authorities"`
	Voters                     []TwoPhaseVoter   `json:"voters"`
	Evidence                   []EvidenceSlot    `json:"evidence,omitempty"`
	GenesisOptions             []AccordOption    `json:"genesis_options,omitempty"`
	AllowProposals             bool              `json:"allow_proposals,omitempty"`
	MinProposals               int               `json:"min_proposals,omitempty"`
	MaxOptions                 int               `json:"max_options"`
	ProposalCloseAt            int64             `json:"proposal_close_at,omitempty"`
	VoteCloseAt                int64             `json:"vote_close_at,omitempty"`
	ResolveByAt                int64             `json:"resolve_by_at,omitempty"`
	BallotMode                 BallotMode        `json:"ballot_mode"`
	AllowBallotRevision        bool              `json:"allow_ballot_revision,omitempty"`
	MinParticipationCount      uint64            `json:"min_participation_count,omitempty"`
	MinParticipationWeight     uint64            `json:"min_participation_weight,omitempty"`
	MinApprovalCount           uint64            `json:"min_approval_count,omitempty"`
	MinApprovalWeight          uint64            `json:"min_approval_weight,omitempty"`
	MinApprovalMarginWeight    uint64            `json:"min_approval_margin_weight,omitempty"`
	MandatoryRoles             []RoleRequirement `json:"mandatory_roles,omitempty"`
	Veto                       VetoPolicy        `json:"veto"`
	TieBreak                   TieBreakPolicy    `json:"tie_break,omitempty"`
	RequireIndependentResolver bool              `json:"require_independent_resolver,omitempty"`
}

func (s PublicAccordV3Spec) effectiveTieBreak() TieBreakPolicy {
	if s.TieBreak == "" {
		return TieBreakDeadlock
	}
	return s.TieBreak
}

func (s PublicAccordV3Spec) effectiveVetoPolicy() VetoPolicy {
	vp := s.Veto
	if vp.Mode == "" {
		vp.Mode = VetoDisabled
	}
	return vp
}

func (s PublicAccordV3Spec) governanceRules() GovernanceRules {
	vp := s.effectiveVetoPolicy()
	return GovernanceRules{
		BallotMode:                 s.BallotMode,
		Privacy:                    BallotPrivacyPublic,
		MinParticipationCount:      s.MinParticipationCount,
		MinParticipationWeight:     s.MinParticipationWeight,
		MinApprovalCount:           s.MinApprovalCount,
		MinApprovalWeight:          s.MinApprovalWeight,
		MinApprovalMarginWeight:    s.MinApprovalMarginWeight,
		MandatoryRoles:             roleReqsToGovernance(s.MandatoryRoles),
		Veto:                       GovernanceVetoPolicy{Mode: vp.Mode, MaxVetoesPerActor: vp.MaxVetoesPerActor, OverrideWeight: vp.OverrideWeight, RequireEvidence: vp.RequireEvidence, AllowedDomainRoles: slices.Clone(vp.AllowedDomainRoles)},
		TieBreak:                   s.effectiveTieBreak(),
		RequireIndependentResolver: s.RequireIndependentResolver,
	}
}

func (s PublicAccordV3Spec) evidenceScope() GovernanceEvidenceScope {
	auth := ""
	if len(s.ResolveAuthorities) > 0 {
		sorted := slices.Clone(s.ResolveAuthorities)
		slices.Sort(sorted)
		auth = sorted[0]
	}
	return GovernanceEvidenceScope{
		GateID:             s.AccordID,
		AuthorityID:        auth,
		Purpose:            s.Purpose,
		ProtocolGeneration: WireGenerationV3,
	}
}

// Validate enforces all structural, V3-identity, authority, voter, veto,
// evidence-slot (V3-only), option-binding (V3-only), and pure governance
// admission invariants on s.
func (s PublicAccordV3Spec) Validate() error {
	if err := ValidateWireHeaderV3(s.WireGeneration, s.WireSchema, s.WireKind, WireKindAccordPublicV3); err != nil {
		return fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, err)
	}
	privacy, err := NormalizeV3BallotPrivacy(s.Privacy, BallotPrivacyPublic)
	if err != nil || privacy != BallotPrivacyPublic {
		return fmt.Errorf("%w: public accord privacy must be %q (got %q)", ErrPublicAccordV3Spec, BallotPrivacyPublic, s.Privacy)
	}
	if !validAccordID(s.AccordID) || !validAccordText(s.Purpose) || !validAccordID(s.Scope) || !protocolHash(s.PolicyHash) {
		return ErrPublicAccordV3Spec
	}
	if s.Nonce != "" && !validAccordID(s.Nonce) {
		return ErrPublicAccordV3Spec
	}
	if len(s.Participants) < 2 || len(s.Participants) > maxAccordParticipants {
		return ErrPublicAccordV3Spec
	}
	parties := make(map[string]Public, len(s.Participants))
	sigKeys := make(map[string]bool, len(s.Participants))
	for _, p := range s.Participants {
		if err := p.Validate(); err != nil {
			return ErrPublicAccordV3Spec
		}
		pid := p.ID()
		if _, dup := parties[pid]; dup || sigKeys[string(p.Signing)] {
			return ErrPublicAccordV3Spec
		}
		parties[pid] = p
		sigKeys[string(p.Signing)] = true
	}

	if len(s.ResolveAuthorities) == 0 || !uniqueStrings(s.ResolveAuthorities, maxAccordParticipants, func(id string) bool {
		_, ok := parties[id]
		return ok
	}) {
		return ErrPublicAccordV3Spec
	}
	if s.AllowProposals {
		if len(s.AuthorizedProposers) == 0 || !uniqueStrings(s.AuthorizedProposers, maxAccordParticipants, func(id string) bool {
			_, ok := parties[id]
			return ok
		}) {
			return ErrPublicAccordV3Spec
		}
		if _, ok := parties[s.FreezeAuthority]; !ok {
			return ErrPublicAccordV3Spec
		}
	} else {
		if len(s.AuthorizedProposers) != 0 || s.MinProposals != 0 || s.ProposalCloseAt != 0 {
			return ErrPublicAccordV3Spec
		}
		if len(s.GenesisOptions) < 1 {
			return ErrPublicAccordV3Spec
		}
	}
	if s.ProposalCloseAt < 0 || s.VoteCloseAt < 0 || s.ResolveByAt < 0 {
		return ErrPublicAccordV3Spec
	}
	if s.ProposalCloseAt > 0 && s.VoteCloseAt > 0 && s.VoteCloseAt <= s.ProposalCloseAt {
		return ErrPublicAccordV3Spec
	}
	if s.VoteCloseAt > 0 && s.ResolveByAt > 0 && s.ResolveByAt <= s.VoteCloseAt {
		return ErrPublicAccordV3Spec
	}
	if s.MaxOptions < 1 || s.MaxOptions > maxAccordOptions {
		return ErrPublicAccordV3Spec
	}
	if s.MinProposals < 0 || s.MinProposals+len(s.GenesisOptions) < 1 || s.MinProposals+len(s.GenesisOptions) > s.MaxOptions {
		return ErrPublicAccordV3Spec
	}

	attesterSet := make(map[string]bool)
	if len(s.AuthorizedAttesters) > 0 {
		if !uniqueStrings(s.AuthorizedAttesters, maxAccordParticipants, func(id string) bool {
			_, ok := parties[id]
			return ok
		}) {
			return ErrPublicAccordV3Spec
		}
		for _, id := range s.AuthorizedAttesters {
			attesterSet[id] = true
		}
	} else {
		for id := range parties {
			attesterSet[id] = true
		}
	}

	if len(s.Voters) == 0 || len(s.Voters) > maxAccordParticipants {
		return ErrPublicAccordV3Spec
	}
	govVoters := make([]GovernanceVoter, len(s.Voters))
	roleCount := make(map[string]uint64)
	roleWeight := make(map[string]uint64)
	voterSet := make(map[string]TwoPhaseVoter, len(s.Voters))
	for i, v := range s.Voters {
		if _, ok := parties[v.Actor]; !ok {
			return ErrPublicAccordV3Spec
		}
		if _, dup := voterSet[v.Actor]; dup || v.Weight == 0 || !uniqueStrings(v.DomainRoles, maxAccordDomainRoles, validAccordID) {
			return ErrPublicAccordV3Spec
		}
		voterSet[v.Actor] = v
		govVoters[i] = GovernanceVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: v.DomainRoles}
		for _, dr := range v.DomainRoles {
			roleCount[dr]++
			roleWeight[dr] += v.Weight
		}
	}

	vp := s.effectiveVetoPolicy()
	vetoSet := make(map[string]bool)
	if vp.Mode == VetoDisabled {
		if len(s.AuthorizedVetoers) != 0 {
			return ErrPublicAccordV3Spec
		}
	} else {
		if len(s.AuthorizedVetoers) > 0 {
			if !uniqueStrings(s.AuthorizedVetoers, maxAccordParticipants, func(id string) bool {
				_, ok := parties[id]
				return ok
			}) {
				return ErrPublicAccordV3Spec
			}
			for _, id := range s.AuthorizedVetoers {
				vetoSet[id] = true
			}
		} else {
			for id := range voterSet {
				vetoSet[id] = true
			}
		}
		eligibleVetoers := 0
		for id := range vetoSet {
			if len(vp.AllowedDomainRoles) == 0 {
				eligibleVetoers++
				continue
			}
			if v, ok := voterSet[id]; ok && slicesIntersect(v.DomainRoles, vp.AllowedDomainRoles) {
				eligibleVetoers++
			}
		}
		if eligibleVetoers == 0 {
			return ErrPublicAccordV3Spec
		}
	}

	if s.RequireIndependentResolver {
		for _, rID := range s.ResolveAuthorities {
			if _, isVoter := voterSet[rID]; isVoter || vetoSet[rID] || slices.Contains(s.AuthorizedProposers, rID) {
				return ErrPublicAccordV3Spec
			}
		}
	}

	if len(s.Evidence) > maxAccordEvidence {
		return ErrPublicAccordV3Spec
	}
	evidenceByID := make(map[string]EvidenceSlot, len(s.Evidence))
	slotIDs := make([]string, len(s.Evidence))
	for i, slot := range s.Evidence {
		if _, dup := evidenceByID[slot.ID]; dup {
			return ErrPublicAccordV3Spec
		}
		if err := validateEvidenceSlotV3Only(slot, attesterSet); err != nil {
			return fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, err)
		}
		evidenceByID[slot.ID] = slot
		slotIDs[i] = slot.ID
	}

	govOpts := make([]GovernanceOption, len(s.GenesisOptions))
	seenOpt := make(map[string]bool, len(s.GenesisOptions))
	for i, opt := range s.GenesisOptions {
		if seenOpt[opt.ID] {
			return ErrPublicAccordV3Spec
		}
		if err := validateAccordOptionV3Only(opt, evidenceByID, roleCount, roleWeight); err != nil {
			return fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, err)
		}
		seenOpt[opt.ID] = true
		govOpts[i] = accordOptionToGovernance(opt)
	}

	if err := ValidateGovernanceAdmission(s.governanceRules(), govVoters, govOpts, slotIDs); err != nil {
		return fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, err)
	}
	return nil
}

// SpecDigest returns the canonical domain-separated SHA-256 digest of ALL
// fields of s (order-independent over set-valued fields).
func (s PublicAccordV3Spec) SpecDigest() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(PublicAccordV3SpecDomain))
	writeTwoPhaseUint64(h, uint64(s.WireGeneration))
	writeTwoPhaseLenField(h, []byte(s.WireSchema))
	writeTwoPhaseLenField(h, []byte(s.WireKind))
	writeTwoPhaseLenField(h, []byte(s.AccordID))
	writeTwoPhaseLenField(h, []byte(s.Nonce))
	writeTwoPhaseLenField(h, []byte(s.Purpose))
	writeTwoPhaseLenField(h, []byte(s.Scope))
	writeTwoPhaseLenField(h, []byte(s.PolicyHash))
	writeTwoPhaseLenField(h, []byte(BallotPrivacyPublic))

	parts := make([]Public, len(s.Participants))
	for i, p := range s.Participants {
		parts[i] = clonePublic(p)
	}
	slices.SortFunc(parts, func(a, b Public) int { return strings.Compare(a.ID(), b.ID()) })
	writeTwoPhaseUint64(h, uint64(len(parts)))
	for _, p := range parts {
		writeTwoPhaseLenField(h, []byte(p.ID()))
		writeTwoPhaseLenField(h, p.Signing)
		writeTwoPhaseLenField(h, p.Encryption)
	}

	writeSortedStringSet := func(ss []string) {
		cp := slices.Clone(ss)
		slices.Sort(cp)
		writeTwoPhaseUint64(h, uint64(len(cp)))
		for _, v := range cp {
			writeTwoPhaseLenField(h, []byte(v))
		}
	}
	writeSortedStringSet(s.AuthorizedProposers)
	writeSortedStringSet(s.AuthorizedAttesters)
	writeSortedStringSet(s.AuthorizedVetoers)
	writeTwoPhaseLenField(h, []byte(s.FreezeAuthority))
	writeSortedStringSet(s.ResolveAuthorities)

	voters := make([]TwoPhaseVoter, len(s.Voters))
	for i, v := range s.Voters {
		dr := slices.Clone(v.DomainRoles)
		slices.Sort(dr)
		voters[i] = TwoPhaseVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: dr}
	}
	slices.SortFunc(voters, func(a, b TwoPhaseVoter) int { return strings.Compare(a.Actor, b.Actor) })
	writeTwoPhaseUint64(h, uint64(len(voters)))
	for _, v := range voters {
		writeTwoPhaseLenField(h, []byte(v.Actor))
		writeTwoPhaseUint64(h, v.Weight)
		writeSortedStringSet(v.DomainRoles)
	}

	ev := slices.Clone(s.Evidence)
	slices.SortFunc(ev, func(a, b EvidenceSlot) int { return strings.Compare(a.ID, b.ID) })
	writeTwoPhaseUint64(h, uint64(len(ev)))
	for _, slot := range ev {
		raw, err := json.Marshal(slot)
		if err != nil {
			return "", err
		}
		writeTwoPhaseLenField(h, raw)
	}

	genOpts := make([]AccordOption, len(s.GenesisOptions))
	for i, opt := range s.GenesisOptions {
		genOpts[i] = cloneAccordOption(opt)
	}
	slices.SortFunc(genOpts, func(a, b AccordOption) int { return strings.Compare(a.ID, b.ID) })
	writeTwoPhaseUint64(h, uint64(len(genOpts)))
	for _, opt := range genOpts {
		raw, err := json.Marshal(opt)
		if err != nil {
			return "", err
		}
		writeTwoPhaseLenField(h, raw)
	}

	writeBool := func(b bool) {
		if b {
			_, _ = h.Write([]byte{1})
		} else {
			_, _ = h.Write([]byte{0})
		}
	}
	writeBool(s.AllowProposals)
	writeTwoPhaseUint64(h, uint64(s.MinProposals))
	writeTwoPhaseUint64(h, uint64(s.MaxOptions))
	writeTwoPhaseUint64(h, uint64(s.ProposalCloseAt))
	writeTwoPhaseUint64(h, uint64(s.VoteCloseAt))
	writeTwoPhaseUint64(h, uint64(s.ResolveByAt))
	writeTwoPhaseLenField(h, []byte(s.BallotMode))
	writeBool(s.AllowBallotRevision)
	writeTwoPhaseUint64(h, s.MinParticipationCount)
	writeTwoPhaseUint64(h, s.MinParticipationWeight)
	writeTwoPhaseUint64(h, s.MinApprovalCount)
	writeTwoPhaseUint64(h, s.MinApprovalWeight)
	writeTwoPhaseUint64(h, s.MinApprovalMarginWeight)

	roles := slices.Clone(s.MandatoryRoles)
	slices.SortFunc(roles, func(a, b RoleRequirement) int { return strings.Compare(a.Role, b.Role) })
	writeTwoPhaseUint64(h, uint64(len(roles)))
	for _, r := range roles {
		writeTwoPhaseLenField(h, []byte(r.Role))
		writeTwoPhaseUint64(h, r.MinApprovals)
		writeTwoPhaseUint64(h, r.MinWeight)
	}

	vp := s.effectiveVetoPolicy()
	writeTwoPhaseLenField(h, []byte(vp.Mode))
	writeTwoPhaseUint64(h, uint64(vp.MaxVetoesPerActor))
	writeTwoPhaseUint64(h, vp.OverrideWeight)
	writeBool(vp.RequireEvidence)
	writeSortedStringSet(vp.AllowedDomainRoles)
	writeTwoPhaseLenField(h, []byte(s.effectiveTieBreak()))
	writeBool(s.RequireIndependentResolver)

	return hex.EncodeToString(h.Sum(nil)), nil
}

// --- Native V3 Public Accord Signed Artifacts ---

type PublicAccordV3Proposal struct {
	WireGeneration int          `json:"wire_generation"`
	WireSchema     string       `json:"wire_schema"`
	WireKind       WireKind     `json:"wire_kind"`
	AccordID       string       `json:"accord_id"`
	SpecDigest     string       `json:"spec_digest"`
	ProposalSeq    uint64       `json:"proposal_seq"`
	ProposerID     string       `json:"proposer_id"`
	Option         AccordOption `json:"option"`
	ProposedAt     int64        `json:"proposed_at"`
	Signature      []byte       `json:"signature"`
}

type publicProposalV3SignPayload struct {
	WireGeneration int          `json:"wire_generation"`
	WireSchema     string       `json:"wire_schema"`
	WireKind       WireKind     `json:"wire_kind"`
	AccordID       string       `json:"accord_id"`
	SpecDigest     string       `json:"spec_digest"`
	ProposalSeq    uint64       `json:"proposal_seq"`
	ProposerID     string       `json:"proposer_id"`
	Option         AccordOption `json:"option"`
	ProposedAt     int64        `json:"proposed_at"`
}

type PublicAccordV3Attest struct {
	WireGeneration int           `json:"wire_generation"`
	WireSchema     string        `json:"wire_schema"`
	WireKind       WireKind      `json:"wire_kind"`
	AccordID       string        `json:"accord_id"`
	SpecDigest     string        `json:"spec_digest"`
	AttesterID     string        `json:"attester_id"`
	Height         uint64        `json:"height"`
	Payload        AttestPayload `json:"payload"`
	Signature      []byte        `json:"signature"`
}

type publicAttestV3SignPayload struct {
	WireGeneration int           `json:"wire_generation"`
	WireSchema     string        `json:"wire_schema"`
	WireKind       WireKind      `json:"wire_kind"`
	AccordID       string        `json:"accord_id"`
	SpecDigest     string        `json:"spec_digest"`
	AttesterID     string        `json:"attester_id"`
	Height         uint64        `json:"height"`
	Payload        AttestPayload `json:"payload"`
}

type PublicAccordV3Freeze struct {
	WireGeneration   int            `json:"wire_generation"`
	WireSchema       string         `json:"wire_schema"`
	WireKind         WireKind       `json:"wire_kind"`
	AccordID         string         `json:"accord_id"`
	SpecDigest       string         `json:"spec_digest"`
	FreezeAuthority  string         `json:"freeze_authority"`
	Options          []AccordOption `json:"options"`
	ProposalCount    int            `json:"proposal_count"`
	FreezeTimestamp  int64          `json:"freeze_timestamp"`
	CommitmentDigest string         `json:"commitment_digest"`
	Signature        []byte         `json:"signature"`
}

type publicFreezeV3SignPayload struct {
	WireGeneration   int      `json:"wire_generation"`
	WireSchema       string   `json:"wire_schema"`
	WireKind         WireKind `json:"wire_kind"`
	AccordID         string   `json:"accord_id"`
	SpecDigest       string   `json:"spec_digest"`
	FreezeAuthority  string   `json:"freeze_authority"`
	ProposalCount    int      `json:"proposal_count"`
	FreezeTimestamp  int64    `json:"freeze_timestamp"`
	CommitmentDigest string   `json:"commitment_digest"`
}

// PublicBallotChoice pairs one frozen OptionID with the voter's attributable position.
type PublicBallotChoice struct {
	OptionID string         `json:"option_id"`
	Position BallotPosition `json:"position"`
}

// PublicAccordV3Ballot is the distinct plaintext signed ballot body for native
// V3 public Accords. It carries zero ciphertexts, zero Paillier keys, and zero
// HE provider dependencies, and binds the voter's attributable choices to the
// current frozen proposal state digest.
type PublicAccordV3Ballot struct {
	WireGeneration      int                  `json:"wire_generation"`
	WireSchema          string               `json:"wire_schema"`
	WireKind            WireKind             `json:"wire_kind"`
	AccordID            string               `json:"accord_id"`
	SpecDigest          string               `json:"spec_digest"`
	ProposalStateDigest string               `json:"proposal_state_digest"`
	VoterID             string               `json:"voter_id"`
	Revision            uint64               `json:"revision"`
	Choices             []PublicBallotChoice `json:"choices"`
	RationaleHash       string               `json:"rationale_hash"`
	CastAt              int64                `json:"cast_at"`
	Signature           []byte               `json:"signature"`
}

type publicBallotV3SignPayload struct {
	WireGeneration      int                  `json:"wire_generation"`
	WireSchema          string               `json:"wire_schema"`
	WireKind            WireKind             `json:"wire_kind"`
	AccordID            string               `json:"accord_id"`
	SpecDigest          string               `json:"spec_digest"`
	ProposalStateDigest string               `json:"proposal_state_digest"`
	VoterID             string               `json:"voter_id"`
	Revision            uint64               `json:"revision"`
	Choices             []PublicBallotChoice `json:"choices"`
	RationaleHash       string               `json:"rationale_hash"`
	CastAt              int64                `json:"cast_at"`
}

// PublicAccordV3Veto is a signed bounded veto on a native V3 public Accord.
type PublicAccordV3Veto struct {
	WireGeneration      int      `json:"wire_generation"`
	WireSchema          string   `json:"wire_schema"`
	WireKind            WireKind `json:"wire_kind"`
	AccordID            string   `json:"accord_id"`
	SpecDigest          string   `json:"spec_digest"`
	ProposalStateDigest string   `json:"proposal_state_digest"`
	VetoerID            string   `json:"vetoer_id"`
	OptionID            string   `json:"option_id"`
	ReasonHash          string   `json:"reason_hash"`
	EvidenceIDs         []string `json:"evidence_ids,omitempty"`
	VetoedAt            int64    `json:"vetoed_at"`
	Signature           []byte   `json:"signature"`
}

type publicVetoV3SignPayload struct {
	WireGeneration      int      `json:"wire_generation"`
	WireSchema          string   `json:"wire_schema"`
	WireKind            WireKind `json:"wire_kind"`
	AccordID            string   `json:"accord_id"`
	SpecDigest          string   `json:"spec_digest"`
	ProposalStateDigest string   `json:"proposal_state_digest"`
	VetoerID            string   `json:"vetoer_id"`
	OptionID            string   `json:"option_id"`
	ReasonHash          string   `json:"reason_hash"`
	EvidenceIDs         []string `json:"evidence_ids,omitempty"`
	VetoedAt            int64    `json:"vetoed_at"`
}

// PublicAccordV3Outcome records the signed terminal decided, deadlocked, or
// expired result of a native V3 public Accord.
type PublicAccordV3Outcome struct {
	WireGeneration        int                    `json:"wire_generation"`
	WireSchema            string                 `json:"wire_schema"`
	WireKind              WireKind               `json:"wire_kind"`
	AccordID              string                 `json:"accord_id"`
	SpecDigest            string                 `json:"spec_digest"`
	ProposalStateDigest   string                 `json:"proposal_state_digest"`
	Phase                 AccordPhase            `json:"phase"`
	WinningOptionID       string                 `json:"winning_option_id,omitempty"`
	WinningBinding        *OptionBinding         `json:"winning_binding,omitempty"`
	WinningCommitment     string                 `json:"winning_commitment,omitempty"`
	ParticipatingCount    uint64                 `json:"participating_count"`
	ParticipatingWeight   uint64                 `json:"participating_weight"`
	Tallies               []OptionTally          `json:"tallies,omitempty"`
	WinningOptionDissents []RecordedVote         `json:"winning_option_dissents,omitempty"`
	WinningOptionVetoes   []RecordedVeto         `json:"winning_option_vetoes,omitempty"`
	EvidenceSummary       []VerifiedEvidenceFact `json:"evidence_summary,omitempty"`
	DeadlockReason        DeadlockReason         `json:"deadlock_reason,omitempty"`
	TiedOptionIDs         []string               `json:"tied_option_ids,omitempty"`
	ResolvedBy            string                 `json:"resolved_by"`
	ResolvedAt            int64                  `json:"resolved_at"`
	ReasonHash            string                 `json:"reason_hash"`
	OutcomeHash           string                 `json:"outcome_hash"`
	Head                  string                 `json:"head"`
	Signature             []byte                 `json:"signature"`
}

type publicOutcomeV3SignPayload struct {
	WireGeneration        int                    `json:"wire_generation"`
	WireSchema            string                 `json:"wire_schema"`
	WireKind              WireKind               `json:"wire_kind"`
	AccordID              string                 `json:"accord_id"`
	SpecDigest            string                 `json:"spec_digest"`
	ProposalStateDigest   string                 `json:"proposal_state_digest"`
	Phase                 AccordPhase            `json:"phase"`
	WinningOptionID       string                 `json:"winning_option_id,omitempty"`
	WinningBinding        *OptionBinding         `json:"winning_binding,omitempty"`
	WinningCommitment     string                 `json:"winning_commitment,omitempty"`
	ParticipatingCount    uint64                 `json:"participating_count"`
	ParticipatingWeight   uint64                 `json:"participating_weight"`
	Tallies               []OptionTally          `json:"tallies,omitempty"`
	WinningOptionDissents []RecordedVote         `json:"winning_option_dissents,omitempty"`
	WinningOptionVetoes   []RecordedVeto         `json:"winning_option_vetoes,omitempty"`
	EvidenceSummary       []VerifiedEvidenceFact `json:"evidence_summary,omitempty"`
	DeadlockReason        DeadlockReason         `json:"deadlock_reason,omitempty"`
	TiedOptionIDs         []string               `json:"tied_option_ids,omitempty"`
	ResolvedBy            string                 `json:"resolved_by"`
	ResolvedAt            int64                  `json:"resolved_at"`
	ReasonHash            string                 `json:"reason_hash"`
	OutcomeHash           string                 `json:"outcome_hash"`
	Head                  string                 `json:"head"`
}

// PublicAccordV3Bundle is the self-contained pure-public offline-verifiable
// transcript of a native V3 public Accord.
type PublicAccordV3Bundle struct {
	WireGeneration int                      `json:"wire_generation"`
	WireSchema     string                   `json:"wire_schema"`
	WireKind       WireKind                 `json:"wire_kind"`
	Spec           PublicAccordV3Spec       `json:"spec"`
	Proposals      []PublicAccordV3Proposal `json:"proposals,omitempty"`
	Attests        []PublicAccordV3Attest   `json:"attests,omitempty"`
	Freeze         *PublicAccordV3Freeze    `json:"freeze,omitempty"`
	Ballots        []PublicAccordV3Ballot   `json:"ballots,omitempty"`
	Vetoes         []PublicAccordV3Veto     `json:"vetoes,omitempty"`
	Outcome        *PublicAccordV3Outcome   `json:"outcome,omitempty"`
}

// PublicAccordV3View is the detached verified projection of a PublicAccordV3.
type PublicAccordV3View struct {
	AccordID            string
	SpecDigest          string
	ProposalStateDigest string
	Head                string
	Phase               AccordPhase
	ProposalsOpen       bool
	Options             []AccordOption
	Evidence            []VerifiedEvidenceFact
	VerifiedFacts       *GovernanceEvidenceSet
	Decision            GovernanceDecision
	Outcome             *PublicAccordV3Outcome
}

// PublicAccordV3 manages a native V3 public Accord lifecycle with zero HE or
// sealed provider dependency.
type PublicAccordV3 struct {
	mu                  sync.Mutex
	spec                PublicAccordV3Spec
	specDigest          string
	scope               GovernanceEvidenceScope
	phase               AccordPhase
	proposalsOpen       bool
	proposalStateDigest string
	participants        map[string]Public
	proposers           map[string]bool
	attesters           map[string]bool
	vetoers             map[string]bool
	resolvers           map[string]bool
	voters              map[string]TwoPhaseVoter
	evidenceByID        map[string]EvidenceSlot
	roleVoterCount      map[string]uint64
	roleVoterWeight     map[string]uint64
	sodCtx              TrustedSoDContextV3

	options        []AccordOption
	optionIDs      map[string]bool
	proposals      []PublicAccordV3Proposal
	attests        []PublicAccordV3Attest
	govFacts       map[string]GovernanceEvidenceFact
	verifiedFacts  map[string]VerifiedEvidenceFact
	freeze         *PublicAccordV3Freeze
	ballots        []PublicAccordV3Ballot
	latestBallot   map[string]PublicAccordV3Ballot
	vetoes         []PublicAccordV3Veto
	vetoCountActor map[string]uint32
	vetoByPair     map[string]bool
	outcome        *PublicAccordV3Outcome
}

// NewPublicAccordV3 validates spec and initializes a native V3 public Accord.
// Fixed-option specs (AllowProposals == false) freeze genesis options
// immediately and enter voting; dynamic-proposal specs start in proposals-open.
func NewPublicAccordV3(spec PublicAccordV3Spec) (*PublicAccordV3, error) {
	cp := clonePublicAccordV3Spec(spec)
	if cp.WireGeneration == 0 {
		cp.WireGeneration = WireGenerationV3
	}
	if cp.WireSchema == "" {
		cp.WireSchema = WireSchemaV3
	}
	if cp.WireKind == "" {
		cp.WireKind = WireKindAccordPublicV3
	}
	if cp.Privacy == "" {
		cp.Privacy = BallotPrivacyPublic
	}
	if cp.Veto.Mode == "" {
		cp.Veto.Mode = VetoDisabled
	}
	if err := cp.Validate(); err != nil {
		return nil, err
	}
	specDigest, err := cp.SpecDigest()
	if err != nil {
		return nil, err
	}

	participants := make(map[string]Public, len(cp.Participants))
	for _, p := range cp.Participants {
		participants[p.ID()] = clonePublic(p)
	}
	proposers := make(map[string]bool, len(cp.AuthorizedProposers))
	for _, id := range cp.AuthorizedProposers {
		proposers[id] = true
	}
	attesters := make(map[string]bool)
	if len(cp.AuthorizedAttesters) > 0 {
		for _, id := range cp.AuthorizedAttesters {
			attesters[id] = true
		}
	} else {
		for id := range participants {
			attesters[id] = true
		}
	}
	resolvers := make(map[string]bool, len(cp.ResolveAuthorities))
	for _, id := range cp.ResolveAuthorities {
		resolvers[id] = true
	}
	voters := make(map[string]TwoPhaseVoter, len(cp.Voters))
	roleCount := make(map[string]uint64)
	roleWeight := make(map[string]uint64)
	for _, v := range cp.Voters {
		cv := TwoPhaseVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: slices.Clone(v.DomainRoles)}
		slices.Sort(cv.DomainRoles)
		voters[v.Actor] = cv
		for _, dr := range cv.DomainRoles {
			roleCount[dr]++
			roleWeight[dr] += cv.Weight
		}
	}
	vetoers := make(map[string]bool)
	if cp.effectiveVetoPolicy().Mode != VetoDisabled {
		if len(cp.AuthorizedVetoers) > 0 {
			for _, id := range cp.AuthorizedVetoers {
				vetoers[id] = true
			}
		} else {
			for id := range voters {
				vetoers[id] = true
			}
		}
	}
	evidenceByID := make(map[string]EvidenceSlot, len(cp.Evidence))
	for _, slot := range cp.Evidence {
		evidenceByID[slot.ID] = slot
	}
	opts := make([]AccordOption, len(cp.GenesisOptions))
	optIDs := make(map[string]bool, len(cp.GenesisOptions))
	for i, o := range cp.GenesisOptions {
		opts[i] = cloneAccordOption(o)
		optIDs[o.ID] = true
	}

	var propStateDigest string
	proposalsOpen := cp.AllowProposals
	if !proposalsOpen {
		slices.SortFunc(opts, func(a, b AccordOption) int { return strings.Compare(a.ID, b.ID) })
		propStateDigest, err = ComputePublicAccordV3ProposalStateDigest(cp.AccordID, specDigest, opts, 0, 0)
		if err != nil {
			return nil, err
		}
	}

	return &PublicAccordV3{
		spec:                cp,
		specDigest:          specDigest,
		scope:               cp.evidenceScope(),
		phase:               AccordPhaseOpen,
		proposalsOpen:       proposalsOpen,
		proposalStateDigest: propStateDigest,
		participants:        participants,
		proposers:           proposers,
		attesters:           attesters,
		vetoers:             vetoers,
		resolvers:           resolvers,
		voters:              voters,
		evidenceByID:        evidenceByID,
		roleVoterCount:      roleCount,
		roleVoterWeight:     roleWeight,
		options:             opts,
		optionIDs:           optIDs,
		govFacts:            make(map[string]GovernanceEvidenceFact),
		verifiedFacts:       make(map[string]VerifiedEvidenceFact),
		latestBallot:        make(map[string]PublicAccordV3Ballot),
		vetoCountActor:      make(map[string]uint32),
		vetoByPair:          make(map[string]bool),
	}, nil
}

// SetTrustedSoDContext binds trusted SoD policy context used when attesting V3 evidence.
func (a *PublicAccordV3) SetTrustedSoDContext(ctx TrustedSoDContextV3) {
	a.mu.Lock()
	a.sodCtx = ctx
	a.mu.Unlock()
}

// ProposalStateDigest returns the current frozen options digest (empty while proposals are open).
func (a *PublicAccordV3) ProposalStateDigest() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.proposalStateDigest
}

// ProposeOption signs and appends a Phase-1 candidate option while proposals are open.
func (a *PublicAccordV3) ProposeOption(proposer Identity, opt AccordOption, proposedAt int64) (PublicAccordV3Proposal, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != AccordPhaseOpen || !a.proposalsOpen {
		return PublicAccordV3Proposal{}, ErrPublicAccordV3Phase
	}
	if proposedAt <= 0 || proposedAt > MaxSafeJSONInt || (a.spec.ProposalCloseAt > 0 && proposedAt >= a.spec.ProposalCloseAt) {
		return PublicAccordV3Proposal{}, ErrTwoPhaseProposalWindow
	}
	pub, err := proposer.Public()
	if err != nil {
		return PublicAccordV3Proposal{}, fmt.Errorf("%w: %v", ErrPublicAccordV3Signature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || !a.proposers[pub.ID()] {
		return PublicAccordV3Proposal{}, ErrPublicAccordV3Authority
	}
	if len(a.options) >= a.spec.MaxOptions {
		return PublicAccordV3Proposal{}, ErrTwoPhaseProposalWindow
	}
	if err := validateAccordOptionV3Only(opt, a.evidenceByID, a.roleVoterCount, a.roleVoterWeight); err != nil {
		return PublicAccordV3Proposal{}, fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, err)
	}
	if a.optionIDs[opt.ID] {
		return PublicAccordV3Proposal{}, ErrTwoPhaseOptionDuplicate
	}
	seq := uint64(len(a.proposals) + 1)
	cOpt := cloneAccordOption(opt)
	payload := publicProposalV3SignPayload{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindPublicProposalV3,
		AccordID:       a.spec.AccordID,
		SpecDigest:     a.specDigest,
		ProposalSeq:    seq,
		ProposerID:     pub.ID(),
		Option:         cOpt,
		ProposedAt:     proposedAt,
	}
	sig, err := protocolV3Sign(proposer, PublicAccordV3ProposalSignDomain, payload)
	if err != nil {
		return PublicAccordV3Proposal{}, err
	}
	prop := PublicAccordV3Proposal{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindPublicProposalV3,
		AccordID:       a.spec.AccordID,
		SpecDigest:     a.specDigest,
		ProposalSeq:    seq,
		ProposerID:     pub.ID(),
		Option:         cOpt,
		ProposedAt:     proposedAt,
		Signature:      sig,
	}
	a.proposals = append(a.proposals, clonePublicProposalV3(prop))
	a.options = append(a.options, cOpt)
	a.optionIDs[cOpt.ID] = true
	return prop, nil
}

// FreezeProposals canonically sorts options, signs PublicAccordV3Freeze, and
// transitions a dynamic-proposal public Accord into voting.
func (a *PublicAccordV3) FreezeProposals(authority Identity, freezeTimestamp int64) (PublicAccordV3Freeze, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != AccordPhaseOpen || !a.proposalsOpen {
		return PublicAccordV3Freeze{}, ErrPublicAccordV3Phase
	}
	if freezeTimestamp <= 0 || freezeTimestamp > MaxSafeJSONInt {
		return PublicAccordV3Freeze{}, ErrPublicAccordV3Spec
	}
	pub, err := authority.Public()
	if err != nil {
		return PublicAccordV3Freeze{}, fmt.Errorf("%w: %v", ErrPublicAccordV3Signature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || pub.ID() != a.spec.FreezeAuthority {
		return PublicAccordV3Freeze{}, ErrPublicAccordV3Authority
	}
	if len(a.proposals) < a.spec.MinProposals || len(a.options) == 0 || len(a.options) > a.spec.MaxOptions {
		return PublicAccordV3Freeze{}, ErrTwoPhaseProposalWindow
	}
	for _, prop := range a.proposals {
		if prop.ProposedAt > freezeTimestamp {
			return PublicAccordV3Freeze{}, ErrTwoPhaseProposalWindow
		}
	}
	sortedOpts := make([]AccordOption, len(a.options))
	for i, o := range a.options {
		sortedOpts[i] = cloneAccordOption(o)
	}
	slices.SortFunc(sortedOpts, func(x, y AccordOption) int { return strings.Compare(x.ID, y.ID) })
	digest, err := ComputePublicAccordV3ProposalStateDigest(a.spec.AccordID, a.specDigest, sortedOpts, len(a.proposals), freezeTimestamp)
	if err != nil {
		return PublicAccordV3Freeze{}, err
	}
	sig, err := protocolV3Sign(authority, PublicAccordV3FreezeSignDomain, publicFreezeV3SignPayload{
		WireGeneration:   WireGenerationV3,
		WireSchema:       WireSchemaV3,
		WireKind:         WireKindPublicFreezeV3,
		AccordID:         a.spec.AccordID,
		SpecDigest:       a.specDigest,
		FreezeAuthority:  pub.ID(),
		ProposalCount:    len(a.proposals),
		FreezeTimestamp:  freezeTimestamp,
		CommitmentDigest: digest,
	})
	if err != nil {
		return PublicAccordV3Freeze{}, err
	}
	fc := PublicAccordV3Freeze{
		WireGeneration:   WireGenerationV3,
		WireSchema:       WireSchemaV3,
		WireKind:         WireKindPublicFreezeV3,
		AccordID:         a.spec.AccordID,
		SpecDigest:       a.specDigest,
		FreezeAuthority:  pub.ID(),
		Options:          sortedOpts,
		ProposalCount:    len(a.proposals),
		FreezeTimestamp:  freezeTimestamp,
		CommitmentDigest: digest,
		Signature:        sig,
	}
	a.freeze = &fc
	a.options = sortedOpts
	a.proposalStateDigest = digest
	a.proposalsOpen = false
	return clonePublicFreezeV3(fc), nil
}

// AttestEvidence verifies a native V3 upstream evidence payload via the single
// unified VerifyEvidenceAttestationV3 verifier and mints a scoped fact.
func (a *PublicAccordV3) AttestEvidence(attester Identity, payload AttestPayload, height uint64) (VerifiedEvidenceFact, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != AccordPhaseOpen {
		return VerifiedEvidenceFact{}, ErrPublicAccordV3Phase
	}
	if height == 0 || height > MaxSafeJSONUint {
		return VerifiedEvidenceFact{}, ErrPublicAccordV3Spec
	}
	pub, err := attester.Public()
	if err != nil {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: %v", ErrPublicAccordV3Signature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || !a.attesters[pub.ID()] {
		return VerifiedEvidenceFact{}, ErrPublicAccordV3Authority
	}
	slot, exists := a.evidenceByID[payload.EvidenceID]
	if !exists {
		return VerifiedEvidenceFact{}, ErrAccordEvidence
	}
	if _, dup := a.govFacts[slot.ID]; dup {
		return VerifiedEvidenceFact{}, ErrPublicAccordV3Phase
	}
	govFact, fact, err := VerifyEvidenceAttestationV3(slot, payload, pub.ID(), height, a.scope, a.sodCtx)
	if err != nil {
		return VerifiedEvidenceFact{}, err
	}
	clonedPayload := cloneAttestPayloadV3(payload)
	sig, err := protocolV3Sign(attester, PublicAccordV3AttestSignDomain, publicAttestV3SignPayload{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindPublicAttestV3,
		AccordID:       a.spec.AccordID,
		SpecDigest:     a.specDigest,
		AttesterID:     pub.ID(),
		Height:         height,
		Payload:        clonedPayload,
	})
	if err != nil {
		return VerifiedEvidenceFact{}, err
	}
	a.attests = append(a.attests, PublicAccordV3Attest{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindPublicAttestV3,
		AccordID:       a.spec.AccordID,
		SpecDigest:     a.specDigest,
		AttesterID:     pub.ID(),
		Height:         height,
		Payload:        clonedPayload,
		Signature:      sig,
	})
	a.govFacts[slot.ID] = govFact
	a.verifiedFacts[slot.ID] = fact
	return cloneVerifiedEvidenceFact(fact), nil
}

// SignPublicAccordV3Ballot creates a signed plaintext V3 public ballot bound to
// specDigest and proposalStateDigest without allocating any Paillier/HE key.
func SignPublicAccordV3Ballot(
	voter Identity,
	spec PublicAccordV3Spec,
	proposalStateDigest string,
	revision uint64,
	choices map[string]BallotPosition,
	rationaleHash string,
	castAt int64,
) (PublicAccordV3Ballot, error) {
	specDigest, err := spec.SpecDigest()
	if err != nil {
		return PublicAccordV3Ballot{}, err
	}
	pub, err := voter.Public()
	if err != nil {
		return PublicAccordV3Ballot{}, fmt.Errorf("%w: %v", ErrPublicAccordV3Signature, err)
	}
	if !protocolHash(proposalStateDigest) || revision == 0 || revision > MaxSafeJSONUint || castAt <= 0 || castAt > MaxSafeJSONInt || !protocolHash(rationaleHash) {
		return PublicAccordV3Ballot{}, ErrPublicAccordV3Ballot
	}
	if len(choices) == 0 || len(choices) > maxAccordOptions {
		return PublicAccordV3Ballot{}, ErrPublicAccordV3Ballot
	}
	sortedChoices := make([]PublicBallotChoice, 0, len(choices))
	approvals := 0
	for optID, pos := range choices {
		if !validAccordID(optID) || !allowedBallotPosition(pos) {
			return PublicAccordV3Ballot{}, ErrPublicAccordV3Ballot
		}
		if pos == BallotApprove {
			approvals++
		}
		sortedChoices = append(sortedChoices, PublicBallotChoice{OptionID: optID, Position: pos})
	}
	if spec.BallotMode == BallotSingleChoice && approvals > 1 {
		return PublicAccordV3Ballot{}, ErrAccordEquivocation
	}
	slices.SortFunc(sortedChoices, func(a, b PublicBallotChoice) int { return strings.Compare(a.OptionID, b.OptionID) })

	payload := publicBallotV3SignPayload{
		WireGeneration:      WireGenerationV3,
		WireSchema:          WireSchemaV3,
		WireKind:            WireKindPublicBallotV3,
		AccordID:            spec.AccordID,
		SpecDigest:          specDigest,
		ProposalStateDigest: proposalStateDigest,
		VoterID:             pub.ID(),
		Revision:            revision,
		Choices:             sortedChoices,
		RationaleHash:       rationaleHash,
		CastAt:              castAt,
	}
	sig, err := protocolV3Sign(voter, PublicAccordV3BallotSignDomain, payload)
	if err != nil {
		return PublicAccordV3Ballot{}, err
	}
	return PublicAccordV3Ballot{
		WireGeneration:      WireGenerationV3,
		WireSchema:          WireSchemaV3,
		WireKind:            WireKindPublicBallotV3,
		AccordID:            spec.AccordID,
		SpecDigest:          specDigest,
		ProposalStateDigest: proposalStateDigest,
		VoterID:             pub.ID(),
		Revision:            revision,
		Choices:             sortedChoices,
		RationaleHash:       rationaleHash,
		CastAt:              castAt,
		Signature:           sig,
	}, nil
}

// CastBallot verifies and records a voter's attributable signed public ballot.
// Rejects voting before proposals are frozen and rejects duplicate ballot
// equivocation (or out-of-sequence revisions when AllowBallotRevision is true).
func (a *PublicAccordV3) CastBallot(ballot PublicAccordV3Ballot) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != AccordPhaseOpen || a.proposalsOpen {
		return ErrPublicAccordV3Phase
	}
	var freezeTS int64
	if a.freeze != nil {
		freezeTS = a.freeze.FreezeTimestamp
	}
	if err := verifyPublicBallotV3(a.spec, a.specDigest, a.proposalStateDigest, freezeTS, a.participants, a.voters, a.optionIDs, ballot); err != nil {
		return err
	}
	if prev, exists := a.latestBallot[ballot.VoterID]; exists {
		if !a.spec.AllowBallotRevision || ballot.Revision != prev.Revision+1 || ballot.CastAt < prev.CastAt {
			return ErrAccordEquivocation
		}
	} else if ballot.Revision != 1 {
		return ErrPublicAccordV3Ballot
	}
	// Check consistency with any existing veto cast by this actor.
	for _, ch := range ballot.Choices {
		if a.vetoByPair[ballot.VoterID+"\x00"+ch.OptionID] && ch.Position != BallotDissent {
			return ErrAccordEquivocation
		}
	}
	cp := clonePublicBallotV3(ballot)
	a.ballots = append(a.ballots, cp)
	a.latestBallot[ballot.VoterID] = cp
	return nil
}

// SignPublicAccordV3Veto creates a signed bounded veto for a native V3 public Accord.
func SignPublicAccordV3Veto(
	vetoer Identity,
	spec PublicAccordV3Spec,
	proposalStateDigest, optionID, reasonHash string,
	evidenceIDs []string,
	vetoedAt int64,
) (PublicAccordV3Veto, error) {
	specDigest, err := spec.SpecDigest()
	if err != nil {
		return PublicAccordV3Veto{}, err
	}
	pub, err := vetoer.Public()
	if err != nil {
		return PublicAccordV3Veto{}, fmt.Errorf("%w: %v", ErrPublicAccordV3Signature, err)
	}
	if !protocolHash(proposalStateDigest) || !validAccordID(optionID) || !protocolHash(reasonHash) || vetoedAt <= 0 || vetoedAt > MaxSafeJSONInt {
		return PublicAccordV3Veto{}, ErrPublicAccordV3Veto
	}
	evIDs := slices.Clone(evidenceIDs)
	if len(evIDs) > 0 {
		if !uniqueStrings(evIDs, maxAccordVetoEvidence, validAccordID) {
			return PublicAccordV3Veto{}, ErrPublicAccordV3Veto
		}
		slices.Sort(evIDs)
	}
	payload := publicVetoV3SignPayload{
		WireGeneration:      WireGenerationV3,
		WireSchema:          WireSchemaV3,
		WireKind:            WireKindPublicVetoV3,
		AccordID:            spec.AccordID,
		SpecDigest:          specDigest,
		ProposalStateDigest: proposalStateDigest,
		VetoerID:            pub.ID(),
		OptionID:            optionID,
		ReasonHash:          reasonHash,
		EvidenceIDs:         evIDs,
		VetoedAt:            vetoedAt,
	}
	sig, err := protocolV3Sign(vetoer, PublicAccordV3VetoSignDomain, payload)
	if err != nil {
		return PublicAccordV3Veto{}, err
	}
	return PublicAccordV3Veto{
		WireGeneration:      WireGenerationV3,
		WireSchema:          WireSchemaV3,
		WireKind:            WireKindPublicVetoV3,
		AccordID:            spec.AccordID,
		SpecDigest:          specDigest,
		ProposalStateDigest: proposalStateDigest,
		VetoerID:            pub.ID(),
		OptionID:            optionID,
		ReasonHash:          reasonHash,
		EvidenceIDs:         evIDs,
		VetoedAt:            vetoedAt,
		Signature:           sig,
	}, nil
}

// CastVeto verifies and records a bounded public veto.
func (a *PublicAccordV3) CastVeto(veto PublicAccordV3Veto) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != AccordPhaseOpen || a.proposalsOpen {
		return ErrPublicAccordV3Phase
	}
	vp := a.spec.effectiveVetoPolicy()
	if vp.Mode == VetoDisabled {
		return ErrPublicAccordV3Veto
	}
	var freezeTS int64
	if a.freeze != nil {
		freezeTS = a.freeze.FreezeTimestamp
	}
	if err := verifyPublicVetoV3(a.spec, a.specDigest, a.proposalStateDigest, freezeTS, a.participants, a.vetoers, a.voters, a.optionIDs, a.verifiedFacts, a.latestBallot, veto); err != nil {
		return err
	}
	pair := veto.VetoerID + "\x00" + veto.OptionID
	if a.vetoByPair[pair] {
		return ErrAccordEquivocation
	}
	if a.vetoCountActor[veto.VetoerID] >= vp.MaxVetoesPerActor {
		return ErrPublicAccordV3Veto
	}
	a.vetoes = append(a.vetoes, clonePublicVetoV3(veto))
	a.vetoByPair[pair] = true
	a.vetoCountActor[veto.VetoerID]++
	return nil
}

// Resolve evaluates the native V3 public Accord through the pure EvaluateGovernance
// core and signs the terminal PublicAccordV3Outcome.
func (a *PublicAccordV3) Resolve(resolver Identity, reasonHash string, resolvedAt int64) (PublicAccordV3Outcome, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != AccordPhaseOpen || a.proposalsOpen {
		return PublicAccordV3Outcome{}, ErrPublicAccordV3Phase
	}
	if !protocolHash(reasonHash) || resolvedAt <= 0 || resolvedAt > MaxSafeJSONInt {
		return PublicAccordV3Outcome{}, ErrPublicAccordV3Spec
	}
	if a.freeze != nil && resolvedAt < a.freeze.FreezeTimestamp {
		return PublicAccordV3Outcome{}, ErrPublicAccordV3Phase
	}
	if a.spec.ResolveByAt > 0 && resolvedAt >= a.spec.ResolveByAt {
		return PublicAccordV3Outcome{}, ErrPublicAccordV3Phase
	}
	for _, b := range a.ballots {
		if b.CastAt > resolvedAt {
			return PublicAccordV3Outcome{}, ErrPublicAccordV3Phase
		}
	}
	for _, vt := range a.vetoes {
		if vt.VetoedAt > resolvedAt {
			return PublicAccordV3Outcome{}, ErrPublicAccordV3Phase
		}
	}
	pub, err := resolver.Public()
	if err != nil {
		return PublicAccordV3Outcome{}, fmt.Errorf("%w: %v", ErrPublicAccordV3Signature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || !a.resolvers[pub.ID()] {
		return PublicAccordV3Outcome{}, ErrPublicAccordV3Authority
	}

	govFactsSlice := make([]GovernanceEvidenceFact, 0, len(a.govFacts))
	verFactsSlice := make([]VerifiedEvidenceFact, 0, len(a.verifiedFacts))
	for _, f := range a.govFacts {
		govFactsSlice = append(govFactsSlice, f)
	}
	for _, f := range a.verifiedFacts {
		verFactsSlice = append(verFactsSlice, f)
	}
	factSet, err := NewGovernanceEvidenceSet(a.scope, govFactsSlice...)
	if err != nil {
		return PublicAccordV3Outcome{}, err
	}
	govOpts := make([]GovernanceOption, len(a.options))
	for i, opt := range a.options {
		govOpts[i] = accordOptionToGovernance(opt)
	}
	state := buildPublicBallotState(a.voters, a.latestBallot, a.vetoes)
	decision, err := EvaluateGovernance(a.spec.governanceRules(), govOpts, state, factSet, a.scope)
	if err != nil {
		return PublicAccordV3Outcome{}, err
	}

	out := governanceDecisionToPublicOutcome(
		a.spec, a.specDigest, a.proposalStateDigest, a.options, decision,
		verFactsSlice, a.ballots, a.vetoes, a.attests, pub.ID(), reasonHash, resolvedAt,
	)
	sig, err := protocolV3Sign(resolver, PublicAccordV3ResolveSignDomain, publicOutcomeV3SignPayloadFrom(out))
	if err != nil {
		return PublicAccordV3Outcome{}, err
	}
	out.Signature = sig
	a.outcome = &out
	a.phase = out.Phase
	return clonePublicOutcomeV3(out), nil
}

// Expire closes an unresolved native V3 public Accord at expiredAt >= ResolveByAt.
func (a *PublicAccordV3) Expire(resolver Identity, reasonHash string, expiredAt int64) (PublicAccordV3Outcome, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != AccordPhaseOpen {
		return PublicAccordV3Outcome{}, ErrPublicAccordV3Phase
	}
	if a.spec.ResolveByAt <= 0 || expiredAt < a.spec.ResolveByAt || expiredAt > MaxSafeJSONInt || !protocolHash(reasonHash) {
		return PublicAccordV3Outcome{}, ErrPublicAccordV3Phase
	}
	pub, err := resolver.Public()
	if err != nil {
		return PublicAccordV3Outcome{}, fmt.Errorf("%w: %v", ErrPublicAccordV3Signature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || !a.resolvers[pub.ID()] {
		return PublicAccordV3Outcome{}, ErrPublicAccordV3Authority
	}

	govFactsSlice := make([]GovernanceEvidenceFact, 0, len(a.govFacts))
	verFactsSlice := make([]VerifiedEvidenceFact, 0, len(a.verifiedFacts))
	for _, f := range a.govFacts {
		govFactsSlice = append(govFactsSlice, f)
	}
	for _, f := range a.verifiedFacts {
		verFactsSlice = append(verFactsSlice, f)
	}
	factSet, err := NewGovernanceEvidenceSet(a.scope, govFactsSlice...)
	if err != nil {
		return PublicAccordV3Outcome{}, err
	}
	govOpts := make([]GovernanceOption, len(a.options))
	for i, opt := range a.options {
		govOpts[i] = accordOptionToGovernance(opt)
	}
	state := buildPublicBallotState(a.voters, a.latestBallot, a.vetoes)
	decision, err := EvaluateGovernance(a.spec.governanceRules(), govOpts, state, factSet, a.scope)
	if err != nil {
		return PublicAccordV3Outcome{}, err
	}
	// Preserve participation & tallies while setting terminal phase = expired.
	decision.Phase = AccordPhaseExpired
	decision.WinningOptionID = ""
	decision.WinningBindingKind = ""
	decision.WinningCommitment = ""
	decision.DeadlockReason = ""
	decision.TiedOptionIDs = nil
	decision.WinningOptionDissents = nil
	decision.WinningOptionVetoes = nil

	out := governanceDecisionToPublicOutcome(
		a.spec, a.specDigest, a.proposalStateDigest, a.options, decision,
		verFactsSlice, a.ballots, a.vetoes, a.attests, pub.ID(), reasonHash, expiredAt,
	)
	sig, err := protocolV3Sign(resolver, PublicAccordV3ExpireSignDomain, publicOutcomeV3SignPayloadFrom(out))
	if err != nil {
		return PublicAccordV3Outcome{}, err
	}
	out.Signature = sig
	a.outcome = &out
	a.phase = AccordPhaseExpired
	return clonePublicOutcomeV3(out), nil
}

// Bundle returns a detached portable pure-public offline-verifiable V3 bundle.
func (a *PublicAccordV3) Bundle() PublicAccordV3Bundle {
	a.mu.Lock()
	defer a.mu.Unlock()

	var props []PublicAccordV3Proposal
	if len(a.proposals) > 0 {
		props = make([]PublicAccordV3Proposal, len(a.proposals))
		for i, p := range a.proposals {
			props[i] = clonePublicProposalV3(p)
		}
	}
	var attests []PublicAccordV3Attest
	if len(a.attests) > 0 {
		attests = make([]PublicAccordV3Attest, len(a.attests))
		for i, at := range a.attests {
			attests[i] = clonePublicAttestV3(at)
		}
	}
	var freeze *PublicAccordV3Freeze
	if a.freeze != nil {
		f := clonePublicFreezeV3(*a.freeze)
		freeze = &f
	}
	var ballots []PublicAccordV3Ballot
	if len(a.ballots) > 0 {
		ballots = make([]PublicAccordV3Ballot, len(a.ballots))
		for i, b := range a.ballots {
			ballots[i] = clonePublicBallotV3(b)
		}
	}
	var vetoes []PublicAccordV3Veto
	if len(a.vetoes) > 0 {
		vetoes = make([]PublicAccordV3Veto, len(a.vetoes))
		for i, vt := range a.vetoes {
			vetoes[i] = clonePublicVetoV3(vt)
		}
	}
	var outcome *PublicAccordV3Outcome
	if a.outcome != nil {
		o := clonePublicOutcomeV3(*a.outcome)
		outcome = &o
	}
	return PublicAccordV3Bundle{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindAccordPublicV3,
		Spec:           clonePublicAccordV3Spec(a.spec),
		Proposals:      props,
		Attests:        attests,
		Freeze:         freeze,
		Ballots:        ballots,
		Vetoes:         vetoes,
		Outcome:        outcome,
	}
}
