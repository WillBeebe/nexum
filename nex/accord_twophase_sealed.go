package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

// TwoPhaseAccordPhase tracks the atomic lifecycle phase of a TwoPhaseSealedAccord.
type TwoPhaseAccordPhase string

const (
	TwoPhaseOpenProposals TwoPhaseAccordPhase = "open_proposals"
	TwoPhaseSealedVoting  TwoPhaseAccordPhase = "sealed_voting"
	TwoPhaseTallied       TwoPhaseAccordPhase = "tallied"

	// Aliases matching Blueprint R2b phase names.
	PhaseOpenProposals = TwoPhaseOpenProposals
	PhaseSealedVoting  = TwoPhaseSealedVoting
	PhaseTallied       = TwoPhaseTallied

	TwoPhaseAccordSpecDomain       = "nexum/accord-twophase-sealed/spec/v3\x00"
	TwoPhaseProposalSignDomain     = "nexum/accord-twophase-sealed/propose/v3\x00"
	TwoPhaseAttestSignDomain       = "nexum/accord-twophase-sealed/attest/v3\x00"
	TwoPhaseFreezeHashDomain       = "nexum/accord-twophase-sealed/freeze-commitment/v3\x00"
	TwoPhaseFreezeSignDomain       = "nexum/accord-twophase-sealed/freeze/v3\x00"
	TwoPhaseBallotSignDomain       = "nexum/accord-twophase-sealed/ballot/v3\x00"
	TwoPhaseCDS94ProofDomainPrefix = "nexum/accord-twophase-sealed/cds94/v3\x00"
	TwoPhaseTallySignDomain        = "nexum/accord-twophase-sealed/tally/v3\x00"

	twoPhaseNXORBinaryMagic = "NXOR\x01"
)

var (
	ErrTwoPhaseSpec            = errors.New("nex: invalid two-phase sealed accord specification")
	ErrTwoPhasePhase           = errors.New("nex: illegal two-phase sealed accord phase transition")
	ErrTwoPhaseAuthority       = errors.New("nex: unauthorized two-phase sealed accord actor")
	ErrTwoPhaseSignature       = errors.New("nex: invalid two-phase sealed accord signature")
	ErrTwoPhaseProposalWindow  = errors.New("nex: two-phase proposal window closed or proposal bounds violated")
	ErrTwoPhaseOptionDuplicate = errors.New("nex: duplicate option ID in two-phase sealed accord")
	ErrTwoPhaseFreezeMismatch  = errors.New("nex: freeze options commitment mismatch or post-freeze tampering")
	ErrTwoPhaseBallot          = errors.New("nex: invalid two-phase sealed ballot or NXOR01 CDS94 proof")
	ErrTwoPhaseEquivocation    = errors.New("nex: duplicate voter ballot in two-phase sealed accord")
	ErrTwoPhaseTally           = errors.New("nex: invalid two-phase sealed tally or GMR equality proof")
)

// TwoPhaseVoter declares an eligible Phase-2 voter, voting weight, and optional domain roles.
type TwoPhaseVoter struct {
	Actor       string   `json:"actor"`
	Weight      uint64   `json:"weight"`
	DomainRoles []string `json:"domain_roles,omitempty"`
}

// TwoPhaseSealedAccordSpec configures a single verifiable Accord that accepts
// dynamic proposals in Phase 1, atomically freezes canonical options into a
// SHA-256 FreezeOptionsCommitment, conducts binary NXOR01 CDS94 Paillier sealed
// voting bound to that commitment in Phase 2, and tallies with GMR equality proofs.
type TwoPhaseSealedAccordSpec struct {
	AccordID                string                  `json:"accord_id"`
	Nonce                   string                  `json:"nonce,omitempty"`
	Purpose                 string                  `json:"purpose"`
	Scope                   string                  `json:"scope"`
	PolicyHash              string                  `json:"policy_hash,omitempty"`
	Participants            []Public                `json:"participants"`
	AuthorizedProposers     []string                `json:"authorized_proposers"`
	AuthorizedAttesters     []string                `json:"authorized_attesters,omitempty"`
	FreezeAuthority         string                  `json:"freeze_authority"`
	TallyAuthority          string                  `json:"tally_authority"`
	PaillierPublicKey       []byte                  `json:"paillier_public_key"`
	ThresholdPublicKey      *he.ThresholdPublicKey  `json:"threshold_public_key,omitempty"`
	ThresholdAuthorities    []ThresholdAuthority    `json:"threshold_authorities,omitempty"`
	Voters                  []TwoPhaseVoter         `json:"voters"`
	Evidence                []EvidenceSlot          `json:"evidence,omitempty"`
	GenesisOptions          []AccordOption          `json:"genesis_options,omitempty"`
	MinProposals            int                     `json:"min_proposals"`
	MaxOptions              int                     `json:"max_options"`
	ProposalCloseAt         int64                   `json:"proposal_close_at,omitempty"`
	BallotMode              BallotMode              `json:"ballot_mode"`
	TieBreak                TieBreakPolicy          `json:"tie_break,omitempty"`
	MinParticipationCount   uint64                  `json:"min_participation_count,omitempty"`
	MinParticipationWeight  uint64                  `json:"min_participation_weight,omitempty"`
	MinApprovalCount        uint64                  `json:"min_approval_count,omitempty"`
	MinApprovalWeight       uint64                  `json:"min_approval_weight,omitempty"`
	MinApprovalMarginWeight uint64                  `json:"min_approval_margin_weight,omitempty"`
	MandatoryRoles          []RoleRequirement       `json:"mandatory_roles,omitempty"`
	Promotion               *AccordPromotionLineage `json:"promotion,omitempty"`
}

// Validate checks all structural, cryptographic-key, voter, evidence, and
// proposal-bound invariants of s.
func (s TwoPhaseSealedAccordSpec) Validate() error {
	_, err := s.validateWithPublic()
	return err
}

func (s TwoPhaseSealedAccordSpec) validateWithPublic() (*he.Paillier, error) {
	if !validAccordID(s.AccordID) || !validAccordText(s.Purpose) || !validAccordID(s.Scope) {
		return nil, ErrTwoPhaseSpec
	}
	if s.Nonce != "" && !validAccordID(s.Nonce) {
		return nil, ErrTwoPhaseSpec
	}
	if s.PolicyHash != "" && !protocolHash(s.PolicyHash) {
		return nil, ErrTwoPhaseSpec
	}
	if s.Promotion != nil {
		if err := s.Promotion.Validate(); err != nil {
			return nil, ErrTwoPhaseSpec
		}
		wantPolicyHash, err := ComputeV3PromotionPolicyHash(*s.Promotion)
		if err != nil || s.PolicyHash != wantPolicyHash {
			return nil, ErrTwoPhaseSpec
		}
	}
	if len(s.Participants) < 2 || len(s.Participants) > maxAccordParticipants {
		return nil, ErrTwoPhaseSpec
	}
	pub, err := he.FromPublic(s.PaillierPublicKey)
	if err != nil {
		return nil, ErrTwoPhaseSpec
	}
	if err := s.validatePostPublic(); err != nil {
		return nil, err
	}
	return pub, nil
}

func (s TwoPhaseSealedAccordSpec) validatePostPublic() error {
	if (s.ThresholdPublicKey == nil) != (len(s.ThresholdAuthorities) == 0) {
		return ErrTwoPhaseSpec
	}
	if s.ThresholdPublicKey != nil {
		if err := s.ThresholdPublicKey.Validate(); err != nil {
			return ErrTwoPhaseSpec
		}
		if !bytes.Equal(s.ThresholdPublicKey.NBytes(), s.PaillierPublicKey) {
			return ErrTwoPhaseSpec
		}
		if _, err := validateThresholdAuthorityRoster(s.ThresholdPublicKey, s.ThresholdAuthorities); err != nil {
			return ErrTwoPhaseSpec
		}
	}

	parties := make(map[string]Public, len(s.Participants))
	signingKeys := make(map[string]bool, len(s.Participants))
	for _, p := range s.Participants {
		if err := p.Validate(); err != nil {
			return ErrTwoPhaseSpec
		}
		pid := p.ID()
		if _, dup := parties[pid]; dup || signingKeys[string(p.Signing)] {
			return ErrTwoPhaseSpec
		}
		parties[pid] = p
		signingKeys[string(p.Signing)] = true
	}

	if len(s.AuthorizedProposers) == 0 || !uniqueStrings(s.AuthorizedProposers, maxAccordParticipants, func(id string) bool {
		_, ok := parties[id]
		return ok
	}) {
		return ErrTwoPhaseSpec
	}
	if _, ok := parties[s.FreezeAuthority]; !ok {
		return ErrTwoPhaseSpec
	}
	if _, ok := parties[s.TallyAuthority]; !ok {
		return ErrTwoPhaseSpec
	}

	attesterSet := make(map[string]bool)
	if len(s.AuthorizedAttesters) > 0 {
		if !uniqueStrings(s.AuthorizedAttesters, maxAccordParticipants, func(id string) bool {
			_, ok := parties[id]
			return ok
		}) {
			return ErrTwoPhaseSpec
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
		return ErrTwoPhaseSpec
	}
	seenVoters := make(map[string]bool, len(s.Voters))
	roleVoterCount := make(map[string]uint64)
	roleVoterWeight := make(map[string]uint64)
	var totalWeight uint64
	for _, v := range s.Voters {
		if _, ok := parties[v.Actor]; !ok || seenVoters[v.Actor] || v.Weight == 0 {
			return ErrTwoPhaseSpec
		}
		if v.Weight > maxAccordTotalWeight || totalWeight > maxAccordTotalWeight-v.Weight {
			return ErrTwoPhaseSpec
		}
		if !uniqueStrings(v.DomainRoles, maxAccordDomainRoles, validAccordID) {
			return ErrTwoPhaseSpec
		}
		seenVoters[v.Actor] = true
		totalWeight += v.Weight
		for _, dr := range v.DomainRoles {
			roleVoterCount[dr]++
			roleVoterWeight[dr] += v.Weight
		}
	}

	if s.MaxOptions < 1 || s.MaxOptions > maxAccordOptions {
		return ErrTwoPhaseSpec
	}
	if s.MinProposals < 0 || s.MinProposals+len(s.GenesisOptions) < 1 || s.MinProposals+len(s.GenesisOptions) > s.MaxOptions {
		return ErrTwoPhaseSpec
	}
	if s.ProposalCloseAt < 0 {
		return ErrTwoPhaseSpec
	}
	if s.BallotMode != BallotSingleChoice && s.BallotMode != BallotApproval {
		return ErrTwoPhaseSpec
	}
	switch s.TieBreak {
	case "", TieBreakDeadlock, TieBreakLowestPriority, TieBreakFewestDissents, TieBreakLexicographicID:
	default:
		return ErrTwoPhaseSpec
	}
	if s.MinParticipationCount > uint64(len(s.Voters)) || s.MinParticipationWeight > totalWeight {
		return ErrTwoPhaseSpec
	}
	if s.MinApprovalCount > uint64(len(s.Voters)) || s.MinApprovalWeight > totalWeight || s.MinApprovalMarginWeight > totalWeight {
		return ErrTwoPhaseSpec
	}
	if err := validateRoleRequirements(s.MandatoryRoles, roleVoterCount, roleVoterWeight); err != nil {
		return ErrTwoPhaseSpec
	}

	if len(s.Evidence) > maxAccordEvidence {
		return ErrTwoPhaseSpec
	}
	evidenceByID := make(map[string]EvidenceSlot, len(s.Evidence))
	for _, slot := range s.Evidence {
		if _, dup := evidenceByID[slot.ID]; dup {
			return ErrTwoPhaseSpec
		}
		if err := validateEvidenceSlot(slot, attesterSet); err != nil {
			return ErrTwoPhaseSpec
		}
		evidenceByID[slot.ID] = slot
	}

	seenGenesis := make(map[string]bool, len(s.GenesisOptions))
	for _, opt := range s.GenesisOptions {
		if seenGenesis[opt.ID] {
			return ErrTwoPhaseOptionDuplicate
		}
		if err := validateAccordOption(opt, evidenceByID, roleVoterCount, roleVoterWeight); err != nil {
			return ErrTwoPhaseSpec
		}
		seenGenesis[opt.ID] = true
	}

	return nil
}

func (s TwoPhaseSealedAccordSpec) effectiveTieBreak() TieBreakPolicy {
	if s.TieBreak == "" {
		return TieBreakDeadlock
	}
	return s.TieBreak
}

func (s TwoPhaseSealedAccordSpec) evidenceScope() GovernanceEvidenceScope {
	return GovernanceEvidenceScope{
		GateID:             s.AccordID,
		AuthorityID:        s.TallyAuthority,
		Purpose:            s.Purpose,
		ProtocolGeneration: WireGenerationV3,
	}
}

func (s TwoPhaseSealedAccordSpec) governanceRules() GovernanceRules {
	privacy := BallotPrivacyTwoPhaseSealed
	if s.ThresholdPublicKey != nil {
		privacy = BallotPrivacyThresholdPaillier
	}
	return GovernanceRules{
		BallotMode:              s.BallotMode,
		Privacy:                 privacy,
		MinParticipationCount:   s.MinParticipationCount,
		MinParticipationWeight:  s.MinParticipationWeight,
		MinApprovalCount:        s.MinApprovalCount,
		MinApprovalWeight:       s.MinApprovalWeight,
		MinApprovalMarginWeight: s.MinApprovalMarginWeight,
		MandatoryRoles:          roleReqsToGovernance(s.MandatoryRoles),
		Veto:                    GovernanceVetoPolicy{Mode: VetoDisabled},
		TieBreak:                s.effectiveTieBreak(),
	}
}

func writeTwoPhaseUint64(h interface{ Write([]byte) (int, error) }, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = h.Write(buf[:])
}

// SpecDigest computes the canonical domain-separated SHA-256 digest over ALL
// fields of TwoPhaseSealedAccordSpec under TwoPhaseAccordSpecDomain (including
// sorted Participants, AuthorizedProposers, AuthorizedAttesters, Voters,
// Evidence, GenesisOptions, MandatoryRoles, and optional pinned
// ThresholdPublicKey + ThresholdAuthorities).
func (s TwoPhaseSealedAccordSpec) SpecDigest() ([32]byte, error) {
	d, _, err := s.specDigestWithPublic()
	return d, err
}

func (s TwoPhaseSealedAccordSpec) specDigestWithPublic() ([32]byte, *he.Paillier, error) {
	pub, err := s.validateWithPublic()
	if err != nil {
		return [32]byte{}, nil, err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(TwoPhaseAccordSpecDomain))
	writeTwoPhaseLenField(h, []byte(s.AccordID))
	writeTwoPhaseLenField(h, []byte(s.Nonce))
	writeTwoPhaseLenField(h, []byte(s.Purpose))
	writeTwoPhaseLenField(h, []byte(s.Scope))
	writeTwoPhaseLenField(h, []byte(s.PolicyHash))

	parts := make([]Public, len(s.Participants))
	for i, p := range s.Participants {
		parts[i] = clonePublic(p)
	}
	slices.SortFunc(parts, func(a, b Public) int {
		return strings.Compare(a.ID(), b.ID())
	})
	writeTwoPhaseUint64(h, uint64(len(parts)))
	for _, p := range parts {
		writeTwoPhaseLenField(h, []byte(p.ID()))
		writeTwoPhaseLenField(h, p.Signing)
		writeTwoPhaseLenField(h, p.Encryption)
	}

	proposers := slices.Clone(s.AuthorizedProposers)
	slices.Sort(proposers)
	writeTwoPhaseUint64(h, uint64(len(proposers)))
	for _, id := range proposers {
		writeTwoPhaseLenField(h, []byte(id))
	}

	attesters := slices.Clone(s.AuthorizedAttesters)
	slices.Sort(attesters)
	writeTwoPhaseUint64(h, uint64(len(attesters)))
	for _, id := range attesters {
		writeTwoPhaseLenField(h, []byte(id))
	}

	writeTwoPhaseLenField(h, []byte(s.FreezeAuthority))
	writeTwoPhaseLenField(h, []byte(s.TallyAuthority))
	writeTwoPhaseLenField(h, s.PaillierPublicKey)

	voters := make([]TwoPhaseVoter, len(s.Voters))
	for i, v := range s.Voters {
		roles := slices.Clone(v.DomainRoles)
		slices.Sort(roles)
		voters[i] = TwoPhaseVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: roles}
	}
	slices.SortFunc(voters, func(a, b TwoPhaseVoter) int {
		return strings.Compare(a.Actor, b.Actor)
	})
	writeTwoPhaseUint64(h, uint64(len(voters)))
	for _, v := range voters {
		writeTwoPhaseLenField(h, []byte(v.Actor))
		writeTwoPhaseUint64(h, v.Weight)
		writeTwoPhaseUint64(h, uint64(len(v.DomainRoles)))
		for _, r := range v.DomainRoles {
			writeTwoPhaseLenField(h, []byte(r))
		}
	}

	evidence := slices.Clone(s.Evidence)
	slices.SortFunc(evidence, func(a, b EvidenceSlot) int {
		return strings.Compare(a.ID, b.ID)
	})
	writeTwoPhaseUint64(h, uint64(len(evidence)))
	for _, slot := range evidence {
		raw, err := json.Marshal(slot)
		if err != nil {
			return [32]byte{}, nil, err
		}
		writeTwoPhaseLenField(h, raw)
	}

	genesis := make([]AccordOption, len(s.GenesisOptions))
	for i, opt := range s.GenesisOptions {
		genesis[i] = cloneAccordOption(opt)
	}
	slices.SortFunc(genesis, func(a, b AccordOption) int {
		return strings.Compare(a.ID, b.ID)
	})
	writeTwoPhaseUint64(h, uint64(len(genesis)))
	for _, opt := range genesis {
		raw, err := json.Marshal(opt)
		if err != nil {
			return [32]byte{}, nil, err
		}
		writeTwoPhaseLenField(h, raw)
	}

	writeTwoPhaseUint64(h, uint64(s.MinProposals))
	writeTwoPhaseUint64(h, uint64(s.MaxOptions))
	writeTwoPhaseUint64(h, uint64(s.ProposalCloseAt))
	writeTwoPhaseLenField(h, []byte(s.BallotMode))
	writeTwoPhaseLenField(h, []byte(s.TieBreak))
	writeTwoPhaseUint64(h, s.MinParticipationCount)
	writeTwoPhaseUint64(h, s.MinParticipationWeight)
	writeTwoPhaseUint64(h, s.MinApprovalCount)
	writeTwoPhaseUint64(h, s.MinApprovalWeight)
	writeTwoPhaseUint64(h, s.MinApprovalMarginWeight)

	roles := slices.Clone(s.MandatoryRoles)
	slices.SortFunc(roles, func(a, b RoleRequirement) int {
		return strings.Compare(a.Role, b.Role)
	})
	writeTwoPhaseUint64(h, uint64(len(roles)))
	for _, r := range roles {
		writeTwoPhaseLenField(h, []byte(r.Role))
		writeTwoPhaseUint64(h, r.MinApprovals)
		writeTwoPhaseUint64(h, r.MinWeight)
	}

	if s.ThresholdPublicKey == nil {
		_, _ = h.Write([]byte{0})
	} else {
		_, _ = h.Write([]byte{1})
		pk := s.ThresholdPublicKey
		writeTwoPhaseLenField(h, pk.N)
		writeTwoPhaseLenField(h, pk.V)
		writeTwoPhaseUint64(h, uint64(pk.Threshold))
		writeTwoPhaseUint64(h, uint64(pk.Total))
		writeTwoPhaseUint64(h, uint64(len(pk.VerificationKeys)))
		for _, vk := range pk.VerificationKeys {
			writeTwoPhaseLenField(h, vk)
		}
		writeTwoPhaseUint64(h, uint64(len(pk.Commitments)))
		for _, cm := range pk.Commitments {
			writeTwoPhaseLenField(h, cm)
		}
		roster, err := validateThresholdAuthorityRoster(pk, s.ThresholdAuthorities)
		if err != nil {
			return [32]byte{}, nil, err
		}
		writeTwoPhaseUint64(h, uint64(len(roster)))
		for _, a := range roster {
			writeTwoPhaseUint64(h, uint64(a.Index))
			writeTwoPhaseLenField(h, []byte(a.Actor))
			writeTwoPhaseLenField(h, a.Public.Signing)
			writeTwoPhaseLenField(h, a.Public.Encryption)
		}
	}

	if s.Promotion == nil {
		_, _ = h.Write([]byte{0})
	} else {
		_, _ = h.Write([]byte{1})
		rawPromo, err := json.Marshal(s.Promotion)
		if err != nil {
			return [32]byte{}, nil, err
		}
		writeTwoPhaseLenField(h, rawPromo)
	}

	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, pub, nil
}

func (s TwoPhaseSealedAccordSpec) specDigestHex() (string, error) {
	d, err := s.SpecDigest()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(d[:]), nil
}

// SignedOptionProposal records an authorized Phase-1 dynamic option proposal.
type SignedOptionProposal struct {
	AccordID    string       `json:"accord_id"`
	SpecDigest  string       `json:"spec_digest"`
	ProposalSeq uint64       `json:"proposal_seq"`
	ProposerID  string       `json:"proposer_id"`
	Option      AccordOption `json:"option"`
	ProposedAt  int64        `json:"proposed_at"`
	Signature   []byte       `json:"signature"`
}

type twoPhaseProposalSignPayload struct {
	AccordID    string       `json:"accord_id"`
	SpecDigest  string       `json:"spec_digest"`
	ProposalSeq uint64       `json:"proposal_seq"`
	ProposerID  string       `json:"proposer_id"`
	Option      AccordOption `json:"option"`
	ProposedAt  int64        `json:"proposed_at"`
}

// TwoPhaseSignedAttest wraps a signed upstream evidence attestation used to
// evaluate OptionGuards deterministically offline.
type TwoPhaseSignedAttest struct {
	AccordID   string        `json:"accord_id"`
	SpecDigest string        `json:"spec_digest"`
	AttesterID string        `json:"attester_id"`
	Height     uint64        `json:"height"`
	Payload    AttestPayload `json:"payload"`
	Signature  []byte        `json:"signature"`
}

type twoPhaseAttestSignPayload struct {
	AccordID   string        `json:"accord_id"`
	SpecDigest string        `json:"spec_digest"`
	AttesterID string        `json:"attester_id"`
	Height     uint64        `json:"height"`
	Payload    AttestPayload `json:"payload"`
}

// FreezeOptionsCommitment is the atomic Phase-1 -> Phase-2 transition artifact
// committing SpecDigest, canonically sorted options, proposal count, and freeze
// timestamp under an Ed25519 signature from FreezeAuthority.
type FreezeOptionsCommitment struct {
	AccordID         string         `json:"accord_id"`
	SpecDigest       string         `json:"spec_digest"`
	FreezeAuthority  string         `json:"freeze_authority"`
	Options          []AccordOption `json:"options"`
	ProposalCount    int            `json:"proposal_count"`
	FreezeTimestamp  int64          `json:"freeze_timestamp"`
	CommitmentDigest string         `json:"commitment_digest"`
	Signature        []byte         `json:"signature"`
}

type twoPhaseFreezeSignPayload struct {
	AccordID         string `json:"accord_id"`
	SpecDigest       string `json:"spec_digest"`
	FreezeAuthority  string `json:"freeze_authority"`
	ProposalCount    int    `json:"proposal_count"`
	FreezeTimestamp  int64  `json:"freeze_timestamp"`
	CommitmentDigest string `json:"commitment_digest"`
}

// TwoPhaseSealedBallot carries a voter's Phase-2 binary NXOR01 CDS94 Paillier
// sealed ballot cryptographically bound to SpecDigest & FreezeOptionsCommitment
// via ContextDigest.
type TwoPhaseSealedBallot struct {
	AccordID               string              `json:"accord_id"`
	SpecDigest             string              `json:"spec_digest"`
	FreezeCommitmentDigest string              `json:"freeze_commitment_digest"`
	ContextDigest          string              `json:"context_digest"`
	VoterID                string              `json:"voter_id"`
	Ballot                 SealedBallotPayload `json:"ballot"`
	CastAt                 int64               `json:"cast_at"`
	Signature              []byte              `json:"signature"`
}

type twoPhaseBallotSignPayload struct {
	AccordID               string              `json:"accord_id"`
	SpecDigest             string              `json:"spec_digest"`
	FreezeCommitmentDigest string              `json:"freeze_commitment_digest"`
	ContextDigest          string              `json:"context_digest"`
	VoterID                string              `json:"voter_id"`
	Ballot                 SealedBallotPayload `json:"ballot"`
	CastAt                 int64               `json:"cast_at"`
}

// TwoPhaseTallyResult records the homomorphic tally decrypted with GMR-backed
// Paillier equality proofs and the deterministic decision outcome.
type TwoPhaseTallyResult struct {
	AccordID               string           `json:"accord_id"`
	SpecDigest             string           `json:"spec_digest"`
	FreezeCommitmentDigest string           `json:"freeze_commitment_digest"`
	TallyAuthority         string           `json:"tally_authority"`
	ParticipatingCount     uint64           `json:"participating_count"`
	ParticipatingWeight    uint64           `json:"participating_weight"`
	Proof                  SealedTallyProof `json:"proof"`
	OptionTallies          []OptionTally    `json:"option_tallies"`
	WinningOptionID        string           `json:"winning_option_id,omitempty"`
	DeadlockReason         DeadlockReason   `json:"deadlock_reason,omitempty"`
	TalliedAt              int64            `json:"tallied_at"`
	Signature              []byte           `json:"signature"`
}

type twoPhaseTallySignPayload struct {
	AccordID               string           `json:"accord_id"`
	SpecDigest             string           `json:"spec_digest"`
	FreezeCommitmentDigest string           `json:"freeze_commitment_digest"`
	TallyAuthority         string           `json:"tally_authority"`
	ParticipatingCount     uint64           `json:"participating_count"`
	ParticipatingWeight    uint64           `json:"participating_weight"`
	Proof                  SealedTallyProof `json:"proof"`
	OptionTallies          []OptionTally    `json:"option_tallies"`
	WinningOptionID        string           `json:"winning_option_id,omitempty"`
	DeadlockReason         DeadlockReason   `json:"deadlock_reason,omitempty"`
	TalliedAt              int64            `json:"tallied_at"`
}

// TwoPhaseSealedAccordBundle is a self-contained offline-verifiable transcript
// spanning Phase 1 proposals -> FreezeOptionsCommitment -> Phase 2 sealed ballots -> Tally.
type TwoPhaseSealedAccordBundle struct {
	Spec      TwoPhaseSealedAccordSpec `json:"spec"`
	Proposals []SignedOptionProposal   `json:"proposals"`
	Attests   []TwoPhaseSignedAttest   `json:"attests,omitempty"`
	Freeze    *FreezeOptionsCommitment `json:"freeze,omitempty"`
	Ballots   []TwoPhaseSealedBallot   `json:"ballots,omitempty"`
	Tally     *TwoPhaseTallyResult     `json:"tally,omitempty"`
}

func writeTwoPhaseLenField(h interface{ Write([]byte) (int, error) }, b []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(b)
}

func twoPhaseSign(id Identity, domain string, payload any) ([]byte, error) {
	if _, err := id.Public(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	msg := make([]byte, 0, len(domain)+len(sum))
	msg = append(msg, domain...)
	msg = append(msg, sum[:]...)
	return ed25519.Sign(id.Signing, msg), nil
}

func twoPhaseVerify(pub Public, domain string, payload any, sig []byte) error {
	if err := pub.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return ErrTwoPhaseSignature
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	msg := make([]byte, 0, len(domain)+len(sum))
	msg = append(msg, domain...)
	msg = append(msg, sum[:]...)
	if !ed25519.Verify(pub.Signing, msg, sig) {
		return ErrTwoPhaseSignature
	}
	return nil
}

// ComputeFreezeOptionsCommitment computes the canonical length-framed SHA-256
// commitment over AccordID + SpecDigest + canonically sorted options + proposal
// count + freeze timestamp.
func ComputeFreezeOptionsCommitment(accordID string, specDigest [32]byte, sortedOptions []AccordOption, proposalCount int, freezeTimestamp int64) (string, error) {
	if !validAccordID(accordID) || specDigest == ([32]byte{}) || len(sortedOptions) == 0 || proposalCount < 0 || freezeTimestamp <= 0 {
		return "", ErrTwoPhaseFreezeMismatch
	}
	h := sha256.New()
	h.Write([]byte(TwoPhaseFreezeHashDomain))
	writeTwoPhaseLenField(h, []byte(accordID))
	writeTwoPhaseLenField(h, specDigest[:])

	var meta [24]byte
	binary.BigEndian.PutUint64(meta[0:8], uint64(proposalCount))
	binary.BigEndian.PutUint64(meta[8:16], uint64(freezeTimestamp))
	binary.BigEndian.PutUint64(meta[16:24], uint64(len(sortedOptions)))
	h.Write(meta[:])

	prevID := ""
	for i, opt := range sortedOptions {
		if !validAccordID(opt.ID) {
			return "", ErrTwoPhaseFreezeMismatch
		}
		if i > 0 && opt.ID <= prevID {
			return "", ErrTwoPhaseFreezeMismatch
		}
		prevID = opt.ID
		rawOpt, err := json.Marshal(opt)
		if err != nil {
			return "", err
		}
		writeTwoPhaseLenField(h, rawOpt)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// TwoPhaseBallotContextDigest derives the canonical SHA-256 contextDigest that
// cryptographically pins every Phase-2 binary NXOR01 CDS94 proof to AccordID,
// SpecDigest, and FreezeOptionsCommitment.CommitmentDigest.
func TwoPhaseBallotContextDigest(accordID string, specDigest [32]byte, freezeCommitmentDigest string) string {
	h := sha256.New()
	h.Write([]byte(TwoPhaseCDS94ProofDomainPrefix))
	writeTwoPhaseLenField(h, []byte(accordID))
	writeTwoPhaseLenField(h, specDigest[:])
	writeTwoPhaseLenField(h, []byte(freezeCommitmentDigest))
	return hex.EncodeToString(h.Sum(nil))
}

func twoPhaseCDS94Domain(accordID, contextDigest, voterID, optionID, slotKind string) []byte {
	total := len(TwoPhaseCDS94ProofDomainPrefix) + 5*8 + len(accordID) + len(contextDigest) + len(voterID) + len(optionID) + len(slotKind)
	buf := make([]byte, 0, total)
	buf = append(buf, TwoPhaseCDS94ProofDomainPrefix...)
	appendField := func(s string) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, s...)
	}
	appendField(accordID)
	appendField(contextDigest)
	appendField(voterID)
	appendField(optionID)
	appendField(slotKind)
	return buf
}

func twoPhaseIsBinaryNXOR01Proof(proof []byte) bool {
	return len(proof) > len(twoPhaseNXORBinaryMagic) &&
		string(proof[:len(twoPhaseNXORBinaryMagic)]) == twoPhaseNXORBinaryMagic
}

// TwoPhaseSealedAccord manages the single verifiable Accord lifecycle across
// TwoPhaseOpenProposals -> FreezeOptionsCommitment -> TwoPhaseSealedVoting -> TwoPhaseTallied.
type TwoPhaseSealedAccord struct {
	mu              sync.Mutex
	spec            TwoPhaseSealedAccordSpec
	specDigest      [32]byte
	specDigestHex   string
	phase           TwoPhaseAccordPhase
	participants    map[string]Public
	proposers       map[string]bool
	attesters       map[string]bool
	voters          map[string]TwoPhaseVoter
	evidenceByID    map[string]EvidenceSlot
	roleVoterCount  map[string]uint64
	roleVoterWeight map[string]uint64
	pubKey          *he.Paillier

	options       []AccordOption
	optionIDs     map[string]bool
	proposals     []SignedOptionProposal
	attests       []TwoPhaseSignedAttest
	evidenceFacts map[string]VerifiedEvidenceFact
	govFacts      map[string]GovernanceEvidenceFact
	sodCtx        TrustedSoDContextV3
	freeze        *FreezeOptionsCommitment
	ballots       []TwoPhaseSealedBallot
	ballotByVoter map[string]bool
	tally         *TwoPhaseTallyResult
}

// NewTwoPhaseSealedAccord validates spec and initializes a TwoPhaseSealedAccord
// in PhaseOpenProposals (TwoPhaseOpenProposals).
func NewTwoPhaseSealedAccord(spec TwoPhaseSealedAccordSpec) (*TwoPhaseSealedAccord, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	spec = cloneTwoPhaseSpec(spec)
	specDigest, err := spec.SpecDigest()
	if err != nil {
		return nil, err
	}
	specDigestHex := hex.EncodeToString(specDigest[:])
	pub, err := he.FromPublic(spec.PaillierPublicKey)
	if err != nil {
		return nil, ErrTwoPhaseSpec
	}

	participants := make(map[string]Public, len(spec.Participants))
	for _, p := range spec.Participants {
		participants[p.ID()] = clonePublic(p)
	}
	proposers := make(map[string]bool, len(spec.AuthorizedProposers))
	for _, id := range spec.AuthorizedProposers {
		proposers[id] = true
	}
	attesters := make(map[string]bool)
	if len(spec.AuthorizedAttesters) > 0 {
		for _, id := range spec.AuthorizedAttesters {
			attesters[id] = true
		}
	} else {
		for id := range participants {
			attesters[id] = true
		}
	}
	voters := make(map[string]TwoPhaseVoter, len(spec.Voters))
	roleVoterCount := make(map[string]uint64)
	roleVoterWeight := make(map[string]uint64)
	for _, v := range spec.Voters {
		cv := TwoPhaseVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: slices.Clone(v.DomainRoles)}
		slices.Sort(cv.DomainRoles)
		voters[v.Actor] = cv
		for _, dr := range cv.DomainRoles {
			roleVoterCount[dr]++
			roleVoterWeight[dr] += cv.Weight
		}
	}
	evidenceByID := make(map[string]EvidenceSlot, len(spec.Evidence))
	for _, slot := range spec.Evidence {
		evidenceByID[slot.ID] = slot
	}

	opts := make([]AccordOption, 0, len(spec.GenesisOptions))
	optIDs := make(map[string]bool, len(spec.GenesisOptions))
	for _, o := range spec.GenesisOptions {
		opts = append(opts, cloneAccordOption(o))
		optIDs[o.ID] = true
	}

	return &TwoPhaseSealedAccord{
		spec:            spec,
		specDigest:      specDigest,
		specDigestHex:   specDigestHex,
		phase:           TwoPhaseOpenProposals,
		participants:    participants,
		proposers:       proposers,
		attesters:       attesters,
		voters:          voters,
		evidenceByID:    evidenceByID,
		roleVoterCount:  roleVoterCount,
		roleVoterWeight: roleVoterWeight,
		pubKey:          pub,
		options:         opts,
		optionIDs:       optIDs,
		evidenceFacts:   make(map[string]VerifiedEvidenceFact),
		govFacts:        make(map[string]GovernanceEvidenceFact),
		ballotByVoter:   make(map[string]bool),
	}, nil
}

// SetTrustedSoDContext binds trusted SoD policy context for V3 evidence attestation.
func (a *TwoPhaseSealedAccord) SetTrustedSoDContext(ctx TrustedSoDContextV3) {
	a.mu.Lock()
	a.sodCtx = ctx
	a.mu.Unlock()
}

// Phase returns the current lifecycle phase.
func (a *TwoPhaseSealedAccord) Phase() TwoPhaseAccordPhase {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.phase
}

// ProposalWindowClosed reports whether Phase-1 proposals are closed at timestamp now.
func (a *TwoPhaseSealedAccord) ProposalWindowClosed(now int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.proposalWindowClosedLocked(now)
}

func (a *TwoPhaseSealedAccord) proposalWindowClosedLocked(now int64) bool {
	if a.phase != TwoPhaseOpenProposals {
		return true
	}
	if a.spec.ProposalCloseAt > 0 && now >= a.spec.ProposalCloseAt {
		return true
	}
	return false
}

// FreezeCommitment returns a detached copy of the FreezeOptionsCommitment once frozen, or nil.
func (a *TwoPhaseSealedAccord) FreezeCommitment() *FreezeOptionsCommitment {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.freeze == nil {
		return nil
	}
	cp := cloneFreezeCommitment(*a.freeze)
	return &cp
}

// SignOptionProposal builds an Ed25519-signed Phase-1 option proposal bound to spec.SpecDigest().
func SignOptionProposal(proposer Identity, spec TwoPhaseSealedAccordSpec, seq uint64, opt AccordOption, proposedAt int64) (SignedOptionProposal, error) {
	pub, err := proposer.Public()
	if err != nil {
		return SignedOptionProposal{}, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}
	specDigestHex, err := spec.specDigestHex()
	if err != nil {
		return SignedOptionProposal{}, err
	}
	if seq == 0 || proposedAt <= 0 {
		return SignedOptionProposal{}, ErrTwoPhaseSpec
	}
	cOpt := cloneAccordOption(opt)
	sig, err := twoPhaseSign(proposer, TwoPhaseProposalSignDomain, twoPhaseProposalSignPayload{
		AccordID:    spec.AccordID,
		SpecDigest:  specDigestHex,
		ProposalSeq: seq,
		ProposerID:  pub.ID(),
		Option:      cOpt,
		ProposedAt:  proposedAt,
	})
	if err != nil {
		return SignedOptionProposal{}, err
	}
	return SignedOptionProposal{
		AccordID:    spec.AccordID,
		SpecDigest:  specDigestHex,
		ProposalSeq: seq,
		ProposerID:  pub.ID(),
		Option:      cOpt,
		ProposedAt:  proposedAt,
		Signature:   sig,
	}, nil
}

// ProposeOption signs and records a dynamic Phase-1 option proposal.
// Hard-rejects after FreezeProposals (ErrTwoPhasePhase), after ProposalCloseAt
// (ErrTwoPhaseProposalWindow), above MaxOptions, on duplicate Option.ID, or on
// invalid OptionGuard / OptionBinding.
func (a *TwoPhaseSealedAccord) ProposeOption(proposer Identity, opt AccordOption, proposedAt int64) (SignedOptionProposal, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != TwoPhaseOpenProposals {
		return SignedOptionProposal{}, ErrTwoPhasePhase
	}
	if proposedAt <= 0 || a.proposalWindowClosedLocked(proposedAt) {
		return SignedOptionProposal{}, ErrTwoPhaseProposalWindow
	}
	pub, err := proposer.Public()
	if err != nil {
		return SignedOptionProposal{}, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || !a.proposers[pub.ID()] {
		return SignedOptionProposal{}, ErrTwoPhaseAuthority
	}
	if len(a.options) >= a.spec.MaxOptions {
		return SignedOptionProposal{}, ErrTwoPhaseProposalWindow
	}
	if err := validateAccordOption(opt, a.evidenceByID, a.roleVoterCount, a.roleVoterWeight); err != nil {
		return SignedOptionProposal{}, fmt.Errorf("%w: %v", ErrTwoPhaseSpec, err)
	}
	if a.optionIDs[opt.ID] {
		return SignedOptionProposal{}, ErrTwoPhaseOptionDuplicate
	}

	seq := uint64(len(a.proposals) + 1)
	prop, err := SignOptionProposal(proposer, a.spec, seq, opt, proposedAt)
	if err != nil {
		return SignedOptionProposal{}, err
	}
	a.proposals = append(a.proposals, cloneSignedOptionProposal(prop))
	a.options = append(a.options, cloneAccordOption(opt))
	a.optionIDs[opt.ID] = true
	return prop, nil
}

// RecordSignedProposal verifies and records a pre-signed Phase-1 option proposal.
func (a *TwoPhaseSealedAccord) RecordSignedProposal(prop SignedOptionProposal) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != TwoPhaseOpenProposals {
		return ErrTwoPhasePhase
	}
	if prop.AccordID != a.spec.AccordID || prop.SpecDigest != a.specDigestHex ||
		prop.ProposalSeq != uint64(len(a.proposals)+1) ||
		prop.ProposedAt <= 0 || a.proposalWindowClosedLocked(prop.ProposedAt) {
		return ErrTwoPhaseProposalWindow
	}
	if !a.proposers[prop.ProposerID] {
		return ErrTwoPhaseAuthority
	}
	pPub, ok := a.participants[prop.ProposerID]
	if !ok {
		return ErrTwoPhaseAuthority
	}
	if len(a.options) >= a.spec.MaxOptions {
		return ErrTwoPhaseProposalWindow
	}
	if err := validateAccordOption(prop.Option, a.evidenceByID, a.roleVoterCount, a.roleVoterWeight); err != nil {
		return fmt.Errorf("%w: %v", ErrTwoPhaseSpec, err)
	}
	if a.optionIDs[prop.Option.ID] {
		return ErrTwoPhaseOptionDuplicate
	}
	if err := twoPhaseVerify(pPub, TwoPhaseProposalSignDomain, twoPhaseProposalSignPayload{
		AccordID:    prop.AccordID,
		SpecDigest:  prop.SpecDigest,
		ProposalSeq: prop.ProposalSeq,
		ProposerID:  prop.ProposerID,
		Option:      prop.Option,
		ProposedAt:  prop.ProposedAt,
	}, prop.Signature); err != nil {
		return err
	}
	a.proposals = append(a.proposals, cloneSignedOptionProposal(prop))
	a.options = append(a.options, cloneAccordOption(prop.Option))
	a.optionIDs[prop.Option.ID] = true
	return nil
}

// AttestEvidence cryptographically replays and records an upstream evidence
// proof for OptionGuard evaluation before Tally.
func (a *TwoPhaseSealedAccord) AttestEvidence(attester Identity, payload AttestPayload, height uint64) (VerifiedEvidenceFact, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase == TwoPhaseTallied {
		return VerifiedEvidenceFact{}, ErrTwoPhasePhase
	}
	if height == 0 {
		return VerifiedEvidenceFact{}, ErrTwoPhaseSpec
	}
	pub, err := attester.Public()
	if err != nil {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || !a.attesters[pub.ID()] {
		return VerifiedEvidenceFact{}, ErrTwoPhaseAuthority
	}
	slot, exists := a.evidenceByID[payload.EvidenceID]
	if !exists {
		return VerifiedEvidenceFact{}, ErrAccordEvidence
	}
	if _, dup := a.evidenceFacts[slot.ID]; dup {
		return VerifiedEvidenceFact{}, ErrTwoPhasePhase
	}
	if slot.RequiredAttester != "" && pub.ID() != slot.RequiredAttester {
		return VerifiedEvidenceFact{}, ErrTwoPhaseAuthority
	}
	scope := a.spec.evidenceScope()
	var (
		fact    VerifiedEvidenceFact
		govFact GovernanceEvidenceFact
	)
	if slot.Kind == EvidenceTaskHandoffV3 || slot.Kind == EvidenceProtocolV3 {
		govFact, fact, err = VerifyEvidenceAttestationV3(slot, payload, pub.ID(), height, scope, a.sodCtx)
	} else {
		// RETIRE-IN-T2: remove legacy V2 EvidenceTaskHandoff/EvidenceProtocolBundle branch once session/ migrates.
		fact, err = verifyAttestEvidence(slot, payload, pub.ID(), height)
		if err == nil {
			govFact = mintGovernanceEvidenceFact(scope, fact)
		}
	}
	if err != nil {
		return VerifiedEvidenceFact{}, err
	}
	clonedPayload := cloneTwoPhaseAttestPayload(payload)
	sig, err := twoPhaseSign(attester, TwoPhaseAttestSignDomain, twoPhaseAttestSignPayload{
		AccordID:   a.spec.AccordID,
		SpecDigest: a.specDigestHex,
		AttesterID: pub.ID(),
		Height:     height,
		Payload:    clonedPayload,
	})
	if err != nil {
		return VerifiedEvidenceFact{}, err
	}
	a.attests = append(a.attests, TwoPhaseSignedAttest{
		AccordID:   a.spec.AccordID,
		SpecDigest: a.specDigestHex,
		AttesterID: pub.ID(),
		Height:     height,
		Payload:    clonedPayload,
		Signature:  sig,
	})
	a.evidenceFacts[slot.ID] = fact
	a.govFacts[slot.ID] = govFact
	return cloneVerifiedEvidenceFact(fact), nil
}

// AttestEvidenceV3 strictly requires native V3 evidence (task_handoff_v3 or
// protocol_v3_bundle) and explicit TrustedSoDContextV3, rejecting V2 payloads.
func (a *TwoPhaseSealedAccord) AttestEvidenceV3(attester Identity, payload AttestPayload, height uint64, sodCtx TrustedSoDContextV3) (VerifiedEvidenceFact, error) {
	if payload.Handoff != nil || payload.Protocol != nil {
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: V2 evidence payload rejected on V3", ErrAccordEvidence)
	}
	a.mu.Lock()
	prev := a.sodCtx
	a.sodCtx = sodCtx
	slot, ok := a.evidenceByID[payload.EvidenceID]
	a.mu.Unlock()
	if !ok || (slot.Kind != EvidenceTaskHandoffV3 && slot.Kind != EvidenceProtocolV3) {
		a.mu.Lock()
		a.sodCtx = prev
		a.mu.Unlock()
		return VerifiedEvidenceFact{}, fmt.Errorf("%w: slot %q is not a native V3 evidence slot", ErrAccordEvidence, payload.EvidenceID)
	}
	return a.AttestEvidence(attester, payload, height)
}

// FreezeProposals canonically sorts all accumulated options, computes the
// SHA-256 FreezeOptionsCommitment, signs it with authority's Ed25519 key, and
// atomically transitions the Accord from PhaseOpenProposals to PhaseSealedVoting.
func (a *TwoPhaseSealedAccord) FreezeProposals(authority Identity, freezeTimestamp int64) (FreezeOptionsCommitment, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != TwoPhaseOpenProposals {
		return FreezeOptionsCommitment{}, ErrTwoPhasePhase
	}
	if freezeTimestamp <= 0 {
		return FreezeOptionsCommitment{}, ErrTwoPhaseSpec
	}
	pub, err := authority.Public()
	if err != nil {
		return FreezeOptionsCommitment{}, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || pub.ID() != a.spec.FreezeAuthority {
		return FreezeOptionsCommitment{}, ErrTwoPhaseAuthority
	}
	if len(a.proposals) < a.spec.MinProposals || len(a.options) == 0 || len(a.options) > a.spec.MaxOptions {
		return FreezeOptionsCommitment{}, ErrTwoPhaseProposalWindow
	}
	for _, prop := range a.proposals {
		if prop.ProposedAt > freezeTimestamp {
			return FreezeOptionsCommitment{}, ErrTwoPhaseProposalWindow
		}
	}

	sortedOpts := make([]AccordOption, len(a.options))
	for i, o := range a.options {
		sortedOpts[i] = cloneAccordOption(o)
	}
	slices.SortFunc(sortedOpts, func(x, y AccordOption) int {
		return strings.Compare(x.ID, y.ID)
	})

	digest, err := ComputeFreezeOptionsCommitment(a.spec.AccordID, a.specDigest, sortedOpts, len(a.proposals), freezeTimestamp)
	if err != nil {
		return FreezeOptionsCommitment{}, err
	}
	sig, err := twoPhaseSign(authority, TwoPhaseFreezeSignDomain, twoPhaseFreezeSignPayload{
		AccordID:         a.spec.AccordID,
		SpecDigest:       a.specDigestHex,
		FreezeAuthority:  pub.ID(),
		ProposalCount:    len(a.proposals),
		FreezeTimestamp:  freezeTimestamp,
		CommitmentDigest: digest,
	})
	if err != nil {
		return FreezeOptionsCommitment{}, err
	}

	commitment := FreezeOptionsCommitment{
		AccordID:         a.spec.AccordID,
		SpecDigest:       a.specDigestHex,
		FreezeAuthority:  pub.ID(),
		Options:          sortedOpts,
		ProposalCount:    len(a.proposals),
		FreezeTimestamp:  freezeTimestamp,
		CommitmentDigest: digest,
		Signature:        sig,
	}
	a.freeze = &commitment
	a.options = sortedOpts
	a.phase = TwoPhaseSealedVoting
	return cloneFreezeCommitment(commitment), nil
}

// EncryptTwoPhaseSealedBallot encrypts a voter's Phase-2 ballot using only the
// public Paillier key and produces binary NXOR01 CDS94 proofs cryptographically
// bound to FreezeOptionsCommitment via contextDigest, signed with voter's Ed25519 key.
func EncryptTwoPhaseSealedBallot(
	spec TwoPhaseSealedAccordSpec,
	freeze FreezeOptionsCommitment,
	voter Identity,
	choices map[string]BallotPosition,
	rationaleHash string,
	castAt int64,
) (TwoPhaseSealedBallot, error) {
	specDigest, pub, err := spec.specDigestWithPublic()
	if err != nil {
		return TwoPhaseSealedBallot{}, err
	}
	specDigestHex := hex.EncodeToString(specDigest[:])
	if freeze.AccordID != spec.AccordID || freeze.SpecDigest != specDigestHex || len(freeze.Options) == 0 || castAt <= 0 || !protocolHash(rationaleHash) {
		return TwoPhaseSealedBallot{}, ErrTwoPhaseBallot
	}
	expectedDigest, err := ComputeFreezeOptionsCommitment(freeze.AccordID, specDigest, freeze.Options, freeze.ProposalCount, freeze.FreezeTimestamp)
	if err != nil || expectedDigest != freeze.CommitmentDigest {
		return TwoPhaseSealedBallot{}, ErrTwoPhaseFreezeMismatch
	}
	vPub, err := voter.Public()
	if err != nil {
		return TwoPhaseSealedBallot{}, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}

	declared := make(map[string]bool, len(freeze.Options))
	for _, opt := range freeze.Options {
		declared[opt.ID] = true
	}
	approveTotal := 0
	for optID, pos := range choices {
		if !declared[optID] || !allowedBallotPosition(pos) {
			return TwoPhaseSealedBallot{}, ErrTwoPhaseBallot
		}
		if pos == BallotApprove {
			approveTotal++
		}
	}
	if spec.BallotMode == BallotSingleChoice && approveTotal > 1 {
		return TwoPhaseSealedBallot{}, ErrTwoPhaseEquivocation
	}

	voterID := vPub.ID()
	contextDigest := TwoPhaseBallotContextDigest(spec.AccordID, specDigest, freeze.CommitmentDigest)

	type encOptResult struct {
		ballot SealedOptionBallot
		appR   *big.Int
	}
	results := make([]encOptResult, len(freeze.Options))
	if err := runParallelOrdered(len(freeze.Options), 0, func(i int) error {
		opt := freeze.Options[i]
		pos := BallotAbstain
		if chosen, ok := choices[opt.ID]; ok {
			pos = chosen
		}
		var appBit, disBit int
		switch pos {
		case BallotApprove:
			appBit = 1
		case BallotDissent:
			disBit = 1
		}

		appCT, appR, err := pub.EncryptBitWithR(appBit)
		if err != nil {
			return err
		}
		appProof, err := pub.ProveBit(
			new(big.Int).SetBytes(appCT),
			appR,
			appBit,
			twoPhaseCDS94Domain(spec.AccordID, contextDigest, voterID, opt.ID, sealedSlotApprove),
		)
		if err != nil {
			return err
		}

		disCT, disR, err := pub.EncryptBitWithR(disBit)
		if err != nil {
			return err
		}
		disProof, err := pub.ProveBit(
			new(big.Int).SetBytes(disCT),
			disR,
			disBit,
			twoPhaseCDS94Domain(spec.AccordID, contextDigest, voterID, opt.ID, sealedSlotDissent),
		)
		if err != nil {
			return err
		}

		exclCT, err := pub.Add(appCT, disCT)
		if err != nil {
			return err
		}
		exclR := pub.MulUnits(appR, disR)
		if exclR == nil {
			return ErrTwoPhaseBallot
		}
		exclProof, err := pub.ProveBit(
			new(big.Int).SetBytes(exclCT),
			exclR,
			appBit+disBit,
			twoPhaseCDS94Domain(spec.AccordID, contextDigest, voterID, opt.ID, sealedSlotExclusive),
		)
		if err != nil {
			return err
		}

		results[i] = encOptResult{
			ballot: SealedOptionBallot{
				OptionID:       opt.ID,
				ApproveCT:      appCT,
				ApproveProof:   appProof,
				DissentCT:      disCT,
				DissentProof:   disProof,
				ExclusiveProof: exclProof,
			},
			appR: appR,
		}
		return nil
	}); err != nil {
		return TwoPhaseSealedBallot{}, err
	}

	outOpts := make([]SealedOptionBallot, len(freeze.Options))
	prodApproveCT := []byte{1}
	prodApproveR := big.NewInt(1)
	for i := range freeze.Options {
		outOpts[i] = results[i].ballot
		if spec.BallotMode == BallotSingleChoice {
			prodApproveCT, err = pub.Add(prodApproveCT, results[i].ballot.ApproveCT)
			if err != nil {
				return TwoPhaseSealedBallot{}, err
			}
			prodApproveR = pub.MulUnits(prodApproveR, results[i].appR)
			if prodApproveR == nil {
				return TwoPhaseSealedBallot{}, ErrTwoPhaseBallot
			}
		}
	}

	var singleChoiceProof []byte
	if spec.BallotMode == BallotSingleChoice {
		singleChoiceProof, err = pub.ProveBit(
			new(big.Int).SetBytes(prodApproveCT),
			prodApproveR,
			approveTotal,
			twoPhaseCDS94Domain(spec.AccordID, contextDigest, voterID, "", sealedSlotSingleChoice),
		)
		if err != nil {
			return TwoPhaseSealedBallot{}, err
		}
	}

	payload := SealedBallotPayload{
		Options:           outOpts,
		SingleChoiceProof: singleChoiceProof,
		RationaleHash:     rationaleHash,
	}
	sig, err := twoPhaseSign(voter, TwoPhaseBallotSignDomain, twoPhaseBallotSignPayload{
		AccordID:               spec.AccordID,
		SpecDigest:             specDigestHex,
		FreezeCommitmentDigest: freeze.CommitmentDigest,
		ContextDigest:          contextDigest,
		VoterID:                voterID,
		Ballot:                 payload,
		CastAt:                 castAt,
	})
	if err != nil {
		return TwoPhaseSealedBallot{}, err
	}
	return TwoPhaseSealedBallot{
		AccordID:               spec.AccordID,
		SpecDigest:             specDigestHex,
		FreezeCommitmentDigest: freeze.CommitmentDigest,
		ContextDigest:          contextDigest,
		VoterID:                voterID,
		Ballot:                 payload,
		CastAt:                 castAt,
		Signature:              sig,
	}, nil
}

// CastSealedBallot verifies and records a voter's Phase-2 binary NXOR01 CDS94
// sealed ballot pinned to FreezeOptionsCommitment.
func (a *TwoPhaseSealedAccord) CastSealedBallot(ballot TwoPhaseSealedBallot) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != TwoPhaseSealedVoting || a.freeze == nil {
		return ErrTwoPhasePhase
	}
	if a.ballotByVoter[ballot.VoterID] {
		return ErrTwoPhaseEquivocation
	}
	if err := verifyTwoPhaseBallotWithPub(a.spec, a.specDigest, *a.freeze, a.participants, a.voters, a.pubKey, ballot); err != nil {
		return err
	}

	a.ballots = append(a.ballots, cloneTwoPhaseBallot(ballot))
	slices.SortFunc(a.ballots, func(x, y TwoPhaseSealedBallot) int {
		return strings.Compare(x.VoterID, y.VoterID)
	})
	a.ballotByVoter[ballot.VoterID] = true
	return nil
}

func verifyTwoPhaseBallotWithPub(
	spec TwoPhaseSealedAccordSpec,
	specDigest [32]byte,
	freeze FreezeOptionsCommitment,
	participants map[string]Public,
	voters map[string]TwoPhaseVoter,
	pub *he.Paillier,
	ballot TwoPhaseSealedBallot,
) error {
	specDigestHex := hex.EncodeToString(specDigest[:])
	if ballot.AccordID != spec.AccordID || ballot.CastAt <= 0 || ballot.CastAt < freeze.FreezeTimestamp || !protocolHash(ballot.Ballot.RationaleHash) {
		return ErrTwoPhaseBallot
	}
	expectedCtx := TwoPhaseBallotContextDigest(spec.AccordID, specDigest, freeze.CommitmentDigest)
	if ballot.SpecDigest != specDigestHex || ballot.FreezeCommitmentDigest != freeze.CommitmentDigest || ballot.ContextDigest != expectedCtx {
		return ErrTwoPhaseFreezeMismatch
	}
	if _, ok := voters[ballot.VoterID]; !ok {
		return ErrTwoPhaseAuthority
	}
	voterPub, ok := participants[ballot.VoterID]
	if !ok {
		return ErrTwoPhaseAuthority
	}
	if err := twoPhaseVerify(voterPub, TwoPhaseBallotSignDomain, twoPhaseBallotSignPayload{
		AccordID:               ballot.AccordID,
		SpecDigest:             ballot.SpecDigest,
		FreezeCommitmentDigest: ballot.FreezeCommitmentDigest,
		ContextDigest:          ballot.ContextDigest,
		VoterID:                ballot.VoterID,
		Ballot:                 ballot.Ballot,
		CastAt:                 ballot.CastAt,
	}, ballot.Signature); err != nil {
		return err
	}

	if len(ballot.Ballot.Options) != len(freeze.Options) {
		return ErrTwoPhaseFreezeMismatch
	}
	for i, opt := range freeze.Options {
		if ballot.Ballot.Options[i].OptionID != opt.ID {
			return ErrTwoPhaseFreezeMismatch
		}
		if len(ballot.Ballot.Options[i].DissentRandomness) != 0 {
			return ErrTwoPhaseBallot
		}
	}
	if spec.BallotMode != BallotSingleChoice && len(ballot.Ballot.SingleChoiceProof) != 0 {
		return ErrTwoPhaseBallot
	}

	type proofCheck struct {
		ct     []byte
		ct2    []byte
		proof  []byte
		domain []byte
		kind   int // 0=bit, 1=excl, 2=singleChoice
	}
	checks := make([]proofCheck, 0, len(freeze.Options)*3+1)
	allApproveCTs := make([][]byte, len(freeze.Options))

	for i, ob := range ballot.Ballot.Options {
		if !twoPhaseIsBinaryNXOR01Proof(ob.ApproveProof) ||
			!twoPhaseIsBinaryNXOR01Proof(ob.DissentProof) ||
			!twoPhaseIsBinaryNXOR01Proof(ob.ExclusiveProof) {
			return ErrTwoPhaseBallot
		}
		checks = append(checks,
			proofCheck{
				ct:     ob.ApproveCT,
				proof:  ob.ApproveProof,
				domain: twoPhaseCDS94Domain(spec.AccordID, expectedCtx, ballot.VoterID, ob.OptionID, sealedSlotApprove),
				kind:   0,
			},
			proofCheck{
				ct:     ob.DissentCT,
				proof:  ob.DissentProof,
				domain: twoPhaseCDS94Domain(spec.AccordID, expectedCtx, ballot.VoterID, ob.OptionID, sealedSlotDissent),
				kind:   0,
			},
			proofCheck{
				ct:     ob.ApproveCT,
				ct2:    ob.DissentCT,
				proof:  ob.ExclusiveProof,
				domain: twoPhaseCDS94Domain(spec.AccordID, expectedCtx, ballot.VoterID, ob.OptionID, sealedSlotExclusive),
				kind:   1,
			},
		)
		allApproveCTs[i] = ob.ApproveCT
	}
	if spec.BallotMode == BallotSingleChoice {
		if !twoPhaseIsBinaryNXOR01Proof(ballot.Ballot.SingleChoiceProof) {
			return ErrTwoPhaseBallot
		}
		checks = append(checks, proofCheck{
			proof:  ballot.Ballot.SingleChoiceProof,
			domain: twoPhaseCDS94Domain(spec.AccordID, expectedCtx, ballot.VoterID, "", sealedSlotSingleChoice),
			kind:   2,
		})
	}

	seqInner := resolveSealedWorkers(len(checks), 0) >= 4
	verifyBit := func(ct, proof, domain []byte) error {
		if seqInner {
			return pub.VerifyBitSeq(ct, proof, domain)
		}
		return pub.VerifyBit(ct, proof, domain)
	}

	return runParallelOrdered(len(checks), 0, func(idx int) error {
		ch := checks[idx]
		switch ch.kind {
		case 0:
			if err := verifyBit(ch.ct, ch.proof, ch.domain); err != nil {
				return ErrTwoPhaseBallot
			}
		case 1:
			exclCT, err := pub.Add(ch.ct, ch.ct2)
			if err != nil {
				return ErrTwoPhaseBallot
			}
			if err := verifyBit(exclCT, ch.proof, ch.domain); err != nil {
				return ErrTwoPhaseBallot
			}
		case 2:
			prod := []byte{1}
			for _, ct := range allApproveCTs {
				var err error
				prod, err = pub.Add(prod, ct)
				if err != nil {
					return ErrTwoPhaseBallot
				}
			}
			if err := verifyBit(prod, ch.proof, ch.domain); err != nil {
				return ErrTwoPhaseBallot
			}
		}
		return nil
	})
}

type twoPhaseOptionAggregate struct {
	optionID        string
	approveCountCT  []byte
	approveWeightCT []byte
	dissentCountCT  []byte
	dissentWeightCT []byte
	requiredRoles   []RoleRequirement
	roleCountCT     map[string][]byte
	roleWeightCT    map[string][]byte
}

func computeTwoPhaseAggregates(
	spec TwoPhaseSealedAccordSpec,
	frozenOpts []AccordOption,
	voters map[string]TwoPhaseVoter,
	ballots []TwoPhaseSealedBallot,
	pub *he.Paillier,
) ([]twoPhaseOptionAggregate, uint64, uint64, error) {
	aggs := make([]twoPhaseOptionAggregate, len(frozenOpts))
	for i, opt := range frozenOpts {
		reqs := mergeMandatoryRoles(spec.MandatoryRoles, opt.ExtraMandatoryRoles)
		rc := make(map[string][]byte, len(reqs))
		rw := make(map[string][]byte, len(reqs))
		for _, r := range reqs {
			rc[r.Role] = []byte{1}
			rw[r.Role] = []byte{1}
		}
		aggs[i] = twoPhaseOptionAggregate{
			optionID:        opt.ID,
			approveCountCT:  []byte{1},
			approveWeightCT: []byte{1},
			dissentCountCT:  []byte{1},
			dissentWeightCT: []byte{1},
			requiredRoles:   reqs,
			roleCountCT:     rc,
			roleWeightCT:    rw,
		}
	}

	var partCount, partWeight uint64
	for _, b := range ballots {
		v, ok := voters[b.VoterID]
		if !ok {
			return nil, 0, 0, ErrTwoPhaseAuthority
		}
		partCount++
		partWeight += v.Weight
	}

	if err := runParallelOrdered(len(frozenOpts), 0, func(optIdx int) error {
		agg := &aggs[optIdx]
		var err error
		for _, b := range ballots {
			v := voters[b.VoterID]
			ob := b.Ballot.Options[optIdx]
			if ob.OptionID != agg.optionID {
				return ErrTwoPhaseFreezeMismatch
			}
			agg.approveCountCT, err = pub.Add(agg.approveCountCT, ob.ApproveCT)
			if err != nil {
				return ErrTwoPhaseTally
			}
			wApp, err := pub.Scale(ob.ApproveCT, v.Weight)
			if err != nil {
				return ErrTwoPhaseTally
			}
			agg.approveWeightCT, err = pub.Add(agg.approveWeightCT, wApp)
			if err != nil {
				return ErrTwoPhaseTally
			}
			agg.dissentCountCT, err = pub.Add(agg.dissentCountCT, ob.DissentCT)
			if err != nil {
				return ErrTwoPhaseTally
			}
			wDis, err := pub.Scale(ob.DissentCT, v.Weight)
			if err != nil {
				return ErrTwoPhaseTally
			}
			agg.dissentWeightCT, err = pub.Add(agg.dissentWeightCT, wDis)
			if err != nil {
				return ErrTwoPhaseTally
			}
			for _, req := range agg.requiredRoles {
				if slices.Contains(v.DomainRoles, req.Role) {
					agg.roleCountCT[req.Role], err = pub.Add(agg.roleCountCT[req.Role], ob.ApproveCT)
					if err != nil {
						return ErrTwoPhaseTally
					}
					agg.roleWeightCT[req.Role], err = pub.Add(agg.roleWeightCT[req.Role], wApp)
					if err != nil {
						return ErrTwoPhaseTally
					}
				}
			}
		}
		return nil
	}); err != nil {
		return nil, 0, 0, err
	}

	return aggs, partCount, partWeight, nil
}

func evaluateTwoPhaseOutcome(
	spec TwoPhaseSealedAccordSpec,
	frozenOpts []AccordOption,
	proof SealedTallyProof,
	partCount, partWeight uint64,
	factSet *GovernanceEvidenceSet,
) ([]OptionTally, string, DeadlockReason) {
	govOpts := make([]GovernanceOption, len(frozenOpts))
	aggs := make([]GovernanceAggregateOption, len(frozenOpts))
	for i, opt := range frozenOpts {
		govOpts[i] = accordOptionToGovernance(opt)
		op := proof.Options[i]
		var roleTallies []GovernanceAggregateRoleTally
		if len(op.RoleTallies) > 0 {
			roleTallies = make([]GovernanceAggregateRoleTally, len(op.RoleTallies))
			for j, rt := range op.RoleTallies {
				roleTallies[j] = GovernanceAggregateRoleTally{
					Role:          rt.Role,
					ApproveCount:  rt.ApproveCount,
					ApproveWeight: rt.ApproveWeight,
				}
			}
		}
		aggs[i] = GovernanceAggregateOption{
			OptionID:      opt.ID,
			ApproveCount:  op.ApproveCount,
			ApproveWeight: op.ApproveWeight,
			DissentCount:  op.DissentCount,
			DissentWeight: op.DissentWeight,
			RoleTallies:   roleTallies,
		}
	}
	decision, err := EvaluateGovernance(
		spec.governanceRules(),
		govOpts,
		GovernanceBallotState{
			UseAggregates:       true,
			ParticipatingCount:  partCount,
			ParticipatingWeight: partWeight,
			Aggregates:          aggs,
		},
		factSet,
		spec.evidenceScope(),
	)
	if err != nil {
		return nil, "", DeadlockAllDisqualifiedByEvidence
	}
	return decision.Tallies, decision.WinningOptionID, decision.DeadlockReason
}

// Tally homomorphically aggregates all Phase-2 sealed ballots, decrypts ONLY
// the aggregate ciphertexts with GMR-backed Paillier equality proofs, signs
// the tally outcome with TallyAuthority, and transitions to TwoPhaseTallied.
func (a *TwoPhaseSealedAccord) Tally(authority Identity, tallyKey *SealedTallyKey, talliedAt int64) (TwoPhaseTallyResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.phase != TwoPhaseSealedVoting || a.freeze == nil {
		return TwoPhaseTallyResult{}, ErrTwoPhasePhase
	}
	if tallyKey == nil || tallyKey.p == nil || talliedAt <= 0 || talliedAt < a.freeze.FreezeTimestamp {
		return TwoPhaseTallyResult{}, ErrTwoPhaseTally
	}
	for _, b := range a.ballots {
		if b.CastAt > talliedAt {
			return TwoPhaseTallyResult{}, ErrTwoPhaseTally
		}
	}
	pub, err := authority.Public()
	if err != nil {
		return TwoPhaseTallyResult{}, fmt.Errorf("%w: %v", ErrTwoPhaseSignature, err)
	}
	reg, ok := a.participants[pub.ID()]
	if !ok || !bytes.Equal(reg.Signing, pub.Signing) || pub.ID() != a.spec.TallyAuthority {
		return TwoPhaseTallyResult{}, ErrTwoPhaseAuthority
	}
	if !bytes.Equal(tallyKey.PublicKey(), a.spec.PaillierPublicKey) {
		return TwoPhaseTallyResult{}, ErrTwoPhaseAuthority
	}

	aggs, partCount, partWeight, err := computeTwoPhaseAggregates(a.spec, a.freeze.Options, a.voters, a.ballots, a.pubKey)
	if err != nil {
		return TwoPhaseTallyResult{}, err
	}

	type decryptJob struct {
		ct    []byte
		val   uint64
		proof []byte
	}
	totalJobs := 0
	for _, agg := range aggs {
		totalJobs += 4 + 2*len(agg.requiredRoles)
	}
	jobs := make([]decryptJob, 0, totalJobs)
	for _, agg := range aggs {
		jobs = append(jobs,
			decryptJob{ct: agg.approveCountCT},
			decryptJob{ct: agg.approveWeightCT},
			decryptJob{ct: agg.dissentCountCT},
			decryptJob{ct: agg.dissentWeightCT},
		)
		for _, req := range agg.requiredRoles {
			jobs = append(jobs,
				decryptJob{ct: agg.roleCountCT[req.Role]},
				decryptJob{ct: agg.roleWeightCT[req.Role]},
			)
		}
	}

	if err := runParallelOrdered(len(jobs), 0, func(idx int) error {
		m, pf, err := tallyKey.p.DecryptAndProve(jobs[idx].ct)
		if err != nil || !m.IsUint64() {
			return ErrTwoPhaseTally
		}
		jobs[idx].val = m.Uint64()
		jobs[idx].proof = pf
		return nil
	}); err != nil {
		return TwoPhaseTallyResult{}, err
	}

	optProofs := make([]SealedOptionTallyProof, len(aggs))
	pos := 0
	for i, agg := range aggs {
		op := SealedOptionTallyProof{
			OptionID:           agg.optionID,
			ApproveCount:       jobs[pos].val,
			ApproveCountProof:  jobs[pos].proof,
			ApproveWeight:      jobs[pos+1].val,
			ApproveWeightProof: jobs[pos+1].proof,
			DissentCount:       jobs[pos+2].val,
			DissentCountProof:  jobs[pos+2].proof,
			DissentWeight:      jobs[pos+3].val,
			DissentWeightProof: jobs[pos+3].proof,
		}
		pos += 4
		if len(agg.requiredRoles) > 0 {
			op.RoleTallies = make([]SealedRoleTallyProof, len(agg.requiredRoles))
			for j, req := range agg.requiredRoles {
				op.RoleTallies[j] = SealedRoleTallyProof{
					Role:               req.Role,
					ApproveCount:       jobs[pos].val,
					ApproveCountProof:  jobs[pos].proof,
					ApproveWeight:      jobs[pos+1].val,
					ApproveWeightProof: jobs[pos+1].proof,
				}
				pos += 2
			}
		}
		optProofs[i] = op
	}

	tallyProof := SealedTallyProof{Options: optProofs}
	govFactsSlice := make([]GovernanceEvidenceFact, 0, len(a.govFacts))
	for _, gf := range a.govFacts {
		govFactsSlice = append(govFactsSlice, gf)
	}
	factSet, err := NewGovernanceEvidenceSet(a.spec.evidenceScope(), govFactsSlice...)
	if err != nil {
		return TwoPhaseTallyResult{}, err
	}
	tallies, winnerID, deadlock := evaluateTwoPhaseOutcome(a.spec, a.freeze.Options, tallyProof, partCount, partWeight, factSet)

	sig, err := twoPhaseSign(authority, TwoPhaseTallySignDomain, twoPhaseTallySignPayload{
		AccordID:               a.spec.AccordID,
		SpecDigest:             a.specDigestHex,
		FreezeCommitmentDigest: a.freeze.CommitmentDigest,
		TallyAuthority:         pub.ID(),
		ParticipatingCount:     partCount,
		ParticipatingWeight:    partWeight,
		Proof:                  tallyProof,
		OptionTallies:          tallies,
		WinningOptionID:        winnerID,
		DeadlockReason:         deadlock,
		TalliedAt:              talliedAt,
	})
	if err != nil {
		return TwoPhaseTallyResult{}, err
	}

	res := TwoPhaseTallyResult{
		AccordID:               a.spec.AccordID,
		SpecDigest:             a.specDigestHex,
		FreezeCommitmentDigest: a.freeze.CommitmentDigest,
		TallyAuthority:         pub.ID(),
		ParticipatingCount:     partCount,
		ParticipatingWeight:    partWeight,
		Proof:                  tallyProof,
		OptionTallies:          tallies,
		WinningOptionID:        winnerID,
		DeadlockReason:         deadlock,
		TalliedAt:              talliedAt,
		Signature:              sig,
	}
	a.tally = &res
	a.phase = TwoPhaseTallied
	return cloneTwoPhaseTallyResult(res), nil
}

// Bundle returns a detached portable offline-verifiable bundle for a.
func (a *TwoPhaseSealedAccord) Bundle() TwoPhaseSealedAccordBundle {
	a.mu.Lock()
	defer a.mu.Unlock()

	var proposals []SignedOptionProposal
	if len(a.proposals) > 0 {
		proposals = make([]SignedOptionProposal, len(a.proposals))
		for i, p := range a.proposals {
			proposals[i] = cloneSignedOptionProposal(p)
		}
	}
	var attests []TwoPhaseSignedAttest
	if len(a.attests) > 0 {
		attests = make([]TwoPhaseSignedAttest, len(a.attests))
		for i, at := range a.attests {
			attests[i] = TwoPhaseSignedAttest{
				AccordID:   at.AccordID,
				SpecDigest: at.SpecDigest,
				AttesterID: at.AttesterID,
				Height:     at.Height,
				Payload:    cloneTwoPhaseAttestPayload(at.Payload),
				Signature:  slices.Clone(at.Signature),
			}
		}
	}
	var freeze *FreezeOptionsCommitment
	if a.freeze != nil {
		fc := cloneFreezeCommitment(*a.freeze)
		freeze = &fc
	}
	var ballots []TwoPhaseSealedBallot
	if len(a.ballots) > 0 {
		ballots = make([]TwoPhaseSealedBallot, len(a.ballots))
		for i, b := range a.ballots {
			ballots[i] = cloneTwoPhaseBallot(b)
		}
	}
	var tally *TwoPhaseTallyResult
	if a.tally != nil {
		tr := cloneTwoPhaseTallyResult(*a.tally)
		tally = &tr
	}
	return TwoPhaseSealedAccordBundle{
		Spec:      cloneTwoPhaseSpec(a.spec),
		Proposals: proposals,
		Attests:   attests,
		Freeze:    freeze,
		Ballots:   ballots,
		Tally:     tally,
	}
}

// VerifyTwoPhaseSealedAccord is a pure public-key offline verifier that replays
// and cryptographically checks:
//  1. TwoPhaseSealedAccordSpec invariants and Paillier public modulus validity;
//  2. Phase-1 signed proposal log, proposal bounds, OptionGuards, and unique IDs;
//  3. Optional signed upstream evidence attestations;
//  4. Atomic FreezeOptionsCommitment SHA-256 recomputation and Ed25519 signature,
//     rejecting ANY post-freeze option addition, deletion, reordering, or tampering;
//  5. Phase-2 voter signatures and binary NXOR01 CDS94 proofs bound via contextDigest
//     to FreezeOptionsCommitment;
//  6. Homomorphic Paillier tally recomputation, GMR equality proofs, TallyAuthority
//     Ed25519 signature, and deterministic winner / deadlock outcome verification.
func VerifyTwoPhaseSealedAccord(bundle TwoPhaseSealedAccordBundle) error {
	_, _, err := verifyTwoPhaseSealedAccordWithFacts(bundle, TrustedSoDContextV3{})
	return err
}

// VerifyTwoPhaseSealedAccordWithContext verifies bundle offline with explicit
// trusted SoD policy context for native V3 evidence attestations.
func VerifyTwoPhaseSealedAccordWithContext(bundle TwoPhaseSealedAccordBundle, sodCtx TrustedSoDContextV3) error {
	_, _, err := verifyTwoPhaseSealedAccordWithFacts(bundle, sodCtx)
	return err
}

func verifyTwoPhaseSealedAccordWithFacts(bundle TwoPhaseSealedAccordBundle, sodCtx TrustedSoDContextV3) ([]VerifiedEvidenceFact, *GovernanceEvidenceSet, error) {
	spec := bundle.Spec
	specDigest, err := spec.SpecDigest()
	if err != nil {
		return nil, nil, err
	}
	specDigestHex := hex.EncodeToString(specDigest[:])
	pub, err := he.FromPublic(spec.PaillierPublicKey)
	if err != nil {
		return nil, nil, ErrTwoPhaseSpec
	}

	participants := make(map[string]Public, len(spec.Participants))
	for _, p := range spec.Participants {
		participants[p.ID()] = p
	}
	proposers := make(map[string]bool, len(spec.AuthorizedProposers))
	for _, id := range spec.AuthorizedProposers {
		proposers[id] = true
	}
	attesters := make(map[string]bool)
	if len(spec.AuthorizedAttesters) > 0 {
		for _, id := range spec.AuthorizedAttesters {
			attesters[id] = true
		}
	} else {
		for id := range participants {
			attesters[id] = true
		}
	}
	voters := make(map[string]TwoPhaseVoter, len(spec.Voters))
	roleVoterCount := make(map[string]uint64)
	roleVoterWeight := make(map[string]uint64)
	for _, v := range spec.Voters {
		cv := TwoPhaseVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: slices.Clone(v.DomainRoles)}
		slices.Sort(cv.DomainRoles)
		voters[v.Actor] = cv
		for _, dr := range cv.DomainRoles {
			roleVoterCount[dr]++
			roleVoterWeight[dr] += cv.Weight
		}
	}
	evidenceByID := make(map[string]EvidenceSlot, len(spec.Evidence))
	for _, slot := range spec.Evidence {
		evidenceByID[slot.ID] = slot
	}

	// 1. Replay Phase-1 proposals (GenesisOptions + signed proposals).
	accumulated := make([]AccordOption, 0, len(spec.GenesisOptions)+len(bundle.Proposals))
	seenOptIDs := make(map[string]bool, len(spec.GenesisOptions)+len(bundle.Proposals))
	for _, opt := range spec.GenesisOptions {
		accumulated = append(accumulated, cloneAccordOption(opt))
		seenOptIDs[opt.ID] = true
	}

	for i, prop := range bundle.Proposals {
		if prop.AccordID != spec.AccordID || prop.SpecDigest != specDigestHex || prop.ProposalSeq != uint64(i+1) || prop.ProposedAt <= 0 {
			return nil, nil, ErrTwoPhaseProposalWindow
		}
		if spec.ProposalCloseAt > 0 && prop.ProposedAt >= spec.ProposalCloseAt {
			return nil, nil, ErrTwoPhaseProposalWindow
		}
		if !proposers[prop.ProposerID] {
			return nil, nil, ErrTwoPhaseAuthority
		}
		pPub, ok := participants[prop.ProposerID]
		if !ok {
			return nil, nil, ErrTwoPhaseAuthority
		}
		if err := validateAccordOption(prop.Option, evidenceByID, roleVoterCount, roleVoterWeight); err != nil {
			return nil, nil, ErrTwoPhaseSpec
		}
		if seenOptIDs[prop.Option.ID] {
			return nil, nil, ErrTwoPhaseOptionDuplicate
		}
		if len(accumulated) >= spec.MaxOptions {
			return nil, nil, ErrTwoPhaseProposalWindow
		}
		if err := twoPhaseVerify(pPub, TwoPhaseProposalSignDomain, twoPhaseProposalSignPayload{
			AccordID:    prop.AccordID,
			SpecDigest:  prop.SpecDigest,
			ProposalSeq: prop.ProposalSeq,
			ProposerID:  prop.ProposerID,
			Option:      prop.Option,
			ProposedAt:  prop.ProposedAt,
		}, prop.Signature); err != nil {
			return nil, nil, err
		}
		accumulated = append(accumulated, cloneAccordOption(prop.Option))
		seenOptIDs[prop.Option.ID] = true
	}

	// 2. Replay optional signed evidence attestations.
	scope := spec.evidenceScope()
	facts := make(map[string]VerifiedEvidenceFact, len(bundle.Attests))
	govFactsSlice := make([]GovernanceEvidenceFact, 0, len(bundle.Attests))
	verFactsSlice := make([]VerifiedEvidenceFact, 0, len(bundle.Attests))
	for _, at := range bundle.Attests {
		if at.AccordID != spec.AccordID || at.SpecDigest != specDigestHex || at.Height == 0 {
			return nil, nil, ErrAccordEvidence
		}
		if !attesters[at.AttesterID] {
			return nil, nil, ErrTwoPhaseAuthority
		}
		aPub, ok := participants[at.AttesterID]
		if !ok {
			return nil, nil, ErrTwoPhaseAuthority
		}
		if err := twoPhaseVerify(aPub, TwoPhaseAttestSignDomain, twoPhaseAttestSignPayload{
			AccordID:   at.AccordID,
			SpecDigest: at.SpecDigest,
			AttesterID: at.AttesterID,
			Height:     at.Height,
			Payload:    at.Payload,
		}, at.Signature); err != nil {
			return nil, nil, err
		}
		slot, exists := evidenceByID[at.Payload.EvidenceID]
		if !exists {
			return nil, nil, ErrAccordEvidence
		}
		if _, dup := facts[slot.ID]; dup {
			return nil, nil, ErrAccordEvidence
		}
		if slot.RequiredAttester != "" && at.AttesterID != slot.RequiredAttester {
			return nil, nil, ErrTwoPhaseAuthority
		}
		var (
			fact    VerifiedEvidenceFact
			govFact GovernanceEvidenceFact
		)
		if slot.Kind == EvidenceTaskHandoffV3 || slot.Kind == EvidenceProtocolV3 {
			govFact, fact, err = VerifyEvidenceAttestationV3(slot, at.Payload, at.AttesterID, at.Height, scope, sodCtx)
		} else {
			// RETIRE-IN-T2: remove legacy V2 evidence branch once session/ migrates.
			fact, err = verifyAttestEvidence(slot, at.Payload, at.AttesterID, at.Height)
			if err == nil {
				govFact = mintGovernanceEvidenceFact(scope, fact)
			}
		}
		if err != nil {
			return nil, nil, err
		}
		facts[slot.ID] = fact
		govFactsSlice = append(govFactsSlice, govFact)
		verFactsSlice = append(verFactsSlice, fact)
	}
	factSet, err := NewGovernanceEvidenceSet(scope, govFactsSlice...)
	if err != nil {
		return nil, nil, err
	}

	// 3. Verify atomic FreezeOptionsCommitment and detect any post-freeze tampering.
	if bundle.Freeze == nil {
		return nil, nil, ErrTwoPhasePhase
	}
	freeze := *bundle.Freeze
	if freeze.AccordID != spec.AccordID || freeze.SpecDigest != specDigestHex || freeze.FreezeAuthority != spec.FreezeAuthority ||
		freeze.FreezeTimestamp <= 0 || freeze.ProposalCount != len(bundle.Proposals) ||
		len(bundle.Proposals) < spec.MinProposals {
		return nil, nil, ErrTwoPhaseFreezeMismatch
	}
	for _, prop := range bundle.Proposals {
		if prop.ProposedAt > freeze.FreezeTimestamp {
			return nil, nil, ErrTwoPhaseFreezeMismatch
		}
	}
	fPub, ok := participants[freeze.FreezeAuthority]
	if !ok {
		return nil, nil, ErrTwoPhaseAuthority
	}

	// Sort replayed Phase-1 options canonically and require exact equality with Freeze.Options.
	expectedSorted := make([]AccordOption, len(accumulated))
	copy(expectedSorted, accumulated)
	slices.SortFunc(expectedSorted, func(x, y AccordOption) int {
		return strings.Compare(x.ID, y.ID)
	})

	if len(freeze.Options) != len(expectedSorted) {
		return nil, nil, ErrTwoPhaseFreezeMismatch
	}
	for i := range expectedSorted {
		rawExpected, err1 := json.Marshal(expectedSorted[i])
		rawFrozen, err2 := json.Marshal(freeze.Options[i])
		if err1 != nil || err2 != nil || !bytes.Equal(rawExpected, rawFrozen) {
			return nil, nil, ErrTwoPhaseFreezeMismatch
		}
	}

	expectedDigest, err := ComputeFreezeOptionsCommitment(spec.AccordID, specDigest, expectedSorted, len(bundle.Proposals), freeze.FreezeTimestamp)
	if err != nil || expectedDigest != freeze.CommitmentDigest {
		return nil, nil, ErrTwoPhaseFreezeMismatch
	}
	if err := twoPhaseVerify(fPub, TwoPhaseFreezeSignDomain, twoPhaseFreezeSignPayload{
		AccordID:         freeze.AccordID,
		SpecDigest:       freeze.SpecDigest,
		FreezeAuthority:  freeze.FreezeAuthority,
		ProposalCount:    freeze.ProposalCount,
		FreezeTimestamp:  freeze.FreezeTimestamp,
		CommitmentDigest: freeze.CommitmentDigest,
	}, freeze.Signature); err != nil {
		return nil, nil, err
	}

	// 4. Verify every Phase-2 binary NXOR01 CDS94 sealed ballot pinned to FreezeOptionsCommitment.
	seenVoterBallot := make(map[string]bool, len(bundle.Ballots))
	for _, b := range bundle.Ballots {
		if seenVoterBallot[b.VoterID] {
			return nil, nil, ErrTwoPhaseEquivocation
		}
		seenVoterBallot[b.VoterID] = true
	}
	if err := runParallelOrdered(len(bundle.Ballots), 0, func(i int) error {
		return verifyTwoPhaseBallotWithPub(spec, specDigest, freeze, participants, voters, pub, bundle.Ballots[i])
	}); err != nil {
		return nil, nil, err
	}

	// 5. Verify homomorphic tally, GMR equality proofs, signature, and deterministic outcome.
	if bundle.Tally == nil {
		return nil, nil, ErrTwoPhaseTally
	}
	tr := *bundle.Tally
	if tr.AccordID != spec.AccordID || tr.SpecDigest != specDigestHex || tr.FreezeCommitmentDigest != freeze.CommitmentDigest ||
		tr.TallyAuthority != spec.TallyAuthority || tr.TalliedAt <= 0 || tr.TalliedAt < freeze.FreezeTimestamp {
		return nil, nil, ErrTwoPhaseTally
	}
	for _, b := range bundle.Ballots {
		if b.CastAt > tr.TalliedAt {
			return nil, nil, ErrTwoPhaseTally
		}
	}
	tPub, ok := participants[tr.TallyAuthority]
	if !ok {
		return nil, nil, ErrTwoPhaseAuthority
	}
	if err := twoPhaseVerify(tPub, TwoPhaseTallySignDomain, twoPhaseTallySignPayload{
		AccordID:               tr.AccordID,
		SpecDigest:             tr.SpecDigest,
		FreezeCommitmentDigest: tr.FreezeCommitmentDigest,
		TallyAuthority:         tr.TallyAuthority,
		ParticipatingCount:     tr.ParticipatingCount,
		ParticipatingWeight:    tr.ParticipatingWeight,
		Proof:                  tr.Proof,
		OptionTallies:          tr.OptionTallies,
		WinningOptionID:        tr.WinningOptionID,
		DeadlockReason:         tr.DeadlockReason,
		TalliedAt:              tr.TalliedAt,
	}, tr.Signature); err != nil {
		return nil, nil, err
	}

	aggs, partCount, partWeight, err := computeTwoPhaseAggregates(spec, freeze.Options, voters, bundle.Ballots, pub)
	if err != nil {
		return nil, nil, err
	}
	if tr.ParticipatingCount != partCount || tr.ParticipatingWeight != partWeight {
		return nil, nil, ErrTwoPhaseTally
	}
	if len(tr.Proof.Options) != len(freeze.Options) {
		return nil, nil, ErrTwoPhaseTally
	}

	type eqVerifyJob struct {
		ct    []byte
		val   uint64
		proof []byte
	}
	totalChecks := 0
	for i := range freeze.Options {
		totalChecks += 4 + 2*len(aggs[i].requiredRoles)
	}
	eqJobs := make([]eqVerifyJob, 0, totalChecks)

	for i, opt := range freeze.Options {
		op := tr.Proof.Options[i]
		agg := aggs[i]
		if op.OptionID != opt.ID {
			return nil, nil, ErrTwoPhaseTally
		}
		if op.ApproveCount > partCount || op.DissentCount > partCount ||
			op.ApproveCount > partCount-op.DissentCount ||
			op.ApproveWeight > partWeight || op.DissentWeight > partWeight ||
			op.ApproveWeight > partWeight-op.DissentWeight {
			return nil, nil, ErrTwoPhaseTally
		}
		if len(op.RoleTallies) != len(agg.requiredRoles) {
			return nil, nil, ErrTwoPhaseTally
		}
		eqJobs = append(eqJobs,
			eqVerifyJob{ct: agg.approveCountCT, val: op.ApproveCount, proof: op.ApproveCountProof},
			eqVerifyJob{ct: agg.approveWeightCT, val: op.ApproveWeight, proof: op.ApproveWeightProof},
			eqVerifyJob{ct: agg.dissentCountCT, val: op.DissentCount, proof: op.DissentCountProof},
			eqVerifyJob{ct: agg.dissentWeightCT, val: op.DissentWeight, proof: op.DissentWeightProof},
		)
		for j, req := range agg.requiredRoles {
			rt := op.RoleTallies[j]
			if rt.Role != req.Role || rt.ApproveCount > op.ApproveCount || rt.ApproveWeight > op.ApproveWeight {
				return nil, nil, ErrTwoPhaseTally
			}
			eqJobs = append(eqJobs,
				eqVerifyJob{ct: agg.roleCountCT[req.Role], val: rt.ApproveCount, proof: rt.ApproveCountProof},
				eqVerifyJob{ct: agg.roleWeightCT[req.Role], val: rt.ApproveWeight, proof: rt.ApproveWeightProof},
			)
		}
	}

	seqInner := resolveSealedWorkers(len(eqJobs), 0) >= 4
	if err := runParallelOrdered(len(eqJobs), 0, func(idx int) error {
		job := eqJobs[idx]
		var ok bool
		var err error
		if seqInner {
			ok, err = pub.VerifyEqualSeq(job.ct, new(big.Int).SetUint64(job.val), job.proof)
		} else {
			ok, err = pub.VerifyEqual(job.ct, new(big.Int).SetUint64(job.val), job.proof)
		}
		if err != nil || !ok {
			return ErrTwoPhaseTally
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}

	expectedTallies, expectedWinner, expectedDeadlock := evaluateTwoPhaseOutcome(spec, freeze.Options, tr.Proof, partCount, partWeight, factSet)
	if tr.WinningOptionID != expectedWinner || tr.DeadlockReason != expectedDeadlock {
		return nil, nil, ErrTwoPhaseTally
	}
	rawExpTallies, err1 := json.Marshal(expectedTallies)
	rawGotTallies, err2 := json.Marshal(tr.OptionTallies)
	if err1 != nil || err2 != nil || !bytes.Equal(rawExpTallies, rawGotTallies) {
		return nil, nil, ErrTwoPhaseTally
	}

	return verFactsSlice, factSet, nil
}

// --- Explicit typed cloners for TwoPhaseSealedAccord ---

func cloneTwoPhaseSpec(s TwoPhaseSealedAccordSpec) TwoPhaseSealedAccordSpec {
	out := s
	if len(s.Participants) > 0 {
		out.Participants = make([]Public, len(s.Participants))
		for i, p := range s.Participants {
			out.Participants[i] = clonePublic(p)
		}
	} else {
		out.Participants = nil
	}
	out.AuthorizedProposers = cloneNonEmptyStrings(s.AuthorizedProposers)
	out.AuthorizedAttesters = cloneNonEmptyStrings(s.AuthorizedAttesters)
	out.PaillierPublicKey = slices.Clone(s.PaillierPublicKey)
	if s.ThresholdPublicKey != nil {
		out.ThresholdPublicKey = s.ThresholdPublicKey.Clone()
	} else {
		out.ThresholdPublicKey = nil
	}
	if len(s.ThresholdAuthorities) > 0 {
		out.ThresholdAuthorities = make([]ThresholdAuthority, len(s.ThresholdAuthorities))
		for i, a := range s.ThresholdAuthorities {
			out.ThresholdAuthorities[i] = ThresholdAuthority{
				Index:  a.Index,
				Actor:  a.Actor,
				Public: clonePublic(a.Public),
			}
		}
	} else {
		out.ThresholdAuthorities = nil
	}
	if len(s.Voters) > 0 {
		out.Voters = make([]TwoPhaseVoter, len(s.Voters))
		for i, v := range s.Voters {
			out.Voters[i] = TwoPhaseVoter{
				Actor:       v.Actor,
				Weight:      v.Weight,
				DomainRoles: cloneNonEmptyStrings(v.DomainRoles),
			}
		}
	} else {
		out.Voters = nil
	}
	if len(s.Evidence) > 0 {
		out.Evidence = slices.Clone(s.Evidence)
	} else {
		out.Evidence = nil
	}
	if len(s.GenesisOptions) > 0 {
		out.GenesisOptions = make([]AccordOption, len(s.GenesisOptions))
		for i, o := range s.GenesisOptions {
			out.GenesisOptions[i] = cloneAccordOption(o)
		}
	} else {
		out.GenesisOptions = nil
	}
	if len(s.MandatoryRoles) > 0 {
		out.MandatoryRoles = slices.Clone(s.MandatoryRoles)
	} else {
		out.MandatoryRoles = nil
	}
	if s.Promotion != nil {
		cp := cloneAccordPromotionLineage(*s.Promotion)
		out.Promotion = &cp
	} else {
		out.Promotion = nil
	}
	return out
}

func cloneSignedOptionProposal(p SignedOptionProposal) SignedOptionProposal {
	return SignedOptionProposal{
		AccordID:    p.AccordID,
		SpecDigest:  p.SpecDigest,
		ProposalSeq: p.ProposalSeq,
		ProposerID:  p.ProposerID,
		Option:      cloneAccordOption(p.Option),
		ProposedAt:  p.ProposedAt,
		Signature:   slices.Clone(p.Signature),
	}
}

func cloneTwoPhaseAttestPayload(p AttestPayload) AttestPayload {
	return cloneAttestPayloadV3(p)
}

func cloneFreezeCommitment(f FreezeOptionsCommitment) FreezeOptionsCommitment {
	out := f
	if len(f.Options) > 0 {
		out.Options = make([]AccordOption, len(f.Options))
		for i, o := range f.Options {
			out.Options[i] = cloneAccordOption(o)
		}
	} else {
		out.Options = nil
	}
	out.Signature = slices.Clone(f.Signature)
	return out
}

func cloneTwoPhaseBallot(b TwoPhaseSealedBallot) TwoPhaseSealedBallot {
	out := b
	if cp := cloneSealedBallotPayload(&b.Ballot); cp != nil {
		out.Ballot = *cp
	}
	out.Signature = slices.Clone(b.Signature)
	return out
}

func cloneTwoPhaseTallyResult(r TwoPhaseTallyResult) TwoPhaseTallyResult {
	out := r
	if cp := cloneSealedTallyProof(&r.Proof); cp != nil {
		out.Proof = *cp
	}
	if len(r.OptionTallies) > 0 {
		out.OptionTallies = make([]OptionTally, len(r.OptionTallies))
		for i, t := range r.OptionTallies {
			out.OptionTallies[i] = cloneOptionTally(t)
		}
	} else {
		out.OptionTallies = nil
	}
	out.Signature = slices.Clone(r.Signature)
	return out
}
