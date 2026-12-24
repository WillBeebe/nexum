package nex

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex/internal/govcore"
)

// Pure, generation-independent governance core.
//
// Architectural boundary:
//   - Owns admission, eligible actors, proposals, ballots, quorum, margins,
//     evidence predicates, vetoes, tie-breaking, outcomes, promotion selection,
//     and successor/action authorization predicates.
//   - MUST NOT depend on encoding/json, JSON struct tags, wire DTOs, storage
//     checkpoints, HE provider handles, clocks, randomness, or Go module versions.
//   - Only kernel-minted GovernanceEvidenceFact entries carrying the unexported
//     verification sentinel and matching GovernanceEvidenceScope may satisfy
//     evidence predicates.

const governanceFactSentinel uint64 = 0x9e3779b97f4a7c15

var (
	ErrGovernancePolicy         = errors.New("nex: governance policy violation")
	ErrGovernanceRetiredPrivacy = errors.New("nex: retired ballot privacy mode rejected")
	ErrGovernanceUnverifiedFact = errors.New("nex: unverified or unscoped governance evidence fact rejected")
	ErrGovernanceScopeMismatch  = errors.New("nex: governance evidence fact scope mismatch")
	ErrGovernancePromotion      = errors.New("nex: invalid accord promotion policy or source state")
	ErrGovernanceAuthorization  = errors.New("nex: governance decision does not authorize requested action")
)

// GovernanceEvidenceScope pins a verified evidence fact to the exact gate,
// authority, purpose, and protocol generation under which it was verified.
type GovernanceEvidenceScope struct {
	GateID             string
	AuthorityID        string
	Purpose            string
	ProtocolGeneration int
}

// GovernanceEvidenceFact is a codec-free, kernel-minted projection of verified
// upstream evidence. Callers cannot deserialize or fabricate a verified fact
// because verifiedProof is unexported and UnmarshalJSON fails closed.
type GovernanceEvidenceFact struct {
	verifiedProof       uint64
	Scope               GovernanceEvidenceScope
	EvidenceID          string
	Kind                EvidenceKind
	ProofHash           string
	GoalID              string
	TaskID              string
	AuthorityID         string
	WorkerID            string
	ProtocolID          string
	ProtocolHead        string
	Generation          uint64
	ResultHash          string
	Outcome             TaskOutcome
	ProtocolPhase       string
	WorkOutcome         WorkOutcome
	ResolutionOutcome   string
	Disposition         string
	HasWitnessDissent   bool
	DissentingWitnesses []string
	ReviewingWitnesses  []string
	MissingWitnesses    []string
	Participants        []string
	Artifacts           []TaskArtifact
	ArtifactRefs        []NamedArtifact
	SuccessorSpecs      []string
	AttestedBy          string
	AttestedAtHeight    uint64
}

// UnmarshalJSON always fails closed: verified governance facts can ONLY be
// minted by cryptographic verification, never deserialized from wire input.
func (*GovernanceEvidenceFact) UnmarshalJSON([]byte) error {
	return ErrGovernanceUnverifiedFact
}

// IsVerified reports whether f was minted by a Nexum cryptographic verifier.
func (f GovernanceEvidenceFact) IsVerified() bool {
	return f.verifiedProof == governanceFactSentinel && f.EvidenceID != "" && f.Scope.ProtocolGeneration > 0
}

// mintGovernanceEvidenceFact is the sole internal constructor for verified
// governance evidence facts, invoked only after full cryptographic verification.
func mintGovernanceEvidenceFact(scope GovernanceEvidenceScope, v VerifiedEvidenceFact) GovernanceEvidenceFact {
	return GovernanceEvidenceFact{
		verifiedProof:       governanceFactSentinel,
		Scope:               scope,
		EvidenceID:          v.EvidenceID,
		Kind:                v.Kind,
		ProofHash:           v.ProofHash,
		GoalID:              v.GoalID,
		TaskID:              v.TaskID,
		AuthorityID:         v.AuthorityID,
		WorkerID:            v.WorkerID,
		ProtocolID:          v.ProtocolID,
		ProtocolHead:        v.ProtocolHead,
		Generation:          v.Generation,
		ResultHash:          v.ResultHash,
		Outcome:             v.Outcome,
		ProtocolPhase:       v.ProtocolPhase,
		WorkOutcome:         v.WorkOutcome,
		ResolutionOutcome:   v.ResolutionOutcome,
		Disposition:         v.Disposition,
		HasWitnessDissent:   v.HasWitnessDissent,
		DissentingWitnesses: slices.Clone(v.DissentingWitnesses),
		ReviewingWitnesses:  slices.Clone(v.ReviewingWitnesses),
		MissingWitnesses:    slices.Clone(v.MissingWitnesses),
		Participants:        slices.Clone(v.Participants),
		Artifacts:           slices.Clone(v.Artifacts),
		ArtifactRefs:        slices.Clone(v.ArtifactRefs),
		SuccessorSpecs:      slices.Clone(v.SuccessorSpecs),
		AttestedBy:          v.AttestedBy,
		AttestedAtHeight:    v.AttestedAtHeight,
	}
}

// ToVerifiedEvidenceFact projects a kernel-verified fact into the public
// VerifiedEvidenceFact view for terminal audit summaries.
func (f GovernanceEvidenceFact) ToVerifiedEvidenceFact() (VerifiedEvidenceFact, error) {
	if !f.IsVerified() {
		return VerifiedEvidenceFact{}, ErrGovernanceUnverifiedFact
	}
	return VerifiedEvidenceFact{
		EvidenceID:          f.EvidenceID,
		Kind:                f.Kind,
		Assurance:           EvidenceFactsVerified,
		ProofHash:           f.ProofHash,
		GoalID:              f.GoalID,
		TaskID:              f.TaskID,
		AuthorityID:         f.AuthorityID,
		WorkerID:            f.WorkerID,
		ProtocolID:          f.ProtocolID,
		ProtocolHead:        f.ProtocolHead,
		Generation:          f.Generation,
		ResultHash:          f.ResultHash,
		Outcome:             f.Outcome,
		ProtocolPhase:       f.ProtocolPhase,
		WorkOutcome:         f.WorkOutcome,
		ResolutionOutcome:   f.ResolutionOutcome,
		Disposition:         f.Disposition,
		HasWitnessDissent:   f.HasWitnessDissent,
		DissentingWitnesses: slices.Clone(f.DissentingWitnesses),
		ReviewingWitnesses:  slices.Clone(f.ReviewingWitnesses),
		MissingWitnesses:    slices.Clone(f.MissingWitnesses),
		Participants:        slices.Clone(f.Participants),
		Artifacts:           slices.Clone(f.Artifacts),
		ArtifactRefs:        slices.Clone(f.ArtifactRefs),
		SuccessorSpecs:      slices.Clone(f.SuccessorSpecs),
		AttestedBy:          f.AttestedBy,
		AttestedAtHeight:    f.AttestedAtHeight,
	}, nil
}

// GovernanceEvidenceSet holds an immutable, scope-pinned map of kernel-verified
// evidence facts supplied to EvaluateGovernance.
type GovernanceEvidenceSet struct {
	scope GovernanceEvidenceScope
	facts map[string]GovernanceEvidenceFact
}

// UnmarshalJSON always fails closed to block deserialization of forged fact sets.
func (*GovernanceEvidenceSet) UnmarshalJSON([]byte) error {
	return ErrGovernanceUnverifiedFact
}

// NewGovernanceEvidenceSet validates that every fact is kernel-minted and bound
// to expectedScope, rejecting duplicates or foreign-scope facts fail-closed.
func NewGovernanceEvidenceSet(expectedScope GovernanceEvidenceScope, facts ...GovernanceEvidenceFact) (*GovernanceEvidenceSet, error) {
	if expectedScope.ProtocolGeneration <= 0 || expectedScope.GateID == "" {
		return nil, fmt.Errorf("%w: invalid governance evidence scope", ErrGovernanceScopeMismatch)
	}
	byID := make(map[string]GovernanceEvidenceFact, len(facts))
	for _, f := range facts {
		if !f.IsVerified() {
			return nil, ErrGovernanceUnverifiedFact
		}
		if f.Scope != expectedScope {
			return nil, fmt.Errorf("%w: fact %q scope %+v != expected %+v", ErrGovernanceScopeMismatch, f.EvidenceID, f.Scope, expectedScope)
		}
		if _, dup := byID[f.EvidenceID]; dup {
			return nil, fmt.Errorf("%w: duplicate evidence fact %q", ErrGovernancePolicy, f.EvidenceID)
		}
		byID[f.EvidenceID] = f
	}
	return &GovernanceEvidenceSet{scope: expectedScope, facts: byID}, nil
}

// Scope returns the scope bound to s.
func (s *GovernanceEvidenceSet) Scope() GovernanceEvidenceScope {
	if s == nil {
		return GovernanceEvidenceScope{}
	}
	return s.scope
}

// Get returns the verified fact for evidenceID if present.
func (s *GovernanceEvidenceSet) Get(evidenceID string) (GovernanceEvidenceFact, bool) {
	if s == nil {
		return GovernanceEvidenceFact{}, false
	}
	f, ok := s.facts[evidenceID]
	if !ok || !f.IsVerified() {
		return GovernanceEvidenceFact{}, false
	}
	return f, true
}

// SortedFacts returns all verified facts in canonical EvidenceID order.
func (s *GovernanceEvidenceSet) SortedFacts() []GovernanceEvidenceFact {
	if s == nil || len(s.facts) == 0 {
		return nil
	}
	out := make([]GovernanceEvidenceFact, 0, len(s.facts))
	for _, f := range s.facts {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b GovernanceEvidenceFact) int {
		return strings.Compare(a.EvidenceID, b.EvidenceID)
	})
	return out
}

// Pure codec-free governance policy structures (zero JSON tags).

type GovernanceRoleRequirement struct {
	Role         string
	MinApprovals uint64
	MinWeight    uint64
}

type GovernanceVetoPolicy struct {
	Mode               VetoMode
	MaxVetoesPerActor  uint32
	OverrideWeight     uint64
	RequireEvidence    bool
	AllowedDomainRoles []string
}

type GovernanceRules struct {
	BallotMode                 BallotMode
	Privacy                    BallotPrivacy
	MinParticipationCount      uint64
	MinParticipationWeight     uint64
	MinApprovalCount           uint64
	MinApprovalWeight          uint64
	MinApprovalMarginWeight    uint64
	MandatoryRoles             []GovernanceRoleRequirement
	Veto                       GovernanceVetoPolicy
	TieBreak                   TieBreakPolicy
	RequireIndependentResolver bool
}

// EffectiveTieBreak returns the deterministic tie-break policy. Empty TieBreak
// always defaults to TieBreakDeadlock (never lexicographic auto-picking).
func (r GovernanceRules) EffectiveTieBreak() TieBreakPolicy {
	if r.TieBreak == "" {
		return TieBreakDeadlock
	}
	return r.TieBreak
}

func (r GovernanceRules) effectiveMinApprovalCount() uint64 {
	if r.MinApprovalCount == 0 {
		return 1
	}
	return r.MinApprovalCount
}

func (r GovernanceRules) effectiveMinApprovalWeight() uint64 {
	if r.MinApprovalWeight == 0 {
		return 1
	}
	return r.MinApprovalWeight
}

type GovernancePredicate struct {
	EvidenceID    string
	Op            GuardOp
	Outcomes      []TaskOutcome
	Slot          string
	Digest        string
	ActorID       string
	Dispositions  []string
	MinGeneration uint64
}

type GovernanceGuard struct {
	AllOf []GovernancePredicate
	AnyOf []GovernancePredicate
}

type GovernanceOption struct {
	ID                  string
	Title               string
	Priority            uint32
	Guard               GovernanceGuard
	ExtraMandatoryRoles []GovernanceRoleRequirement
	BindingKind         BindingKind
	BindingCommitment   string
	BindingDisposition  string
	BindingActionHash   string
}

type GovernanceVoter struct {
	Actor       string
	Weight      uint64
	DomainRoles []string
}

type GovernancePublicVote struct {
	Actor         string
	GrantID       string
	OptionID      string
	Position      BallotPosition
	Weight        uint64
	DomainRoles   []string
	RationaleHash string
	Height        uint64
	ReceiptHash   string
}

type GovernanceVeto struct {
	Actor       string
	GrantID     string
	OptionID    string
	DomainRoles []string
	ReasonHash  string
	EvidenceIDs []string
	Height      uint64
	ReceiptHash string
}

type GovernanceAggregateRoleTally struct {
	Role          string
	ApproveCount  uint64
	ApproveWeight uint64
}

type GovernanceAggregateOption struct {
	OptionID      string
	ApproveCount  uint64
	ApproveWeight uint64
	DissentCount  uint64
	DissentWeight uint64
	RoleTallies   []GovernanceAggregateRoleTally
}

type GovernanceBallotState struct {
	UseAggregates       bool
	PublicVotes         []GovernancePublicVote
	Vetoes              []GovernanceVeto
	ParticipatingCount  uint64
	ParticipatingWeight uint64
	Aggregates          []GovernanceAggregateOption
}

type GovernanceDecision struct {
	Phase                 AccordPhase
	WinningOptionID       string
	WinningBindingKind    BindingKind
	WinningCommitment     string
	WinningDisposition    string
	WinningActionHash     string
	ParticipatingCount    uint64
	ParticipatingWeight   uint64
	Tallies               []OptionTally
	DeadlockReason        DeadlockReason
	TiedOptionIDs         []string
	WinningOptionDissents []GovernancePublicVote
	WinningOptionVetoes   []GovernanceVeto
}

// GovernancePromotionPolicy describes policy inputs for promoting a terminal
// public Accord into a new fixed-option target Accord.
type GovernancePromotionPolicy struct {
	TargetPrivacy BallotPrivacy
	TopK          int
	OptionIDs     []string
	TargetVeto    GovernanceVetoPolicy
}

// GovernancePromotionPlan is the deterministic result of EvaluateGovernancePromotion.
type GovernancePromotionPlan struct {
	TargetPrivacy   BallotPrivacy
	FrozenOptions   []GovernanceOption
	FrozenOptionIDs []string
}

// NormalizeV3BallotPrivacy validates and normalizes a V3 ballot privacy mode.
// Retired V2 sealed_paillier is hard-rejected rather than downgraded or translated.
func NormalizeV3BallotPrivacy(raw, defaultMode BallotPrivacy) (BallotPrivacy, error) {
	res, err := govcore.TryNormalizeV3BallotPrivacy(string(raw), string(defaultMode))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrGovernancePolicy, err)
	}
	if !res.Ok {
		if res.Err.Code == "ErrGovernanceRetiredPrivacy" {
			return "", fmt.Errorf("%w: %s", ErrGovernanceRetiredPrivacy, res.Err.Reason)
		}
		return "", fmt.Errorf("%w: %s", ErrGovernancePolicy, res.Err.Reason)
	}
	return BallotPrivacy(res.Val), nil
}

func nilIfEmptyStr(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

func toGovRules(rules GovernanceRules) govcore.GovRules {
	mandatory := make([]govcore.RoleReq, len(rules.MandatoryRoles))
	for i, r := range rules.MandatoryRoles {
		mandatory[i] = govcore.RoleReq{Role: r.Role, MinApprovals: r.MinApprovals, MinWeight: r.MinWeight}
	}
	return govcore.GovRules{
		BallotMode:              string(rules.BallotMode),
		Privacy:                 string(rules.Privacy),
		MinParticipationCount:   rules.MinParticipationCount,
		MinParticipationWeight:  rules.MinParticipationWeight,
		MinApprovalCount:        rules.MinApprovalCount,
		MinApprovalWeight:       rules.MinApprovalWeight,
		MinApprovalMarginWeight: rules.MinApprovalMarginWeight,
		MandatoryRoles:          mandatory,
		Veto: govcore.VetoPolicySpec{
			Mode:               string(rules.Veto.Mode),
			MaxVetoesPerActor:  rules.Veto.MaxVetoesPerActor,
			OverrideWeight:     rules.Veto.OverrideWeight,
			RequireEvidence:    rules.Veto.RequireEvidence,
			AllowedDomainRoles: slices.Clone(rules.Veto.AllowedDomainRoles),
		},
		TieBreak:                   string(rules.TieBreak),
		RequireIndependentResolver: rules.RequireIndependentResolver,
	}
}

func toGovPredicates(ps []GovernancePredicate) []govcore.GovPredicate {
	out := make([]govcore.GovPredicate, len(ps))
	for i, p := range ps {
		outcomes := make([]string, len(p.Outcomes))
		for j, o := range p.Outcomes {
			outcomes[j] = string(o)
		}
		out[i] = govcore.GovPredicate{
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
	return out
}

func toGovOptions(opts []GovernanceOption) []govcore.GovOption {
	out := make([]govcore.GovOption, len(opts))
	for i, o := range opts {
		extra := make([]govcore.RoleReq, len(o.ExtraMandatoryRoles))
		for j, r := range o.ExtraMandatoryRoles {
			extra[j] = govcore.RoleReq{Role: r.Role, MinApprovals: r.MinApprovals, MinWeight: r.MinWeight}
		}
		out[i] = govcore.GovOption{
			Id:       o.ID,
			Priority: o.Priority,
			Guard: govcore.GovGuard{
				AllOf: toGovPredicates(o.Guard.AllOf),
				AnyOf: toGovPredicates(o.Guard.AnyOf),
			},
			ExtraMandatoryRoles: extra,
			BindingKind:         string(o.BindingKind),
			BindingCommitment:   o.BindingCommitment,
			BindingDisposition:  o.BindingDisposition,
			BindingActionHash:   o.BindingActionHash,
		}
	}
	return out
}

func govErrorToGo(sentinel error, e govcore.GovError) error {
	if e.Code == "ErrGovernanceRetiredPrivacy" {
		return fmt.Errorf("%w: %s", ErrGovernanceRetiredPrivacy, e.Reason)
	}
	if e.SecondaryCode == "ErrGovernanceRetiredPrivacy" {
		return fmt.Errorf("%w: %w: %s", sentinel, ErrGovernanceRetiredPrivacy, e.Reason)
	}
	return fmt.Errorf("%w: %s", sentinel, e.Reason)
}

// ValidateGovernanceAdmission enforces privacy-mode, veto, quorum, approval,
// margin, mandatory-role, and option admission invariants independently of any
// wire format.
func ValidateGovernanceAdmission(rules GovernanceRules, voters []GovernanceVoter, options []GovernanceOption, evidenceSlotIDs []string) error {
	if len(voters) == 0 || len(voters) > maxAccordParticipants {
		return fmt.Errorf("%w: voters count %d out of bounds [1,%d]", ErrGovernancePolicy, len(voters), maxAccordParticipants)
	}
	if len(options) > 64 || len(evidenceSlotIDs) > 32 {
		return fmt.Errorf("%w: options or evidence slots exceed bounds", ErrGovernancePolicy)
	}
	gVoters := make([]govcore.GovVoter, len(voters))
	for i, v := range voters {
		gVoters[i] = govcore.GovVoter{
			Actor:       v.Actor,
			Weight:      v.Weight,
			DomainRoles: slices.Clone(v.DomainRoles),
		}
	}
	res, err := govcore.TryValidateGovernanceAdmission(toGovRules(rules), gVoters, toGovOptions(options), evidenceSlotIDs)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrGovernancePolicy, err)
	}
	if !res.Ok {
		return govErrorToGo(ErrGovernancePolicy, res.Err)
	}
	return nil
}

// EvaluateGovernance runs the single deterministic, generation-independent
// collective decision engine across public, single-authority sealed, and
// threshold-sealed ballot states.
func EvaluateGovernance(
	rules GovernanceRules,
	options []GovernanceOption,
	state GovernanceBallotState,
	facts *GovernanceEvidenceSet,
	expectedScope GovernanceEvidenceScope,
) (GovernanceDecision, error) {
	var gFacts []govcore.GovEvidenceFact
	if facts != nil {
		if facts.Scope() != expectedScope {
			return GovernanceDecision{}, fmt.Errorf("%w: evidence set scope %+v != expected %+v", ErrGovernanceScopeMismatch, facts.Scope(), expectedScope)
		}
		gFacts = make([]govcore.GovEvidenceFact, 0, len(facts.facts))
		for _, f := range facts.facts {
			if !f.IsVerified() || f.Scope != expectedScope {
				return GovernanceDecision{}, ErrGovernanceUnverifiedFact
			}
			arts := make([]govcore.GovArtifact, len(f.Artifacts))
			for j, a := range f.Artifacts {
				arts[j] = govcore.GovArtifact{Slot: a.Slot, Digest: a.Digest}
			}
			gFacts = append(gFacts, govcore.GovEvidenceFact{
				EvidenceId:          f.EvidenceID,
				ProtocolPhase:       f.ProtocolPhase,
				Outcome:             string(f.Outcome),
				Disposition:         f.Disposition,
				AuthorityId:         f.AuthorityID,
				Generation:          f.Generation,
				HasWitnessDissent:   f.HasWitnessDissent,
				DissentingWitnesses: slices.Clone(f.DissentingWitnesses),
				ReviewingWitnesses:  slices.Clone(f.ReviewingWitnesses),
				MissingWitnesses:    slices.Clone(f.MissingWitnesses),
				Participants:        slices.Clone(f.Participants),
				Artifacts:           arts,
			})
		}
	}

	gVotes := make([]govcore.GovPublicVote, len(state.PublicVotes))
	for i, v := range state.PublicVotes {
		gVotes[i] = govcore.GovPublicVote{
			Actor:         v.Actor,
			GrantId:       v.GrantID,
			OptionId:      v.OptionID,
			Position:      string(v.Position),
			Weight:        v.Weight,
			DomainRoles:   slices.Clone(v.DomainRoles),
			RationaleHash: v.RationaleHash,
			Height:        v.Height,
			ReceiptHash:   v.ReceiptHash,
		}
	}
	gVetoes := make([]govcore.GovVeto, len(state.Vetoes))
	for i, vt := range state.Vetoes {
		gVetoes[i] = govcore.GovVeto{
			Actor:       vt.Actor,
			GrantId:     vt.GrantID,
			OptionId:    vt.OptionID,
			DomainRoles: slices.Clone(vt.DomainRoles),
			ReasonHash:  vt.ReasonHash,
			EvidenceIds: slices.Clone(vt.EvidenceIDs),
			Height:      vt.Height,
			ReceiptHash: vt.ReceiptHash,
		}
	}
	gAggs := make([]govcore.GovAggOption, len(state.Aggregates))
	for i, a := range state.Aggregates {
		rts := make([]govcore.GovAggRoleTally, len(a.RoleTallies))
		for j, rt := range a.RoleTallies {
			rts[j] = govcore.GovAggRoleTally{Role: rt.Role, ApproveCount: rt.ApproveCount, ApproveWeight: rt.ApproveWeight}
		}
		gAggs[i] = govcore.GovAggOption{
			OptionId:      a.OptionID,
			ApproveCount:  a.ApproveCount,
			ApproveWeight: a.ApproveWeight,
			DissentCount:  a.DissentCount,
			DissentWeight: a.DissentWeight,
			RoleTallies:   rts,
		}
	}

	gDec, err := govcore.TryEvaluateGovernance(
		toGovRules(rules),
		toGovOptions(options),
		govcore.GovBallotState{
			UseAggregates:       state.UseAggregates,
			PublicVotes:         gVotes,
			Vetoes:              gVetoes,
			ParticipatingCount:  state.ParticipatingCount,
			ParticipatingWeight: state.ParticipatingWeight,
			Aggregates:          gAggs,
		},
		gFacts,
	)
	if err != nil {
		return GovernanceDecision{}, fmt.Errorf("%w: %v", ErrGovernancePolicy, err)
	}
	return fromGovDecision(gDec), nil
}

func fromGovDecision(d govcore.GovDecision) GovernanceDecision {
	tallies := make([]OptionTally, len(d.Tallies))
	for i, t := range d.Tallies {
		var fails []PredicateFailure
		if len(t.FailedPredicates) > 0 {
			fails = make([]PredicateFailure, len(t.FailedPredicates))
			for j, fp := range t.FailedPredicates {
				fails[j] = PredicateFailure{
					Clause:     fp.Clause,
					Index:      int(fp.Index),
					EvidenceID: fp.EvidenceId,
					Op:         GuardOp(fp.Op),
					Reason:     fp.Reason,
				}
			}
		}
		tallies[i] = OptionTally{
			OptionID:                t.OptionId,
			Priority:                t.Priority,
			GuardPassed:             t.GuardPassed,
			SatisfiedEvidenceIDs:    nilIfEmptyStr(t.SatisfiedEvidenceIds),
			FailedPredicates:        fails,
			ApproveCount:            t.ApproveCount,
			ApproveWeight:           t.ApproveWeight,
			Approvers:               nilIfEmptyStr(t.Approvers),
			DissentCount:            t.DissentCount,
			DissentWeight:           t.DissentWeight,
			Dissenters:              nilIfEmptyStr(t.Dissenters),
			AbstainCount:            t.AbstainCount,
			AbstainWeight:           t.AbstainWeight,
			Abstainers:              nilIfEmptyStr(t.Abstainers),
			MissingRoles:            nilIfEmptyStr(t.MissingRoles),
			Vetoed:                  t.Vetoed,
			VetoOverridden:          t.VetoOverridden,
			VetoEffective:           t.VetoEffective,
			Vetoers:                 nilIfEmptyStr(t.Vetoers),
			Eligible:                t.Eligible,
			DisqualificationReasons: nilIfEmptyStr(t.DisqualificationReasons),
		}
	}
	if len(tallies) == 0 {
		tallies = nil
	}
	var dissents []GovernancePublicVote
	if len(d.WinningOptionDissents) > 0 {
		dissents = make([]GovernancePublicVote, len(d.WinningOptionDissents))
		for i, v := range d.WinningOptionDissents {
			dissents[i] = GovernancePublicVote{
				Actor:         v.Actor,
				GrantID:       v.GrantId,
				OptionID:      v.OptionId,
				Position:      BallotPosition(v.Position),
				Weight:        v.Weight,
				DomainRoles:   nilIfEmptyStr(v.DomainRoles),
				RationaleHash: v.RationaleHash,
				Height:        v.Height,
				ReceiptHash:   v.ReceiptHash,
			}
		}
	}
	var vetoes []GovernanceVeto
	if len(d.WinningOptionVetoes) > 0 {
		vetoes = make([]GovernanceVeto, len(d.WinningOptionVetoes))
		for i, vt := range d.WinningOptionVetoes {
			vetoes[i] = GovernanceVeto{
				Actor:       vt.Actor,
				GrantID:     vt.GrantId,
				OptionID:    vt.OptionId,
				DomainRoles: nilIfEmptyStr(vt.DomainRoles),
				ReasonHash:  vt.ReasonHash,
				EvidenceIDs: nilIfEmptyStr(vt.EvidenceIds),
				Height:      vt.Height,
				ReceiptHash: vt.ReceiptHash,
			}
		}
	}
	return GovernanceDecision{
		Phase:                 AccordPhase(d.Phase),
		WinningOptionID:       d.WinningOptionId,
		WinningBindingKind:    BindingKind(d.WinningBindingKind),
		WinningCommitment:     d.WinningCommitment,
		WinningDisposition:    d.WinningDisposition,
		WinningActionHash:     d.WinningActionHash,
		ParticipatingCount:    d.ParticipatingCount,
		ParticipatingWeight:   d.ParticipatingWeight,
		Tallies:               tallies,
		DeadlockReason:        DeadlockReason(d.DeadlockReason),
		TiedOptionIDs:         nilIfEmptyStr(d.TiedOptionIds),
		WinningOptionDissents: dissents,
		WinningOptionVetoes:   vetoes,
	}
}

func toGovDecision(d GovernanceDecision) govcore.GovDecision {
	tallies := make([]govcore.GovOptionTally, len(d.Tallies))
	for i, t := range d.Tallies {
		tallies[i] = govcore.GovOptionTally{
			OptionId:      t.OptionID,
			Priority:      t.Priority,
			Eligible:      t.Eligible,
			ApproveWeight: t.ApproveWeight,
			ApproveCount:  t.ApproveCount,
			DissentWeight: t.DissentWeight,
		}
	}
	return govcore.GovDecision{
		Phase:               string(d.Phase),
		WinningOptionId:     d.WinningOptionID,
		WinningBindingKind:  string(d.WinningBindingKind),
		WinningCommitment:   d.WinningCommitment,
		WinningDisposition:  d.WinningDisposition,
		WinningActionHash:   d.WinningActionHash,
		ParticipatingCount:  d.ParticipatingCount,
		ParticipatingWeight: d.ParticipatingWeight,
		Tallies:             tallies,
		DeadlockReason:      string(d.DeadlockReason),
	}
}

// EvaluateGovernancePromotion applies generation-independent promotion policy
// to select and canonically freeze 1..32 options from a verified terminal public
// Accord for a new Stage-2 sealed/threshold gate (default: two_phase_sealed).
func EvaluateGovernancePromotion(
	sourceDecision GovernanceDecision,
	sourcePrivacy BallotPrivacy,
	sourceOptions []GovernanceOption,
	req GovernancePromotionPolicy,
) (GovernancePromotionPlan, error) {
	if len(sourceOptions) == 0 {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: source has no options", ErrGovernancePromotion)
	}
	res, err := govcore.TryEvaluateGovernancePromotion(
		toGovDecision(sourceDecision),
		string(sourcePrivacy),
		toGovOptions(sourceOptions),
		govcore.GovPromotionPolicy{
			TargetPrivacy:  string(req.TargetPrivacy),
			TopK:           int64(req.TopK),
			OptionIds:      slices.Clone(req.OptionIDs),
			TargetVetoMode: string(req.TargetVeto.Mode),
		},
	)
	if err != nil {
		return GovernancePromotionPlan{}, fmt.Errorf("%w: %v", ErrGovernancePromotion, err)
	}
	if !res.Ok {
		return GovernancePromotionPlan{}, govErrorToGo(ErrGovernancePromotion, res.Err)
	}
	optByID := make(map[string]GovernanceOption, len(sourceOptions))
	for _, opt := range sourceOptions {
		optByID[opt.ID] = opt
	}
	frozen := make([]GovernanceOption, len(res.Val.FrozenOptionIds))
	for i, id := range res.Val.FrozenOptionIds {
		frozen[i] = optByID[id]
	}
	return GovernancePromotionPlan{
		TargetPrivacy:   BallotPrivacy(res.Val.TargetPrivacy),
		FrozenOptions:   frozen,
		FrozenOptionIDs: nilIfEmptyStr(res.Val.FrozenOptionIds),
	}, nil
}

// EvaluateGovernanceAuthorization checks pure policy authorization without
// performing any side effect or referencing wire/transport types.
func EvaluateGovernanceAuthorization(
	decision GovernanceDecision,
	targetKind BindingKind,
	candidateCommitment string,
	proposedSuccessors []string,
	candidateSuccessors []string,
	successorSetCommitment string,
) error {
	res, err := govcore.TryEvaluateGovernanceAuthorization(
		toGovDecision(decision),
		string(targetKind),
		candidateCommitment,
		proposedSuccessors,
		candidateSuccessors,
		successorSetCommitment,
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrGovernanceAuthorization, err)
	}
	if !res.Ok {
		return govErrorToGo(ErrGovernanceAuthorization, res.Err)
	}
	return nil
}

// --- Pure translation helpers from AccordOption/OptionGuard to GovernanceOption ---

func optionGuardToGovernance(g OptionGuard) GovernanceGuard {
	var out GovernanceGuard
	if len(g.AllOf) > 0 {
		out.AllOf = make([]GovernancePredicate, len(g.AllOf))
		for i, p := range g.AllOf {
			out.AllOf[i] = GovernancePredicate{
				EvidenceID:    p.EvidenceID,
				Op:            p.Op,
				Outcomes:      slices.Clone(p.Outcomes),
				Slot:          p.Slot,
				Digest:        p.Digest,
				ActorID:       p.ActorID,
				Dispositions:  slices.Clone(p.Dispositions),
				MinGeneration: p.MinGeneration,
			}
		}
	}
	if len(g.AnyOf) > 0 {
		out.AnyOf = make([]GovernancePredicate, len(g.AnyOf))
		for i, p := range g.AnyOf {
			out.AnyOf[i] = GovernancePredicate{
				EvidenceID:    p.EvidenceID,
				Op:            p.Op,
				Outcomes:      slices.Clone(p.Outcomes),
				Slot:          p.Slot,
				Digest:        p.Digest,
				ActorID:       p.ActorID,
				Dispositions:  slices.Clone(p.Dispositions),
				MinGeneration: p.MinGeneration,
			}
		}
	}
	return out
}

func roleReqsToGovernance(reqs []RoleRequirement) []GovernanceRoleRequirement {
	if len(reqs) == 0 {
		return nil
	}
	out := make([]GovernanceRoleRequirement, len(reqs))
	for i, r := range reqs {
		out[i] = GovernanceRoleRequirement{
			Role:         r.Role,
			MinApprovals: r.MinApprovals,
			MinWeight:    r.MinWeight,
		}
	}
	return out
}

func accordOptionToGovernance(opt AccordOption) GovernanceOption {
	return GovernanceOption{
		ID:                  opt.ID,
		Title:               opt.Title,
		Priority:            opt.Priority,
		Guard:               optionGuardToGovernance(opt.Guard),
		ExtraMandatoryRoles: roleReqsToGovernance(opt.ExtraMandatoryRoles),
		BindingKind:         opt.Binding.Kind,
		BindingCommitment:   opt.Binding.Commitment(),
		BindingDisposition:  opt.Binding.Disposition,
		BindingActionHash:   opt.Binding.ActionHash,
	}
}
