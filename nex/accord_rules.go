package nex

import (
	"slices"

	"github.com/WillBeebe/nexum/v3/nex/internal/govcore"
)

// BallotMode controls how many options a single participant may approve.
type BallotMode string

const (
	BallotSingleChoice BallotMode = "single_choice"
	BallotApproval     BallotMode = "approval"
)

// BallotPrivacy controls whether voter ballots are recorded as public
// plaintext votes or Paillier-sealed ciphertexts with zero-knowledge proofs.
type BallotPrivacy string

const (
	BallotPrivacyPublic            BallotPrivacy = "public"
	BallotPrivacyTwoPhaseSealed    BallotPrivacy = "two_phase_sealed"
	BallotPrivacyThresholdPaillier BallotPrivacy = "threshold_paillier"
)

// BallotPosition is a participant's explicit stance on one option.
type BallotPosition string

const (
	BallotApprove BallotPosition = "approve"
	BallotDissent BallotPosition = "dissent"
	BallotAbstain BallotPosition = "abstain"
)

// VetoMode configures whether bounded vetoes are disabled, blocking, or overridable.
type VetoMode string

const (
	VetoDisabled    VetoMode = "disabled"
	VetoBlocking    VetoMode = "blocking"
	VetoOverridable VetoMode = "overridable"
)

// TieBreakPolicy deterministically resolves or deadlocks equal top ApproveWeight contenders.
type TieBreakPolicy string

const (
	TieBreakDeadlock        TieBreakPolicy = "deadlock"
	TieBreakLowestPriority  TieBreakPolicy = "lowest_priority"
	TieBreakFewestDissents  TieBreakPolicy = "fewest_dissents"
	TieBreakLexicographicID TieBreakPolicy = "lexicographic_id"
)

// DeadlockReason records why resolution produced no winning option.
type DeadlockReason string

const (
	DeadlockNoQuorum                  DeadlockReason = "quorum_not_met"
	DeadlockNoOptions                 DeadlockReason = "no_options"
	DeadlockAllDisqualifiedByEvidence DeadlockReason = "all_options_disqualified_by_evidence"
	DeadlockAllVetoed                 DeadlockReason = "all_eligible_options_vetoed"
	DeadlockNoThresholdMet            DeadlockReason = "no_option_met_threshold"
	DeadlockTie                       DeadlockReason = "unbroken_tie"
)

// RoleRequirement mandates minimum approvals and optional weight from voters
// carrying a specific domain role.
type RoleRequirement struct {
	Role         string `json:"role"`
	MinApprovals uint64 `json:"min_approvals"`
	MinWeight    uint64 `json:"min_weight,omitempty"`
}

// VetoPolicy bounds veto authority, per-actor veto count, evidence citation,
// and optional supermajority weight override.
type VetoPolicy struct {
	Mode               VetoMode `json:"mode"`
	MaxVetoesPerActor  uint32   `json:"max_vetoes_per_actor,omitempty"`
	OverrideWeight     uint64   `json:"override_weight,omitempty"`
	RequireEvidence    bool     `json:"require_evidence,omitempty"`
	AllowedDomainRoles []string `json:"allowed_domain_roles,omitempty"`
}

// OptionTally records the complete deterministic evaluation of one candidate option.
type OptionTally struct {
	OptionID                string             `json:"option_id"`
	Priority                uint32             `json:"priority,omitempty"`
	GuardPassed             bool               `json:"guard_passed"`
	SatisfiedEvidenceIDs    []string           `json:"satisfied_evidence_ids,omitempty"`
	FailedPredicates        []PredicateFailure `json:"failed_predicates,omitempty"`
	ApproveCount            uint64             `json:"approve_count"`
	ApproveWeight           uint64             `json:"approve_weight"`
	Approvers               []string           `json:"approvers,omitempty"`
	DissentCount            uint64             `json:"dissent_count"`
	DissentWeight           uint64             `json:"dissent_weight"`
	Dissenters              []string           `json:"dissenters,omitempty"`
	AbstainCount            uint64             `json:"abstain_count"`
	AbstainWeight           uint64             `json:"abstain_weight"`
	Abstainers              []string           `json:"abstainers,omitempty"`
	MissingRoles            []string           `json:"missing_roles,omitempty"`
	Vetoed                  bool               `json:"vetoed"`
	VetoOverridden          bool               `json:"veto_overridden"`
	VetoEffective           bool               `json:"veto_effective"`
	Vetoers                 []string           `json:"vetoers,omitempty"`
	Eligible                bool               `json:"eligible"`
	DisqualificationReasons []string           `json:"disqualification_reasons,omitempty"`
}

func allowedBallotPosition(pos BallotPosition) bool {
	return len(pos) <= 64 && govcore.AllowedBallotPosition(string(pos))
}

func toGovRoleReqs(reqs []RoleRequirement) []govcore.RoleReq {
	out := make([]govcore.RoleReq, len(reqs))
	for i, r := range reqs {
		out[i] = govcore.RoleReq{Role: r.Role, MinApprovals: r.MinApprovals, MinWeight: r.MinWeight}
	}
	return out
}

func toF5UintMap(m map[string]uint64) govcore.F5Map[string, uint64] {
	entries := make([]govcore.F5MapEntry[string, uint64], 0, len(m))
	for k, v := range m {
		entries = append(entries, govcore.F5MapEntry[string, uint64]{Key: k, Val: v})
	}
	slices.SortFunc(entries, func(a, b govcore.F5MapEntry[string, uint64]) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	return govcore.F5Map[string, uint64]{Entries: entries}
}

func validateRoleRequirements(reqs []RoleRequirement, roleVoterCount, roleVoterWeight map[string]uint64) error {
	if len(reqs) > maxAccordDomainRoles || len(roleVoterCount) > 512 || len(roleVoterWeight) > 512 {
		return ErrAccordSpec
	}
	for _, r := range reqs {
		if len(r.Role) > 128 {
			return ErrAccordSpec
		}
	}
	if !govcore.ValidateRoleRequirements(toGovRoleReqs(reqs), toF5UintMap(roleVoterCount), toF5UintMap(roleVoterWeight)) {
		return ErrAccordSpec
	}
	return nil
}

func mergeMandatoryRoles(global, extra []RoleRequirement) []RoleRequirement {
	if len(global) == 0 && len(extra) == 0 {
		return nil
	}
	if len(global) <= 32 && len(extra) <= 32 {
		merged := govcore.MergeMandatoryRoles(toGovRoleReqs(global), toGovRoleReqs(extra))
		out := make([]RoleRequirement, len(merged))
		for i, r := range merged {
			out[i] = RoleRequirement{Role: r.Role, MinApprovals: r.MinApprovals, MinWeight: r.MinWeight}
		}
		return out
	}
	return nil
}

func cloneEvidenceSummary(facts []VerifiedEvidenceFact) []VerifiedEvidenceFact {
	if len(facts) == 0 {
		return nil
	}
	out := make([]VerifiedEvidenceFact, len(facts))
	for i, f := range facts {
		out[i] = cloneVerifiedEvidenceFact(f)
	}
	sortVerifiedEvidenceFacts(out)
	return out
}

func sortedTallyIDs(tallies []OptionTally) []string {
	if len(tallies) == 0 {
		return nil
	}
	out := make([]string, len(tallies))
	for i, t := range tallies {
		out[i] = t.OptionID
	}
	slices.Sort(out)
	return out
}
