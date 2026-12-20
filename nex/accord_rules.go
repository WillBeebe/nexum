package nex

import (
	"slices"
	"strings"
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
	return pos == BallotApprove || pos == BallotDissent || pos == BallotAbstain
}

func validateRoleRequirements(reqs []RoleRequirement, roleVoterCount, roleVoterWeight map[string]uint64) error {
	if len(reqs) > maxAccordDomainRoles {
		return ErrAccordSpec
	}
	seen := make(map[string]bool, len(reqs))
	for _, r := range reqs {
		if !validAccordID(r.Role) || seen[r.Role] || r.MinApprovals < 1 {
			return ErrAccordSpec
		}
		if roleVoterCount[r.Role] < r.MinApprovals || roleVoterWeight[r.Role] < r.MinWeight {
			return ErrAccordSpec
		}
		seen[r.Role] = true
	}
	return nil
}

func mergeMandatoryRoles(global, extra []RoleRequirement) []RoleRequirement {
	if len(global) == 0 && len(extra) == 0 {
		return nil
	}
	merged := make(map[string]RoleRequirement, len(global)+len(extra))
	for _, r := range global {
		merged[r.Role] = r
	}
	for _, r := range extra {
		if cur, ok := merged[r.Role]; ok {
			if r.MinApprovals > cur.MinApprovals {
				cur.MinApprovals = r.MinApprovals
			}
			if r.MinWeight > cur.MinWeight {
				cur.MinWeight = r.MinWeight
			}
			merged[r.Role] = cur
		} else {
			merged[r.Role] = r
		}
	}
	out := make([]RoleRequirement, 0, len(merged))
	for _, r := range merged {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b RoleRequirement) int {
		return strings.Compare(a.Role, b.Role)
	})
	return out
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
