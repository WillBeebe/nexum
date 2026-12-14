package nex

import (
	"errors"
	"fmt"
	"strings"
)

const (
	AppealReject = "reject_handoff"
	AppealRemand = "remand_for_rework"
	AppealUphold = "uphold_handoff"

	AppealHandoffEvidence = "disputed-handoff"
	AppealResolverGrant   = "appeal-resolver"
)

var (
	ErrAppealCase      = errors.New("nex: invalid appeal case")
	ErrAppealConflict  = errors.New("nex: appeal panel or resolver includes an original or interested party")
	ErrAppealProof     = errors.New("nex: invalid appeal proof")
	ErrAppealRationale = errors.New("nex: missing or invalid signed appeal rationale")
)

// AppealReviewer pins a reviewer's public identity and voting weight. A zero
// Weight defaults to one.
type AppealReviewer struct {
	Identity Public `json:"identity"`
	Weight   uint64 `json:"weight,omitempty"`
}

// AppealRules sets the participation and winning thresholds. An omitted tie
// break defaults to TieBreakDeadlock. The minimum winning vote count defaults
// to one, and the minimum winning weight defaults to that vote count.
type AppealRules struct {
	Quorum                 uint64         `json:"quorum"`
	MinParticipationWeight uint64         `json:"min_participation_weight,omitempty"`
	MinWinningVotes        uint64         `json:"min_winning_votes,omitempty"`
	MinWinningWeight       uint64         `json:"min_winning_weight,omitempty"`
	TieBreak               TieBreakPolicy `json:"tie_break,omitempty"`
}

// AppealCase is the local policy and set of independently obtained pins for
// one disputed, finalized TaskHandoff. ArtifactSlot can narrow the dispute
// to one delivered artifact. Heights are logical Accord heights.
type AppealCase struct {
	Nonce             string           `json:"nonce"`
	Dispute           string           `json:"dispute"`
	TaskID            string           `json:"task_id"`
	ResultHash        string           `json:"result_hash"`
	ArtifactSlot      string           `json:"artifact_slot,omitempty"`
	Panel             []AppealReviewer `json:"panel"`
	Resolver          Public           `json:"resolver"`
	InterestedParties []Public         `json:"interested_parties,omitempty"`
	Rules             AppealRules      `json:"rules"`
	VoteByHeight      uint64           `json:"vote_by_height"`
	ResolveByHeight   uint64           `json:"resolve_by_height"`
}

// AppealProof carries the signed Accord transcript, including the attested
// handoff, and opens each ballot's rationale commitment by voter identity ID.
type AppealProof struct {
	Accord     AccordBundle      `json:"accord"`
	Rationales map[string]string `json:"rationales,omitempty"`
}

// AppealVote retains a verified ballot and the exact rationale that voter signed.
type AppealVote struct {
	RecordedVote
	Rationale string `json:"rationale"`
}

// AppealDecision contains the verified terminal ruling, all ballot rationales,
// and the reviewers who voted for a disposition other than the winner.
type AppealDecision struct {
	Accord   AccordView   `json:"accord"`
	Votes    []AppealVote `json:"votes,omitempty"`
	Dissents []AppealVote `json:"dissents,omitempty"`
}

// BuildAppealAccordSpec checks the handoff against c's task and result pins,
// derives exclusions from the original task authority and protocol participants,
// and constructs the appeal's immutable Accord. The resolver must attest the
// handoff in the first event, before voters sign their ballots.
func BuildAppealAccordSpec(c AppealCase, handoff TaskHandoff) (AccordSpec, error) {
	if !validAccordID(c.Nonce) || !validAccordText(c.Dispute) || len(c.Panel) == 0 || len(c.Panel) >= maxAccordParticipants ||
		len(c.InterestedParties) > maxAccordParticipants || c.Rules.Quorum == 0 {
		return AccordSpec{}, ErrAppealCase
	}
	result, err := VerifyTaskHandoff(handoff, c.TaskID, c.ResultHash)
	if err != nil {
		return AccordSpec{}, fmt.Errorf("%w: %w", ErrAppealCase, err)
	}
	excludedIDs := map[string]bool{handoff.Task.Authority.ID(): true, handoff.Claim.WorkerID: true}
	excludedKeys := map[string]bool{string(handoff.Task.Authority.Signing): true}
	for _, group := range [][]Public{handoff.Protocol.Spec.Participants, c.InterestedParties} {
		for _, party := range group {
			if err := party.Validate(); err != nil {
				return AccordSpec{}, fmt.Errorf("%w: invalid excluded identity", ErrAppealCase)
			}
			excludedIDs[party.ID()] = true
			excludedKeys[string(party.Signing)] = true
		}
	}

	participants := make([]Public, 0, len(c.Panel)+1)
	roles := make([]AccordRoleGrant, 0, len(c.Panel)+1)
	scope := "appeal/" + c.TaskID
	for _, reviewer := range c.Panel {
		pub := reviewer.Identity
		if pub.Validate() != nil {
			return AccordSpec{}, fmt.Errorf("%w: invalid panel identity", ErrAppealCase)
		}
		if excludedIDs[pub.ID()] || excludedKeys[string(pub.Signing)] {
			return AccordSpec{}, ErrAppealConflict
		}
		participants = append(participants, clonePublic(pub))
		roles = append(roles, AccordRoleGrant{
			ID: "appeal-voter-" + pub.ID(), Actor: pub.ID(), Scope: scope,
			Permissions: []AccordPermission{AccordPermitVote}, Weight: max(1, reviewer.Weight),
			ExpiresAtHeight: c.VoteByHeight,
		})
	}
	if c.Resolver.Validate() != nil {
		return AccordSpec{}, fmt.Errorf("%w: invalid resolver identity", ErrAppealCase)
	}
	resolverID := c.Resolver.ID()
	if excludedIDs[resolverID] || excludedKeys[string(c.Resolver.Signing)] {
		return AccordSpec{}, ErrAppealConflict
	}
	participants = append(participants, clonePublic(c.Resolver))
	roles = append(roles, AccordRoleGrant{
		ID: AppealResolverGrant, Actor: resolverID, Scope: scope,
		Permissions: []AccordPermission{AccordPermitAttest, AccordPermitResolve}, ExpiresAtHeight: c.ResolveByHeight,
	})

	guard := EvidencePredicate{EvidenceID: AppealHandoffEvidence, Op: GuardAttested}
	if c.ArtifactSlot != "" {
		for _, artifact := range result.Artifacts {
			if artifact.Slot == c.ArtifactSlot {
				guard.Op = GuardArtifactSlot
				guard.Outcomes = []TaskOutcome{result.Outcome}
				guard.Slot = artifact.Slot
				guard.Digest = artifact.Digest
				break
			}
		}
		if guard.Op != GuardArtifactSlot {
			return AccordSpec{}, fmt.Errorf("%w: disputed artifact slot is absent", ErrAppealCase)
		}
	}
	policyHash := Hash(struct {
		Domain      string
		Case        AppealCase
		HandoffHash string
	}{"nex/appeal-case/v1", c, accordProofHash(EvidenceTaskHandoff, &handoff, nil)})
	for i := range roles {
		roles[i].LimitsHash = policyHash
	}
	choices := []struct{ id, title, disposition string }{
		{AppealReject, "Reject the handoff", DispositionRefuse},
		{AppealRemand, "Remand the handoff for rework", DispositionRemediate},
		{AppealUphold, "Uphold the handoff", DispositionContinue},
	}
	options := make([]AccordOption, 0, len(choices))
	for i, choice := range choices {
		actionHash := Hash(struct {
			Domain     string
			PolicyHash string
			Verdict    string
		}{"nex/appeal-action/v1", policyHash, choice.id})
		options = append(options, AccordOption{
			ID: choice.id, Title: choice.title, Priority: uint32(i + 1),
			Guard:   OptionGuard{AllOf: []EvidencePredicate{cloneEvidencePredicate(guard)}},
			Binding: OptionBinding{Kind: BindingDisposition, Disposition: choice.disposition, ActionHash: actionHash, ParametersHash: policyHash},
		})
	}
	tieBreak := c.Rules.TieBreak
	if tieBreak == "" {
		tieBreak = TieBreakDeadlock
	}
	minWinningVotes := max(1, c.Rules.MinWinningVotes)
	minWinningWeight := c.Rules.MinWinningWeight
	if minWinningWeight == 0 {
		minWinningWeight = minWinningVotes
	}
	spec := AccordSpec{
		Version: AccordVersion, Nonce: c.Nonce, Purpose: c.Dispute, Scope: scope, PolicyHash: policyHash,
		Participants: participants, Roles: roles, Options: options,
		Evidence: []EvidenceSlot{{
			ID: AppealHandoffEvidence, Kind: EvidenceTaskHandoff, GoalID: handoff.Task.GoalID,
			TaskID: c.TaskID, ExpectedAuthority: handoff.Task.Authority.ID(), ExpectedResultHash: c.ResultHash,
			MinGeneration: result.Lease.Generation, RequiredAttester: resolverID,
		}},
		VoteByHeight: c.VoteByHeight, ResolveByHeight: c.ResolveByHeight,
		Rules: DecisionRules{
			BallotMode: BallotSingleChoice, BallotPrivacy: BallotPrivacyPublic,
			MinParticipationCount: c.Rules.Quorum, MinParticipationWeight: c.Rules.MinParticipationWeight,
			MinApprovalCount: minWinningVotes, MinApprovalWeight: minWinningWeight,
			Veto: VetoPolicy{Mode: VetoDisabled}, TieBreak: tieBreak, RequireIndependentResolver: true,
		},
		MaxEvents: uint32(max(minAccordEvents, len(c.Panel)+2)),
	}
	if err := spec.Validate(); err != nil {
		return AccordSpec{}, fmt.Errorf("%w: %w", ErrAppealCase, err)
	}
	return spec, nil
}

// AppealRationaleHash commits exact UTF-8 rationale text for an Accord ballot.
// An empty result means the rationale is blank, invalid UTF-8, or over 4096 bytes.
func AppealRationaleHash(rationale string) string {
	if !small(rationale) || strings.TrimSpace(rationale) == "" {
		return ""
	}
	return Hash(struct {
		Domain    string
		Rationale string
	}{"nex/appeal-rationale/v1", rationale})
}

// VerifyAppeal derives the Accord specification from the local case and its
// verified handoff, replays to the independently pinned terminal head, and
// checks that each reviewer cast at most one ballot and each ballot has a matching rationale.
// An abstention uses the AppealUphold option with position BallotAbstain.
func VerifyAppeal(c AppealCase, proof AppealProof, expectedHead string) (AppealDecision, error) {
	events := proof.Accord.Events
	if len(events) < 2 || len(events) > max(minAccordEvents, len(c.Panel)+2) ||
		len(proof.Rationales) > len(c.Panel) {
		return AppealDecision{}, ErrAppealProof
	}
	attest := events[0].Command.Attest
	if events[0].Command.Action != "attest" || attest == nil || attest.Handoff == nil {
		return AppealDecision{}, fmt.Errorf("%w: first event must attest the disputed handoff", ErrAppealProof)
	}
	spec, err := BuildAppealAccordSpec(c, *attest.Handoff)
	if err != nil {
		return AppealDecision{}, err
	}
	view, err := VerifyAccordBundle(proof.Accord, spec.ID(), expectedHead)
	if err != nil {
		return AppealDecision{}, fmt.Errorf("%w: %w", ErrAppealProof, err)
	}
	if view.Outcome == nil {
		return AppealDecision{}, fmt.Errorf("%w: terminal ruling required", ErrAppealProof)
	}
	decision := AppealDecision{Accord: view}
	seen := make(map[string]bool, len(view.Votes))
	for _, vote := range view.Votes {
		if seen[vote.Actor] {
			return AppealDecision{}, fmt.Errorf("%w: %w", ErrAppealProof, ErrAccordEquivocation)
		}
		seen[vote.Actor] = true
		if vote.Position != BallotApprove && (vote.Position != BallotAbstain || vote.OptionID != AppealUphold) {
			return AppealDecision{}, fmt.Errorf("%w: ballot must select one verdict or abstain", ErrAppealProof)
		}
		rationale := proof.Rationales[vote.Actor]
		if AppealRationaleHash(rationale) != vote.RationaleHash {
			return AppealDecision{}, ErrAppealRationale
		}
		record := AppealVote{RecordedVote: vote, Rationale: rationale}
		decision.Votes = append(decision.Votes, record)
		if view.Phase == AccordPhaseDecided && vote.Position == BallotApprove && vote.OptionID != view.Outcome.WinningOptionID {
			decision.Dissents = append(decision.Dissents, record)
		}
	}
	if len(proof.Rationales) != len(seen) {
		return AppealDecision{}, ErrAppealRationale
	}
	return decision, nil
}

// AuthorizeAppealDisposition verifies the appeal and returns its decision only
// when requested is the exact winning disposition, action and parameters.
func AuthorizeAppealDisposition(c AppealCase, proof AppealProof, expectedHead string, requested OptionBinding) (AppealDecision, error) {
	decision, err := VerifyAppeal(c, proof, expectedHead)
	if err != nil {
		return AppealDecision{}, err
	}
	if err := authorizeDisposition(decision.Accord, requested); err != nil {
		return AppealDecision{}, err
	}
	return decision, nil
}
