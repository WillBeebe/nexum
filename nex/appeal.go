package nex

import (
	"errors"
	"fmt"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex/internal/govcore"
)

const (
	AppealReject = "reject_handoff"
	AppealRemand = "remand_for_rework"
	AppealUphold = "uphold_handoff"

	AppealHandoffEvidence = "disputed-handoff"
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
// one disputed, finalized native V3 TaskHandoffV3. ArtifactSlot can narrow the
// dispute to one delivered artifact.
type AppealCase struct {
	Nonce             string              `json:"nonce"`
	Dispute           string              `json:"dispute"`
	TaskID            string              `json:"task_id"`
	ResultHash        string              `json:"result_hash"`
	ArtifactSlot      string              `json:"artifact_slot,omitempty"`
	Panel             []AppealReviewer    `json:"panel"`
	Resolver          Public              `json:"resolver"`
	InterestedParties []Public            `json:"interested_parties,omitempty"`
	Rules             AppealRules         `json:"rules"`
	VoteCloseAt       int64               `json:"vote_close_at,omitempty"`
	ResolveByAt       int64               `json:"resolve_by_at,omitempty"`
	SoDContext        TrustedSoDContextV3 `json:"-"`
}

// AppealProof carries the signed native V3 public Accord transcript, including
// the attested V3 handoff, and opens each ballot's rationale commitment by voter
// identity ID.
type AppealProof struct {
	Accord     PublicAccordV3Bundle `json:"accord"`
	Rationales map[string]string    `json:"rationales,omitempty"`
}

// AppealVote retains a verified ballot and the exact rationale that voter signed.
type AppealVote struct {
	RecordedVote
	Rationale string `json:"rationale"`
}

// AppealDecision contains the verified terminal ruling, all ballot rationales,
// and the reviewers who voted for a disposition other than the winner.
type AppealDecision struct {
	Accord   PublicAccordV3View `json:"accord"`
	Votes    []AppealVote       `json:"votes,omitempty"`
	Dissents []AppealVote       `json:"dissents,omitempty"`
}

// BuildAppealAccordSpec checks the V3 handoff against c's task and result pins,
// derives exclusions from the original task authority and protocol participants,
// and constructs the appeal's immutable native V3 PublicAccordV3Spec.
func BuildAppealAccordSpec(c AppealCase, handoff TaskHandoffV3) (PublicAccordV3Spec, error) {
	if !validAccordID(c.Nonce) || !validAccordText(c.Dispute) || len(c.Panel) == 0 || len(c.Panel) >= maxAccordParticipants ||
		len(c.InterestedParties) > maxAccordParticipants || c.Rules.Quorum == 0 {
		return PublicAccordV3Spec{}, ErrAppealCase
	}
	result, fact, err := VerifyTaskHandoffV3(handoff, TaskHandoffV3Pins{
		ExpectedTaskID:     c.TaskID,
		ExpectedResultHash: c.ResultHash,
		SoDContext:         c.SoDContext,
	})
	if err != nil {
		return PublicAccordV3Spec{}, fmt.Errorf("%w: %w", ErrAppealCase, err)
	}
	excludedIDs := map[string]bool{handoff.Task.Authority.ID(): true, handoff.Claim.WorkerID: true}
	excludedKeys := map[string]bool{string(handoff.Task.Authority.Signing): true}
	for _, group := range [][]Public{handoff.Spec.Participants, c.InterestedParties} {
		for _, party := range group {
			if err := party.Validate(); err != nil {
				return PublicAccordV3Spec{}, fmt.Errorf("%w: invalid excluded identity", ErrAppealCase)
			}
			excludedIDs[party.ID()] = true
			excludedKeys[string(party.Signing)] = true
		}
	}

	participants := make([]Public, 0, len(c.Panel)+1)
	voters := make([]TwoPhaseVoter, 0, len(c.Panel))
	scope := "appeal/" + c.TaskID
	for _, reviewer := range c.Panel {
		pub := reviewer.Identity
		if pub.Validate() != nil {
			return PublicAccordV3Spec{}, fmt.Errorf("%w: invalid panel identity", ErrAppealCase)
		}
		if excludedIDs[pub.ID()] || excludedKeys[string(pub.Signing)] {
			return PublicAccordV3Spec{}, ErrAppealConflict
		}
		participants = append(participants, clonePublic(pub))
		voters = append(voters, TwoPhaseVoter{
			Actor:  pub.ID(),
			Weight: max(1, reviewer.Weight),
		})
	}
	if c.Resolver.Validate() != nil {
		return PublicAccordV3Spec{}, fmt.Errorf("%w: invalid resolver identity", ErrAppealCase)
	}
	resolverID := c.Resolver.ID()
	if excludedIDs[resolverID] || excludedKeys[string(c.Resolver.Signing)] {
		return PublicAccordV3Spec{}, ErrAppealConflict
	}
	participants = append(participants, clonePublic(c.Resolver))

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
			return PublicAccordV3Spec{}, fmt.Errorf("%w: disputed artifact slot is absent", ErrAppealCase)
		}
	}
	policyHash := Hash(struct {
		Domain      string
		Case        AppealCase
		HandoffHash string
	}{"nex/appeal-case/v3", c, fact.ProofHash})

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
		}{"nex/appeal-action/v3", policyHash, choice.id})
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
	accordID := Hash(struct {
		Domain     string
		PolicyHash string
		Nonce      string
	}{"nex/appeal-accord/v3", policyHash, c.Nonce})
	spec := PublicAccordV3Spec{
		WireGeneration:             WireGenerationV3,
		WireSchema:                 WireSchemaV3,
		WireKind:                   WireKindAccordPublicV3,
		AccordID:                   accordID,
		Nonce:                      c.Nonce,
		Purpose:                    c.Dispute,
		Scope:                      scope,
		PolicyHash:                 policyHash,
		Privacy:                    BallotPrivacyPublic,
		Participants:               participants,
		AuthorizedAttesters:        []string{resolverID},
		ResolveAuthorities:         []string{resolverID},
		Voters:                     voters,
		GenesisOptions:             options,
		MaxOptions:                 len(options),
		VoteCloseAt:                c.VoteCloseAt,
		ResolveByAt:                c.ResolveByAt,
		BallotMode:                 BallotSingleChoice,
		MinParticipationCount:      c.Rules.Quorum,
		MinParticipationWeight:     c.Rules.MinParticipationWeight,
		MinApprovalCount:           minWinningVotes,
		MinApprovalWeight:          minWinningWeight,
		Veto:                       VetoPolicy{Mode: VetoDisabled},
		TieBreak:                   tieBreak,
		RequireIndependentResolver: true,
		Evidence: []EvidenceSlot{{
			ID: AppealHandoffEvidence, Kind: EvidenceTaskHandoffV3, GoalID: handoff.Task.GoalID,
			TaskID: c.TaskID, ExpectedAuthority: handoff.Task.Authority.ID(), ExpectedResultHash: c.ResultHash,
			MinGeneration: result.Lease.Generation, RequiredAttester: resolverID,
		}},
	}
	if err := spec.Validate(); err != nil {
		return PublicAccordV3Spec{}, fmt.Errorf("%w: %w", ErrAppealCase, err)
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

// VerifyAppeal derives the native V3 public Accord specification from the local
// case and its verified V3 handoff, replays to the independently pinned terminal
// head, and checks that each reviewer cast at most one ballot with a matching
// rationale. An abstention uses the AppealUphold option with position BallotAbstain.
func VerifyAppeal(c AppealCase, proof AppealProof, expectedHead string) (AppealDecision, error) {
	if len(proof.Accord.Attests) != 1 || proof.Accord.Attests[0].Payload.HandoffV3 == nil ||
		len(proof.Rationales) > len(c.Panel) {
		return AppealDecision{}, fmt.Errorf("%w: appeal proof must attest the disputed V3 handoff", ErrAppealProof)
	}
	spec, err := BuildAppealAccordSpec(c, *proof.Accord.Attests[0].Payload.HandoffV3)
	if err != nil {
		return AppealDecision{}, err
	}
	wantSpecDigest, err := spec.SpecDigest()
	if err != nil {
		return AppealDecision{}, fmt.Errorf("%w: %w", ErrAppealCase, err)
	}
	view, err := VerifyPublicAccordV3(proof.Accord, c.SoDContext)
	if err != nil {
		return AppealDecision{}, fmt.Errorf("%w: %w", ErrAppealProof, err)
	}
	if view.AccordID != spec.AccordID || view.SpecDigest != wantSpecDigest || view.Head != expectedHead {
		return AppealDecision{}, fmt.Errorf("%w: %w: appeal accord spec or head mismatch", ErrAppealProof, ErrAccordStale)
	}
	if view.Outcome == nil {
		return AppealDecision{}, fmt.Errorf("%w: terminal ruling required", ErrAppealProof)
	}

	voterWeights := make(map[string]uint64, len(spec.Voters))
	for _, v := range spec.Voters {
		voterWeights[v.Actor] = v.Weight
	}
	decision := AppealDecision{Accord: view}
	seen := make(map[string]bool, len(proof.Accord.Ballots))
	for _, ballot := range proof.Accord.Ballots {
		if seen[ballot.VoterID] {
			return AppealDecision{}, fmt.Errorf("%w: %w", ErrAppealProof, ErrAccordEquivocation)
		}
		seen[ballot.VoterID] = true
		if len(ballot.Choices) != 1 {
			return AppealDecision{}, fmt.Errorf("%w: ballot must select exactly one verdict or abstain", ErrAppealProof)
		}
		ch := ballot.Choices[0]
		if !govcore.CheckAppealBallotChoice(ch.OptionID, string(ch.Position)) {
			return AppealDecision{}, fmt.Errorf("%w: ballot must select one verdict or abstain", ErrAppealProof)
		}
		rationale := proof.Rationales[ballot.VoterID]
		if AppealRationaleHash(rationale) != ballot.RationaleHash {
			return AppealDecision{}, ErrAppealRationale
		}
		rv := RecordedVote{
			Actor:         ballot.VoterID,
			GrantID:       fmt.Sprintf("v3-public-rev-%d", ballot.Revision),
			OptionID:      ch.OptionID,
			Position:      ch.Position,
			Weight:        voterWeights[ballot.VoterID],
			RationaleHash: ballot.RationaleHash,
			Height:        uint64(ballot.CastAt),
			ReceiptHash:   Hash(ballot),
		}
		record := AppealVote{RecordedVote: rv, Rationale: rationale}
		decision.Votes = append(decision.Votes, record)
		if view.Phase == AccordPhaseDecided && ch.Position == BallotApprove && ch.OptionID != view.Outcome.WinningOptionID {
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
	if requested.Kind != BindingDisposition {
		return AppealDecision{}, ErrAccordBinding
	}
	decision, err := VerifyAppeal(c, proof, expectedHead)
	if err != nil {
		return AppealDecision{}, err
	}
	if _, err := AuthorizeDispositionFromV3Accord(
		NewV3PublicAccordExportBundle(proof.Accord),
		decision.Accord.AccordID,
		expectedHead,
		c.SoDContext,
		requested.Disposition,
		requested.ActionHash,
		requested.ParametersHash,
	); err != nil {
		return AppealDecision{}, err
	}
	return decision, nil
}
