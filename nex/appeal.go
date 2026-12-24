package nex

import (
	"encoding/hex"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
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
	preOK, err := nexw5.TryCheckAppealCasePre(validAccordID(c.Nonce), validAccordText(c.Dispute), int64(len(c.Panel)), int64(len(c.InterestedParties)), c.Rules.Quorum)
	if err != nil || !preOK {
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
	excludedIDs := []string{handoff.Task.Authority.ID(), handoff.Claim.WorkerID}
	excludedKeys := []string{hex.EncodeToString(handoff.Task.Authority.Signing)}
	for _, group := range [][]Public{handoff.Spec.Participants, c.InterestedParties} {
		for _, party := range group {
			if err := party.Validate(); err != nil {
				return PublicAccordV3Spec{}, fmt.Errorf("%w: invalid excluded identity", ErrAppealCase)
			}
			excludedIDs = append(excludedIDs, party.ID())
			excludedKeys = append(excludedKeys, hex.EncodeToString(party.Signing))
		}
	}
	panelEntries := make([]nexw5.AppealPanelEntry, len(c.Panel))
	for i, reviewer := range c.Panel {
		pub := reviewer.Identity
		valid := pub.Validate() == nil
		id, skHex := "", ""
		if valid {
			id, skHex = pub.ID(), hex.EncodeToString(pub.Signing)
		}
		panelEntries[i] = nexw5.AppealPanelEntry{ActorId: id, SigningHex: skHex, PubValid: valid, Weight: reviewer.Weight}
	}
	resolverValid := c.Resolver.Validate() == nil
	resolverID, resolverKeyHex := "", ""
	if resolverValid {
		resolverID, resolverKeyHex = c.Resolver.ID(), hex.EncodeToString(c.Resolver.Signing)
	}
	artSlot := c.ArtifactSlot
	if len(artSlot) > 128 || !utf8.ValidString(artSlot) {
		artSlot = "__oversize__"
	}
	resArts := make([]nexw5.NamedDigestPair, 0, len(result.Artifacts))
	for _, a := range result.Artifacts {
		if len(resArts) < 256 && len(a.Slot) <= 128 && len(a.Digest) <= 64 {
			resArts = append(resArts, nexw5.NamedDigestPair{Name: a.Slot, Digest: a.Digest})
		}
	}
	tbIn := string(c.Rules.TieBreak)
	tbPreserved := false
	if len(tbIn) > 32 || !utf8.ValidString(tbIn) {
		tbIn = "__custom__"
		tbPreserved = true
	}
	plan, err := nexw5.TryEvalAppealCasePanel(nexw5.AppealCasePanelReq{
		ExcludedIds: excludedIDs, ExcludedSigningHexes: excludedKeys, Panel: panelEntries,
		ResolverId: resolverID, ResolverSigningHex: resolverKeyHex, ResolverPubValid: resolverValid,
		ArtifactSlot: artSlot, ResultArtifacts: resArts, TieBreak: tbIn,
		MinWinningVotes: c.Rules.MinWinningVotes, MinWinningWeight: c.Rules.MinWinningWeight,
	})
	if err != nil {
		return PublicAccordV3Spec{}, ErrAppealCase
	}
	if !plan.Ok {
		switch plan.Code {
		case 2:
			return PublicAccordV3Spec{}, fmt.Errorf("%w: invalid panel identity", ErrAppealCase)
		case 3:
			return PublicAccordV3Spec{}, ErrAppealConflict
		case 4:
			return PublicAccordV3Spec{}, fmt.Errorf("%w: invalid resolver identity", ErrAppealCase)
		case 5:
			return PublicAccordV3Spec{}, fmt.Errorf("%w: disputed artifact slot is absent", ErrAppealCase)
		default:
			return PublicAccordV3Spec{}, ErrAppealCase
		}
	}

	participants := make([]Public, 0, len(c.Panel)+1)
	voters := make([]TwoPhaseVoter, 0, len(c.Panel))
	scope := "appeal/" + c.TaskID
	for i, reviewer := range c.Panel {
		participants = append(participants, clonePublic(reviewer.Identity))
		voters = append(voters, TwoPhaseVoter{Actor: panelEntries[i].ActorId, Weight: plan.NormalizedWeights[i]})
	}
	participants = append(participants, clonePublic(c.Resolver))

	guard := EvidencePredicate{EvidenceID: AppealHandoffEvidence, Op: GuardAttested}
	if plan.UseArtifactGuard {
		guard.Op = GuardArtifactSlot
		guard.Outcomes = []TaskOutcome{result.Outcome}
		guard.Slot = c.ArtifactSlot
		guard.Digest = plan.MatchedArtifactDigest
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
	tieBreak := TieBreakPolicy(plan.EffectiveTieBreak)
	if tbPreserved {
		tieBreak = c.Rules.TieBreak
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
		MinApprovalCount:           plan.EffectiveMinWinningVotes,
		MinApprovalWeight:          plan.EffectiveMinWinningWeight,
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
	utf8OK := utf8.ValidString(rationale)
	sample := ""
	if utf8OK && len(rationale) <= 4096 {
		sample = rationale
	}
	ok, err := nexw5.TryValidAppealRationale(utf8OK, int64(len(rationale)), sample)
	if err != nil || !ok {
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
	hasHandoff := len(proof.Accord.Attests) > 0 && proof.Accord.Attests[0].Payload.HandoffV3 != nil
	preOK, err := nexw5.TryCheckAppealProofPre(int64(len(proof.Accord.Attests)), hasHandoff, int64(len(proof.Rationales)), int64(len(c.Panel)))
	if err != nil || !preOK {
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
	if len(proof.Accord.Ballots) > 512 {
		return AppealDecision{}, fmt.Errorf("%w: too many appeal ballots", ErrAppealProof)
	}
	ballots := make([]nexw5.AppealBallotEntry, len(proof.Accord.Ballots))
	for i, ballot := range proof.Accord.Ballots {
		var optID, pos string
		if len(ballot.Choices) == 1 {
			optID, pos = ballot.Choices[0].OptionID, string(ballot.Choices[0].Position)
		}
		ratHashMatch := AppealRationaleHash(proof.Rationales[ballot.VoterID]) == ballot.RationaleHash
		ballots[i] = nexw5.AppealBallotEntry{
			VoterId: ballot.VoterID, ChoicesLen: int64(len(ballot.Choices)),
			OptionId: optID, Position: pos, RationaleHashMatches: ratHashMatch,
		}
	}
	winOpt := ""
	if view.Outcome != nil {
		winOpt = view.Outcome.WinningOptionID
	}
	vRes, err := nexw5.TryVerifyAppealBallots(nexw5.AppealVerifyReq{
		AccordIdMatches: view.AccordID == spec.AccordID, SpecDigestMatches: view.SpecDigest == wantSpecDigest,
		HeadMatches: view.Head == expectedHead, HasOutcome: view.Outcome != nil,
		Phase: string(view.Phase), WinningOptionId: winOpt, RationalesLen: int64(len(proof.Rationales)), Ballots: ballots,
	})
	if err != nil {
		return AppealDecision{}, fmt.Errorf("%w: appeal ballot verification failed", ErrAppealProof)
	}
	if !vRes.Ok {
		switch vRes.Code {
		case 2:
			return AppealDecision{}, fmt.Errorf("%w: %w: appeal accord spec or head mismatch", ErrAppealProof, ErrAccordStale)
		case 3:
			return AppealDecision{}, fmt.Errorf("%w: terminal ruling required", ErrAppealProof)
		case 4:
			return AppealDecision{}, fmt.Errorf("%w: %w", ErrAppealProof, ErrAccordEquivocation)
		case 5:
			return AppealDecision{}, fmt.Errorf("%w: ballot must select exactly one verdict or abstain", ErrAppealProof)
		case 6:
			return AppealDecision{}, fmt.Errorf("%w: ballot must select one verdict or abstain", ErrAppealProof)
		case 7, 8:
			return AppealDecision{}, ErrAppealRationale
		default:
			return AppealDecision{}, fmt.Errorf("%w: appeal ballot verification failed", ErrAppealProof)
		}
	}

	voterWeights := make(map[string]uint64, len(spec.Voters))
	for _, v := range spec.Voters {
		voterWeights[v.Actor] = v.Weight
	}
	decision := AppealDecision{Accord: view}
	for i, ballot := range proof.Accord.Ballots {
		ch := ballot.Choices[0]
		record := AppealVote{
			RecordedVote: RecordedVote{
				Actor:         ballot.VoterID,
				GrantID:       fmt.Sprintf("v3-public-rev-%d", ballot.Revision),
				OptionID:      ch.OptionID,
				Position:      ch.Position,
				Weight:        voterWeights[ballot.VoterID],
				RationaleHash: ballot.RationaleHash,
				Height:        uint64(ballot.CastAt),
				ReceiptHash:   Hash(ballot),
			},
			Rationale: proof.Rationales[ballot.VoterID],
		}
		decision.Votes = append(decision.Votes, record)
		if vRes.IsDissent[i] {
			decision.Dissents = append(decision.Dissents, record)
		}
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
