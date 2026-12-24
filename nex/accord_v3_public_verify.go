package nex

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex/internal/accordcore"
)

// ComputePublicAccordV3ProposalStateDigest commits canonically sorted options
// alongside AccordID, SpecDigest, proposalCount, and freezeTimestamp (0 for
// fixed genesis-only specs).
func ComputePublicAccordV3ProposalStateDigest(accordID, specDigest string, sortedOptions []AccordOption, proposalCount int, freezeTimestamp int64) (string, error) {
	if !validAccordID(accordID) || !protocolHash(specDigest) || len(sortedOptions) == 0 || proposalCount < 0 || freezeTimestamp < 0 {
		return "", ErrPublicAccordV3Spec
	}
	h := sha256.New()
	_, _ = h.Write([]byte(PublicAccordV3FreezeHashDomain))
	writeTwoPhaseLenField(h, []byte(accordID))
	writeTwoPhaseLenField(h, []byte(specDigest))
	var meta [24]byte
	binary.BigEndian.PutUint64(meta[0:8], uint64(proposalCount))
	binary.BigEndian.PutUint64(meta[8:16], uint64(freezeTimestamp))
	binary.BigEndian.PutUint64(meta[16:24], uint64(len(sortedOptions)))
	_, _ = h.Write(meta[:])
	prevID := ""
	for i, opt := range sortedOptions {
		if !validAccordID(opt.ID) || (i > 0 && opt.ID <= prevID) {
			return "", ErrPublicAccordV3Spec
		}
		prevID = opt.ID
		raw, err := json.Marshal(opt)
		if err != nil {
			return "", err
		}
		writeTwoPhaseLenField(h, raw)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func computePublicAccordV3OutcomeHash(o PublicAccordV3Outcome) string {
	return Hash(struct {
		Domain              string         `json:"domain"`
		AccordID            string         `json:"accord_id"`
		SpecDigest          string         `json:"spec_digest"`
		ProposalStateDigest string         `json:"proposal_state_digest"`
		Phase               AccordPhase    `json:"phase"`
		WinningOptionID     string         `json:"winning_option_id,omitempty"`
		WinningCommitment   string         `json:"winning_commitment,omitempty"`
		ParticipatingCount  uint64         `json:"participating_count"`
		ParticipatingWeight uint64         `json:"participating_weight"`
		Tallies             []OptionTally  `json:"tallies,omitempty"`
		DeadlockReason      DeadlockReason `json:"deadlock_reason,omitempty"`
		TiedOptionIDs       []string       `json:"tied_option_ids,omitempty"`
		ResolvedBy          string         `json:"resolved_by"`
		ResolvedAt          int64          `json:"resolved_at"`
		ReasonHash          string         `json:"reason_hash"`
	}{
		Domain:              PublicAccordV3OutcomeHashDomain,
		AccordID:            o.AccordID,
		SpecDigest:          o.SpecDigest,
		ProposalStateDigest: o.ProposalStateDigest,
		Phase:               o.Phase,
		WinningOptionID:     o.WinningOptionID,
		WinningCommitment:   o.WinningCommitment,
		ParticipatingCount:  o.ParticipatingCount,
		ParticipatingWeight: o.ParticipatingWeight,
		Tallies:             o.Tallies,
		DeadlockReason:      o.DeadlockReason,
		TiedOptionIDs:       o.TiedOptionIDs,
		ResolvedBy:          o.ResolvedBy,
		ResolvedAt:          o.ResolvedAt,
		ReasonHash:          o.ReasonHash,
	})
}

func computePublicAccordV3Head(specDigest, proposalStateDigest string, ballots []PublicAccordV3Ballot, vetoes []PublicAccordV3Veto, attests []PublicAccordV3Attest, outcomeHash string) string {
	sortedAttests := make([]PublicAccordV3Attest, len(attests))
	copy(sortedAttests, attests)
	slices.SortFunc(sortedAttests, func(a, b PublicAccordV3Attest) int {
		return strings.Compare(a.Payload.EvidenceID, b.Payload.EvidenceID)
	})
	sortedBallots := make([]PublicAccordV3Ballot, len(ballots))
	copy(sortedBallots, ballots)
	slices.SortFunc(sortedBallots, func(a, b PublicAccordV3Ballot) int {
		if c := strings.Compare(a.VoterID, b.VoterID); c != 0 {
			return c
		}
		if a.Revision < b.Revision {
			return -1
		}
		if a.Revision > b.Revision {
			return 1
		}
		return 0
	})
	sortedVetoes := make([]PublicAccordV3Veto, len(vetoes))
	copy(sortedVetoes, vetoes)
	slices.SortFunc(sortedVetoes, func(a, b PublicAccordV3Veto) int {
		if c := strings.Compare(a.VetoerID, b.VetoerID); c != 0 {
			return c
		}
		return strings.Compare(a.OptionID, b.OptionID)
	})

	h := sha256.New()
	_, _ = h.Write([]byte(PublicAccordV3HeadDomain))
	writeTwoPhaseLenField(h, []byte(specDigest))
	writeTwoPhaseLenField(h, []byte(proposalStateDigest))
	writeTwoPhaseUint64(h, uint64(len(sortedAttests)))
	for _, a := range sortedAttests {
		writeTwoPhaseLenField(h, []byte(a.Payload.EvidenceID))
		writeTwoPhaseLenField(h, a.Signature)
	}
	writeTwoPhaseUint64(h, uint64(len(sortedBallots)))
	for _, b := range sortedBallots {
		writeTwoPhaseLenField(h, []byte(b.VoterID))
		writeTwoPhaseUint64(h, b.Revision)
		writeTwoPhaseLenField(h, b.Signature)
	}
	writeTwoPhaseUint64(h, uint64(len(sortedVetoes)))
	for _, vt := range sortedVetoes {
		writeTwoPhaseLenField(h, []byte(vt.VetoerID))
		writeTwoPhaseLenField(h, []byte(vt.OptionID))
		writeTwoPhaseLenField(h, vt.Signature)
	}
	writeTwoPhaseLenField(h, []byte(outcomeHash))
	return hex.EncodeToString(h.Sum(nil))
}

func verifyPublicBallotV3Full(
	spec PublicAccordV3Spec,
	specDigest, proposalStateDigest string,
	freezeTS int64,
	participants map[string]Public,
	voters map[string]TwoPhaseVoter,
	optionIDs map[string]bool,
	latestBallot map[string]PublicAccordV3Ballot,
	vetoConflict bool,
	b PublicAccordV3Ballot,
) error {
	_, isVoter := voters[b.VoterID]
	vPub, isPart := participants[b.VoterID]
	validOpts := make([]string, 0, len(optionIDs))
	for oid := range optionIDs {
		validOpts = append(validOpts, oid)
	}
	cEntries := make([]accordcore.BallotChoiceEntry, len(b.Choices))
	for i, ch := range b.Choices {
		cEntries[i] = accordcore.BallotChoiceEntry{OptionId: ch.OptionID, OptionIdValid: true, Position: string(ch.Position)}
	}
	prev, hasPrev := latestBallot[b.VoterID]
	res, err := accordcore.TryCheckPublicBallot(accordcore.PublicBallotCheckReq{
		CheckWire: true, WireGeneration: int64(b.WireGeneration), WireSchema: b.WireSchema, WireKind: string(b.WireKind),
		CheckBinding: true, ExpectedAccordId: spec.AccordID, GotAccordId: b.AccordID,
		ExpectedSpecDigest: specDigest, GotSpecDigest: b.SpecDigest, ExpectedPropDigest: proposalStateDigest, GotPropDigest: b.ProposalStateDigest,
		Revision: b.Revision, CastAt: b.CastAt, RationaleHash: b.RationaleHash, FreezeTs: freezeTS, VoteCloseAt: spec.VoteCloseAt,
		CheckVoter: true, IsVoter: isVoter, IsParticipant: isPart, BallotMode: string(spec.BallotMode),
		ValidOptionIds: validOpts, CheckOptionsInSet: true, RequireSorted: true, Choices: cEntries,
		CheckRevision: true, AllowRevision: spec.AllowBallotRevision, HasPrev: hasPrev, PrevRevision: prev.Revision, PrevCastAt: prev.CastAt,
		ConflictsWithVeto: vetoConflict,
	})
	if err != nil {
		return ErrPublicAccordV3Ballot
	}
	if !res.Ok {
		return mapAccordCoreErr(res.Code, false, false, ErrPublicAccordV3Ballot)
	}
	return protocolV3Verify(vPub, PublicAccordV3BallotSignDomain, publicBallotV3SignPayload{
		WireGeneration: b.WireGeneration, WireSchema: b.WireSchema, WireKind: b.WireKind,
		AccordID: b.AccordID, SpecDigest: b.SpecDigest, ProposalStateDigest: b.ProposalStateDigest,
		VoterID: b.VoterID, Revision: b.Revision, Choices: b.Choices, RationaleHash: b.RationaleHash, CastAt: b.CastAt,
	}, b.Signature)
}

func verifyPublicVetoV3Full(
	spec PublicAccordV3Spec,
	specDigest, proposalStateDigest string,
	freezeTS int64,
	phaseOpen, proposalsOpen bool,
	participants map[string]Public,
	vetoers map[string]bool,
	voters map[string]TwoPhaseVoter,
	optionIDs map[string]bool,
	verifiedFacts map[string]VerifiedEvidenceFact,
	latestBallot map[string]PublicAccordV3Ballot,
	pairDup bool,
	actorVetoCount uint32,
	checkPhase bool,
	vt PublicAccordV3Veto,
) error {
	vp := spec.effectiveVetoPolicy()
	roleAllowed := len(vp.AllowedDomainRoles) == 0
	if !roleAllowed {
		if v, ok := voters[vt.VetoerID]; ok && slicesIntersect(v.DomainRoles, vp.AllowedDomainRoles) {
			roleAllowed = true
		}
	}
	evValid := true
	for _, eid := range vt.EvidenceIDs {
		if !validAccordID(eid) {
			evValid = false
			break
		}
	}
	factIDs := make([]string, 0, len(verifiedFacts))
	for fid := range verifiedFacts {
		factIDs = append(factIDs, fid)
	}
	ballotConflict := false
	if lb, voted := latestBallot[vt.VetoerID]; voted {
		for _, ch := range lb.Choices {
			if ch.OptionID == vt.OptionID && ch.Position != BallotDissent {
				ballotConflict = true
				break
			}
		}
	}
	vPub, isPart := participants[vt.VetoerID]
	res, err := accordcore.TryCheckPublicVeto(accordcore.PublicVetoCheckReq{
		CheckPhase: checkPhase, PhaseOpen: phaseOpen, ProposalsOpen: proposalsOpen, VetoEnabled: vp.Mode != VetoDisabled,
		CheckWire: true, WireGeneration: int64(vt.WireGeneration), WireSchema: vt.WireSchema, WireKind: string(vt.WireKind),
		CheckBinding: true, ExpectedAccordId: spec.AccordID, GotAccordId: vt.AccordID,
		ExpectedSpecDigest: specDigest, GotSpecDigest: vt.SpecDigest, ExpectedPropDigest: proposalStateDigest, GotPropDigest: vt.ProposalStateDigest,
		OptionValid: optionIDs[vt.OptionID], ReasonHash: vt.ReasonHash, VetoedAt: vt.VetoedAt, FreezeTs: freezeTS, VoteCloseAt: spec.VoteCloseAt,
		CheckAuthority: true, IsVetoer: vetoers[vt.VetoerID], RoleAllowed: roleAllowed, IsParticipant: isPart,
		RequireEvidence: vp.RequireEvidence, RequireSortedEv: true, EvidenceIds: vt.EvidenceIDs, EvidenceIdsValid: evValid,
		VerifiedFactIds: factIDs, CheckFactsPresent: true, ConflictsWithBallot: ballotConflict,
		CheckLimits: true, PairDup: pairDup, ActorVetoCount: uint64(actorVetoCount), MaxVetoesPerActor: uint64(vp.MaxVetoesPerActor),
	})
	if err != nil {
		return ErrPublicAccordV3Veto
	}
	if !res.Ok {
		return mapAccordCoreErr(res.Code, false, false, ErrPublicAccordV3Veto)
	}
	return protocolV3Verify(vPub, PublicAccordV3VetoSignDomain, publicVetoV3SignPayload{
		WireGeneration: vt.WireGeneration, WireSchema: vt.WireSchema, WireKind: vt.WireKind,
		AccordID: vt.AccordID, SpecDigest: vt.SpecDigest, ProposalStateDigest: vt.ProposalStateDigest,
		VetoerID: vt.VetoerID, OptionID: vt.OptionID, ReasonHash: vt.ReasonHash, EvidenceIDs: vt.EvidenceIDs, VetoedAt: vt.VetoedAt,
	}, vt.Signature)
}

func buildPublicBallotState(voters map[string]TwoPhaseVoter, latestBallot map[string]PublicAccordV3Ballot, vetoes []PublicAccordV3Veto) GovernanceBallotState {
	voterIDs := make([]string, 0, len(latestBallot))
	for vid := range latestBallot {
		voterIDs = append(voterIDs, vid)
	}
	slices.Sort(voterIDs)

	var pubVotes []GovernancePublicVote
	for _, vid := range voterIDs {
		b := latestBallot[vid]
		v := voters[vid]
		receiptHash := Hash(b)
		for _, ch := range b.Choices {
			pubVotes = append(pubVotes, GovernancePublicVote{
				Actor:         vid,
				GrantID:       fmt.Sprintf("v3-public-rev-%d", b.Revision),
				OptionID:      ch.OptionID,
				Position:      ch.Position,
				Weight:        v.Weight,
				DomainRoles:   slices.Clone(v.DomainRoles),
				RationaleHash: b.RationaleHash,
				Height:        uint64(b.CastAt),
				ReceiptHash:   receiptHash,
			})
		}
	}

	sortedVetoes := make([]PublicAccordV3Veto, len(vetoes))
	copy(sortedVetoes, vetoes)
	slices.SortFunc(sortedVetoes, func(a, b PublicAccordV3Veto) int {
		if c := strings.Compare(a.VetoerID, b.VetoerID); c != 0 {
			return c
		}
		return strings.Compare(a.OptionID, b.OptionID)
	})
	var govVetoes []GovernanceVeto
	for _, vt := range sortedVetoes {
		var dr []string
		if v, ok := voters[vt.VetoerID]; ok {
			dr = slices.Clone(v.DomainRoles)
		}
		govVetoes = append(govVetoes, GovernanceVeto{
			Actor:       vt.VetoerID,
			GrantID:     "v3-public-veto",
			OptionID:    vt.OptionID,
			DomainRoles: dr,
			ReasonHash:  vt.ReasonHash,
			EvidenceIDs: slices.Clone(vt.EvidenceIDs),
			Height:      uint64(vt.VetoedAt),
			ReceiptHash: Hash(vt),
		})
	}
	return GovernanceBallotState{
		UseAggregates: false,
		PublicVotes:   pubVotes,
		Vetoes:        govVetoes,
	}
}

func governanceDecisionToPublicOutcome(
	spec PublicAccordV3Spec,
	specDigest, proposalStateDigest string,
	options []AccordOption,
	decision GovernanceDecision,
	facts []VerifiedEvidenceFact,
	ballots []PublicAccordV3Ballot,
	vetoes []PublicAccordV3Veto,
	attests []PublicAccordV3Attest,
	resolverID, reasonHash string,
	resolvedAt int64,
) PublicAccordV3Outcome {
	var winBinding *OptionBinding
	if decision.Phase == AccordPhaseDecided && decision.WinningOptionID != "" {
		for _, opt := range options {
			if opt.ID == decision.WinningOptionID {
				b := cloneOptionBinding(opt.Binding)
				winBinding = &b
				break
			}
		}
	}
	var dissents []RecordedVote
	for _, d := range decision.WinningOptionDissents {
		dissents = append(dissents, RecordedVote{
			Actor:         d.Actor,
			GrantID:       d.GrantID,
			OptionID:      d.OptionID,
			Position:      d.Position,
			Weight:        d.Weight,
			DomainRoles:   slices.Clone(d.DomainRoles),
			RationaleHash: d.RationaleHash,
			Height:        d.Height,
			ReceiptHash:   d.ReceiptHash,
		})
	}
	var winVetoes []RecordedVeto
	for _, vt := range decision.WinningOptionVetoes {
		winVetoes = append(winVetoes, RecordedVeto{
			Actor:       vt.Actor,
			GrantID:     vt.GrantID,
			OptionID:    vt.OptionID,
			DomainRoles: slices.Clone(vt.DomainRoles),
			ReasonHash:  vt.ReasonHash,
			EvidenceIDs: slices.Clone(vt.EvidenceIDs),
			Height:      vt.Height,
			ReceiptHash: vt.ReceiptHash,
		})
	}
	evSummary := cloneEvidenceSummary(facts)
	out := PublicAccordV3Outcome{
		WireGeneration:        WireGenerationV3,
		WireSchema:            WireSchemaV3,
		WireKind:              WireKindPublicOutcomeV3,
		AccordID:              spec.AccordID,
		SpecDigest:            specDigest,
		ProposalStateDigest:   proposalStateDigest,
		Phase:                 decision.Phase,
		WinningOptionID:       decision.WinningOptionID,
		WinningBinding:        winBinding,
		WinningCommitment:     decision.WinningCommitment,
		ParticipatingCount:    decision.ParticipatingCount,
		ParticipatingWeight:   decision.ParticipatingWeight,
		Tallies:               decision.Tallies,
		WinningOptionDissents: dissents,
		WinningOptionVetoes:   winVetoes,
		EvidenceSummary:       evSummary,
		DeadlockReason:        decision.DeadlockReason,
		TiedOptionIDs:         slices.Clone(decision.TiedOptionIDs),
		ResolvedBy:            resolverID,
		ResolvedAt:            resolvedAt,
		ReasonHash:            reasonHash,
	}
	out.OutcomeHash = computePublicAccordV3OutcomeHash(out)
	out.Head = computePublicAccordV3Head(specDigest, proposalStateDigest, ballots, vetoes, attests, out.OutcomeHash)
	return out
}

// VerifyPublicAccordV3 performs pure public-key offline verification of a
// native V3 PublicAccordV3Bundle with ZERO sealed/HE provider dependency.
func VerifyPublicAccordV3(bundle PublicAccordV3Bundle, sodCtx TrustedSoDContextV3) (PublicAccordV3View, error) {
	if err := ValidateWireHeaderV3(bundle.WireGeneration, bundle.WireSchema, bundle.WireKind, WireKindAccordPublicV3); err != nil {
		return PublicAccordV3View{}, fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, err)
	}
	spec := bundle.Spec
	specDigest, err := spec.SpecDigest()
	if err != nil {
		return PublicAccordV3View{}, err
	}
	scope := spec.evidenceScope()
	vp := spec.effectiveVetoPolicy()
	idx := buildAccordIndexes(spec.Participants, spec.AuthorizedProposers, spec.AuthorizedAttesters, spec.ResolveAuthorities, spec.AuthorizedVetoers, vp.Mode != VetoDisabled, spec.Voters, spec.Evidence)

	// 1. Replay Phase-1 proposals.
	if !spec.AllowProposals && (len(bundle.Proposals) > 0 || bundle.Freeze != nil) {
		return PublicAccordV3View{}, ErrPublicAccordV3Phase
	}
	accumulated := make([]AccordOption, 0, len(spec.GenesisOptions)+len(bundle.Proposals))
	seenOptIDs := make(map[string]bool, len(spec.GenesisOptions)+len(bundle.Proposals))
	for _, opt := range spec.GenesisOptions {
		accumulated = append(accumulated, cloneAccordOption(opt))
		seenOptIDs[opt.ID] = true
	}
	var maxPropAt int64
	for i, prop := range bundle.Proposals {
		pPub, isPart := idx.participants[prop.ProposerID]
		optErr := validateAccordOptionV3Only(prop.Option, idx.evidenceByID, idx.roleVoterCount, idx.roleVoterWeight)
		res, err := accordcore.TryCheckAccordPropose(accordcore.AccordProposeReq{
			PhaseOpen: true, ProposalsOpen: true, CheckWire: true,
			WireGeneration: int64(prop.WireGeneration), WireSchema: prop.WireSchema, WireKind: string(prop.WireKind),
			ExpectedAccordId: spec.AccordID, GotAccordId: prop.AccordID, ExpectedSpecDigest: specDigest, GotSpecDigest: prop.SpecDigest,
			ExpectedSeq: uint64(i + 1), GotSeq: prop.ProposalSeq, ProposedAt: prop.ProposedAt, ProposalCloseAt: spec.ProposalCloseAt,
			IsParticipant: isPart, SigningMatches: true, IsProposer: idx.proposers[prop.ProposerID],
			ExistingOptionCount: int64(len(accumulated)), MaxOptions: int64(spec.MaxOptions),
			OptionValid: optErr == nil, OptionDup: seenOptIDs[prop.Option.ID],
		})
		if err != nil {
			return PublicAccordV3View{}, ErrTwoPhaseProposalWindow
		}
		if !res.Ok {
			if res.Code == 4 && optErr != nil {
				return PublicAccordV3View{}, fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, optErr)
			}
			return PublicAccordV3View{}, mapAccordCoreErr(res.Code, false, false, ErrTwoPhaseProposalWindow)
		}
		if err := protocolV3Verify(pPub, PublicAccordV3ProposalSignDomain, publicProposalV3SignPayload{
			WireGeneration: prop.WireGeneration, WireSchema: prop.WireSchema, WireKind: prop.WireKind,
			AccordID: prop.AccordID, SpecDigest: prop.SpecDigest, ProposalSeq: prop.ProposalSeq,
			ProposerID: prop.ProposerID, Option: prop.Option, ProposedAt: prop.ProposedAt,
		}, prop.Signature); err != nil {
			return PublicAccordV3View{}, err
		}
		if prop.ProposedAt > maxPropAt {
			maxPropAt = prop.ProposedAt
		}
		accumulated = append(accumulated, cloneAccordOption(prop.Option))
		seenOptIDs[prop.Option.ID] = true
	}

	// 2. Replay native V3 evidence attestations through the single unified verifier.
	govFactsSlice := make([]GovernanceEvidenceFact, 0, len(bundle.Attests))
	verFactsMap := make(map[string]VerifiedEvidenceFact, len(bundle.Attests))
	verFactsSlice := make([]VerifiedEvidenceFact, 0, len(bundle.Attests))
	for _, at := range bundle.Attests {
		aPub, isPart := idx.participants[at.AttesterID]
		slot, exists := idx.evidenceByID[at.Payload.EvidenceID]
		_, dup := verFactsMap[slot.ID]
		res, err := accordcore.TryCheckAccordAttest(accordcore.AccordAttestReq{
			IsReplay: true, CheckWire: true,
			WireGeneration: int64(at.WireGeneration), WireSchema: at.WireSchema, WireKind: string(at.WireKind),
			Height: at.Height, ExpectedAccordId: spec.AccordID, GotAccordId: at.AccordID,
			ExpectedSpecDigest: specDigest, GotSpecDigest: at.SpecDigest,
			IsParticipant: isPart, SigningMatches: true, IsAttester: idx.attesters[at.AttesterID],
			SlotExists: exists, SlotDup: dup, AttesterId: at.AttesterID,
		})
		if err != nil {
			return PublicAccordV3View{}, ErrAccordEvidence
		}
		if !res.Ok {
			return PublicAccordV3View{}, mapAccordCoreErr(res.Code, false, false, ErrAccordEvidence)
		}
		if err := protocolV3Verify(aPub, PublicAccordV3AttestSignDomain, publicAttestV3SignPayload{
			WireGeneration: at.WireGeneration, WireSchema: at.WireSchema, WireKind: at.WireKind,
			AccordID: at.AccordID, SpecDigest: at.SpecDigest, AttesterID: at.AttesterID, Height: at.Height, Payload: at.Payload,
		}, at.Signature); err != nil {
			return PublicAccordV3View{}, err
		}
		govFact, fact, err := VerifyEvidenceAttestationV3(slot, at.Payload, at.AttesterID, at.Height, scope, sodCtx)
		if err != nil {
			return PublicAccordV3View{}, err
		}
		govFactsSlice = append(govFactsSlice, govFact)
		verFactsMap[slot.ID] = fact
		verFactsSlice = append(verFactsSlice, fact)
	}
	factSet, err := NewGovernanceEvidenceSet(scope, govFactsSlice...)
	if err != nil {
		return PublicAccordV3View{}, err
	}

	// 3. Verify frozen option state.
	var (
		activeOptions       []AccordOption
		proposalStateDigest string
		freezeTS            int64
		proposalsOpen       = spec.AllowProposals
	)
	if spec.AllowProposals {
		if bundle.Freeze != nil {
			fc := *bundle.Freeze
			fPub, isPart := idx.participants[fc.FreezeAuthority]
			res, err := accordcore.TryCheckAccordFreeze(accordcore.AccordFreezeReq{
				IsReplay: true, CheckWire: true,
				WireGeneration: int64(fc.WireGeneration), WireSchema: fc.WireSchema, WireKind: string(fc.WireKind),
				FreezeTs: fc.FreezeTimestamp, ExpectedAccordId: spec.AccordID, GotAccordId: fc.AccordID,
				ExpectedSpecDigest: specDigest, GotSpecDigest: fc.SpecDigest,
				ExpectedFreezeAuth: spec.FreezeAuthority, GotFreezeAuth: fc.FreezeAuthority, IsParticipant: isPart,
				ActualProposalCount: int64(len(bundle.Proposals)), GotProposalCount: int64(fc.ProposalCount),
				MinProposals: int64(spec.MinProposals), MaxProposedAt: maxPropAt,
			})
			if err != nil {
				return PublicAccordV3View{}, ErrTwoPhaseFreezeMismatch
			}
			if !res.Ok {
				return PublicAccordV3View{}, mapAccordCoreErr(res.Code, false, false, ErrTwoPhaseFreezeMismatch)
			}
			expectedSorted := make([]AccordOption, len(accumulated))
			copy(expectedSorted, accumulated)
			slices.SortFunc(expectedSorted, func(x, y AccordOption) int { return strings.Compare(x.ID, y.ID) })
			if len(fc.Options) != len(expectedSorted) {
				return PublicAccordV3View{}, ErrTwoPhaseFreezeMismatch
			}
			for i := range expectedSorted {
				r1, e1 := json.Marshal(expectedSorted[i])
				r2, e2 := json.Marshal(fc.Options[i])
				if e1 != nil || e2 != nil || !bytes.Equal(r1, r2) {
					return PublicAccordV3View{}, ErrTwoPhaseFreezeMismatch
				}
			}
			expectedDigest, err := ComputePublicAccordV3ProposalStateDigest(spec.AccordID, specDigest, expectedSorted, len(bundle.Proposals), fc.FreezeTimestamp)
			if err != nil || expectedDigest != fc.CommitmentDigest {
				return PublicAccordV3View{}, ErrTwoPhaseFreezeMismatch
			}
			if err := protocolV3Verify(fPub, PublicAccordV3FreezeSignDomain, publicFreezeV3SignPayload{
				WireGeneration: fc.WireGeneration, WireSchema: fc.WireSchema, WireKind: fc.WireKind,
				AccordID: fc.AccordID, SpecDigest: fc.SpecDigest, FreezeAuthority: fc.FreezeAuthority,
				ProposalCount: fc.ProposalCount, FreezeTimestamp: fc.FreezeTimestamp, CommitmentDigest: fc.CommitmentDigest,
			}, fc.Signature); err != nil {
				return PublicAccordV3View{}, err
			}
			activeOptions, proposalStateDigest, freezeTS, proposalsOpen = expectedSorted, fc.CommitmentDigest, fc.FreezeTimestamp, false
		} else {
			if len(bundle.Ballots) > 0 || len(bundle.Vetoes) > 0 || (bundle.Outcome != nil && bundle.Outcome.Phase != AccordPhaseExpired) {
				return PublicAccordV3View{}, ErrPublicAccordV3Phase
			}
			activeOptions = accumulated
		}
	} else {
		activeOptions = make([]AccordOption, len(accumulated))
		copy(activeOptions, accumulated)
		slices.SortFunc(activeOptions, func(x, y AccordOption) int { return strings.Compare(x.ID, y.ID) })
		proposalStateDigest, err = ComputePublicAccordV3ProposalStateDigest(spec.AccordID, specDigest, activeOptions, 0, 0)
		if err != nil {
			return PublicAccordV3View{}, err
		}
		proposalsOpen = false
	}

	optIDs := make(map[string]bool, len(activeOptions))
	for _, opt := range activeOptions {
		optIDs[opt.ID] = true
	}

	// 4. Verify ballots (attributable, monotonic revision / anti-equivocation).
	latestBallot := make(map[string]PublicAccordV3Ballot, len(bundle.Ballots))
	var maxBallotAt int64
	for _, b := range bundle.Ballots {
		if err := verifyPublicBallotV3Full(spec, specDigest, proposalStateDigest, freezeTS, idx.participants, idx.voters, optIDs, latestBallot, false, b); err != nil {
			return PublicAccordV3View{}, err
		}
		if b.CastAt > maxBallotAt {
			maxBallotAt = b.CastAt
		}
		latestBallot[b.VoterID] = b
	}

	// 5. Verify vetoes.
	vetoCount := make(map[string]uint32)
	vetoPair := make(map[string]bool)
	if len(bundle.Vetoes) > 0 && vp.Mode == VetoDisabled {
		return PublicAccordV3View{}, ErrPublicAccordV3Veto
	}
	var maxVetoAt int64
	for _, vt := range bundle.Vetoes {
		pair := vt.VetoerID + "\x00" + vt.OptionID
		if err := verifyPublicVetoV3Full(spec, specDigest, proposalStateDigest, freezeTS, true, false, idx.participants, idx.vetoers, idx.voters, optIDs, verFactsMap, latestBallot, vetoPair[pair], vetoCount[vt.VetoerID], false, vt); err != nil {
			return PublicAccordV3View{}, err
		}
		if vt.VetoedAt > maxVetoAt {
			maxVetoAt = vt.VetoedAt
		}
		vetoPair[pair] = true
		vetoCount[vt.VetoerID]++
	}

	// 6. Evaluate pure governance core and verify terminal outcome if present.
	govOpts := make([]GovernanceOption, len(activeOptions))
	for i, opt := range activeOptions {
		govOpts[i] = accordOptionToGovernance(opt)
	}
	decision, err := EvaluateGovernance(spec.governanceRules(), govOpts, buildPublicBallotState(idx.voters, latestBallot, bundle.Vetoes), factSet, scope)
	if err != nil {
		return PublicAccordV3View{}, err
	}

	view := PublicAccordV3View{
		AccordID: spec.AccordID, SpecDigest: specDigest, ProposalStateDigest: proposalStateDigest,
		Head:  computePublicAccordV3Head(specDigest, proposalStateDigest, bundle.Ballots, bundle.Vetoes, bundle.Attests, ""),
		Phase: AccordPhaseOpen, ProposalsOpen: proposalsOpen, Options: activeOptions,
		Evidence: cloneEvidenceSummary(verFactsSlice), VerifiedFacts: factSet, Decision: decision,
	}

	if bundle.Outcome != nil {
		out := *bundle.Outcome
		if out.Phase != AccordPhaseDecided && out.Phase != AccordPhaseDeadlocked && out.Phase != AccordPhaseExpired {
			return PublicAccordV3View{}, ErrPublicAccordV3Phase
		}
		rPub, isPart := idx.participants[out.ResolvedBy]
		isExpire := out.Phase == AccordPhaseExpired
		res, err := accordcore.TryCheckPublicOutcomeWindow(accordcore.PublicOutcomeWindowReq{
			IsReplay: true, IsExpire: isExpire, CheckWire: true,
			WireGeneration: int64(out.WireGeneration), WireSchema: out.WireSchema, WireKind: string(out.WireKind),
			ReasonHash: out.ReasonHash, ResolvedAt: out.ResolvedAt, FreezeTs: freezeTS, ResolveByAt: spec.ResolveByAt,
			MaxBallotCastAt: maxBallotAt, MaxVetoAt: maxVetoAt, IsParticipant: isPart, IsResolver: idx.resolvers[out.ResolvedBy],
		})
		if err != nil {
			return PublicAccordV3View{}, ErrPublicAccordV3Spec
		}
		if !res.Ok {
			return PublicAccordV3View{}, mapAccordCoreErr(res.Code, false, false, ErrPublicAccordV3Spec)
		}
		signDomain := PublicAccordV3ResolveSignDomain
		expectedDecision := decision
		if isExpire {
			signDomain = PublicAccordV3ExpireSignDomain
			expectedDecision.Phase = AccordPhaseExpired
			expectedDecision.WinningOptionID, expectedDecision.WinningBindingKind, expectedDecision.WinningCommitment, expectedDecision.DeadlockReason = "", "", "", ""
			expectedDecision.TiedOptionIDs, expectedDecision.WinningOptionDissents, expectedDecision.WinningOptionVetoes = nil, nil, nil
		}
		expectedOut := governanceDecisionToPublicOutcome(
			spec, specDigest, proposalStateDigest, activeOptions, expectedDecision,
			verFactsSlice, bundle.Ballots, bundle.Vetoes, bundle.Attests, out.ResolvedBy, out.ReasonHash, out.ResolvedAt,
		)
		if err := protocolV3Verify(rPub, signDomain, publicOutcomeV3SignPayloadFrom(out), out.Signature); err != nil {
			return PublicAccordV3View{}, err
		}
		rawExp, e1 := json.Marshal(publicOutcomeV3SignPayloadFrom(expectedOut))
		rawGot, e2 := json.Marshal(publicOutcomeV3SignPayloadFrom(out))
		if e1 != nil || e2 != nil || !bytes.Equal(rawExp, rawGot) {
			return PublicAccordV3View{}, ErrPublicAccordV3Spec
		}
		cpOut := clonePublicOutcomeV3(out)
		view.Phase, view.Head, view.Decision, view.Outcome = out.Phase, out.Head, expectedDecision, &cpOut
	}

	return view, nil
}

func publicOutcomeV3SignPayloadFrom(o PublicAccordV3Outcome) publicOutcomeV3SignPayload {
	return publicOutcomeV3SignPayload{
		WireGeneration:        o.WireGeneration,
		WireSchema:            o.WireSchema,
		WireKind:              o.WireKind,
		AccordID:              o.AccordID,
		SpecDigest:            o.SpecDigest,
		ProposalStateDigest:   o.ProposalStateDigest,
		Phase:                 o.Phase,
		WinningOptionID:       o.WinningOptionID,
		WinningBinding:        o.WinningBinding,
		WinningCommitment:     o.WinningCommitment,
		ParticipatingCount:    o.ParticipatingCount,
		ParticipatingWeight:   o.ParticipatingWeight,
		Tallies:               o.Tallies,
		WinningOptionDissents: o.WinningOptionDissents,
		WinningOptionVetoes:   o.WinningOptionVetoes,
		EvidenceSummary:       o.EvidenceSummary,
		DeadlockReason:        o.DeadlockReason,
		TiedOptionIDs:         o.TiedOptionIDs,
		ResolvedBy:            o.ResolvedBy,
		ResolvedAt:            o.ResolvedAt,
		ReasonHash:            o.ReasonHash,
		OutcomeHash:           o.OutcomeHash,
		Head:                  o.Head,
	}
}

// --- Strict Per-Kind Canonical Wire Encoders/Decoders ---

func EncodePublicAccordV3SpecCanonical(s PublicAccordV3Spec) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(s, MaxWireSpecBytes)
}

func DecodePublicAccordV3SpecStrict(raw []byte) (PublicAccordV3Spec, error) {
	var s PublicAccordV3Spec
	if err := DecodeStrictJSON(raw, MaxWireSpecBytes, &s); err != nil {
		return PublicAccordV3Spec{}, err
	}
	if err := s.Validate(); err != nil {
		return PublicAccordV3Spec{}, err
	}
	return s, nil
}

func EncodePublicAccordV3BallotCanonical(b PublicAccordV3Ballot) ([]byte, error) {
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindPublicBallotV3); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(b, MaxWireSmallBytes)
}

func DecodePublicAccordV3BallotStrict(raw []byte) (PublicAccordV3Ballot, error) {
	var b PublicAccordV3Ballot
	if err := DecodeStrictJSON(raw, MaxWireSmallBytes, &b); err != nil {
		return PublicAccordV3Ballot{}, err
	}
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindPublicBallotV3); err != nil {
		return PublicAccordV3Ballot{}, err
	}
	return b, nil
}

func EncodePublicAccordV3BundleCanonical(b PublicAccordV3Bundle) ([]byte, error) {
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindAccordPublicV3); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(b, MaxWireBundleBytes)
}

func DecodePublicAccordV3BundleStrict(raw []byte) (PublicAccordV3Bundle, error) {
	var b PublicAccordV3Bundle
	if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &b); err != nil {
		return PublicAccordV3Bundle{}, err
	}
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindAccordPublicV3); err != nil {
		return PublicAccordV3Bundle{}, err
	}
	return b, nil
}

// --- Cloners for PublicAccordV3 ---

func clonePublicAccordV3Spec(s PublicAccordV3Spec) PublicAccordV3Spec {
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
	out.AuthorizedVetoers = cloneNonEmptyStrings(s.AuthorizedVetoers)
	out.ResolveAuthorities = cloneNonEmptyStrings(s.ResolveAuthorities)
	if len(s.Voters) > 0 {
		out.Voters = make([]TwoPhaseVoter, len(s.Voters))
		for i, v := range s.Voters {
			out.Voters[i] = TwoPhaseVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: cloneNonEmptyStrings(v.DomainRoles)}
		}
	} else {
		out.Voters = nil
	}
	out.Evidence = slices.Clone(s.Evidence)
	if len(s.GenesisOptions) > 0 {
		out.GenesisOptions = make([]AccordOption, len(s.GenesisOptions))
		for i, o := range s.GenesisOptions {
			out.GenesisOptions[i] = cloneAccordOption(o)
		}
	} else {
		out.GenesisOptions = nil
	}
	out.MandatoryRoles = slices.Clone(s.MandatoryRoles)
	out.Veto.AllowedDomainRoles = cloneNonEmptyStrings(s.Veto.AllowedDomainRoles)
	return out
}

func clonePublicProposalV3(p PublicAccordV3Proposal) PublicAccordV3Proposal {
	out := p
	out.Option = cloneAccordOption(p.Option)
	out.Signature = slices.Clone(p.Signature)
	return out
}

func cloneAttestPayloadV3(p AttestPayload) AttestPayload {
	out := AttestPayload{EvidenceID: p.EvidenceID}
	if p.HandoffV3 != nil {
		h3 := cloneTaskHandoffV3(*p.HandoffV3)
		out.HandoffV3 = &h3
	}
	if p.ProtocolV3 != nil {
		p3 := cloneProtocolV3EvidenceBundle(*p.ProtocolV3)
		out.ProtocolV3 = &p3
	}
	return out
}

func clonePublicAttestV3(at PublicAccordV3Attest) PublicAccordV3Attest {
	out := at
	out.Payload = cloneAttestPayloadV3(at.Payload)
	out.Signature = slices.Clone(at.Signature)
	return out
}

func clonePublicFreezeV3(f PublicAccordV3Freeze) PublicAccordV3Freeze {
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

func clonePublicBallotV3(b PublicAccordV3Ballot) PublicAccordV3Ballot {
	out := b
	out.Choices = slices.Clone(b.Choices)
	out.Signature = slices.Clone(b.Signature)
	return out
}

func clonePublicVetoV3(v PublicAccordV3Veto) PublicAccordV3Veto {
	out := v
	out.EvidenceIDs = slices.Clone(v.EvidenceIDs)
	out.Signature = slices.Clone(v.Signature)
	return out
}

func clonePublicOutcomeV3(o PublicAccordV3Outcome) PublicAccordV3Outcome {
	out := o
	if o.WinningBinding != nil {
		b := cloneOptionBinding(*o.WinningBinding)
		out.WinningBinding = &b
	}
	if len(o.Tallies) > 0 {
		out.Tallies = make([]OptionTally, len(o.Tallies))
		for i, t := range o.Tallies {
			out.Tallies[i] = cloneOptionTally(t)
		}
	}
	if len(o.WinningOptionDissents) > 0 {
		out.WinningOptionDissents = make([]RecordedVote, len(o.WinningOptionDissents))
		for i, d := range o.WinningOptionDissents {
			out.WinningOptionDissents[i] = cloneRecordedVote(d)
		}
	}
	if len(o.WinningOptionVetoes) > 0 {
		out.WinningOptionVetoes = make([]RecordedVeto, len(o.WinningOptionVetoes))
		for i, vt := range o.WinningOptionVetoes {
			out.WinningOptionVetoes[i] = cloneRecordedVeto(vt)
		}
	}
	out.EvidenceSummary = cloneEvidenceSummary(o.EvidenceSummary)
	out.TiedOptionIDs = slices.Clone(o.TiedOptionIDs)
	out.Signature = slices.Clone(o.Signature)
	return out
}
