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

func verifyPublicBallotV3(
	spec PublicAccordV3Spec,
	specDigest, proposalStateDigest string,
	freezeTS int64,
	participants map[string]Public,
	voters map[string]TwoPhaseVoter,
	optionIDs map[string]bool,
	b PublicAccordV3Ballot,
) error {
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindPublicBallotV3); err != nil {
		return fmt.Errorf("%w: %w", ErrPublicAccordV3Ballot, err)
	}
	if b.AccordID != spec.AccordID || b.SpecDigest != specDigest || b.ProposalStateDigest != proposalStateDigest {
		return ErrTwoPhaseFreezeMismatch
	}
	if b.Revision == 0 || b.Revision > MaxSafeJSONUint || b.CastAt <= 0 || b.CastAt > MaxSafeJSONInt || !protocolHash(b.RationaleHash) {
		return ErrPublicAccordV3Ballot
	}
	if freezeTS > 0 && b.CastAt < freezeTS {
		return ErrPublicAccordV3Ballot
	}
	if spec.VoteCloseAt > 0 && b.CastAt >= spec.VoteCloseAt {
		return ErrPublicAccordV3Phase
	}
	if _, ok := voters[b.VoterID]; !ok {
		return ErrPublicAccordV3Authority
	}
	vPub, ok := participants[b.VoterID]
	if !ok {
		return ErrPublicAccordV3Authority
	}
	if len(b.Choices) == 0 || len(b.Choices) > len(optionIDs) {
		return ErrPublicAccordV3Ballot
	}
	approvals := 0
	for i, ch := range b.Choices {
		if !optionIDs[ch.OptionID] || !allowedBallotPosition(ch.Position) {
			return ErrPublicAccordV3Ballot
		}
		if i > 0 && b.Choices[i-1].OptionID >= ch.OptionID {
			return ErrPublicAccordV3Ballot
		}
		if ch.Position == BallotApprove {
			approvals++
		}
	}
	if spec.BallotMode == BallotSingleChoice && approvals > 1 {
		return ErrAccordEquivocation
	}
	return protocolV3Verify(vPub, PublicAccordV3BallotSignDomain, publicBallotV3SignPayload{
		WireGeneration:      b.WireGeneration,
		WireSchema:          b.WireSchema,
		WireKind:            b.WireKind,
		AccordID:            b.AccordID,
		SpecDigest:          b.SpecDigest,
		ProposalStateDigest: b.ProposalStateDigest,
		VoterID:             b.VoterID,
		Revision:            b.Revision,
		Choices:             b.Choices,
		RationaleHash:       b.RationaleHash,
		CastAt:              b.CastAt,
	}, b.Signature)
}

func verifyPublicVetoV3(
	spec PublicAccordV3Spec,
	specDigest, proposalStateDigest string,
	freezeTS int64,
	participants map[string]Public,
	vetoers map[string]bool,
	voters map[string]TwoPhaseVoter,
	optionIDs map[string]bool,
	verifiedFacts map[string]VerifiedEvidenceFact,
	latestBallot map[string]PublicAccordV3Ballot,
	vt PublicAccordV3Veto,
) error {
	if err := ValidateWireHeaderV3(vt.WireGeneration, vt.WireSchema, vt.WireKind, WireKindPublicVetoV3); err != nil {
		return fmt.Errorf("%w: %w", ErrPublicAccordV3Veto, err)
	}
	if vt.AccordID != spec.AccordID || vt.SpecDigest != specDigest || vt.ProposalStateDigest != proposalStateDigest {
		return ErrTwoPhaseFreezeMismatch
	}
	if !optionIDs[vt.OptionID] || !protocolHash(vt.ReasonHash) || vt.VetoedAt <= 0 || vt.VetoedAt > MaxSafeJSONInt {
		return ErrPublicAccordV3Veto
	}
	if freezeTS > 0 && vt.VetoedAt < freezeTS {
		return ErrPublicAccordV3Veto
	}
	if spec.VoteCloseAt > 0 && vt.VetoedAt >= spec.VoteCloseAt {
		return ErrPublicAccordV3Phase
	}
	if !vetoers[vt.VetoerID] {
		return ErrPublicAccordV3Authority
	}
	vp := spec.effectiveVetoPolicy()
	if len(vp.AllowedDomainRoles) > 0 {
		v, ok := voters[vt.VetoerID]
		if !ok || !slicesIntersect(v.DomainRoles, vp.AllowedDomainRoles) {
			return ErrPublicAccordV3Authority
		}
	}
	if vp.RequireEvidence && len(vt.EvidenceIDs) == 0 {
		return ErrPublicAccordV3Veto
	}
	if len(vt.EvidenceIDs) > 0 {
		if !uniqueStrings(vt.EvidenceIDs, maxAccordVetoEvidence, validAccordID) {
			return ErrPublicAccordV3Veto
		}
		for i, eid := range vt.EvidenceIDs {
			if i > 0 && vt.EvidenceIDs[i-1] >= eid {
				return ErrPublicAccordV3Veto
			}
			if _, ok := verifiedFacts[eid]; !ok {
				return ErrAccordEvidence
			}
		}
	}
	if lb, voted := latestBallot[vt.VetoerID]; voted {
		for _, ch := range lb.Choices {
			if ch.OptionID == vt.OptionID && ch.Position != BallotDissent {
				return ErrAccordEquivocation
			}
		}
	}
	vPub, ok := participants[vt.VetoerID]
	if !ok {
		return ErrPublicAccordV3Authority
	}
	return protocolV3Verify(vPub, PublicAccordV3VetoSignDomain, publicVetoV3SignPayload{
		WireGeneration:      vt.WireGeneration,
		WireSchema:          vt.WireSchema,
		WireKind:            vt.WireKind,
		AccordID:            vt.AccordID,
		SpecDigest:          vt.SpecDigest,
		ProposalStateDigest: vt.ProposalStateDigest,
		VetoerID:            vt.VetoerID,
		OptionID:            vt.OptionID,
		ReasonHash:          vt.ReasonHash,
		EvidenceIDs:         vt.EvidenceIDs,
		VetoedAt:            vt.VetoedAt,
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
	resolvers := make(map[string]bool, len(spec.ResolveAuthorities))
	for _, id := range spec.ResolveAuthorities {
		resolvers[id] = true
	}
	voters := make(map[string]TwoPhaseVoter, len(spec.Voters))
	roleCount := make(map[string]uint64)
	roleWeight := make(map[string]uint64)
	for _, v := range spec.Voters {
		cv := TwoPhaseVoter{Actor: v.Actor, Weight: v.Weight, DomainRoles: slices.Clone(v.DomainRoles)}
		slices.Sort(cv.DomainRoles)
		voters[v.Actor] = cv
		for _, dr := range cv.DomainRoles {
			roleCount[dr]++
			roleWeight[dr] += cv.Weight
		}
	}
	vetoers := make(map[string]bool)
	vp := spec.effectiveVetoPolicy()
	if vp.Mode != VetoDisabled {
		if len(spec.AuthorizedVetoers) > 0 {
			for _, id := range spec.AuthorizedVetoers {
				vetoers[id] = true
			}
		} else {
			for id := range voters {
				vetoers[id] = true
			}
		}
	}
	evidenceByID := make(map[string]EvidenceSlot, len(spec.Evidence))
	for _, slot := range spec.Evidence {
		evidenceByID[slot.ID] = slot
	}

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
	for i, prop := range bundle.Proposals {
		if err := ValidateWireHeaderV3(prop.WireGeneration, prop.WireSchema, prop.WireKind, WireKindPublicProposalV3); err != nil {
			return PublicAccordV3View{}, fmt.Errorf("%w: %w", ErrTwoPhaseProposalWindow, err)
		}
		if prop.AccordID != spec.AccordID || prop.SpecDigest != specDigest || prop.ProposalSeq != uint64(i+1) || prop.ProposedAt <= 0 {
			return PublicAccordV3View{}, ErrTwoPhaseProposalWindow
		}
		if spec.ProposalCloseAt > 0 && prop.ProposedAt >= spec.ProposalCloseAt {
			return PublicAccordV3View{}, ErrTwoPhaseProposalWindow
		}
		if !proposers[prop.ProposerID] {
			return PublicAccordV3View{}, ErrPublicAccordV3Authority
		}
		pPub, ok := participants[prop.ProposerID]
		if !ok {
			return PublicAccordV3View{}, ErrPublicAccordV3Authority
		}
		if err := validateAccordOptionV3Only(prop.Option, evidenceByID, roleCount, roleWeight); err != nil {
			return PublicAccordV3View{}, fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, err)
		}
		if seenOptIDs[prop.Option.ID] {
			return PublicAccordV3View{}, ErrTwoPhaseOptionDuplicate
		}
		if len(accumulated) >= spec.MaxOptions {
			return PublicAccordV3View{}, ErrTwoPhaseProposalWindow
		}
		if err := protocolV3Verify(pPub, PublicAccordV3ProposalSignDomain, publicProposalV3SignPayload{
			WireGeneration: prop.WireGeneration,
			WireSchema:     prop.WireSchema,
			WireKind:       prop.WireKind,
			AccordID:       prop.AccordID,
			SpecDigest:     prop.SpecDigest,
			ProposalSeq:    prop.ProposalSeq,
			ProposerID:     prop.ProposerID,
			Option:         prop.Option,
			ProposedAt:     prop.ProposedAt,
		}, prop.Signature); err != nil {
			return PublicAccordV3View{}, err
		}
		accumulated = append(accumulated, cloneAccordOption(prop.Option))
		seenOptIDs[prop.Option.ID] = true
	}

	// 2. Replay native V3 evidence attestations through the single unified verifier.
	govFactsSlice := make([]GovernanceEvidenceFact, 0, len(bundle.Attests))
	verFactsMap := make(map[string]VerifiedEvidenceFact, len(bundle.Attests))
	verFactsSlice := make([]VerifiedEvidenceFact, 0, len(bundle.Attests))
	for _, at := range bundle.Attests {
		if err := ValidateWireHeaderV3(at.WireGeneration, at.WireSchema, at.WireKind, WireKindPublicAttestV3); err != nil {
			return PublicAccordV3View{}, fmt.Errorf("%w: %w", ErrAccordEvidence, err)
		}
		if at.AccordID != spec.AccordID || at.SpecDigest != specDigest || at.Height == 0 {
			return PublicAccordV3View{}, ErrAccordEvidence
		}
		if !attesters[at.AttesterID] {
			return PublicAccordV3View{}, ErrPublicAccordV3Authority
		}
		aPub, ok := participants[at.AttesterID]
		if !ok {
			return PublicAccordV3View{}, ErrPublicAccordV3Authority
		}
		if err := protocolV3Verify(aPub, PublicAccordV3AttestSignDomain, publicAttestV3SignPayload{
			WireGeneration: at.WireGeneration,
			WireSchema:     at.WireSchema,
			WireKind:       at.WireKind,
			AccordID:       at.AccordID,
			SpecDigest:     at.SpecDigest,
			AttesterID:     at.AttesterID,
			Height:         at.Height,
			Payload:        at.Payload,
		}, at.Signature); err != nil {
			return PublicAccordV3View{}, err
		}
		slot, exists := evidenceByID[at.Payload.EvidenceID]
		if !exists {
			return PublicAccordV3View{}, ErrAccordEvidence
		}
		if _, dup := verFactsMap[slot.ID]; dup {
			return PublicAccordV3View{}, ErrAccordEvidence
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
			if err := ValidateWireHeaderV3(fc.WireGeneration, fc.WireSchema, fc.WireKind, WireKindPublicFreezeV3); err != nil {
				return PublicAccordV3View{}, fmt.Errorf("%w: %w", ErrTwoPhaseFreezeMismatch, err)
			}
			if fc.AccordID != spec.AccordID || fc.SpecDigest != specDigest || fc.FreezeAuthority != spec.FreezeAuthority ||
				fc.FreezeTimestamp <= 0 || fc.ProposalCount != len(bundle.Proposals) || len(bundle.Proposals) < spec.MinProposals {
				return PublicAccordV3View{}, ErrTwoPhaseFreezeMismatch
			}
			for _, prop := range bundle.Proposals {
				if prop.ProposedAt > fc.FreezeTimestamp {
					return PublicAccordV3View{}, ErrTwoPhaseFreezeMismatch
				}
			}
			fPub, ok := participants[fc.FreezeAuthority]
			if !ok {
				return PublicAccordV3View{}, ErrPublicAccordV3Authority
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
				WireGeneration:   fc.WireGeneration,
				WireSchema:       fc.WireSchema,
				WireKind:         fc.WireKind,
				AccordID:         fc.AccordID,
				SpecDigest:       fc.SpecDigest,
				FreezeAuthority:  fc.FreezeAuthority,
				ProposalCount:    fc.ProposalCount,
				FreezeTimestamp:  fc.FreezeTimestamp,
				CommitmentDigest: fc.CommitmentDigest,
			}, fc.Signature); err != nil {
				return PublicAccordV3View{}, err
			}
			activeOptions = expectedSorted
			proposalStateDigest = fc.CommitmentDigest
			freezeTS = fc.FreezeTimestamp
			proposalsOpen = false
		} else {
			if len(bundle.Ballots) > 0 || len(bundle.Vetoes) > 0 {
				return PublicAccordV3View{}, ErrPublicAccordV3Phase
			}
			if bundle.Outcome != nil && bundle.Outcome.Phase != AccordPhaseExpired {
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
	for _, b := range bundle.Ballots {
		if err := verifyPublicBallotV3(spec, specDigest, proposalStateDigest, freezeTS, participants, voters, optIDs, b); err != nil {
			return PublicAccordV3View{}, err
		}
		if prev, exists := latestBallot[b.VoterID]; exists {
			if !spec.AllowBallotRevision || b.Revision != prev.Revision+1 || b.CastAt < prev.CastAt {
				return PublicAccordV3View{}, ErrAccordEquivocation
			}
		} else if b.Revision != 1 {
			return PublicAccordV3View{}, ErrPublicAccordV3Ballot
		}
		latestBallot[b.VoterID] = b
	}

	// 5. Verify vetoes.
	vetoCount := make(map[string]uint32)
	vetoPair := make(map[string]bool)
	if len(bundle.Vetoes) > 0 && vp.Mode == VetoDisabled {
		return PublicAccordV3View{}, ErrPublicAccordV3Veto
	}
	for _, vt := range bundle.Vetoes {
		if err := verifyPublicVetoV3(spec, specDigest, proposalStateDigest, freezeTS, participants, vetoers, voters, optIDs, verFactsMap, latestBallot, vt); err != nil {
			return PublicAccordV3View{}, err
		}
		pair := vt.VetoerID + "\x00" + vt.OptionID
		if vetoPair[pair] {
			return PublicAccordV3View{}, ErrAccordEquivocation
		}
		if vetoCount[vt.VetoerID] >= vp.MaxVetoesPerActor {
			return PublicAccordV3View{}, ErrPublicAccordV3Veto
		}
		vetoPair[pair] = true
		vetoCount[vt.VetoerID]++
	}

	// 6. Evaluate pure governance core and verify terminal outcome if present.
	govOpts := make([]GovernanceOption, len(activeOptions))
	for i, opt := range activeOptions {
		govOpts[i] = accordOptionToGovernance(opt)
	}
	state := buildPublicBallotState(voters, latestBallot, bundle.Vetoes)
	decision, err := EvaluateGovernance(spec.governanceRules(), govOpts, state, factSet, scope)
	if err != nil {
		return PublicAccordV3View{}, err
	}

	view := PublicAccordV3View{
		AccordID:            spec.AccordID,
		SpecDigest:          specDigest,
		ProposalStateDigest: proposalStateDigest,
		Head:                computePublicAccordV3Head(specDigest, proposalStateDigest, bundle.Ballots, bundle.Vetoes, bundle.Attests, ""),
		Phase:               AccordPhaseOpen,
		ProposalsOpen:       proposalsOpen,
		Options:             activeOptions,
		Evidence:            cloneEvidenceSummary(verFactsSlice),
		VerifiedFacts:       factSet,
		Decision:            decision,
	}

	if bundle.Outcome != nil {
		out := *bundle.Outcome
		if err := ValidateWireHeaderV3(out.WireGeneration, out.WireSchema, out.WireKind, WireKindPublicOutcomeV3); err != nil {
			return PublicAccordV3View{}, fmt.Errorf("%w: %w", ErrPublicAccordV3Spec, err)
		}
		if !resolvers[out.ResolvedBy] {
			return PublicAccordV3View{}, ErrPublicAccordV3Authority
		}
		rPub, ok := participants[out.ResolvedBy]
		if !ok {
			return PublicAccordV3View{}, ErrPublicAccordV3Authority
		}
		if !protocolHash(out.ReasonHash) || out.ResolvedAt <= 0 {
			return PublicAccordV3View{}, ErrPublicAccordV3Spec
		}
		var signDomain string
		expectedDecision := decision
		switch out.Phase {
		case AccordPhaseDecided, AccordPhaseDeadlocked:
			signDomain = PublicAccordV3ResolveSignDomain
			if freezeTS > 0 && out.ResolvedAt < freezeTS {
				return PublicAccordV3View{}, ErrPublicAccordV3Phase
			}
			if spec.ResolveByAt > 0 && out.ResolvedAt >= spec.ResolveByAt {
				return PublicAccordV3View{}, ErrPublicAccordV3Phase
			}
			for _, b := range bundle.Ballots {
				if b.CastAt > out.ResolvedAt {
					return PublicAccordV3View{}, ErrPublicAccordV3Phase
				}
			}
			for _, vt := range bundle.Vetoes {
				if vt.VetoedAt > out.ResolvedAt {
					return PublicAccordV3View{}, ErrPublicAccordV3Phase
				}
			}
		case AccordPhaseExpired:
			signDomain = PublicAccordV3ExpireSignDomain
			if spec.ResolveByAt <= 0 || out.ResolvedAt < spec.ResolveByAt {
				return PublicAccordV3View{}, ErrPublicAccordV3Phase
			}
			expectedDecision.Phase = AccordPhaseExpired
			expectedDecision.WinningOptionID = ""
			expectedDecision.WinningBindingKind = ""
			expectedDecision.WinningCommitment = ""
			expectedDecision.DeadlockReason = ""
			expectedDecision.TiedOptionIDs = nil
			expectedDecision.WinningOptionDissents = nil
			expectedDecision.WinningOptionVetoes = nil
		default:
			return PublicAccordV3View{}, ErrPublicAccordV3Phase
		}

		expectedOut := governanceDecisionToPublicOutcome(
			spec, specDigest, proposalStateDigest, activeOptions, expectedDecision,
			verFactsSlice, bundle.Ballots, bundle.Vetoes, bundle.Attests,
			out.ResolvedBy, out.ReasonHash, out.ResolvedAt,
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
		view.Phase = out.Phase
		view.Head = out.Head
		view.Decision = expectedDecision
		view.Outcome = &cpOut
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
	if p.Handoff != nil {
		h := cloneTaskHandoff(*p.Handoff)
		out.Handoff = &h
	}
	if p.Protocol != nil {
		pb := cloneProtocolBundle(*p.Protocol)
		out.Protocol = &pb
	}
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
