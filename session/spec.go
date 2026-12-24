package session

import (
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session/internal/sessioncore"
)

const defaultStageID = "execute"

// Terms parameterizes immutable native V3 ProtocolSpecV3 specifications.
type Terms struct {
	ProtocolID               string   `json:"protocol_id,omitempty"`
	StageID                  string   `json:"stage_id,omitempty"`
	StageName                string   `json:"stage_name,omitempty"`
	TaskID                   string   `json:"task_id,omitempty"`
	Generation               uint64   `json:"generation,omitempty"`
	SpecificationHash        string   `json:"specification_hash,omitempty"`
	AcceptanceHash           string   `json:"acceptance_hash,omitempty"`
	FailurePolicyHash        string   `json:"failure_policy_hash,omitempty"`
	RequiredWitnessesM       int      `json:"required_witnesses_m,omitempty"`
	RequiredFamilies         int      `json:"required_families,omitempty"`
	RequireStrictCrossFamily bool     `json:"require_strict_cross_family,omitempty"`
	BlockOnCritical          *bool    `json:"block_on_critical,omitempty"`
	MaxAllowedMajor          int      `json:"max_allowed_major,omitempty"`
	MinAverageScore          float64  `json:"min_average_score,omitempty"`
	SuccessArtifacts         []string `json:"success_artifacts,omitempty"`
	FailureArtifacts         []string `json:"failure_artifacts,omitempty"`
}

func defaultProtocolIDV3(initiator, worker nex.Public, nonce string) string {
	return nex.Hash(struct {
		Domain    string `json:"domain"`
		Initiator string `json:"initiator"`
		Worker    string `json:"worker"`
		Nonce     string `json:"nonce"`
	}{
		Domain:    "nexum/session/v3-protocol-id",
		Initiator: initiator.ID(),
		Worker:    worker.ID(),
		Nonce:     nonce,
	})
}

func evalTermsStagePolicy(initiator, worker nex.Public, witnesses []nex.Public, nonce string, t *Terms) (sessioncore.TermsDefaultsOut, error) {
	req := sessioncore.TermsDefaultsReq{
		DefaultProtocolId: defaultProtocolIDV3(initiator, worker, nonce),
		HasTerms:          t != nil,
		WitnessCount:      int64(len(witnesses)),
	}
	if t != nil {
		req.ProtocolId = t.ProtocolID
		req.StageId = t.StageID
		req.StageName = t.StageName
		req.HasBlockOnCritical = t.BlockOnCritical != nil
		if t.BlockOnCritical != nil {
			req.BlockOnCritical = *t.BlockOnCritical
		}
		req.MaxAllowedMajor = int64(t.MaxAllowedMajor)
		req.MinAverageScore = t.MinAverageScore
		req.HasSuccessArtifacts = len(t.SuccessArtifacts) > 0
		req.HasFailureArtifacts = len(t.FailureArtifacts) > 0
		req.RequiredWitnessesM = int64(t.RequiredWitnessesM)
		req.RequiredFamilies = int64(t.RequiredFamilies)
		req.RequireStrictCrossFamily = t.RequireStrictCrossFamily
	}
	td, err := sessioncore.TryEvalTermsDefaults(req)
	if err != nil {
		return sessioncore.TermsDefaultsOut{}, nex.ErrProtocolV3Spec
	}
	return td, nil
}

// TwoParty builds a native V3 two-party ProtocolSpecV3 where initiator is the
// allowed decider and peer is the allowed worker, with no witness quorum.
func TwoParty(initiator, peer nex.Public, purpose, nonce string) (nex.ProtocolSpecV3, error) {
	return TwoPartyWithTerms(initiator, peer, purpose, nonce, nil)
}

// TwoPartyWithTerms builds a native V3 two-party ProtocolSpecV3 with explicit Terms.
func TwoPartyWithTerms(initiator, peer nex.Public, purpose, nonce string, terms *Terms) (nex.ProtocolSpecV3, error) {
	return MultiPartyWithTerms(initiator, peer, nil, purpose, nonce, terms)
}

// ThreeParty builds a native V3 three-party ProtocolSpecV3 adding an independent
// required witness (1-of-1 quorum) who cannot work or decide.
func ThreeParty(initiator, worker, witness nex.Public, purpose, nonce string) (nex.ProtocolSpecV3, error) {
	return ThreePartyWithTerms(initiator, worker, witness, purpose, nonce, nil)
}

// ThreePartyWithTerms builds a native V3 three-party ProtocolSpecV3 with explicit Terms.
func ThreePartyWithTerms(initiator, worker, witness nex.Public, purpose, nonce string, terms *Terms) (nex.ProtocolSpecV3, error) {
	return MultiPartyWithTerms(initiator, worker, []nex.Public{witness}, purpose, nonce, terms)
}

// MultiPartyWithTerms builds a native V3 2-to-10-party ProtocolSpecV3 with
// 0..8 distinct independent witnesses and explicit review policy / quorum bounds.
func MultiPartyWithTerms(initiator, worker nex.Public, witnesses []nex.Public, purpose, nonce string, terms *Terms) (nex.ProtocolSpecV3, error) {
	if len(witnesses) > 8 {
		return nex.ProtocolSpecV3{}, nex.ErrProtocolV3Spec
	}
	wEntries := make([]sessioncore.ParticipantEntry, len(witnesses))
	for i, w := range witnesses {
		wEntries[i] = sessioncore.ParticipantEntry{
			Id:    w.ID(),
			Valid: w.Validate() == nil,
		}
	}
	res, ferr := sessioncore.TryValidateMultipartySpecInputs(
		int64(len(witnesses)),
		nonce != "",
		sessioncore.ParticipantEntry{Id: initiator.ID(), Valid: initiator.Validate() == nil},
		sessioncore.ParticipantEntry{Id: worker.ID(), Valid: worker.Validate() == nil},
		wEntries,
	)
	if ferr != nil {
		return nex.ProtocolSpecV3{}, nex.ErrProtocolV3Spec
	}
	if !res.Ok {
		return nex.ProtocolSpecV3{}, mapSessionErr(res.Err, nex.ErrProtocolV3Spec)
	}
	participants := make([]nex.Public, 0, 2+len(witnesses))
	participants = append(participants, initiator, worker)
	allowedWitnesses := make([]string, 0, len(witnesses))
	for _, w := range witnesses {
		participants = append(participants, w)
		allowedWitnesses = append(allowedWitnesses, w.ID())
	}

	td, err := evalTermsStagePolicy(initiator, worker, witnesses, nonce, terms)
	if err != nil {
		return nex.ProtocolSpecV3{}, err
	}
	stage := nex.StageSpec{
		ID:              td.StageId,
		Name:            td.StageName,
		Kind:            nex.StageKindWork,
		Entry:           true,
		Terminal:        true,
		AllowedWorkers:  []string{worker.ID()},
		AllowedDeciders: []string{initiator.ID()},
	}
	if td.QuorumEnabled {
		stage.AllowedWitnesses = allowedWitnesses
		stage.Quorum = &nex.WitnessQuorum{
			RequiredM:                int(td.RequiredWitnessesM),
			TotalN:                   len(allowedWitnesses),
			RequiredFamilies:         int(td.RequiredFamilies),
			RequireStrictCrossFamily: td.RequireStrictCrossFamily,
		}
	}

	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   td.ProtocolId,
		Nonce:        nonce,
		Purpose:      purpose,
		Participants: participants,
		Stages:       []nex.StageSpec{stage},
		ReviewPolicy: nex.GradedReviewPolicy{
			BlockOnCritical: td.BlockOnCritical,
			MaxAllowedMajor: int(td.MaxAllowedMajor),
			MinAverageScore: td.MinAverageScore,
		},
	}
	if err := spec.Validate(); err != nil {
		return nex.ProtocolSpecV3{}, err
	}
	return spec, nil
}
