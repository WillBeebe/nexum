package session

import (
	"slices"

	"github.com/WillBeebe/nexum/v3/nex"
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

func applyTermsDefaults(initiator, worker nex.Public, nonce string, t *Terms) (Terms, bool) {
	blockCrit := true
	out := Terms{
		ProtocolID:       defaultProtocolIDV3(initiator, worker, nonce),
		StageID:          defaultStageID,
		StageName:        "Execute work",
		MaxAllowedMajor:  0,
		MinAverageScore:  0.50,
		SuccessArtifacts: []string{"answer"},
		FailureArtifacts: []string{"failure"},
	}
	if t == nil {
		return out, blockCrit
	}
	if t.ProtocolID != "" {
		out.ProtocolID = t.ProtocolID
	}
	if t.StageID != "" {
		out.StageID = t.StageID
	}
	if t.StageName != "" {
		out.StageName = t.StageName
	}
	out.TaskID = t.TaskID
	out.Generation = t.Generation
	out.SpecificationHash = t.SpecificationHash
	out.AcceptanceHash = t.AcceptanceHash
	out.FailurePolicyHash = t.FailurePolicyHash
	out.RequiredWitnessesM = t.RequiredWitnessesM
	out.RequiredFamilies = t.RequiredFamilies
	out.RequireStrictCrossFamily = t.RequireStrictCrossFamily
	if t.BlockOnCritical != nil {
		blockCrit = *t.BlockOnCritical
	}
	out.MaxAllowedMajor = t.MaxAllowedMajor
	if t.MinAverageScore != 0 {
		out.MinAverageScore = t.MinAverageScore
	}
	if len(t.SuccessArtifacts) > 0 {
		out.SuccessArtifacts = slices.Clone(t.SuccessArtifacts)
	}
	if len(t.FailureArtifacts) > 0 {
		out.FailureArtifacts = slices.Clone(t.FailureArtifacts)
	}
	return out, blockCrit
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
	if len(witnesses) > 8 || nonce == "" {
		return nex.ProtocolSpecV3{}, nex.ErrProtocolV3Spec
	}
	if initiator.Validate() != nil || worker.Validate() != nil || initiator.ID() == worker.ID() {
		return nex.ProtocolSpecV3{}, nex.ErrProtocolV3Spec
	}
	seen := map[string]bool{
		initiator.ID(): true,
		worker.ID():    true,
	}
	participants := make([]nex.Public, 0, 2+len(witnesses))
	participants = append(participants, initiator, worker)
	allowedWitnesses := make([]string, 0, len(witnesses))
	for _, w := range witnesses {
		if w.Validate() != nil || seen[w.ID()] {
			return nex.ProtocolSpecV3{}, nex.ErrProtocolV3Spec
		}
		seen[w.ID()] = true
		participants = append(participants, w)
		allowedWitnesses = append(allowedWitnesses, w.ID())
	}

	eff, blockCrit := applyTermsDefaults(initiator, worker, nonce, terms)
	stage := nex.StageSpec{
		ID:              eff.StageID,
		Name:            eff.StageName,
		Kind:            nex.StageKindWork,
		Entry:           true,
		Terminal:        true,
		AllowedWorkers:  []string{worker.ID()},
		AllowedDeciders: []string{initiator.ID()},
	}
	if len(allowedWitnesses) > 0 {
		reqM := eff.RequiredWitnessesM
		if reqM == 0 {
			reqM = len(allowedWitnesses)
		}
		reqFamilies := eff.RequiredFamilies
		if reqFamilies == 0 {
			reqFamilies = 1
		}
		stage.AllowedWitnesses = allowedWitnesses
		stage.Quorum = &nex.WitnessQuorum{
			RequiredM:                reqM,
			TotalN:                   len(allowedWitnesses),
			RequiredFamilies:         reqFamilies,
			RequireStrictCrossFamily: eff.RequireStrictCrossFamily,
		}
	}

	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   eff.ProtocolID,
		Nonce:        nonce,
		Purpose:      purpose,
		Participants: participants,
		Stages:       []nex.StageSpec{stage},
		ReviewPolicy: nex.GradedReviewPolicy{
			BlockOnCritical: blockCrit,
			MaxAllowedMajor: eff.MaxAllowedMajor,
			MinAverageScore: eff.MinAverageScore,
		},
	}
	if err := spec.Validate(); err != nil {
		return nex.ProtocolSpecV3{}, err
	}
	return spec, nil
}
