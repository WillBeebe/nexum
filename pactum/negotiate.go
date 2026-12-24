package pactum

import (
	"errors"
	"fmt"

	"github.com/WillBeebe/nexum/v3/pactum/internal/agreementcore"
	"github.com/WillBeebe/nexum/v3/pactum/internal/negotiatecore"
)

// ErrSameParty is returned when both input policies belong to the same party_id.
var ErrSameParty = errors.New("two-party negotiation requires distinct party_id values")

// ErrPartyMismatch is returned when an amendment's parties differ from its predecessor.
var ErrPartyMismatch = errors.New("amendment parties do not match predecessor agreement")

// Conflict describes a single field-specific reason why two valid policies have
// no mutually feasible intersection.
type Conflict struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Terms holds the deterministic, mutually feasible terms agreed between two parties.
// Every slice is sorted lexicographically and deduplicated for canonical hashing.
type Terms struct {
	Parties          []string     `json:"parties"`
	Tools            AgreedTools  `json:"tools"`
	DataRegions      []string     `json:"data_regions"`
	Budget           AgreedBudget `json:"budget"`
	CompletionWindow AgreedWindow `json:"completion_window"`
	Review           AgreedReview `json:"review"`
}

// AgreedTools represents the mutually allowed and combined required tools.
type AgreedTools struct {
	Allowed  []string `json:"allowed"`
	Required []string `json:"required"`
}

// AgreedBudget represents the mutually feasible integer minor-unit budget range.
type AgreedBudget struct {
	Currency string `json:"currency"`
	MinCents int64  `json:"min_cents"`
	MaxCents int64  `json:"max_cents"`
}

// AgreedWindow represents the mutually feasible UTC completion window and duration bounds.
type AgreedWindow struct {
	Earliest           string `json:"earliest"`
	Latest             string `json:"latest"`
	MinDurationSeconds int64  `json:"min_duration_seconds"`
	MaxDurationSeconds int64  `json:"max_duration_seconds"`
}

// AgreedReview represents the mutually feasible review requirements.
type AgreedReview struct {
	MinReviewers              int      `json:"min_reviewers"`
	MaxReviewers              int      `json:"max_reviewers"`
	RequireIndependentWitness bool     `json:"require_independent_witness"`
	RequireHumanApproval      bool     `json:"require_human_approval"`
	AllowedModes              []string `json:"allowed_modes"`
	RequiredModes             []string `json:"required_modes"`
}

// Proposal is an unsigned, canonically digested set of mutually feasible terms
// bound to a revision number and optional predecessor agreement digest.
type Proposal struct {
	Schema            string `json:"schema"`
	Revision          int    `json:"revision"`
	PredecessorDigest string `json:"predecessor_digest"`
	Terms             Terms  `json:"terms"`
	TermsDigest       string `json:"terms_digest"`
	ProposalDigest    string `json:"proposal_digest"`
}

// NegotiationResult captures either a feasible Proposal with digests or the
// complete sorted list of field-specific conflicts.
type NegotiationResult struct {
	Feasible  bool       `json:"feasible"`
	Proposal  *Proposal  `json:"proposal,omitempty"`
	Conflicts []Conflict `json:"conflicts,omitempty"`
}

// Negotiate computes deterministic, commutative mutually feasible terms for an
// initial (revision 1) two-party agreement.
func Negotiate(a, b Policy) (NegotiationResult, error) {
	return negotiateWithContext(a, b, 1, "")
}

// NegotiateAmendment validates predecessor structure and party continuity, then negotiates
// revision = predecessor.Revision + 1 bound to predecessor.AgreementDigest.
func NegotiateAmendment(predecessor Agreement, a, b Policy) (NegotiationResult, error) {
	if err := validatePredecessorStructure(predecessor); err != nil {
		return NegotiationResult{}, err
	}
	if err := validatePolicyPair(a, b); err != nil {
		return NegotiationResult{}, err
	}
	parties := sortedPair(a.PartyID, b.PartyID)
	linkOut, err := agreementcore.TryCheckPredecessorLink(
		int64(predecessor.Revision+1),
		predecessor.AgreementDigest,
		parties,
		agreementToPredecessorInput(&predecessor),
	)
	if err != nil {
		return NegotiationResult{}, fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if !linkOut.Ok {
		return NegotiationResult{}, wrapAgreementOutcome(linkOut)
	}
	return negotiateWithContext(a, b, predecessor.Revision+1, predecessor.AgreementDigest)
}

// NegotiateAmendmentVerified verifies the predecessor Agreement cryptographically
// against trustedKeys before negotiating the next revision.
func NegotiateAmendmentVerified(predecessor Agreement, trustedKeys map[string]string, a, b Policy) (NegotiationResult, error) {
	if err := VerifyAgreement(predecessor, trustedKeys, VerifyOptions{}); err != nil {
		return NegotiationResult{}, fmt.Errorf("unverified predecessor agreement: %w", err)
	}
	return NegotiateAmendment(predecessor, a, b)
}

func validatePolicyPair(a, b Policy) error {
	errA := a.Validate()
	errB := b.Validate()
	if errA != nil && errB != nil {
		if a.PartyID > b.PartyID {
			return fmt.Errorf("%w; %v", errB, errA)
		}
		return fmt.Errorf("%w; %v", errA, errB)
	}
	if errA != nil {
		return errA
	}
	if errB != nil {
		return errB
	}
	if a.PartyID == b.PartyID {
		return fmt.Errorf("%w: both policies declare party_id %q", ErrSameParty, a.PartyID)
	}
	return nil
}

func policyToNegotiateInput(p Policy) negotiatecore.NegotiatePolicyInput {
	return negotiatecore.NegotiatePolicyInput{
		PartyId:       p.PartyID,
		ToolsAllowed:  nonNilSlice(p.Tools.Allowed),
		ToolsRequired: nonNilSlice(p.Tools.Required),
		DataRegions:   nonNilSlice(p.DataRegions),
		Currency:      *p.Budget.Currency,
		MinCents:      *p.Budget.MinCents,
		MaxCents:      *p.Budget.MaxCents,
		Earliest:      *p.CompletionWindow.Earliest,
		Latest:        *p.CompletionWindow.Latest,
		MinDurSec:     *p.CompletionWindow.MinDurationSeconds,
		MaxDurSec:     *p.CompletionWindow.MaxDurationSeconds,
		MinRev:        int64(*p.Review.MinReviewers),
		MaxRev:        int64(*p.Review.MaxReviewers),
		ReqIndep:      *p.Review.RequireIndependentWitness,
		ReqHuman:      *p.Review.RequireHumanApproval,
		AllowedModes:  nonNilSlice(p.Review.AllowedModes),
		RequiredModes: nonNilSlice(p.Review.RequiredModes),
	}
}

func termsRecordToGo(r negotiatecore.TermsRecord) Terms {
	return Terms{
		Parties: nonNilSlice(r.Parties),
		Tools: AgreedTools{
			Allowed:  nonNilSlice(r.ToolsAllowed),
			Required: nonNilSlice(r.ToolsRequired),
		},
		DataRegions: nonNilSlice(r.DataRegions),
		Budget: AgreedBudget{
			Currency: r.Currency,
			MinCents: r.MinCents,
			MaxCents: r.MaxCents,
		},
		CompletionWindow: AgreedWindow{
			Earliest:           r.Earliest,
			Latest:             r.Latest,
			MinDurationSeconds: r.MinDurSec,
			MaxDurationSeconds: r.MaxDurSec,
		},
		Review: AgreedReview{
			MinReviewers:              int(r.MinRev),
			MaxReviewers:              int(r.MaxRev),
			RequireIndependentWitness: r.ReqIndep,
			RequireHumanApproval:      r.ReqHuman,
			AllowedModes:              nonNilSlice(r.AllowedModes),
			RequiredModes:             nonNilSlice(r.RequiredModes),
		},
	}
}

func termsToRecord(t Terms) negotiatecore.TermsRecord {
	return negotiatecore.TermsRecord{
		Parties:       nonNilSlice(t.Parties),
		ToolsAllowed:  nonNilSlice(t.Tools.Allowed),
		ToolsRequired: nonNilSlice(t.Tools.Required),
		DataRegions:   nonNilSlice(t.DataRegions),
		Currency:      t.Budget.Currency,
		MinCents:      t.Budget.MinCents,
		MaxCents:      t.Budget.MaxCents,
		Earliest:      t.CompletionWindow.Earliest,
		Latest:        t.CompletionWindow.Latest,
		MinDurSec:     t.CompletionWindow.MinDurationSeconds,
		MaxDurSec:     t.CompletionWindow.MaxDurationSeconds,
		MinRev:        int64(t.Review.MinReviewers),
		MaxRev:        int64(t.Review.MaxReviewers),
		ReqIndep:      t.Review.RequireIndependentWitness,
		ReqHuman:      t.Review.RequireHumanApproval,
		AllowedModes:  nonNilSlice(t.Review.AllowedModes),
		RequiredModes: nonNilSlice(t.Review.RequiredModes),
	}
}

func negotiateWithContext(a, b Policy, revision int, predecessorDigest string) (NegotiationResult, error) {
	if err := validatePolicyPair(a, b); err != nil {
		return NegotiationResult{}, err
	}
	if revision < 1 {
		return NegotiationResult{}, fmt.Errorf("invalid revision %d: must be >= 1", revision)
	}
	if revision == 1 && predecessorDigest != "" {
		return NegotiationResult{}, errors.New("revision 1 must have empty predecessor_digest")
	}
	if revision > 1 && !IsValidDigest(predecessorDigest) {
		return NegotiationResult{}, fmt.Errorf("revision %d requires a valid sha256 predecessor_digest", revision)
	}

	out, err := negotiatecore.TryNegotiatePolicies(policyToNegotiateInput(a), policyToNegotiateInput(b))
	if err != nil {
		return NegotiationResult{}, err
	}
	if out.ErrKind == "same_party" {
		return NegotiationResult{}, fmt.Errorf("%w: %s", ErrSameParty, out.ErrMsg)
	}
	if out.ErrKind != "" {
		return NegotiationResult{}, errors.New(out.ErrMsg)
	}
	if !out.Feasible || len(out.Conflicts) > 0 {
		conflicts := make([]Conflict, len(out.Conflicts))
		for i, c := range out.Conflicts {
			conflicts[i] = Conflict{
				Field:   c.Field,
				Code:    c.Code,
				Message: c.Message,
			}
		}
		return NegotiationResult{
			Feasible:  false,
			Conflicts: conflicts,
		}, nil
	}

	terms := termsRecordToGo(out.Terms)
	prop, err := buildProposal(revision, predecessorDigest, terms)
	if err != nil {
		return NegotiationResult{}, err
	}
	return NegotiationResult{
		Feasible: true,
		Proposal: &prop,
	}, nil
}

// ValidateTerms checks that an agreed Terms object satisfies all canonical structural
// and ordering invariants.
func ValidateTerms(t Terms) error {
	out, err := negotiatecore.TryValidateTermsRules(termsToRecord(t))
	if err != nil {
		return err
	}
	if !out.Ok {
		return errors.New(out.Message)
	}
	for i, p := range t.Parties {
		if err := validateIdentifier(p, fmt.Sprintf("terms.parties[%d]", i)); err != nil {
			return err
		}
	}
	return nil
}

type proposalDigestPayload struct {
	Schema            string   `json:"schema"`
	Revision          int      `json:"revision"`
	PredecessorDigest string   `json:"predecessor_digest"`
	Parties           []string `json:"parties"`
	TermsDigest       string   `json:"terms_digest"`
}

func computeTermsDigest(t Terms) (string, error) {
	return CanonicalDigest(t)
}

func computeProposalDigest(revision int, predecessorDigest string, parties []string, termsDigest string) (string, error) {
	return CanonicalDigest(proposalDigestPayload{
		Schema:            ProposalSchema,
		Revision:          revision,
		PredecessorDigest: predecessorDigest,
		Parties:           parties,
		TermsDigest:       termsDigest,
	})
}

func buildProposal(revision int, predecessorDigest string, terms Terms) (Proposal, error) {
	termsDigest, err := computeTermsDigest(terms)
	if err != nil {
		return Proposal{}, err
	}
	proposalDigest, err := computeProposalDigest(revision, predecessorDigest, terms.Parties, termsDigest)
	if err != nil {
		return Proposal{}, err
	}
	return Proposal{
		Schema:            ProposalSchema,
		Revision:          revision,
		PredecessorDigest: predecessorDigest,
		Terms:             terms,
		TermsDigest:       termsDigest,
		ProposalDigest:    proposalDigest,
	}, nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	out := make([]string, len(s))
	copy(out, s)
	return out
}

func sortedPair(a, b string) []string {
	if a <= b {
		return []string{a, b}
	}
	return []string{b, a}
}
