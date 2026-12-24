package pactum

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/pactum/internal/jsoncore"
	"github.com/WillBeebe/nexum/v3/pactum/internal/policycore"
)

const (
	PolicySchema    = "pactum-policy/v1"
	ProposalSchema  = "pactum-proposal/v1"
	ApprovalSchema  = "pactum-approval/v1"
	AgreementSchema = "pactum-agreement/v1"
	KeypairSchema   = "pactum-keypair/v1"
	PublicKeySchema = "pactum-public-key/v1"
	KeyringSchema   = "pactum-keyring/v1"
)

// ErrValidation is returned (wrapped inside *ValidationError) when a policy fails validation.
var ErrValidation = errors.New("policy validation failed")

// ValidationIssue describes a single policy validation problem.
type ValidationIssue struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ValidationError collects all validation issues on a party's policy.
type ValidationError struct {
	PartyID string            `json:"party_id"`
	Issues  []ValidationIssue `json:"issues"`
}

func (e *ValidationError) Error() string {
	if len(e.Issues) == 0 {
		return fmt.Sprintf("policy validation failed for %q", e.PartyID)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "policy validation failed for %q:", e.PartyID)
	for _, iss := range e.Issues {
		fmt.Fprintf(&b, " [%s (%s): %s]", iss.Field, iss.Code, iss.Message)
	}
	return b.String()
}

func (e *ValidationError) Unwrap() error {
	return ErrValidation
}

// Policy represents one party's negotiation constraints.
// Pointer and slice fields preserve the distinction between omitted/null JSON values and explicit zero values.
type Policy struct {
	Schema           string                  `json:"schema"`
	PartyID          string                  `json:"party_id"`
	Tools            *ToolPolicy             `json:"tools"`
	DataRegions      []string                `json:"data_regions"`
	Budget           *BudgetPolicy           `json:"budget"`
	CompletionWindow *CompletionWindowPolicy `json:"completion_window"`
	Review           *ReviewPolicy           `json:"review"`
}

type ToolPolicy struct {
	Allowed  []string `json:"allowed"`
	Required []string `json:"required"`
}

type BudgetPolicy struct {
	Currency *string `json:"currency"`
	MinCents *int64  `json:"min_cents"`
	MaxCents *int64  `json:"max_cents"`
}

type CompletionWindowPolicy struct {
	Earliest           *string `json:"earliest"`
	Latest             *string `json:"latest"`
	MinDurationSeconds *int64  `json:"min_duration_seconds"`
	MaxDurationSeconds *int64  `json:"max_duration_seconds"`
}

type ReviewPolicy struct {
	MinReviewers              *int     `json:"min_reviewers"`
	MaxReviewers              *int     `json:"max_reviewers"`
	RequireIndependentWitness *bool    `json:"require_independent_witness"`
	RequireHumanApproval      *bool    `json:"require_human_approval"`
	AllowedModes              []string `json:"allowed_modes"`
	RequiredModes             []string `json:"required_modes"`
}

// ParsePolicy strictly parses and validates a policy JSON document.
func ParsePolicy(data []byte) (Policy, error) {
	var p Policy
	if err := decodeStrictJSONMode(data, "policy", false, &p); err != nil {
		return Policy{}, err
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// LoadPolicyFile reads, strictly parses, and validates a policy JSON file.
func LoadPolicyFile(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy %q: %w", path, err)
	}
	return ParsePolicy(data)
}

func policyToValidationInput(p Policy) policycore.PolicyValidationInput {
	inp := policycore.PolicyValidationInput{
		Schema:  p.Schema,
		PartyId: p.PartyID,
	}
	if p.Tools != nil {
		inp.HasTools = true
		if p.Tools.Allowed != nil {
			inp.HasToolsAllowed = true
			inp.ToolsAllowed = p.Tools.Allowed
		}
		if p.Tools.Required != nil {
			inp.HasToolsRequired = true
			inp.ToolsRequired = p.Tools.Required
		}
	}
	if p.DataRegions != nil {
		inp.HasDataRegions = true
		inp.DataRegions = p.DataRegions
	}
	if p.Budget != nil {
		inp.HasBudget = true
		if p.Budget.Currency != nil {
			inp.HasCurrency = true
			inp.Currency = *p.Budget.Currency
		}
		if p.Budget.MinCents != nil {
			inp.HasMinCents = true
			inp.MinCents = *p.Budget.MinCents
		}
		if p.Budget.MaxCents != nil {
			inp.HasMaxCents = true
			inp.MaxCents = *p.Budget.MaxCents
		}
	}
	if p.CompletionWindow != nil {
		inp.HasWindow = true
		if p.CompletionWindow.Earliest != nil {
			inp.HasEarliest = true
			inp.Earliest = *p.CompletionWindow.Earliest
		}
		if p.CompletionWindow.Latest != nil {
			inp.HasLatest = true
			inp.Latest = *p.CompletionWindow.Latest
		}
		if p.CompletionWindow.MinDurationSeconds != nil {
			inp.HasMinDur = true
			inp.MinDurSec = *p.CompletionWindow.MinDurationSeconds
		}
		if p.CompletionWindow.MaxDurationSeconds != nil {
			inp.HasMaxDur = true
			inp.MaxDurSec = *p.CompletionWindow.MaxDurationSeconds
		}
	}
	if p.Review != nil {
		inp.HasReview = true
		if p.Review.MinReviewers != nil {
			inp.HasMinRev = true
			inp.MinRev = int64(*p.Review.MinReviewers)
		}
		if p.Review.MaxReviewers != nil {
			inp.HasMaxRev = true
			inp.MaxRev = int64(*p.Review.MaxReviewers)
		}
		if p.Review.RequireIndependentWitness != nil {
			inp.HasReqIndep = true
			inp.ReqIndep = *p.Review.RequireIndependentWitness
		}
		if p.Review.RequireHumanApproval != nil {
			inp.HasReqHuman = true
			inp.ReqHuman = *p.Review.RequireHumanApproval
		}
		if p.Review.AllowedModes != nil {
			inp.HasAllowedModes = true
			inp.AllowedModes = p.Review.AllowedModes
		}
		if p.Review.RequiredModes != nil {
			inp.HasRequiredModes = true
			inp.RequiredModes = p.Review.RequiredModes
		}
	}
	return inp
}

// Validate enforces all required fields, types, identifiers, timestamps, and internal consistency invariants.
func (p Policy) Validate() error {
	out, err := policycore.TryValidatePolicyRules(policyToValidationInput(p))
	if err != nil {
		return &ValidationError{
			PartyID: p.PartyID,
			Issues: []ValidationIssue{{
				Field:   "policy",
				Code:    "invalid_input",
				Message: err.Error(),
			}},
		}
	}
	if out.Valid && len(out.Issues) == 0 {
		return nil
	}
	issues := make([]ValidationIssue, len(out.Issues))
	for i, iss := range out.Issues {
		issues[i] = ValidationIssue{
			Field:   iss.Field,
			Code:    iss.Code,
			Message: iss.Message,
		}
	}
	return &ValidationError{
		PartyID: p.PartyID,
		Issues:  issues,
	}
}

func validateIdentifier(val, field string) error {
	res, err := policycore.TryValidateIdentifier(val, field)
	if err != nil {
		return err
	}
	if !res.Ok {
		return errors.New(res.Message)
	}
	return nil
}

func parseStrictRFC3339(raw, field string) (policycore.TimestampOutcome, error) {
	out, err := policycore.TryParseStrictRfc3339Nano(raw)
	if err != nil {
		return policycore.TimestampOutcome{}, fmt.Errorf("%s: %w", field, err)
	}
	if !out.Ok {
		return policycore.TimestampOutcome{}, fmt.Errorf("%s: %s", field, out.ErrMsg)
	}
	return out, nil
}

func decodeStrictJSON(data []byte, schemaKind string, out any) error {
	return decodeStrictJSONMode(data, schemaKind, false, out)
}

func decodeStrictJSONRequired(data []byte, schemaKind string, out any) error {
	return decodeStrictJSONMode(data, schemaKind, true, out)
}

func decodeStrictJSONMode(data []byte, schemaKind string, requireAll bool, out any) error {
	if !utf8.Valid(data) {
		return errors.New("JSON contains invalid UTF-8")
	}
	res, err := jsoncore.TryValidateStrictSchemaJson(string(data), schemaKind, requireAll)
	if err != nil {
		return err
	}
	if !res.Ok {
		return errors.New(res.Message)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	return nil
}
