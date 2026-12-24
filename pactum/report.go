package pactum

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/WillBeebe/nexum/v3/pactum/internal/reportcore"
)

// AgentReportSchema is the Legatus envelope schema identifier.
const AgentReportSchema = "agent-report/v1"

// Allowed Legatus agent-report/v1 status values.
const (
	StatusOK        = "ok"
	StatusAttention = "attention"
	StatusError     = "error"
)

// AgentReport is the structured stdout envelope consumed by Legatus.
type AgentReport struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Result  any    `json:"result"`
}

// DemoAgreementSummary captures key verifiable fields of a demo agreement.
type DemoAgreementSummary struct {
	Revision          int      `json:"revision"`
	Parties           []string `json:"parties"`
	PredecessorDigest string   `json:"predecessor_digest"`
	TermsDigest       string   `json:"terms_digest"`
	ProposalDigest    string   `json:"proposal_digest"`
	AgreementDigest   string   `json:"agreement_digest"`
	Terms             Terms    `json:"terms"`
	Verified          bool     `json:"verified"`
}

// DemoResult is the structured payload emitted by `pactum demo`.
type DemoResult struct {
	AutomaticExecution       bool                 `json:"automatic_execution"`
	CommutativityVerified    bool                 `json:"commutativity_verified"`
	InitialAgreement         DemoAgreementSummary `json:"initial_agreement"`
	AmendedAgreement         DemoAgreementSummary `json:"amended_agreement"`
	ChainVerified            bool                 `json:"chain_verified"`
	ConflictFieldsDetected   []string             `json:"conflict_fields_detected"`
	StaleAmendmentRejected   bool                 `json:"stale_amendment_rejected"`
	MissingValueRejected     bool                 `json:"missing_value_rejected"`
	MissingValueFieldsCaught []string             `json:"missing_value_fields_caught"`
}

func demoSpecToPolicy(spec reportcore.DemoPolicySpec) Policy {
	return Policy{
		Schema:  spec.Schema,
		PartyID: spec.PartyId,
		Tools: &ToolPolicy{
			Allowed:  nonNilSlice(spec.ToolsAllowed),
			Required: nonNilSlice(spec.ToolsRequired),
		},
		DataRegions: nonNilSlice(spec.DataRegions),
		Budget: &BudgetPolicy{
			Currency: strPtr(spec.Currency),
			MinCents: int64Ptr(spec.MinCents),
			MaxCents: int64Ptr(spec.MaxCents),
		},
		CompletionWindow: &CompletionWindowPolicy{
			Earliest:           strPtr(spec.Earliest),
			Latest:             strPtr(spec.Latest),
			MinDurationSeconds: int64Ptr(spec.MinDurSec),
			MaxDurationSeconds: int64Ptr(spec.MaxDurSec),
		},
		Review: &ReviewPolicy{
			MinReviewers:              intPtr(int(spec.MinRev)),
			MaxReviewers:              intPtr(int(spec.MaxRev)),
			RequireIndependentWitness: boolPtr(spec.ReqIndep),
			RequireHumanApproval:      boolPtr(spec.ReqHuman),
			AllowedModes:              nonNilSlice(spec.AllowedModes),
			RequiredModes:             nonNilSlice(spec.RequiredModes),
		},
	}
}

func toDemoSummary(ag Agreement) DemoAgreementSummary {
	return DemoAgreementSummary{
		Revision:          ag.Revision,
		Parties:           nonNilSlice(ag.Terms.Parties),
		PredecessorDigest: ag.PredecessorDigest,
		TermsDigest:       ag.TermsDigest,
		ProposalDigest:    ag.ProposalDigest,
		AgreementDigest:   ag.AgreementDigest,
		Terms:             ag.Terms,
		Verified:          true,
	}
}

// RunDemo executes an offline, deterministic demonstration of two-party policy
// negotiation, commutativity, dual-party Ed25519 approval binding, chained
// amendment verification, conflict detection, stale-amendment rejection, and
// missing-value rejection. It never executes negotiated tools or touches disk.
func RunDemo() AgentReport {
	verdict, res, err := executeDemo()
	if err != nil {
		return AgentReport{
			Schema:  AgentReportSchema,
			Project: "pactum",
			Status:  StatusError,
			Summary: fmt.Sprintf("Demo failed: %v", err),
			Result: map[string]any{
				"automatic_execution": false,
				"error":               err.Error(),
			},
		}
	}
	return AgentReport{
		Schema:  verdict.Schema,
		Project: verdict.Project,
		Status:  verdict.Status,
		Summary: verdict.Summary,
		Result:  res,
	}
}

func executeDemo() (reportcore.DemoReportVerdict, DemoResult, error) {
	acmeSpec, err := reportcore.TryDemoAcmePolicy()
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, err
	}
	novaV1Spec, err := reportcore.TryDemoNovaInitialPolicy()
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, err
	}
	novaV2Spec, err := reportcore.TryDemoNovaAmendmentPolicy()
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, err
	}
	conflictSpec, err := reportcore.TryDemoConflictPolicy()
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, err
	}
	cfg, err := reportcore.TryDemoRunConfig_2()
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, err
	}

	acme := demoSpecToPolicy(acmeSpec)
	nova := demoSpecToPolicy(novaV1Spec)
	novaAmend := demoSpecToPolicy(novaV2Spec)
	conflictPolicy := demoSpecToPolicy(conflictSpec)

	acmeKey, err := KeypairFromSeed(acme.PartyID, demoSeed(cfg.AcmeSeedLabel))
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("acme keygen: %w", err)
	}
	novaKey, err := KeypairFromSeed(nova.PartyID, demoSeed(cfg.NovaSeedLabel))
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("nova keygen: %w", err)
	}
	trustedKeys := map[string]string{
		acmeKey.PartyID: acmeKey.PublicKey,
		novaKey.PartyID: novaKey.PublicKey,
	}

	// 1. Initial revision 1 negotiation and commutativity verification.
	ab, err := Negotiate(acme, nova)
	if err != nil || !ab.Feasible || ab.Proposal == nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("initial negotiation failed: %v", err)
	}
	ba, err := Negotiate(nova, acme)
	if err != nil || !ba.Feasible || ba.Proposal == nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("reverse negotiation failed: %v", err)
	}
	abJSON, _ := CanonicalJSON(ab)
	baJSON, _ := CanonicalJSON(ba)
	commOK := bytes.Equal(abJSON, baJSON)
	if !commOK {
		return reportcore.DemoReportVerdict{}, DemoResult{}, errors.New("commutativity check failed between Negotiate(A,B) and Negotiate(B,A)")
	}

	appAcmeV1, err := ApproveProposal(*ab.Proposal, acmeKey, cfg.V1AcmeAt)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("acme approve v1: %w", err)
	}
	appNovaV1, err := ApproveProposal(*ab.Proposal, novaKey, cfg.V1NovaAt)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("nova approve v1: %w", err)
	}
	v1, err := BindApprovals(*ab.Proposal, []Approval{appNovaV1, appAcmeV1}, trustedKeys, nil)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("bind v1: %w", err)
	}
	if err := VerifyAgreement(v1, trustedKeys, VerifyOptions{}); err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("verify v1: %w", err)
	}

	// 2. Revision 2 amendment bound to v1 and chain verification.
	resV2, err := NegotiateAmendmentVerified(v1, trustedKeys, acme, novaAmend)
	if err != nil || !resV2.Feasible || resV2.Proposal == nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("amendment v2 negotiation failed: %v", err)
	}
	appAcmeV2, err := ApproveProposal(*resV2.Proposal, acmeKey, cfg.V2AcmeAt)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("acme approve v2: %w", err)
	}
	appNovaV2, err := ApproveProposal(*resV2.Proposal, novaKey, cfg.V2NovaAt)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("nova approve v2: %w", err)
	}
	v2, err := BindApprovals(*resV2.Proposal, []Approval{appAcmeV2, appNovaV2}, trustedKeys, &v1)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("bind v2: %w", err)
	}
	if err := VerifyChain([]Agreement{v1, v2}, trustedKeys); err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("verify chain: %w", err)
	}

	// 3. Multi-field conflict detection.
	conflictRes, err := Negotiate(acme, conflictPolicy)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("conflict negotiation error: %w", err)
	}
	conflictFields := make([]string, 0, len(conflictRes.Conflicts))
	for _, c := range conflictRes.Conflicts {
		conflictFields = append(conflictFields, c.Field)
	}

	// 4. Stale amendment rejection (re-binding fork against active v2).
	forkProp, err := NegotiateAmendmentVerified(v1, trustedKeys, acme, nova)
	if err != nil || !forkProp.Feasible || forkProp.Proposal == nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("fork negotiation failed: %v", err)
	}
	forkAcme, err := ApproveProposal(*forkProp.Proposal, acmeKey, cfg.V2AcmeAt)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("fork approve acme: %w", err)
	}
	forkNova, err := ApproveProposal(*forkProp.Proposal, novaKey, cfg.V2NovaAt)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("fork approve nova: %w", err)
	}
	staleV2, err := BindApprovals(*forkProp.Proposal, []Approval{forkAcme, forkNova}, trustedKeys, &v1)
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, fmt.Errorf("bind stale fork: %w", err)
	}
	staleErr := VerifyAmendmentAgainstCurrent(staleV2, v2, trustedKeys)
	staleRejected := errors.Is(staleErr, ErrStaleAmendment)

	// 5. Missing-value rejection via ParsePolicy -> ValidationError.
	missingFields := make([]string, 0)
	_, missingErr := ParsePolicy([]byte(cfg.MissingPolicyJson))
	var valErr *ValidationError
	missingRejected := errors.As(missingErr, &valErr)
	if missingRejected {
		for _, iss := range valErr.Issues {
			missingFields = append(missingFields, iss.Field)
		}
	}

	verdict, err := reportcore.TryBuildDemoReportVerdict(reportcore.DemoReportInput{
		CommutativityVerified:  commOK,
		ChainVerified:          true,
		StaleAmendmentRejected: staleRejected,
		MissingValueRejected:   missingRejected,
		HasConflictResult:      true,
		ConflictFeasible:       conflictRes.Feasible,
		ConflictFields:         conflictFields,
		MissingFields:          missingFields,
		V1Verified:             true,
		V2Verified:             true,
		FailureDetail:          "",
	})
	if err != nil {
		return reportcore.DemoReportVerdict{}, DemoResult{}, err
	}
	if verdict.Status != StatusOK {
		return reportcore.DemoReportVerdict{}, DemoResult{}, errors.New(verdict.Summary)
	}

	return verdict, DemoResult{
		AutomaticExecution:       verdict.AutomaticExecution,
		CommutativityVerified:    commOK,
		InitialAgreement:         toDemoSummary(v1),
		AmendedAgreement:         toDemoSummary(v2),
		ChainVerified:            true,
		ConflictFieldsDetected:   nonNilSlice(verdict.SortedConflicts),
		StaleAmendmentRejected:   staleRejected,
		MissingValueRejected:     missingRejected,
		MissingValueFieldsCaught: nonNilSlice(verdict.SortedMissing),
	}, nil
}

func demoSeed(label string) [ed25519.SeedSize]byte {
	return sha256.Sum256([]byte(label))
}

func strPtr(s string) *string { return &s }
func int64Ptr(v int64) *int64 { return &v }
func intPtr(v int) *int       { return &v }
func boolPtr(v bool) *bool    { return &v }
