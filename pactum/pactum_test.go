package pactum

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func basePolicy(partyID string) Policy {
	return Policy{
		Schema:  PolicySchema,
		PartyID: partyID,
		Tools: &ToolPolicy{
			Allowed:  []string{"read-file", "go-test", "static-check"},
			Required: []string{"go-test"},
		},
		DataRegions: []string{"us-west", "eu-central"},
		Budget: &BudgetPolicy{
			Currency: strPtr("USD"),
			MinCents: int64Ptr(5000),
			MaxCents: int64Ptr(25000),
		},
		CompletionWindow: &CompletionWindowPolicy{
			Earliest:           strPtr("2026-12-14T09:00:00Z"),
			Latest:             strPtr("2026-12-18T18:00:00Z"),
			MinDurationSeconds: int64Ptr(3600),
			MaxDurationSeconds: int64Ptr(86400),
		},
		Review: &ReviewPolicy{
			MinReviewers:              intPtr(1),
			MaxReviewers:              intPtr(3),
			RequireIndependentWitness: boolPtr(true),
			RequireHumanApproval:      boolPtr(false),
			AllowedModes:              []string{"witness_attestation", "repro_check"},
			RequiredModes:             []string{"witness_attestation"},
		},
	}
}

func testKeypair(t *testing.T, partyID, label string) Keypair {
	t.Helper()
	kp, err := KeypairFromSeed(partyID, demoSeed(label))
	if err != nil {
		t.Fatalf("KeypairFromSeed(%s): %v", partyID, err)
	}
	return kp
}

func TestNegotiateFeasibleAndExactTerms(t *testing.T) {
	a := basePolicy("zulu-requester")
	a.Tools.Allowed = []string{"static-check", "read-file", "go-test", "go-test", "git-diff"}
	a.Tools.Required = []string{"go-test", "read-file"}
	a.DataRegions = []string{"us-west", "eu-central", "us-west"}
	// Non-UTC timezone offset: 2026-12-14T04:00:00-05:00 == 2026-12-14T09:00:00Z
	a.CompletionWindow.Earliest = strPtr("2026-12-14T04:00:00-05:00")
	a.CompletionWindow.Latest = strPtr("2026-12-15T09:00:00Z")
	a.CompletionWindow.MaxDurationSeconds = int64Ptr(200000)

	b := basePolicy("alpha-executor")
	b.Tools.Allowed = []string{"write-patch", "static-check", "go-test", "read-file"}
	b.Tools.Required = []string{"static-check"}
	b.DataRegions = []string{"ap-northeast", "us-west"}
	b.Budget.MinCents = int64Ptr(12000)
	b.Budget.MaxCents = int64Ptr(50000)
	b.CompletionWindow.Earliest = strPtr("2026-12-14T15:00:00+02:00") // 13:00:00Z
	b.CompletionWindow.Latest = strPtr("2026-12-15T01:00:00Z")        // 12h span = 43200s
	b.CompletionWindow.MinDurationSeconds = int64Ptr(7200)
	b.CompletionWindow.MaxDurationSeconds = int64Ptr(100000)
	b.Review.MinReviewers = intPtr(2)
	b.Review.MaxReviewers = intPtr(5)
	b.Review.RequireIndependentWitness = boolPtr(false)
	b.Review.RequireHumanApproval = boolPtr(true)
	b.Review.RequiredModes = []string{"repro_check"}

	res, err := Negotiate(a, b)
	if err != nil {
		t.Fatalf("Negotiate returned unexpected error: %v", err)
	}
	if !res.Feasible || res.Proposal == nil {
		t.Fatalf("expected feasible negotiation, got conflicts: %+v", res.Conflicts)
	}

	got := res.Proposal.Terms
	want := Terms{
		Parties: []string{"alpha-executor", "zulu-requester"},
		Tools: AgreedTools{
			Allowed:  []string{"go-test", "read-file", "static-check"},
			Required: []string{"go-test", "read-file", "static-check"},
		},
		DataRegions: []string{"us-west"},
		Budget: AgreedBudget{
			Currency: "USD",
			MinCents: 12000,
			MaxCents: 25000,
		},
		CompletionWindow: AgreedWindow{
			Earliest:           "2026-12-14T13:00:00Z",
			Latest:             "2026-12-15T01:00:00Z",
			MinDurationSeconds: 7200,
			MaxDurationSeconds: 43200, // clamped to overlapping 12h span
		},
		Review: AgreedReview{
			MinReviewers:              2,
			MaxReviewers:              3,
			RequireIndependentWitness: true,
			RequireHumanApproval:      true,
			AllowedModes:              []string{"repro_check", "witness_attestation"},
			RequiredModes:             []string{"repro_check", "witness_attestation"},
		},
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("terms mismatch:\n got: %+v\nwant: %+v", got, want)
	}
	if !IsValidDigest(res.Proposal.TermsDigest) || !IsValidDigest(res.Proposal.ProposalDigest) {
		t.Fatalf("expected valid sha256 digests, got terms=%q proposal=%q", res.Proposal.TermsDigest, res.Proposal.ProposalDigest)
	}
	if res.Proposal.Revision != 1 || res.Proposal.PredecessorDigest != "" {
		t.Fatalf("expected rev=1 empty predecessor, got rev=%d pred=%q", res.Proposal.Revision, res.Proposal.PredecessorDigest)
	}
}

func TestNegotiateBoundaryEqualities(t *testing.T) {
	a := basePolicy("party-a")
	a.Tools.Required = []string{}
	a.Budget.MinCents = int64Ptr(0)
	a.Budget.MaxCents = int64Ptr(0)
	a.CompletionWindow.Earliest = strPtr("2026-12-14T10:00:00Z")
	a.CompletionWindow.Latest = strPtr("2026-12-14T11:00:00Z")
	a.CompletionWindow.MinDurationSeconds = int64Ptr(3600)
	a.CompletionWindow.MaxDurationSeconds = int64Ptr(3600)
	a.Review.MinReviewers = intPtr(0)
	a.Review.MaxReviewers = intPtr(0)
	a.Review.RequireIndependentWitness = boolPtr(false)
	a.Review.RequireHumanApproval = boolPtr(false)
	a.Review.RequiredModes = []string{}

	b := basePolicy("party-b")
	b.Tools.Required = []string{}
	b.Budget.MinCents = int64Ptr(0)
	b.Budget.MaxCents = int64Ptr(1000)
	b.CompletionWindow.Earliest = strPtr("2026-12-14T09:00:00Z")
	b.CompletionWindow.Latest = strPtr("2026-12-14T11:00:00Z")
	b.CompletionWindow.MinDurationSeconds = int64Ptr(1800)
	b.CompletionWindow.MaxDurationSeconds = int64Ptr(7200)
	b.Review.MinReviewers = intPtr(0)
	b.Review.MaxReviewers = intPtr(2)
	b.Review.RequireIndependentWitness = boolPtr(false)
	b.Review.RequireHumanApproval = boolPtr(false)
	b.Review.RequiredModes = []string{}

	res, err := Negotiate(a, b)
	if err != nil {
		t.Fatalf("Negotiate boundary case failed: %v", err)
	}
	if !res.Feasible || res.Proposal == nil {
		t.Fatalf("expected feasible boundary case, got conflicts: %+v", res.Conflicts)
	}
	if res.Proposal.Terms.Budget.MinCents != 0 || res.Proposal.Terms.Budget.MaxCents != 0 {
		t.Fatalf("expected exact 0..0 budget, got %+v", res.Proposal.Terms.Budget)
	}
	if res.Proposal.Terms.Review.MinReviewers != 0 || res.Proposal.Terms.Review.MaxReviewers != 0 {
		t.Fatalf("expected exact 0..0 reviewers, got %+v", res.Proposal.Terms.Review)
	}
	// Ensure empty slices serialize as [] rather than null.
	raw, err := CanonicalJSON(res.Proposal.Terms)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if strings.Contains(string(raw), "null") {
		t.Fatalf("canonical terms JSON must not contain null: %s", string(raw))
	}
}

func TestNegotiateCommutativity(t *testing.T) {
	p1 := basePolicy("omega-agent")
	p2 := basePolicy("alpha-agent")
	p2.Tools.Allowed = []string{"go-test", "read-file", "lint"}
	p2.Tools.Required = []string{"read-file"}
	p2.Budget.MinCents = int64Ptr(8000)
	p2.Budget.MaxCents = int64Ptr(15000)

	pConflict := basePolicy("beta-conflict")
	pConflict.Tools.Allowed = []string{"shell"}
	pConflict.Tools.Required = []string{"shell"}
	pConflict.DataRegions = []string{"ap-south"}
	pConflict.Budget.Currency = strPtr("EUR")

	cases := []struct {
		name     string
		a, b     Policy
		feasible bool
	}{
		{name: "feasible_pair", a: p1, b: p2, feasible: true},
		{name: "conflict_pair", a: p1, b: pConflict, feasible: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ab, err := Negotiate(tc.a, tc.b)
			if err != nil {
				t.Fatalf("Negotiate(a,b): %v", err)
			}
			ba, err := Negotiate(tc.b, tc.a)
			if err != nil {
				t.Fatalf("Negotiate(b,a): %v", err)
			}
			if ab.Feasible != tc.feasible || ba.Feasible != tc.feasible {
				t.Fatalf("unexpected feasibility: ab=%v ba=%v want=%v", ab.Feasible, ba.Feasible, tc.feasible)
			}
			abJSON, _ := CanonicalJSON(ab)
			baJSON, _ := CanonicalJSON(ba)
			if !bytes.Equal(abJSON, baJSON) {
				t.Fatalf("Negotiate not commutative!\n(a,b): %s\n(b,a): %s", abJSON, baJSON)
			}
		})
	}

	// Verify BindApprovals is also commutative in approval ordering.
	res, err := Negotiate(p1, p2)
	if err != nil || !res.Feasible {
		t.Fatalf("Negotiate failed: %v", err)
	}
	k1 := testKeypair(t, p1.PartyID, "comm-k1")
	k2 := testKeypair(t, p2.PartyID, "comm-k2")
	keys := map[string]string{k1.PartyID: k1.PublicKey, k2.PartyID: k2.PublicKey}

	app1, err := ApproveProposal(*res.Proposal, k1, "2026-12-13T18:00:00Z")
	if err != nil {
		t.Fatalf("ApproveProposal 1: %v", err)
	}
	app2, err := ApproveProposal(*res.Proposal, k2, "2026-12-13T18:00:00Z")
	if err != nil {
		t.Fatalf("ApproveProposal 2: %v", err)
	}

	ag12, err := BindApprovals(*res.Proposal, []Approval{app1, app2}, keys, nil)
	if err != nil {
		t.Fatalf("BindApprovals 12: %v", err)
	}
	ag21, err := BindApprovals(*res.Proposal, []Approval{app2, app1}, keys, nil)
	if err != nil {
		t.Fatalf("BindApprovals 21: %v", err)
	}
	if ag12.AgreementDigest != ag21.AgreementDigest {
		t.Fatalf("BindApprovals not commutative in approval order: %s vs %s", ag12.AgreementDigest, ag21.AgreementDigest)
	}
}

func TestEmptyIntersectionsEveryDomain(t *testing.T) {
	tests := []struct {
		name          string
		mutateB       func(*Policy)
		expectedField string
		expectedCode  string
	}{
		{
			name: "tools_allowed_empty",
			mutateB: func(b *Policy) {
				b.Tools.Allowed = []string{"docker-build"}
				b.Tools.Required = []string{}
			},
			expectedField: "tools.allowed",
			expectedCode:  "empty_intersection",
		},
		{
			name: "tools_required_disallowed_by_peer",
			mutateB: func(b *Policy) {
				b.Tools.Allowed = []string{"read-file", "go-test", "deploy-prod"}
				b.Tools.Required = []string{"deploy-prod"}
			},
			expectedField: "tools.required",
			expectedCode:  "unsatisfied_requirement",
		},
		{
			name: "data_regions_empty",
			mutateB: func(b *Policy) {
				b.DataRegions = []string{"ap-south", "sa-east"}
			},
			expectedField: "data_regions",
			expectedCode:  "empty_intersection",
		},
		{
			name: "budget_currency_mismatch",
			mutateB: func(b *Policy) {
				b.Budget.Currency = strPtr("EUR")
			},
			expectedField: "budget.currency",
			expectedCode:  "currency_mismatch",
		},
		{
			name: "budget_disjoint_range",
			mutateB: func(b *Policy) {
				b.Budget.MinCents = int64Ptr(30000)
				b.Budget.MaxCents = int64Ptr(50000)
			},
			expectedField: "budget",
			expectedCode:  "empty_intersection",
		},
		{
			name: "window_disjoint_timestamps",
			mutateB: func(b *Policy) {
				b.CompletionWindow.Earliest = strPtr("2026-12-20T00:00:00Z")
				b.CompletionWindow.Latest = strPtr("2026-12-22T00:00:00Z")
			},
			expectedField: "completion_window",
			expectedCode:  "empty_intersection",
		},
		{
			name: "window_touching_endpoints_zero_span",
			mutateB: func(b *Policy) {
				b.CompletionWindow.Earliest = strPtr("2026-12-18T18:00:00Z")
				b.CompletionWindow.Latest = strPtr("2026-12-20T18:00:00Z")
			},
			expectedField: "completion_window",
			expectedCode:  "empty_intersection",
		},
		{
			name: "window_span_shorter_than_min_duration",
			mutateB: func(b *Policy) {
				b.CompletionWindow.Earliest = strPtr("2026-12-18T17:30:00Z") // 1800s overlap < 3600s min duration
				b.CompletionWindow.Latest = strPtr("2026-12-20T00:00:00Z")
			},
			expectedField: "completion_window",
			expectedCode:  "insufficient_window_span",
		},
		{
			name: "window_disjoint_durations",
			mutateB: func(b *Policy) {
				b.CompletionWindow.MinDurationSeconds = int64Ptr(90000)
				b.CompletionWindow.MaxDurationSeconds = int64Ptr(120000)
			},
			expectedField: "completion_window.duration",
			expectedCode:  "empty_intersection",
		},
		{
			name: "review_disjoint_counts",
			mutateB: func(b *Policy) {
				b.Review.MinReviewers = intPtr(4)
				b.Review.MaxReviewers = intPtr(5)
			},
			expectedField: "review.reviewers",
			expectedCode:  "empty_intersection",
		},
		{
			name: "review_boolean_gate_conflicts_with_zero_max_reviewers",
			mutateB: func(b *Policy) {
				b.Review.MinReviewers = intPtr(0)
				b.Review.MaxReviewers = intPtr(0)
				b.Review.RequireIndependentWitness = boolPtr(false)
				b.Review.RequireHumanApproval = boolPtr(false)
			},
			expectedField: "review.reviewers",
			expectedCode:  "empty_intersection",
		},
		{
			name: "review_allowed_modes_empty",
			mutateB: func(b *Policy) {
				b.Review.AllowedModes = []string{"manual_audit"}
				b.Review.RequiredModes = []string{}
			},
			expectedField: "review.allowed_modes",
			expectedCode:  "empty_intersection",
		},
		{
			name: "review_required_mode_disallowed_by_peer",
			mutateB: func(b *Policy) {
				b.Review.AllowedModes = []string{"witness_attestation", "formal_proof"}
				b.Review.RequiredModes = []string{"formal_proof"}
			},
			expectedField: "review.required_modes",
			expectedCode:  "unsatisfied_requirement",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := basePolicy("party-a")
			b := basePolicy("party-b")
			tc.mutateB(&b)

			res, err := Negotiate(a, b)
			if err != nil {
				t.Fatalf("Negotiate returned unexpected error: %v", err)
			}
			if res.Feasible || res.Proposal != nil {
				t.Fatalf("expected infeasible conflict, got feasible proposal: %+v", res.Proposal)
			}
			found := false
			for _, c := range res.Conflicts {
				if c.Field == tc.expectedField && c.Code == tc.expectedCode {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected conflict (%s, %s), got: %+v", tc.expectedField, tc.expectedCode, res.Conflicts)
			}
		})
	}
}

func TestMisleadingMissingValues(t *testing.T) {
	validJSON := func() map[string]any {
		return map[string]any{
			"schema":   PolicySchema,
			"party_id": "strict-party",
			"tools": map[string]any{
				"allowed":  []string{"go-test"},
				"required": []string{},
			},
			"data_regions": []string{"us-west"},
			"budget": map[string]any{
				"currency":  "USD",
				"min_cents": 1000,
				"max_cents": 5000,
			},
			"completion_window": map[string]any{
				"earliest":             "2026-12-14T09:00:00Z",
				"latest":               "2026-12-15T09:00:00Z",
				"min_duration_seconds": 3600,
				"max_duration_seconds": 7200,
			},
			"review": map[string]any{
				"min_reviewers":               1,
				"max_reviewers":               2,
				"require_independent_witness": true,
				"require_human_approval":      false,
				"allowed_modes":               []string{"witness_attestation"},
				"required_modes":              []string{},
			},
		}
	}

	missingCases := []struct {
		name      string
		mutate    func(map[string]any)
		wantField string
	}{
		{
			name:      "omitted_budget_min_cents",
			mutate:    func(m map[string]any) { delete(m["budget"].(map[string]any), "min_cents") },
			wantField: "budget.min_cents",
		},
		{
			name:      "null_budget_max_cents",
			mutate:    func(m map[string]any) { m["budget"].(map[string]any)["max_cents"] = nil },
			wantField: "budget.max_cents",
		},
		{
			name:      "omitted_tools_required",
			mutate:    func(m map[string]any) { delete(m["tools"].(map[string]any), "required") },
			wantField: "tools.required",
		},
		{
			name:      "null_tools_allowed",
			mutate:    func(m map[string]any) { m["tools"].(map[string]any)["allowed"] = nil },
			wantField: "tools.allowed",
		},
		{
			name:      "omitted_data_regions",
			mutate:    func(m map[string]any) { delete(m, "data_regions") },
			wantField: "data_regions",
		},
		{
			name:      "omitted_require_independent_witness",
			mutate:    func(m map[string]any) { delete(m["review"].(map[string]any), "require_independent_witness") },
			wantField: "review.require_independent_witness",
		},
		{
			name:      "omitted_require_human_approval",
			mutate:    func(m map[string]any) { delete(m["review"].(map[string]any), "require_human_approval") },
			wantField: "review.require_human_approval",
		},
		{
			name:      "omitted_min_reviewers",
			mutate:    func(m map[string]any) { delete(m["review"].(map[string]any), "min_reviewers") },
			wantField: "review.min_reviewers",
		},
		{
			name:      "omitted_completion_earliest",
			mutate:    func(m map[string]any) { delete(m["completion_window"].(map[string]any), "earliest") },
			wantField: "completion_window.earliest",
		},
		{
			name:      "omitted_min_duration_seconds",
			mutate:    func(m map[string]any) { delete(m["completion_window"].(map[string]any), "min_duration_seconds") },
			wantField: "completion_window.min_duration_seconds",
		},
		{
			name:      "whitespace_padded_region",
			mutate:    func(m map[string]any) { m["data_regions"] = []string{" us-west "} },
			wantField: "data_regions[0]",
		},
		{
			name: "self_contradictory_required_tool",
			mutate: func(m map[string]any) {
				m["tools"].(map[string]any)["required"] = []string{"not-allowed"}
			},
			wantField: "tools.required",
		},
		{
			name: "self_contradictory_zero_max_reviewers_with_witness",
			mutate: func(m map[string]any) {
				rev := m["review"].(map[string]any)
				rev["min_reviewers"] = 0
				rev["max_reviewers"] = 0
				rev["require_independent_witness"] = true
			},
			wantField: "review",
		},
	}

	for _, tc := range missingCases {
		t.Run(tc.name, func(t *testing.T) {
			doc := validJSON()
			tc.mutate(doc)
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			_, err = ParsePolicy(raw)
			var valErr *ValidationError
			if !errors.As(err, &valErr) {
				t.Fatalf("expected *ValidationError, got %v", err)
			}
			found := false
			for _, issue := range valErr.Issues {
				if issue.Field == tc.wantField {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected issue on field %q, got %+v", tc.wantField, valErr.Issues)
			}
		})
	}

	t.Run("unknown_typoed_field_rejected", func(t *testing.T) {
		doc := validJSON()
		doc["allow_regions"] = []string{"us-west"}
		raw, _ := json.Marshal(doc)
		if _, err := ParsePolicy(raw); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("expected unknown field error, got %v", err)
		}
	})

	t.Run("case_variant_duplicate_review_gate_rejected", func(t *testing.T) {
		raw := []byte(`{
			"schema": "pactum-policy/v1",
			"party_id": "case-dup",
			"tools": {"allowed": ["go-test"], "required": []},
			"data_regions": ["us-west"],
			"budget": {"currency": "USD", "min_cents": 1000, "max_cents": 5000},
			"completion_window": {
				"earliest": "2026-12-14T09:00:00Z",
				"latest": "2026-12-15T09:00:00Z",
				"min_duration_seconds": 3600,
				"max_duration_seconds": 7200
			},
			"review": {
				"min_reviewers": 1,
				"max_reviewers": 2,
				"require_independent_witness": true,
				"REQUIRE_INDEPENDENT_WITNESS": false,
				"require_human_approval": false,
				"allowed_modes": ["witness_attestation"],
				"required_modes": []
			}
		}`)
		if _, err := ParsePolicy(raw); err == nil || !strings.Contains(err.Error(), "case-variant") {
			t.Fatalf("expected duplicate/case-variant JSON key error, got %v", err)
		}
	})

	t.Run("non_exact_case_single_key_rejected_recursively", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{
				name: "nested_review_key_wrong_case",
				raw: `{
					"schema": "pactum-policy/v1",
					"party_id": "bad-case",
					"tools": {"allowed": ["go-test"], "required": []},
					"data_regions": ["us-west"],
					"budget": {"currency": "USD", "min_cents": 1000, "max_cents": 5000},
					"completion_window": {
						"earliest": "2026-12-14T09:00:00Z",
						"latest": "2026-12-15T09:00:00Z",
						"min_duration_seconds": 3600,
						"max_duration_seconds": 7200
					},
					"review": {
						"min_reviewers": 1,
						"max_reviewers": 2,
						"Require_Independent_Witness": true,
						"require_human_approval": false,
						"allowed_modes": ["witness_attestation"],
						"required_modes": []
					}
				}`,
			},
			{
				name: "nested_budget_key_wrong_case",
				raw: `{
					"schema": "pactum-policy/v1",
					"party_id": "bad-case",
					"tools": {"allowed": ["go-test"], "required": []},
					"data_regions": ["us-west"],
					"budget": {"currency": "USD", "Min_Cents": 1000, "max_cents": 5000},
					"completion_window": {
						"earliest": "2026-12-14T09:00:00Z",
						"latest": "2026-12-15T09:00:00Z",
						"min_duration_seconds": 3600,
						"max_duration_seconds": 7200
					},
					"review": {
						"min_reviewers": 1,
						"max_reviewers": 2,
						"require_independent_witness": true,
						"require_human_approval": false,
						"allowed_modes": ["witness_attestation"],
						"required_modes": []
					}
				}`,
			},
			{
				name: "top_level_key_wrong_case",
				raw: `{
					"SCHEMA": "pactum-policy/v1",
					"party_id": "bad-case",
					"tools": {"allowed": ["go-test"], "required": []},
					"data_regions": ["us-west"],
					"budget": {"currency": "USD", "min_cents": 1000, "max_cents": 5000},
					"completion_window": {
						"earliest": "2026-12-14T09:00:00Z",
						"latest": "2026-12-15T09:00:00Z",
						"min_duration_seconds": 3600,
						"max_duration_seconds": 7200
					},
					"review": {
						"min_reviewers": 1,
						"max_reviewers": 2,
						"require_independent_witness": true,
						"require_human_approval": false,
						"allowed_modes": ["witness_attestation"],
						"required_modes": []
					}
				}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := ParsePolicy([]byte(tc.raw)); err == nil || !strings.Contains(err.Error(), "unknown field") {
					t.Fatalf("expected unknown field error for non-exact casing, got %v", err)
				}
			})
		}
	})

	t.Run("invalid_utf8_rejected", func(t *testing.T) {
		raw := []byte{0xff, 0xfe, '{', '}'}
		if _, err := ParsePolicy(raw); err == nil || !strings.Contains(err.Error(), "invalid UTF-8") {
			t.Fatalf("expected invalid UTF-8 error, got %v", err)
		}
	})

	t.Run("duplicate_json_key_rejected", func(t *testing.T) {
		raw := []byte(`{
			"schema": "pactum-policy/v1",
			"party_id": "dup-key",
			"tools": {"allowed": ["go-test"], "required": []},
			"data_regions": ["us-west"],
			"budget": {"currency": "USD", "min_cents": 1000, "max_cents": 50000, "max_cents": 100},
			"completion_window": {
				"earliest": "2026-12-14T09:00:00Z",
				"latest": "2026-12-15T09:00:00Z",
				"min_duration_seconds": 3600,
				"max_duration_seconds": 7200
			},
			"review": {
				"min_reviewers": 1,
				"max_reviewers": 2,
				"require_independent_witness": true,
				"require_human_approval": false,
				"allowed_modes": ["witness_attestation"],
				"required_modes": []
			}
		}`)
		if _, err := ParsePolicy(raw); err == nil || !strings.Contains(err.Error(), "duplicate JSON key") {
			t.Fatalf("expected duplicate JSON key error, got %v", err)
		}
	})

	t.Run("trailing_json_garbage_rejected", func(t *testing.T) {
		raw, _ := json.Marshal(validJSON())
		raw = append(raw, []byte(` {"extra": true}`)...)
		if _, err := ParsePolicy(raw); err == nil {
			t.Fatal("expected error for trailing JSON object, got nil")
		}
	})

	t.Run("same_party_self_negotiation_rejected", func(t *testing.T) {
		a := basePolicy("dup-party")
		b := basePolicy("dup-party")
		if _, err := Negotiate(a, b); !errors.Is(err, ErrSameParty) {
			t.Fatalf("expected ErrSameParty, got %v", err)
		}
	})
}

func TestAmendmentChainAndStaleAmendmentAttacks(t *testing.T) {
	alice := basePolicy("alice")
	bob := basePolicy("bob")
	aliceKey := testKeypair(t, "alice", "chain-alice")
	bobKey := testKeypair(t, "bob", "chain-bob")
	malloryKey := testKeypair(t, "bob", "chain-mallory-impersonator")
	trustedKeys := map[string]string{
		"alice": aliceKey.PublicKey,
		"bob":   bobKey.PublicKey,
	}

	signAndBind := func(t *testing.T, prop Proposal, pred *Agreement) Agreement {
		t.Helper()
		appA, err := ApproveProposal(prop, aliceKey, "2026-12-13T18:00:00Z")
		if err != nil {
			t.Fatalf("approve alice: %v", err)
		}
		appB, err := ApproveProposal(prop, bobKey, "2026-12-13T18:01:00Z")
		if err != nil {
			t.Fatalf("approve bob: %v", err)
		}
		ag, err := BindApprovals(prop, []Approval{appA, appB}, trustedKeys, pred)
		if err != nil {
			t.Fatalf("bind approvals: %v", err)
		}
		return ag
	}

	// Revision 1
	res1, err := Negotiate(alice, bob)
	if err != nil || !res1.Feasible {
		t.Fatalf("Negotiate v1: %v", err)
	}
	v1 := signAndBind(t, *res1.Proposal, nil)

	// Revision 2 (tighter budget)
	bobV2 := basePolicy("bob")
	bobV2.Budget.MaxCents = int64Ptr(15000)
	res2, err := NegotiateAmendmentVerified(v1, trustedKeys, alice, bobV2)
	if err != nil || !res2.Feasible {
		t.Fatalf("Negotiate v2: %v", err)
	}
	v2 := signAndBind(t, *res2.Proposal, &v1)

	// Revision 3 (reverts back to v1 terms — terms_digest matches v1, but revision=3 & predecessor=v2!)
	res3, err := NegotiateAmendmentVerified(v2, trustedKeys, alice, bob)
	if err != nil || !res3.Feasible {
		t.Fatalf("Negotiate v3: %v", err)
	}
	v3 := signAndBind(t, *res3.Proposal, &v2)

	if v3.TermsDigest != v1.TermsDigest {
		t.Fatalf("expected v3 terms_digest to equal v1 terms_digest when reverting terms")
	}
	if v3.ProposalDigest == v1.ProposalDigest || v3.AgreementDigest == v1.AgreementDigest {
		t.Fatalf("reverted v3 must have distinct proposal and agreement digests from v1")
	}
	if err := VerifyChain([]Agreement{v1, v2, v3}, trustedKeys); err != nil {
		t.Fatalf("VerifyChain(v1, v2, v3) failed: %v", err)
	}

	t.Run("stale_amendment_against_current_active", func(t *testing.T) {
		// Build a competing rev-2 bound to v1, then try to apply it when v2 is already active.
		bobFork := basePolicy("bob")
		bobFork.Budget.MaxCents = int64Ptr(18000)
		forkRes, err := NegotiateAmendmentVerified(v1, trustedKeys, alice, bobFork)
		if err != nil || !forkRes.Feasible {
			t.Fatalf("Negotiate fork: %v", err)
		}
		staleV2 := signAndBind(t, *forkRes.Proposal, &v1)

		err = VerifyAmendmentAgainstCurrent(staleV2, v2, trustedKeys)
		if !errors.Is(err, ErrStaleAmendment) {
			t.Fatalf("expected ErrStaleAmendment, got %v", err)
		}
		// Binding a rev-2 proposal against v2 directly also fails as stale.
		appA, _ := ApproveProposal(*forkRes.Proposal, aliceKey, "")
		appB, _ := ApproveProposal(*forkRes.Proposal, bobKey, "")
		if _, err := BindApprovals(*forkRes.Proposal, []Approval{appA, appB}, trustedKeys, &v2); !errors.Is(err, ErrStaleAmendment) {
			t.Fatalf("expected ErrStaleAmendment on BindApprovals against newer predecessor, got %v", err)
		}
	})

	t.Run("replay_v1_approval_onto_v3_with_identical_terms_rejected", func(t *testing.T) {
		appAliceV1 := v1.Approvals[0]
		appBobV3, _ := ApproveProposal(*res3.Proposal, bobKey, "2026-12-13T18:01:00Z")
		_, err := BindApprovals(*res3.Proposal, []Approval{appAliceV1, appBobV3}, trustedKeys, &v2)
		if !errors.Is(err, ErrStaleAmendment) {
			t.Fatalf("expected ErrStaleAmendment when replaying v1 approval onto v3, got %v", err)
		}
	})

	t.Run("approval_for_different_terms_rejected", func(t *testing.T) {
		bobOther := basePolicy("bob")
		bobOther.Budget.MinCents = int64Ptr(9999)
		otherRes, err := Negotiate(alice, bobOther)
		if err != nil || !otherRes.Feasible {
			t.Fatalf("negotiate other: %v", err)
		}
		wrongTermsApp, err := ApproveProposal(*otherRes.Proposal, aliceKey, "")
		if err != nil {
			t.Fatalf("approve other: %v", err)
		}
		_, err = BindApprovals(*res1.Proposal, []Approval{wrongTermsApp, v1.Approvals[1]}, trustedKeys, nil)
		if !errors.Is(err, ErrInvalidApproval) {
			t.Fatalf("expected ErrInvalidApproval on terms_digest mismatch, got %v", err)
		}
	})

	t.Run("tampered_terms_and_recomputed_digests_rejected_by_signature", func(t *testing.T) {
		tampered := v1
		tampered.Terms.Budget.MaxCents += 100
		if err := VerifyAgreement(tampered, trustedKeys, VerifyOptions{}); !errors.Is(err, ErrInvalidAgreement) {
			t.Fatalf("expected ErrInvalidAgreement on raw tamper, got %v", err)
		}
		// Even if attacker recomputes all digests, signatures still fail!
		tampered.TermsDigest, _ = computeTermsDigest(tampered.Terms)
		tampered.ProposalDigest, _ = computeProposalDigest(tampered.Revision, tampered.PredecessorDigest, tampered.Terms.Parties, tampered.TermsDigest)
		tampered.AgreementDigest, _ = computeAgreementDigest(tampered)
		if err := VerifyAgreement(tampered, trustedKeys, VerifyOptions{}); !errors.Is(err, ErrInvalidApproval) {
			t.Fatalf("expected ErrInvalidApproval when approval terms_digest no longer matches, got %v", err)
		}
		// Even if attacker also rewrites the approval's TermsDigest/ProposalDigest without private key:
		tamperedApps := make([]Approval, len(tampered.Approvals))
		copy(tamperedApps, tampered.Approvals)
		tamperedApps[0].TermsDigest = tampered.TermsDigest
		tamperedApps[0].ProposalDigest = tampered.ProposalDigest
		tamperedApps[1].TermsDigest = tampered.TermsDigest
		tamperedApps[1].ProposalDigest = tampered.ProposalDigest
		tampered.Approvals = tamperedApps
		tampered.AgreementDigest, _ = computeAgreementDigest(tampered)
		if err := VerifyAgreement(tampered, trustedKeys, VerifyOptions{}); !errors.Is(err, ErrSignatureMismatch) {
			t.Fatalf("expected ErrSignatureMismatch after forging digest fields, got %v", err)
		}
	})

	t.Run("tampered_predecessor_breaks_chain", func(t *testing.T) {
		tamperedV1 := v1
		tamperedV1.Terms.Budget.MinCents += 1
		if err := VerifyChain([]Agreement{tamperedV1, v2}, trustedKeys); err == nil {
			t.Fatal("expected VerifyChain to fail on tampered predecessor")
		}
		// Skipping revision 2 in chain also fails as stale amendment.
		if err := VerifyChain([]Agreement{v1, v3}, trustedKeys); !errors.Is(err, ErrStaleAmendment) {
			t.Fatalf("expected ErrStaleAmendment when skipping v2 in chain, got %v", err)
		}
	})

	t.Run("untrusted_key_substitution_rejected", func(t *testing.T) {
		forgedBobApp, err := ApproveProposal(*res1.Proposal, malloryKey, "")
		if err != nil {
			t.Fatalf("approve mallory: %v", err)
		}
		_, err = BindApprovals(*res1.Proposal, []Approval{v1.Approvals[0], forgedBobApp}, trustedKeys, nil)
		if !errors.Is(err, ErrUntrustedKey) {
			t.Fatalf("expected ErrUntrustedKey for substituted public key, got %v", err)
		}
	})

	t.Run("duplicate_party_approval_rejected", func(t *testing.T) {
		_, err := BindApprovals(*res1.Proposal, []Approval{v1.Approvals[0], v1.Approvals[0]}, trustedKeys, nil)
		if !errors.Is(err, ErrInvalidApproval) {
			t.Fatalf("expected ErrInvalidApproval for duplicate party approvals, got %v", err)
		}
	})

	t.Run("party_swap_during_amendment_rejected", func(t *testing.T) {
		charlie := basePolicy("charlie")
		if _, err := NegotiateAmendment(v1, alice, charlie); !errors.Is(err, ErrPartyMismatch) {
			t.Fatalf("expected ErrPartyMismatch on party swap, got %v", err)
		}
	})
}

func TestRunDemoReport(t *testing.T) {
	report := RunDemo()
	if report.Schema != AgentReportSchema {
		t.Fatalf("expected schema %q, got %q", AgentReportSchema, report.Schema)
	}
	if report.Project != "pactum" {
		t.Fatalf("expected project pactum, got %q", report.Project)
	}
	if report.Status != StatusOK {
		t.Fatalf("expected status ok, got %q (summary=%q)", report.Status, report.Summary)
	}
	res, ok := report.Result.(DemoResult)
	if !ok {
		t.Fatalf("expected DemoResult payload, got %T", report.Result)
	}
	if res.AutomaticExecution {
		t.Fatal("automatic_execution must be false")
	}
	if !res.CommutativityVerified || !res.ChainVerified || !res.StaleAmendmentRejected || !res.MissingValueRejected {
		t.Fatalf("expected all demo invariants true: %+v", res)
	}
}

func TestSignedTermsMissingOrNullFieldRejected(t *testing.T) {
	alice := basePolicy("alice")
	bob := basePolicy("bob")
	aliceKey := testKeypair(t, "alice", "presence-alice")
	bobKey := testKeypair(t, "bob", "presence-bob")
	trustedKeys := map[string]string{
		"alice": aliceKey.PublicKey,
		"bob":   bobKey.PublicKey,
	}

	res, err := Negotiate(alice, bob)
	if err != nil || !res.Feasible {
		t.Fatalf("Negotiate: %v", err)
	}
	appA, err := ApproveProposal(*res.Proposal, aliceKey, "2026-12-13T18:00:00Z")
	if err != nil {
		t.Fatalf("ApproveProposal alice: %v", err)
	}
	appB, err := ApproveProposal(*res.Proposal, bobKey, "2026-12-13T18:01:00Z")
	if err != nil {
		t.Fatalf("ApproveProposal bob: %v", err)
	}
	ag, err := BindApprovals(*res.Proposal, []Approval{appA, appB}, trustedKeys, nil)
	if err != nil {
		t.Fatalf("BindApprovals: %v", err)
	}

	rawAg, err := json.Marshal(ag)
	if err != nil {
		t.Fatalf("marshal agreement: %v", err)
	}

	mutateAgreement := func(t *testing.T, fn func(map[string]any)) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(rawAg, &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		fn(doc)
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return out
	}

	t.Run("agreement_omitted_require_human_approval_false", func(t *testing.T) {
		mutated := mutateAgreement(t, func(doc map[string]any) {
			review := doc["terms"].(map[string]any)["review"].(map[string]any)
			delete(review, "require_human_approval")
		})
		if _, err := ParseAgreement(mutated); !errors.Is(err, ErrInvalidAgreement) {
			t.Fatalf("expected ErrInvalidAgreement when require_human_approval is omitted, got %v", err)
		}
	})

	t.Run("agreement_null_require_human_approval", func(t *testing.T) {
		mutated := mutateAgreement(t, func(doc map[string]any) {
			review := doc["terms"].(map[string]any)["review"].(map[string]any)
			review["require_human_approval"] = nil
		})
		if _, err := ParseAgreement(mutated); !errors.Is(err, ErrInvalidAgreement) {
			t.Fatalf("expected ErrInvalidAgreement when require_human_approval is null, got %v", err)
		}
	})

	t.Run("agreement_omitted_predecessor_digest", func(t *testing.T) {
		mutated := mutateAgreement(t, func(doc map[string]any) {
			delete(doc, "predecessor_digest")
		})
		if _, err := ParseAgreement(mutated); !errors.Is(err, ErrInvalidAgreement) {
			t.Fatalf("expected ErrInvalidAgreement when predecessor_digest is omitted, got %v", err)
		}
	})

	t.Run("proposal_omitted_require_human_approval", func(t *testing.T) {
		rawProp, _ := json.Marshal(res.Proposal)
		var doc map[string]any
		_ = json.Unmarshal(rawProp, &doc)
		delete(doc["terms"].(map[string]any)["review"].(map[string]any), "require_human_approval")
		mutated, _ := json.Marshal(doc)
		if _, err := ParseProposal(mutated); !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("expected ErrInvalidProposal when require_human_approval is omitted, got %v", err)
		}
	})

	t.Run("approval_null_approved_at_rejected", func(t *testing.T) {
		rawApp, _ := json.Marshal(appA)
		var doc map[string]any
		_ = json.Unmarshal(rawApp, &doc)
		doc["approved_at"] = nil
		mutated, _ := json.Marshal(doc)
		if _, err := ParseApproval(mutated); !errors.Is(err, ErrInvalidApproval) {
			t.Fatalf("expected ErrInvalidApproval when approved_at is null, got %v", err)
		}
	})
}

func TestSubSecondTimestampPrecisionPreserved(t *testing.T) {
	acme := basePolicy("acme-requester")
	novaWhole := basePolicy("nova-executor")
	novaWhole.CompletionWindow.Earliest = strPtr("2026-12-14T12:00:00Z")
	novaWhole.CompletionWindow.Latest = strPtr("2026-12-16T12:00:00Z")

	novaFrac := basePolicy("nova-executor")
	novaFrac.CompletionWindow.Earliest = strPtr("2026-12-14T12:00:00.900Z")
	novaFrac.CompletionWindow.Latest = strPtr("2026-12-16T12:00:00.250Z")

	resWhole, err := Negotiate(acme, novaWhole)
	if err != nil || !resWhole.Feasible {
		t.Fatalf("Negotiate whole: %v", err)
	}
	resFrac, err := Negotiate(acme, novaFrac)
	if err != nil || !resFrac.Feasible {
		t.Fatalf("Negotiate frac: %v", err)
	}
	resFracRev, err := Negotiate(novaFrac, acme)
	if err != nil || !resFracRev.Feasible {
		t.Fatalf("Negotiate frac reverse: %v", err)
	}

	if resFrac.Proposal.Terms.CompletionWindow.Earliest != "2026-12-14T12:00:00.9Z" {
		t.Fatalf("expected earliest 2026-12-14T12:00:00.9Z, got %q", resFrac.Proposal.Terms.CompletionWindow.Earliest)
	}
	if resFrac.Proposal.Terms.CompletionWindow.Latest != "2026-12-16T12:00:00.25Z" {
		t.Fatalf("expected latest 2026-12-16T12:00:00.25Z, got %q", resFrac.Proposal.Terms.CompletionWindow.Latest)
	}
	if resFrac.Proposal.ProposalDigest == resWhole.Proposal.ProposalDigest {
		t.Fatal("fractional timestamp must change proposal_digest and not round backward to whole seconds")
	}
	if resFrac.Proposal.ProposalDigest != resFracRev.Proposal.ProposalDigest {
		t.Fatal("fractional timestamp negotiation must remain commutative")
	}

	// Verify ApproveProposal preserves sub-second precision and binds cleanly.
	acmeKey := testKeypair(t, "acme-requester", "nano-acme")
	novaKey := testKeypair(t, "nova-executor", "nano-nova")
	keys := map[string]string{
		acmeKey.PartyID: acmeKey.PublicKey,
		novaKey.PartyID: novaKey.PublicKey,
	}
	appA, err := ApproveProposal(*resFrac.Proposal, acmeKey, "2026-12-14T12:00:00.900Z")
	if err != nil {
		t.Fatalf("ApproveProposal acme: %v", err)
	}
	if appA.ApprovedAt != "2026-12-14T12:00:00.9Z" {
		t.Fatalf("expected approved_at 2026-12-14T12:00:00.9Z, got %q", appA.ApprovedAt)
	}
	appB, err := ApproveProposal(*resFrac.Proposal, novaKey, "2026-12-14T12:00:01.123456789Z")
	if err != nil {
		t.Fatalf("ApproveProposal nova: %v", err)
	}
	if appB.ApprovedAt != "2026-12-14T12:00:01.123456789Z" {
		t.Fatalf("expected nanosecond approved_at preserved, got %q", appB.ApprovedAt)
	}
	ag, err := BindApprovals(*resFrac.Proposal, []Approval{appA, appB}, keys, nil)
	if err != nil {
		t.Fatalf("BindApprovals fractional: %v", err)
	}
	if err := VerifyAgreement(ag, keys, VerifyOptions{}); err != nil {
		t.Fatalf("VerifyAgreement fractional: %v", err)
	}

	// Verify sub-second window span shorter than min_duration_seconds is rejected.
	shortA := basePolicy("short-a")
	shortA.CompletionWindow.Earliest = strPtr("2026-12-14T12:00:00.900Z")
	shortA.CompletionWindow.Latest = strPtr("2026-12-14T14:00:00Z")
	shortB := basePolicy("short-b")
	shortB.CompletionWindow.Earliest = strPtr("2026-12-14T11:00:00Z")
	shortB.CompletionWindow.Latest = strPtr("2026-12-14T13:00:00.800Z") // 3599.9s overlap < 3600s min
	shortRes, err := Negotiate(shortA, shortB)
	if err != nil {
		t.Fatalf("Negotiate short sub-second overlap: %v", err)
	}
	if shortRes.Feasible {
		t.Fatalf("expected insufficient_window_span for 3599.9s overlap with 3600s min, got feasible: %+v", shortRes.Proposal)
	}
}
