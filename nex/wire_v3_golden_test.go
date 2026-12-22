package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// wireV3DeterministicIdentity generates a reproducible synthetic Ed25519
// Identity from an ASCII label. Used solely for synthetic non-secret golden
// vector fixtures (never production keys).
func wireV3DeterministicIdentity(t *testing.T, label string) (Identity, Public) {
	t.Helper()
	seed := sha256.Sum256([]byte("nexum-v3-golden-signing:" + label))
	enc := sha256.Sum256([]byte("nexum-v3-golden-encryption:" + label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	id := Identity{
		Signing:    priv,
		Encryption: enc[:],
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("deterministic identity %q Public: %v", label, err)
	}
	return id, pub
}

type wireV3GoldenFixtures struct {
	specV3       ProtocolSpecV3
	claimV3      TaskClaimV3
	terminalV3   TaskTerminalBindingV3
	handoffV3    TaskHandoffV3
	protoBundle  ProtocolV3EvidenceBundle
	publicSpec   PublicAccordV3Spec
	publicBallot PublicAccordV3Ballot
	publicBundle PublicAccordV3Bundle
	promotion    AccordPromotionLineage
	exportBundle V3AccordExportBundle
	protoMarker  StoreProfileMarker
	accordMarker StoreProfileMarker
}

func buildWireV3GoldenFixtures(t *testing.T) wireV3GoldenFixtures {
	t.Helper()

	authID, authPub := wireV3DeterministicIdentity(t, "authority-1")
	workerID, workerPub := wireV3DeterministicIdentity(t, "worker-1")
	wit1ID, wit1Pub := wireV3DeterministicIdentity(t, "witness-1")
	wit2ID, wit2Pub := wireV3DeterministicIdentity(t, "witness-2")
	voter1ID, voter1Pub := wireV3DeterministicIdentity(t, "voter-1")
	voter2ID, voter2Pub := wireV3DeterministicIdentity(t, "voter-2")
	resolverID, resolverPub := wireV3DeterministicIdentity(t, "resolver-1")

	specV3 := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v3-golden-01",
		Purpose:      "Golden V3 single-stage verified workflow",
		Participants: []Public{authPub, workerPub, wit1Pub, wit2Pub},
		Stages: []StageSpec{
			{
				ID:               "build",
				Entry:            true,
				Terminal:         true,
				Kind:             StageKindWork,
				AllowedWorkers:   []string{workerPub.ID()},
				AllowedWitnesses: []string{wit1Pub.ID(), wit2Pub.ID()},
				Quorum:           &WitnessQuorum{RequiredM: 2, TotalN: 2, RequiredFamilies: 2},
			},
		},
		ReviewPolicy: GradedReviewPolicy{BlockOnCritical: true, MaxAllowedMajor: 0, MinAverageScore: 0.75},
	}
	specDigest, err := specV3.Digest()
	if err != nil {
		t.Fatalf("specV3.Digest: %v", err)
	}

	// Build a deterministic V3 transcript (no randomness).
	reportPayloadHash := Hash("golden-report-payload-v3")
	stageReport, err := SignStageReport(workerID, StageReport{
		ProtocolID:  specV3.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "build",
		WorkerID:    workerPub.ID(),
		ModelFamily: "gemini",
		Digest:      reportPayloadHash,
		Summary:     "golden build output",
		SubmittedAt: 1700000010,
	})
	if err != nil {
		t.Fatalf("SignStageReport: %v", err)
	}
	reportDigest := stageReport.Digest
	challenge, err := ComputeReviewChallengeDigest(specV3, "build", reportDigest)
	if err != nil {
		t.Fatalf("ComputeReviewChallengeDigest: %v", err)
	}
	rev1, err := SignGradedReview(wit1ID, GradedReview{
		ProtocolID:      specV3.ProtocolID,
		StageID:         "build",
		TargetDigest:    reportDigest,
		ReviewerID:      wit1Pub.ID(),
		ModelFamily:     "anthropic",
		Severity:        SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "golden witness 1 verified",
		ChallengeDigest: challenge,
	})
	if err != nil {
		t.Fatalf("SignGradedReview 1: %v", err)
	}
	rev2, err := SignGradedReview(wit2ID, GradedReview{
		ProtocolID:      specV3.ProtocolID,
		StageID:         "build",
		TargetDigest:    reportDigest,
		ReviewerID:      wit2Pub.ID(),
		ModelFamily:     "openai",
		Severity:        SeverityMinor,
		Approve:         true,
		Score:           0.90,
		Assessment:      "golden witness 2 verified",
		ChallengeDigest: challenge,
	})
	if err != nil {
		t.Fatalf("SignGradedReview 2: %v", err)
	}

	transcript := ProtocolV3Transcript{
		ProtocolID: specV3.ProtocolID,
		Stages: []StageExecution{
			{
				StageID: "build",
				Status:  QuorumAccepted,
				Report:  &stageReport,
				Reviews: []GradedReview{rev1, rev2},
			},
		},
	}
	transcriptDigest, err := ComputeProtocolV3TranscriptDigest(specV3, transcript)
	if err != nil {
		t.Fatalf("ComputeProtocolV3TranscriptDigest: %v", err)
	}

	goalID := Hash("golden-goal-v3-01")
	taskSpec := TaskSpec{
		GoalID:            goalID,
		Nonce:             "golden-nonce-task-01",
		Purpose:           "Build and verify V3 release artifact",
		Scope:             "release/v3",
		SpecificationHash: Hash("golden-spec-hash"),
		AcceptanceHash:    Hash("golden-accept-hash"),
		FailurePolicyHash: Hash("golden-fail-hash"),
		Authority:         authPub,
		Outputs:           []string{"release_tarball"},
		FailureOutputs:    []string{"failure_log"},
	}
	claimV3, err := SignTaskClaimV3(authID, TaskClaimV3{
		GoalID:             goalID,
		TaskID:             taskSpec.ID(),
		AuthorityID:        authPub.ID(),
		WorkerID:           workerPub.ID(),
		RequestID:          "req-golden-01",
		ProtocolID:         specV3.ProtocolID,
		SpecDigest:         specDigest,
		ExpectedGeneration: 0,
		Generation:         1,
		LeaseUntilHeight:   100,
	})
	if err != nil {
		t.Fatalf("SignTaskClaimV3: %v", err)
	}

	outArtifactDigest := Hash("golden-artifact-v3")
	manifest := &EvidenceManifest{
		MethodHash: Hash("golden-method-v3"),
		Outputs: []NamedArtifact{
			{Name: "release_tarball", Ref: ArtifactRef{Digest: outArtifactDigest, MediaType: "application/octet-stream", Size: 1024}},
		},
		Claims: []string{Hash("build-verified")},
	}
	terminalV3, err := SignTaskTerminalBindingV3(authID, TaskTerminalBindingV3{
		GoalID:               goalID,
		TaskID:               taskSpec.ID(),
		AuthorityID:          authPub.ID(),
		WorkerID:             workerPub.ID(),
		ProtocolID:           specV3.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     transcriptDigest,
		Generation:           1,
		FinalizedAtHeight:    42,
		SelectedStageID:      "build",
		SelectedReportDigest: reportDigest,
		WorkOutcome:          WorkCompleted,
		ResolutionOutcome:    "accept",
		Outcome:              TaskAccepted,
		ProtocolPhase:        "complete",
		Disposition:          DispositionContinue,
		Manifest:             manifest,
		Artifacts:            []TaskArtifact{{Slot: "release_tarball", Digest: outArtifactDigest}},
		ReasonHash:           Hash("golden-terminal-reason"),
	})
	if err != nil {
		t.Fatalf("SignTaskTerminalBindingV3: %v", err)
	}

	handoffV3, err := BuildTaskHandoffV3(taskSpec, claimV3, specV3, transcript, terminalV3, nil, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("BuildTaskHandoffV3: %v", err)
	}

	protoBundle, err := BuildProtocolV3EvidenceBundle(authPub, specV3, transcript, terminalV3, nil, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("BuildProtocolV3EvidenceBundle: %v", err)
	}

	// Build a deterministic native V3 public Accord bundle.
	optA := AccordOption{
		ID:       "opt-alpha",
		Title:    "Approve V3 release",
		Priority: 1,
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: DispositionContinue,
			ActionHash:  Hash("golden-action-alpha"),
		},
	}
	optB := AccordOption{
		ID:       "opt-beta",
		Title:    "Hold V3 release",
		Priority: 2,
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: DispositionHold,
			ActionHash:  Hash("golden-action-beta"),
		},
	}
	publicSpec := PublicAccordV3Spec{
		WireGeneration:             WireGenerationV3,
		WireSchema:                 WireSchemaV3,
		WireKind:                   WireKindAccordPublicV3,
		AccordID:                   "accord-public-golden-01",
		Nonce:                      "golden-nonce-01",
		Purpose:                    "Golden V3 public Accord governance test",
		Scope:                      "release/v3",
		PolicyHash:                 Hash("golden-public-policy-v3"),
		Privacy:                    BallotPrivacyPublic,
		Participants:               []Public{voter1Pub, voter2Pub, resolverPub},
		ResolveAuthorities:         []string{resolverPub.ID()},
		Voters:                     []TwoPhaseVoter{{Actor: voter1Pub.ID(), Weight: 2, DomainRoles: []string{"security"}}, {Actor: voter2Pub.ID(), Weight: 1, DomainRoles: []string{"sre"}}},
		GenesisOptions:             []AccordOption{optA, optB},
		MaxOptions:                 2,
		BallotMode:                 BallotSingleChoice,
		MinParticipationCount:      2,
		MinApprovalWeight:          2,
		Veto:                       VetoPolicy{Mode: VetoDisabled},
		TieBreak:                   TieBreakDeadlock,
		RequireIndependentResolver: true,
	}
	pubAcc, err := NewPublicAccordV3(publicSpec)
	if err != nil {
		t.Fatalf("NewPublicAccordV3: %v", err)
	}
	b1, err := SignPublicAccordV3Ballot(voter1ID, publicSpec, pubAcc.ProposalStateDigest(), 1, map[string]BallotPosition{
		"opt-alpha": BallotApprove,
		"opt-beta":  BallotAbstain,
	}, Hash("golden-rationale-1"), 1700000100)
	if err != nil {
		t.Fatalf("SignPublicAccordV3Ballot 1: %v", err)
	}
	if err := pubAcc.CastBallot(b1); err != nil {
		t.Fatalf("CastBallot 1: %v", err)
	}
	b2, err := SignPublicAccordV3Ballot(voter2ID, publicSpec, pubAcc.ProposalStateDigest(), 1, map[string]BallotPosition{
		"opt-alpha": BallotApprove,
		"opt-beta":  BallotDissent,
	}, Hash("golden-rationale-2"), 1700000101)
	if err != nil {
		t.Fatalf("SignPublicAccordV3Ballot 2: %v", err)
	}
	if err := pubAcc.CastBallot(b2); err != nil {
		t.Fatalf("CastBallot 2: %v", err)
	}
	outcome, err := pubAcc.Resolve(resolverID, Hash("golden-resolve-reason"), 1700000200)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	publicBundle := pubAcc.Bundle()
	specDigestPub, err := publicSpec.SpecDigest()
	if err != nil {
		t.Fatalf("publicSpec.SpecDigest: %v", err)
	}
	promotion := AccordPromotionLineage{
		WireGeneration:    WireGenerationV3,
		WireSchema:        WireSchemaV3,
		WireKind:          WireKindAccordPromotionV3,
		SourceAccordID:    publicSpec.AccordID,
		SourceSpecDigest:  specDigestPub,
		SourceHead:        outcome.Head,
		SourceOutcomeHash: outcome.OutcomeHash,
		SourcePolicyHash:  publicSpec.PolicyHash,
		FrozenOptionIDs:   []string{"opt-alpha", "opt-beta"},
	}

	return wireV3GoldenFixtures{
		specV3:       specV3,
		claimV3:      claimV3,
		terminalV3:   terminalV3,
		handoffV3:    handoffV3,
		protoBundle:  protoBundle,
		publicSpec:   publicSpec,
		publicBallot: b1,
		publicBundle: publicBundle,
		promotion:    promotion,
		exportBundle: NewV3PublicAccordExportBundle(publicBundle),
		protoMarker:  NewStoreProfileMarker(WireStoreKindProtocolV3),
		accordMarker: NewStoreProfileMarker(WireStoreKindAccordV3),
	}
}

// TestWireV3GoldenVectors verifies deterministic canonical JSON encoding,
// pinned byte-level SHA-256 golden digests, and lossless canonical round-trips
// across all native V3 wire kinds (zero secret keys, zero wall-clock inputs).
func TestWireV3GoldenVectors(t *testing.T) {
	t.Parallel()
	fx := buildWireV3GoldenFixtures(t)

	// Hardcoded immutable golden SHA-256 digests of canonical wire JSON bytes.
	// Any unintentional change to canonical field names, ordering, escaping,
	// or signing payload framing breaks these pins loudly.
	const (
		wantProtocolSpecV3Digest   = "dcc5363fcd3ff5d34fc7ce090e3b63f102dff71fec11d5dd9be22909e2c99928"
		wantTaskClaimV3Digest      = "48db24aaf561b78f4348931e52d3ce9da1b5b8ccedd0cd15a961d43912d157c5"
		wantTaskTerminalV3Digest   = "29e09ecf645268203dc7a916de559c86ccf08e47543b287cee6af42d1acdb1ad"
		wantTaskHandoffV3Digest    = "f74b2202d6b0e902225e95ef42393ae6b53b28faac2295676f7e21b702b8e809"
		wantProtocolBundleV3Digest = "6c9389ca0ba60c730d2ad784a1f9f1032a8014d880c746396a8b3bf41f5c88d8"
		wantPublicSpecV3Digest     = "03ecf30d379450666f541a6de0597762665610e61023aaeba64b81f5ef1730ee"
		wantPublicBallotV3Digest   = "9f61e42005d01a059fc310ee2de635f8a7f87a0164ab694d5e97ddebfeb1f2f3"
		wantPublicBundleV3Digest   = "719548df1878fdb8774e9c25ecb9b1a118eda335b3f7eb69b6be56f5f6b74fa1"
		wantPromotionV3Digest      = "ef0df580f7cb14d947e1c9ac0dc3090f3cb26f78edd842dfb40a4869bda0c2f4"
		wantExportBundleV3Digest   = "5ec4d1a1da50a1480d115d7f5870233c8ece607e8f86f69c2eaab73f3c64e119"
		wantProtoMarkerDigest      = "29704c850e8a9dd0bf9d9cae0797719860b28c287939b7c124d5a9d5dfb31862"
		wantAccordMarkerDigest     = "b27d32292ab6f8ed7efe0a17049682ed225385770f44405cbbbf029e0ca0be13"
	)

	type goldenCase struct {
		name       string
		wantDigest string
		encode     func() ([]byte, error)
		roundTrip  func([]byte) ([]byte, error)
	}
	cases := []goldenCase{
		{
			name:       "protocol_spec_v3",
			wantDigest: wantProtocolSpecV3Digest,
			encode:     func() ([]byte, error) { return EncodeProtocolSpecV3Canonical(fx.specV3) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeProtocolSpecV3Strict(raw)
				if err != nil {
					return nil, err
				}
				return EncodeProtocolSpecV3Canonical(d)
			},
		},
		{
			name:       "task_claim_v3",
			wantDigest: wantTaskClaimV3Digest,
			encode:     func() ([]byte, error) { return EncodeTaskClaimV3Canonical(fx.claimV3) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeTaskClaimV3Strict(raw)
				if err != nil {
					return nil, err
				}
				return EncodeTaskClaimV3Canonical(d)
			},
		},
		{
			name:       "task_terminal_binding_v3",
			wantDigest: wantTaskTerminalV3Digest,
			encode:     func() ([]byte, error) { return EncodeTaskTerminalBindingV3Canonical(fx.terminalV3) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeTaskTerminalBindingV3Strict(raw)
				if err != nil {
					return nil, err
				}
				return EncodeTaskTerminalBindingV3Canonical(d)
			},
		},
		{
			name:       "task_handoff_v3",
			wantDigest: wantTaskHandoffV3Digest,
			encode:     func() ([]byte, error) { return EncodeTaskHandoffV3Canonical(fx.handoffV3) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeTaskHandoffV3Strict(raw)
				if err != nil {
					return nil, err
				}
				return EncodeTaskHandoffV3Canonical(d)
			},
		},
		{
			name:       "protocol_v3_bundle",
			wantDigest: wantProtocolBundleV3Digest,
			encode:     func() ([]byte, error) { return EncodeProtocolV3EvidenceBundleCanonical(fx.protoBundle) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeProtocolV3EvidenceBundleStrict(raw)
				if err != nil {
					return nil, err
				}
				return EncodeProtocolV3EvidenceBundleCanonical(d)
			},
		},
		{
			name:       "accord_public_v3_spec",
			wantDigest: wantPublicSpecV3Digest,
			encode:     func() ([]byte, error) { return EncodePublicAccordV3SpecCanonical(fx.publicSpec) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodePublicAccordV3SpecStrict(raw)
				if err != nil {
					return nil, err
				}
				return EncodePublicAccordV3SpecCanonical(d)
			},
		},
		{
			name:       "public_ballot_v3",
			wantDigest: wantPublicBallotV3Digest,
			encode:     func() ([]byte, error) { return EncodePublicAccordV3BallotCanonical(fx.publicBallot) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodePublicAccordV3BallotStrict(raw)
				if err != nil {
					return nil, err
				}
				return EncodePublicAccordV3BallotCanonical(d)
			},
		},
		{
			name:       "accord_public_v3_bundle",
			wantDigest: wantPublicBundleV3Digest,
			encode:     func() ([]byte, error) { return EncodePublicAccordV3BundleCanonical(fx.publicBundle) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodePublicAccordV3BundleStrict(raw)
				if err != nil {
					return nil, err
				}
				return EncodePublicAccordV3BundleCanonical(d)
			},
		},
		{
			name:       "accord_promotion_v3",
			wantDigest: wantPromotionV3Digest,
			encode:     func() ([]byte, error) { return EncodeAccordPromotionLineageCanonical(fx.promotion) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeAccordPromotionLineageStrict(raw)
				if err != nil {
					return nil, err
				}
				return EncodeAccordPromotionLineageCanonical(d)
			},
		},
		{
			name:       "v3_accord_export_bundle_public",
			wantDigest: wantExportBundleV3Digest,
			encode:     func() ([]byte, error) { return EncodeV3AccordExportBundleCanonical(fx.exportBundle) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeV3AccordExportBundleStrict(raw)
				if err != nil {
					return nil, err
				}
				return EncodeV3AccordExportBundleCanonical(d)
			},
		},
		{
			name:       "store_profile_marker_protocol_v3",
			wantDigest: wantProtoMarkerDigest,
			encode:     func() ([]byte, error) { return EncodeStoreProfileMarkerCanonical(fx.protoMarker) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeStoreProfileMarkerStrict(raw, WireStoreKindProtocolV3)
				if err != nil {
					return nil, err
				}
				return EncodeStoreProfileMarkerCanonical(d)
			},
		},
		{
			name:       "store_profile_marker_accord_v3",
			wantDigest: wantAccordMarkerDigest,
			encode:     func() ([]byte, error) { return EncodeStoreProfileMarkerCanonical(fx.accordMarker) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeStoreProfileMarkerStrict(raw, WireStoreKindAccordV3)
				if err != nil {
					return nil, err
				}
				return EncodeStoreProfileMarkerCanonical(d)
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			raw, err := tc.encode()
			if err != nil {
				t.Fatalf("encode %s: %v", tc.name, err)
			}
			// Canonical JSON must be single-line compact (no trailing newline or indentation).
			if bytes.ContainsAny(raw, "\r\n") {
				t.Fatalf("%s canonical JSON must not contain newlines", tc.name)
			}
			// Round-trip must be byte-for-byte identical.
			rt, err := tc.roundTrip(raw)
			if err != nil {
				t.Fatalf("roundTrip %s: %v", tc.name, err)
			}
			if !bytes.Equal(raw, rt) {
				t.Fatalf("%s canonical round-trip byte mismatch:\norig: %s\nrt:   %s", tc.name, raw, rt)
			}
			gotDigest := CanonicalJSONDigest(raw)
			if gotDigest != tc.wantDigest {
				t.Fatalf("%s golden SHA-256 mismatch: got %s, want %s (len=%d)", tc.name, gotDigest, tc.wantDigest, len(raw))
			}
		})
	}
}

// TestWireV3StrictDecodeRefusals verifies every strict-decoding boundary rule
// defined in nexum/docs/wire-contract.md.
func TestWireV3StrictDecodeRefusals(t *testing.T) {
	t.Parallel()

	type sampleObj struct {
		WireGeneration int     `json:"wire_generation"`
		Label          string  `json:"label"`
		Count          int64   `json:"count"`
		UCount         uint64  `json:"ucount,omitempty"`
		Score          float64 `json:"score,omitempty"`
		Nested         *struct {
			Key string `json:"key"`
		} `json:"nested,omitempty"`
		RequiredNested struct {
			A int `json:"a"`
		} `json:"required_nested,omitempty"`
	}

	// 1. Duplicate keys (top-level, nested, and Unicode-escaped equivalent keys).
	t.Run("duplicate_keys", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{"top_level_dup", `{"wire_generation":3,"label":"a","label":"b","count":1}`},
			{"nested_dup", `{"wire_generation":3,"label":"a","count":1,"nested":{"key":"x","key":"y"}}`},
			{"unicode_escaped_dup", `{"wire_generation":3,"label":"a","\u006cabel":"b","count":1}`},
		}
		for _, tc := range cases {
			var out sampleObj
			err := DecodeStrictJSON([]byte(tc.raw), MaxWireSmallBytes, &out)
			if !errors.Is(err, ErrWireDuplicateKey) {
				t.Errorf("%s: got %v, want ErrWireDuplicateKey", tc.name, err)
			}
		}
	})

	// 2. Unknown fields & case-mismatched fields.
	t.Run("unknown_and_case_mismatched_fields", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{"unknown_top", `{"wire_generation":3,"label":"a","count":1,"rogue":true}`},
			{"unknown_nested", `{"wire_generation":3,"label":"a","count":1,"nested":{"key":"x","extra":1}}`},
			{"case_mismatch", `{"Wire_Generation":3,"label":"a","count":1}`},
			{"case_mismatch_nested", `{"wire_generation":3,"label":"a","count":1,"nested":{"Key":"x"}}`},
		}
		for _, tc := range cases {
			var out sampleObj
			err := DecodeStrictJSON([]byte(tc.raw), MaxWireSmallBytes, &out)
			if !errors.Is(err, ErrWireUnknownField) {
				t.Errorf("%s: got %v, want ErrWireUnknownField", tc.name, err)
			}
		}
	})

	// 3. Trailing bytes and concatenated JSON values.
	t.Run("trailing_data", func(t *testing.T) {
		cases := []string{
			`{"wire_generation":3,"label":"a","count":1}{"wire_generation":3}`,
			`{"wire_generation":3,"label":"a","count":1} trailing`,
			`{"wire_generation":3,"label":"a","count":1},`,
		}
		for i, raw := range cases {
			var out sampleObj
			err := DecodeStrictJSON([]byte(raw), MaxWireSmallBytes, &out)
			if !errors.Is(err, ErrWireTrailingData) {
				t.Errorf("case %d: got %v, want ErrWireTrailingData", i, err)
			}
		}
	})

	// 4. Precision around 2^53 (IEEE-754 exact integer boundary) & non-canonical numbers.
	t.Run("numeric_precision_2_53", func(t *testing.T) {
		// Boundary accepted: 2^53 - 1 and -(2^53 - 1).
		okInputs := []string{
			`{"wire_generation":3,"label":"max","count":9007199254740991,"ucount":9007199254740991}`,
			`{"wire_generation":3,"label":"min","count":-9007199254740991}`,
			`{"wire_generation":3,"label":"zero","count":0,"score":0.75}`,
		}
		for _, raw := range okInputs {
			var out sampleObj
			if err := DecodeStrictJSON([]byte(raw), MaxWireSmallBytes, &out); err != nil {
				t.Fatalf("expected valid boundary input %s to succeed, got %v", raw, err)
			}
		}

		// Boundary rejected: >= 2^53, <= -2^53, UnixNano (~1.8e18), -0, fractional/exp for int.
		badInputs := []struct {
			name string
			raw  string
		}{
			{"plus_2_53", `{"wire_generation":3,"label":"x","count":9007199254740992}`},
			{"plus_2_53_plus_1", `{"wire_generation":3,"label":"x","count":9007199254740993}`},
			{"minus_2_53", `{"wire_generation":3,"label":"x","count":-9007199254740992}`},
			{"uint_2_53", `{"wire_generation":3,"label":"x","count":1,"ucount":9007199254740992}`},
			{"unix_nano", `{"wire_generation":3,"label":"x","count":1800000000000000000}`},
			{"negative_zero", `{"wire_generation":3,"label":"x","count":-0}`},
			{"float_for_int", `{"wire_generation":3,"label":"x","count":1.0}`},
			{"exp_for_int", `{"wire_generation":3,"label":"x","count":1e2}`},
		}
		for _, tc := range badInputs {
			var out sampleObj
			err := DecodeStrictJSON([]byte(tc.raw), MaxWireSmallBytes, &out)
			if !errors.Is(err, ErrWireUnsafeNumber) {
				t.Errorf("%s: got %v, want ErrWireUnsafeNumber", tc.name, err)
			}
		}
	})

	// 5. Invalid UTF-8, BOM, NUL, raw control bytes, unpaired UTF-16 surrogates.
	t.Run("utf8_and_surrogates", func(t *testing.T) {
		// Valid UTF-16 surrogate pair (\uD83D\uDE80 = U+1F680) MUST be accepted.
		var good sampleObj
		if err := DecodeStrictJSON([]byte(`{"wire_generation":3,"label":"ok-\uD83D\uDE80","count":1}`), MaxWireSmallBytes, &good); err != nil {
			t.Fatalf("valid surrogate pair rejected: %v", err)
		}
		if good.Label != "ok-\U0001F680" {
			t.Fatalf("decoded surrogate label = %q, want rocket emoji", good.Label)
		}

		bad := []struct {
			name string
			raw  []byte
		}{
			{"invalid_utf8_byte", []byte("{\"wire_generation\":3,\"label\":\"\xff\",\"count\":1}")},
			{"utf8_bom", append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"wire_generation":3,"label":"a","count":1}`)...)},
			{"raw_control_char", []byte("{\"wire_generation\":3,\"label\":\"a\x01b\",\"count\":1}")},
			{"escaped_nul", []byte(`{"wire_generation":3,"label":"a\u0000b","count":1}`)},
			{"unpaired_high_surrogate", []byte(`{"wire_generation":3,"label":"\uD800","count":1}`)},
			{"unpaired_low_surrogate", []byte(`{"wire_generation":3,"label":"\uDC00","count":1}`)},
			{"high_then_non_low", []byte(`{"wire_generation":3,"label":"\uD800\u0041","count":1}`)},
		}
		for _, tc := range bad {
			var out sampleObj
			err := DecodeStrictJSON(tc.raw, MaxWireSmallBytes, &out)
			if !errors.Is(err, ErrWireInvalidUTF8) {
				t.Errorf("%s: got %v, want ErrWireInvalidUTF8", tc.name, err)
			}
		}
	})

	// 6. Oversized payload (exact limit vs limit+1).
	t.Run("payload_size_limit", func(t *testing.T) {
		base := []byte(`{"wire_generation":3,"label":"ok","count":1}`)
		var out sampleObj
		if err := DecodeStrictJSON(base, len(base), &out); err != nil {
			t.Fatalf("exact maxBytes failed: %v", err)
		}
		if err := DecodeStrictJSON(base, len(base)-1, &out); !errors.Is(err, ErrWirePayloadTooLarge) {
			t.Fatalf("maxBytes+1 got %v, want ErrWirePayloadTooLarge", err)
		}
	})

	// 7. Excessive nesting depth.
	t.Run("nesting_depth", func(t *testing.T) {
		var sb strings.Builder
		for i := 0; i < MaxWireNestingDepth+2; i++ {
			sb.WriteString(`{"a":`)
		}
		sb.WriteString("1")
		for i := 0; i < MaxWireNestingDepth+2; i++ {
			sb.WriteString("}")
		}
		var out map[string]any
		err := DecodeStrictJSON([]byte(sb.String()), MaxWireSpecBytes, &out)
		if !errors.Is(err, ErrWireDepthExceeded) {
			t.Fatalf("deep nesting got %v, want ErrWireDepthExceeded", err)
		}
	})

	// 8. Empty input, null root, null for non-pointer struct.
	t.Run("null_and_empty", func(t *testing.T) {
		var out sampleObj
		if err := DecodeStrictJSON(nil, MaxWireSmallBytes, &out); !errors.Is(err, ErrWireDecode) {
			t.Errorf("empty input got %v, want ErrWireDecode", err)
		}
		if err := DecodeStrictJSON([]byte("null"), MaxWireSmallBytes, &out); !errors.Is(err, ErrWireNullValue) {
			t.Errorf("null root got %v, want ErrWireNullValue", err)
		}
		if err := DecodeStrictJSON([]byte(`{"wire_generation":3,"label":"a","count":1,"required_nested":null}`), MaxWireSmallBytes, &out); !errors.Is(err, ErrWireNullValue) {
			t.Errorf("null non-pointer struct got %v, want ErrWireNullValue", err)
		}
	})

	// 9. Explicit generation, schema, kind, and V3AccordExportBundle single-body enforcement.
	t.Run("generation_schema_kind_binding", func(t *testing.T) {
		marker := NewStoreProfileMarker(WireStoreKindAccordV3)
		rawMarker, err := EncodeStoreProfileMarkerCanonical(marker)
		if err != nil {
			t.Fatalf("EncodeStoreProfileMarkerCanonical: %v", err)
		}
		// Generation 2, 4, 5 rejected.
		for _, badGen := range []int{0, 2, 4, 5} {
			mut := strings.Replace(string(rawMarker), `"wire_generation":3`, fmt.Sprintf(`"wire_generation":%d`, badGen), 1)
			if _, err := DecodeStoreProfileMarkerStrict([]byte(mut), WireStoreKindAccordV3); !errors.Is(err, ErrWireUnsupportedGeneration) {
				t.Errorf("gen=%d got %v, want ErrWireUnsupportedGeneration", badGen, err)
			}
		}
		// Wrong schema rejected.
		badSchema := strings.Replace(string(rawMarker), `"nexum.wire/v3"`, `"nexum.wire/v2"`, 1)
		if _, err := DecodeStoreProfileMarkerStrict([]byte(badSchema), WireStoreKindAccordV3); !errors.Is(err, ErrWireUnsupportedSchema) {
			t.Errorf("wrong schema got %v, want ErrWireUnsupportedSchema", err)
		}
		// Kind mismatch rejected (passing marker to TaskClaimV3 decoder).
		if _, err := DecodeTaskClaimV3Strict(rawMarker); !errors.Is(err, ErrWireUnknownField) && !errors.Is(err, ErrWireKindMismatch) {
			t.Errorf("kind cross-decode got %v, want ErrWireUnknownField or ErrWireKindMismatch", err)
		}

		// V3AccordExportBundle: zero bodies, mismatched kind/body, and two bodies all fail closed.
		zeroBody := `{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3"}`
		if _, err := DecodeV3AccordExportBundleStrict([]byte(zeroBody)); !errors.Is(err, ErrWireKindMismatch) {
			t.Errorf("zero-body export bundle got %v, want ErrWireKindMismatch", err)
		}

		fx := buildWireV3GoldenFixtures(t)
		// Mismatched wire_kind (claims two_phase_sealed while carrying public body).
		mismatched := V3AccordExportBundle{
			WireGeneration: WireGenerationV3,
			WireSchema:     WireSchemaV3,
			WireKind:       WireKindAccordTwoPhaseSealedV3,
			Public:         &fx.publicBundle,
		}
		rawMismatch, err := json.Marshal(mismatched)
		if err != nil {
			t.Fatalf("json.Marshal mismatched: %v", err)
		}
		if _, err := DecodeV3AccordExportBundleStrict(rawMismatch); !errors.Is(err, ErrWireKindMismatch) {
			t.Errorf("mismatched export bundle kind got %v, want ErrWireKindMismatch", err)
		}
		// Two bodies populated simultaneously.
		twoBodies := V3AccordExportBundle{
			WireGeneration: WireGenerationV3,
			WireSchema:     WireSchemaV3,
			WireKind:       WireKindAccordPublicV3,
			Public:         &fx.publicBundle,
			TwoPhaseSealed: &TwoPhaseSealedAccordBundle{},
		}
		rawTwo, err := json.Marshal(twoBodies)
		if err != nil {
			t.Fatalf("json.Marshal twoBodies: %v", err)
		}
		if _, err := DecodeV3AccordExportBundleStrict(rawTwo); !errors.Is(err, ErrWireKindMismatch) {
			t.Errorf("two-body export bundle got %v, want ErrWireKindMismatch", err)
		}
	})

	// 10. Byte-preserving strict partial decryption ingress check (catches UnixNano > 2^53).
	t.Run("threshold_partial_strict_ingress", func(t *testing.T) {
		validPartial := TwoPhaseThresholdPartialDecryption{
			AccordID:               "accord-thresh-01",
			SpecDigest:             Hash("spec"),
			FreezeCommitmentDigest: Hash("freeze"),
			AggregateDigest:        Hash("agg"),
			AuthorityIndex:         1,
			AuthorityActor:         Hash("auth-1"),
			CreatedAt:              1700000500, // safe Unix seconds <= 2^53-1
			Signature:              bytes.Repeat([]byte{0x42}, ed25519.SignatureSize),
		}
		raw, err := EncodeCanonicalJSON(validPartial, MaxWirePartialBytes)
		if err != nil {
			t.Fatalf("EncodeCanonicalJSON partial: %v", err)
		}
		decoded, err := DecodeTwoPhaseThresholdPartialStrict(raw)
		if err != nil {
			t.Fatalf("DecodeTwoPhaseThresholdPartialStrict valid: %v", err)
		}
		if decoded.CreatedAt != 1700000500 {
			t.Fatalf("CreatedAt = %d, want 1700000500", decoded.CreatedAt)
		}

		// Nanosecond timestamp (UnixNano ~ 1.8e18 > 2^53-1) MUST fail closed.
		rawNano := strings.Replace(string(raw), `1700000500`, `1800000000000000000`, 1)
		if _, err := DecodeTwoPhaseThresholdPartialStrict([]byte(rawNano)); !errors.Is(err, ErrWireUnsafeNumber) {
			t.Errorf("UnixNano partial got %v, want ErrWireUnsafeNumber", err)
		}
		// Duplicate key in raw ingress JSON MUST fail closed.
		rawDup := strings.Replace(string(raw), `"authority_index":1`, `"authority_index":1,"authority_index":2`, 1)
		if _, err := DecodeTwoPhaseThresholdPartialStrict([]byte(rawDup)); !errors.Is(err, ErrWireDuplicateKey) {
			t.Errorf("duplicate key partial got %v, want ErrWireDuplicateKey", err)
		}
		// Unknown field in raw ingress JSON MUST fail closed.
		rawUnk := strings.Replace(string(raw), `"authority_index":1`, `"authority_index":1,"shadow_key":"bad"`, 1)
		if _, err := DecodeTwoPhaseThresholdPartialStrict([]byte(rawUnk)); !errors.Is(err, ErrWireUnknownField) {
			t.Errorf("unknown field partial got %v, want ErrWireUnknownField", err)
		}
	})

	// 11. EncodeCanonicalJSON rejects unsafe ints (> 2^53-1) on encode too.
	t.Run("encode_rejects_unsafe_int", func(t *testing.T) {
		bad := sampleObj{WireGeneration: 3, Label: "too-big", Count: MaxSafeJSONInt + 1}
		if _, err := EncodeCanonicalJSON(bad, MaxWireSmallBytes); !errors.Is(err, ErrWireUnsafeNumber) {
			t.Fatalf("EncodeCanonicalJSON unsafe int got %v, want ErrWireUnsafeNumber", err)
		}
	})

	// Unused import guard for hex (kept deterministic check on digest format).
	if _, err := hex.DecodeString(CanonicalJSONDigest([]byte(`{}`))); err != nil {
		t.Fatalf("CanonicalJSONDigest non-hex: %v", err)
	}
}

// TestWireV3StageReportWorkOutcomeGoldenVector pins canonical SHA-256 golden
// digests for StageReport, ProtocolV3Transcript, ProtocolV3EvidenceBundle, and
// TaskHandoffV3 when StageReport.WorkOutcome is explicitly set (opt-in field
// under nexum.wire/v3). Existing omitted-work_outcome golden pins in
// TestWireV3GoldenVectors remain untouched.
func TestWireV3StageReportWorkOutcomeGoldenVector(t *testing.T) {
	t.Parallel()

	authID, authPub := wireV3DeterministicIdentity(t, "authority-1")
	workerID, workerPub := wireV3DeterministicIdentity(t, "worker-1")
	wit1ID, wit1Pub := wireV3DeterministicIdentity(t, "witness-1")
	wit2ID, wit2Pub := wireV3DeterministicIdentity(t, "witness-2")

	specV3 := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v3-golden-01",
		Purpose:      "Golden V3 single-stage verified workflow",
		Participants: []Public{authPub, workerPub, wit1Pub, wit2Pub},
		Stages: []StageSpec{
			{
				ID:               "build",
				Entry:            true,
				Terminal:         true,
				Kind:             StageKindWork,
				AllowedWorkers:   []string{workerPub.ID()},
				AllowedWitnesses: []string{wit1Pub.ID(), wit2Pub.ID()},
				Quorum:           &WitnessQuorum{RequiredM: 2, TotalN: 2, RequiredFamilies: 2},
			},
		},
		ReviewPolicy: GradedReviewPolicy{BlockOnCritical: true, MaxAllowedMajor: 0, MinAverageScore: 0.75},
	}
	specDigest, err := specV3.Digest()
	if err != nil {
		t.Fatalf("specV3.Digest: %v", err)
	}

	reportPayloadHash := Hash("golden-report-payload-v3")
	stageReport, err := SignStageReport(workerID, StageReport{
		ProtocolID:  specV3.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "build",
		WorkerID:    workerPub.ID(),
		ModelFamily: "gemini",
		Digest:      reportPayloadHash,
		Summary:     "golden build output",
		WorkOutcome: WorkCompleted,
		SubmittedAt: 1700000010,
	})
	if err != nil {
		t.Fatalf("SignStageReport: %v", err)
	}
	challenge, err := ComputeReviewChallengeDigest(specV3, "build", stageReport.Digest)
	if err != nil {
		t.Fatalf("ComputeReviewChallengeDigest: %v", err)
	}
	rev1, err := SignGradedReview(wit1ID, GradedReview{
		ProtocolID:      specV3.ProtocolID,
		StageID:         "build",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      wit1Pub.ID(),
		ModelFamily:     "anthropic",
		Severity:        SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "golden witness 1 verified",
		ChallengeDigest: challenge,
	})
	if err != nil {
		t.Fatalf("SignGradedReview 1: %v", err)
	}
	rev2, err := SignGradedReview(wit2ID, GradedReview{
		ProtocolID:      specV3.ProtocolID,
		StageID:         "build",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      wit2Pub.ID(),
		ModelFamily:     "openai",
		Severity:        SeverityMinor,
		Approve:         true,
		Score:           0.90,
		Assessment:      "golden witness 2 verified",
		ChallengeDigest: challenge,
	})
	if err != nil {
		t.Fatalf("SignGradedReview 2: %v", err)
	}
	transcript := ProtocolV3Transcript{
		ProtocolID: specV3.ProtocolID,
		Stages: []StageExecution{
			{
				StageID: "build",
				Status:  QuorumAccepted,
				Report:  &stageReport,
				Reviews: []GradedReview{rev1, rev2},
			},
		},
	}
	transcriptDigest, err := ComputeProtocolV3TranscriptDigest(specV3, transcript)
	if err != nil {
		t.Fatalf("ComputeProtocolV3TranscriptDigest: %v", err)
	}
	goalID := Hash("golden-goal-v3-01")
	taskSpec := TaskSpec{
		GoalID:            goalID,
		Nonce:             "golden-nonce-task-01",
		Purpose:           "Build and verify V3 release artifact",
		Scope:             "release/v3",
		SpecificationHash: Hash("golden-spec-hash"),
		AcceptanceHash:    Hash("golden-accept-hash"),
		FailurePolicyHash: Hash("golden-fail-hash"),
		Authority:         authPub,
		Outputs:           []string{"release_tarball"},
		FailureOutputs:    []string{"failure_log"},
	}
	claimV3, err := SignTaskClaimV3(authID, TaskClaimV3{
		GoalID:             goalID,
		TaskID:             taskSpec.ID(),
		AuthorityID:        authPub.ID(),
		WorkerID:           workerPub.ID(),
		RequestID:          "req-golden-01",
		ProtocolID:         specV3.ProtocolID,
		SpecDigest:         specDigest,
		ExpectedGeneration: 0,
		Generation:         1,
		LeaseUntilHeight:   100,
	})
	if err != nil {
		t.Fatalf("SignTaskClaimV3: %v", err)
	}
	outArtifactDigest := Hash("golden-artifact-v3")
	manifest := &EvidenceManifest{
		MethodHash: Hash("golden-method-v3"),
		Outputs: []NamedArtifact{
			{Name: "release_tarball", Ref: ArtifactRef{Digest: outArtifactDigest, MediaType: "application/octet-stream", Size: 1024}},
		},
		Claims: []string{Hash("build-verified")},
	}
	terminalV3, err := SignTaskTerminalBindingV3(authID, TaskTerminalBindingV3{
		GoalID:               goalID,
		TaskID:               taskSpec.ID(),
		AuthorityID:          authPub.ID(),
		WorkerID:             workerPub.ID(),
		ProtocolID:           specV3.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     transcriptDigest,
		Generation:           1,
		FinalizedAtHeight:    42,
		SelectedStageID:      "build",
		SelectedReportDigest: stageReport.Digest,
		WorkOutcome:          WorkCompleted,
		ResolutionOutcome:    "accept",
		Outcome:              TaskAccepted,
		ProtocolPhase:        "complete",
		Disposition:          DispositionContinue,
		Manifest:             manifest,
		Artifacts:            []TaskArtifact{{Slot: "release_tarball", Digest: outArtifactDigest}},
		ReasonHash:           Hash("golden-terminal-reason"),
	})
	if err != nil {
		t.Fatalf("SignTaskTerminalBindingV3: %v", err)
	}
	handoffV3, err := BuildTaskHandoffV3(taskSpec, claimV3, specV3, transcript, terminalV3, nil, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("BuildTaskHandoffV3: %v", err)
	}
	protoBundle, err := BuildProtocolV3EvidenceBundle(authPub, specV3, transcript, terminalV3, nil, TrustedSoDContextV3{})
	if err != nil {
		t.Fatalf("BuildProtocolV3EvidenceBundle: %v", err)
	}

	const (
		wantStageReportDigest    = "f0efc5c86d9a11e9bd8f869c542c7c083fa19321c7f490fedbef801f165601aa"
		wantTranscriptDigest     = "7b5ca3784f963095d8f3f3d0e7e8d7c7be0f8c8c69a183bb258617132cdcfc5a"
		wantProtocolBundleDigest = "3fd309e2fde3291f11c9576d6739ad1b5846e7502bec8535ca56298bc8f45c38"
		wantTaskHandoffDigest    = "2de915102ed9f643683bfeb1e0382e3ceb69e03e6e533f57f02f3c71464b3f4e"
	)

	for _, tc := range []struct {
		name       string
		wantDigest string
		encode     func() ([]byte, error)
		roundTrip  func([]byte) ([]byte, error)
	}{
		{
			name:       "stage_report_with_work_outcome",
			wantDigest: wantStageReportDigest,
			encode:     func() ([]byte, error) { return EncodeCanonicalJSON(stageReport, MaxWireSmallBytes) },
			roundTrip: func(raw []byte) ([]byte, error) {
				var d StageReport
				if err := DecodeStrictJSON(raw, MaxWireSmallBytes, &d); err != nil {
					return nil, err
				}
				if err := VerifyStageReport(workerPub, d); err != nil {
					return nil, err
				}
				return EncodeCanonicalJSON(d, MaxWireSmallBytes)
			},
		},
		{
			name:       "protocol_transcript_with_work_outcome",
			wantDigest: wantTranscriptDigest,
			encode:     func() ([]byte, error) { return EncodeProtocolV3TranscriptCanonical(transcript) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeProtocolV3TranscriptStrict(raw)
				if err != nil {
					return nil, err
				}
				if err := VerifyProtocolV3Transcript(specV3, d); err != nil {
					return nil, err
				}
				return EncodeProtocolV3TranscriptCanonical(d)
			},
		},
		{
			name:       "protocol_v3_bundle_with_work_outcome",
			wantDigest: wantProtocolBundleDigest,
			encode:     func() ([]byte, error) { return EncodeProtocolV3EvidenceBundleCanonical(protoBundle) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeProtocolV3EvidenceBundleStrict(raw)
				if err != nil {
					return nil, err
				}
				if _, err := VerifyProtocolV3EvidenceBundle(d, ProtocolV3EvidencePins{
					ExpectedProtocolID: specV3.ProtocolID,
					ExpectedAuthority:  authPub.ID(),
					ExpectedSpecDigest: specDigest,
				}); err != nil {
					return nil, err
				}
				return EncodeProtocolV3EvidenceBundleCanonical(d)
			},
		},
		{
			name:       "task_handoff_v3_with_work_outcome",
			wantDigest: wantTaskHandoffDigest,
			encode:     func() ([]byte, error) { return EncodeTaskHandoffV3Canonical(handoffV3) },
			roundTrip: func(raw []byte) ([]byte, error) {
				d, err := DecodeTaskHandoffV3Strict(raw)
				if err != nil {
					return nil, err
				}
				if _, _, err := VerifyTaskHandoffV3(d, TaskHandoffV3Pins{
					ExpectedTaskID:     taskSpec.ID(),
					ExpectedResultHash: Hash(d.Result),
					ExpectedGoalID:     goalID,
					ExpectedAuthority:  authPub.ID(),
					ExpectedSpecDigest: specDigest,
				}); err != nil {
					return nil, err
				}
				return EncodeTaskHandoffV3Canonical(d)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := tc.encode()
			if err != nil {
				t.Fatalf("encode %s: %v", tc.name, err)
			}
			if !bytes.Contains(raw, []byte(`"work_outcome":"completed"`)) {
				t.Fatalf("%s missing explicit work_outcome field", tc.name)
			}
			gotDigest := CanonicalJSONDigest(raw)
			if gotDigest != tc.wantDigest {
				t.Fatalf("%s golden SHA-256 mismatch:\ngot:  %s\nwant: %s", tc.name, gotDigest, tc.wantDigest)
			}
			rt, err := tc.roundTrip(raw)
			if err != nil {
				t.Fatalf("roundTrip %s: %v", tc.name, err)
			}
			if !bytes.Equal(raw, rt) {
				t.Fatalf("%s canonical round-trip drifted", tc.name)
			}
		})
	}
}
