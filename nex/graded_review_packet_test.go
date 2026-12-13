package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestGradedReviewV31BackwardsCompatByteIdentical(t *testing.T) {
	w1 := v3NewActor(t)

	type v31SignPayload struct {
		ProtocolID      string         `json:"protocol_id"`
		StageID         string         `json:"stage_id"`
		TargetDigest    string         `json:"target_digest,omitempty"`
		ReviewerID      string         `json:"reviewer_id"`
		ModelFamily     string         `json:"model_family"`
		Severity        ReviewSeverity `json:"severity"`
		Approve         bool           `json:"approve"`
		Score           float64        `json:"score"`
		Assessment      string         `json:"assessment"`
		ChallengeDigest string         `json:"challenge_digest"`
	}
	type v31GradedReview struct {
		ProtocolID      string         `json:"protocol_id"`
		StageID         string         `json:"stage_id"`
		TargetDigest    string         `json:"target_digest,omitempty"`
		ReviewerID      string         `json:"reviewer_id"`
		ModelFamily     string         `json:"model_family"`
		Severity        ReviewSeverity `json:"severity"`
		Approve         bool           `json:"approve"`
		Score           float64        `json:"score"`
		Assessment      string         `json:"assessment"`
		ChallengeDigest string         `json:"challenge_digest"`
		Signature       []byte         `json:"signature"`
	}

	targetDigest := Hash("target-artifact-v31")
	challenge := Hash("challenge-v31")

	for _, tc := range []struct {
		name         string
		targetDigest string
	}{
		{name: "with_target_digest", targetDigest: targetDigest},
		{name: "empty_target_digest", targetDigest: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rev := GradedReview{
				ProtocolID:      "proto-v31-compat",
				StageID:         "review-stage",
				TargetDigest:    tc.targetDigest,
				ReviewerID:      w1.pub.ID(),
				ModelFamily:     "anthropic",
				Severity:        SeverityMinor,
				Approve:         true,
				Score:           0.91,
				Assessment:      "clean v3.1 summary",
				ChallengeDigest: challenge,
			}

			signed, err := SignGradedReview(w1.id, rev)
			if err != nil {
				t.Fatalf("SignGradedReview: %v", err)
			}
			if err := VerifyGradedReview(w1.pub, signed); err != nil {
				t.Fatalf("VerifyGradedReview(signed): %v", err)
			}

			v31Payload := v31SignPayload{
				ProtocolID:      rev.ProtocolID,
				StageID:         rev.StageID,
				TargetDigest:    rev.TargetDigest,
				ReviewerID:      rev.ReviewerID,
				ModelFamily:     rev.ModelFamily,
				Severity:        rev.Severity,
				Approve:         rev.Approve,
				Score:           rev.Score,
				Assessment:      rev.Assessment,
				ChallengeDigest: rev.ChallengeDigest,
			}
			v31PayloadJSON, err := json.Marshal(v31Payload)
			if err != nil {
				t.Fatalf("marshal v31Payload: %v", err)
			}
			v32PayloadJSON, err := json.Marshal(gradedReviewPayload(signed))
			if err != nil {
				t.Fatalf("marshal v32Payload: %v", err)
			}
			if !bytes.Equal(v32PayloadJSON, v31PayloadJSON) {
				t.Fatalf("signing payload JSON mismatch:\ngot:  %s\nwant: %s", v32PayloadJSON, v31PayloadJSON)
			}

			sum := sha256.Sum256(v31PayloadJSON)
			msg := make([]byte, 0, len(ProtocolV3ReviewSignDomain)+len(sum))
			msg = append(msg, ProtocolV3ReviewSignDomain...)
			msg = append(msg, sum[:]...)
			v31Sig := ed25519.Sign(w1.id.Signing, msg)
			if !bytes.Equal(signed.Signature, v31Sig) {
				t.Fatalf("signature mismatch:\ngot:  %x\nwant: %x", signed.Signature, v31Sig)
			}

			v31Wire := v31GradedReview{
				ProtocolID:      signed.ProtocolID,
				StageID:         signed.StageID,
				TargetDigest:    signed.TargetDigest,
				ReviewerID:      signed.ReviewerID,
				ModelFamily:     signed.ModelFamily,
				Severity:        signed.Severity,
				Approve:         signed.Approve,
				Score:           signed.Score,
				Assessment:      signed.Assessment,
				ChallengeDigest: signed.ChallengeDigest,
				Signature:       v31Sig,
			}
			v31WireJSON, err := json.Marshal(v31Wire)
			if err != nil {
				t.Fatalf("marshal v31Wire: %v", err)
			}
			v32WireJSON, err := json.Marshal(signed)
			if err != nil {
				t.Fatalf("marshal v32Wire: %v", err)
			}
			if !bytes.Equal(v32WireJSON, v31WireJSON) {
				t.Fatalf("wire JSON mismatch:\ngot:  %s\nwant: %s", v32WireJSON, v31WireJSON)
			}
			if bytes.Contains(v32WireJSON, []byte("assessment_digest")) || bytes.Contains(v32WireJSON, []byte("assessment_stream_id")) {
				t.Fatalf("expected omitted optional keys in v3.1 JSON, got %s", v32WireJSON)
			}

			var decoded GradedReview
			if err := json.Unmarshal(v31WireJSON, &decoded); err != nil {
				t.Fatalf("unmarshal v31WireJSON: %v", err)
			}
			if err := VerifyGradedReview(w1.pub, decoded); err != nil {
				t.Fatalf("VerifyGradedReview(decoded v31 JSON): %v", err)
			}
		})
	}
}

func TestGradedReviewPacketFieldsRoundTripAndTranscript(t *testing.T) {
	worker := v3NewActor(t)
	wit1 := v3NewActor(t)
	wit2 := v3NewActor(t)
	decider := v3NewActor(t)

	assessmentDigest1 := Hash("full-offload-review-packet-1")
	assessmentDigest2 := Hash("full-offload-review-packet-2")
	streamID1 := "pkt-stream/review-wit1_01"
	maxStreamID := strings.Repeat("s", 128)
	minStreamID := "x"

	for _, tc := range []struct {
		name     string
		digest   string
		streamID string
		wantKeys []string
		omitKeys []string
	}{
		{
			name:     "digest_only",
			digest:   assessmentDigest1,
			streamID: "",
			wantKeys: []string{`"assessment_digest"`},
			omitKeys: []string{`"assessment_stream_id"`},
		},
		{
			name:     "stream_id_only_min_len",
			digest:   "",
			streamID: minStreamID,
			wantKeys: []string{`"assessment_stream_id"`},
			omitKeys: []string{`"assessment_digest"`},
		},
		{
			name:     "stream_id_only_max_len",
			digest:   "",
			streamID: maxStreamID,
			wantKeys: []string{`"assessment_stream_id"`},
			omitKeys: []string{`"assessment_digest"`},
		},
		{
			name:     "both_digest_and_stream_id",
			digest:   assessmentDigest2,
			streamID: streamID1,
			wantKeys: []string{`"assessment_digest"`, `"assessment_stream_id"`},
			omitKeys: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := SignGradedReview(wit1.id, GradedReview{
				ProtocolID:         "proto-pkt-rt",
				StageID:            "review_gate",
				TargetDigest:       Hash("report-1"),
				ModelFamily:        "anthropic",
				Severity:           SeverityMinor,
				Approve:            true,
				Score:              0.93,
				Assessment:         "summary with packet reference",
				AssessmentDigest:   tc.digest,
				AssessmentStreamID: tc.streamID,
				ChallengeDigest:    Hash("chal-1"),
			})
			if err != nil {
				t.Fatalf("SignGradedReview: %v", err)
			}
			if signed.AssessmentDigest != tc.digest || signed.AssessmentStreamID != tc.streamID {
				t.Fatalf("signed fields altered: digest=%q streamID=%q", signed.AssessmentDigest, signed.AssessmentStreamID)
			}
			if err := VerifyGradedReview(wit1.pub, signed); err != nil {
				t.Fatalf("VerifyGradedReview: %v", err)
			}

			raw, err := json.Marshal(signed)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			for _, k := range tc.wantKeys {
				if !bytes.Contains(raw, []byte(k)) {
					t.Fatalf("expected JSON key %s in %s", k, raw)
				}
			}
			for _, k := range tc.omitKeys {
				if bytes.Contains(raw, []byte(k)) {
					t.Fatalf("unexpected JSON key %s in %s", k, raw)
				}
			}

			var decoded GradedReview
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			if decoded.AssessmentDigest != tc.digest || decoded.AssessmentStreamID != tc.streamID {
				t.Fatalf("round-trip mismatch: got (%q, %q), want (%q, %q)",
					decoded.AssessmentDigest, decoded.AssessmentStreamID, tc.digest, tc.streamID)
			}
			if err := VerifyGradedReview(wit1.pub, decoded); err != nil {
				t.Fatalf("VerifyGradedReview after JSON round-trip: %v", err)
			}
		})
	}

	// End-to-end ProtocolV3Transcript verification with both v3.2 reviews and mixed v3.1 + v3.2 reviews.
	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v32-transcript",
		Nonce:        "run-v32-1",
		Purpose:      "Verify GradedReview AssessmentDigest & AssessmentStreamID in transcript",
		Participants: []Public{worker.pub, wit1.pub, wit2.pub, decider.pub},
		Stages: []StageSpec{
			{
				ID:               "review_gate",
				Entry:            true,
				Kind:             StageKindReview,
				Quorum:           &WitnessQuorum{RequiredM: 2, TotalN: 2, RequiredFamilies: 2, RequireStrictCrossFamily: true},
				AllowedWorkers:   []string{worker.pub.ID()},
				AllowedWitnesses: []string{wit1.pub.ID(), wit2.pub.ID()},
				AllowedDeciders:  []string{decider.pub.ID()},
			},
			{
				ID:       "done",
				Terminal: true,
				Kind:     StageKindTerminal,
			},
		},
		Transitions: []TransitionRule{
			{From: "review_gate", To: "done", Condition: TransitionOnAccepted},
		},
		ReviewPolicy: GradedReviewPolicy{
			MaxAllowedMajor: 1,
			BlockOnCritical: true,
			MinAverageScore: 0.85,
		},
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatalf("spec.Digest: %v", err)
	}
	rep, err := SignStageReport(worker.id, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "review_gate",
		ModelFamily: "google",
		Digest:      Hash("patch-v32"),
		Summary:     "final patch",
		SubmittedAt: 100,
	})
	if err != nil {
		t.Fatalf("SignStageReport: %v", err)
	}
	chal, err := ComputeReviewChallengeDigest(spec, "review_gate", rep.Digest)
	if err != nil {
		t.Fatalf("ComputeReviewChallengeDigest: %v", err)
	}

	rev1Both, err := SignGradedReview(wit1.id, GradedReview{
		ProtocolID:         spec.ProtocolID,
		StageID:            "review_gate",
		TargetDigest:       rep.Digest,
		ModelFamily:        "anthropic",
		Severity:           SeverityMinor,
		Approve:            true,
		Score:              0.92,
		Assessment:         "summary pointing to stream packet",
		AssessmentDigest:   assessmentDigest1,
		AssessmentStreamID: streamID1,
		ChallengeDigest:    chal,
	})
	if err != nil {
		t.Fatalf("SignGradedReview wit1: %v", err)
	}
	rev2DigestOnly, err := SignGradedReview(wit2.id, GradedReview{
		ProtocolID:       spec.ProtocolID,
		StageID:          "review_gate",
		TargetDigest:     rep.Digest,
		ModelFamily:      "openai",
		Severity:         SeverityAdvisory,
		Approve:          true,
		Score:            0.96,
		Assessment:       "summary with digest only",
		AssessmentDigest: assessmentDigest2,
		ChallengeDigest:  chal,
	})
	if err != nil {
		t.Fatalf("SignGradedReview wit2 (digest only): %v", err)
	}
	rev2V31, err := SignGradedReview(wit2.id, GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         "review_gate",
		TargetDigest:    rep.Digest,
		ModelFamily:     "openai",
		Severity:        SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "legacy v3.1 witness review",
		ChallengeDigest: chal,
	})
	if err != nil {
		t.Fatalf("SignGradedReview wit2 (v3.1): %v", err)
	}
	trDone, err := SignStageTransition(decider.id, StageTransitionRecord{
		ProtocolID: spec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "review_gate",
		ToStage:    "done",
		Condition:  TransitionOnAccepted,
		Timestamp:  110,
	})
	if err != nil {
		t.Fatalf("SignStageTransition: %v", err)
	}

	transcript := ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []StageExecution{
			{StageID: "review_gate", Report: &rep, Reviews: []GradedReview{rev1Both, rev2DigestOnly}, Status: QuorumAccepted},
			{StageID: "done"},
		},
		Transitions: []StageTransitionRecord{trDone},
	}
	if err := VerifyProtocolV3Transcript(spec, transcript); err != nil {
		t.Fatalf("VerifyProtocolV3Transcript(v3.2 reviews): %v", err)
	}

	// JSON round-trip of full transcript.
	trJSON, err := json.Marshal(transcript)
	if err != nil {
		t.Fatalf("json.Marshal(transcript): %v", err)
	}
	var trDecoded ProtocolV3Transcript
	if err := json.Unmarshal(trJSON, &trDecoded); err != nil {
		t.Fatalf("json.Unmarshal(transcript): %v", err)
	}
	if err := VerifyProtocolV3Transcript(spec, trDecoded); err != nil {
		t.Fatalf("VerifyProtocolV3Transcript(round-trip): %v", err)
	}

	// Mixed v3.2 + v3.1 transcript verifies cleanly.
	mixedTranscript := transcript
	mixedTranscript.Stages = []StageExecution{
		{StageID: "review_gate", Report: &rep, Reviews: []GradedReview{rev1Both, rev2V31}, Status: QuorumAccepted},
		{StageID: "done"},
	}
	if err := VerifyProtocolV3Transcript(spec, mixedTranscript); err != nil {
		t.Fatalf("VerifyProtocolV3Transcript(mixed v3.2+v3.1): %v", err)
	}
}

func TestGradedReviewPacketTamperDetection(t *testing.T) {
	worker := v3NewActor(t)
	wit1 := v3NewActor(t)
	decider := v3NewActor(t)

	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v32-tamper",
		Nonce:        "tamper-1",
		Participants: []Public{worker.pub, wit1.pub, decider.pub},
		Stages: []StageSpec{
			{
				ID:               "review_gate",
				Entry:            true,
				Kind:             StageKindReview,
				Quorum:           &WitnessQuorum{RequiredM: 1, TotalN: 1},
				AllowedWorkers:   []string{worker.pub.ID()},
				AllowedWitnesses: []string{wit1.pub.ID()},
				AllowedDeciders:  []string{decider.pub.ID()},
			},
			{ID: "done", Terminal: true, Kind: StageKindTerminal},
		},
		Transitions: []TransitionRule{{From: "review_gate", To: "done", Condition: TransitionOnAccepted}},
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatalf("spec.Digest: %v", err)
	}
	rep, err := SignStageReport(worker.id, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "review_gate",
		ModelFamily: "google",
		Digest:      Hash("artifact-tamper"),
		Summary:     "patch",
		SubmittedAt: 100,
	})
	if err != nil {
		t.Fatalf("SignStageReport: %v", err)
	}
	chal, err := ComputeReviewChallengeDigest(spec, "review_gate", rep.Digest)
	if err != nil {
		t.Fatalf("ComputeReviewChallengeDigest: %v", err)
	}
	trDone, err := SignStageTransition(decider.id, StageTransitionRecord{
		ProtocolID: spec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "review_gate",
		ToStage:    "done",
		Condition:  TransitionOnAccepted,
		Timestamp:  110,
	})
	if err != nil {
		t.Fatalf("SignStageTransition: %v", err)
	}

	signedBoth, err := SignGradedReview(wit1.id, GradedReview{
		ProtocolID:         spec.ProtocolID,
		StageID:            "review_gate",
		TargetDigest:       rep.Digest,
		ModelFamily:        "anthropic",
		Severity:           SeverityMinor,
		Approve:            true,
		Score:              0.9,
		Assessment:         "valid summary",
		AssessmentDigest:   Hash("packet-original"),
		AssessmentStreamID: "stream-original",
		ChallengeDigest:    chal,
	})
	if err != nil {
		t.Fatalf("SignGradedReview(both): %v", err)
	}

	signedOmitted, err := SignGradedReview(wit1.id, GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         "review_gate",
		TargetDigest:    rep.Digest,
		ModelFamily:     "anthropic",
		Severity:        SeverityMinor,
		Approve:         true,
		Score:           0.9,
		Assessment:      "valid summary",
		ChallengeDigest: chal,
	})
	if err != nil {
		t.Fatalf("SignGradedReview(omitted): %v", err)
	}

	cases := []struct {
		name   string
		mutate func() GradedReview
	}{
		{
			name: "swap_assessment_digest",
			mutate: func() GradedReview {
				r := signedBoth
				r.AssessmentDigest = Hash("packet-forged")
				return r
			},
		},
		{
			name: "strip_assessment_digest",
			mutate: func() GradedReview {
				r := signedBoth
				r.AssessmentDigest = ""
				return r
			},
		},
		{
			name: "swap_assessment_stream_id",
			mutate: func() GradedReview {
				r := signedBoth
				r.AssessmentStreamID = "stream-forged"
				return r
			},
		},
		{
			name: "strip_assessment_stream_id",
			mutate: func() GradedReview {
				r := signedBoth
				r.AssessmentStreamID = ""
				return r
			},
		},
		{
			name: "inject_assessment_digest_into_v31",
			mutate: func() GradedReview {
				r := signedOmitted
				r.AssessmentDigest = Hash("injected-digest")
				return r
			},
		},
		{
			name: "inject_assessment_stream_id_into_v31",
			mutate: func() GradedReview {
				r := signedOmitted
				r.AssessmentStreamID = "injected-stream"
				return r
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := tc.mutate()
			err := VerifyGradedReview(wit1.pub, tampered)
			if !errors.Is(err, ErrProtocolV3Signature) {
				t.Fatalf("VerifyGradedReview err = %v, want ErrProtocolV3Signature", err)
			}
			err = VerifyProtocolV3Transcript(spec, ProtocolV3Transcript{
				ProtocolID: spec.ProtocolID,
				Stages: []StageExecution{
					{StageID: "review_gate", Report: &rep, Reviews: []GradedReview{tampered}, Status: QuorumAccepted},
					{StageID: "done"},
				},
				Transitions: []StageTransitionRecord{trDone},
			})
			if !errors.Is(err, ErrProtocolV3Signature) {
				t.Fatalf("VerifyProtocolV3Transcript err = %v, want ErrProtocolV3Signature", err)
			}
		})
	}
}

func TestGradedReviewPacketValidationErrors(t *testing.T) {
	w1 := v3NewActor(t)
	base := func() GradedReview {
		return GradedReview{
			ProtocolID:      "proto-pkt-val",
			StageID:         "stage-1",
			TargetDigest:    Hash("target-1"),
			ReviewerID:      w1.pub.ID(),
			ModelFamily:     "anthropic",
			Severity:        SeverityMinor,
			Approve:         true,
			Score:           0.9,
			Assessment:      "valid assessment text",
			ChallengeDigest: Hash("challenge-1"),
		}
	}

	badDigests := []struct {
		name  string
		value string
	}{
		{name: "too_short", value: "deadbeef"},
		{name: "63_hex_chars", value: strings.Repeat("a", 63)},
		{name: "65_hex_chars", value: strings.Repeat("a", 65)},
		{name: "uppercase_hex", value: strings.ToUpper(Hash("upper"))},
		{name: "non_hex_char", value: "g" + strings.Repeat("0", 63)},
		{name: "whitespace", value: " " + strings.Repeat("0", 63)},
	}
	for _, tc := range badDigests {
		t.Run("digest/"+tc.name, func(t *testing.T) {
			rev := base()
			rev.AssessmentDigest = tc.value
			_, err := SignGradedReview(w1.id, rev)
			assertValidationError(t, err, ErrProtocolV3Review, "assessment_digest")

			rev.Signature = make([]byte, ed25519.SignatureSize)
			err = VerifyGradedReview(w1.pub, rev)
			assertValidationError(t, err, ErrProtocolV3Review, "assessment_digest")
		})
	}

	badStreamIDs := []struct {
		name        string
		value       string
		checkBounds bool
	}{
		{name: "exceeds_128_bytes", value: strings.Repeat("s", 129), checkBounds: true},
		{name: "contains_space", value: "stream bad"},
		{name: "contains_tab", value: "stream\tbad"},
		{name: "contains_newline", value: "stream\nbad"},
		{name: "contains_nul", value: "stream\x00bad"},
		{name: "invalid_utf8", value: "\xff\xfe"},
	}
	for _, tc := range badStreamIDs {
		t.Run("stream_id/"+tc.name, func(t *testing.T) {
			rev := base()
			rev.AssessmentStreamID = tc.value
			_, err := SignGradedReview(w1.id, rev)
			ve := assertValidationError(t, err, ErrProtocolV3Review, "assessment_stream_id")
			if tc.checkBounds && (ve.Actual != 129 || ve.Limit != 128) {
				t.Fatalf("SignGradedReview stream_id bounds: actual=%d limit=%d, want 129/128", ve.Actual, ve.Limit)
			}

			rev.Signature = make([]byte, ed25519.SignatureSize)
			err = VerifyGradedReview(w1.pub, rev)
			ve = assertValidationError(t, err, ErrProtocolV3Review, "assessment_stream_id")
			if tc.checkBounds && (ve.Actual != 129 || ve.Limit != 128) {
				t.Fatalf("VerifyGradedReview stream_id bounds: actual=%d limit=%d, want 129/128", ve.Actual, ve.Limit)
			}
		})
	}

	// Confirm GradedReview.Assessment cap remains MaxProtocolV3TextBytes (4096) even when packet fields are set.
	if MaxProtocolV3TextBytes != 4096 {
		t.Fatalf("MaxProtocolV3TextBytes = %d, want 4096", MaxProtocolV3TextBytes)
	}
	revExact := base()
	revExact.Assessment = strings.Repeat("a", MaxProtocolV3TextBytes)
	revExact.AssessmentDigest = Hash("large-offload")
	revExact.AssessmentStreamID = "stream-exact-4096"
	signedExact, err := SignGradedReview(w1.id, revExact)
	if err != nil {
		t.Fatalf("4096-byte assessment with packet fields failed: %v", err)
	}
	if err := VerifyGradedReview(w1.pub, signedExact); err != nil {
		t.Fatalf("VerifyGradedReview(4096-byte assessment with packet fields): %v", err)
	}

	revOver := base()
	revOver.Assessment = strings.Repeat("a", MaxProtocolV3TextBytes+1)
	revOver.AssessmentDigest = Hash("large-offload")
	revOver.AssessmentStreamID = "stream-over-4096"
	_, err = SignGradedReview(w1.id, revOver)
	ve := assertValidationError(t, err, ErrProtocolV3Review, "assessment")
	if ve.Actual != 4097 || ve.Limit != 4096 {
		t.Fatalf("4097-byte assessment bounds: actual=%d limit=%d, want 4097/4096", ve.Actual, ve.Limit)
	}
}
