package nex

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func assertValidationError(t *testing.T, err error, wantSentinel error, wantField string) *ValidationError {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error wrapping %v (field=%q), got nil", wantSentinel, wantField)
	}
	if wantSentinel != nil && !errors.Is(err, wantSentinel) {
		t.Fatalf("errors.Is(%v, %v) = false", err, wantSentinel)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("errors.As(%T, *ValidationError) = false for err: %v", err, err)
	}
	if wantSentinel != nil && ve.Sentinel != wantSentinel {
		t.Fatalf("ve.Sentinel = %v, want %v", ve.Sentinel, wantSentinel)
	}
	if wantField != "" && ve.Field != wantField {
		t.Fatalf("ve.Field = %q, want %q (err=%v)", ve.Field, wantField, err)
	}
	if ve.Reason == "" {
		t.Fatalf("expected non-empty ve.Reason for %+v", ve)
	}
	return ve
}

func TestValidationErrorFormattingAndMethods(t *testing.T) {
	if MaxProtocolV3TextBytes != 4096 {
		t.Fatalf("MaxProtocolV3TextBytes = %d, want 4096", MaxProtocolV3TextBytes)
	}
	if MaxProtocolV3ModelFamilyBytes != 128 {
		t.Fatalf("MaxProtocolV3ModelFamilyBytes = %d, want 128", MaxProtocolV3ModelFamilyBytes)
	}

	var nilVE *ValidationError
	if nilVE.Error() != "" {
		t.Fatalf("nil ValidationError.Error() = %q, want empty", nilVE.Error())
	}
	if nilVE.Unwrap() != nil {
		t.Fatalf("nil ValidationError.Unwrap() = %v, want nil", nilVE.Unwrap())
	}

	noSentinel := &ValidationError{Field: "custom", Reason: "bad value"}
	if got := noSentinel.Error(); !strings.Contains(got, "field=custom") || !strings.Contains(got, "bad value") {
		t.Fatalf("noSentinel.Error() = %q", got)
	}
	if strings.Contains(noSentinel.Error(), "actual=") || strings.Contains(noSentinel.Error(), "limit=") || strings.Contains(noSentinel.Error(), "hint:") {
		t.Fatalf("unexpected zero/empty metadata in %q", noSentinel.Error())
	}

	full := &ValidationError{
		Sentinel: ErrProtocolV3Review,
		Field:    "assessment",
		Actual:   4150,
		Limit:    4096,
		Reason:   "exceeds max byte length",
		Hint:     "keep assessment <= 4096 bytes",
	}
	msg := full.Error()
	for _, want := range []string{
		ErrProtocolV3Review.Error(),
		"field=assessment",
		"exceeds max byte length",
		"actual=4150",
		"limit=4096",
		"hint: keep assessment <= 4096 bytes",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("full.Error() = %q, missing %q", msg, want)
		}
	}
	if !errors.Is(full, ErrProtocolV3Review) {
		t.Fatalf("errors.Is(full, ErrProtocolV3Review) = false")
	}
}

func TestValidationErrorGradedReview(t *testing.T) {
	w1 := v3NewActor(t)
	w2 := v3NewActor(t)
	digest := Hash("review-target")
	challenge := Hash("challenge-1")

	baseReview := func() GradedReview {
		return GradedReview{
			ProtocolID:      "proto-val-1",
			StageID:         "stage-review",
			TargetDigest:    digest,
			ReviewerID:      w1.pub.ID(),
			ModelFamily:     "google",
			Severity:        SeverityMinor,
			Approve:         true,
			Score:           0.9,
			Assessment:      "looks good",
			ChallengeDigest: challenge,
		}
	}

	// 1. 4150-byte GradedReview.Assessment -> ErrProtocolV3Review, Field=="assessment", Actual==4150, Limit==4096.
	longAssessment := strings.Repeat("a", 4150)
	revLong := baseReview()
	revLong.Assessment = longAssessment

	_, err := SignGradedReview(w1.id, revLong)
	ve := assertValidationError(t, err, ErrProtocolV3Review, "assessment")
	if ve.Actual != 4150 || ve.Limit != 4096 {
		t.Fatalf("SignGradedReview 4150-byte assessment: actual=%d limit=%d, want 4150/4096", ve.Actual, ve.Limit)
	}
	if !strings.Contains(err.Error(), "4150") || !strings.Contains(err.Error(), "4096") {
		t.Fatalf("err.Error() = %q, want mention of 4150 and 4096", err.Error())
	}

	err = VerifyGradedReview(w1.pub, revLong)
	ve = assertValidationError(t, err, ErrProtocolV3Review, "assessment")
	if ve.Actual != 4150 || ve.Limit != 4096 {
		t.Fatalf("VerifyGradedReview 4150-byte assessment: actual=%d limit=%d, want 4150/4096", ve.Actual, ve.Limit)
	}

	// Boundary 4096-byte Assessment succeeds.
	revExact := baseReview()
	revExact.Assessment = strings.Repeat("b", MaxProtocolV3TextBytes)
	signedExact, err := SignGradedReview(w1.id, revExact)
	if err != nil {
		t.Fatalf("4096-byte assessment should succeed, got %v", err)
	}
	if err := VerifyGradedReview(w1.pub, signedExact); err != nil {
		t.Fatalf("VerifyGradedReview 4096-byte assessment failed: %v", err)
	}

	// 2. Empty, NUL, and invalid UTF-8 assessment.
	revEmpty := baseReview()
	revEmpty.Assessment = ""
	_, err = SignGradedReview(w1.id, revEmpty)
	assertValidationError(t, err, ErrProtocolV3Review, "assessment")

	revNUL := baseReview()
	revNUL.Assessment = "ok\x00bad"
	_, err = SignGradedReview(w1.id, revNUL)
	assertValidationError(t, err, ErrProtocolV3Review, "assessment")

	revBadUTF8 := baseReview()
	revBadUTF8.Assessment = "\xff\xfe"
	_, err = SignGradedReview(w1.id, revBadUTF8)
	assertValidationError(t, err, ErrProtocolV3Review, "assessment")

	// 3. Blocking + Approve=true and invalid severity.
	revBlockApprove := baseReview()
	revBlockApprove.Severity = SeverityBlocking
	revBlockApprove.Approve = true
	_, err = SignGradedReview(w1.id, revBlockApprove)
	assertValidationError(t, err, ErrProtocolV3Review, "approve")

	revBadSev := baseReview()
	revBadSev.Severity = ReviewSeverity("catastrophic")
	_, err = SignGradedReview(w1.id, revBadSev)
	assertValidationError(t, err, ErrProtocolV3Review, "severity")

	// 4. Invalid scores: NaN, +Inf, -Inf, <0, >1.
	for _, badScore := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.01, 1.01} {
		revScore := baseReview()
		revScore.Score = badScore
		_, err = SignGradedReview(w1.id, revScore)
		assertValidationError(t, err, ErrProtocolV3Review, "score")
	}

	// 5. ModelFamily > 128 bytes and control char.
	revLongFam := baseReview()
	revLongFam.ModelFamily = strings.Repeat("f", 129)
	_, err = SignGradedReview(w1.id, revLongFam)
	ve = assertValidationError(t, err, ErrProtocolV3Review, "model_family")
	if ve.Actual != 129 || ve.Limit != 128 {
		t.Fatalf("model_family > 128: actual=%d limit=%d, want 129/128", ve.Actual, ve.Limit)
	}

	revCtrlFam := baseReview()
	revCtrlFam.ModelFamily = "google\n"
	_, err = SignGradedReview(w1.id, revCtrlFam)
	assertValidationError(t, err, ErrProtocolV3Review, "model_family")

	revExactFam := baseReview()
	revExactFam.ModelFamily = strings.Repeat("f", MaxProtocolV3ModelFamilyBytes)
	if _, err := SignGradedReview(w1.id, revExactFam); err != nil {
		t.Fatalf("128-byte model_family should succeed, got %v", err)
	}

	// 6. protocol_id, stage_id, target_digest, challenge_digest, reviewer_id validation.
	revBadProto := baseReview()
	revBadProto.ProtocolID = "bad space"
	_, err = SignGradedReview(w1.id, revBadProto)
	assertValidationError(t, err, ErrProtocolV3Review, "protocol_id")

	revLongProto := baseReview()
	revLongProto.ProtocolID = strings.Repeat("p", 130)
	_, err = SignGradedReview(w1.id, revLongProto)
	ve = assertValidationError(t, err, ErrProtocolV3Review, "protocol_id")
	if ve.Actual != 130 || ve.Limit != 128 {
		t.Fatalf("long protocol_id actual=%d limit=%d, want 130/128", ve.Actual, ve.Limit)
	}

	revBadStage := baseReview()
	revBadStage.StageID = ""
	_, err = SignGradedReview(w1.id, revBadStage)
	assertValidationError(t, err, ErrProtocolV3Review, "stage_id")

	revBadTarget := baseReview()
	revBadTarget.TargetDigest = "not-a-sha256"
	_, err = SignGradedReview(w1.id, revBadTarget)
	assertValidationError(t, err, ErrProtocolV3Review, "target_digest")

	revBadChallenge := baseReview()
	revBadChallenge.ChallengeDigest = "short"
	_, err = SignGradedReview(w1.id, revBadChallenge)
	assertValidationError(t, err, ErrProtocolV3Review, "challenge_digest")

	revMismatchSigner := baseReview()
	revMismatchSigner.ReviewerID = w2.pub.ID()
	_, err = SignGradedReview(w1.id, revMismatchSigner)
	assertValidationError(t, err, ErrProtocolV3Review, "reviewer_id")

	err = VerifyGradedReview(w2.pub, signedExact)
	assertValidationError(t, err, ErrProtocolV3Review, "reviewer_id")

	// ComputeReviewChallengeDigest checks.
	spec := ProtocolSpecV3{
		ProtocolID: "proto-chal",
		Stages:     []StageSpec{{ID: "s1", Entry: true}},
	}
	if _, err := ComputeReviewChallengeDigest(spec, "", digest); err == nil {
		t.Fatal("expected error for empty stage_id")
	} else {
		assertValidationError(t, err, ErrProtocolV3Review, "stage_id")
	}
	if _, err := ComputeReviewChallengeDigest(spec, "s1", "bad-digest"); err == nil {
		t.Fatal("expected error for invalid target_digest")
	} else {
		assertValidationError(t, err, ErrProtocolV3Review, "target_digest")
	}
}

func TestValidationErrorQuorumAndPolicy(t *testing.T) {
	// GradedReviewPolicy.Validate
	ve := assertValidationError(t, (GradedReviewPolicy{MaxAllowedMajor: -2}).Validate(), ErrProtocolV3Spec, "max_allowed_major")
	if ve.Actual != -2 {
		t.Fatalf("MaxAllowedMajor=-2 actual=%d, want -2", ve.Actual)
	}
	for _, score := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.5, 1.5} {
		err := (GradedReviewPolicy{MinAverageScore: score}).Validate()
		assertValidationError(t, err, ErrProtocolV3Spec, "min_average_score")
	}

	// WitnessQuorum.Validate
	quorumCases := []struct {
		name       string
		q          WitnessQuorum
		wantField  string
		wantActual int64
		wantLimit  int64
	}{
		{name: "required_m_zero", q: WitnessQuorum{RequiredM: 0, TotalN: 3}, wantField: "required_m", wantActual: 0, wantLimit: 1},
		{name: "total_n_zero", q: WitnessQuorum{RequiredM: 1, TotalN: 0}, wantField: "total_n", wantActual: 0, wantLimit: 1},
		{name: "m_gt_n", q: WitnessQuorum{RequiredM: 4, TotalN: 3}, wantField: "required_m", wantActual: 4, wantLimit: 3},
		{name: "neg_families", q: WitnessQuorum{RequiredM: 2, TotalN: 3, RequiredFamilies: -1}, wantField: "required_families", wantActual: -1, wantLimit: 0},
		{name: "families_gt_n", q: WitnessQuorum{RequiredM: 2, TotalN: 3, RequiredFamilies: 4}, wantField: "required_families", wantActual: 4, wantLimit: 3},
		{name: "families_gt_m", q: WitnessQuorum{RequiredM: 2, TotalN: 3, RequiredFamilies: 3}, wantField: "required_families", wantActual: 3, wantLimit: 2},
	}
	for _, tc := range quorumCases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.q.Validate()
			ve := assertValidationError(t, err, ErrProtocolV3Quorum, tc.wantField)
			if ve.Actual != tc.wantActual || ve.Limit != tc.wantLimit {
				t.Fatalf("actual=%d limit=%d, want %d/%d", ve.Actual, ve.Limit, tc.wantActual, tc.wantLimit)
			}
		})
	}

	// EvaluateQuorumWithContext checks
	w1, w2 := v3NewActor(t), v3NewActor(t)
	digest := Hash("d1")
	r1 := v3SignedReview(t, w1, "p1", "s1", digest, "google", SeverityAdvisory, true, 0.9, "ok")
	r2 := v3SignedReview(t, w2, "p1", "s1", digest, "anthropic", SeverityAdvisory, true, 0.9, "ok")

	q11 := WitnessQuorum{RequiredM: 1, TotalN: 1}
	_, err := q11.EvaluateQuorum([]GradedReview{r1, r2})
	ve = assertValidationError(t, err, ErrProtocolV3Quorum, "reviews")
	if ve.Actual != 2 || ve.Limit != 1 {
		t.Fatalf("excess reviews actual=%d limit=%d, want 2/1", ve.Actual, ve.Limit)
	}

	q23 := WitnessQuorum{RequiredM: 2, TotalN: 3}
	_, err = q23.EvaluateQuorum([]GradedReview{r1, r1})
	assertValidationError(t, err, ErrProtocolV3Review, "reviews[1].reviewer_id")

	badScoreRev := r1
	badScoreRev.Score = 1.2
	_, err = q23.EvaluateQuorum([]GradedReview{badScoreRev})
	assertValidationError(t, err, ErrProtocolV3Review, "reviews[0].score")

	badFamRev := r1
	badFamRev.ModelFamily = strings.Repeat("x", 129)
	_, err = q23.EvaluateQuorum([]GradedReview{badFamRev})
	ve = assertValidationError(t, err, ErrProtocolV3Review, "reviews[0].model_family")
	if ve.Actual != 129 || ve.Limit != 128 {
		t.Fatalf("eval model_family actual=%d limit=%d, want 129/128", ve.Actual, ve.Limit)
	}
}

func TestValidationErrorProtocolSpecV3(t *testing.T) {
	w1, w2 := v3NewActor(t), v3NewActor(t)

	// Invalid version
	err := (ProtocolSpecV3{Version: 99, ProtocolID: "p1", Stages: []StageSpec{{ID: "s1"}}}).Validate()
	ve := assertValidationError(t, err, ErrProtocolV3Spec, "version")
	if ve.Actual != 99 || ve.Limit != ProtocolVersionV3 {
		t.Fatalf("version actual=%d limit=%d", ve.Actual, ve.Limit)
	}

	// Invalid protocol_id, nonce, purpose
	assertValidationError(t, (ProtocolSpecV3{ProtocolID: "", Stages: []StageSpec{{ID: "s1"}}}).Validate(), ErrProtocolV3Spec, "protocol_id")
	assertValidationError(t, (ProtocolSpecV3{ProtocolID: "p1", Nonce: "has space", Stages: []StageSpec{{ID: "s1"}}}).Validate(), ErrProtocolV3Spec, "nonce")
	err = (ProtocolSpecV3{ProtocolID: "p1", Purpose: strings.Repeat("x", 4100), Stages: []StageSpec{{ID: "s1"}}}).Validate()
	ve = assertValidationError(t, err, ErrProtocolV3Spec, "purpose")
	if ve.Actual != 4100 || ve.Limit != 4096 {
		t.Fatalf("purpose actual=%d limit=%d, want 4100/4096", ve.Actual, ve.Limit)
	}

	// Empty stages and too many stages
	assertValidationError(t, (ProtocolSpecV3{ProtocolID: "p1"}).Validate(), ErrProtocolV3Spec, "stages")
	manyStages := make([]StageSpec, maxProtocolV3Stages+1)
	for i := range manyStages {
		manyStages[i] = StageSpec{ID: "s" + string(rune('a'+i%26)) + "_" + strings.Repeat("x", i/26+1)}
	}
	err = (ProtocolSpecV3{ProtocolID: "p1", Stages: manyStages}).Validate()
	ve = assertValidationError(t, err, ErrProtocolV3Spec, "stages")
	if ve.Actual != maxProtocolV3Stages+1 || ve.Limit != maxProtocolV3Stages {
		t.Fatalf("stages overflow actual=%d limit=%d", ve.Actual, ve.Limit)
	}

	// Duplicate participant, duplicate stage ID, invalid stage kind, MaxSpeculativeAttempts bounds
	assertValidationError(t, (ProtocolSpecV3{
		ProtocolID:   "p1",
		Participants: []Public{w1.pub, w1.pub},
		Stages:       []StageSpec{{ID: "s1"}},
	}).Validate(), ErrProtocolV3Spec, "participants[1]")

	assertValidationError(t, (ProtocolSpecV3{
		ProtocolID: "p1",
		Stages:     []StageSpec{{ID: "s1"}, {ID: "s1"}},
	}).Validate(), ErrProtocolV3Spec, "stages[1].id")

	assertValidationError(t, (ProtocolSpecV3{
		ProtocolID: "p1",
		Stages:     []StageSpec{{ID: "s1", Kind: StageKind("bogus")}},
	}).Validate(), ErrProtocolV3Spec, "stages[0].kind")

	err = (ProtocolSpecV3{
		ProtocolID: "p1",
		Stages:     []StageSpec{{ID: "s1", MaxSpeculativeAttempts: maxProtocolV3Attempts + 1}},
	}).Validate()
	ve = assertValidationError(t, err, ErrProtocolV3Spec, "stages[0].max_speculative_attempts")
	if ve.Actual != maxProtocolV3Attempts+1 || ve.Limit != maxProtocolV3Attempts {
		t.Fatalf("max_speculative_attempts actual=%d limit=%d", ve.Actual, ve.Limit)
	}

	// AllowedWitnesses < Quorum.TotalN -> ErrProtocolV3Quorum
	err = (ProtocolSpecV3{
		ProtocolID:   "p1",
		Participants: []Public{w1.pub, w2.pub},
		Stages: []StageSpec{{
			ID:               "s1",
			Quorum:           &WitnessQuorum{RequiredM: 2, TotalN: 3},
			AllowedWitnesses: []string{w1.pub.ID(), w2.pub.ID()},
		}},
	}).Validate()
	ve = assertValidationError(t, err, ErrProtocolV3Quorum, "stages[0].allowed_witnesses")
	if ve.Actual != 2 || ve.Limit != 3 {
		t.Fatalf("allowed_witnesses < total_n actual=%d limit=%d", ve.Actual, ve.Limit)
	}

	// Static SoD worker == witness -> ErrProtocolV3SoD
	err = (ProtocolSpecV3{
		ProtocolID:   "p1",
		Participants: []Public{w1.pub},
		Stages: []StageSpec{{
			ID:               "s1",
			AllowedWorkers:   []string{w1.pub.ID()},
			AllowedWitnesses: []string{w1.pub.ID()},
		}},
	}).Validate()
	assertValidationError(t, err, ErrProtocolV3SoD, "stages[0].allowed_witnesses[0]")

	// Cycle & unreachable stage
	assertValidationError(t, (ProtocolSpecV3{
		ProtocolID:  "p1",
		Stages:      []StageSpec{{ID: "s1", Entry: true}},
		Transitions: []TransitionRule{{From: "s1", To: "s1"}},
	}).Validate(), ErrProtocolV3Cycle, "transitions[0]")

	assertValidationError(t, (ProtocolSpecV3{
		ProtocolID: "p1",
		Stages:     []StageSpec{{ID: "s1", Entry: true}, {ID: "orphan"}},
	}).Validate(), ErrProtocolV3Unreachable, "stages")
}

func TestValidationErrorStageReportAndSpeculativeAndTranscript(t *testing.T) {
	worker, wit1, decider := v3NewActor(t), v3NewActor(t), v3NewActor(t)

	// 1. StageReport Summary > 4096 bytes -> ErrProtocolV3Transcript, Field=="summary", Actual==4150, Limit==4096.
	longSummary := strings.Repeat("s", 4150)
	_, err := SignStageReport(worker.id, StageReport{
		ProtocolID:  "proto-sr",
		StageID:     "stage-1",
		ModelFamily: "google",
		Digest:      Hash("out"),
		Summary:     longSummary,
		SubmittedAt: 100,
	})
	ve := assertValidationError(t, err, ErrProtocolV3Transcript, "summary")
	if ve.Actual != 4150 || ve.Limit != 4096 {
		t.Fatalf("SignStageReport summary actual=%d limit=%d, want 4150/4096", ve.Actual, ve.Limit)
	}
	if !strings.Contains(err.Error(), "4150") || !strings.Contains(err.Error(), "4096") {
		t.Fatalf("SignStageReport err = %q, want 4150 and 4096", err.Error())
	}

	err = VerifyStageReport(worker.pub, StageReport{
		ProtocolID:  "proto-sr",
		StageID:     "stage-1",
		WorkerID:    worker.pub.ID(),
		Digest:      Hash("out"),
		Summary:     longSummary,
		SubmittedAt: 100,
	})
	ve = assertValidationError(t, err, ErrProtocolV3Transcript, "summary")
	if ve.Actual != 4150 || ve.Limit != 4096 {
		t.Fatalf("VerifyStageReport summary actual=%d limit=%d, want 4150/4096", ve.Actual, ve.Limit)
	}

	// StageReport NUL summary, ModelFamily > 128, SubmittedAt <= 0, WorkerID mismatch.
	_, err = SignStageReport(worker.id, StageReport{
		ProtocolID:  "proto-sr",
		StageID:     "stage-1",
		Digest:      Hash("out"),
		Summary:     "bad\x00summary",
		SubmittedAt: 100,
	})
	assertValidationError(t, err, ErrProtocolV3Transcript, "summary")

	_, err = SignStageReport(worker.id, StageReport{
		ProtocolID:  "proto-sr",
		StageID:     "stage-1",
		ModelFamily: strings.Repeat("m", 129),
		Digest:      Hash("out"),
		SubmittedAt: 100,
	})
	ve = assertValidationError(t, err, ErrProtocolV3Transcript, "model_family")
	if ve.Actual != 129 || ve.Limit != 128 {
		t.Fatalf("StageReport model_family actual=%d limit=%d", ve.Actual, ve.Limit)
	}

	_, err = SignStageReport(worker.id, StageReport{
		ProtocolID:  "proto-sr",
		StageID:     "stage-1",
		Digest:      Hash("out"),
		SubmittedAt: 0,
	})
	assertValidationError(t, err, ErrProtocolV3Transcript, "submitted_at")

	_, err = SignStageReport(worker.id, StageReport{
		ProtocolID:  "proto-sr",
		StageID:     "stage-1",
		WorkerID:    wit1.pub.ID(),
		Digest:      Hash("out"),
		SubmittedAt: 100,
	})
	assertValidationError(t, err, ErrProtocolV3Signature, "worker_id")

	// 2. SpeculativeAttemptSet text-length & bounds checks.
	set, err := NewSpeculativeAttemptSet("proto-spec", "hedge", 2, []Public{worker.pub, decider.pub})
	if err != nil {
		t.Fatalf("NewSpeculativeAttemptSet: %v", err)
	}
	_, err = set.RegisterAttempt(worker.id, "a1", strings.Repeat("m", 129))
	ve = assertValidationError(t, err, ErrSpeculativeAttempt, "model_family")
	if ve.Actual != 129 || ve.Limit != 128 {
		t.Fatalf("RegisterAttempt model_family actual=%d limit=%d", ve.Actual, ve.Limit)
	}

	if _, err := set.RegisterAttempt(worker.id, "a1", "google"); err != nil {
		t.Fatal(err)
	}
	_, err = set.SubmitAttemptReport(worker.id, "a1", Hash("sol"), longSummary)
	ve = assertValidationError(t, err, ErrSpeculativeAttempt, "report_summary")
	if ve.Actual != 4150 || ve.Limit != 4096 {
		t.Fatalf("SubmitAttemptReport summary actual=%d limit=%d", ve.Actual, ve.Limit)
	}
	if _, err := set.SubmitAttemptReport(worker.id, "a1", Hash("sol"), "ok"); err != nil {
		t.Fatal(err)
	}
	_, err = set.CommitSpeculativeWinner(decider.id, "a1", longSummary, 100)
	ve = assertValidationError(t, err, ErrSpeculativeAttempt, "reason")
	if ve.Actual != 4150 || ve.Limit != 4096 {
		t.Fatalf("CommitSpeculativeWinner reason actual=%d limit=%d", ve.Actual, ve.Limit)
	}
	if _, err := set.RegisterAttempt(worker.id, "a2", "google"); err != nil {
		t.Fatal(err)
	}
	_, err = set.PruneSpeculativeLoser(decider.id, "a2", "", 101)
	assertValidationError(t, err, ErrSpeculativeAttempt, "reason")
	_, err = set.PruneSpeculativeLoser(decider.id, "a2", longSummary, 101)
	ve = assertValidationError(t, err, ErrSpeculativeAttempt, "reason")
	if ve.Actual != 4150 || ve.Limit != 4096 {
		t.Fatalf("PruneSpeculativeLoser reason actual=%d limit=%d", ve.Actual, ve.Limit)
	}

	// 3. VerifyProtocolV3Transcript review & stage diagnostics.
	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-tr-val",
		Nonce:        "n1",
		Participants: []Public{worker.pub, wit1.pub, decider.pub},
		Stages: []StageSpec{{
			ID:               "work",
			Entry:            true,
			Terminal:         true,
			Kind:             StageKindReview,
			AllowedWorkers:   []string{worker.pub.ID()},
			AllowedWitnesses: []string{wit1.pub.ID()},
			Quorum:           &WitnessQuorum{RequiredM: 1, TotalN: 1},
		}},
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := SignStageReport(worker.id, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "work",
		ModelFamily: "google",
		Digest:      Hash("work-out"),
		Summary:     "done",
		SubmittedAt: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	goodRev := v3SignedReviewForSpec(t, spec, wit1, "work", rep.Digest, "anthropic", SeverityAdvisory, true, 0.95, "ok")

	err = VerifyProtocolV3Transcript(spec, ProtocolV3Transcript{
		ProtocolID: "wrong-proto",
		Stages:     []StageExecution{{StageID: "work", Report: &rep, Reviews: []GradedReview{goodRev}, Status: QuorumAccepted}},
	})
	assertValidationError(t, err, ErrProtocolV3Transcript, "protocol_id")

	err = VerifyProtocolV3Transcript(spec, ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages:     []StageExecution{{StageID: "nonexistent"}},
	})
	assertValidationError(t, err, ErrProtocolV3Stage, "stages[0].stage_id")

	badChalRev := v3SignedReview(t, wit1, spec.ProtocolID, "work", rep.Digest, "anthropic", SeverityAdvisory, true, 0.95, "bad challenge")
	err = VerifyProtocolV3Transcript(spec, ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages:     []StageExecution{{StageID: "work", Report: &rep, Reviews: []GradedReview{badChalRev}, Status: QuorumAccepted}},
	})
	assertValidationError(t, err, ErrProtocolV3Review, "stages[0].reviews[0].challenge_digest")

	err = VerifyProtocolV3Transcript(spec, ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages:     []StageExecution{{StageID: "work", Report: &rep, Reviews: []GradedReview{goodRev}, Status: QuorumRejected}},
	})
	assertValidationError(t, err, ErrProtocolV3Transcript, "stages[0].status")
}
