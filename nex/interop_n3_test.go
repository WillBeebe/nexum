package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestN3InteropZeroFariImports enforces the core N3 invariant: Nexum must stay
// 100% language-neutral with zero imports of or module dependencies on Fari.
func TestN3InteropZeroFariImports(t *testing.T) {
	t.Parallel()

	modRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("filepath.Abs(..): %v", err)
	}
	goModBytes, err := os.ReadFile(filepath.Join(modRoot, "go.mod"))
	if err != nil {
		t.Fatalf("os.ReadFile(go.mod): %v", err)
	}
	if strings.Contains(strings.ToLower(string(goModBytes)), "fari") {
		t.Fatalf("go.mod must remain language-neutral without any fari dependency:\n%s", string(goModBytes))
	}

	fset := token.NewFileSet()
	var checkedFiles int
	err = filepath.WalkDir(modRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return fmt.Errorf("parse imports %s: %w", path, parseErr)
		}
		checkedFiles++
		for _, imp := range f.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(strings.ToLower(impPath), "fari") {
				return fmt.Errorf("%s imports forbidden language-specific package %q", path, impPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checkedFiles < 20 {
		t.Fatalf("expected >= 20 Go source files across nexum module, checked %d", checkedFiles)
	}
}

// TestN3SubmissionBoundaryRejectsMalformedWorkOutcomeBeforeSigning verifies
// that malformed WorkOutcome strings (such as "completed,park:true,summary:")
// are rejected fail-closed BEFORE cryptographic signing at StageReport,
// TaskTerminalBindingV3, ReviewSlotSettlement, and TaskResult boundaries.
func TestN3SubmissionBoundaryRejectsMalformedWorkOutcomeBeforeSigning(t *testing.T) {
	t.Parallel()

	const malformedPacked = WorkOutcome("completed,park:true,summary:")
	invalidOutcomes := []WorkOutcome{
		"",
		malformedPacked,
		"COMPLETED",
		" completed",
		"completed ",
		"completed\tpark:true",
		"completed\nsummary:",
		"unknown_outcome",
	}

	for _, bad := range invalidOutcomes {
		if ValidWorkOutcome(bad) {
			t.Fatalf("ValidWorkOutcome(%q) = true, want false", bad)
		}
		if err := ValidateWorkOutcome(bad); err == nil {
			t.Fatalf("ValidateWorkOutcome(%q) = nil, want error", bad)
		} else {
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Field != "work_outcome" {
				t.Fatalf("ValidateWorkOutcome(%q) error = %v, want ValidationError on field work_outcome", bad, err)
			}
		}
		if err := bad.Validate(); err == nil {
			t.Fatalf("WorkOutcome(%q).Validate() = nil, want error", bad)
		}
	}

	validWorkOutcomes := []WorkOutcome{
		WorkCompleted,
		WorkAttempted,
		WorkRejected,
		WorkFailedSafely,
		WorkViolated,
		WorkSpecDefect,
		WorkUnreported,
	}
	for _, good := range validWorkOutcomes {
		if !ValidWorkOutcome(good) {
			t.Fatalf("ValidWorkOutcome(%q) = false, want true", good)
		}
		if err := good.Validate(); err != nil {
			t.Fatalf("WorkOutcome(%q).Validate(): %v", good, err)
		}
	}

	for _, badTask := range []TaskOutcome{"", "accepted,park:true", "ACCEPTED", "pending"} {
		if ValidTaskOutcome(badTask) {
			t.Fatalf("ValidTaskOutcome(%q) = true, want false", badTask)
		}
		if err := ValidateTaskOutcome(badTask); err == nil {
			t.Fatalf("ValidateTaskOutcome(%q) = nil, want error", badTask)
		}
	}

	// TaskResult.Validate rejects empty/malformed TaskOutcome, invalid head/lease,
	// and malformed artifact slots before handoff construction or persistence.
	baseLease := TaskLease{
		GoalID:           Hash("goal-ok"),
		TaskID:           Hash("task-ok"),
		ProtocolID:       Hash("proto-ok"),
		WorkerID:         Hash("worker-1"),
		RequestID:        "req-1",
		Generation:       1,
		LeaseUntilHeight: 10,
	}
	goodResult := TaskResult{
		Lease:     baseLease,
		Head:      Hash("head-ok"),
		Outcome:   TaskAccepted,
		Artifacts: []TaskArtifact{{Slot: "out", Digest: Hash("artifact-ok")}},
	}
	if err := goodResult.Validate(); err != nil {
		t.Fatalf("goodResult.Validate(): %v", err)
	}
	for _, badRes := range []TaskResult{
		{Lease: baseLease, Head: Hash("h1"), Outcome: TaskOutcome("accepted,park:true,summary:")},
		{Lease: baseLease, Head: Hash("h2"), Outcome: ""},
		{Lease: baseLease, Head: Hash("h3"), Outcome: TaskOutcome("unknown")},
		{Lease: baseLease, Head: "not-a-digest", Outcome: TaskAccepted},
		{Lease: TaskLease{}, Head: Hash("h5"), Outcome: TaskAccepted},
	} {
		if err := badRes.Validate(); err == nil {
			t.Fatalf("TaskResult.Validate(%+v) = nil, want error", badRes)
		}
	}

	// 1. StageReport boundary: SignStageReport must reject BEFORE signing.
	w := newP2ATestWorld(t)
	badReport, err := SignStageReport(w.worker, StageReport{
		ProtocolID:  w.spec.ProtocolID,
		SpecDigest:  w.subject.SpecDigest,
		StageID:     "review",
		WorkerID:    w.workPub.ID(),
		ModelFamily: "gemini",
		Digest:      Hash("report-bad-outcome"),
		Summary:     "malformed packed work_outcome",
		WorkOutcome: malformedPacked,
		SubmittedAt: 1700001001,
	})
	if err == nil {
		t.Fatalf("SignStageReport with malformed WorkOutcome unexpectedly succeeded")
	}
	if len(badReport.Signature) != 0 {
		t.Fatalf("SignStageReport produced non-empty signature despite malformed WorkOutcome")
	}
	var reportVE *ValidationError
	if !errors.As(err, &reportVE) || reportVE.Field != "work_outcome" {
		t.Fatalf("SignStageReport error = %v, want ValidationError on field work_outcome", err)
	}

	// Valid WorkOutcome passes SignStageReport and VerifyStageReport; post-sign
	// mutation fails verification closed.
	goodReport, err := SignStageReport(w.worker, StageReport{
		ProtocolID:  w.spec.ProtocolID,
		SpecDigest:  w.subject.SpecDigest,
		StageID:     "review",
		WorkerID:    w.workPub.ID(),
		ModelFamily: "gemini",
		Digest:      Hash("report-good-outcome"),
		Summary:     "valid work_outcome",
		WorkOutcome: WorkCompleted,
		SubmittedAt: 1700001002,
	})
	if err != nil {
		t.Fatalf("SignStageReport(WorkCompleted): %v", err)
	}
	if err := VerifyStageReport(w.workPub, goodReport); err != nil {
		t.Fatalf("VerifyStageReport(WorkCompleted): %v", err)
	}
	tamperedReport := goodReport
	tamperedReport.WorkOutcome = malformedPacked
	if err := VerifyStageReport(w.workPub, tamperedReport); err == nil {
		t.Fatalf("VerifyStageReport accepted post-sign tampered WorkOutcome")
	}

	// 2. TaskTerminalBindingV3 boundary: SignTaskTerminalBindingV3 rejects BEFORE signing.
	f := buildN3InteropFixture(t, "boundary-term", 1)
	badTermInput := f.terminal
	badTermInput.Signature = nil
	badTermInput.WorkOutcome = malformedPacked
	badTerm, err := SignTaskTerminalBindingV3(f.auth, badTermInput)
	if err == nil {
		t.Fatalf("SignTaskTerminalBindingV3 with malformed WorkOutcome unexpectedly succeeded")
	}
	if len(badTerm.Signature) != 0 {
		t.Fatalf("SignTaskTerminalBindingV3 produced non-empty signature on malformed WorkOutcome")
	}

	badAcceptedTerm := f.terminal
	badAcceptedTerm.Signature = nil
	badAcceptedTerm.Outcome = TaskAccepted
	badAcceptedTerm.WorkOutcome = WorkAttempted
	if _, err := SignTaskTerminalBindingV3(f.auth, badAcceptedTerm); err == nil {
		t.Fatalf("SignTaskTerminalBindingV3 allowed TaskAccepted with WorkOutcome=%q", WorkAttempted)
	}

	// Empty WorkOutcome on TaskAccepted terminal binding fails TaskTerminalBinding/BuildTaskHandoffV3.
	emptyAcceptedTerm := f.terminal
	emptyAcceptedTerm.Signature = nil
	emptyAcceptedTerm.WorkOutcome = ""
	if signedEmpty, err := SignTaskTerminalBindingV3(f.auth, emptyAcceptedTerm); err == nil {
		if _, hErr := BuildTaskHandoffV3(f.task, f.claim, f.spec, f.transcript, signedEmpty, &f.sodProof, f.sodCtx); hErr == nil {
			t.Fatalf("BuildTaskHandoffV3 allowed TaskAccepted with empty WorkOutcome")
		}
	}

	// 3. ReviewSlotSession.BuildSettlement & SignReviewSlotSettlement boundaries
	// reject malformed WorkOutcome BEFORE building/signing settlement.
	sess, err := NewReviewSlotSession(w.authPub, w.subject)
	if err != nil {
		t.Fatalf("NewReviewSlotSession: %v", err)
	}
	trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
	trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
	_ = sess.ApplyTransition(trA)
	_ = sess.ApplyTransition(trB)
	vA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.96, "ok")
	vB := mustSignSlotVerdict(t, w.revB, w.subject, trB, "openai", SeverityAdvisory, true, 0.95, "ok")
	_, _ = sess.SubmitVerdict(vA)
	_, _ = sess.SubmitVerdict(vB)

	if _, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
		Spec:              &w.spec,
		WorkerPublic:      &w.workPub,
		Report:            &w.report,
		WorkOutcome:       malformedPacked,
		FinalizedAtHeight: 50,
	}); err == nil {
		t.Fatalf("BuildSettlement accepted malformed WorkOutcome")
	}

	if _, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
		Spec:              &w.spec,
		WorkerPublic:      &w.workPub,
		Report:            &w.report,
		Outcome:           TaskOutcome("accepted,summary:"),
		FinalizedAtHeight: 50,
	}); err == nil {
		t.Fatalf("BuildSettlement accepted malformed TaskOutcome")
	}

	// Report self-reporting WorkAttempted cannot settle as TaskAccepted.
	attemptedReport, err := SignStageReport(w.worker, StageReport{
		ProtocolID:  w.spec.ProtocolID,
		SpecDigest:  w.subject.SpecDigest,
		StageID:     "review",
		WorkerID:    w.workPub.ID(),
		ModelFamily: "gemini",
		Digest:      w.report.Digest,
		Summary:     "incomplete attempt",
		WorkOutcome: WorkAttempted,
		SubmittedAt: 1700001003,
	})
	if err != nil {
		t.Fatalf("SignStageReport(WorkAttempted): %v", err)
	}
	if _, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
		Spec:              &w.spec,
		WorkerPublic:      &w.workPub,
		Report:            &attemptedReport,
		Outcome:           TaskAccepted,
		WorkOutcome:       WorkCompleted,
		FinalizedAtHeight: 50,
	}); err == nil {
		t.Fatalf("BuildSettlement allowed TaskAccepted with StageReport WorkOutcome=%q", WorkAttempted)
	}

	// Direct SignReviewSlotSettlement rejects malformed WorkOutcome BEFORE signing.
	validSettlement, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
		Spec:              &w.spec,
		WorkerPublic:      &w.workPub,
		Report:            &w.report,
		FinalizedAtHeight: 50,
	})
	if err != nil {
		t.Fatalf("BuildSettlement(valid): %v", err)
	}
	tamperSettle := cloneReviewSlotSettlement(validSettlement)
	tamperSettle.Signature = nil
	tamperSettle.TerminalResult.WorkOutcome = malformedPacked
	badSignedSettle, err := SignReviewSlotSettlement(w.auth, tamperSettle)
	if err == nil {
		t.Fatalf("SignReviewSlotSettlement accepted malformed WorkOutcome")
	}
	if len(badSignedSettle.Signature) != 0 {
		t.Fatalf("SignReviewSlotSettlement produced signature on malformed WorkOutcome")
	}
}

// TestN3OldV370EvidenceRemainsUnchanged verifies backwards compatibility with
// v3.7.0 canonical evidence formats: StageReport with omitted "work_outcome"
// preserves identical canonical JSON bytes, digests, signatures, and offline
// verification across TaskHandoffV3, ProtocolV3EvidenceBundle, and ReviewSlotSettlement.
func TestN3OldV370EvidenceRemainsUnchanged(t *testing.T) {
	t.Parallel()

	f := buildN3InteropFixture(t, "v370-compat", 1)

	// Build a pure v3.7.0 StageReport (WorkOutcome omitted == "").
	legacyReport, err := SignStageReport(f.worker, StageReport{
		ProtocolID:  f.spec.ProtocolID,
		SpecDigest:  f.specDigest,
		StageID:     "verify",
		WorkerID:    f.workerPub.ID(),
		ModelFamily: "family-worker",
		Digest:      f.proofRef.Digest,
		Summary:     "v3.7.0 style report without work_outcome",
		SubmittedAt: 1700000500,
	})
	if err != nil {
		t.Fatalf("SignStageReport(v3.7.0): %v", err)
	}
	rawReport, err := EncodeCanonicalJSON(legacyReport, 1<<20)
	if err != nil {
		t.Fatalf("EncodeCanonicalJSON(StageReport): %v", err)
	}
	if bytes.Contains(rawReport, []byte(`"work_outcome"`)) {
		t.Fatalf("legacy StageReport JSON must omit empty work_outcome: %s", string(rawReport))
	}

	// Reconstruct the exact v3.7.0 JSON wire shape (no "work_outcome" field) and
	// re-sign from decoded JSON to prove byte-for-byte signature/digest invariance.
	var rawObj map[string]any
	if err := json.Unmarshal(rawReport, &rawObj); err != nil {
		t.Fatalf("json.Unmarshal(rawReport): %v", err)
	}
	delete(rawObj, "signature")
	withoutSig, _ := EncodeCanonicalJSON(rawObj, 1<<20)
	var wireParsed StageReport
	if err := DecodeStrictJSON(withoutSig, 1<<20, &wireParsed); err != nil {
		t.Fatalf("DecodeStrictJSON(v3.7.0 StageReport): %v", err)
	}
	resignedLegacy, err := SignStageReport(f.worker, wireParsed)
	if err != nil {
		t.Fatalf("SignStageReport(resigned legacy): %v", err)
	}
	resignedBytes, _ := EncodeCanonicalJSON(resignedLegacy, 1<<20)
	if !bytes.Equal(rawReport, resignedBytes) {
		t.Fatalf("v3.7.0 StageReport canonical bytes drifted:\ngot:  %s\nwant: %s", resignedBytes, rawReport)
	}

	legacyTranscript := ProtocolV3Transcript{
		ProtocolID: f.spec.ProtocolID,
		Stages: []StageExecution{
			{
				StageID: "verify",
				Report:  &legacyReport,
				Reviews: f.reviews,
				Status:  QuorumAccepted,
			},
		},
	}
	legacyTrDigest, err := ComputeProtocolV3TranscriptDigest(f.spec, legacyTranscript)
	if err != nil {
		t.Fatalf("ComputeProtocolV3TranscriptDigest(v3.7.0): %v", err)
	}
	legacyTerm, err := SignTaskTerminalBindingV3(f.auth, TaskTerminalBindingV3{
		GoalID:               f.goalID,
		TaskID:               f.task.ID(),
		AuthorityID:          f.authPub.ID(),
		WorkerID:             f.workerPub.ID(),
		ProtocolID:           f.spec.ProtocolID,
		SpecDigest:           f.specDigest,
		TranscriptDigest:     legacyTrDigest,
		Generation:           1,
		FinalizedAtHeight:    88,
		SelectedStageID:      "verify",
		SelectedReportDigest: legacyReport.Digest,
		WorkOutcome:          WorkCompleted,
		ResolutionOutcome:    "accept",
		Outcome:              TaskAccepted,
		ProtocolPhase:        "complete",
		Disposition:          DispositionContinue,
		Manifest:             &f.manifest,
		Artifacts:            []TaskArtifact{{Slot: f.slot, Digest: f.proofRef.Digest}},
		ReasonHash:           Hash("legacy-accepted"),
		RequireCausalSoD:     true,
		SoDPolicyDigest:      f.sodCtx.ExpectedPolicyDigest,
	})
	if err != nil {
		t.Fatalf("SignTaskTerminalBindingV3(v3.7.0): %v", err)
	}
	legacyHandoff, err := BuildTaskHandoffV3(f.task, f.claim, f.spec, legacyTranscript, legacyTerm, &f.sodProof, f.sodCtx)
	if err != nil {
		t.Fatalf("BuildTaskHandoffV3(v3.7.0): %v", err)
	}
	rawHandoff, err := EncodeTaskHandoffV3Canonical(legacyHandoff)
	if err != nil {
		t.Fatalf("EncodeTaskHandoffV3Canonical(v3.7.0): %v", err)
	}
	decodedHandoff, err := DecodeTaskHandoffV3Strict(rawHandoff)
	if err != nil {
		t.Fatalf("DecodeTaskHandoffV3Strict(v3.7.0): %v", err)
	}
	pins := TaskHandoffV3Pins{
		ExpectedTaskID:     f.task.ID(),
		ExpectedResultHash: Hash(legacyHandoff.Result),
		ExpectedGoalID:     f.goalID,
		ExpectedAuthority:  f.authPub.ID(),
		ExpectedSpecDigest: f.specDigest,
		MinGeneration:      1,
		SoDContext:         f.sodCtx,
	}
	if _, _, err := VerifyTaskHandoffV3(decodedHandoff, pins); err != nil {
		t.Fatalf("VerifyTaskHandoffV3(v3.7.0 legacy report): %v", err)
	}
	if err := VerifyRequiredMethod(decodedHandoff, pins, f.criteriaHash, f.methodHash, f.slot, bytes.NewReader(f.proofBytes)); err != nil {
		t.Fatalf("VerifyRequiredMethod(v3.7.0 legacy report): %v", err)
	}

	// Verify standalone ProtocolV3EvidenceBundle with v3.7.0 legacy report verifies offline.
	bundle, err := BuildProtocolV3EvidenceBundle(f.authPub, f.spec, legacyTranscript, legacyTerm, &f.sodProof, f.sodCtx)
	if err != nil {
		t.Fatalf("BuildProtocolV3EvidenceBundle(v3.7.0): %v", err)
	}
	if _, err := VerifyProtocolV3EvidenceBundle(bundle, ProtocolV3EvidencePins{
		ExpectedProtocolID: f.spec.ProtocolID,
		ExpectedAuthority:  f.authPub.ID(),
		ExpectedSpecDigest: f.specDigest,
		SoDContext:         f.sodCtx,
	}); err != nil {
		t.Fatalf("VerifyProtocolV3EvidenceBundle(v3.7.0): %v", err)
	}

	// Verify v3.7.0-style StageReport (WorkOutcome == "") inside ReviewSlotSettlement verifies cleanly.
	w := newP2ATestWorld(t)
	sess, _ := NewReviewSlotSession(w.authPub, w.subject)
	trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
	trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
	_ = sess.ApplyTransition(trA)
	_ = sess.ApplyTransition(trB)
	_, _ = sess.SubmitVerdict(mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.96, "v370 ok"))
	_, _ = sess.SubmitVerdict(mustSignSlotVerdict(t, w.revB, w.subject, trB, "openai", SeverityAdvisory, true, 0.95, "v370 ok"))
	settle, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
		Spec:              &w.spec,
		WorkerPublic:      &w.workPub,
		Report:            &w.report,
		FinalizedAtHeight: 99,
	})
	if err != nil {
		t.Fatalf("BuildSettlement(v3.7.0 legacy report): %v", err)
	}
	res, err := VerifyReviewSlotSettlement(settle, ReviewSlotSettlementPins{
		ExpectedAuthority: w.authPub.ID(),
		ExpectedTaskID:    w.task.ID(),
	})
	if err != nil || res.Outcome != TaskAccepted {
		t.Fatalf("VerifyReviewSlotSettlement(v3.7.0 legacy report) = %+v, err=%v", res, err)
	}
}

type n3ReplayProofDoc struct {
	Schema         string `json:"schema"`
	MethodHash     string `json:"method_hash"`
	GoalID         string `json:"goal_id"`
	TaskID         string `json:"task_id"`
	AuthorityID    string `json:"authority_id"`
	WorkGeneration uint64 `json:"work_generation"`
	Provisional    bool   `json:"provisional"`
	StateDigest    string `json:"state_digest"`
}

func verifyN3ReplayProofSemantic(raw []byte, expectedMethodHash, expectedGoalID, expectedTaskID, expectedAuthority string, minGen uint64) error {
	var doc n3ReplayProofDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("decode replay proof: %w", err)
	}
	if doc.Schema != "org.example.replay-evidence/v1" {
		return fmt.Errorf("unexpected schema %q", doc.Schema)
	}
	if doc.Provisional {
		return errors.New("provisional replay preview cannot satisfy authorization")
	}
	if doc.MethodHash != expectedMethodHash {
		return fmt.Errorf("method_hash mismatch: got %s, want %s", doc.MethodHash, expectedMethodHash)
	}
	if doc.GoalID != expectedGoalID {
		return fmt.Errorf("goal_id mismatch: got %s, want %s", doc.GoalID, expectedGoalID)
	}
	if doc.TaskID != expectedTaskID {
		return fmt.Errorf("task_id mismatch: got %s, want %s", doc.TaskID, expectedTaskID)
	}
	if doc.AuthorityID != expectedAuthority {
		return fmt.Errorf("authority_id mismatch: got %s, want %s", doc.AuthorityID, expectedAuthority)
	}
	if doc.WorkGeneration < minGen || doc.WorkGeneration == 0 {
		return fmt.Errorf("generation %d below minimum %d", doc.WorkGeneration, minGen)
	}
	if doc.StateDigest == "" {
		return errors.New("empty state_digest")
	}
	return nil
}

type n3InteropFixture struct {
	goalID       string
	criteriaHash string
	methodHash   string
	slot         string

	auth      Identity
	authPub   Public
	worker    Identity
	workerPub Public
	rev1      Identity
	rev1Pub   Public
	rev2      Identity
	rev2Pub   Public
	outsider  Identity
	outsiderP Public

	task       TaskSpec
	spec       ProtocolSpecV3
	specDigest string
	claim      TaskClaimV3
	report     StageReport
	reviews    []GradedReview
	transcript ProtocolV3Transcript
	proofBytes []byte
	proofRef   ArtifactRef
	manifest   EvidenceManifest
	sodPolicy  CausalSoDPolicy
	sodCtx     TrustedSoDContextV3
	sodProof   CausalSoDProofBundle
	terminal   TaskTerminalBindingV3
	handoff    TaskHandoffV3
	pins       TaskHandoffV3Pins
}

func buildN3InteropFixture(t *testing.T, nonce string, gen uint64) n3InteropFixture {
	t.Helper()

	auth, authPub := v31NewIdentity(t)
	worker, workerPub := v31NewIdentity(t)
	rev1, rev1Pub := v31NewIdentity(t)
	rev2, rev2Pub := v31NewIdentity(t)
	outsider, outsiderP := v31NewIdentity(t)

	goalID := Hash("n3-goal-" + nonce)
	criteriaHash := Hash("n3-criteria-" + nonce)
	methodHash := Hash("org.example.replay-evidence/v1")
	slot := "replay_proof"
	acceptHash := Hash([4]string{"nex/required-method/v1", criteriaHash, methodHash, slot})

	task := TaskSpec{
		GoalID:            goalID,
		Nonce:             nonce,
		Purpose:           "Language-neutral N3 required-method verification",
		Scope:             "org.example/n3/" + nonce,
		SpecificationHash: Hash("spec-" + nonce),
		AcceptanceHash:    acceptHash,
		FailurePolicyHash: Hash("fail-" + nonce),
		Authority:         authPub,
		Outputs:           []string{slot},
		FailureOutputs:    []string{"failure"},
	}

	quorum := WitnessQuorum{
		RequiredM:                2,
		TotalN:                   2,
		RequiredFamilies:         2,
		RequireStrictCrossFamily: true,
	}
	policy := GradedReviewPolicy{
		MaxAllowedMajor: 0,
		BlockOnCritical: true,
		MinAverageScore: 0.75,
	}
	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   Hash("proto-" + nonce),
		Nonce:        nonce,
		Purpose:      task.Purpose,
		Participants: []Public{authPub, workerPub, rev1Pub, rev2Pub},
		Stages: []StageSpec{
			{
				ID:               "verify",
				Entry:            true,
				Terminal:         true,
				Kind:             StageKindWork,
				AllowedWorkers:   []string{workerPub.ID()},
				AllowedWitnesses: []string{rev1Pub.ID(), rev2Pub.ID()},
				Quorum:           &quorum,
				ReviewPolicy:     &policy,
			},
		},
		ReviewPolicy: policy,
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatalf("spec.Digest: %v", err)
	}

	proofDoc := n3ReplayProofDoc{
		Schema:         "org.example.replay-evidence/v1",
		MethodHash:     methodHash,
		GoalID:         goalID,
		TaskID:         task.ID(),
		AuthorityID:    authPub.ID(),
		WorkGeneration: gen,
		Provisional:    false,
		StateDigest:    Hash("terminal-state-" + nonce),
	}
	proofBytes, err := json.Marshal(proofDoc)
	if err != nil {
		t.Fatalf("json.Marshal(proofDoc): %v", err)
	}
	proofSum := sha256.Sum256(proofBytes)
	proofRef := ArtifactRef{
		Digest:    hex.EncodeToString(proofSum[:]),
		Size:      uint64(len(proofBytes)),
		MediaType: "application/json",
	}

	sodPolicy := CausalSoDPolicy{
		RequireCrossFamilyAllStages:     true,
		RequireCrossFamilyRemediation:   true,
		RequireAccordProofForAccordKind: true,
		TrustedAuthorizers: map[string]ed25519.PublicKey{
			authPub.ID(): authPub.Signing,
		},
	}
	sodDigest, err := ComputeSoDPolicyDigest(sodPolicy)
	if err != nil {
		t.Fatalf("ComputeSoDPolicyDigest: %v", err)
	}
	sodCtx := TrustedSoDContextV3{
		RequireCausalSoD:     true,
		PolicyOverride:       &sodPolicy,
		ExpectedPolicyDigest: sodDigest,
	}

	graph, err := NewCausalSoDGraph(
		[]ActorIdentity{
			{ID: authPub.ID(), PubKey: authPub.Signing, ModelFamily: "family-authority", ConvID: "conv-auth-" + nonce, IsCoordinator: true},
			{ID: workerPub.ID(), PubKey: workerPub.Signing, ModelFamily: "family-worker", ConvID: "conv-work-" + nonce},
			{ID: rev1Pub.ID(), PubKey: rev1Pub.Signing, ModelFamily: "family-alpha", ConvID: "conv-rev1-" + nonce},
			{ID: rev2Pub.ID(), PubKey: rev2Pub.Signing, ModelFamily: "family-beta", ConvID: "conv-rev2-" + nonce},
		},
		[]StageArtifactEvent{
			{
				StageID:    "verify",
				Generation: int(gen),
				WorkerID:   workerPub.ID(),
				Reviewers:  []string{rev1Pub.ID(), rev2Pub.ID()},
			},
		},
		nil,
		sodPolicy,
	)
	if err != nil {
		t.Fatalf("NewCausalSoDGraph: %v", err)
	}
	sodProof, err := graph.ExportProofBundle()
	if err != nil {
		t.Fatalf("graph.ExportProofBundle: %v", err)
	}

	report, err := SignStageReport(worker, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "verify",
		WorkerID:    workerPub.ID(),
		ModelFamily: "family-worker",
		Digest:      proofRef.Digest,
		Summary:     "deterministic replay evidence committed",
		WorkOutcome: WorkCompleted,
		SubmittedAt: 1700002000,
	})
	if err != nil {
		t.Fatalf("SignStageReport: %v", err)
	}

	chDigest, err := ComputeReviewChallengeDigest(spec, "verify", report.Digest)
	if err != nil {
		t.Fatalf("ComputeReviewChallengeDigest: %v", err)
	}
	r1, err := SignGradedReview(rev1, GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         "verify",
		TargetDigest:    report.Digest,
		ModelFamily:     "family-alpha",
		Severity:        SeverityAdvisory,
		Approve:         true,
		Score:           0.98,
		Assessment:      "alpha verified replay commitment",
		ChallengeDigest: chDigest,
	})
	if err != nil {
		t.Fatalf("SignGradedReview(1): %v", err)
	}
	r2, err := SignGradedReview(rev2, GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         "verify",
		TargetDigest:    report.Digest,
		ModelFamily:     "family-beta",
		Severity:        SeverityMinor,
		Approve:         true,
		Score:           0.94,
		Assessment:      "beta verified replay commitment",
		ChallengeDigest: chDigest,
	})
	if err != nil {
		t.Fatalf("SignGradedReview(2): %v", err)
	}

	transcript := ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []StageExecution{
			{
				StageID: "verify",
				Report:  &report,
				Reviews: []GradedReview{r1, r2},
				Status:  QuorumAccepted,
			},
		},
	}
	trDigest, err := ComputeProtocolV3TranscriptDigest(spec, transcript)
	if err != nil {
		t.Fatalf("ComputeProtocolV3TranscriptDigest: %v", err)
	}

	claim, err := SignTaskClaimV3(auth, TaskClaimV3{
		GoalID:             goalID,
		TaskID:             task.ID(),
		AuthorityID:        authPub.ID(),
		WorkerID:           workerPub.ID(),
		RequestID:          "req-" + nonce,
		ProtocolID:         spec.ProtocolID,
		SpecDigest:         specDigest,
		ExpectedGeneration: gen - 1,
		Generation:         gen,
		LeaseUntilHeight:   200,
		RequireCausalSoD:   true,
		SoDPolicyDigest:    sodDigest,
	})
	if err != nil {
		t.Fatalf("SignTaskClaimV3: %v", err)
	}

	manifest := EvidenceManifest{
		Inputs:     []NamedArtifact{{Name: "source", Ref: testArtifactRef("source-" + nonce)}},
		Outputs:    []NamedArtifact{{Name: slot, Ref: proofRef}},
		MethodHash: methodHash,
		Claims:     []string{Hash("claim:n3-" + nonce)},
	}
	terminal, err := SignTaskTerminalBindingV3(auth, TaskTerminalBindingV3{
		GoalID:               goalID,
		TaskID:               task.ID(),
		AuthorityID:          authPub.ID(),
		WorkerID:             workerPub.ID(),
		ProtocolID:           spec.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     trDigest,
		Generation:           gen,
		FinalizedAtHeight:    120,
		SelectedStageID:      "verify",
		SelectedReportDigest: report.Digest,
		WorkOutcome:          WorkCompleted,
		ResolutionOutcome:    "accept",
		Outcome:              TaskAccepted,
		ProtocolPhase:        "complete",
		Disposition:          DispositionContinue,
		Manifest:             &manifest,
		Artifacts:            []TaskArtifact{{Slot: slot, Digest: proofRef.Digest}},
		ReasonHash:           Hash("accepted-" + nonce),
		RequireCausalSoD:     true,
		SoDPolicyDigest:      sodDigest,
	})
	if err != nil {
		t.Fatalf("SignTaskTerminalBindingV3: %v", err)
	}

	handoff, err := BuildTaskHandoffV3(task, claim, spec, transcript, terminal, &sodProof, sodCtx)
	if err != nil {
		t.Fatalf("BuildTaskHandoffV3: %v", err)
	}
	pins := TaskHandoffV3Pins{
		ExpectedTaskID:     task.ID(),
		ExpectedResultHash: Hash(handoff.Result),
		ExpectedGoalID:     goalID,
		ExpectedAuthority:  authPub.ID(),
		ExpectedSpecDigest: specDigest,
		MinGeneration:      gen,
		SoDContext:         sodCtx,
	}

	return n3InteropFixture{
		goalID:       goalID,
		criteriaHash: criteriaHash,
		methodHash:   methodHash,
		slot:         slot,
		auth:         auth,
		authPub:      authPub,
		worker:       worker,
		workerPub:    workerPub,
		rev1:         rev1,
		rev1Pub:      rev1Pub,
		rev2:         rev2,
		rev2Pub:      rev2Pub,
		outsider:     outsider,
		outsiderP:    outsiderP,
		task:         task,
		spec:         spec,
		specDigest:   specDigest,
		claim:        claim,
		report:       report,
		reviews:      []GradedReview{r1, r2},
		transcript:   transcript,
		proofBytes:   proofBytes,
		proofRef:     proofRef,
		manifest:     manifest,
		sodPolicy:    sodPolicy,
		sodCtx:       sodCtx,
		sodProof:     sodProof,
		terminal:     terminal,
		handoff:      handoff,
		pins:         pins,
	}
}

// TestN3LanguageNeutralRequiredMethodReplayProofMatrix exercises end-to-end
// language-neutral N3 required-method replay verification and fail-closed
// rejection across tamper, subject/method/generation mismatch, dissent,
// reviewer independence, and provisional preview attack vectors.
func TestN3LanguageNeutralRequiredMethodReplayProofMatrix(t *testing.T) {
	t.Parallel()

	t.Run("happy_path_verified_offline", func(t *testing.T) {
		f := buildN3InteropFixture(t, "happy-1", 1)
		if err := VerifyRequiredMethod(f.handoff, f.pins, f.criteriaHash, f.methodHash, f.slot, bytes.NewReader(f.proofBytes)); err != nil {
			t.Fatalf("VerifyRequiredMethod: %v", err)
		}
		if err := verifyN3ReplayProofSemantic(f.proofBytes, f.methodHash, f.goalID, f.task.ID(), f.authPub.ID(), 1); err != nil {
			t.Fatalf("verifyN3ReplayProofSemantic: %v", err)
		}
	})

	t.Run("happy_path_with_review_slots_and_sod", func(t *testing.T) {
		f := buildN3InteropFixture(t, "happy-slots", 1)
		subj, err := SignReviewSubject(f.auth, ReviewSubject{
			GoalID:               f.goalID,
			TaskID:               f.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           f.spec.ProtocolID,
			SpecDigest:           f.specDigest,
			StageID:              "verify",
			WorkerID:             f.workerPub.ID(),
			WorkerModelFamily:    "family-worker",
			SelectedReportDigest: f.report.Digest,
			ReviewInputManifest:  f.manifest,
			Slots:                []ReviewSlotSpec{{SlotID: "slot-1"}, {SlotID: "slot-2"}},
			Quorum:               *f.spec.Stages[0].Quorum,
			ReviewPolicy:         f.spec.ReviewPolicy,
			RequireCausalSoD:     true,
			SoDPolicyDigest:      f.sodCtx.ExpectedPolicyDigest,
			EligiblePrincipals: []ReviewEligiblePrincipal{
				{Principal: f.rev1Pub, ModelFamily: "family-alpha"},
				{Principal: f.rev2Pub, ModelFamily: "family-beta"},
			},
		})
		if err != nil {
			t.Fatalf("SignReviewSubject: %v", err)
		}
		sess, err := NewReviewSlotSession(f.authPub, subj)
		if err != nil {
			t.Fatalf("NewReviewSlotSession: %v", err)
		}
		tr1 := mustSignInitialAssignment(t, f.auth, subj, "slot-1", f.rev1Pub)
		tr2 := mustSignInitialAssignment(t, f.auth, subj, "slot-2", f.rev2Pub)
		_ = sess.ApplyTransition(tr1)
		_ = sess.ApplyTransition(tr2)
		_, _ = sess.SubmitVerdict(mustSignSlotVerdict(t, f.rev1, subj, tr1, "family-alpha", SeverityAdvisory, true, 0.97, "verified alpha"))
		_, _ = sess.SubmitVerdict(mustSignSlotVerdict(t, f.rev2, subj, tr2, "family-beta", SeverityMinor, true, 0.93, "verified beta"))

		settle, err := sess.BuildSettlement(f.auth, ReviewSlotSettlementParams{
			Spec:              &f.spec,
			WorkerPublic:      &f.workerPub,
			Report:            &f.report,
			SoDProof:          &f.sodProof,
			SoDContext:        f.sodCtx,
			OutputManifest:    &f.manifest,
			Outcome:           TaskAccepted,
			WorkOutcome:       WorkCompleted,
			Artifacts:         []TaskArtifact{{Slot: f.slot, Digest: f.proofRef.Digest}},
			FinalizedAtHeight: 120,
		})
		if err != nil {
			t.Fatalf("BuildSettlement: %v", err)
		}
		res, err := VerifyReviewSlotSettlement(settle, ReviewSlotSettlementPins{
			ExpectedAuthority: f.authPub.ID(),
			ExpectedTaskID:    f.task.ID(),
			SoDContext:        f.sodCtx,
		})
		if err != nil {
			t.Fatalf("VerifyReviewSlotSettlement: %v", err)
		}
		if res.Outcome != TaskAccepted || !res.SoDVerified {
			t.Fatalf("unexpected settlement verification: %+v", res)
		}
	})

	t.Run("tampered_proof_fails_closed", func(t *testing.T) {
		f := buildN3InteropFixture(t, "tamper-proof", 1)
		tampered := append([]byte(nil), f.proofBytes...)
		tampered[len(tampered)-2] ^= 0x01
		if err := VerifyRequiredMethod(f.handoff, f.pins, f.criteriaHash, f.methodHash, f.slot, bytes.NewReader(tampered)); err == nil {
			t.Fatalf("VerifyRequiredMethod accepted tampered proof bytes")
		}
		if err := VerifyRequiredMethod(f.handoff, f.pins, f.criteriaHash, f.methodHash, f.slot, nil); err == nil {
			t.Fatalf("VerifyRequiredMethod accepted nil proof reader")
		}
	})

	t.Run("tampered_subject_fails_closed", func(t *testing.T) {
		f := buildN3InteropFixture(t, "tamper-subject", 1)
		other := buildN3InteropFixture(t, "tamper-subject-other", 1)

		for name, pins := range map[string]TaskHandoffV3Pins{
			"wrong_task":       {ExpectedTaskID: other.task.ID(), ExpectedResultHash: f.pins.ExpectedResultHash, SoDContext: f.sodCtx},
			"wrong_goal":       {ExpectedTaskID: f.task.ID(), ExpectedResultHash: f.pins.ExpectedResultHash, ExpectedGoalID: other.goalID, SoDContext: f.sodCtx},
			"wrong_authority":  {ExpectedTaskID: f.task.ID(), ExpectedResultHash: f.pins.ExpectedResultHash, ExpectedAuthority: other.authPub.ID(), SoDContext: f.sodCtx},
			"wrong_spec":       {ExpectedTaskID: f.task.ID(), ExpectedResultHash: f.pins.ExpectedResultHash, ExpectedSpecDigest: other.specDigest, SoDContext: f.sodCtx},
			"wrong_resultHash": {ExpectedTaskID: f.task.ID(), ExpectedResultHash: Hash("forged-result"), SoDContext: f.sodCtx},
		} {
			if err := VerifyRequiredMethod(f.handoff, pins, f.criteriaHash, f.methodHash, f.slot, bytes.NewReader(f.proofBytes)); err == nil {
				t.Fatalf("%s: expected VerifyRequiredMethod to fail closed", name)
			}
		}

		// Cross-task substitution: valid proof bytes from task other fail against f's task pins.
		if err := verifyN3ReplayProofSemantic(other.proofBytes, f.methodHash, f.goalID, f.task.ID(), f.authPub.ID(), 1); err == nil {
			t.Fatalf("semantic proof verifier accepted cross-task proof substitution")
		}
	})

	t.Run("tampered_method_fails_closed", func(t *testing.T) {
		f := buildN3InteropFixture(t, "tamper-method", 1)
		if err := VerifyRequiredMethod(f.handoff, f.pins, Hash("wrong-criteria"), f.methodHash, f.slot, bytes.NewReader(f.proofBytes)); err == nil {
			t.Fatalf("VerifyRequiredMethod accepted wrong criteriaHash")
		}
		if err := VerifyRequiredMethod(f.handoff, f.pins, f.criteriaHash, Hash("org.example.other-method/v9"), f.slot, bytes.NewReader(f.proofBytes)); err == nil {
			t.Fatalf("VerifyRequiredMethod accepted wrong methodHash")
		}
		if err := VerifyRequiredMethod(f.handoff, f.pins, f.criteriaHash, f.methodHash, "wrong_slot", bytes.NewReader(f.proofBytes)); err == nil {
			t.Fatalf("VerifyRequiredMethod accepted wrong slot")
		}
		// Proof claiming wrong method fails semantic verifier.
		wrongMethodDoc := n3ReplayProofDoc{
			Schema:         "org.example.replay-evidence/v1",
			MethodHash:     Hash("org.example.untrusted/v0"),
			GoalID:         f.goalID,
			TaskID:         f.task.ID(),
			AuthorityID:    f.authPub.ID(),
			WorkGeneration: 1,
			StateDigest:    Hash("s1"),
		}
		rawWrongMethod, _ := json.Marshal(wrongMethodDoc)
		if err := verifyN3ReplayProofSemantic(rawWrongMethod, f.methodHash, f.goalID, f.task.ID(), f.authPub.ID(), 1); err == nil {
			t.Fatalf("semantic proof verifier accepted wrong method_hash inside payload")
		}
	})

	t.Run("tampered_generation_fails_closed", func(t *testing.T) {
		f := buildN3InteropFixture(t, "tamper-gen", 1)
		higherGenPins := f.pins
		higherGenPins.MinGeneration = 2
		if err := VerifyRequiredMethod(f.handoff, higherGenPins, f.criteriaHash, f.methodHash, f.slot, bytes.NewReader(f.proofBytes)); err == nil {
			t.Fatalf("VerifyRequiredMethod accepted gen=1 handoff when MinGeneration=2")
		}

		// Forged Terminal binding claiming generation=2 on gen=1 Claim fails Build/Verify.
		forgedTerm := f.terminal
		forgedTerm.Generation = 2
		forgedTerm.Signature = nil
		forgedTerm, err := SignTaskTerminalBindingV3(f.auth, forgedTerm)
		if err != nil {
			t.Fatalf("SignTaskTerminalBindingV3(forged gen): %v", err)
		}
		if _, err := BuildTaskHandoffV3(f.task, f.claim, f.spec, f.transcript, forgedTerm, &f.sodProof, f.sodCtx); err == nil {
			t.Fatalf("BuildTaskHandoffV3 accepted Claim.Generation != Terminal.Generation")
		}

		// Semantic verifier rejects proof generated for old generation.
		if err := verifyN3ReplayProofSemantic(f.proofBytes, f.methodHash, f.goalID, f.task.ID(), f.authPub.ID(), 2); err == nil {
			t.Fatalf("semantic proof verifier accepted stale generation proof")
		}
	})

	t.Run("dissent_cannot_be_bypassed", func(t *testing.T) {
		f := buildN3InteropFixture(t, "dissent", 1)
		chDigest, _ := ComputeReviewChallengeDigest(f.spec, "verify", f.report.Digest)
		dissentRev, err := SignGradedReview(f.rev2, GradedReview{
			ProtocolID:      f.spec.ProtocolID,
			StageID:         "verify",
			TargetDigest:    f.report.Digest,
			ModelFamily:     "family-beta",
			Severity:        SeverityCritical,
			Approve:         false,
			Score:           0.10,
			Assessment:      "blocking dissent: determinism check failed",
			ChallengeDigest: chDigest,
		})
		if err != nil {
			t.Fatalf("SignGradedReview(dissent): %v", err)
		}
		dissentTranscript := ProtocolV3Transcript{
			ProtocolID: f.spec.ProtocolID,
			Stages: []StageExecution{
				{
					StageID: "verify",
					Report:  &f.report,
					Reviews: []GradedReview{f.reviews[0], dissentRev},
					Status:  QuorumRejected,
				},
			},
		}
		dissentTrDigest, err := ComputeProtocolV3TranscriptDigest(f.spec, dissentTranscript)
		if err != nil {
			t.Fatalf("ComputeProtocolV3TranscriptDigest(dissent): %v", err)
		}

		// Authority cannot bypass dissenting transcript by signing TaskAccepted.
		bypassTerm, err := SignTaskTerminalBindingV3(f.auth, TaskTerminalBindingV3{
			GoalID:               f.goalID,
			TaskID:               f.task.ID(),
			AuthorityID:          f.authPub.ID(),
			WorkerID:             f.workerPub.ID(),
			ProtocolID:           f.spec.ProtocolID,
			SpecDigest:           f.specDigest,
			TranscriptDigest:     dissentTrDigest,
			Generation:           1,
			FinalizedAtHeight:    125,
			SelectedStageID:      "verify",
			SelectedReportDigest: f.report.Digest,
			WorkOutcome:          WorkCompleted,
			ResolutionOutcome:    "accept",
			Outcome:              TaskAccepted,
			ProtocolPhase:        "complete",
			Disposition:          DispositionContinue,
			Manifest:             &f.manifest,
			Artifacts:            []TaskArtifact{{Slot: f.slot, Digest: f.proofRef.Digest}},
			ReasonHash:           Hash("bypass-attempt"),
			RequireCausalSoD:     true,
			SoDPolicyDigest:      f.sodCtx.ExpectedPolicyDigest,
		})
		if err != nil {
			t.Fatalf("SignTaskTerminalBindingV3(bypass): %v", err)
		}
		if _, err := BuildTaskHandoffV3(f.task, f.claim, f.spec, dissentTranscript, bypassTerm, &f.sodProof, f.sodCtx); err == nil {
			t.Fatalf("BuildTaskHandoffV3 bypassed critical blocking dissent into TaskAccepted")
		}

		// Properly rejected dissent builds a TaskRejected handoff that VerifyRequiredMethod rejects.
		rejTerm, err := SignTaskTerminalBindingV3(f.auth, TaskTerminalBindingV3{
			GoalID:               f.goalID,
			TaskID:               f.task.ID(),
			AuthorityID:          f.authPub.ID(),
			WorkerID:             f.workerPub.ID(),
			ProtocolID:           f.spec.ProtocolID,
			SpecDigest:           f.specDigest,
			TranscriptDigest:     dissentTrDigest,
			Generation:           1,
			FinalizedAtHeight:    125,
			SelectedStageID:      "verify",
			SelectedReportDigest: f.report.Digest,
			WorkOutcome:          WorkRejected,
			ResolutionOutcome:    "reject",
			Outcome:              TaskRejected,
			ProtocolPhase:        "complete",
			Disposition:          DispositionRefuse,
			Artifacts:            []TaskArtifact{{Slot: "failure", Digest: Hash("dissent-failure")}},
			ReasonHash:           Hash("rejected-dissent"),
			RequireCausalSoD:     true,
			SoDPolicyDigest:      f.sodCtx.ExpectedPolicyDigest,
		})
		if err != nil {
			t.Fatalf("SignTaskTerminalBindingV3(rejected): %v", err)
		}
		rejHandoff, err := BuildTaskHandoffV3(f.task, f.claim, f.spec, dissentTranscript, rejTerm, &f.sodProof, f.sodCtx)
		if err != nil {
			t.Fatalf("BuildTaskHandoffV3(rejected): %v", err)
		}
		rejPins := f.pins
		rejPins.ExpectedResultHash = Hash(rejHandoff.Result)
		if err := VerifyRequiredMethod(rejHandoff, rejPins, f.criteriaHash, f.methodHash, f.slot, bytes.NewReader(f.proofBytes)); err == nil {
			t.Fatalf("VerifyRequiredMethod accepted TaskRejected dissent handoff")
		}

		// Decoupled ReviewSlotSession also refuses to suppress dissent or drop late blocking concern.
		subj, err := SignReviewSubject(f.auth, ReviewSubject{
			GoalID:               f.goalID,
			TaskID:               f.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           f.spec.ProtocolID,
			SpecDigest:           f.specDigest,
			StageID:              "verify",
			WorkerID:             f.workerPub.ID(),
			WorkerModelFamily:    "family-worker",
			SelectedReportDigest: f.report.Digest,
			ReviewInputManifest:  f.manifest,
			Slots:                []ReviewSlotSpec{{SlotID: "slot-1"}, {SlotID: "slot-2"}},
			Quorum:               *f.spec.Stages[0].Quorum,
			ReviewPolicy:         f.spec.ReviewPolicy,
			EligiblePrincipals: []ReviewEligiblePrincipal{
				{Principal: f.rev1Pub, ModelFamily: "family-alpha"},
				{Principal: f.rev2Pub, ModelFamily: "family-beta"},
			},
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(dissent slots): %v", err)
		}
		sess, _ := NewReviewSlotSession(f.authPub, subj)
		tr1 := mustSignInitialAssignment(t, f.auth, subj, "slot-1", f.rev1Pub)
		tr2 := mustSignInitialAssignment(t, f.auth, subj, "slot-2", f.rev2Pub)
		_ = sess.ApplyTransition(tr1)
		_ = sess.ApplyTransition(tr2)
		_, _ = sess.SubmitVerdict(mustSignSlotVerdict(t, f.rev1, subj, tr1, "family-alpha", SeverityAdvisory, true, 0.96, "ok"))
		_, _ = sess.SubmitVerdict(mustSignSlotVerdict(t, f.rev2, subj, tr2, "family-beta", SeverityCritical, false, 0.10, "blocking defect"))

		slotSettle, err := sess.BuildSettlement(f.auth, ReviewSlotSettlementParams{
			Spec:              &f.spec,
			WorkerPublic:      &f.workerPub,
			Report:            &f.report,
			FinalizedAtHeight: 130,
		})
		if err != nil {
			t.Fatalf("BuildSettlement(dissent): %v", err)
		}
		if slotSettle.TerminalResult.Outcome != TaskRejected || !slotSettle.TerminalResult.HasWitnessDissent {
			t.Fatalf("expected TaskRejected with HasWitnessDissent=true, got %+v", slotSettle.TerminalResult)
		}
		tamperedDissent := cloneReviewSlotSettlement(slotSettle)
		tamperedDissent.TerminalResult.Outcome = TaskAccepted
		tamperedDissent.TerminalResult.WorkOutcome = WorkCompleted
		tamperedDissent.TerminalResult.HasWitnessDissent = false
		tamperedDissent, _ = SignReviewSlotSettlement(f.auth, tamperedDissent)
		if _, err := VerifyReviewSlotSettlement(tamperedDissent, ReviewSlotSettlementPins{
			ExpectedAuthority: f.authPub.ID(),
			ExpectedTaskID:    f.task.ID(),
		}); err == nil {
			t.Fatalf("VerifyReviewSlotSettlement bypassed slot dissent into TaskAccepted")
		}
	})

	t.Run("reviewer_independence_holds", func(t *testing.T) {
		f := buildN3InteropFixture(t, "independence", 1)

		// 1. Self-review (worker == reviewer) must fail quorum/transcript & SoD.
		chDigest, _ := ComputeReviewChallengeDigest(f.spec, "verify", f.report.Digest)
		selfRev, err := SignGradedReview(f.worker, GradedReview{
			ProtocolID:      f.spec.ProtocolID,
			StageID:         "verify",
			TargetDigest:    f.report.Digest,
			ModelFamily:     "family-worker",
			Severity:        SeverityAdvisory,
			Approve:         true,
			Score:           1.0,
			Assessment:      "self approval attempt",
			ChallengeDigest: chDigest,
		})
		if err != nil {
			t.Fatalf("SignGradedReview(self): %v", err)
		}
		selfTranscript := ProtocolV3Transcript{
			ProtocolID: f.spec.ProtocolID,
			Stages: []StageExecution{
				{
					StageID: "verify",
					Report:  &f.report,
					Reviews: []GradedReview{selfRev, f.reviews[1]},
					Status:  QuorumAccepted,
				},
			},
		}
		if err := VerifyProtocolV3Transcript(f.spec, selfTranscript); err == nil {
			t.Fatalf("VerifyProtocolV3Transcript accepted self-review by worker")
		}

		// 2. Monoculture reviewers (same ModelFamily when RequiredFamilies=2 & RequireStrictCrossFamily) fail.
		sameFamilyRev2, err := SignGradedReview(f.rev2, GradedReview{
			ProtocolID:      f.spec.ProtocolID,
			StageID:         "verify",
			TargetDigest:    f.report.Digest,
			ModelFamily:     "family-alpha",
			Severity:        SeverityAdvisory,
			Approve:         true,
			Score:           0.95,
			Assessment:      "same model family",
			ChallengeDigest: chDigest,
		})
		if err != nil {
			t.Fatalf("SignGradedReview(same family): %v", err)
		}
		monoTranscript := ProtocolV3Transcript{
			ProtocolID: f.spec.ProtocolID,
			Stages: []StageExecution{
				{
					StageID: "verify",
					Report:  &f.report,
					Reviews: []GradedReview{f.reviews[0], sameFamilyRev2},
					Status:  QuorumAccepted,
				},
			},
		}
		if err := VerifyProtocolV3Transcript(f.spec, monoTranscript); err == nil {
			t.Fatalf("VerifyProtocolV3Transcript accepted same-family quorum despite RequireStrictCrossFamily")
		}

		// 3. CausalSoDGraph sub-lease delegation taint (rev1 delegated stage to worker) fails closed.
		taintedGraph, err := NewCausalSoDGraph(
			[]ActorIdentity{
				{ID: f.authPub.ID(), PubKey: f.authPub.Signing, ModelFamily: "family-authority", ConvID: "c-auth", IsCoordinator: true},
				{ID: f.workerPub.ID(), PubKey: f.workerPub.Signing, ModelFamily: "family-worker", ConvID: "c-work"},
				{ID: f.rev1Pub.ID(), PubKey: f.rev1Pub.Signing, ModelFamily: "family-alpha", ConvID: "c-rev1"},
				{ID: f.rev2Pub.ID(), PubKey: f.rev2Pub.Signing, ModelFamily: "family-beta", ConvID: "c-rev2"},
			},
			[]StageArtifactEvent{
				{
					StageID:    "verify",
					Generation: 1,
					WorkerID:   f.workerPub.ID(),
					Reviewers:  []string{f.rev1Pub.ID(), f.rev2Pub.ID()},
				},
			},
			[]SubLeaseEdge{
				{ChildActorID: f.workerPub.ID(), DelegatorActorID: f.rev1Pub.ID(), StageID: "verify"},
			},
			f.sodPolicy,
		)
		if err == nil {
			taintedProof, pErr := taintedGraph.ExportProofBundle()
			if pErr == nil {
				if _, hErr := BuildTaskHandoffV3(f.task, f.claim, f.spec, f.transcript, f.terminal, &taintedProof, f.sodCtx); !errors.Is(hErr, ErrCausalSoDViolation) && hErr == nil {
					t.Fatalf("BuildTaskHandoffV3 accepted CausalSoD sub-lease taint between worker and reviewer")
				}
			}
		} else if !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("NewCausalSoDGraph(tainted edge) unexpected error = %v", err)
		}

		// 4. Duplicate principal across two review slots and outsider outside EligiblePrincipals fail.
		subj, err := SignReviewSubject(f.auth, ReviewSubject{
			GoalID:               f.goalID,
			TaskID:               f.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           f.spec.ProtocolID,
			SpecDigest:           f.specDigest,
			StageID:              "verify",
			WorkerID:             f.workerPub.ID(),
			WorkerModelFamily:    "family-worker",
			SelectedReportDigest: f.report.Digest,
			ReviewInputManifest:  f.manifest,
			Slots:                []ReviewSlotSpec{{SlotID: "slot-1"}, {SlotID: "slot-2"}},
			Quorum:               *f.spec.Stages[0].Quorum,
			ReviewPolicy:         f.spec.ReviewPolicy,
			EligiblePrincipals: []ReviewEligiblePrincipal{
				{Principal: f.rev1Pub, ModelFamily: "family-alpha"},
				{Principal: f.rev2Pub, ModelFamily: "family-beta"},
			},
		})
		if err != nil {
			t.Fatalf("SignReviewSubject: %v", err)
		}
		sess, _ := NewReviewSlotSession(f.authPub, subj)
		tr1 := mustSignInitialAssignment(t, f.auth, subj, "slot-1", f.rev1Pub)
		trDup := mustSignInitialAssignment(t, f.auth, subj, "slot-2", f.rev1Pub)
		_ = sess.ApplyTransition(tr1)
		if err := sess.ApplyTransition(trDup); err == nil {
			t.Fatalf("ApplyTransition allowed duplicate principal %s across two slots", f.rev1Pub.ID())
		}
		trOutsider := mustSignInitialAssignment(t, f.auth, subj, "slot-2", f.outsiderP)
		if err := sess.ApplyTransition(trOutsider); !errors.Is(err, ErrReviewSlotUnauthorizedEligibility) {
			t.Fatalf("ApplyTransition(outsider) = %v, want ErrReviewSlotUnauthorizedEligibility", err)
		}
	})

	t.Run("provisional_previews_cannot_become_authorization", func(t *testing.T) {
		f := buildN3InteropFixture(t, "provisional", 1)

		// 1. Provisional replay-proof JSON marked "provisional":true fails offline semantic verification
		// even if its SHA-256 matches an artifact digest.
		provDoc := n3ReplayProofDoc{
			Schema:         "org.example.replay-evidence/v1",
			MethodHash:     f.methodHash,
			GoalID:         f.goalID,
			TaskID:         f.task.ID(),
			AuthorityID:    f.authPub.ID(),
			WorkGeneration: 1,
			Provisional:    true,
			StateDigest:    Hash("preview-state"),
		}
		provBytes, _ := json.Marshal(provDoc)
		provSum := sha256.Sum256(provBytes)
		provDigest := hex.EncodeToString(provSum[:])
		if err := verifyN3ReplayProofSemantic(provBytes, f.methodHash, f.goalID, f.task.ID(), f.authPub.ID(), 1); err == nil {
			t.Fatalf("semantic proof verifier accepted provisional=true preview document")
		}

		// 2. Unsealed StreamingWorkReport cannot pass VerifyStreamingWorkReportStrict.
		stream, err := NewStreamingWorkReport(f.task.ID(), 1, f.workerPub.ID())
		if err != nil {
			t.Fatalf("NewStreamingWorkReport: %v", err)
		}
		if _, err := stream.AppendCheckpoint(f.worker, provBytes, "preview checkpoint 1", time.Unix(1700002100, 0).UTC()); err != nil {
			t.Fatalf("AppendCheckpoint: %v", err)
		}
		if err := VerifyStreamingWorkReportStrict(f.workerPub, stream); !errors.Is(err, ErrStreamingSealIntegrity) {
			t.Fatalf("VerifyStreamingWorkReportStrict(unsealed stream) = %v, want ErrStreamingSealIntegrity", err)
		}

		// 3. Pending ReviewSlotSession (only 1 of 2 quorum slots verified) produces
		// non-accepted hold/incomplete settlement and fails if tampered to TaskAccepted.
		subj, err := SignReviewSubject(f.auth, ReviewSubject{
			GoalID:               f.goalID,
			TaskID:               f.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           f.spec.ProtocolID,
			SpecDigest:           f.specDigest,
			StageID:              "verify",
			WorkerID:             f.workerPub.ID(),
			WorkerModelFamily:    "family-worker",
			SelectedReportDigest: f.report.Digest,
			ReviewInputManifest:  f.manifest,
			Slots:                []ReviewSlotSpec{{SlotID: "slot-1"}, {SlotID: "slot-2"}},
			Quorum:               *f.spec.Stages[0].Quorum,
			ReviewPolicy:         f.spec.ReviewPolicy,
			EligiblePrincipals: []ReviewEligiblePrincipal{
				{Principal: f.rev1Pub, ModelFamily: "family-alpha"},
				{Principal: f.rev2Pub, ModelFamily: "family-beta"},
			},
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(pending): %v", err)
		}
		sess, _ := NewReviewSlotSession(f.authPub, subj)
		tr1 := mustSignInitialAssignment(t, f.auth, subj, "slot-1", f.rev1Pub)
		tr2 := mustSignInitialAssignment(t, f.auth, subj, "slot-2", f.rev2Pub)
		_ = sess.ApplyTransition(tr1)
		_ = sess.ApplyTransition(tr2)
		_, _ = sess.SubmitVerdict(mustSignSlotVerdict(t, f.rev1, subj, tr1, "family-alpha", SeverityAdvisory, true, 0.96, "slot-1 ok only"))

		pendingSettle, err := sess.BuildSettlement(f.auth, ReviewSlotSettlementParams{
			Spec:              &f.spec,
			WorkerPublic:      &f.workerPub,
			Report:            &f.report,
			Outcome:           TaskIncomplete,
			WorkOutcome:       WorkAttempted,
			FinalizedAtHeight: 140,
		})
		if err != nil {
			t.Fatalf("BuildSettlement(pending): %v", err)
		}
		if pendingSettle.TerminalResult.Outcome == TaskAccepted {
			t.Fatalf("pending 1-of-2 settlement unexpectedly produced TaskAccepted")
		}
		forgedAccept := cloneReviewSlotSettlement(pendingSettle)
		forgedAccept.TerminalResult.Outcome = TaskAccepted
		forgedAccept.TerminalResult.WorkOutcome = WorkCompleted
		forgedAccept, _ = SignReviewSlotSettlement(f.auth, forgedAccept)
		if _, err := VerifyReviewSlotSettlement(forgedAccept, ReviewSlotSettlementPins{
			ExpectedAuthority: f.authPub.ID(),
			ExpectedTaskID:    f.task.ID(),
		}); err == nil {
			t.Fatalf("VerifyReviewSlotSettlement promoted pending quorum to TaskAccepted")
		}

		// 4. TaskIncomplete handoff fails VerifyRequiredMethod and cannot unlock
		// dependent downstream tasks in CoordinationStore.
		trDigest, _ := ComputeProtocolV3TranscriptDigest(f.spec, f.transcript)
		incompleteTerm, err := SignTaskTerminalBindingV3(f.auth, TaskTerminalBindingV3{
			GoalID:               f.goalID,
			TaskID:               f.task.ID(),
			AuthorityID:          f.authPub.ID(),
			WorkerID:             f.workerPub.ID(),
			ProtocolID:           f.spec.ProtocolID,
			SpecDigest:           f.specDigest,
			TranscriptDigest:     trDigest,
			Generation:           1,
			FinalizedAtHeight:    145,
			SelectedStageID:      "verify",
			SelectedReportDigest: f.report.Digest,
			WorkOutcome:          WorkAttempted,
			ResolutionOutcome:    "incomplete",
			Outcome:              TaskIncomplete,
			ProtocolPhase:        "incomplete",
			Disposition:          "",
			IncompleteArtifacts:  []NamedArtifact{{Name: f.slot, Ref: ArtifactRef{Digest: provDigest, Size: uint64(len(provBytes)), MediaType: "application/json"}}},
			Artifacts:            []TaskArtifact{{Slot: f.slot, Digest: provDigest}},
			ReasonHash:           Hash("provisional-incomplete"),
			RequireCausalSoD:     true,
			SoDPolicyDigest:      f.sodCtx.ExpectedPolicyDigest,
		})
		if err != nil {
			t.Fatalf("SignTaskTerminalBindingV3(incomplete): %v", err)
		}
		incHandoff, err := BuildTaskHandoffV3(f.task, f.claim, f.spec, f.transcript, incompleteTerm, &f.sodProof, f.sodCtx)
		if err != nil {
			t.Fatalf("BuildTaskHandoffV3(incomplete): %v", err)
		}
		incPins := f.pins
		incPins.ExpectedResultHash = Hash(incHandoff.Result)
		if err := VerifyRequiredMethod(incHandoff, incPins, f.criteriaHash, f.methodHash, f.slot, bytes.NewReader(provBytes)); err == nil {
			t.Fatalf("VerifyRequiredMethod accepted TaskIncomplete provisional handoff")
		}

		// Check downstream Readiness gating in CoordinationStore when upstream is incomplete/unfinalized.
		dir := t.TempDir()
		storeKey := v31RandomKey(t)
		goals, err := OpenGoalStore(filepath.Join(dir, "goals"), storeKey)
		if err != nil {
			t.Fatalf("OpenGoalStore: %v", err)
		}
		attempts, err := OpenProtocolV3Store(filepath.Join(dir, "attempts"), storeKey)
		if err != nil {
			t.Fatalf("OpenProtocolV3Store: %v", err)
		}
		tasks, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), storeKey, goals, attempts)
		if err != nil {
			t.Fatalf("OpenCoordinationStore: %v", err)
		}
		planner, plannerPub := v31NewIdentity(t)
		gSpec := GoalSpec{
			Nonce:                "n3-dep-goal",
			Purpose:              "Verify incomplete upstream never unlocks downstream",
			ConstraintsHash:      Hash("c"),
			CompletionPolicyHash: Hash("p"),
			Planners:             []Public{plannerPub},
		}
		gID, err := goals.Create(gSpec)
		if err != nil {
			t.Fatalf("goals.Create: %v", err)
		}
		upTask := f.task
		upTask.GoalID = gID
		downTask := TaskSpec{
			GoalID:            gID,
			Nonce:             "downstream",
			Purpose:           "Requires completed upstream",
			Scope:             "org.example/n3/down",
			SpecificationHash: Hash("down-spec"),
			AcceptanceHash:    Hash("down-accept"),
			FailurePolicyHash: Hash("down-fail"),
			Authority:         f.authPub,
			Outputs:           []string{"out"},
			FailureOutputs:    []string{"fail"},
			PlannedDependencies: []PlannedDependency{
				{Input: "upstream_proof", TaskID: upTask.ID(), Slot: f.slot, Outcome: TaskAccepted},
			},
		}
		rev := PlanRevision{
			GoalID:    gID,
			Head:      gID,
			Planner:   plannerPub.ID(),
			RequestID: "rev-1",
			Tasks:     []TaskSpec{upTask, downTask},
		}
		if _, err := goals.Apply(rev, Sign(planner, PlanSignatureDomain, rev)); err != nil {
			t.Fatalf("goals.Apply: %v", err)
		}
		ready, err := tasks.ReadyTasks(gID, 1)
		if err != nil {
			t.Fatalf("ReadyTasks: %v", err)
		}
		for _, r := range ready {
			if r.ID() == downTask.ID() {
				t.Fatalf("downstream task unlocked before upstream completed")
			}
		}
		// Claiming downstream directly while upstream is unclaimed/provisional must fail.
		downSpec := makeV3ProtocolSpec(Hash("down-proto"), downTask.Purpose, f.authPub, f.workerPub, f.rev1Pub)
		downClaim := ClaimRequest{
			GoalID:             gID,
			TaskID:             downTask.ID(),
			WorkerID:           f.workerPub.ID(),
			RequestID:          "down-claim",
			ProtocolID:         downSpec.ProtocolID,
			ExpectedGeneration: 0,
			LeaseUntilHeight:   50,
			ResolvedDependencies: []TaskDependency{
				{
					Input:      "upstream_proof",
					TaskID:     upTask.ID(),
					ProtocolID: f.spec.ProtocolID,
					Head:       Hash("provisional-head"),
					Slot:       f.slot,
					Digest:     provDigest,
					Outcome:    TaskAccepted,
				},
			},
		}
		if _, err := tasks.Claim(downClaim, Sign(f.auth, ClaimSignatureDomain, downClaim), downSpec, 1); err == nil {
			t.Fatalf("tasks.Claim admitted downstream task before upstream completion")
		}
	})
}
