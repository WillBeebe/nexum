package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

type p2aTestWorld struct {
	auth    Identity
	authPub Public
	worker  Identity
	workPub Public
	revA    Identity
	revAPub Public
	revB    Identity
	revBPub Public
	revC    Identity
	revCPub Public
	revD    Identity
	revDPub Public
	goalID  string
	task    TaskSpec
	spec    ProtocolSpecV3
	report  StageReport
	inRef   NamedArtifact
	outRef  NamedArtifact
	lossRef ArtifactRef
	subject ReviewSubject
}

func p2aDeterministicIdentity(t *testing.T, label string) (Identity, Public) {
	t.Helper()
	seed := sha256.Sum256([]byte("nexum-p2a-test-sign:" + label))
	enc := sha256.Sum256([]byte("nexum-p2a-test-enc:" + label))
	id := Identity{
		Signing:    ed25519.NewKeyFromSeed(seed[:]),
		Encryption: enc[:],
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public(%s): %v", label, err)
	}
	return id, pub
}

func newP2ATestWorld(t *testing.T) p2aTestWorld {
	t.Helper()
	auth, authPub := p2aDeterministicIdentity(t, "authority")
	worker, workPub := p2aDeterministicIdentity(t, "worker")
	revA, revAPub := p2aDeterministicIdentity(t, "reviewer-a")
	revB, revBPub := p2aDeterministicIdentity(t, "reviewer-b")
	revC, revCPub := p2aDeterministicIdentity(t, "reviewer-c")
	revD, revDPub := p2aDeterministicIdentity(t, "reviewer-d")

	goalID := Hash("p2a-goal-01")
	task := TaskSpec{
		GoalID:            goalID,
		Nonce:             "p2a-task-01",
		Purpose:           "Verify P2A decoupled review slots",
		Scope:             "nexum/nex/p2a",
		SpecificationHash: Hash("p2a-spec-hash"),
		AcceptanceHash:    Hash("p2a-accept-hash"),
		FailurePolicyHash: Hash("p2a-fail-hash"),
		Authority:         authPub,
		Outputs:           []string{"answer"},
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
		ProtocolID:   "proto-p2a-01",
		Nonce:        "p2a-nonce-01",
		Purpose:      "P2A two-slot review protocol",
		Participants: []Public{authPub, workPub, revAPub, revBPub, revCPub},
		Stages: []StageSpec{
			{
				ID:               "review",
				Entry:            true,
				Terminal:         true,
				Kind:             StageKindWork,
				AllowedWorkers:   []string{workPub.ID()},
				AllowedWitnesses: []string{revAPub.ID(), revBPub.ID(), revCPub.ID()},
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

	report, err := SignStageReport(worker, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "review",
		WorkerID:    workPub.ID(),
		ModelFamily: "gemini",
		Digest:      Hash("p2a-selected-report-v1"),
		Summary:     "immutable work report gen 1",
		SubmittedAt: 1700001000,
	})
	if err != nil {
		t.Fatalf("SignStageReport: %v", err)
	}

	inRef := NamedArtifact{Name: "source_tree", Ref: testArtifactRef("source-bytes-v1")}
	outRef := NamedArtifact{Name: "answer", Ref: testArtifactRef("answer-bytes-v1")}
	lossRef := ArtifactRef{
		Digest:    Hash("confirmed-loss-event-b"),
		Size:      128,
		MediaType: "application/json",
	}

	subj, err := SignReviewSubject(auth, ReviewSubject{
		GoalID:               goalID,
		TaskID:               task.ID(),
		WorkGeneration:       1,
		ProtocolID:           spec.ProtocolID,
		SpecDigest:           specDigest,
		StageID:              "review",
		WorkerID:             workPub.ID(),
		WorkerModelFamily:    "gemini",
		SelectedReportDigest: report.Digest,
		ReviewInputManifest: EvidenceManifest{
			MethodHash: Hash("review-method-p2a"),
			Inputs:     []NamedArtifact{inRef},
			Outputs:    []NamedArtifact{outRef},
			Claims:     []string{Hash("claim:input-pinned")},
		},
		Slots: []ReviewSlotSpec{
			{SlotID: "review-a"},
			{SlotID: "review-b"},
		},
		Quorum:       quorum,
		ReviewPolicy: policy,
		EligiblePrincipals: []ReviewEligiblePrincipal{
			{Principal: revAPub, ModelFamily: "anthropic"},
			{Principal: revBPub, ModelFamily: "openai"},
			{Principal: revCPub, ModelFamily: "deepseek"},
		},
	})
	if err != nil {
		t.Fatalf("SignReviewSubject: %v", err)
	}

	return p2aTestWorld{
		auth:    auth,
		authPub: authPub,
		worker:  worker,
		workPub: workPub,
		revA:    revA,
		revAPub: revAPub,
		revB:    revB,
		revBPub: revBPub,
		revC:    revC,
		revCPub: revCPub,
		revD:    revD,
		revDPub: revDPub,
		goalID:  goalID,
		task:    task,
		spec:    spec,
		report:  report,
		inRef:   inRef,
		outRef:  outRef,
		lossRef: lossRef,
		subject: subj,
	}
}

func mustSignInitialAssignment(t *testing.T, auth Identity, subj ReviewSubject, slotID string, principal Public) AssignmentTransition {
	t.Helper()
	sd, err := subj.Digest()
	if err != nil {
		t.Fatalf("subj.Digest: %v", err)
	}
	tr, err := SignAssignmentTransition(auth, AssignmentTransition{
		SubjectDigest: sd,
		SlotID:        slotID,
		PriorEpoch:    0,
		NextEpoch:     1,
		PrincipalID:   principal.ID(),
		ReasonCode:    TransitionReasonInitialAssignment,
		Reason:        "initial slot admission for " + slotID,
	})
	if err != nil {
		t.Fatalf("SignAssignmentTransition(init %s): %v", slotID, err)
	}
	return tr
}

func mustSignReplacementAssignment(
	t *testing.T,
	auth Identity,
	subj ReviewSubject,
	prior AssignmentTransition,
	nextPrincipal Public,
	reasonCode AssignmentTransitionReason,
	reason string,
	evidenceRef ArtifactRef,
) AssignmentTransition {
	t.Helper()
	sd, err := subj.Digest()
	if err != nil {
		t.Fatalf("subj.Digest: %v", err)
	}
	pd, err := prior.Digest()
	if err != nil {
		t.Fatalf("prior.Digest: %v", err)
	}
	tr, err := SignAssignmentTransition(auth, AssignmentTransition{
		SubjectDigest:         sd,
		SlotID:                prior.SlotID,
		PriorAssignmentDigest: pd,
		PriorEpoch:            prior.NextEpoch,
		NextEpoch:             prior.NextEpoch + 1,
		PriorPrincipalID:      prior.PrincipalID,
		PrincipalID:           nextPrincipal.ID(),
		ReasonCode:            reasonCode,
		Reason:                reason,
		EvidenceRef:           &evidenceRef,
	})
	if err != nil {
		t.Fatalf("SignAssignmentTransition(replace %s): %v", prior.SlotID, err)
	}
	return tr
}

func mustSignSlotVerdict(
	t *testing.T,
	reviewer Identity,
	subj ReviewSubject,
	tr AssignmentTransition,
	family string,
	sev ReviewSeverity,
	approve bool,
	score float64,
	assessment string,
) ReviewSlotVerdict {
	t.Helper()
	v, err := SignReviewSlotVerdict(reviewer, subj, tr, ReviewSlotVerdict{
		ModelFamily: family,
		Severity:    sev,
		Approve:     approve,
		Score:       score,
		Assessment:  assessment,
	})
	if err != nil {
		t.Fatalf("SignReviewSlotVerdict(%s): %v", tr.SlotID, err)
	}
	return v
}

// TestReviewSlots_ReplaceDeadReviewerPreservesSiblingApproval verifies the core
// P2A invariant: A approves slot-1, B dies on slot-2, C substitutes for B on
// slot-2 -> original A verdict bytes verify unchanged, one work generation, one
// report, one replacement, and cold offline verification reproduces the exact
// accepted decision without live Nectere/Eventum state.
func TestReviewSlots_ReplaceDeadReviewerPreservesSiblingApproval(t *testing.T) {
	t.Parallel()
	w := newP2ATestWorld(t)

	origSubjectDigest, err := w.subject.Digest()
	if err != nil {
		t.Fatalf("subject.Digest: %v", err)
	}
	origSubjectBytes, err := EncodeReviewSubjectCanonical(w.subject)
	if err != nil {
		t.Fatalf("EncodeReviewSubjectCanonical: %v", err)
	}

	sess, err := NewReviewSlotSession(w.authPub, w.subject)
	if err != nil {
		t.Fatalf("NewReviewSlotSession: %v", err)
	}

	// 1. Initial assignments: A on review-a (epoch 1), B on review-b (epoch 1).
	trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
	trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
	if err := sess.ApplyTransition(trA); err != nil {
		t.Fatalf("ApplyTransition(A): %v", err)
	}
	if err := sess.ApplyTransition(trB); err != nil {
		t.Fatalf("ApplyTransition(B): %v", err)
	}
	// Idempotent exact retry of initial assignment must be a no-op.
	if err := sess.ApplyTransition(trA); err != nil {
		t.Fatalf("ApplyTransition(A retry): %v", err)
	}

	// 2. A approves slot-1 ("review-a"). Capture exact canonical verdict bytes.
	verdictA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.96, "slot-1 verified cleanly")
	origVerdictABytes, err := EncodeReviewSlotVerdictCanonical(verdictA)
	if err != nil {
		t.Fatalf("EncodeReviewSlotVerdictCanonical(A): %v", err)
	}
	receiptA, err := sess.SubmitVerdict(verdictA)
	if err != nil {
		t.Fatalf("SubmitVerdict(A): %v", err)
	}
	// Exact retry of A's verdict is idempotent and returns identical receipt.
	receiptARetry, err := sess.SubmitVerdict(verdictA)
	if err != nil {
		t.Fatalf("SubmitVerdict(A retry): %v", err)
	}
	if receiptARetry != receiptA {
		t.Fatalf("exact retry receipt mismatch: got %+v, want %+v", receiptARetry, receiptA)
	}

	// 3. B dies on slot-2 ("review-b"); C substitutes for B (epoch 2).
	if err := sess.ValidateReplacementAvailable("review-b"); err != nil {
		t.Fatalf("ValidateReplacementAvailable(review-b): %v", err)
	}
	trC := mustSignReplacementAssignment(
		t,
		w.auth,
		w.subject,
		trB,
		w.revCPub,
		TransitionReasonConfirmedTerminalLoss,
		"confirmed terminal loss of reviewer B",
		w.lossRef,
	)
	if err := sess.ApplyTransition(trC); err != nil {
		t.Fatalf("ApplyTransition(C): %v", err)
	}

	// Assert subject, work generation, report, and A's original bytes are UNCHANGED.
	if sess.SubjectDigest() != origSubjectDigest {
		t.Fatalf("SubjectDigest mutated on slot replacement")
	}
	curSubjectBytes, err := EncodeReviewSubjectCanonical(w.subject)
	if err != nil {
		t.Fatalf("EncodeReviewSubjectCanonical(after): %v", err)
	}
	if !bytes.Equal(curSubjectBytes, origSubjectBytes) {
		t.Fatalf("ReviewSubject bytes mutated after slot replacement")
	}
	if w.subject.WorkGeneration != 1 {
		t.Fatalf("WorkGeneration = %d, want 1", w.subject.WorkGeneration)
	}
	if w.subject.SelectedReportDigest != w.report.Digest {
		t.Fatalf("SelectedReportDigest changed")
	}
	transitions := sess.Transitions()
	if len(transitions) != 3 {
		t.Fatalf("transitions count = %d, want 3 (init A, init B, single replacement C)", len(transitions))
	}
	gotVerdictABytes, ok := sess.VerdictBytes("review-a")
	if !ok || !bytes.Equal(gotVerdictABytes, origVerdictABytes) {
		t.Fatalf("slot-1 A verdict bytes mutated after B->C substitution on slot-2")
	}
	decodedOrigA, err := DecodeReviewSlotVerdictStrict(origVerdictABytes)
	if err != nil {
		t.Fatalf("DecodeReviewSlotVerdictStrict(origA): %v", err)
	}
	if err := VerifyReviewSlotVerdict(w.revAPub, w.subject, trA, decodedOrigA); err != nil {
		t.Fatalf("original A verdict bytes failed re-verification after replacement: %v", err)
	}

	// 4. C approves slot-2 ("review-b").
	verdictC := mustSignSlotVerdict(t, w.revC, w.subject, trC, "deepseek", SeverityMinor, true, 0.90, "slot-2 verified by substitute C")
	if _, err := sess.SubmitVerdict(verdictC); err != nil {
		t.Fatalf("SubmitVerdict(C): %v", err)
	}

	// 5. Build settlement and verify cold offline from strict canonical wire JSON.
	settlement, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
		Spec:              &w.spec,
		WorkerPublic:      &w.workPub,
		Report:            &w.report,
		FinalizedAtHeight: 42,
	})
	if err != nil {
		t.Fatalf("BuildSettlement: %v", err)
	}
	rawSettlement, err := EncodeReviewSlotSettlementCanonical(settlement)
	if err != nil {
		t.Fatalf("EncodeReviewSlotSettlementCanonical: %v", err)
	}
	decodedSettlement, err := DecodeReviewSlotSettlementStrict(rawSettlement)
	if err != nil {
		t.Fatalf("DecodeReviewSlotSettlementStrict: %v", err)
	}
	reEncodedSettlement, err := EncodeReviewSlotSettlementCanonical(decodedSettlement)
	if err != nil {
		t.Fatalf("EncodeReviewSlotSettlementCanonical(roundtrip): %v", err)
	}
	if !bytes.Equal(rawSettlement, reEncodedSettlement) {
		t.Fatalf("settlement canonical JSON round-trip byte mismatch")
	}

	// Confirm original A verdict inside decoded settlement still serializes identically to origVerdictABytes.
	settledABytes, err := EncodeReviewSlotVerdictCanonical(decodedSettlement.Verdicts[0])
	if err != nil {
		t.Fatalf("EncodeReviewSlotVerdictCanonical(settled A): %v", err)
	}
	if !bytes.Equal(settledABytes, origVerdictABytes) {
		t.Fatalf("settled A verdict bytes differ from pre-replacement original A bytes")
	}

	head, err := decodedSettlement.Digest()
	if err != nil {
		t.Fatalf("decodedSettlement.Digest: %v", err)
	}
	pins := ReviewSlotSettlementPins{
		ExpectedProfile:        ReviewSlotProfile,
		ExpectedAuthority:      w.authPub.ID(),
		ExpectedTaskID:         w.task.ID(),
		ExpectedGoalID:         w.goalID,
		ExpectedProtocolID:     w.spec.ProtocolID,
		ExpectedWorkGeneration: 1,
		ExpectedReportDigest:   w.report.Digest,
		ExpectedHead:           head,
		ExpectedResultHash:     Hash(decodedSettlement.TerminalResult),
	}
	coldRes, err := VerifyReviewSlotSettlement(decodedSettlement, pins)
	if err != nil {
		t.Fatalf("VerifyReviewSlotSettlement cold replay failed: %v", err)
	}
	if !coldRes.HistoricalValid || coldRes.FreshnessChecked {
		t.Fatalf("unexpected cold validity/freshness flags: %+v", coldRes)
	}
	if coldRes.Outcome != TaskAccepted || coldRes.WorkGeneration != 1 || coldRes.QuorumEvaluation.Status != QuorumAccepted {
		t.Fatalf("unexpected cold verification decision: %+v", coldRes)
	}

	freshRes, err := VerifyReviewSlotSettlementFreshness(decodedSettlement, pins, origSubjectDigest)
	if err != nil {
		t.Fatalf("VerifyReviewSlotSettlementFreshness failed: %v", err)
	}
	if !freshRes.FreshnessChecked || freshRes.SettlementDigest != head {
		t.Fatalf("unexpected freshness result: %+v", freshRes)
	}
}

// TestReviewSlots_NegativeRejections verifies fail-closed rejection for:
// stale epochs, skipped epochs, forks, duplicate principals, transitions after
// counted verdicts, conflicting verdicts, missing dissent, late blocking
// concerns, unauthorized eligibility expansion, guided pins, eligibility
// exhaustion, and zero dual-reader / profile fallbacks.
func TestReviewSlots_NegativeRejections(t *testing.T) {
	t.Parallel()

	t.Run("stale_epochs", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = sess.ApplyTransition(trA)
		_ = sess.ApplyTransition(trB)

		// B signs a verdict at epoch 1 BEFORE C replaces B.
		staleVerdictB := mustSignSlotVerdict(t, w.revB, w.subject, trB, "openai", SeverityAdvisory, true, 0.90, "late B approval")

		// C replaces B at epoch 2.
		trC := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B lost", w.lossRef)
		if err := sess.ApplyTransition(trC); err != nil {
			t.Fatalf("ApplyTransition(C): %v", err)
		}

		// Live session rejects stale-epoch verdict from B as a counted vote.
		if _, err := sess.SubmitVerdict(staleVerdictB); !errors.Is(err, ErrReviewSlotStaleEpoch) {
			t.Fatalf("SubmitVerdict(stale B) = %v, want ErrReviewSlotStaleEpoch", err)
		}

		// Stale assignment transition (replaying epoch 1 after epoch 2) rejected.
		if err := sess.ApplyTransition(trB); !errors.Is(err, ErrReviewSlotStaleEpoch) {
			t.Fatalf("ApplyTransition(stale trB) = %v, want ErrReviewSlotStaleEpoch", err)
		}

		// Cold verifier rejects a tampered settlement listing staleVerdictB in counted Verdicts.
		verdictA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "A ok")
		verdictC := mustSignSlotVerdict(t, w.revC, w.subject, trC, "deepseek", SeverityAdvisory, true, 0.92, "C ok")
		_, _ = sess.SubmitVerdict(verdictA)
		_, _ = sess.SubmitVerdict(verdictC)
		good, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{FinalizedAtHeight: 10})
		if err != nil {
			t.Fatalf("BuildSettlement: %v", err)
		}

		tampered := cloneReviewSlotSettlement(good)
		tampered.Verdicts[1] = staleVerdictB
		tampered, err = SignReviewSlotSettlement(w.auth, tampered)
		if err != nil {
			t.Fatalf("SignReviewSlotSettlement(tampered): %v", err)
		}
		if _, err := VerifyReviewSlotSettlement(tampered, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}); !errors.Is(err, ErrReviewSlotStaleEpoch) {
			t.Fatalf("VerifyReviewSlotSettlement(stale verdict) = %v, want ErrReviewSlotStaleEpoch", err)
		}
	})

	t.Run("skipped_epochs", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sd, _ := w.subject.Digest()
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)

		// Initial assignment skipping epoch 1 (epoch 0 -> 2) fails shape check.
		_, err := SignAssignmentTransition(w.auth, AssignmentTransition{
			SubjectDigest: sd,
			SlotID:        "review-a",
			PriorEpoch:    0,
			NextEpoch:     2,
			PrincipalID:   w.revAPub.ID(),
			ReasonCode:    TransitionReasonConfirmedTerminalLoss,
			Reason:        "skipped epoch 1",
		})
		if !errors.Is(err, ErrReviewSlotSkippedEpoch) {
			t.Fatalf("SignAssignmentTransition(0->2) = %v, want ErrReviewSlotSkippedEpoch", err)
		}

		// Valid prior epoch=1, forged chain claiming PriorEpoch=1 -> NextEpoch=2 on unassigned slot.
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		trC := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B lost", w.lossRef)
		if err := sess.ApplyTransition(trC); !errors.Is(err, ErrReviewSlotSkippedEpoch) {
			t.Fatalf("ApplyTransition(epoch 2 before epoch 1) = %v, want ErrReviewSlotSkippedEpoch", err)
		}

		// Out-of-order transition slice starting at epoch 2 rejected by VerifyAssignmentTransitionHistory.
		if _, _, err := VerifyAssignmentTransitionHistory(w.authPub, w.subject, []AssignmentTransition{trC}); !errors.Is(err, ErrReviewSlotSkippedEpoch) {
			t.Fatalf("VerifyAssignmentTransitionHistory(epoch 2 first) = %v, want ErrReviewSlotSkippedEpoch", err)
		}

		// Verdict claiming future epoch 2 when slot is at epoch 1.
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		_ = sess.ApplyTransition(trA)
		_ = sess.ApplyTransition(trB)
		trA2 := mustSignReplacementAssignment(t, w.auth, w.subject, trA, w.revCPub, TransitionReasonExplicitRelease, "A released", w.lossRef)
		verdictFuture := mustSignSlotVerdict(t, w.revC, w.subject, trA2, "deepseek", SeverityAdvisory, true, 0.9, "future")
		if _, err := sess.SubmitVerdict(verdictFuture); !errors.Is(err, ErrReviewSlotSkippedEpoch) {
			t.Fatalf("SubmitVerdict(epoch 2 on epoch 1 slot) = %v, want ErrReviewSlotSkippedEpoch", err)
		}
	})

	t.Run("forks", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = sess.ApplyTransition(trA)
		_ = sess.ApplyTransition(trB)

		// Competing initial transition on review-b with different principal.
		trBFork := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revCPub)
		if err := sess.ApplyTransition(trBFork); !errors.Is(err, ErrReviewSlotFork) {
			t.Fatalf("ApplyTransition(initial fork) = %v, want ErrReviewSlotFork", err)
		}

		// Valid replacement to C on epoch 2, followed by competing fork to C with different reason or prior digest.
		trC := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B died", w.lossRef)
		if err := sess.ApplyTransition(trC); err != nil {
			t.Fatalf("ApplyTransition(trC): %v", err)
		}
		trCFork := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revCPub, TransitionReasonExplicitRelease, "competing reason fork", w.lossRef)
		if err := sess.ApplyTransition(trCFork); !errors.Is(err, ErrReviewSlotFork) {
			t.Fatalf("ApplyTransition(epoch 2 fork) = %v, want ErrReviewSlotFork", err)
		}

		// History containing a fork fails VerifyAssignmentTransitionHistory.
		if _, _, err := VerifyAssignmentTransitionHistory(w.authPub, w.subject, []AssignmentTransition{trA, trB, trC, trCFork}); !errors.Is(err, ErrReviewSlotFork) {
			t.Fatalf("VerifyAssignmentTransitionHistory(fork) = %v, want ErrReviewSlotFork", err)
		}

		// Chaining from wrong prior assignment digest fails with ErrReviewSlotFork.
		trWrongPrior := mustSignReplacementAssignment(t, w.auth, w.subject, trA, w.revCPub, TransitionReasonExplicitRelease, "wrong slot prior", w.lossRef)
		trWrongPrior.SlotID = "review-b" // re-sign with slot-b but trA's digest
		sd, _ := w.subject.Digest()
		trADig, _ := trA.Digest()
		trBadChain, err := SignAssignmentTransition(w.auth, AssignmentTransition{
			SubjectDigest:         sd,
			SlotID:                "review-b",
			PriorAssignmentDigest: trADig,
			PriorEpoch:            1,
			NextEpoch:             2,
			PriorPrincipalID:      w.revBPub.ID(),
			PrincipalID:           w.revCPub.ID(),
			ReasonCode:            TransitionReasonConfirmedTerminalLoss,
			Reason:                "mismatched prior digest",
			EvidenceRef:           &w.lossRef,
		})
		if err != nil {
			t.Fatalf("SignAssignmentTransition(badChain): %v", err)
		}
		if _, _, err := VerifyAssignmentTransitionHistory(w.authPub, w.subject, []AssignmentTransition{trA, trB, trBadChain}); !errors.Is(err, ErrReviewSlotFork) {
			t.Fatalf("VerifyAssignmentTransitionHistory(bad prior chain) = %v, want ErrReviewSlotFork", err)
		}
		_ = trWrongPrior
	})

	t.Run("duplicate_principals", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		_ = sess.ApplyTransition(trA)

		// Assigning A to slot-2 while A is active on slot-1 fails.
		trADup := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revAPub)
		if err := sess.ApplyTransition(trADup); !errors.Is(err, ErrReviewSlotDuplicatePrincipal) {
			t.Fatalf("ApplyTransition(dup active A) = %v, want ErrReviewSlotDuplicatePrincipal", err)
		}

		// Assigning A as replacement for B on slot-2 fails.
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = sess.ApplyTransition(trB)
		trBtoA := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revAPub, TransitionReasonConfirmedTerminalLoss, "B died", w.lossRef)
		if err := sess.ApplyTransition(trBtoA); !errors.Is(err, ErrReviewSlotDuplicatePrincipal) {
			t.Fatalf("ApplyTransition(B->A dup) = %v, want ErrReviewSlotDuplicatePrincipal", err)
		}

		// Duplicate principal in ReviewSubject.EligiblePrincipals fails.
		badSubj := cloneReviewSubject(w.subject)
		badSubj.EligibilityDigest = ""
		badSubj.Signature = nil
		badSubj.EligiblePrincipals = append(badSubj.EligiblePrincipals, ReviewEligiblePrincipal{Principal: w.revAPub, ModelFamily: "anthropic"})
		if _, err := SignReviewSubject(w.auth, badSubj); !errors.Is(err, ErrReviewSlotDuplicatePrincipal) {
			t.Fatalf("SignReviewSubject(dup eligible) = %v, want ErrReviewSlotDuplicatePrincipal", err)
		}

		// Two slots assigned to the same principal A rejected by transition history and cold settlement verifier.
		trBForA := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revAPub)
		if _, _, err := VerifyAssignmentTransitionHistory(w.authPub, w.subject, []AssignmentTransition{trA, trBForA}); !errors.Is(err, ErrReviewSlotDuplicatePrincipal) {
			t.Fatalf("VerifyAssignmentTransitionHistory(dup principal A) = %v, want ErrReviewSlotDuplicatePrincipal", err)
		}
		vAOnA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "ok A")
		vAOnB := mustSignSlotVerdict(t, w.revA, w.subject, trBForA, "anthropic", SeverityAdvisory, true, 0.95, "dup A on B")
		evalDup, _ := w.subject.Quorum.EvaluateQuorumWithContext([]GradedReview{vAOnA.toGradedReview(), vAOnB.toGradedReview()}, w.subject.ReviewPolicy, w.subject.WorkerModelFamily)
		_ = evalDup
		dupSettle, err := SignReviewSlotSettlement(w.auth, ReviewSlotSettlement{
			Authority:           w.authPub,
			Subject:             w.subject,
			Transitions:         []AssignmentTransition{trA, trBForA},
			SelectedAssignments: []AssignmentTransition{trA, trBForA},
			Verdicts:            []ReviewSlotVerdict{vAOnA, vAOnB},
			QuorumDecision:      QuorumEvaluation{Status: QuorumRejected, Reason: "duplicate", DistinctFamilies: []string{"anthropic"}},
			TerminalResult: ReviewSlotTerminalResult{
				GoalID:               w.goalID,
				TaskID:               w.task.ID(),
				WorkGeneration:       1,
				ProtocolID:           w.spec.ProtocolID,
				SpecDigest:           w.subject.SpecDigest,
				StageID:              "review",
				SubjectDigest:        w.subject.SelectedReportDigest,
				SelectedReportDigest: w.subject.SelectedReportDigest,
				Outcome:              TaskRejected,
				ProtocolPhase:        "complete",
				WorkOutcome:          WorkRejected,
				ResolutionOutcome:    "reject",
				Disposition:          DispositionRetry,
				ReasonHash:           Hash("dup"),
				FinalizedAtHeight:    14,
			},
		})
		if err != nil {
			t.Fatalf("SignReviewSlotSettlement(dupSettle): %v", err)
		}
		if _, err := VerifyReviewSlotSettlement(dupSettle, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}); !errors.Is(err, ErrReviewSlotDuplicatePrincipal) {
			t.Fatalf("VerifyReviewSlotSettlement(dup principal A across slots) = %v, want ErrReviewSlotDuplicatePrincipal", err)
		}

		// Reassigning a previously terminated principal (B lost on review-b, then C released on review-a and replaced by B) fails.
		trC := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B died", w.lossRef)
		if err := sess.ApplyTransition(trC); err != nil {
			t.Fatalf("ApplyTransition(trC): %v", err)
		}
		trAtoB := mustSignReplacementAssignment(t, w.auth, w.subject, trA, w.revBPub, TransitionReasonExplicitRelease, "A released", w.lossRef)
		if err := sess.ApplyTransition(trAtoB); !errors.Is(err, ErrReviewSlotDuplicatePrincipal) {
			t.Fatalf("ApplyTransition(reuse dead B) = %v, want ErrReviewSlotDuplicatePrincipal", err)
		}
	})

	t.Run("transitions_after_counted_verdict", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = sess.ApplyTransition(trA)
		_ = sess.ApplyTransition(trB)

		verdictA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "approved")
		if _, err := sess.SubmitVerdict(verdictA); err != nil {
			t.Fatalf("SubmitVerdict(A): %v", err)
		}

		if err := sess.ValidateReplacementAvailable("review-a"); !errors.Is(err, ErrReviewSlotTransitionAfterVerdict) {
			t.Fatalf("ValidateReplacementAvailable(voted slot) = %v, want ErrReviewSlotTransitionAfterVerdict", err)
		}

		trReplaceA := mustSignReplacementAssignment(t, w.auth, w.subject, trA, w.revCPub, TransitionReasonConfirmedTerminalLoss, "attempt post-verdict replacement", w.lossRef)
		if err := sess.ApplyTransition(trReplaceA); !errors.Is(err, ErrReviewSlotTransitionAfterVerdict) {
			t.Fatalf("ApplyTransition(after counted verdict) = %v, want ErrReviewSlotTransitionAfterVerdict", err)
		}

		// Cold verifier also rejects a settlement combining verdictA (epoch 1) with post-verdict transition (epoch 2).
		verdictB := mustSignSlotVerdict(t, w.revB, w.subject, trB, "openai", SeverityAdvisory, true, 0.92, "B approved")
		_, _ = sess.SubmitVerdict(verdictB)
		good, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{FinalizedAtHeight: 15})
		if err != nil {
			t.Fatalf("BuildSettlement: %v", err)
		}
		bad := cloneReviewSlotSettlement(good)
		bad.Transitions = append(bad.Transitions, trReplaceA)
		bad.SelectedAssignments[0] = trReplaceA
		bad, err = SignReviewSlotSettlement(w.auth, bad)
		if err != nil {
			t.Fatalf("SignReviewSlotSettlement(bad): %v", err)
		}
		if _, err := VerifyReviewSlotSettlement(bad, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}); !errors.Is(err, ErrReviewSlotStaleEpoch) {
			t.Fatalf("VerifyReviewSlotSettlement(transition after counted verdict) = %v, want ErrReviewSlotStaleEpoch", err)
		}
	})

	t.Run("conflicting_verdicts", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		_ = sess.ApplyTransition(trA)

		v1 := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "first vote")
		r1, err := sess.SubmitVerdict(v1)
		if err != nil {
			t.Fatalf("SubmitVerdict(v1): %v", err)
		}
		r1Retry, err := sess.SubmitVerdict(v1)
		if err != nil || r1Retry != r1 {
			t.Fatalf("exact retry failed: r=%+v err=%v", r1Retry, err)
		}

		vConflict := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityBlocking, false, 0.10, "flipped vote")
		if _, err := sess.SubmitVerdict(vConflict); !errors.Is(err, ErrReviewSlotVerdictConflict) {
			t.Fatalf("SubmitVerdict(conflict) = %v, want ErrReviewSlotVerdictConflict", err)
		}
	})

	t.Run("missing_dissent_and_late_blocking_concern", func(t *testing.T) {
		w := newP2ATestWorld(t)
		// Blocking severity with approve=true fails immediately.
		sd, _ := w.subject.Digest()
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_, err := SignReviewSlotVerdict(w.revA, w.subject, trA, ReviewSlotVerdict{
			ModelFamily: "anthropic",
			Severity:    SeverityBlocking,
			Approve:     true,
			Score:       0.90,
			Assessment:  "contradictory blocking approve",
		})
		if !errors.Is(err, ErrReviewSlotVerdict) {
			t.Fatalf("SignReviewSlotVerdict(blocking+approve) = %v, want ErrReviewSlotVerdict", err)
		}

		// Real blocking dissent by B on review-b.
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		_ = sess.ApplyTransition(trA)
		_ = sess.ApplyTransition(trB)
		verdictA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "A approves")
		verdictBReject := mustSignSlotVerdict(t, w.revB, w.subject, trB, "openai", SeverityBlocking, false, 0.15, "B blocks on defect")
		_, _ = sess.SubmitVerdict(verdictA)
		_, _ = sess.SubmitVerdict(verdictBReject)

		// Cannot settle as TaskAccepted despite dissent.
		if _, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			Outcome:           TaskAccepted,
			FinalizedAtHeight: 20,
		}); !errors.Is(err, ErrReviewSlotDecisionMismatch) {
			t.Fatalf("BuildSettlement(accepted with dissent) = %v, want ErrReviewSlotDecisionMismatch", err)
		}

		// Legitimate TaskRejected preserves dissent.
		rejectedSettle, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			Outcome:           TaskRejected,
			FinalizedAtHeight: 20,
		})
		if err != nil {
			t.Fatalf("BuildSettlement(rejected): %v", err)
		}
		if !rejectedSettle.TerminalResult.HasWitnessDissent || !slices.Equal(rejectedSettle.TerminalResult.DissentingWitnesses, []string{w.revBPub.ID()}) {
			t.Fatalf("rejected settlement did not record B dissent cleanly: %+v", rejectedSettle.TerminalResult)
		}

		// Suppressing B's dissent in TerminalResult fails with ErrReviewSlotMissingDissent.
		suppressed := cloneReviewSlotSettlement(rejectedSettle)
		suppressed.TerminalResult.HasWitnessDissent = false
		suppressed.TerminalResult.DissentingWitnesses = nil
		suppressed, err = SignReviewSlotSettlement(w.auth, suppressed)
		if err != nil {
			t.Fatalf("SignReviewSlotSettlement(suppressed): %v", err)
		}
		if _, err := VerifyReviewSlotSettlement(suppressed, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}); !errors.Is(err, ErrReviewSlotMissingDissent) {
			t.Fatalf("VerifyReviewSlotSettlement(suppressed dissent) = %v, want ErrReviewSlotMissingDissent", err)
		}

		// Dropping B's verdict from Verdicts to pretend TaskAccepted fails.
		dropped := cloneReviewSlotSettlement(rejectedSettle)
		dropped.Verdicts = []ReviewSlotVerdict{verdictA}
		dropped.TerminalResult.Outcome = TaskAccepted
		dropped.TerminalResult.ProtocolPhase = "complete"
		dropped.TerminalResult.ResolutionOutcome = "accept"
		dropped.TerminalResult.WorkOutcome = WorkCompleted
		dropped.TerminalResult.Disposition = DispositionContinue
		dropped.TerminalResult.HasWitnessDissent = false
		dropped.TerminalResult.DissentingWitnesses = nil
		dropped.TerminalResult.ReviewingWitnesses = []string{w.revAPub.ID()}
		dropped.TerminalResult.MissingSlots = []string{"review-b"}
		evalDrop, _ := w.subject.Quorum.EvaluateQuorumWithContext([]GradedReview{verdictA.toGradedReview()}, w.subject.ReviewPolicy, w.subject.WorkerModelFamily)
		dropped.QuorumDecision = evalDrop
		dropped.OutputManifest = &w.subject.ReviewInputManifest
		dropped, err = SignReviewSlotSettlement(w.auth, dropped)
		if err != nil {
			t.Fatalf("SignReviewSlotSettlement(dropped): %v", err)
		}
		if _, err := VerifyReviewSlotSettlement(dropped, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}); !errors.Is(err, ErrReviewSlotDecisionMismatch) {
			t.Fatalf("VerifyReviewSlotSettlement(dropped dissent) = %v, want ErrReviewSlotDecisionMismatch", err)
		}

		// Late blocking concern on a 1-of-2 quorum blocks TaskAccepted and remains visible on hold (TaskIncomplete).
		_ = sd
		q12 := WitnessQuorum{RequiredM: 1, TotalN: 2, RequiredFamilies: 1, RequireStrictCrossFamily: true}
		specDigest, _ := w.spec.Digest()
		subj12, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           specDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots:                []ReviewSlotSpec{{SlotID: "review-a"}, {SlotID: "review-b"}},
			Quorum:               q12,
			ReviewPolicy:         w.subject.ReviewPolicy,
			EligiblePrincipals:   w.subject.EligiblePrincipals,
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(1-of-2): %v", err)
		}
		sess12, _ := NewReviewSlotSession(w.authPub, subj12)
		tr12A := mustSignInitialAssignment(t, w.auth, subj12, "review-a", w.revAPub)
		tr12B := mustSignInitialAssignment(t, w.auth, subj12, "review-b", w.revBPub)
		_ = sess12.ApplyTransition(tr12A)
		_ = sess12.ApplyTransition(tr12B)
		tr12C := mustSignReplacementAssignment(t, w.auth, subj12, tr12B, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B died", w.lossRef)
		_ = sess12.ApplyTransition(tr12C)
		v12A := mustSignSlotVerdict(t, w.revA, subj12, tr12A, "anthropic", SeverityAdvisory, true, 0.95, "A ok")
		_, _ = sess12.SubmitVerdict(v12A)

		// Fenced B arrives late with a blocking defect report -> audit-only safety hold!
		lateBBlock := mustSignSlotVerdict(t, w.revB, subj12, tr12B, "openai", SeverityBlocking, false, 0.05, "late critical finding")
		if err := sess12.RecordLateAuditVerdict(lateBBlock); err != nil {
			t.Fatalf("RecordLateAuditVerdict: %v", err)
		}
		if !sess12.HasLateBlockingConcern() {
			t.Fatalf("expected HasLateBlockingConcern=true")
		}
		if _, err := sess12.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			Outcome:           TaskAccepted,
			FinalizedAtHeight: 25,
		}); !errors.Is(err, ErrReviewSlotLateBlockingConcern) {
			t.Fatalf("BuildSettlement(accepted with late blocking concern) = %v, want ErrReviewSlotLateBlockingConcern", err)
		}
		holdSettle, err := sess12.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			Outcome:           TaskIncomplete,
			FinalizedAtHeight: 25,
		})
		if err != nil {
			t.Fatalf("BuildSettlement(incomplete hold): %v", err)
		}
		holdRes, err := VerifyReviewSlotSettlement(holdSettle, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		})
		if err != nil {
			t.Fatalf("VerifyReviewSlotSettlement(incomplete hold): %v", err)
		}
		if !holdRes.HasLateBlockingConcern || !slices.Equal(holdRes.LateBlockingPrincipals, []string{w.revBPub.ID()}) {
			t.Fatalf("late blocking concern not surfaced in cold verification result: %+v", holdRes)
		}
	})

	t.Run("unauthorized_eligibility_expansion_and_guided_pin_and_exhaustion", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = sess.ApplyTransition(trA)
		_ = sess.ApplyTransition(trB)

		// Assigning outsider D (not in EligiblePrincipals) fails.
		trD := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revDPub, TransitionReasonConfirmedTerminalLoss, "outsider D", w.lossRef)
		if err := sess.ApplyTransition(trD); !errors.Is(err, ErrReviewSlotUnauthorizedEligibility) {
			t.Fatalf("ApplyTransition(outsider D) = %v, want ErrReviewSlotUnauthorizedEligibility", err)
		}

		// Tampering ReviewSubject to append outsider D without re-signing fails.
		tamperedSubj := cloneReviewSubject(w.subject)
		tamperedSubj.EligiblePrincipals = append(tamperedSubj.EligiblePrincipals, ReviewEligiblePrincipal{Principal: w.revDPub, ModelFamily: "qwen"})
		slices.SortFunc(tamperedSubj.EligiblePrincipals, func(a, b ReviewEligiblePrincipal) int {
			return strings.Compare(a.Principal.ID(), b.Principal.ID())
		})
		if err := VerifyReviewSubject(w.authPub, tamperedSubj); !errors.Is(err, ErrReviewSlotSubject) {
			t.Fatalf("VerifyReviewSubject(tampered eligible) = %v, want ErrReviewSlotSubject", err)
		}

		// Expanding EligiblePrincipals beyond Spec.AllowedWitnesses fails settlement verification.
		expandedSubj, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots:                []ReviewSlotSpec{{SlotID: "review-a"}, {SlotID: "review-b"}},
			Quorum:               w.subject.Quorum,
			ReviewPolicy:         w.subject.ReviewPolicy,
			EligiblePrincipals: append(slices.Clone(w.subject.EligiblePrincipals), ReviewEligiblePrincipal{
				Principal:   w.revDPub,
				ModelFamily: "qwen",
			}),
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(expanded): %v", err)
		}
		expSess, _ := NewReviewSlotSession(w.authPub, expandedSubj)
		eTrA := mustSignInitialAssignment(t, w.auth, expandedSubj, "review-a", w.revAPub)
		eTrD := mustSignInitialAssignment(t, w.auth, expandedSubj, "review-b", w.revDPub)
		_ = expSess.ApplyTransition(eTrA)
		_ = expSess.ApplyTransition(eTrD)
		eVA := mustSignSlotVerdict(t, w.revA, expandedSubj, eTrA, "anthropic", SeverityAdvisory, true, 0.95, "ok")
		eVD := mustSignSlotVerdict(t, w.revD, expandedSubj, eTrD, "qwen", SeverityAdvisory, true, 0.95, "ok")
		_, _ = expSess.SubmitVerdict(eVA)
		_, _ = expSess.SubmitVerdict(eVD)
		if _, err := expSess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			Spec:              &w.spec,
			WorkerPublic:      &w.workPub,
			Report:            &w.report,
			FinalizedAtHeight: 30,
		}); !errors.Is(err, ErrReviewSlotUnauthorizedEligibility) {
			t.Fatalf("BuildSettlement(spec AllowedWitnesses exceeded) = %v, want ErrReviewSlotUnauthorizedEligibility", err)
		}

		// Guided pin forbids substituting a different principal.
		pinnedSubj, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots: []ReviewSlotSpec{
				{SlotID: "review-a"},
				{SlotID: "review-b", PinnedPrincipalID: w.revBPub.ID()},
			},
			Quorum:             w.subject.Quorum,
			ReviewPolicy:       w.subject.ReviewPolicy,
			EligiblePrincipals: w.subject.EligiblePrincipals,
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(pinned): %v", err)
		}
		pinSess, _ := NewReviewSlotSession(w.authPub, pinnedSubj)
		pTrB := mustSignInitialAssignment(t, w.auth, pinnedSubj, "review-b", w.revBPub)
		_ = pinSess.ApplyTransition(pTrB)
		if err := pinSess.ValidateReplacementAvailable("review-b"); !errors.Is(err, ErrReviewSlotGuidedPin) {
			t.Fatalf("ValidateReplacementAvailable(pinned) = %v, want ErrReviewSlotGuidedPin", err)
		}
		pTrC := mustSignReplacementAssignment(t, w.auth, pinnedSubj, pTrB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "replace pinned B", w.lossRef)
		if err := pinSess.ApplyTransition(pTrC); !errors.Is(err, ErrReviewSlotGuidedPin) {
			t.Fatalf("ApplyTransition(replace pinned) = %v, want ErrReviewSlotGuidedPin", err)
		}

		// Eligibility pool exhaustion blocks replacement when no alternate remains.
		noReserveSubj, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots:                []ReviewSlotSpec{{SlotID: "review-a"}, {SlotID: "review-b"}},
			Quorum:               w.subject.Quorum,
			ReviewPolicy:         w.subject.ReviewPolicy,
			EligiblePrincipals: []ReviewEligiblePrincipal{
				{Principal: w.revAPub, ModelFamily: "anthropic"},
				{Principal: w.revBPub, ModelFamily: "openai"},
			},
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(no reserve): %v", err)
		}
		exSess, _ := NewReviewSlotSession(w.authPub, noReserveSubj)
		_ = exSess.ApplyTransition(mustSignInitialAssignment(t, w.auth, noReserveSubj, "review-a", w.revAPub))
		_ = exSess.ApplyTransition(mustSignInitialAssignment(t, w.auth, noReserveSubj, "review-b", w.revBPub))
		if err := exSess.ValidateReplacementAvailable("review-b"); !errors.Is(err, ErrReviewSlotEligibilityExhausted) {
			t.Fatalf("ValidateReplacementAvailable(exhausted) = %v, want ErrReviewSlotEligibilityExhausted", err)
		}
	})

	t.Run("zero_dual_readers_and_strict_profile_cutover", func(t *testing.T) {
		w := newP2ATestWorld(t)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		vA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "ok")
		rawV, _ := EncodeReviewSlotVerdictCanonical(vA)

		// Legacy GradedReview JSON must fail closed in DecodeReviewSlotVerdictStrict.
		legacyChal, _ := ComputeReviewChallengeDigest(w.spec, "review", w.report.Digest)
		legacyRev, err := SignGradedReview(w.revA, GradedReview{
			ProtocolID:      w.spec.ProtocolID,
			StageID:         "review",
			TargetDigest:    w.report.Digest,
			ReviewerID:      w.revAPub.ID(),
			ModelFamily:     "anthropic",
			Severity:        SeverityAdvisory,
			Approve:         true,
			Score:           0.95,
			Assessment:      "legacy review",
			ChallengeDigest: legacyChal,
		})
		if err != nil {
			t.Fatalf("SignGradedReview: %v", err)
		}
		rawLegacy, err := EncodeCanonicalJSON(legacyRev, MaxWireSmallBytes)
		if err != nil {
			t.Fatalf("EncodeCanonicalJSON(legacyRev): %v", err)
		}
		if _, err := DecodeReviewSlotVerdictStrict(rawLegacy); err == nil {
			t.Fatalf("DecodeReviewSlotVerdictStrict accepted legacy GradedReview JSON")
		}

		// Wrong profile, generation, schema, or kind fails closed.
		badProfile := strings.Replace(string(rawV), ReviewSlotProfile, "nexum/v3", 1)
		if _, err := DecodeReviewSlotVerdictStrict([]byte(badProfile)); !errors.Is(err, ErrReviewSlotProfile) {
			t.Fatalf("wrong wire_profile got %v, want ErrReviewSlotProfile", err)
		}
		badGen := strings.Replace(string(rawV), `"wire_generation":3`, `"wire_generation":2`, 1)
		if _, err := DecodeReviewSlotVerdictStrict([]byte(badGen)); !errors.Is(err, ErrWireUnsupportedGeneration) {
			t.Fatalf("wrong wire_generation got %v, want ErrWireUnsupportedGeneration", err)
		}
		badSchema := strings.Replace(string(rawV), `"nexum.wire/v3"`, `"nexum.wire/v2"`, 1)
		if _, err := DecodeReviewSlotVerdictStrict([]byte(badSchema)); !errors.Is(err, ErrWireUnsupportedSchema) {
			t.Fatalf("wrong wire_schema got %v, want ErrWireUnsupportedSchema", err)
		}
		badKind := strings.Replace(string(rawV), string(WireKindReviewSlotVerdict), string(WireKindTaskHandoffV3), 1)
		if _, err := DecodeReviewSlotVerdictStrict([]byte(badKind)); !errors.Is(err, ErrWireKindMismatch) {
			t.Fatalf("wrong wire_kind got %v, want ErrWireKindMismatch", err)
		}

		// Replacing ChallengeDigest with legacy ComputeReviewChallengeDigest fails signature/challenge check.
		vBadChal := cloneReviewSlotVerdict(vA)
		vBadChal.ChallengeDigest = legacyChal
		if err := VerifyReviewSlotVerdict(w.revAPub, w.subject, trA, vBadChal); !errors.Is(err, ErrReviewSlotVerdict) {
			t.Fatalf("VerifyReviewSlotVerdict(legacy challenge) = %v, want ErrReviewSlotVerdict", err)
		}
	})
}

// TestReviewSlots_FreshnessOutputSwapCausalSoDAndConcurrency tests:
// 1. Source/input or policy change with identical output bytes cannot reuse old verdicts/settlement.
// 2. Post-review OutputManifest tampering is rejected.
// 3. CausalSoD fork taint and missing SoD context are rejected.
// 4. Replacement without EvidenceRef is rejected.
// 5. Concurrent session operations pass cleanly under -race.
func TestReviewSlots_FreshnessOutputSwapCausalSoDAndConcurrency(t *testing.T) {
	t.Parallel()

	t.Run("same_output_bytes_changed_inputs_or_policy_rejected", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = sess.ApplyTransition(trA)
		_ = sess.ApplyTransition(trB)
		vA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "ok")
		vB := mustSignSlotVerdict(t, w.revB, w.subject, trB, "openai", SeverityAdvisory, true, 0.92, "ok")
		_, _ = sess.SubmitVerdict(vA)
		_, _ = sess.SubmitVerdict(vB)
		settled, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{FinalizedAtHeight: 11})
		if err != nil {
			t.Fatalf("BuildSettlement: %v", err)
		}

		// Same output bytes (w.outRef, same SelectedReportDigest), but changed input source artifact!
		newInRef := NamedArtifact{Name: "source_tree", Ref: testArtifactRef("source-bytes-v2-changed")}
		newSubj, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest, // Identical output bytes!
			ReviewInputManifest: EvidenceManifest{
				MethodHash: w.subject.ReviewInputManifest.MethodHash,
				Inputs:     []NamedArtifact{newInRef},
				Outputs:    []NamedArtifact{w.outRef}, // Identical output!
				Claims:     w.subject.ReviewInputManifest.Claims,
			},
			Slots:              w.subject.Slots,
			Quorum:             w.subject.Quorum,
			ReviewPolicy:       w.subject.ReviewPolicy,
			EligiblePrincipals: w.subject.EligiblePrincipals,
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(newInRef): %v", err)
		}
		newSubjDigest, _ := newSubj.Digest()
		oldSubjDigest, _ := w.subject.Digest()
		if newSubjDigest == oldSubjDigest {
			t.Fatalf("expected changed input manifest to produce distinct SubjectDigest")
		}

		// Old verdict cannot discharge new subject.
		if err := VerifyReviewSlotVerdict(w.revAPub, newSubj, trA, vA); !errors.Is(err, ErrReviewSlotSubjectMismatch) {
			t.Fatalf("VerifyReviewSlotVerdict(old verdict on new subject) = %v, want ErrReviewSlotSubjectMismatch", err)
		}
		// Historical settlement is valid for old subject, but rejected for current newSubjDigest.
		if _, err := VerifyReviewSlotSettlementFreshness(settled, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}, newSubjDigest); !errors.Is(err, ErrReviewSlotStaleSubject) {
			t.Fatalf("VerifyReviewSlotSettlementFreshness(stale subject) = %v, want ErrReviewSlotStaleSubject", err)
		}

		// Swapping OutputManifest.Outputs after review fails.
		swapped := cloneReviewSlotSettlement(settled)
		swappedOut := NamedArtifact{Name: "answer", Ref: testArtifactRef("unreviewed-swapped-output")}
		swapped.OutputManifest.Outputs = []NamedArtifact{swappedOut}
		swapped.TerminalResult.Artifacts = []TaskArtifact{{Slot: "answer", Digest: swappedOut.Ref.Digest}}
		swapped, err = SignReviewSlotSettlement(w.auth, swapped)
		if err != nil {
			t.Fatalf("SignReviewSlotSettlement(swapped): %v", err)
		}
		if _, err := VerifyReviewSlotSettlement(swapped, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}); !errors.Is(err, ErrReviewSlotSubjectMismatch) {
			t.Fatalf("VerifyReviewSlotSettlement(swapped output) = %v, want ErrReviewSlotSubjectMismatch", err)
		}
	})

	t.Run("replacement_requires_evidence_ref_and_causal_sod", func(t *testing.T) {
		w := newP2ATestWorld(t)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		sd, _ := w.subject.Digest()
		bd, _ := trB.Digest()
		if _, err := SignAssignmentTransition(w.auth, AssignmentTransition{
			SubjectDigest:         sd,
			SlotID:                "review-b",
			PriorAssignmentDigest: bd,
			PriorEpoch:            1,
			NextEpoch:             2,
			PriorPrincipalID:      w.revBPub.ID(),
			PrincipalID:           w.revCPub.ID(),
			ReasonCode:            TransitionReasonConfirmedTerminalLoss,
			Reason:                "missing evidence ref",
		}); !errors.Is(err, ErrReviewSlotTransition) {
			t.Fatalf("SignAssignmentTransition(missing evidence_ref) = %v, want ErrReviewSlotTransition", err)
		}

		// Worker in EligiblePrincipals fails static SoD.
		workerInPool := cloneReviewSubject(w.subject)
		workerInPool.EligibilityDigest = ""
		workerInPool.Signature = nil
		workerInPool.EligiblePrincipals = append(workerInPool.EligiblePrincipals, ReviewEligiblePrincipal{Principal: w.workPub, ModelFamily: "gemini"})
		if _, err := SignReviewSubject(w.auth, workerInPool); !errors.Is(err, ErrProtocolV3SoD) {
			t.Fatalf("SignReviewSubject(worker in pool) = %v, want ErrProtocolV3SoD", err)
		}

		// CausalSoD enforcement: fork-tainted reviewer C sharing ForkRootConvID with worker fails cold settlement verification.
		sodPolicy := CausalSoDPolicy{RequireCrossFamilyAllStages: true}
		sodPolDigest, err := ComputeSoDPolicyDigest(sodPolicy)
		if err != nil {
			t.Fatalf("ComputeSoDPolicyDigest: %v", err)
		}
		sodSubj, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots:                w.subject.Slots,
			Quorum:               w.subject.Quorum,
			ReviewPolicy:         w.subject.ReviewPolicy,
			RequireCausalSoD:     true,
			SoDPolicyDigest:      sodPolDigest,
			EligiblePrincipals:   w.subject.EligiblePrincipals,
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(sodSubj): %v", err)
		}

		// Build clean CausalSoDProofBundle first -> succeeds.
		cleanGraph := NewEmptyCausalSoDGraph(sodPolicy)
		for _, act := range []ActorIdentity{
			{ID: w.authPub.ID(), PubKey: w.authPub.Signing, IsCoordinator: true},
			{ID: w.workPub.ID(), PubKey: w.workPub.Signing, ModelFamily: "gemini", ConvID: "conv-w", ForkRootConvID: "root-w"},
			{ID: w.revAPub.ID(), PubKey: w.revAPub.Signing, ModelFamily: "anthropic", ConvID: "conv-a", ForkRootConvID: "root-a"},
			{ID: w.revBPub.ID(), PubKey: w.revBPub.Signing, ModelFamily: "openai", ConvID: "conv-b", ForkRootConvID: "root-b"},
			{ID: w.revCPub.ID(), PubKey: w.revCPub.Signing, ModelFamily: "deepseek", ConvID: "conv-c", ForkRootConvID: "root-c"},
		} {
			if err := cleanGraph.RegisterActor(act); err != nil {
				t.Fatalf("RegisterActor: %v", err)
			}
		}
		if err := cleanGraph.AddStage(StageArtifactEvent{StageID: "review", Generation: 1, WorkerID: w.workPub.ID()}); err != nil {
			t.Fatalf("AddStage: %v", err)
		}
		cleanBundle, err := cleanGraph.ExportProofBundle()
		if err != nil {
			t.Fatalf("ExportProofBundle: %v", err)
		}

		sodSess, _ := NewReviewSlotSession(w.authPub, sodSubj)
		sTrA := mustSignInitialAssignment(t, w.auth, sodSubj, "review-a", w.revAPub)
		sTrB := mustSignInitialAssignment(t, w.auth, sodSubj, "review-b", w.revBPub)
		_ = sodSess.ApplyTransition(sTrA)
		_ = sodSess.ApplyTransition(sTrB)
		sTrC := mustSignReplacementAssignment(t, w.auth, sodSubj, sTrB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B died", w.lossRef)
		_ = sodSess.ApplyTransition(sTrC)
		sVA := mustSignSlotVerdict(t, w.revA, sodSubj, sTrA, "anthropic", SeverityAdvisory, true, 0.95, "ok")
		sVC := mustSignSlotVerdict(t, w.revC, sodSubj, sTrC, "deepseek", SeverityAdvisory, true, 0.92, "ok")
		_, _ = sodSess.SubmitVerdict(sVA)
		_, _ = sodSess.SubmitVerdict(sVC)

		// Missing SoDProof when RequireCausalSoD=true fails closed.
		if _, err := sodSess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			FinalizedAtHeight: 40,
		}); !errors.Is(err, ErrSoDContextMissingV3) {
			t.Fatalf("BuildSettlement(missing SoDProof) = %v, want ErrSoDContextMissingV3", err)
		}

		sodCtx := TrustedSoDContextV3{
			RequireCausalSoD:     true,
			ExpectedPolicyDigest: sodPolDigest,
		}
		sodSettle, err := sodSess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			SoDProof:          &cleanBundle,
			SoDContext:        sodCtx,
			FinalizedAtHeight: 40,
		})
		if err != nil {
			t.Fatalf("BuildSettlement(clean SoD): %v", err)
		}
		sodRes, err := VerifyReviewSlotSettlement(sodSettle, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
			SoDContext:        sodCtx,
		})
		if err != nil || !sodRes.SoDVerified {
			t.Fatalf("VerifyReviewSlotSettlement(clean SoD) = %+v, err=%v", sodRes, err)
		}

		// Now taint reviewer C with worker's ForkRootConvID ("root-w") -> must fail CausalSoD!
		taintedBundle := cloneCausalSoDProofBundle(&cleanBundle)
		for i := range taintedBundle.Actors {
			if taintedBundle.Actors[i].ID == w.revCPub.ID() {
				taintedBundle.Actors[i].ForkRootConvID = "root-w"
			}
		}
		taintedSettle := cloneReviewSlotSettlement(sodSettle)
		taintedSettle.SoDProof = taintedBundle
		taintedSettle, err = SignReviewSlotSettlement(w.auth, taintedSettle)
		if err != nil {
			t.Fatalf("SignReviewSlotSettlement(tainted): %v", err)
		}
		if _, err := VerifyReviewSlotSettlement(taintedSettle, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
			SoDContext:        sodCtx,
		}); !errors.Is(err, ErrForkTaintViolation) {
			t.Fatalf("VerifyReviewSlotSettlement(fork-tainted C) = %v, want ErrForkTaintViolation", err)
		}

		// Latent-state taint (shared LatentTaintIDs with worker) fails CausalSoD!
		latentBundle := cloneCausalSoDProofBundle(&cleanBundle)
		for i := range latentBundle.Actors {
			if latentBundle.Actors[i].ID == w.workPub.ID() || latentBundle.Actors[i].ID == w.revCPub.ID() {
				latentBundle.Actors[i].LatentTaintIDs = []string{"kv-cache-class-1"}
			}
		}
		latentSettle := cloneReviewSlotSettlement(sodSettle)
		latentSettle.SoDProof = latentBundle
		latentSettle, err = SignReviewSlotSettlement(w.auth, latentSettle)
		if err != nil {
			t.Fatalf("SignReviewSlotSettlement(latent): %v", err)
		}
		if _, err := VerifyReviewSlotSettlement(latentSettle, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
			SoDContext:        sodCtx,
		}); !errors.Is(err, ErrLatentTaintViolation) {
			t.Fatalf("VerifyReviewSlotSettlement(latent-tainted C) = %v, want ErrLatentTaintViolation", err)
		}
	})

	t.Run("concurrent_session_race_safety", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, err := NewReviewSlotSession(w.authPub, w.subject)
		if err != nil {
			t.Fatalf("NewReviewSlotSession: %v", err)
		}
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		if err := sess.ApplyTransition(trA); err != nil {
			t.Fatalf("ApplyTransition(A): %v", err)
		}
		if err := sess.ApplyTransition(trB); err != nil {
			t.Fatalf("ApplyTransition(B): %v", err)
		}
		vA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "concurrent A")
		trC := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B died", w.lossRef)
		if err := sess.ApplyTransition(trC); err != nil {
			t.Fatalf("ApplyTransition(C): %v", err)
		}
		vC := mustSignSlotVerdict(t, w.revC, w.subject, trC, "deepseek", SeverityAdvisory, true, 0.91, "concurrent C")

		var wg sync.WaitGroup
		errs := make(chan error, 32)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if _, err := sess.SubmitVerdict(vA); err != nil {
					errs <- fmt.Errorf("submit A %d: %w", idx, err)
					return
				}
				if _, err := sess.SubmitVerdict(vC); err != nil {
					errs <- fmt.Errorf("submit C %d: %w", idx, err)
					return
				}
				if err := sess.ApplyTransition(trA); !errors.Is(err, ErrReviewSlotTransitionAfterVerdict) && err != nil {
					errs <- fmt.Errorf("retry A %d: %w", idx, err)
					return
				}
				_, _ = sess.Evaluate()
				_ = sess.Transitions()
				_ = sess.SelectedAssignments()
				_ = sess.Verdicts()
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		settled, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{FinalizedAtHeight: 50})
		if err != nil {
			t.Fatalf("BuildSettlement(race): %v", err)
		}
		if settled.TerminalResult.Outcome != TaskAccepted {
			t.Fatalf("expected TaskAccepted, got %v", settled.TerminalResult.Outcome)
		}
	})
}

// TestReviewSlots_PolicyDiversityLimitsAndStrictWire verifies family diversity,
// score/major policy caps, max_slot_epoch bounds, canonical round-trips across
// all 4 P2A record kinds, and strict JSON wire refusals.
func TestReviewSlots_PolicyDiversityLimitsAndStrictWire(t *testing.T) {
	t.Parallel()

	t.Run("family_diversity_major_cap_and_score_policy", func(t *testing.T) {
		w := newP2ATestWorld(t)

		// Same family on both slots fails RequiredFamilies=2 -> QuorumRejected / TaskAccepted rejected.
		sameFamSubj, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots:                w.subject.Slots,
			Quorum:               w.subject.Quorum,
			ReviewPolicy:         w.subject.ReviewPolicy,
			EligiblePrincipals: []ReviewEligiblePrincipal{
				{Principal: w.revAPub, ModelFamily: "anthropic"},
				{Principal: w.revBPub, ModelFamily: "anthropic"},
			},
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(sameFam): %v", err)
		}
		sfSess, _ := NewReviewSlotSession(w.authPub, sameFamSubj)
		sTrA := mustSignInitialAssignment(t, w.auth, sameFamSubj, "review-a", w.revAPub)
		sTrB := mustSignInitialAssignment(t, w.auth, sameFamSubj, "review-b", w.revBPub)
		_ = sfSess.ApplyTransition(sTrA)
		_ = sfSess.ApplyTransition(sTrB)
		_, _ = sfSess.SubmitVerdict(mustSignSlotVerdict(t, w.revA, sameFamSubj, sTrA, "anthropic", SeverityAdvisory, true, 0.95, "ok"))
		_, _ = sfSess.SubmitVerdict(mustSignSlotVerdict(t, w.revB, sameFamSubj, sTrB, "anthropic", SeverityAdvisory, true, 0.95, "ok"))
		if _, err := sfSess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			Outcome:           TaskAccepted,
			FinalizedAtHeight: 60,
		}); !errors.Is(err, ErrReviewSlotDecisionMismatch) {
			t.Fatalf("same-family BuildSettlement(accepted) = %v, want ErrReviewSlotDecisionMismatch", err)
		}

		// Major severity exceeding MaxAllowedMajor=0 cannot settle accepted.
		majSess, _ := NewReviewSlotSession(w.authPub, w.subject)
		mTrA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		mTrB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = majSess.ApplyTransition(mTrA)
		_ = majSess.ApplyTransition(mTrB)
		_, _ = majSess.SubmitVerdict(mustSignSlotVerdict(t, w.revA, w.subject, mTrA, "anthropic", SeverityMajor, true, 0.80, "major issue"))
		_, _ = majSess.SubmitVerdict(mustSignSlotVerdict(t, w.revB, w.subject, mTrB, "openai", SeverityAdvisory, true, 0.95, "ok"))
		if _, err := majSess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			Outcome:           TaskAccepted,
			FinalizedAtHeight: 61,
		}); !errors.Is(err, ErrReviewSlotDecisionMismatch) {
			t.Fatalf("major-cap BuildSettlement(accepted) = %v, want ErrReviewSlotDecisionMismatch", err)
		}

		// Score below MinAverageScore=0.75 cannot settle accepted.
		lowSess, _ := NewReviewSlotSession(w.authPub, w.subject)
		lTrA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		lTrB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = lowSess.ApplyTransition(lTrA)
		_ = lowSess.ApplyTransition(lTrB)
		_, _ = lowSess.SubmitVerdict(mustSignSlotVerdict(t, w.revA, w.subject, lTrA, "anthropic", SeverityMinor, true, 0.50, "low score"))
		_, _ = lowSess.SubmitVerdict(mustSignSlotVerdict(t, w.revB, w.subject, lTrB, "openai", SeverityMinor, true, 0.60, "low score"))
		if _, err := lowSess.BuildSettlement(w.auth, ReviewSlotSettlementParams{
			Outcome:           TaskAccepted,
			FinalizedAtHeight: 62,
		}); !errors.Is(err, ErrReviewSlotDecisionMismatch) {
			t.Fatalf("low-score BuildSettlement(accepted) = %v, want ErrReviewSlotDecisionMismatch", err)
		}
	})

	t.Run("max_slot_epoch_bound_enforced", func(t *testing.T) {
		w := newP2ATestWorld(t)
		capSubj, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots:                w.subject.Slots,
			Quorum:               w.subject.Quorum,
			ReviewPolicy:         w.subject.ReviewPolicy,
			MaxSlotEpoch:         1,
			EligiblePrincipals:   w.subject.EligiblePrincipals,
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(MaxSlotEpoch=1): %v", err)
		}
		capSess, _ := NewReviewSlotSession(w.authPub, capSubj)
		cTrB := mustSignInitialAssignment(t, w.auth, capSubj, "review-b", w.revBPub)
		_ = capSess.ApplyTransition(cTrB)
		if err := capSess.ValidateReplacementAvailable("review-b"); !errors.Is(err, ErrReviewSlotTransition) {
			t.Fatalf("ValidateReplacementAvailable(max epoch 1) = %v, want ErrReviewSlotTransition", err)
		}
		cTrC := mustSignReplacementAssignment(t, w.auth, capSubj, cTrB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "over cap", w.lossRef)
		if err := capSess.ApplyTransition(cTrC); !errors.Is(err, ErrReviewSlotTransition) {
			t.Fatalf("ApplyTransition(epoch 2 > MaxSlotEpoch=1) = %v, want ErrReviewSlotTransition", err)
		}
	})

	t.Run("canonical_round_trips_and_strict_json_refusals", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sess, _ := NewReviewSlotSession(w.authPub, w.subject)
		trA := mustSignInitialAssignment(t, w.auth, w.subject, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		_ = sess.ApplyTransition(trA)
		_ = sess.ApplyTransition(trB)
		vA := mustSignSlotVerdict(t, w.revA, w.subject, trA, "anthropic", SeverityAdvisory, true, 0.95, "ok")
		vB := mustSignSlotVerdict(t, w.revB, w.subject, trB, "openai", SeverityAdvisory, true, 0.93, "ok")
		_, _ = sess.SubmitVerdict(vA)
		_, _ = sess.SubmitVerdict(vB)
		settled, err := sess.BuildSettlement(w.auth, ReviewSlotSettlementParams{FinalizedAtHeight: 70})
		if err != nil {
			t.Fatalf("BuildSettlement: %v", err)
		}

		rawSubj, err := EncodeReviewSubjectCanonical(w.subject)
		if err != nil {
			t.Fatalf("EncodeReviewSubjectCanonical: %v", err)
		}
		decSubj, err := DecodeReviewSubjectStrict(rawSubj)
		if err != nil {
			t.Fatalf("DecodeReviewSubjectStrict: %v", err)
		}
		rtSubj, _ := EncodeReviewSubjectCanonical(decSubj)
		if !bytes.Equal(rawSubj, rtSubj) {
			t.Fatalf("ReviewSubject canonical round-trip byte mismatch")
		}

		rawTr, err := EncodeAssignmentTransitionCanonical(trA)
		if err != nil {
			t.Fatalf("EncodeAssignmentTransitionCanonical: %v", err)
		}
		decTr, err := DecodeAssignmentTransitionStrict(rawTr)
		if err != nil {
			t.Fatalf("DecodeAssignmentTransitionStrict: %v", err)
		}
		rtTr, _ := EncodeAssignmentTransitionCanonical(decTr)
		if !bytes.Equal(rawTr, rtTr) {
			t.Fatalf("AssignmentTransition canonical round-trip byte mismatch")
		}

		rawV, err := EncodeReviewSlotVerdictCanonical(vA)
		if err != nil {
			t.Fatalf("EncodeReviewSlotVerdictCanonical: %v", err)
		}
		decV, err := DecodeReviewSlotVerdictStrict(rawV)
		if err != nil {
			t.Fatalf("DecodeReviewSlotVerdictStrict: %v", err)
		}
		rtV, _ := EncodeReviewSlotVerdictCanonical(decV)
		if !bytes.Equal(rawV, rtV) {
			t.Fatalf("ReviewSlotVerdict canonical round-trip byte mismatch")
		}

		rawSet, err := EncodeReviewSlotSettlementCanonical(settled)
		if err != nil {
			t.Fatalf("EncodeReviewSlotSettlementCanonical: %v", err)
		}
		decSet, err := DecodeReviewSlotSettlementStrict(rawSet)
		if err != nil {
			t.Fatalf("DecodeReviewSlotSettlementStrict: %v", err)
		}
		rtSet, _ := EncodeReviewSlotSettlementCanonical(decSet)
		if !bytes.Equal(rawSet, rtSet) {
			t.Fatalf("ReviewSlotSettlement canonical round-trip byte mismatch")
		}

		// Strict JSON rejections: duplicate key, unknown field, unsafe >2^53-1 integer, trailing bytes.
		dupKey := strings.Replace(string(rawTr), `"slot_id":"review-a"`, `"slot_id":"review-a","\u0073lot_id":"review-b"`, 1)
		if _, err := DecodeAssignmentTransitionStrict([]byte(dupKey)); !errors.Is(err, ErrWireDuplicateKey) {
			t.Fatalf("dup key got %v, want ErrWireDuplicateKey", err)
		}
		unkField := strings.Replace(string(rawTr), `"slot_id":"review-a"`, `"slot_id":"review-a","extra":"bad"`, 1)
		if _, err := DecodeAssignmentTransitionStrict([]byte(unkField)); !errors.Is(err, ErrWireUnknownField) {
			t.Fatalf("unknown field got %v, want ErrWireUnknownField", err)
		}
		unsafeNum := strings.Replace(string(rawSubj), `"work_generation":1`, `"work_generation":9007199254740992`, 1)
		if _, err := DecodeReviewSubjectStrict([]byte(unsafeNum)); !errors.Is(err, ErrWireUnsafeNumber) {
			t.Fatalf("unsafe >2^53 int got %v, want ErrWireUnsafeNumber", err)
		}
		trailing := append(slices.Clone(rawV), []byte(" {}")...)
		if _, err := DecodeReviewSlotVerdictStrict(trailing); !errors.Is(err, ErrWireTrailingData) {
			t.Fatalf("trailing data got %v, want ErrWireTrailingData", err)
		}

		// Wrong ExpectedProfile, wrong ExpectedHead, wrong ExpectedAuthority rejected by cold verifier.
		if _, err := VerifyReviewSlotSettlement(decSet, ReviewSlotSettlementPins{
			ExpectedProfile:   "nexum/review-slot/v0",
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}); !errors.Is(err, ErrReviewSlotProfile) {
			t.Fatalf("wrong ExpectedProfile got %v, want ErrReviewSlotProfile", err)
		}
		if _, err := VerifyReviewSlotSettlement(decSet, ReviewSlotSettlementPins{
			ExpectedAuthority: w.revDPub.ID(),
			ExpectedTaskID:    w.task.ID(),
		}); !errors.Is(err, ErrReviewSlotSettlement) {
			t.Fatalf("wrong ExpectedAuthority got %v, want ErrReviewSlotSettlement", err)
		}
		if _, err := VerifyReviewSlotSettlement(decSet, ReviewSlotSettlementPins{
			ExpectedAuthority: w.authPub.ID(),
			ExpectedTaskID:    w.task.ID(),
			ExpectedHead:      Hash("wrong-head"),
		}); !errors.Is(err, ErrReviewSlotSettlement) {
			t.Fatalf("wrong ExpectedHead got %v, want ErrReviewSlotSettlement", err)
		}
	})
}

func TestReviewSlots_EmptyModelFamilyFailClosedAndReceiptCountedBinding(t *testing.T) {
	t.Parallel()

	t.Run("empty_model_family_fails_closed_for_required_model_family", func(t *testing.T) {
		w := newP2ATestWorld(t)

		// 1. Pinned principal with empty ModelFamily must fail subject validation when slot requires a model family.
		_, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots: []ReviewSlotSpec{
				{SlotID: "review-a", PinnedPrincipalID: w.revAPub.ID(), RequiredModelFamily: "anthropic"},
				{SlotID: "review-b"},
			},
			Quorum:       w.subject.Quorum,
			ReviewPolicy: w.subject.ReviewPolicy,
			EligiblePrincipals: []ReviewEligiblePrincipal{
				{Principal: w.revAPub, ModelFamily: ""}, // empty model_family on pinned principal
				{Principal: w.revBPub, ModelFamily: "openai"},
			},
		})
		if !errors.Is(err, ErrReviewSlotSubject) {
			t.Fatalf("SignReviewSubject(pinned empty model_family) = %v, want ErrReviewSlotSubject", err)
		}

		// 2. Unpinned slot with RequiredModelFamily must reject assigning an eligible principal with empty ModelFamily,
		//    and ValidateReplacementAvailable must not count an empty-family principal as an eligible alternate.
		famSubj, err := SignReviewSubject(w.auth, ReviewSubject{
			GoalID:               w.goalID,
			TaskID:               w.task.ID(),
			WorkGeneration:       1,
			ProtocolID:           w.spec.ProtocolID,
			SpecDigest:           w.subject.SpecDigest,
			StageID:              "review",
			WorkerID:             w.workPub.ID(),
			WorkerModelFamily:    "gemini",
			SelectedReportDigest: w.report.Digest,
			ReviewInputManifest:  w.subject.ReviewInputManifest,
			Slots: []ReviewSlotSpec{
				{SlotID: "review-a", RequiredModelFamily: "anthropic"},
				{SlotID: "review-b", RequiredModelFamily: "openai"},
			},
			Quorum:       w.subject.Quorum,
			ReviewPolicy: w.subject.ReviewPolicy,
			EligiblePrincipals: []ReviewEligiblePrincipal{
				{Principal: w.revAPub, ModelFamily: "anthropic"},
				{Principal: w.revBPub, ModelFamily: "openai"},
				{Principal: w.revCPub, ModelFamily: ""}, // empty model_family alternate
			},
		})
		if err != nil {
			t.Fatalf("SignReviewSubject(famSubj): %v", err)
		}

		sess, err := NewReviewSlotSession(w.authPub, famSubj)
		if err != nil {
			t.Fatalf("NewReviewSlotSession: %v", err)
		}
		trA := mustSignInitialAssignment(t, w.auth, famSubj, "review-a", w.revAPub)
		trB := mustSignInitialAssignment(t, w.auth, famSubj, "review-b", w.revBPub)
		if err := sess.ApplyTransition(trA); err != nil {
			t.Fatalf("ApplyTransition(A): %v", err)
		}
		if err := sess.ApplyTransition(trB); err != nil {
			t.Fatalf("ApplyTransition(B): %v", err)
		}

		// Assigning empty-family C directly (initial or replacement) must fail closed.
		trCInit := mustSignInitialAssignment(t, w.auth, famSubj, "review-b", w.revCPub)
		if err := VerifyAssignmentTransition(w.authPub, famSubj, trCInit); !errors.Is(err, ErrReviewSlotTransition) {
			t.Fatalf("VerifyAssignmentTransition(empty model_family) = %v, want ErrReviewSlotTransition", err)
		}
		trCReplace := mustSignReplacementAssignment(t, w.auth, famSubj, trB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B died", w.lossRef)
		if err := VerifyAssignmentTransition(w.authPub, famSubj, trCReplace); !errors.Is(err, ErrReviewSlotTransition) {
			t.Fatalf("VerifyAssignmentTransition(replace empty model_family) = %v, want ErrReviewSlotTransition", err)
		}
		if err := sess.ApplyTransition(trCReplace); !errors.Is(err, ErrReviewSlotTransition) {
			t.Fatalf("ApplyTransition(replace empty model_family) = %v, want ErrReviewSlotTransition", err)
		}

		// ValidateReplacementAvailable must treat C (empty family) as ineligible for review-b (requires openai).
		if err := sess.ValidateReplacementAvailable("review-b"); !errors.Is(err, ErrReviewSlotEligibilityExhausted) {
			t.Fatalf("ValidateReplacementAvailable(only empty-family alternate) = %v, want ErrReviewSlotEligibilityExhausted", err)
		}
	})

	t.Run("counted_vs_late_audit_verdict_receipt_digests_distinct", func(t *testing.T) {
		w := newP2ATestWorld(t)
		sd, err := w.subject.Digest()
		if err != nil {
			t.Fatalf("subject.Digest: %v", err)
		}
		trB := mustSignInitialAssignment(t, w.auth, w.subject, "review-b", w.revBPub)
		vB := mustSignSlotVerdict(t, w.revB, w.subject, trB, "openai", SeverityAdvisory, true, 0.91, "verdict B")
		rawB, err := EncodeReviewSlotVerdictCanonical(vB)
		if err != nil {
			t.Fatalf("EncodeReviewSlotVerdictCanonical: %v", err)
		}

		countedRcpt := computeReviewSlotVerdictReceipt(sd, vB, rawB, true)
		lateRcpt := computeReviewSlotVerdictReceipt(sd, vB, rawB, false)
		if !countedRcpt.Counted || lateRcpt.Counted {
			t.Fatalf("unexpected Counted flags: counted=%+v late=%+v", countedRcpt, lateRcpt)
		}
		if countedRcpt.VerdictDigest != lateRcpt.VerdictDigest {
			t.Fatalf("expected identical VerdictDigest, got %s vs %s", countedRcpt.VerdictDigest, lateRcpt.VerdictDigest)
		}
		if countedRcpt.ReceiptDigest == lateRcpt.ReceiptDigest {
			t.Fatalf("counted and late-audit receipts produced identical ReceiptDigest %s", countedRcpt.ReceiptDigest)
		}

		// Also verify determinism and session behavior for counted vs late audit receipt storage.
		if again := computeReviewSlotVerdictReceipt(sd, vB, rawB, true); again != countedRcpt {
			t.Fatalf("computeReviewSlotVerdictReceipt(counted=true) not deterministic: %+v vs %+v", again, countedRcpt)
		}
		if again := computeReviewSlotVerdictReceipt(sd, vB, rawB, false); again != lateRcpt {
			t.Fatalf("computeReviewSlotVerdictReceipt(counted=false) not deterministic: %+v vs %+v", again, lateRcpt)
		}

		sess, err := NewReviewSlotSession(w.authPub, w.subject)
		if err != nil {
			t.Fatalf("NewReviewSlotSession: %v", err)
		}
		_ = sess.ApplyTransition(trB)
		trC := mustSignReplacementAssignment(t, w.auth, w.subject, trB, w.revCPub, TransitionReasonConfirmedTerminalLoss, "B died", w.lossRef)
		if err := sess.ApplyTransition(trC); err != nil {
			t.Fatalf("ApplyTransition(C): %v", err)
		}
		if err := sess.RecordLateAuditVerdict(vB); err != nil {
			t.Fatalf("RecordLateAuditVerdict(B): %v", err)
		}
		recLate, ok := sess.lateAudit[lateSlotEpochKey{slotID: "review-b", epoch: 1}]
		if !ok {
			t.Fatalf("missing recorded late audit verdict")
		}
		if recLate.receipt.Counted || recLate.receipt.ReceiptDigest != lateRcpt.ReceiptDigest || recLate.receipt.ReceiptDigest == countedRcpt.ReceiptDigest {
			t.Fatalf("late audit session receipt did not bind counted=false: got %+v", recLate.receipt)
		}
	})
}
