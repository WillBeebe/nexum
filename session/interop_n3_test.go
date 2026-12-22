package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

func n3OpenSession(t *testing.T, tenant string) *Session {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("nex.NewIdentity(%s): %v", tenant, err)
	}
	s, err := Open(filepath.Join(t.TempDir(), "profile"), id, tenant)
	if err != nil {
		t.Fatalf("session.Open(%s): %v", tenant, err)
	}
	return s
}

func n3AssertNotEnqueued(t *testing.T, s *Session, reqID string) {
	t.Helper()
	if rec, err := s.box.Get(s.tenant, reqID); err == nil {
		t.Fatalf("rejected request %q unexpectedly signed/enqueued into outbox: %+v", reqID, rec)
	}
}

func TestN3SessionRejectsMalformedOutcomeBeforeSigning(t *testing.T) {
	t.Parallel()

	a := n3OpenSession(t, "n3-auth")
	b := n3OpenSession(t, "n3-worker")
	w := n3OpenSession(t, "n3-witness")

	resp, openRaw, err := a.OpenWithWitness(b.self, w.self, "n3 session pre-sign boundary", "n3-nonce-1")
	if err != nil {
		t.Fatalf("OpenWithWitness: %v", err)
	}
	protoID := resp.AgreementID
	deliver(t, b, a.self, openRaw)
	deliver(t, w, a.self, openRaw)

	body := []byte("n3 verified session artifact")
	sum := sha256.Sum256(body)
	ref := nex.ArtifactRef{
		Digest:    hex.EncodeToString(sum[:]),
		Size:      uint64(len(body)),
		MediaType: "application/octet-stream",
	}

	// 1. Report with malformed WorkOutcome fails BEFORE signing on field work_outcome,
	// matching both ErrProtocolV3Transcript and ErrProtocolEvidence.
	badRepIn := agreementInput(protoID, "req-bad-work-outcome", "report", "peer")
	badRepIn.Digest = ref.Digest
	badRepIn.Summary = "malformed work outcome"
	badRepIn.WorkOutcome = nex.WorkOutcome("completed,park:true,summary:")
	if _, env, send, err := b.Apply(badRepIn); !errors.Is(err, nex.ErrProtocolV3Transcript) || !errors.Is(err, nex.ErrProtocolEvidence) || len(env) != 0 || send {
		t.Fatalf("session.Apply(report malformed WorkOutcome) = (env=%d, send=%v, err=%v), want ErrProtocolV3Transcript+ErrProtocolEvidence", len(env), send, err)
	} else {
		var ve *nex.ValidationError
		if !errors.As(err, &ve) || ve.Field != "work_outcome" {
			t.Fatalf("report malformed WorkOutcome error = %v, want ValidationError on work_outcome", err)
		}
	}
	n3AssertNotEnqueued(t, b, badRepIn.Request)

	// 2. Transcript action with malformed StageReport.WorkOutcome fails BEFORE signing,
	// matching both ErrProtocolV3Transcript and ErrProtocolEvidence.
	badTrIn := agreementInput(protoID, "req-bad-transcript", "transcript", "peer")
	badTrIn.Transcript = &nex.ProtocolV3Transcript{
		ProtocolID: protoID,
		Stages: []nex.StageExecution{
			{
				StageID: "work",
				Report: &nex.StageReport{
					ProtocolID:  protoID,
					StageID:     "work",
					WorkerID:    b.self.ID(),
					Digest:      ref.Digest,
					WorkOutcome: nex.WorkOutcome("completed,park:true"),
					SubmittedAt: 1700001001,
				},
			},
		},
	}
	if _, env, send, err := b.Apply(badTrIn); !errors.Is(err, nex.ErrProtocolV3Transcript) || !errors.Is(err, nex.ErrProtocolEvidence) || len(env) != 0 || send {
		t.Fatalf("session.Apply(transcript malformed WorkOutcome) = (env=%d, send=%v, err=%v), want ErrProtocolV3Transcript+ErrProtocolEvidence", len(env), send, err)
	}
	n3AssertNotEnqueued(t, b, badTrIn.Request)

	// 3. Finalize with malformed TaskOutcome fails BEFORE signing on field outcome,
	// preserving v3.7.0 ErrProtocolEvidence alongside ErrTaskResult.
	badFinOutcome := agreementInput(protoID, "req-bad-task-outcome", "finalize", "peer")
	badFinOutcome.Outcome = nex.TaskOutcome("accepted,park:true")
	badFinOutcome.WorkOutcome = nex.WorkCompleted
	if _, env, send, err := a.Apply(badFinOutcome); !errors.Is(err, nex.ErrProtocolEvidence) || !errors.Is(err, nex.ErrTaskResult) || len(env) != 0 || send {
		t.Fatalf("session.Apply(finalize malformed Outcome) = (env=%d, send=%v, err=%v), want ErrProtocolEvidence+ErrTaskResult", len(env), send, err)
	} else {
		var ve *nex.ValidationError
		if !errors.As(err, &ve) || ve.Field != "outcome" {
			t.Fatalf("finalize malformed Outcome error = %v, want ValidationError on outcome", err)
		}
	}
	n3AssertNotEnqueued(t, a, badFinOutcome.Request)

	// 3b. Finalize with malformed ApplyInput.WorkOutcome fails BEFORE signing,
	// preserving v3.7.0 ErrTerminalBindingMismatch alongside ErrProtocolEvidence.
	badFinWorkOutcome := agreementInput(protoID, "req-bad-fin-work-outcome", "finalize", "peer")
	badFinWorkOutcome.Outcome = nex.TaskRejected
	badFinWorkOutcome.WorkOutcome = nex.WorkOutcome("rejected,park:true")
	if _, env, send, err := a.Apply(badFinWorkOutcome); !errors.Is(err, nex.ErrTerminalBindingMismatch) || !errors.Is(err, nex.ErrProtocolEvidence) || len(env) != 0 || send {
		t.Fatalf("session.Apply(finalize malformed WorkOutcome) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch+ErrProtocolEvidence", len(env), send, err)
	} else {
		var ve *nex.ValidationError
		if !errors.As(err, &ve) || ve.Field != "work_outcome" {
			t.Fatalf("finalize malformed WorkOutcome error = %v, want ValidationError on work_outcome", err)
		}
	}
	n3AssertNotEnqueued(t, a, badFinWorkOutcome.Request)

	// 4. Finalize with caller-supplied in.Terminal carrying malformed or contradictory
	// outcomes fails BEFORE signing, preserving v3.7.0 ErrTerminalBindingMismatch
	// alongside the specific validation sentinel, and never enqueues into the outbox.
	for name, tc := range map[string]struct {
		term    nex.TaskTerminalBindingV3
		wantErr error
	}{
		"malformed_outcome": {
			term:    nex.TaskTerminalBindingV3{ProtocolID: protoID, Outcome: nex.TaskOutcome("accepted,park:true"), WorkOutcome: nex.WorkCompleted},
			wantErr: nex.ErrTaskResult,
		},
		"malformed_work_outcome": {
			term:    nex.TaskTerminalBindingV3{ProtocolID: protoID, Outcome: nex.TaskAccepted, WorkOutcome: nex.WorkOutcome("completed,park:true")},
			wantErr: nex.ErrProtocolEvidence,
		},
		"accepted_with_attempted": {
			term:    nex.TaskTerminalBindingV3{ProtocolID: protoID, Outcome: nex.TaskAccepted, WorkOutcome: nex.WorkAttempted},
			wantErr: nex.ErrTerminalBindingMismatch,
		},
		"accepted_with_empty_work_outcome": {
			term:    nex.TaskTerminalBindingV3{ProtocolID: protoID, Outcome: nex.TaskAccepted, WorkOutcome: ""},
			wantErr: nex.ErrTerminalBindingMismatch,
		},
	} {
		t.Run("terminal_presign_"+name, func(t *testing.T) {
			in := agreementInput(protoID, "req-bad-term-"+name, "finalize", "peer")
			termCopy := tc.term
			in.Terminal = &termCopy
			if _, env, send, err := a.Apply(in); !errors.Is(err, nex.ErrTerminalBindingMismatch) || !errors.Is(err, tc.wantErr) || len(env) != 0 || send {
				t.Fatalf("Apply(in.Terminal %s) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch+%v", name, len(env), send, err, tc.wantErr)
			}
			n3AssertNotEnqueued(t, a, in.Request)
		})
	}

	// 5. Worker submits a non-completed WorkAttempted report; authority attempting to
	// finalize TaskAccepted MUST fail BEFORE signing (zero outbox entry) on both
	// in.Terminal == nil and caller-supplied in.Terminal != nil paths.
	attRepIn := agreementInput(protoID, "req-rep-attempted", "report", "peer")
	attRepIn.Summary = "partial attempt only"
	attRepIn.WorkOutcome = nex.WorkAttempted
	attRepIn.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
	attRepRaw := mustApply(t, b, attRepIn)
	deliver(t, a, b.self, attRepRaw)
	deliver(t, w, b.self, attRepRaw)

	acceptAttempted := agreementInput(protoID, "req-accept-attempted", "finalize", "peer")
	acceptAttempted.Outcome = nex.TaskAccepted
	acceptAttempted.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
	if _, env, send, err := a.Apply(acceptAttempted); !errors.Is(err, nex.ErrTerminalBindingMismatch) || len(env) != 0 || send {
		t.Fatalf("Apply(finalize TaskAccepted on WorkAttempted report) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
	}
	n3AssertNotEnqueued(t, a, acceptAttempted.Request)

	attSpec, attTr, _, err := a.loadProtocolStateLocked(protoID)
	if err != nil {
		t.Fatalf("loadProtocolStateLocked(attempted): %v", err)
	}
	attTerm := n3MustSignAcceptedTerminal(t, a, b.self.ID(), attSpec, attTr, defaultStageID, ref)
	acceptAttemptedTerm := agreementInput(protoID, "req-accept-attempted-term", "finalize", "peer")
	acceptAttemptedTerm.Terminal = &attTerm
	if _, env, send, err := a.Apply(acceptAttemptedTerm); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
		t.Fatalf("Apply(in.Terminal TaskAccepted on WorkAttempted report) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch (not ErrProtocolV3Stage)", len(env), send, err)
	}
	n3AssertNotEnqueued(t, a, acceptAttemptedTerm.Request)

	// 6. Legacy regression: v3.7.0-style StageReport with omitted WorkOutcome ("")
	// plus witness approval still finalizes cleanly as TaskAccepted and verifies offline.
	legResp, legOpen, err := a.OpenWithWitness(b.self, w.self, "n3 legacy omitted work_outcome", "n3-nonce-legacy")
	if err != nil {
		t.Fatalf("OpenWithWitness(legacy): %v", err)
	}
	legID := legResp.AgreementID
	deliver(t, b, a.self, legOpen)
	deliver(t, w, a.self, legOpen)

	legRepIn := agreementInput(legID, "req-leg-report", "report", "peer")
	legRepIn.Summary = "legacy v3.7.0 report without work_outcome"
	legRepIn.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
	legRepRaw := mustApply(t, b, legRepIn)
	deliver(t, a, b.self, legRepRaw)
	deliver(t, w, b.self, legRepRaw)

	legRevIn := agreementInput(legID, "req-leg-review", "review", "peer")
	legRevIn.Assessment = "independent witness verified legacy report"
	legRevRaw := mustApply(t, w, legRevIn)
	deliver(t, a, w.self, legRevRaw)
	deliver(t, b, w.self, legRevRaw)

	legFinIn := agreementInput(legID, "req-leg-accept", "finalize", "peer")
	legFinIn.Outcome = nex.TaskAccepted
	legFinIn.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
	legFinRaw := mustApply(t, a, legFinIn)
	deliver(t, b, a.self, legFinRaw)

	view, ok, err := b.View(legID)
	if err != nil || !ok || view.Outcome != nex.TaskAccepted {
		t.Fatalf("legacy session View = (%+v, ok=%v, err=%v), want TaskAccepted", view, ok, err)
	}
	bundle, err := b.ExportBundle(legID)
	if err != nil {
		t.Fatalf("ExportBundle(legacy): %v", err)
	}
	rawLegTr, err := nex.EncodeProtocolV3TranscriptCanonical(bundle.Transcript)
	if err != nil {
		t.Fatalf("EncodeProtocolV3TranscriptCanonical(legacy): %v", err)
	}
	if bytes.Contains(rawLegTr, []byte(`"work_outcome"`)) {
		t.Fatalf("session report with omitted WorkOutcome must not emit work_outcome on wire: %s", string(rawLegTr))
	}
	if _, err := nex.VerifyProtocolV3EvidenceBundle(bundle, nex.ProtocolV3EvidencePins{
		ExpectedProtocolID: legID,
		ExpectedAuthority:  a.self.ID(),
	}); err != nil {
		t.Fatalf("VerifyProtocolV3EvidenceBundle(legacy): %v", err)
	}

	// 7. Legacy regression: caller-supplied in.Terminal with TaskRejected and omitted
	// WorkOutcome ("") remains accepted by session prechecks and verifies offline.
	legRejResp, legRejOpen, err := a.OpenAgreement(b.self, "n3 legacy rejected omitted work_outcome", "n3-nonce-legacy-rej")
	if err != nil {
		t.Fatalf("OpenAgreement(legacy-rej): %v", err)
	}
	legRejID := legRejResp.AgreementID
	deliver(t, b, a.self, legRejOpen)
	legSpec, legTr, _, err := a.loadProtocolStateLocked(legRejID)
	if err != nil {
		t.Fatalf("loadProtocolStateLocked(legacy-rej): %v", err)
	}
	legSpecDigest, err := legSpec.Digest()
	if err != nil {
		t.Fatalf("legSpec.Digest: %v", err)
	}
	legTrDigest, err := nex.ComputeProtocolV3TranscriptDigest(legSpec, legTr)
	if err != nil {
		t.Fatalf("ComputeProtocolV3TranscriptDigest(legacy-rej): %v", err)
	}
	legRejTerm, err := nex.SignTaskTerminalBindingV3(a.identity, nex.TaskTerminalBindingV3{
		AuthorityID:       a.self.ID(),
		WorkerID:          b.self.ID(),
		ProtocolID:        legRejID,
		SpecDigest:        legSpecDigest,
		TranscriptDigest:  legTrDigest,
		FinalizedAtHeight: 1,
		Outcome:           nex.TaskRejected,
		WorkOutcome:       "",
		ResolutionOutcome: "reject",
		ProtocolPhase:     "complete",
		Disposition:       nex.DispositionRetry,
		ReasonHash:        nex.Hash("legacy-rejected-omitted-work-outcome"),
	})
	if err != nil {
		t.Fatalf("SignTaskTerminalBindingV3(legacy-rej): %v", err)
	}
	legRejFin := agreementInput(legRejID, "req-leg-rej-term", "finalize", "peer")
	legRejFin.Terminal = &legRejTerm
	legRejRaw := mustApply(t, a, legRejFin)
	deliver(t, b, a.self, legRejRaw)
	rejView, rejOK, err := b.View(legRejID)
	if err != nil || rejOK || rejView.Outcome != nex.TaskRejected {
		t.Fatalf("legacy rejected session View = (%+v, ok=%v, err=%v), want TaskRejected", rejView, rejOK, err)
	}
}

func n3MustSignAcceptedTerminal(t *testing.T, auth *Session, workerID string, spec nex.ProtocolSpecV3, tr nex.ProtocolV3Transcript, stageID string, ref nex.ArtifactRef) nex.TaskTerminalBindingV3 {
	t.Helper()
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatalf("spec.Digest: %v", err)
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(spec, tr)
	if err != nil {
		t.Fatalf("ComputeProtocolV3TranscriptDigest: %v", err)
	}
	repDigest := ref.Digest
	if idx := findStageExecIndex(tr.Stages, stageID); idx >= 0 && tr.Stages[idx].Report != nil {
		repDigest = tr.Stages[idx].Report.Digest
	}
	manifest := &nex.EvidenceManifest{
		MethodHash: nex.Hash("method:" + stageID),
		Outputs:    []nex.NamedArtifact{{Name: "output", Ref: ref}},
	}
	term, err := nex.SignTaskTerminalBindingV3(auth.identity, nex.TaskTerminalBindingV3{
		GoalID:               nex.Hash("session-goal:" + spec.ProtocolID),
		TaskID:               nex.Hash("session-task:" + spec.ProtocolID),
		AuthorityID:          auth.self.ID(),
		WorkerID:             workerID,
		ProtocolID:           spec.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     trDigest,
		Generation:           1,
		FinalizedAtHeight:    1,
		SelectedStageID:      stageID,
		SelectedReportDigest: repDigest,
		Outcome:              nex.TaskAccepted,
		WorkOutcome:          nex.WorkCompleted,
		ResolutionOutcome:    "accept",
		ProtocolPhase:        "complete",
		Disposition:          nex.DispositionContinue,
		Manifest:             manifest,
		Artifacts:            []nex.TaskArtifact{{Slot: "output", Digest: ref.Digest}},
		ReasonHash:           nex.Hash("n3-accept-terminal"),
	})
	if err != nil {
		t.Fatalf("SignTaskTerminalBindingV3: %v", err)
	}
	return term
}

// TestN3SessionQuorumAndStagePreSignGuards directly protects the shared
// validateAcceptedFinalizeStage pre-sign guard on BOTH in.Terminal == nil and
// caller-supplied in.Terminal != nil paths, using fresh protocols with valid
// WorkCompleted or legacy omitted ("") reports so no WorkOutcome error masks
// the stage/quorum checks.
func TestN3SessionQuorumAndStagePreSignGuards(t *testing.T) {
	t.Parallel()

	body := []byte("n3 quorum guard payload")
	sum := sha256.Sum256(body)
	ref := nex.ArtifactRef{
		Digest:    hex.EncodeToString(sum[:]),
		Size:      uint64(len(body)),
		MediaType: "application/octet-stream",
	}

	t.Run("missing_empty_unknown_stage_before_report", func(t *testing.T) {
		a := n3OpenSession(t, "n3-stage-auth")
		b := n3OpenSession(t, "n3-stage-worker")
		w := n3OpenSession(t, "n3-stage-witness")

		resp, openRaw, err := a.OpenWithWitness(b.self, w.self, "stage pre-sign checks", "n3-stage-nonce")
		if err != nil {
			t.Fatalf("OpenWithWitness: %v", err)
		}
		protoID := resp.AgreementID
		deliver(t, b, a.self, openRaw)
		deliver(t, w, a.self, openRaw)

		spec, tr, _, err := a.loadProtocolStateLocked(protoID)
		if err != nil {
			t.Fatalf("loadProtocolStateLocked: %v", err)
		}

		// 1. in.Terminal == nil before any report fails BEFORE signing/enqueue.
		noRepAuto := agreementInput(protoID, "req-no-report-auto", "finalize", "peer")
		noRepAuto.Outcome = nex.TaskAccepted
		noRepAuto.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
		if _, env, send, err := a.Apply(noRepAuto); !errors.Is(err, nex.ErrTerminalBindingMismatch) || len(env) != 0 || send {
			t.Fatalf("Apply(no report, auto) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
		}
		n3AssertNotEnqueued(t, a, noRepAuto.Request)

		// 2. in.Terminal != nil with empty SelectedStageID fails BEFORE signing/enqueue.
		emptyStageTerm := nex.TaskTerminalBindingV3{
			ProtocolID:      protoID,
			Outcome:         nex.TaskAccepted,
			WorkOutcome:     nex.WorkCompleted,
			SelectedStageID: "",
		}
		inEmpty := agreementInput(protoID, "req-term-empty-stage", "finalize", "peer")
		inEmpty.Terminal = &emptyStageTerm
		if _, env, send, err := a.Apply(inEmpty); !errors.Is(err, nex.ErrTerminalBindingMismatch) || len(env) != 0 || send {
			t.Fatalf("Apply(in.Terminal empty stage) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
		}
		n3AssertNotEnqueued(t, a, inEmpty.Request)

		// 3. in.Terminal != nil with unknown SelectedStageID fails BEFORE signing/enqueue.
		unknownStageTerm := n3MustSignAcceptedTerminal(t, a, b.self.ID(), spec, tr, "nonexistent-stage", ref)
		inUnknown := agreementInput(protoID, "req-term-unknown-stage", "finalize", "peer")
		inUnknown.Terminal = &unknownStageTerm
		if _, env, send, err := a.Apply(inUnknown); !errors.Is(err, nex.ErrTerminalBindingMismatch) || !errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
			t.Fatalf("Apply(in.Terminal unknown stage) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch+ErrProtocolV3Stage", len(env), send, err)
		}
		n3AssertNotEnqueued(t, a, inUnknown.Request)

		// 4. in.Terminal != nil on known stage with no report fails BEFORE signing/enqueue.
		noReportTerm := n3MustSignAcceptedTerminal(t, a, b.self.ID(), spec, tr, defaultStageID, ref)
		inNoRep := agreementInput(protoID, "req-term-no-report", "finalize", "peer")
		inNoRep.Terminal = &noReportTerm
		if _, env, send, err := a.Apply(inNoRep); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
			t.Fatalf("Apply(in.Terminal no report) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch (not ErrProtocolV3Stage)", len(env), send, err)
		}
		n3AssertNotEnqueued(t, a, inNoRep.Request)
	})

	for _, tc := range []struct {
		name           string
		reportWO       nex.WorkOutcome
		testDissent    bool
		recoverUseTerm bool
	}{
		{name: "completed_report_pending_then_approve_recovery_auto", reportWO: nex.WorkCompleted, testDissent: false, recoverUseTerm: false},
		{name: "completed_report_pending_then_approve_recovery_in_terminal", reportWO: nex.WorkCompleted, testDissent: false, recoverUseTerm: true},
		{name: "omitted_report_pending_then_dissent", reportWO: "", testDissent: true},
		{name: "completed_report_pending_then_dissent", reportWO: nex.WorkCompleted, testDissent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := n3OpenSession(t, "n3-q-auth-"+tc.name)
			b := n3OpenSession(t, "n3-q-worker-"+tc.name)
			w := n3OpenSession(t, "n3-q-witness-"+tc.name)

			resp, openRaw, err := a.OpenWithWitness(b.self, w.self, "quorum guard "+tc.name, "nonce-"+tc.name)
			if err != nil {
				t.Fatalf("OpenWithWitness: %v", err)
			}
			protoID := resp.AgreementID
			deliver(t, b, a.self, openRaw)
			deliver(t, w, a.self, openRaw)

			// Submit valid report (explicit WorkCompleted or legacy omitted "").
			repIn := agreementInput(protoID, "req-rep", "report", "peer")
			repIn.Summary = "deliverable ready"
			repIn.WorkOutcome = tc.reportWO
			repIn.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
			repRaw := mustApply(t, b, repIn)
			deliver(t, a, b.self, repRaw)
			deliver(t, w, b.self, repRaw)

			// While witness quorum is QuorumPending, BOTH paths must reject BEFORE signing/enqueue.
			pendingAuto := agreementInput(protoID, "req-finalize-retryable", "finalize", "peer")
			pendingAuto.Outcome = nex.TaskAccepted
			pendingAuto.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
			if _, env, send, err := a.Apply(pendingAuto); !errors.Is(err, nex.ErrTerminalBindingMismatch) || len(env) != 0 || send {
				t.Fatalf("Apply(pending, auto) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
			}
			n3AssertNotEnqueued(t, a, pendingAuto.Request)

			spec, tr, _, err := a.loadProtocolStateLocked(protoID)
			if err != nil {
				t.Fatalf("loadProtocolStateLocked(pending): %v", err)
			}
			pendingTerm := n3MustSignAcceptedTerminal(t, a, b.self.ID(), spec, tr, defaultStageID, ref)
			pendingTermIn := agreementInput(protoID, "req-finalize-term-retryable", "finalize", "peer")
			pendingTermIn.Terminal = &pendingTerm
			if _, env, send, err := a.Apply(pendingTermIn); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
				t.Fatalf("Apply(pending, in.Terminal) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch (not ErrProtocolV3Stage)", len(env), send, err)
			}
			n3AssertNotEnqueued(t, a, pendingTermIn.Request)

			if tc.testDissent {
				// Witness submits blocking dissent -> QuorumRejected.
				revIn := agreementInput(protoID, "req-dissent", "review", "peer")
				revIn.Assessment = "independent witness found blocking defect"
				revIn.Dissent = true
				revRaw := mustApply(t, w, revIn)
				deliver(t, a, w.self, revRaw)
				deliver(t, b, w.self, revRaw)

				dissentAuto := agreementInput(protoID, "req-dissent-auto", "finalize", "peer")
				dissentAuto.Outcome = nex.TaskAccepted
				dissentAuto.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
				if _, env, send, err := a.Apply(dissentAuto); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
					t.Fatalf("Apply(dissent, auto) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
				}
				n3AssertNotEnqueued(t, a, dissentAuto.Request)

				specD, trD, _, err := a.loadProtocolStateLocked(protoID)
				if err != nil {
					t.Fatalf("loadProtocolStateLocked(dissent): %v", err)
				}
				dissentTerm := n3MustSignAcceptedTerminal(t, a, b.self.ID(), specD, trD, defaultStageID, ref)
				dissentTermIn := agreementInput(protoID, "req-dissent-term", "finalize", "peer")
				dissentTermIn.Terminal = &dissentTerm
				if _, env, send, err := a.Apply(dissentTermIn); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
					t.Fatalf("Apply(dissent, in.Terminal) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch (not ErrProtocolV3Stage)", len(env), send, err)
				}
				n3AssertNotEnqueued(t, a, dissentTermIn.Request)
				return
			}

			// Recovery check: witness approves, and the EXACT SAME RequestID
			// rejected while pending can now finalize cleanly on both paths.
			revIn := agreementInput(protoID, "req-approve", "review", "peer")
			revIn.Assessment = "independent witness approved"
			revRaw := mustApply(t, w, revIn)
			deliver(t, a, w.self, revRaw)
			deliver(t, b, w.self, revRaw)

			var finRaw []byte
			if tc.recoverUseTerm {
				specOk, trOk, _, err := a.loadProtocolStateLocked(protoID)
				if err != nil {
					t.Fatalf("loadProtocolStateLocked(approved): %v", err)
				}
				okTerm := n3MustSignAcceptedTerminal(t, a, b.self.ID(), specOk, trOk, defaultStageID, ref)
				pendingTermIn.Terminal = &okTerm
				finRaw = mustApply(t, a, pendingTermIn)
			} else {
				finRaw = mustApply(t, a, pendingAuto)
			}
			deliver(t, b, a.self, finRaw)
			view, ok, err := b.View(protoID)
			if err != nil || !ok || view.Outcome != nex.TaskAccepted {
				t.Fatalf("recovery finalize after witness approval failed: view=%+v ok=%v err=%v", view, ok, err)
			}
		})
	}
}

// TestN3SessionOmittedStageStatusTranscripts verifies that legacy/wire-valid
// transcripts omitting StageExecution.Status ("") derive quorum status rather
// than inspecting the empty string: both finalize paths succeed when quorum is
// satisfied and both refuse before signing/enqueue when pending or rejected.
func TestN3SessionOmittedStageStatusTranscripts(t *testing.T) {
	t.Parallel()

	body := []byte("n3 omitted stage status payload")
	sum := sha256.Sum256(body)
	ref := nex.ArtifactRef{
		Digest:    hex.EncodeToString(sum[:]),
		Size:      uint64(len(body)),
		MediaType: "application/octet-stream",
	}

	buildOmittedStatusTranscript := func(t *testing.T, a, b, w *Session, protoID string, withReview, approve bool) (nex.ProtocolSpecV3, nex.ProtocolV3Transcript) {
		t.Helper()
		spec, _, _, err := a.loadProtocolStateLocked(protoID)
		if err != nil {
			t.Fatalf("loadProtocolStateLocked: %v", err)
		}
		specDigest, err := spec.Digest()
		if err != nil {
			t.Fatalf("spec.Digest: %v", err)
		}
		rep, err := nex.SignStageReport(b.identity, nex.StageReport{
			ProtocolID:  protoID,
			SpecDigest:  specDigest,
			StageID:     defaultStageID,
			WorkerID:    b.self.ID(),
			ModelFamily: "nexum-v3",
			Digest:      ref.Digest,
			Summary:     "deliverable with omitted stage status",
			SubmittedAt: 1700005000,
		})
		if err != nil {
			t.Fatalf("SignStageReport: %v", err)
		}
		var reviews []nex.GradedReview
		if withReview {
			challenge, err := nex.ComputeReviewChallengeDigest(spec, defaultStageID, rep.Digest)
			if err != nil {
				t.Fatalf("ComputeReviewChallengeDigest: %v", err)
			}
			sev := nex.SeverityAdvisory
			score := 0.95
			assess := "approved with omitted stage status"
			if !approve {
				sev = nex.SeverityCritical
				score = 0.10
				assess = "blocking dissent with omitted stage status"
			}
			rev, err := nex.SignGradedReview(w.identity, nex.GradedReview{
				ProtocolID:      protoID,
				StageID:         defaultStageID,
				TargetDigest:    rep.Digest,
				ReviewerID:      w.self.ID(),
				ModelFamily:     "nexum-witness",
				Severity:        sev,
				Approve:         approve,
				Score:           score,
				Assessment:      assess,
				ChallengeDigest: challenge,
			})
			if err != nil {
				t.Fatalf("SignGradedReview: %v", err)
			}
			reviews = []nex.GradedReview{rev}
		}
		return spec, nex.ProtocolV3Transcript{
			ProtocolID: protoID,
			Stages: []nex.StageExecution{
				{
					StageID: defaultStageID,
					Report:  &rep,
					Reviews: reviews,
					Status:  "", // Explicitly omitted on wire (v3.7.0 compatible).
				},
			},
		}
	}

	// 1. Omitted Status with pending quorum (0 reviews): both paths fail before enqueue.
	t.Run("omitted_status_pending_refused_both_paths", func(t *testing.T) {
		a := n3OpenSession(t, "n3-omit-pend-a")
		b := n3OpenSession(t, "n3-omit-pend-b")
		w := n3OpenSession(t, "n3-omit-pend-w")
		resp, openRaw, err := a.OpenWithWitness(b.self, w.self, "omitted status pending", "n3-omit-pend")
		if err != nil {
			t.Fatalf("OpenWithWitness: %v", err)
		}
		deliver(t, b, a.self, openRaw)
		deliver(t, w, a.self, openRaw)

		spec, tr := buildOmittedStatusTranscript(t, a, b, w, resp.AgreementID, false, false)
		trIn := agreementInput(resp.AgreementID, "req-tr-pend", "transcript", "peer")
		trIn.Transcript = &tr
		deliver(t, a, b.self, mustApply(t, b, trIn))

		finAuto := agreementInput(resp.AgreementID, "req-fin-pend-auto", "finalize", "peer")
		finAuto.Outcome = nex.TaskAccepted
		finAuto.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
		if _, env, send, err := a.Apply(finAuto); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
			t.Fatalf("Apply(omitted status pending, auto) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
		}
		n3AssertNotEnqueued(t, a, finAuto.Request)

		term := n3MustSignAcceptedTerminal(t, a, b.self.ID(), spec, tr, defaultStageID, ref)
		finTerm := agreementInput(resp.AgreementID, "req-fin-pend-term", "finalize", "peer")
		finTerm.Terminal = &term
		if _, env, send, err := a.Apply(finTerm); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
			t.Fatalf("Apply(omitted status pending, in.Terminal) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
		}
		n3AssertNotEnqueued(t, a, finTerm.Request)
	})

	// 2. Omitted Status with blocking witness dissent: both paths fail before enqueue.
	t.Run("omitted_status_rejected_refused_both_paths", func(t *testing.T) {
		a := n3OpenSession(t, "n3-omit-rej-a")
		b := n3OpenSession(t, "n3-omit-rej-b")
		w := n3OpenSession(t, "n3-omit-rej-w")
		resp, openRaw, err := a.OpenWithWitness(b.self, w.self, "omitted status rejected", "n3-omit-rej")
		if err != nil {
			t.Fatalf("OpenWithWitness: %v", err)
		}
		deliver(t, b, a.self, openRaw)
		deliver(t, w, a.self, openRaw)

		spec, tr := buildOmittedStatusTranscript(t, a, b, w, resp.AgreementID, true, false)
		trIn := agreementInput(resp.AgreementID, "req-tr-rej", "transcript", "peer")
		trIn.Transcript = &tr
		deliver(t, a, b.self, mustApply(t, b, trIn))

		finAuto := agreementInput(resp.AgreementID, "req-fin-rej-auto", "finalize", "peer")
		finAuto.Outcome = nex.TaskAccepted
		finAuto.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
		if _, env, send, err := a.Apply(finAuto); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
			t.Fatalf("Apply(omitted status rejected, auto) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
		}
		n3AssertNotEnqueued(t, a, finAuto.Request)

		term := n3MustSignAcceptedTerminal(t, a, b.self.ID(), spec, tr, defaultStageID, ref)
		finTerm := agreementInput(resp.AgreementID, "req-fin-rej-term", "finalize", "peer")
		finTerm.Terminal = &term
		if _, env, send, err := a.Apply(finTerm); !errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Stage) || len(env) != 0 || send {
			t.Fatalf("Apply(omitted status rejected, in.Terminal) = (env=%d, send=%v, err=%v), want ErrTerminalBindingMismatch", len(env), send, err)
		}
		n3AssertNotEnqueued(t, a, finTerm.Request)
	})

	// 3. Omitted Status with satisfied witness quorum: BOTH finalize paths succeed!
	for _, useTerminal := range []bool{false, true} {
		mode := "auto"
		if useTerminal {
			mode = "in_terminal"
		}
		t.Run("omitted_status_approved_succeeds_"+mode, func(t *testing.T) {
			a := n3OpenSession(t, "n3-omit-ok-a-"+mode)
			b := n3OpenSession(t, "n3-omit-ok-b-"+mode)
			w := n3OpenSession(t, "n3-omit-ok-w-"+mode)
			resp, openRaw, err := a.OpenWithWitness(b.self, w.self, "omitted status approved "+mode, "n3-omit-ok-"+mode)
			if err != nil {
				t.Fatalf("OpenWithWitness: %v", err)
			}
			deliver(t, b, a.self, openRaw)
			deliver(t, w, a.self, openRaw)

			spec, tr := buildOmittedStatusTranscript(t, a, b, w, resp.AgreementID, true, true)
			trIn := agreementInput(resp.AgreementID, "req-tr-ok-"+mode, "transcript", "peer")
			trIn.Transcript = &tr
			trRaw := mustApply(t, b, trIn)
			deliver(t, a, b.self, trRaw)

			finIn := agreementInput(resp.AgreementID, "req-fin-ok-"+mode, "finalize", "peer")
			if useTerminal {
				term := n3MustSignAcceptedTerminal(t, a, b.self.ID(), spec, tr, defaultStageID, ref)
				finIn.Terminal = &term
			} else {
				finIn.Outcome = nex.TaskAccepted
				finIn.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
			}
			finRaw := mustApply(t, a, finIn)
			deliver(t, b, a.self, finRaw)

			view, ok, err := b.View(resp.AgreementID)
			if err != nil || !ok || view.Outcome != nex.TaskAccepted {
				t.Fatalf("View(omitted status approved, %s) = (%+v, ok=%v, err=%v), want TaskAccepted", mode, view, ok, err)
			}
			bundle, err := b.ExportBundle(resp.AgreementID)
			if err != nil {
				t.Fatalf("ExportBundle(%s): %v", mode, err)
			}
			if _, err := nex.VerifyProtocolV3EvidenceBundle(bundle, nex.ProtocolV3EvidencePins{
				ExpectedProtocolID: resp.AgreementID,
				ExpectedAuthority:  a.self.ID(),
			}); err != nil {
				t.Fatalf("VerifyProtocolV3EvidenceBundle(%s): %v", mode, err)
			}
		})
	}
}
