package adapter

import (
	"errors"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

func TestN3AdapterRejectsMalformedWorkOutcomeBeforeSigning(t *testing.T) {
	t.Parallel()

	auth, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("nex.NewIdentity(auth): %v", err)
	}
	authPub, err := auth.Public()
	if err != nil {
		t.Fatalf("auth.Public: %v", err)
	}
	worker, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("nex.NewIdentity(worker): %v", err)
	}
	workerPub, err := worker.Public()
	if err != nil {
		t.Fatalf("worker.Public: %v", err)
	}

	protoID := nex.Hash("adapter-n3-proto")
	specDigest := nex.Hash("adapter-n3-spec")

	// Positive controls: canonical V3 transcript (both explicit WorkCompleted and
	// legacy v3.7.0 omitted work_outcome) signs, encodes, and decodes cleanly.
	for name, wo := range map[string]nex.WorkOutcome{
		"explicit_completed": nex.WorkCompleted,
		"legacy_omitted":     "",
	} {
		t.Run("transcript_valid_"+name, func(t *testing.T) {
			cmd := ProtocolCommandV3{
				WireGeneration: nex.WireGenerationV3,
				WireSchema:     nex.WireSchemaV3,
				WireKind:       nex.WireKindProtocolTranscriptV3,
				ProtocolID:     protoID,
				RequestID:      "req-tr-ok-" + name,
				Action:         ProtocolActionTranscriptV3,
				Transcript: &nex.ProtocolV3Transcript{
					ProtocolID: protoID,
					Stages: []nex.StageExecution{
						{
							StageID: "work",
							Report: &nex.StageReport{
								ProtocolID:  protoID,
								SpecDigest:  specDigest,
								StageID:     "work",
								WorkerID:    workerPub.ID(),
								Digest:      nex.Hash("report-ok-" + name),
								WorkOutcome: wo,
								SubmittedAt: 1700001000,
							},
						},
					},
				},
			}
			sig, err := SignProtocolCommandV3(auth, cmd)
			if err != nil || len(sig) == 0 {
				t.Fatalf("SignProtocolCommandV3(%s) failed: sig=%d err=%v", name, len(sig), err)
			}
			raw, err := EncodeProtocol(cmd, sig)
			if err != nil {
				t.Fatalf("EncodeProtocol(%s): %v", name, err)
			}
			if _, err := DecodePayload(raw); err != nil {
				t.Fatalf("DecodePayload(%s): %v", name, err)
			}
		})
	}

	// ProtocolActionTranscriptV3 with malformed StageReport.WorkOutcome fails
	// BEFORE signing on the work_outcome field (not on wire_kind).
	badTrCmd := ProtocolCommandV3{
		WireGeneration: nex.WireGenerationV3,
		WireSchema:     nex.WireSchemaV3,
		WireKind:       nex.WireKindProtocolTranscriptV3,
		ProtocolID:     protoID,
		RequestID:      "req-tr-bad",
		Action:         ProtocolActionTranscriptV3,
		Transcript: &nex.ProtocolV3Transcript{
			ProtocolID: protoID,
			Stages: []nex.StageExecution{
				{
					StageID: "work",
					Report: &nex.StageReport{
						ProtocolID:  protoID,
						SpecDigest:  specDigest,
						StageID:     "work",
						WorkerID:    workerPub.ID(),
						Digest:      nex.Hash("report-1"),
						WorkOutcome: nex.WorkOutcome("completed,park:true,summary:"),
						SubmittedAt: 1700001000,
					},
				},
			},
		},
	}
	if sig, err := SignProtocolCommandV3(auth, badTrCmd); !errors.Is(err, ErrItem) || !errors.Is(err, nex.ErrProtocolV3Transcript) || !errors.Is(err, nex.ErrProtocolEvidence) || len(sig) != 0 {
		t.Fatalf("SignProtocolCommandV3(transcript malformed work_outcome) = (sig=%d, err=%v), want ErrItem+ErrProtocolV3Transcript+ErrProtocolEvidence", len(sig), err)
	} else {
		var ve *nex.ValidationError
		if !errors.As(err, &ve) || ve.Field != "work_outcome" {
			t.Fatalf("SignProtocolCommandV3(transcript malformed work_outcome) error = %v, want ValidationError on work_outcome", err)
		}
	}
	if _, err := EncodeProtocol(badTrCmd, []byte{1}); !errors.Is(err, ErrItem) || !errors.Is(err, nex.ErrProtocolV3Transcript) || !errors.Is(err, nex.ErrProtocolEvidence) {
		t.Fatalf("EncodeProtocol(transcript malformed work_outcome) = %v, want ErrItem+ErrProtocolV3Transcript+ErrProtocolEvidence", err)
	}

	// Positive controls for finalize: accepted+completed and legacy rejected/incomplete
	// with omitted work_outcome all remain valid.
	baseTerminal := func(outcome nex.TaskOutcome, workOutcome nex.WorkOutcome) *nex.TaskTerminalBindingV3 {
		res := "accept"
		phase := "complete"
		switch outcome {
		case nex.TaskRejected:
			res = "reject"
		case nex.TaskIncomplete:
			res = "incomplete"
			phase = "incomplete"
		}
		return &nex.TaskTerminalBindingV3{
			ProtocolID:        protoID,
			AuthorityID:       authPub.ID(),
			WorkerID:          workerPub.ID(),
			SpecDigest:        specDigest,
			TranscriptDigest:  nex.Hash("tr-1"),
			FinalizedAtHeight: 10,
			Outcome:           outcome,
			WorkOutcome:       workOutcome,
			ResolutionOutcome: res,
			ProtocolPhase:     phase,
			ReasonHash:        nex.Hash("ok"),
		}
	}
	for name, term := range map[string]*nex.TaskTerminalBindingV3{
		"accepted_completed":      baseTerminal(nex.TaskAccepted, nex.WorkCompleted),
		"legacy_rejected_omitted": baseTerminal(nex.TaskRejected, ""),
		"legacy_incomplete_omit":  baseTerminal(nex.TaskIncomplete, ""),
		"rejected_failed_safely":  baseTerminal(nex.TaskRejected, nex.WorkFailedSafely),
	} {
		t.Run("finalize_valid_"+name, func(t *testing.T) {
			cmd := ProtocolCommandV3{
				WireGeneration: nex.WireGenerationV3,
				WireSchema:     nex.WireSchemaV3,
				WireKind:       nex.WireKindTaskTerminalBindingV3,
				ProtocolID:     protoID,
				RequestID:      "req-fin-ok-" + name,
				Action:         ProtocolActionFinalizeV3,
				Authority:      &authPub,
				Terminal:       term,
			}
			sig, err := SignProtocolCommandV3(auth, cmd)
			if err != nil || len(sig) == 0 {
				t.Fatalf("SignProtocolCommandV3(%s) failed: sig=%d err=%v", name, len(sig), err)
			}
			raw, err := EncodeProtocol(cmd, sig)
			if err != nil {
				t.Fatalf("EncodeProtocol(%s): %v", name, err)
			}
			if _, err := DecodePayload(raw); err != nil {
				t.Fatalf("DecodePayload(%s): %v", name, err)
			}
		})
	}

	// Negative pre-sign tests on ProtocolActionFinalizeV3.
	for _, tc := range []struct {
		name        string
		outcome     nex.TaskOutcome
		workOutcome nex.WorkOutcome
		wantErr     error
		wantField   string
	}{
		{
			name:        "malformed_work_outcome",
			outcome:     nex.TaskAccepted,
			workOutcome: nex.WorkOutcome("completed,park:true,summary:"),
			wantErr:     nex.ErrProtocolEvidence,
			wantField:   "work_outcome",
		},
		{
			name:        "malformed_task_outcome",
			outcome:     nex.TaskOutcome("accepted,park:true"),
			workOutcome: nex.WorkCompleted,
			wantErr:     nex.ErrTaskResult,
			wantField:   "outcome",
		},
		{
			name:        "empty_task_outcome",
			outcome:     "",
			workOutcome: nex.WorkCompleted,
			wantErr:     nex.ErrTaskResult,
			wantField:   "outcome",
		},
		{
			name:        "accepted_with_empty_work_outcome",
			outcome:     nex.TaskAccepted,
			workOutcome: "",
			wantErr:     nex.ErrTerminalBindingMismatch,
			wantField:   "work_outcome",
		},
		{
			name:        "accepted_with_attempted_work_outcome",
			outcome:     nex.TaskAccepted,
			workOutcome: nex.WorkAttempted,
			wantErr:     nex.ErrTerminalBindingMismatch,
			wantField:   "work_outcome",
		},
	} {
		t.Run("finalize_reject_"+tc.name, func(t *testing.T) {
			finCmd := ProtocolCommandV3{
				WireGeneration: nex.WireGenerationV3,
				WireSchema:     nex.WireSchemaV3,
				WireKind:       nex.WireKindTaskTerminalBindingV3,
				ProtocolID:     protoID,
				RequestID:      "req-fin-bad-" + tc.name,
				Action:         ProtocolActionFinalizeV3,
				Authority:      &authPub,
				Terminal:       baseTerminal(tc.outcome, tc.workOutcome),
			}
			sig, err := SignProtocolCommandV3(auth, finCmd)
			if !errors.Is(err, ErrItem) || !errors.Is(err, nex.ErrTerminalBindingMismatch) || !errors.Is(err, tc.wantErr) || len(sig) != 0 {
				t.Fatalf("SignProtocolCommandV3(%s) = (sig=%d, err=%v), want ErrItem+ErrTerminalBindingMismatch+%v", tc.name, len(sig), err, tc.wantErr)
			}
			var ve *nex.ValidationError
			if !errors.As(err, &ve) || ve.Field != tc.wantField {
				t.Fatalf("SignProtocolCommandV3(%s) error = %v, want ValidationError on %q", tc.name, err, tc.wantField)
			}
			if _, err := EncodeProtocol(finCmd, []byte{1}); !errors.Is(err, ErrItem) || !errors.Is(err, nex.ErrTerminalBindingMismatch) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("EncodeProtocol(%s) = %v, want ErrItem+ErrTerminalBindingMismatch+%v", tc.name, err, tc.wantErr)
			}
		})
	}
}
