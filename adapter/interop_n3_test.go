package adapter

import (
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

	// ProtocolActionTranscriptV3 with malformed StageReport.WorkOutcome fails before signing.
	trCmd := ProtocolCommandV3{
		WireGeneration: nex.WireGenerationV3,
		WireSchema:     nex.WireSchemaV3,
		WireKind:       "protocol_command_v3",
		ProtocolID:     protoID,
		RequestID:      "req-tr-1",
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
	if sig, err := SignProtocolCommandV3(auth, trCmd); err == nil || len(sig) != 0 {
		t.Fatalf("SignProtocolCommandV3(transcript malformed work_outcome) succeeded (sig=%d, err=%v)", len(sig), err)
	}

	// ProtocolActionFinalizeV3 with malformed Terminal.WorkOutcome fails before signing.
	finCmd := ProtocolCommandV3{
		WireGeneration: nex.WireGenerationV3,
		WireSchema:     nex.WireSchemaV3,
		WireKind:       "protocol_command_v3",
		ProtocolID:     protoID,
		RequestID:      "req-fin-1",
		Action:         ProtocolActionFinalizeV3,
		Authority:      &authPub,
		Terminal: &nex.TaskTerminalBindingV3{
			ProtocolID:        protoID,
			AuthorityID:       authPub.ID(),
			WorkerID:          workerPub.ID(),
			SpecDigest:        specDigest,
			TranscriptDigest:  nex.Hash("tr-1"),
			FinalizedAtHeight: 10,
			Outcome:           nex.TaskAccepted,
			WorkOutcome:       nex.WorkOutcome("completed,park:true,summary:"),
			ResolutionOutcome: "accept",
			ProtocolPhase:     "complete",
			ReasonHash:        nex.Hash("ok"),
		},
	}
	if sig, err := SignProtocolCommandV3(auth, finCmd); err == nil || len(sig) != 0 {
		t.Fatalf("SignProtocolCommandV3(finalize malformed work_outcome) succeeded (sig=%d, err=%v)", len(sig), err)
	}
}
