package nex

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func makeRequiredMethodHandoff(t *testing.T, acceptanceHash, methodHash, content string, accepted bool) TaskHandoffV3 {
	t.Helper()
	w := newV3TestProtoWorld(t)
	goalID := Hash("required-method goal")
	task := TaskSpec{
		GoalID: goalID, Nonce: "method", Purpose: "Required method verification", Scope: "required-method/v3",
		SpecificationHash: Hash("spec"), AcceptanceHash: acceptanceHash,
		FailurePolicyHash: Hash("fail"), Authority: w.ownerPub,
		Outputs: []string{"answer"}, FailureOutputs: []string{"failure"},
	}
	spec := makeV3ProtocolSpec("req-method-"+Hash(acceptanceHash + methodHash + content)[:12], task.Purpose, w.ownerPub, w.workerPub, w.witnessPub)
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := OpenProtocolV3Store(filepath.Join(t.TempDir(), "attempts"), v31RandomKey(t))
	if err != nil {
		t.Fatal(err)
	}
	ref := testArtifactRef(content)
	outcome := TaskRejected
	artifacts := []TaskArtifact{{Slot: "failure", Digest: ref.Digest}}
	outputs := []NamedArtifact{{Name: "failure", Ref: ref}, {Name: "scratch", Ref: ref}}
	if accepted {
		outcome = TaskAccepted
		artifacts = []TaskArtifact{{Slot: "answer", Digest: ref.Digest}}
		outputs = []NamedArtifact{{Name: "answer", Ref: ref}, {Name: "scratch", Ref: ref}}
	}
	bundle, _ := finalizeV3ProtocolInStore(t, attempts, spec, w, v3FinalizeOpts{
		GoalID:            goalID,
		TaskID:            task.ID(),
		Generation:        1,
		FinalizedAtHeight: 10,
		Outcome:           outcome,
		MethodHash:        methodHash,
		Outputs:           outputs,
		Artifacts:         artifacts,
	})
	claim, err := SignTaskClaimV3(w.owner, TaskClaimV3{
		GoalID:             task.GoalID,
		TaskID:             task.ID(),
		AuthorityID:        w.ownerPub.ID(),
		WorkerID:           w.workerPub.ID(),
		RequestID:          "required-method",
		ProtocolID:         spec.ProtocolID,
		SpecDigest:         specDigest,
		ExpectedGeneration: 0,
		Generation:         1,
		LeaseUntilHeight:   50,
	})
	if err != nil {
		t.Fatal(err)
	}
	handoff, err := BuildTaskHandoffV3(task, claim, bundle.Spec, bundle.Transcript, bundle.Terminal, nil, TrustedSoDContextV3{})
	if err != nil {
		t.Fatal(err)
	}
	return handoff
}

func TestVerifyRequiredMethod(t *testing.T) {
	const contents = "verification evidence"
	criteria := Hash("acceptance criteria")
	method := Hash([2]string{"example-method/v1", Hash("local method policy")})
	acceptance := Hash([4]string{"nex/required-method/v1", criteria, method, "answer"})
	exact := makeRequiredMethodHandoff(t, acceptance, method, contents, true)
	unpinned := makeRequiredMethodHandoff(t, Hash("ordinary acceptance"), method, contents, true)
	wrongMethod := makeRequiredMethodHandoff(t, acceptance, Hash("a substitute method"), contents, true)
	notReturned := makeRequiredMethodHandoff(t, Hash([4]string{"nex/required-method/v1", criteria, method, "scratch"}), method, contents, true)
	rejected := makeRequiredMethodHandoff(t, acceptance, method, contents, false)

	for _, tt := range []struct {
		name     string
		handoff  TaskHandoffV3
		criteria string
		slot     string
		bytes    string
		want     error
	}{
		{"verified", exact, criteria, "answer", contents, nil},
		{"different criteria", exact, Hash("different criteria"), "answer", contents, ErrProtocolEvidence},
		{"altered bytes", exact, criteria, "answer", strings.Repeat("x", len(contents)), ErrProtocolEvidence},
		{"trailing bytes", exact, criteria, "answer", contents + "!", ErrProtocolEvidence},
		{"method absent from task terms", unpinned, criteria, "answer", contents, ErrProtocolEvidence},
		{"method absent from signed report", wrongMethod, criteria, "answer", contents, ErrProtocolEvidence},
		{"proof slot only reported", notReturned, criteria, "scratch", contents, ErrProtocolEvidence},
		{"task rejected", rejected, criteria, "answer", contents, ErrProtocolEvidence},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pins := TaskHandoffV3Pins{ExpectedTaskID: tt.handoff.Task.ID(), ExpectedResultHash: Hash(tt.handoff.Result)}
			if _, _, err := VerifyTaskHandoffV3(tt.handoff, pins); err != nil {
				t.Fatalf("test requires a valid handoff: %v", err)
			}
			err := VerifyRequiredMethod(tt.handoff, pins, tt.criteria, method, tt.slot, strings.NewReader(tt.bytes))
			if !errors.Is(err, tt.want) {
				t.Fatalf("required method verification got %v, want %v", err, tt.want)
			}
		})
	}
	foreignPins := TaskHandoffV3Pins{ExpectedTaskID: exact.Task.ID(), ExpectedResultHash: Hash("different result")}
	if err := VerifyRequiredMethod(exact, foreignPins, criteria, method, "answer", strings.NewReader(contents)); !errors.Is(err, ErrTaskHandoffV3) {
		t.Fatalf("foreign result pin returned %v", err)
	}
}
