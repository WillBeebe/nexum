package nex

import (
	"errors"
	"strings"
	"testing"
)

func makeRequiredMethodHandoff(t *testing.T, acceptanceHash, methodHash, content string, accepted bool) TaskHandoff {
	t.Helper()
	f := newProtocolFixture(t)
	f.spec.Version = ProtocolVersionV2
	f.spec.AcceptanceHash = acceptanceHash
	task := TaskSpec{
		GoalID: Hash("required-method goal"), Nonce: "method", Purpose: f.spec.Purpose, Scope: f.spec.Scope,
		SpecificationHash: f.spec.SpecificationHash, AcceptanceHash: acceptanceHash,
		FailurePolicyHash: f.spec.FailurePolicyHash, Authority: protocolPublic(f.owner),
		Outputs: f.spec.Return.SuccessArtifacts, FailureOutputs: f.spec.Return.FailureArtifacts,
	}
	f.spec.TaskID = task.ID()
	f.spec.Generation = 1
	p := enterProtocol(t, f)
	ref := testArtifactRef(content)
	protocolApply(t, p, f.worker, "worker", "report", func(c *ProtocolCommand) {
		c.Report = &WorkReport{
			Outcome: WorkCompleted, Stage: "verification", ReasonHash: Hash("report"), Evidence: []string{ref.Digest},
			Manifest: &EvidenceManifest{
				MethodHash: methodHash,
				Outputs:    []NamedArtifact{{Name: "answer", Ref: ref}, {Name: "scratch", Ref: ref}},
			},
		}
	})
	reviewProtocol(t, p, f, false)
	resolution := "reject"
	if accepted {
		resolution = "accept"
	}
	resolveProtocol(t, p, f, resolution)
	protocolApply(t, p, f.worker, "worker", "return", func(c *ProtocolCommand) {
		m := manifestFor(p)
		m.Artifacts[0].Commitment = ref.Digest
		c.Return = &m
	})
	view := p.View()
	claim := ClaimRequest{
		GoalID: task.GoalID, TaskID: task.ID(), WorkerID: protocolPublic(f.worker).ID(),
		RequestID: "required-method", ProtocolID: view.ID, LeaseUntilHeight: f.spec.ReturnByHeight + 1,
	}
	lease := TaskLease{
		GoalID: claim.GoalID, TaskID: claim.TaskID, ProtocolID: claim.ProtocolID, WorkerID: claim.WorkerID,
		RequestID: claim.RequestID, Generation: f.spec.Generation, LeaseUntilHeight: claim.LeaseUntilHeight,
	}
	result, err := taskResult(task, lease, view, nil)
	if err != nil {
		t.Fatal(err)
	}
	return TaskHandoff{task, claim, Sign(f.owner, ClaimSignatureDomain, claim), p.Bundle(), result}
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
		handoff  TaskHandoff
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
			if _, err := VerifyTaskHandoff(tt.handoff, tt.handoff.Task.ID(), Hash(tt.handoff.Result)); err != nil {
				t.Fatalf("test requires a valid handoff: %v", err)
			}
			err := VerifyRequiredMethod(tt.handoff, tt.handoff.Task.ID(), Hash(tt.handoff.Result), tt.criteria, method, tt.slot, strings.NewReader(tt.bytes))
			if !errors.Is(err, tt.want) {
				t.Fatalf("required method verification got %v, want %v", err, tt.want)
			}
		})
	}
	if err := VerifyRequiredMethod(exact, exact.Task.ID(), Hash("different result"), criteria, method, "answer", strings.NewReader(contents)); !errors.Is(err, ErrTaskHandoff) {
		t.Fatalf("foreign result pin returned %v", err)
	}
}
