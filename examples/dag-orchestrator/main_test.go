package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

var (
	sharedRunOnce sync.Once
	sharedRunRes  runArtifacts
	sharedRunErr  error
)

func getSharedRun(t *testing.T) runArtifacts {
	t.Helper()
	sharedRunOnce.Do(func() {
		dir, err := os.MkdirTemp("", "nex-dag-orchestrator-test-")
		if err != nil {
			sharedRunErr = err
			return
		}
		defer os.RemoveAll(dir)
		sharedRunRes, sharedRunErr = execute(dir)
	})
	if sharedRunErr != nil {
		t.Fatal(sharedRunErr)
	}
	return sharedRunRes
}

func encodeReport(t *testing.T, r report) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDAGOrchestratorEndToEnd(t *testing.T) {
	got := getSharedRun(t).report
	if got.Example != "dag-orchestrator" {
		t.Fatalf("unexpected example name: %q", got.Example)
	}
	if !slices.Equal(got.Wave1Ready, []string{"design", "build", "compat", "canary-probe"}) {
		t.Fatalf("unexpected wave1_ready: %v", got.Wave1Ready)
	}
	if got.Wave1Outcomes["design"] != nex.TaskAccepted ||
		got.Wave1Outcomes["build"] != nex.TaskAccepted ||
		got.Wave1Outcomes["compat"] != nex.TaskRejected ||
		got.Wave1Outcomes["canary-probe"] != nex.TaskIncomplete {
		t.Fatalf("unexpected wave1 outcomes: %+v", got.Wave1Outcomes)
	}
	if got.BuildGen1Outcome != nex.TaskRejected || !got.BuildGen1AcceptBlocked ||
		got.BuildGen2Generation != 2 || !got.StaleLeaseFinalizeRejected {
		t.Fatalf("unexpected generation/reject invariants: %+v", got)
	}
	if !slices.Equal(got.Wave2Ready, []string{"release-packet"}) ||
		!got.BlockedControlClaimRefused || got.Wave2Outcome != nex.TaskAccepted ||
		got.OfflineHandoffsVerified != 7 {
		t.Fatalf("unexpected wave2/offline handoff summary: %+v", got)
	}
	if len(got.Wave4ReadyBeforeGate) != 0 || !got.PreGateBranchClaimRefused {
		t.Fatalf("expected all wave-4 branches blocked pre-gate: ready=%v refused=%v",
			got.Wave4ReadyBeforeGate, got.PreGateBranchClaimRefused)
	}
	if got.AccordPhase != nex.AccordPhaseDecided ||
		got.AccordWinningOption != "staged-rollout" ||
		got.AccordParticipatingCount != 3 ||
		got.AccordParticipatingWeight != 7 ||
		got.AccordDissentsPreserved != 1 ||
		got.AccordDissentRationaleHash != nex.Hash(archDissentOnStaged) {
		t.Fatalf("unexpected accord consensus summary: %+v", got)
	}

	byOpt := make(map[string]optionSummary, len(got.AccordOptions))
	for _, o := range got.AccordOptions {
		byOpt[o.OptionID] = o
	}
	direct, ok := byOpt["direct-release"]
	if !ok || direct.GuardPassed || !direct.VetoEffective || direct.Eligible ||
		!slices.Contains(direct.DisqualificationReasons, "guard_failed") ||
		!slices.Contains(direct.DisqualificationReasons, "vetoed") {
		t.Fatalf("unexpected direct-release tally: %+v", direct)
	}
	staged, ok := byOpt["staged-rollout"]
	if !ok || !staged.GuardPassed || !staged.Eligible || staged.VetoEffective ||
		staged.ApproveCount != 2 || staged.ApproveWeight != 5 ||
		staged.DissentCount != 1 || staged.DissentWeight != 2 ||
		!slices.Equal(staged.SatisfiedEvidence, []string{"compat", "packet", "probe"}) {
		t.Fatalf("unexpected staged-rollout tally: %+v", staged)
	}
	abort, ok := byOpt["abort-release"]
	if !ok || !abort.GuardPassed || abort.Eligible || abort.ApproveCount != 0 {
		t.Fatalf("unexpected abort-release tally: %+v", abort)
	}

	if !slices.Equal(got.Wave4ReadyAfterGate, []string{"deploy-staged"}) ||
		!got.StoreReadyIncludesWinner || !got.StoreReadyExcludesLosers ||
		got.FinalExecutedBranch != "deploy-staged" ||
		got.FinalBranchOutcome != nex.TaskAccepted ||
		!got.ReopenPlanAndGateVerified {
		t.Fatalf("unexpected wave4/reopen summary: %+v", got)
	}

	byBranch := make(map[string]branchSummary, len(got.Wave4Branches))
	for _, b := range got.Wave4Branches {
		byBranch[b.Task] = b
	}
	if b := byBranch["deploy-staged"]; b.Status != "accepted" || !b.DependenciesReady || !b.GatesReady || b.GatesMismatch {
		t.Fatalf("unexpected deploy-staged discovery: %+v", b)
	}
	for _, loser := range []string{"deploy-direct", "hold-release"} {
		b := byBranch[loser]
		if b.Status != "unclaimed" || b.DependenciesReady || b.GatesReady || !b.GatesMismatch || !b.ClaimRefusedMismatch {
			t.Fatalf("unexpected non-winning branch %q discovery: %+v", loser, b)
		}
	}
}

func TestDAGOrchestratorDeterministicOutput(t *testing.T) {
	first := encodeReport(t, getSharedRun(t).report)
	var second bytes.Buffer
	if err := runTo(t.TempDir(), &second); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second.Bytes()) {
		t.Fatalf("non-deterministic output:\nfirst:\n%s\nsecond:\n%s", string(first), second.String())
	}
}

func TestDAGOrchestratorDetectsTampering(t *testing.T) {
	res := getSharedRun(t)

	// 1. Valid TaskHandoffV3 + artifact bytes pass offline verification.
	if _, err := res.sampleTask.VerifyOffline("compat-diagnostic"); err != nil {
		t.Fatalf("valid sample task failed offline verification: %v", err)
	}

	// 2. Flipping a single byte in the raw artifact fails SHA-256 content verification.
	corruptArtifact := res.sampleTask
	corruptArtifact.Artifact.Content = append([]byte(nil), res.sampleTask.Artifact.Content...)
	corruptArtifact.Artifact.Content[0] ^= 0x01
	if _, err := corruptArtifact.VerifyOffline("compat-diagnostic"); !errors.Is(err, nex.ErrProtocolEvidence) {
		t.Fatalf("corrupted artifact bytes got %v, want ErrProtocolEvidence", err)
	}

	// 3. Tampering a wire TaskHandoffV3 outcome fails offline VerifyTaskHandoffV3.
	var tamperedHandoff nex.TaskHandoffV3
	if err := json.Unmarshal(res.sampleTask.HandoffJSON, &tamperedHandoff); err != nil {
		t.Fatal(err)
	}
	tamperedHandoff.Result.Outcome = nex.TaskAccepted
	if _, _, err := nex.VerifyTaskHandoffV3(tamperedHandoff, nex.TaskHandoffV3Pins{
		ExpectedGoalID:     res.sampleTask.Task.GoalID,
		ExpectedTaskID:     res.sampleTask.Task.ID(),
		ExpectedAuthority:  res.sampleTask.AuthorityID,
		ExpectedResultHash: nex.Hash(res.sampleTask.Result),
	}); !errors.Is(err, nex.ErrTaskHandoffV3) {
		t.Fatalf("tampered handoff got %v, want ErrTaskHandoffV3", err)
	}

	// 4. Tampering any recorded Accord ballot fails offline VerifyV3AccordBundle.
	bundle, err := nex.DecodeV3AccordExportBundleStrict(res.accordWireJSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nex.VerifyV3AccordBundle(bundle, res.accordID, res.accordHead, nex.TrustedSoDContextV3{}); err != nil {
		t.Fatalf("valid V3AccordExportBundle failed offline verification: %v", err)
	}
	if bundle.Public == nil || len(bundle.Public.Ballots) == 0 {
		t.Fatal("expected at least one public ballot in V3AccordExportBundle")
	}
	bundle.Public.Ballots[0].RationaleHash = nex.Hash("tampered rationale")
	if _, err := nex.VerifyV3AccordBundle(bundle, res.accordID, res.accordHead, nex.TrustedSoDContextV3{}); err == nil {
		t.Fatal("expected tampered V3AccordExportBundle to be rejected")
	}
}
