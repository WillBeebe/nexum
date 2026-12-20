package main

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

var (
	sharedKeyOnce sync.Once
	sharedKey     *nex.SealedTallyKey
	sharedKeyErr  error

	sharedRunOnce sync.Once
	sharedRunRes  runArtifacts
	sharedRunErr  error
)

func getSharedKey(t *testing.T) *nex.SealedTallyKey {
	t.Helper()
	sharedKeyOnce.Do(func() {
		sharedKey, sharedKeyErr = nex.NewSealedTallyKey(3072)
	})
	if sharedKeyErr != nil {
		t.Fatal(sharedKeyErr)
	}
	return sharedKey
}

func getSharedRun(t *testing.T) runArtifacts {
	t.Helper()
	key := getSharedKey(t)
	sharedRunOnce.Do(func() {
		dir, err := os.MkdirTemp("", "nex-policy-graph-test-")
		if err != nil {
			sharedRunErr = err
			return
		}
		defer os.RemoveAll(dir)
		sharedRunRes, sharedRunErr = executeWithKey(dir, key)
	})
	if sharedRunErr != nil {
		t.Fatal(sharedRunErr)
	}
	return sharedRunRes
}

func TestPolicyGraphExample(t *testing.T) {
	t.Parallel()
	got := getSharedRun(t).report
	if got.Example != "policy-graph" || got.SQLDialect != nex.SQLDialectPostgres {
		t.Fatalf("unexpected header: example=%q dialect=%q", got.Example, got.SQLDialect)
	}
	if !got.ZeroDirectoryCopyFailover {
		t.Fatal("expected zero-directory-copy failover to succeed")
	}
	wantRows := map[string]int{
		nsGoals:        1,
		nsProtocols:    5, // 1 V3 store profile marker + 4 protocols
		nsCoordination: 5,
		nsAccords:      2, // 1 V3 store profile marker + 1 sealed Accord
	}
	for ns, want := range wantRows {
		if got.SQLNamespaces[ns] != want {
			t.Fatalf("namespace %q rows = %d, want %d (all=%v)", ns, got.SQLNamespaces[ns], want, got.SQLNamespaces)
		}
	}

	if got.UpstreamOutcomes["patch"] != nex.TaskAccepted ||
		got.UpstreamOutcomes["window"] != nex.TaskAccepted ||
		got.UpstreamOutcomes["safety"] != nex.TaskIncomplete {
		t.Fatalf("unexpected upstream outcomes: %+v", got.UpstreamOutcomes)
	}

	if got.BallotPrivacy != nex.BallotPrivacyTwoPhaseSealed ||
		got.BallotMode != nex.BallotSingleChoice ||
		got.SealedBallotsRecorded != 4 ||
		got.PlaintextVotesExposed != 0 ||
		got.OpaqueCiphertextsVerified != 24 {
		t.Fatalf("unexpected sealed ballot summary: %+v", got)
	}

	if !got.OutboxLostResponseRecovered || got.OutboxRecoveryAttempts != 2 || got.OutboxUnresolvedCount != 0 {
		t.Fatalf("unexpected outbox recovery summary: recovered=%v attempts=%d unresolved=%d",
			got.OutboxLostResponseRecovered, got.OutboxRecoveryAttempts, got.OutboxUnresolvedCount)
	}

	if got.AccordPhase != nex.AccordPhaseDecided ||
		got.WinningOption != "canary-rollout" ||
		got.ParticipatingCount != 4 ||
		got.ParticipatingWeight != 9 {
		t.Fatalf("unexpected accord outcome: phase=%q winner=%q count=%d weight=%d",
			got.AccordPhase, got.WinningOption, got.ParticipatingCount, got.ParticipatingWeight)
	}

	if !got.OfflineBundleVerified || !got.OfflineGoalPlanVerified ||
		got.GateRecordedPhase != nex.AccordPhaseDecided ||
		got.GateWinningOption != "canary-rollout" ||
		!got.GateRetryIdempotent {
		t.Fatalf("unexpected offline/gate verification summary: %+v", got)
	}

	if !got.FullRolloutClaimRefused || !got.HoldRemediationClaimRefused ||
		!got.CanaryTaskClaimed || got.CanaryCommittedPhase != "active" ||
		got.CanaryFinalOutcome != nex.TaskAccepted {
		t.Fatalf("unexpected downstream execution summary: %+v", got)
	}

	byOpt := make(map[string]optionSummary, len(got.Options))
	for _, o := range got.Options {
		byOpt[o.OptionID] = o
	}
	canary, ok := byOpt["canary-rollout"]
	if !ok || !canary.GuardPassed || !canary.Eligible || canary.VetoEffective ||
		canary.ApproveCount != 3 || canary.ApproveWeight != 7 ||
		canary.DissentCount != 1 || canary.DissentWeight != 2 {
		t.Fatalf("unexpected canary-rollout tally: %+v", canary)
	}
	full, ok := byOpt["full-rollout"]
	if !ok || full.GuardPassed || full.VetoEffective || full.Eligible ||
		!slices.Contains(full.DisqualificationReasons, "guard_failed") {
		t.Fatalf("unexpected full-rollout tally: %+v", full)
	}
	hold, ok := byOpt["hold-and-remediate"]
	if !ok || !hold.GuardPassed || hold.Eligible || hold.ApproveCount != 0 {
		t.Fatalf("unexpected hold-and-remediate tally: %+v", hold)
	}

	byTask := make(map[string]gateTaskSummary, len(got.DownstreamTasks))
	for _, ts := range got.DownstreamTasks {
		byTask[ts.TaskName] = ts
	}
	canaryTask := byTask["canary-rollout-task"]
	if canaryTask.GatesReadyBefore || !canaryTask.GatesReadyAfter || canaryTask.GatesMismatchAfter ||
		!canaryTask.DependenciesReady || canaryTask.DependenciesMismatch {
		t.Fatalf("expected canary-rollout-task unlocked after gate: %+v", canaryTask)
	}
	for _, blocked := range []string{"full-rollout-task", "hold-remediation-task"} {
		bt := byTask[blocked]
		if bt.GatesReadyBefore || bt.GatesReadyAfter || !bt.GatesMismatchAfter ||
			bt.DependenciesReady || !bt.DependenciesMismatch {
			t.Fatalf("expected %s blocked with GatesMismatch=true: %+v", blocked, bt)
		}
	}
}

func TestPolicyGraphDeterministicOutput(t *testing.T) {
	t.Parallel()
	res := getSharedRun(t)
	var first, second bytes.Buffer
	enc1 := json.NewEncoder(&first)
	enc1.SetIndent("", "  ")
	if err := enc1.Encode(res.report); err != nil {
		t.Fatal(err)
	}
	enc2 := json.NewEncoder(&second)
	enc2.SetIndent("", "  ")
	if err := enc2.Encode(res.report); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatalf("non-deterministic JSON encoding:\nfirst:\n%s\nsecond:\n%s", first.String(), second.String())
	}
	// Verify the entire report matches a fixed canonical JSON snapshot with zero
	// leaked ephemeral keys, random ciphertexts, or wall-clock timestamps.
	const wantCanonical = `{
  "example": "policy-graph",
  "sql_dialect": "postgres",
  "sql_namespaces": {
    "policy-graph-accords": 2,
    "policy-graph-coordination": 5,
    "policy-graph-goals": 1,
    "policy-graph-protocols": 5
  },
  "zero_directory_copy_failover": true,
  "upstream_outcomes": {
    "patch": "accepted",
    "safety": "incomplete",
    "window": "accepted"
  },
  "ballot_privacy": "two_phase_sealed",
  "ballot_mode": "single_choice",
  "sealed_ballots_recorded": 4,
  "plaintext_votes_exposed": 0,
  "opaque_ciphertexts_verified": 24,
  "outbox_lost_response_recovered": true,
  "outbox_recovery_attempts": 2,
  "outbox_unresolved_count": 0,
  "accord_phase": "decided",
  "winning_option": "canary-rollout",
  "participating_count": 4,
  "participating_weight": 9,
  "options": [
    {
      "option_id": "canary-rollout",
      "guard_passed": true,
      "approve_count": 3,
      "approve_weight": 7,
      "dissent_count": 1,
      "dissent_weight": 2,
      "veto_effective": false,
      "eligible": true
    },
    {
      "option_id": "full-rollout",
      "guard_passed": false,
      "approve_count": 1,
      "approve_weight": 2,
      "dissent_count": 1,
      "dissent_weight": 3,
      "veto_effective": false,
      "eligible": false,
      "disqualification_reasons": [
        "guard_failed",
        "below_approval_count",
        "below_approval_weight",
        "below_approval_margin"
      ]
    },
    {
      "option_id": "hold-and-remediate",
      "guard_passed": true,
      "approve_count": 0,
      "approve_weight": 0,
      "dissent_count": 0,
      "dissent_weight": 0,
      "veto_effective": false,
      "eligible": false,
      "disqualification_reasons": [
        "below_approval_count",
        "below_approval_weight",
        "below_approval_margin"
      ]
    }
  ],
  "offline_bundle_verified": true,
  "offline_goal_plan_verified": true,
  "gate_recorded_phase": "decided",
  "gate_winning_option": "canary-rollout",
  "gate_retry_idempotent": true,
  "downstream_tasks": [
    {
      "task_name": "canary-rollout-task",
      "status_before_gate": "unclaimed",
      "gates_ready_before": false,
      "gates_ready_after": true,
      "gates_mismatch_after": false,
      "dependencies_ready": true,
      "dependencies_mismatch": false
    },
    {
      "task_name": "full-rollout-task",
      "status_before_gate": "unclaimed",
      "gates_ready_before": false,
      "gates_ready_after": false,
      "gates_mismatch_after": true,
      "dependencies_ready": false,
      "dependencies_mismatch": true
    },
    {
      "task_name": "hold-remediation-task",
      "status_before_gate": "unclaimed",
      "gates_ready_before": false,
      "gates_ready_after": false,
      "gates_mismatch_after": true,
      "dependencies_ready": false,
      "dependencies_mismatch": true
    }
  ],
  "full_rollout_claim_refused": true,
  "hold_remediation_claim_refused": true,
  "canary_task_claimed": true,
  "canary_committed_phase": "active",
  "canary_final_outcome": "accepted"
}
`
	if first.String() != wantCanonical {
		t.Fatalf("report diverged from canonical deterministic output:\ngot:\n%s\nwant:\n%s", first.String(), wantCanonical)
	}
}

func TestPolicyGraphOfflineTamperRejection(t *testing.T) {
	t.Parallel()
	res := getSharedRun(t)

	// 1. Two-phase sealed V3AccordExportBundle offline verification rejects tampered ciphertexts and GMR tally proofs.
	if !res.report.OfflineBundleVerified {
		t.Fatal("expected valid V3AccordExportBundle to verify offline in shared run")
	}

	tamperedBallot, err := nex.DecodeV3AccordExportBundleStrict(res.bundleJSON)
	if err != nil {
		t.Fatal(err)
	}
	if tamperedBallot.TwoPhaseSealed == nil || len(tamperedBallot.TwoPhaseSealed.Ballots) == 0 ||
		len(tamperedBallot.TwoPhaseSealed.Ballots[0].Ballot.Options) == 0 {
		t.Fatal("failed to locate sealed ballot ciphertext in exported bundle")
	}
	tamperedBallot.TwoPhaseSealed.Ballots[0].Ballot.Options[0].ApproveCT[0] ^= 0x01
	if _, err := nex.VerifyV3AccordBundle(tamperedBallot, res.accordID, res.finalHead, nex.TrustedSoDContextV3{}); err == nil {
		t.Fatal("VerifyV3AccordBundle accepted tampered sealed ballot ciphertext")
	}

	tamperedTally, err := nex.DecodeV3AccordExportBundleStrict(res.bundleJSON)
	if err != nil {
		t.Fatal(err)
	}
	if tamperedTally.TwoPhaseSealed == nil || tamperedTally.TwoPhaseSealed.Tally == nil ||
		len(tamperedTally.TwoPhaseSealed.Tally.Proof.Options) == 0 {
		t.Fatal("failed to locate SealedTallyProof in exported bundle")
	}
	tamperedTally.TwoPhaseSealed.Tally.Proof.Options[0].ApproveCountProof[0] ^= 0x01
	if _, err := nex.VerifyV3AccordBundle(tamperedTally, res.accordID, res.finalHead, nex.TrustedSoDContextV3{}); err == nil {
		t.Fatal("VerifyV3AccordBundle accepted tampered GMR SealedTallyProof")
	}

	// 2. GoalPlan offline verification rejects tampered AccordGate or TaskGateDependency pins.
	var plan nex.GoalPlan
	if err := json.Unmarshal(res.planJSON, &plan); err != nil {
		t.Fatal(err)
	}
	if err := nex.VerifyGoalPlan(plan, res.goalID, res.planHead); err != nil {
		t.Fatalf("valid GoalPlan failed verification: %v", err)
	}

	var tamperedGate nex.GoalPlan
	if err := json.Unmarshal(res.planJSON, &tamperedGate); err != nil {
		t.Fatal(err)
	}
	tamperedGate.Revisions[1].Revision.Gates[0].AllowedOptions[0] = "forged-option"
	if err := nex.VerifyGoalPlan(tamperedGate, res.goalID, res.planHead); err == nil {
		t.Fatal("VerifyGoalPlan accepted tampered AccordGate")
	}

	var tamperedDep nex.GoalPlan
	if err := json.Unmarshal(res.planJSON, &tamperedDep); err != nil {
		t.Fatal(err)
	}
	tamperedDep.Revisions[1].Revision.Tasks[0].GateDependencies[0].OptionID = "canary-rollout"
	if err := nex.VerifyGoalPlan(tamperedDep, res.goalID, res.planHead); err == nil {
		t.Fatal("VerifyGoalPlan accepted tampered TaskGateDependency")
	}
}
