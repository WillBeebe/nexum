// Run an in-process single-host multi-agent DAG orchestrator built on Nexum
// v2.3.1. Simulated agents use distinct Ed25519 keys in one local process and
// persist state in temporary AES-256-GCM encrypted stores discarded on exit.
package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/nexum/v2/nex"
)

const (
	accordScope            = "dag/release-gate"
	releaseGateID          = "release-gate"
	archDissentOnStaged    = "Prefer direct rollout once compatibility and probe regressions are resolved"
	stagedRolloutAction    = "Execute staged 10% rollout with schema compatibility shim and live probe watch"
	directReleaseAction    = "Execute direct 100% production rollout"
	abortReleaseAction     = "Abort rollout and file remediation items for compatibility and probe gaps"
	wave1InitialHeight     = uint64(1)
	wave1ExecutionHeight   = uint64(16)
	wave2Height            = uint64(32)
	wave4Height            = uint64(50)
	accordVoteByHeight     = uint64(10)
	accordResolveByHeight  = uint64(20)
	accordReviewVoteHeight = uint64(5)
)

type optionSummary struct {
	OptionID                string   `json:"option_id"`
	GuardPassed             bool     `json:"guard_passed"`
	SatisfiedEvidence       []string `json:"satisfied_evidence,omitempty"`
	FailedPredicates        []string `json:"failed_predicates,omitempty"`
	ApproveCount            uint64   `json:"approve_count"`
	ApproveWeight           uint64   `json:"approve_weight"`
	DissentCount            uint64   `json:"dissent_count"`
	DissentWeight           uint64   `json:"dissent_weight"`
	VetoEffective           bool     `json:"veto_effective"`
	Eligible                bool     `json:"eligible"`
	DisqualificationReasons []string `json:"disqualification_reasons,omitempty"`
}

type branchSummary struct {
	Task                 string `json:"task"`
	Status               string `json:"status"`
	DependenciesReady    bool   `json:"dependencies_ready"`
	GatesReady           bool   `json:"gates_ready"`
	GatesMismatch        bool   `json:"gates_mismatch"`
	ClaimRefusedMismatch bool   `json:"claim_refused_mismatch,omitempty"`
}

type report struct {
	Example                    string                     `json:"example"`
	Wave1Ready                 []string                   `json:"wave1_ready"`
	Wave1Outcomes              map[string]nex.TaskOutcome `json:"wave1_outcomes"`
	BuildGen1Outcome           nex.TaskOutcome            `json:"build_gen1_outcome"`
	BuildGen1AcceptBlocked     bool                       `json:"build_gen1_accept_blocked"`
	BuildGen2Generation        uint64                     `json:"build_gen2_generation"`
	StaleLeaseFinalizeRejected bool                       `json:"stale_lease_finalize_rejected"`
	Wave2Ready                 []string                   `json:"wave2_ready"`
	BlockedControlClaimRefused bool                       `json:"blocked_control_claim_refused"`
	Wave2Outcome               nex.TaskOutcome            `json:"wave2_outcome"`
	OfflineHandoffsVerified    int                        `json:"offline_handoffs_verified"`
	Wave4ReadyBeforeGate       []string                   `json:"wave4_ready_before_gate"`
	PreGateBranchClaimRefused  bool                       `json:"pre_gate_branch_claim_refused"`
	AccordPhase                nex.AccordPhase            `json:"accord_phase"`
	AccordWinningOption        string                     `json:"accord_winning_option"`
	AccordParticipatingCount   uint64                     `json:"accord_participating_count"`
	AccordParticipatingWeight  uint64                     `json:"accord_participating_weight"`
	AccordOptions              []optionSummary            `json:"accord_options"`
	AccordDissentsPreserved    int                        `json:"accord_dissents_preserved"`
	AccordDissentRationaleHash string                     `json:"accord_dissent_rationale_hash"`
	Wave4ReadyAfterGate        []string                   `json:"wave4_ready_after_gate"`
	StoreReadyIncludesWinner   bool                       `json:"store_ready_includes_winner"`
	StoreReadyExcludesLosers   bool                       `json:"store_ready_excludes_losers"`
	Wave4Branches              []branchSummary            `json:"wave4_branches"`
	FinalExecutedBranch        string                     `json:"final_executed_branch"`
	FinalBranchOutcome         nex.TaskOutcome            `json:"final_branch_outcome"`
	ReopenPlanAndGateVerified  bool                       `json:"reopen_plan_and_gate_verified"`
}

type runArtifacts struct {
	report         report
	sampleTask     CompletedTask
	accordID       string
	accordHead     string
	accordWireJSON []byte
}

func main() {
	dir, err := os.MkdirTemp("", "nex-dag-orchestrator-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := func() error {
		defer os.RemoveAll(dir)
		return runTo(dir, os.Stdout)
	}(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runTo(dir string, out io.Writer) error {
	res, err := execute(dir)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(res.report)
}

func taskNonces(tasks []nex.TaskSpec) []string {
	out := make([]string, len(tasks))
	for i, t := range tasks {
		out[i] = t.Nonce
	}
	return out
}

func execute(dir string) (runArtifacts, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return runArtifacts{}, err
	}

	coordinator, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	witness, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	archReviewer, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	secReviewer, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	opsReviewer, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}

	goalSpec := nex.GoalSpec{
		Nonce:                "release-dag-v1",
		Purpose:              "Coordinate a multi-wave change verification and consensus-gated rollout DAG",
		ConstraintsHash:      nex.Hash("Use synthetic local fixtures and perform no external mutations"),
		CompletionPolicyHash: nex.Hash("Verify handoffs offline between waves and branch exclusively via AccordGate"),
		Planners:             []nex.Public{coordinator.Public},
	}
	ledger, err := OpenRunLedger(dir, key, coordinator, goalSpec)
	if err != nil {
		return runArtifacts{}, err
	}

	// Wave 1: Register four independent tasks and schedule them from the plan.
	designTask := ledger.TaskSpec(
		"design",
		"Produce validated schema change design",
		"Schema specifies explicit compatibility version >= 2",
		[]string{"schema"}, nil, nil, nil,
	)
	buildTask := ledger.TaskSpec(
		"build",
		"Build release bundle from schema design",
		"Bundle sets deterministic checksum_verified=true",
		[]string{"bundle"}, []string{"diagnostic"}, nil, nil,
	)
	compatTask := ledger.TaskSpec(
		"compat",
		"Run backward-compatibility contract checks",
		"Zero breaking schema fields against prior consumer contracts",
		[]string{"report"}, []string{"diagnostic"}, nil, nil,
	)
	probeTask := ledger.TaskSpec(
		"canary-probe",
		"Verify staging canary probe baseline",
		"Independent witness confirms baseline latency probe",
		[]string{"observation"}, nil, nil, nil,
	)

	if _, err := ledger.AppendRevision("rev-wave-1", []nex.TaskSpec{
		designTask, buildTask, compatTask, probeTask,
	}, nil); err != nil {
		return runArtifacts{}, err
	}

	completed := make(map[string]nex.TaskOutcome)
	gates := make(map[string]nex.GateResolution)

	wave1ReadySpecs, err := ledger.ReadyTasksWithGates(completed, gates)
	if err != nil {
		return runArtifacts{}, err
	}
	wave1Ready := taskNonces(wave1ReadySpecs)

	// Demonstrate generation-fenced lease expiry on "design":
	// Gen 1 finishes its protocol at height 2 but fails to finalize before expiry.
	designArt := Artifact{
		Name:      "schema",
		Content:   []byte(`{"schema_version":2,"backward_compatible_shim":true}`),
		MediaType: "application/json",
	}
	checkDesign := func(raw []byte) error {
		var doc struct {
			SchemaVersion int `json:"schema_version"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		if doc.SchemaVersion < 2 {
			return errors.New("schema_version must be >= 2")
		}
		return nil
	}

	staleWorker, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	staleDesign, err := ledger.ClaimTask(designTask, staleWorker, witness, 0, wave1InitialHeight)
	if err != nil {
		return runArtifacts{}, err
	}
	staleHead, err := ledger.ExecuteAccepted(staleDesign, wave1InitialHeight+1, nil, designArt, checkDesign)
	if err != nil {
		return runArtifacts{}, err
	}

	// At wave1ExecutionHeight (16 > staleDesign.Lease.LeaseUntilHeight=15),
	// Gen 2 reclaims "design" and stale Gen 1 finalization fails closed.
	designWorker2, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	designGen2, err := ledger.ClaimTask(designTask, designWorker2, witness, staleDesign.Lease.Generation, wave1ExecutionHeight)
	if err != nil {
		return runArtifacts{}, err
	}
	if _, err := ledger.tasks.Finalize(staleDesign.Lease, staleHead, wave1ExecutionHeight); !errors.Is(err, nex.ErrTaskStale) {
		return runArtifacts{}, fmt.Errorf("stale lease finalize got %v, want ErrTaskStale", err)
	}

	// Execute all four Wave-1 tasks concurrently in worker goroutines.
	type wave1JobResult struct {
		design        CompletedTask
		buildGen1     CompletedTask
		buildGen2     CompletedTask
		buildBlocked  bool
		compat        CompletedTask
		compatBlocked bool
		probe         CompletedTask
		err           error
	}

	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		w1r wave1JobResult
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		mu.Lock()
		if w1r.err == nil {
			w1r.err = err
		}
		mu.Unlock()
	}

	// Worker 1: design (Gen 2 accepted).
	wg.Add(1)
	go func() {
		defer wg.Done()
		head, err := ledger.ExecuteAccepted(designGen2, wave1ExecutionHeight+1, nil, designArt, checkDesign)
		if err != nil {
			recordErr(fmt.Errorf("design gen2 execute: %w", err))
			return
		}
		done, err := ledger.FinalizeAndExport("design", designGen2, head, wave1ExecutionHeight+1, designArt)
		if err != nil {
			recordErr(fmt.Errorf("design gen2 finalize: %w", err))
			return
		}
		mu.Lock()
		w1r.design = done
		mu.Unlock()
	}()

	// Worker 2: build (Gen 1 honestly rejected -> Gen 2 reclaimed and accepted).
	wg.Add(1)
	go func() {
		defer wg.Done()
		checkBundle := func(raw []byte) error {
			var doc struct {
				ChecksumVerified bool `json:"checksum_verified"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				return err
			}
			if !doc.ChecksumVerified {
				return errors.New("bundle checksum verification flag is false")
			}
			return nil
		}

		worker1, err := NewActor()
		if err != nil {
			recordErr(err)
			return
		}
		gen1, err := ledger.ClaimTask(buildTask, worker1, witness, 0, wave1ExecutionHeight)
		if err != nil {
			recordErr(fmt.Errorf("build gen1 claim: %w", err))
			return
		}
		badBundle := Artifact{
			Name:      "bundle",
			Content:   []byte(`{"artifact":"pkg-v2","checksum_verified":false}`),
			MediaType: "application/json",
		}
		gen1Diag := Artifact{
			Name:      "diagnostic",
			Content:   []byte(`{"reason":"checksum_verified was false in gen-1 build","remediation":"enable deterministic checksum step"}`),
			MediaType: "application/json",
		}
		head1, blocked, err := ledger.ExecuteRejected(gen1, wave1ExecutionHeight+1, nil, badBundle, gen1Diag, checkBundle)
		if err != nil {
			recordErr(fmt.Errorf("build gen1 reject: %w", err))
			return
		}
		doneGen1, err := ledger.FinalizeAndExport("build-gen-1", gen1, head1, wave1ExecutionHeight+1, gen1Diag)
		if err != nil {
			recordErr(fmt.Errorf("build gen1 finalize: %w", err))
			return
		}

		// Gen 2 consumes Gen 1's offline-verified failure diagnostic and succeeds.
		if _, err := doneGen1.VerifyOffline("prior-diagnostic"); err != nil {
			recordErr(fmt.Errorf("build gen1 offline verify: %w", err))
			return
		}
		worker2, err := NewActor()
		if err != nil {
			recordErr(err)
			return
		}
		gen2, err := ledger.ClaimTask(buildTask, worker2, witness, gen1.Lease.Generation, wave1ExecutionHeight+2)
		if err != nil {
			recordErr(fmt.Errorf("build gen2 claim: %w", err))
			return
		}
		goodBundle := Artifact{
			Name:      "bundle",
			Content:   []byte(`{"artifact":"pkg-v2","checksum_verified":true}`),
			MediaType: "application/json",
		}
		head2, err := ledger.ExecuteAccepted(gen2, wave1ExecutionHeight+3, nil, goodBundle, checkBundle)
		if err != nil {
			recordErr(fmt.Errorf("build gen2 execute: %w", err))
			return
		}
		doneGen2, err := ledger.FinalizeAndExport("build", gen2, head2, wave1ExecutionHeight+3, goodBundle)
		if err != nil {
			recordErr(fmt.Errorf("build gen2 finalize: %w", err))
			return
		}
		mu.Lock()
		w1r.buildGen1 = doneGen1
		w1r.buildGen2 = doneGen2
		w1r.buildBlocked = blocked
		mu.Unlock()
	}()

	// Worker 3: compat (honest TaskRejected closeout with failure diagnostic preserved).
	wg.Add(1)
	go func() {
		defer wg.Done()
		worker, err := NewActor()
		if err != nil {
			recordErr(err)
			return
		}
		attempt, err := ledger.ClaimTask(compatTask, worker, witness, 0, wave1ExecutionHeight)
		if err != nil {
			recordErr(fmt.Errorf("compat claim: %w", err))
			return
		}
		candidate := Artifact{
			Name:      "report",
			Content:   []byte(`{"breaking_fields":["legacy_cursor"]}`),
			MediaType: "application/json",
		}
		diag := Artifact{
			Name:      "diagnostic",
			Content:   []byte(`{"breaking_field":"legacy_cursor","mitigation":"enable compatibility shim during staged rollout"}`),
			MediaType: "application/json",
		}
		checkCompat := func(raw []byte) error {
			var doc struct {
				BreakingFields []string `json:"breaking_fields"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				return err
			}
			if len(doc.BreakingFields) > 0 {
				return fmt.Errorf("detected breaking fields: %v", doc.BreakingFields)
			}
			return nil
		}
		head, blocked, err := ledger.ExecuteRejected(attempt, wave1ExecutionHeight+1, nil, candidate, diag, checkCompat)
		if err != nil {
			recordErr(fmt.Errorf("compat reject: %w", err))
			return
		}
		done, err := ledger.FinalizeAndExport("compat", attempt, head, wave1ExecutionHeight+1, diag)
		if err != nil {
			recordErr(fmt.Errorf("compat finalize: %w", err))
			return
		}
		mu.Lock()
		w1r.compat = done
		w1r.compatBlocked = blocked
		mu.Unlock()
	}()

	// Worker 4: canary-probe (honest TaskIncomplete deadline closeout when witness is absent).
	wg.Add(1)
	go func() {
		defer wg.Done()
		worker, err := NewActor()
		if err != nil {
			recordErr(err)
			return
		}
		attempt, err := ledger.ClaimTask(probeTask, worker, witness, 0, wave1ExecutionHeight)
		if err != nil {
			recordErr(fmt.Errorf("canary-probe claim: %w", err))
			return
		}
		partial := Artifact{
			Name:      "observation",
			Content:   []byte("Staging probe telemetry collected; independent witness unavailable before return deadline"),
			MediaType: "text/plain",
		}
		head, err := ledger.ExecuteIncomplete(attempt, wave1ExecutionHeight+1, nil, partial)
		if err != nil {
			recordErr(fmt.Errorf("canary-probe incomplete: %w", err))
			return
		}
		done, err := ledger.FinalizeAndExport("canary-probe", attempt, head, attempt.Spec.ReturnByHeight, partial)
		if err != nil {
			recordErr(fmt.Errorf("canary-probe finalize: %w", err))
			return
		}
		mu.Lock()
		w1r.probe = done
		mu.Unlock()
	}()

	wg.Wait()
	if w1r.err != nil {
		return runArtifacts{}, w1r.err
	}

	completed[designTask.ID()] = w1r.design.Result.Outcome
	completed[buildTask.ID()] = w1r.buildGen2.Result.Outcome
	completed[compatTask.ID()] = w1r.compat.Result.Outcome
	completed[probeTask.ID()] = w1r.probe.Result.Outcome

	// Offline verification between Wave 1 and Wave 2: verify every TaskHandoff
	// and SHA-256 artifact digest with zero store lookups or private keys.
	offlineVerified := 1 // buildGen1 already verified offline before Gen 2 claim
	designInput, err := w1r.design.VerifyOffline("design-schema")
	if err != nil {
		return runArtifacts{}, err
	}
	offlineVerified++
	buildInput, err := w1r.buildGen2.VerifyOffline("release-bundle")
	if err != nil {
		return runArtifacts{}, err
	}
	offlineVerified++
	compatInput, err := w1r.compat.VerifyOffline("compat-diagnostic")
	if err != nil {
		return runArtifacts{}, err
	}
	offlineVerified++
	probeInput, err := w1r.probe.VerifyOffline("probe-observation")
	if err != nil {
		return runArtifacts{}, err
	}
	offlineVerified++

	// Wave 2: Append input-pinned synthesis task + negative control requiring compat=accepted.
	packetTask := ledger.TaskSpec(
		"release-packet",
		"Assemble evidence-pinned release packet across accepted, rejected, and incomplete wave-1 outputs",
		"Packet embeds verified wave-1 digests and flags compatibility shim + probe watch",
		[]string{"packet"}, nil,
		[]nex.TaskDependency{
			w1r.design.Dependency("design-schema", nex.TaskAccepted),
			w1r.buildGen2.Dependency("release-bundle", nex.TaskAccepted),
			w1r.compat.Dependency("compat-diagnostic", nex.TaskRejected),
			w1r.probe.Dependency("probe-observation", nex.TaskIncomplete),
		},
		nil,
	)
	blockedDep := w1r.compat.Dependency("compat-report", nex.TaskAccepted)
	blockedDep.Slot = "report"
	blockedControlTask := ledger.TaskSpec(
		"fast-ship-blocked",
		"Unsafely require accepted compatibility report when compat was rejected",
		"Should never become schedulable",
		[]string{"plan"}, nil,
		[]nex.TaskDependency{blockedDep},
		nil,
	)
	if _, err := ledger.AppendRevision("rev-wave-2", []nex.TaskSpec{
		packetTask, blockedControlTask,
	}, nil); err != nil {
		return runArtifacts{}, err
	}

	wave2ReadySpecs, err := ledger.ReadyTasksWithGates(completed, gates)
	if err != nil {
		return runArtifacts{}, err
	}
	wave2Ready := taskNonces(wave2ReadySpecs)

	// Confirm the misconfigured control task cannot be claimed.
	controlWorker, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	if _, err := ledger.ClaimTask(blockedControlTask, controlWorker, witness, 0, wave2Height); !errors.Is(err, nex.ErrTaskDependency) {
		return runArtifacts{}, fmt.Errorf("blocked control task claim got %v, want ErrTaskDependency", err)
	}

	packetWorker, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	packetAttempt, err := ledger.ClaimTask(packetTask, packetWorker, witness, 0, wave2Height)
	if err != nil {
		return runArtifacts{}, err
	}
	packetBody, err := json.Marshal(struct {
		DesignDigest string `json:"design_digest"`
		BuildDigest  string `json:"build_digest"`
		CompatStatus string `json:"compat_status"`
		ProbeStatus  string `json:"probe_status"`
		RequiresShim bool   `json:"requires_shim"`
	}{
		DesignDigest: designInput.Ref.Digest,
		BuildDigest:  buildInput.Ref.Digest,
		CompatStatus: string(w1r.compat.Result.Outcome),
		ProbeStatus:  string(w1r.probe.Result.Outcome),
		RequiresShim: true,
	})
	if err != nil {
		return runArtifacts{}, err
	}
	packetArt := Artifact{
		Name:      "packet",
		Content:   packetBody,
		MediaType: "application/json",
	}
	packetHead, err := ledger.ExecuteAccepted(
		packetAttempt,
		wave2Height+1,
		[]nex.NamedArtifact{designInput, buildInput, compatInput, probeInput},
		packetArt,
		func(raw []byte) error {
			if !strings.Contains(string(raw), `"requires_shim":true`) {
				return errors.New("release packet must acknowledge compatibility shim requirement")
			}
			return nil
		},
	)
	if err != nil {
		return runArtifacts{}, err
	}
	packetDone, err := ledger.FinalizeAndExport("release-packet", packetAttempt, packetHead, wave2Height+1, packetArt)
	if err != nil {
		return runArtifacts{}, err
	}
	completed[packetTask.ID()] = packetDone.Result.Outcome

	// Wave 3: Parallel reviewer AccordGate deliberation and consensus branching.
	directBinding := nex.OptionBinding{
		Kind:           nex.BindingDisposition,
		Disposition:    nex.DispositionContinue,
		ActionHash:     nex.Hash(directReleaseAction),
		ParametersHash: nex.Hash(`{"mode":"direct","percent":100}`),
	}
	stagedBinding := nex.OptionBinding{
		Kind:           nex.BindingDisposition,
		Disposition:    nex.DispositionRemediate,
		ActionHash:     nex.Hash(stagedRolloutAction),
		ParametersHash: nex.Hash(`{"mode":"staged","percent":10,"compat_shim":true}`),
	}
	abortBinding := nex.OptionBinding{
		Kind:           nex.BindingDisposition,
		Disposition:    nex.DispositionHold,
		ActionHash:     nex.Hash(abortReleaseAction),
		ParametersHash: nex.Hash(`{"mode":"hold"}`),
	}

	accordSpec := nex.AccordSpec{
		Version:    nex.AccordVersion,
		Nonce:      "release-consensus-v1",
		Purpose:    "Select rollout branch gated by verified wave-1 and wave-2 task handoffs",
		Scope:      accordScope,
		PolicyHash: nex.Hash("Direct release requires accepted compat and probe; staged rollout requires verified packet and mandatory security approval"),
		Participants: []nex.Public{
			coordinator.Public, archReviewer.Public, secReviewer.Public, opsReviewer.Public,
		},
		Roles: []nex.AccordRoleGrant{
			{
				ID:              "coordinator",
				Actor:           coordinator.Public.ID(),
				Scope:           accordScope,
				Permissions:     []nex.AccordPermission{nex.AccordPermitAttest, nex.AccordPermitResolve},
				ExpiresAtHeight: accordResolveByHeight,
				LimitsHash:      nex.Hash("independent handoff attester and deterministic resolver"),
			},
			{
				ID:              "arch-reviewer",
				Actor:           archReviewer.Public.ID(),
				Scope:           accordScope,
				DomainRoles:     []string{"architecture"},
				Permissions:     []nex.AccordPermission{nex.AccordPermitVote},
				Weight:          2,
				ExpiresAtHeight: 15,
				LimitsHash:      nex.Hash("architecture reviewer vote"),
			},
			{
				ID:              "sec-reviewer",
				Actor:           secReviewer.Public.ID(),
				Scope:           accordScope,
				DomainRoles:     []string{"security"},
				Permissions:     []nex.AccordPermission{nex.AccordPermitVote, nex.AccordPermitVeto},
				Weight:          3,
				ExpiresAtHeight: 15,
				LimitsHash:      nex.Hash("security reviewer vote and bounded evidence-cited veto"),
			},
			{
				ID:              "ops-reviewer",
				Actor:           opsReviewer.Public.ID(),
				Scope:           accordScope,
				DomainRoles:     []string{"operations"},
				Permissions:     []nex.AccordPermission{nex.AccordPermitVote},
				Weight:          2,
				ExpiresAtHeight: 15,
				LimitsHash:      nex.Hash("operations reviewer vote"),
			},
		},
		Evidence: []nex.EvidenceSlot{
			{
				ID:                 "packet",
				Kind:               nex.EvidenceTaskHandoff,
				GoalID:             ledger.GoalID(),
				TaskID:             packetTask.ID(),
				ExpectedAuthority:  coordinator.Public.ID(),
				ExpectedResultHash: nex.Hash(packetDone.Result),
				MinGeneration:      1,
			},
			{
				ID:                 "compat",
				Kind:               nex.EvidenceTaskHandoff,
				GoalID:             ledger.GoalID(),
				TaskID:             compatTask.ID(),
				ExpectedAuthority:  coordinator.Public.ID(),
				ExpectedResultHash: nex.Hash(w1r.compat.Result),
				MinGeneration:      1,
			},
			{
				ID:                "probe",
				Kind:              nex.EvidenceTaskHandoff,
				GoalID:            ledger.GoalID(),
				TaskID:            probeTask.ID(),
				ExpectedAuthority: coordinator.Public.ID(),
				MinGeneration:     1,
				RequiredAttester:  coordinator.Public.ID(),
			},
		},
		Options: []nex.AccordOption{
			{
				ID:       "direct-release",
				Title:    directReleaseAction,
				Priority: 1,
				Guard: nex.OptionGuard{
					AllOf: []nex.EvidencePredicate{
						{EvidenceID: "packet", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}, Slot: "packet", Digest: packetArt.Named().Ref.Digest},
						{EvidenceID: "compat", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}},
						{EvidenceID: "probe", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}},
						{EvidenceID: "probe", Op: nex.GuardNoWitnessDissent},
					},
				},
				Binding: directBinding,
			},
			{
				ID:       "staged-rollout",
				Title:    stagedRolloutAction,
				Priority: 2,
				Guard: nex.OptionGuard{
					AllOf: []nex.EvidencePredicate{
						{EvidenceID: "packet", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}, Slot: "packet", Digest: packetArt.Named().Ref.Digest},
						{EvidenceID: "compat", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskRejected}, Slot: "diagnostic", Digest: w1r.compat.Artifact.Named().Ref.Digest},
						{EvidenceID: "probe", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskAccepted, nex.TaskIncomplete}, Slot: "observation", Digest: w1r.probe.Artifact.Named().Ref.Digest},
					},
				},
				Binding: stagedBinding,
			},
			{
				ID:       "abort-release",
				Title:    abortReleaseAction,
				Priority: 3,
				Guard: nex.OptionGuard{
					AnyOf: []nex.EvidencePredicate{
						{EvidenceID: "compat", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskRejected}},
						{EvidenceID: "probe", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskIncomplete}},
					},
				},
				Binding: abortBinding,
			},
		},
		VoteByHeight:    accordVoteByHeight,
		ResolveByHeight: accordResolveByHeight,
		Rules: nex.DecisionRules{
			BallotMode:              nex.BallotSingleChoice,
			MinParticipationCount:   3,
			MinParticipationWeight:  7,
			MinApprovalCount:        2,
			MinApprovalWeight:       5,
			MinApprovalMarginWeight: 3,
			MandatoryRoles: []nex.RoleRequirement{
				{Role: "security", MinApprovals: 1, MinWeight: 3},
			},
			Veto: nex.VetoPolicy{
				Mode:               nex.VetoBlocking,
				MaxVetoesPerActor:  1,
				RequireEvidence:    true,
				AllowedDomainRoles: []string{"security"},
			},
			TieBreak:                   nex.TieBreakLowestPriority,
			RequireIndependentResolver: true,
		},
		MaxEvents: 64,
	}
	accordID, err := ledger.CreateAccord(accordSpec)
	if err != nil {
		return runArtifacts{}, err
	}

	// Register AccordGate and three mutually exclusive Wave-4 branch tasks.
	releaseGate := nex.AccordGate{
		ID:             releaseGateID,
		GoalID:         ledger.GoalID(),
		AccordID:       accordID,
		Purpose:        "Gate rollout branches on collective reviewer consensus over verified handoffs",
		AllowedOptions: []string{"direct-release", "staged-rollout", "abort-release"},
	}
	packetDep := []nex.TaskDependency{packetDone.Dependency("release-packet", nex.TaskAccepted)}

	deployDirectTask := ledger.TaskSpec(
		"deploy-direct",
		directReleaseAction,
		"All regions upgraded directly",
		[]string{"receipt"}, nil,
		packetDep,
		[]nex.TaskGateDependency{{
			GateID:             releaseGateID,
			RequiredPhase:      nex.AccordPhaseDecided,
			OptionID:           "direct-release",
			ExpectedCommitment: directBinding.Commitment(),
		}},
	)
	deployStagedTask := ledger.TaskSpec(
		"deploy-staged",
		stagedRolloutAction,
		"Staged 10% canary deployed with compatibility shim active",
		[]string{"receipt"}, nil,
		packetDep,
		[]nex.TaskGateDependency{{
			GateID:             releaseGateID,
			RequiredPhase:      nex.AccordPhaseDecided,
			OptionID:           "staged-rollout",
			ExpectedCommitment: stagedBinding.Commitment(),
		}},
	)
	holdReleaseTask := ledger.TaskSpec(
		"hold-release",
		abortReleaseAction,
		"Rollout halted and remediation tickets linked",
		[]string{"receipt"}, nil,
		packetDep,
		[]nex.TaskGateDependency{{
			GateID:             releaseGateID,
			RequiredPhase:      nex.AccordPhaseDecided,
			OptionID:           "abort-release",
			ExpectedCommitment: abortBinding.Commitment(),
		}},
	)

	if _, err := ledger.AppendRevision(
		"rev-wave-3-gate",
		[]nex.TaskSpec{deployDirectTask, deployStagedTask, holdReleaseTask},
		[]nex.AccordGate{releaseGate},
	); err != nil {
		return runArtifacts{}, err
	}

	// Before gate resolution, ReadyTasksWithGates must block all Wave-4 branches.
	preGateSpecs, err := ledger.ReadyTasksWithGates(completed, gates)
	if err != nil {
		return runArtifacts{}, err
	}
	wave4ReadyBeforeGate := taskNonces(preGateSpecs)

	preGateWorker, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	if _, err := ledger.ClaimTask(deployStagedTask, preGateWorker, witness, 0, wave4Height); !errors.Is(err, nex.ErrTaskDependency) {
		return runArtifacts{}, fmt.Errorf("pre-gate claim got %v, want ErrTaskDependency", err)
	}

	// Attest all three wire-portable TaskHandoffs into the Accord.
	attestations := []struct {
		slot string
		wire []byte
	}{
		{"packet", packetDone.HandoffJSON},
		{"compat", w1r.compat.HandoffJSON},
		{"probe", w1r.probe.HandoffJSON},
	}
	for i, att := range attestations {
		if _, err := ledger.AttestHandoff(
			accordID, accordScope, "coordinator",
			"attest-"+att.slot, att.slot,
			uint64(i+1), att.wire,
		); err != nil {
			return runArtifacts{}, fmt.Errorf("attest %s: %w", att.slot, err)
		}
	}

	// Run parallel reviewer agents: each independently verifies the offline
	// handoffs before signing and submitting votes / bounded veto.
	var (
		revWG  sync.WaitGroup
		revMu  sync.Mutex
		revErr error
	)
	recordRevErr := func(err error) {
		if err == nil {
			return
		}
		revMu.Lock()
		if revErr == nil {
			revErr = err
		}
		revMu.Unlock()
	}

	// Reviewer 1 (architecture): prefers direct-release, records explicit dissent on staged-rollout.
	revWG.Add(1)
	go func() {
		defer revWG.Done()
		if _, err := packetDone.VerifyOffline("review-packet"); err != nil {
			recordRevErr(err)
			return
		}
		if _, err := ledger.CastVote(
			accordID, accordScope, archReviewer, "arch-reviewer",
			"vote-arch-direct", "direct-release", nex.BallotApprove,
			"Schema v2 and build checksum passed", accordReviewVoteHeight,
		); err != nil {
			recordRevErr(err)
			return
		}
		if _, err := ledger.CastVote(
			accordID, accordScope, archReviewer, "arch-reviewer",
			"vote-arch-staged-dissent", "staged-rollout", nex.BallotDissent,
			archDissentOnStaged, accordReviewVoteHeight,
		); err != nil {
			recordRevErr(err)
		}
	}()

	// Reviewer 2 (security): dissents + casts evidence-cited blocking veto on
	// direct-release, and approves staged-rollout.
	revWG.Add(1)
	go func() {
		defer revWG.Done()
		if _, err := w1r.compat.VerifyOffline("review-compat"); err != nil {
			recordRevErr(err)
			return
		}
		if _, err := w1r.probe.VerifyOffline("review-probe"); err != nil {
			recordRevErr(err)
			return
		}
		if _, err := ledger.CastVote(
			accordID, accordScope, secReviewer, "sec-reviewer",
			"vote-sec-direct-dissent", "direct-release", nex.BallotDissent,
			"Breaking compatibility check and incomplete probe prohibit direct 100% rollout",
			accordReviewVoteHeight,
		); err != nil {
			recordRevErr(err)
			return
		}
		if _, err := ledger.CastVeto(
			accordID, accordScope, secReviewer, "sec-reviewer",
			"veto-sec-direct", "direct-release",
			"Blocking direct release on verified compat rejection and incomplete staging probe",
			[]string{"compat", "probe"}, accordReviewVoteHeight,
		); err != nil {
			recordRevErr(err)
			return
		}
		if _, err := ledger.CastVote(
			accordID, accordScope, secReviewer, "sec-reviewer",
			"vote-sec-staged", "staged-rollout", nex.BallotApprove,
			"Staged 10% rollout with compatibility shim bounds blast radius",
			accordReviewVoteHeight,
		); err != nil {
			recordRevErr(err)
		}
	}()

	// Reviewer 3 (operations): approves staged-rollout after verifying packet & probe offline.
	revWG.Add(1)
	go func() {
		defer revWG.Done()
		if _, err := packetDone.VerifyOffline("ops-packet"); err != nil {
			recordRevErr(err)
			return
		}
		if _, err := ledger.CastVote(
			accordID, accordScope, opsReviewer, "ops-reviewer",
			"vote-ops-staged", "staged-rollout", nex.BallotApprove,
			"Operations can monitor 10% staged rollout while probe witness recovers",
			accordReviewVoteHeight,
		); err != nil {
			recordRevErr(err)
		}
	}()

	revWG.Wait()
	if revErr != nil {
		return runArtifacts{}, fmt.Errorf("parallel reviewer accord voting: %w", revErr)
	}

	accordHead, accordWireJSON, err := ledger.ResolveAccord(
		accordID, accordScope, "coordinator", "resolve-release-gate",
		"Voting window reached; evaluate evidence guards, vetoes, and weighted tally",
		accordVoteByHeight,
	)
	if err != nil {
		return runArtifacts{}, err
	}

	verifiedAccord, gateRes, err := ledger.RecordAccordGate(releaseGateID, accordWireJSON, accordID, accordHead)
	if err != nil {
		return runArtifacts{}, err
	}
	gates[releaseGateID] = gateRes

	// Wave 4: Gate-driven consensus branching via ReadyTasksWithGates.
	postGateSpecs, err := ledger.ReadyTasksWithGates(completed, gates)
	if err != nil {
		return runArtifacts{}, err
	}
	wave4ReadyAfterGate := taskNonces(postGateSpecs)
	if !slices.Equal(wave4ReadyAfterGate, []string{"deploy-staged"}) {
		return runArtifacts{}, fmt.Errorf("ReadyTasksWithGates = %v, want [deploy-staged]", wave4ReadyAfterGate)
	}

	// Confirm CoordinationStore.ReadyTasks includes the winning branch and
	// excludes both non-winning gated branches and the mismatched control task.
	storeReadySpecs, err := ledger.StoreReadyTasks(wave4Height)
	if err != nil {
		return runArtifacts{}, err
	}
	storeReadyNonces := taskNonces(storeReadySpecs)
	storeReadyIncludesWinner := slices.Contains(storeReadyNonces, "deploy-staged")
	storeReadyExcludesLosers := !slices.Contains(storeReadyNonces, "deploy-direct") &&
		!slices.Contains(storeReadyNonces, "hold-release") &&
		!slices.Contains(storeReadyNonces, "fast-ship-blocked")

	// Confirm direct claims against non-winning branches fail closed.
	loserRefused := map[string]bool{}
	for _, loser := range []nex.TaskSpec{deployDirectTask, holdReleaseTask} {
		w, err := NewActor()
		if err != nil {
			return runArtifacts{}, err
		}
		_, err = ledger.ClaimTask(loser, w, witness, 0, wave4Height)
		if !errors.Is(err, nex.ErrTaskDependency) {
			return runArtifacts{}, fmt.Errorf("non-winning branch %q claim got %v, want ErrTaskDependency", loser.Nonce, err)
		}
		loserRefused[loser.Nonce] = true
	}

	// Verify Wave-2 release-packet handoff offline before feeding it into Wave 4.
	packetInput, err := packetDone.VerifyOffline("release-packet")
	if err != nil {
		return runArtifacts{}, err
	}
	offlineVerified++

	// Execute the exclusively unlocked winning branch: deploy-staged.
	winningTask := postGateSpecs[0]
	stagedWorker, err := NewActor()
	if err != nil {
		return runArtifacts{}, err
	}
	stagedAttempt, err := ledger.ClaimTask(winningTask, stagedWorker, witness, 0, wave4Height)
	if err != nil {
		return runArtifacts{}, err
	}
	stagedReceiptArt := Artifact{
		Name:      "receipt",
		Content:   []byte(`{"branch":"deploy-staged","percent":10,"compat_shim":"enabled","packet_digest":"` + packetInput.Ref.Digest + `"}`),
		MediaType: "application/json",
	}
	stagedHead, err := ledger.ExecuteAccepted(
		stagedAttempt,
		wave4Height+1,
		[]nex.NamedArtifact{packetInput},
		stagedReceiptArt,
		func(raw []byte) error {
			if !strings.Contains(string(raw), `"compat_shim":"enabled"`) {
				return errors.New("staged rollout receipt missing active compatibility shim")
			}
			return nil
		},
	)
	if err != nil {
		return runArtifacts{}, err
	}
	stagedDone, err := ledger.FinalizeAndExport(winningTask.Nonce, stagedAttempt, stagedHead, wave4Height+1, stagedReceiptArt)
	if err != nil {
		return runArtifacts{}, err
	}
	if _, err := stagedDone.VerifyOffline("final-receipt"); err != nil {
		return runArtifacts{}, err
	}
	offlineVerified++

	// Reopen all four encrypted Vault stores with the same key and confirm
	// durable GoalPlan, GateResolution, and branch discovery states.
	reopened, err := ReopenRunLedger(dir, key, coordinator, ledger.GoalID())
	if err != nil {
		return runArtifacts{}, err
	}
	if err := reopened.VerifyPlan(); err != nil {
		return runArtifacts{}, err
	}
	persistedGate, err := reopened.tasks.GateStatus(reopened.GoalID(), releaseGateID)
	if err != nil {
		return runArtifacts{}, err
	}
	reopenVerified := persistedGate == gateRes

	discovered, err := reopened.DiscoverGoal(wave4Height + 2)
	if err != nil {
		return runArtifacts{}, err
	}
	branchOrder := []string{"deploy-direct", "deploy-staged", "hold-release"}
	discByNonce := make(map[string]nex.TaskDiscovery, len(discovered))
	for _, d := range discovered {
		discByNonce[d.Task.Nonce] = d
	}
	branches := make([]branchSummary, 0, len(branchOrder))
	for _, name := range branchOrder {
		d, ok := discByNonce[name]
		if !ok {
			return runArtifacts{}, fmt.Errorf("missing discovery entry for branch %q", name)
		}
		branches = append(branches, branchSummary{
			Task:                 name,
			Status:               d.Status,
			DependenciesReady:    d.DependenciesReady,
			GatesReady:           d.GatesReady,
			GatesMismatch:        d.GatesMismatch,
			ClaimRefusedMismatch: loserRefused[name],
		})
	}

	optSummaries := make([]optionSummary, 0, len(verifiedAccord.Outcome.Tallies))
	for _, t := range verifiedAccord.Outcome.Tallies {
		var failed []string
		for _, fp := range t.FailedPredicates {
			failed = append(failed, fmt.Sprintf("%s:%s:%s", fp.EvidenceID, fp.Op, fp.Reason))
		}
		optSummaries = append(optSummaries, optionSummary{
			OptionID:                t.OptionID,
			GuardPassed:             t.GuardPassed,
			SatisfiedEvidence:       slices.Clone(t.SatisfiedEvidenceIDs),
			FailedPredicates:        failed,
			ApproveCount:            t.ApproveCount,
			ApproveWeight:           t.ApproveWeight,
			DissentCount:            t.DissentCount,
			DissentWeight:           t.DissentWeight,
			VetoEffective:           t.VetoEffective,
			Eligible:                t.Eligible,
			DisqualificationReasons: slices.Clone(t.DisqualificationReasons),
		})
	}
	dissentHash := ""
	if len(verifiedAccord.Outcome.WinningOptionDissents) > 0 {
		dissentHash = verifiedAccord.Outcome.WinningOptionDissents[0].RationaleHash
	}

	rep := report{
		Example:    "dag-orchestrator",
		Wave1Ready: wave1Ready,
		Wave1Outcomes: map[string]nex.TaskOutcome{
			"design":       w1r.design.Result.Outcome,
			"build":        w1r.buildGen2.Result.Outcome,
			"compat":       w1r.compat.Result.Outcome,
			"canary-probe": w1r.probe.Result.Outcome,
		},
		BuildGen1Outcome:           w1r.buildGen1.Result.Outcome,
		BuildGen1AcceptBlocked:     w1r.buildBlocked && w1r.compatBlocked,
		BuildGen2Generation:        w1r.buildGen2.Result.Lease.Generation,
		StaleLeaseFinalizeRejected: true,
		Wave2Ready:                 wave2Ready,
		BlockedControlClaimRefused: true,
		Wave2Outcome:               packetDone.Result.Outcome,
		OfflineHandoffsVerified:    offlineVerified,
		Wave4ReadyBeforeGate:       wave4ReadyBeforeGate,
		PreGateBranchClaimRefused:  true,
		AccordPhase:                verifiedAccord.Phase,
		AccordWinningOption:        verifiedAccord.Outcome.WinningOptionID,
		AccordParticipatingCount:   verifiedAccord.Outcome.ParticipatingCount,
		AccordParticipatingWeight:  verifiedAccord.Outcome.ParticipatingWeight,
		AccordOptions:              optSummaries,
		AccordDissentsPreserved:    len(verifiedAccord.Outcome.WinningOptionDissents),
		AccordDissentRationaleHash: dissentHash,
		Wave4ReadyAfterGate:        wave4ReadyAfterGate,
		StoreReadyIncludesWinner:   storeReadyIncludesWinner,
		StoreReadyExcludesLosers:   storeReadyExcludesLosers,
		Wave4Branches:              branches,
		FinalExecutedBranch:        stagedDone.Name,
		FinalBranchOutcome:         stagedDone.Result.Outcome,
		ReopenPlanAndGateVerified:  reopenVerified,
	}

	return runArtifacts{
		report:         rep,
		sampleTask:     w1r.compat,
		accordID:       accordID,
		accordHead:     accordHead,
		accordWireJSON: accordWireJSON,
	}, nil
}
