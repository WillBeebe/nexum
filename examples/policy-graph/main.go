// Run an end-to-end native V3 conditional policy-graph demonstration combining:
//  1. Shared encrypted SQL checkpoint stores (Postgres dialect) across two stateless pods
//  2. Upstream native ProtocolSpecV3 task execution and portable TaskHandoffV3 proofs
//  3. Two-phase sealed Paillier Accord (BallotPrivacyTwoPhaseSealed) with NXOR01 CDS94
//     {0,1} proofs, GMR homomorphic tally proofs, and AccordGate conditional DAG
//  4. Durable adapter.Outbox + adapter.AccordAuthority (KindAccord) with lost-response retry
//  5. Stateless Pod B failover (zero directory copy), offline V3AccordExportBundle
//     verification, AccordGate recording, DiscoverGoal branch unlocking, and
//     exclusive downstream V3 task Claim + execution.
//
// Simulated agents use separate Ed25519 keys and an in-process stdlib database/sql/driver
// simulating a shared PostgreSQL instance. Temporary keys and outbox directories are
// discarded on exit.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	memPGDriverName = "policy_graph_mem_pg"
	accordScope     = "release/policy-graph"
	gateID          = "release-gate"
	outboxTenant    = "release-ops"

	nsGoals        = "policy-graph-goals"
	nsProtocols    = "policy-graph-protocols"
	nsCoordination = "policy-graph-coordination"
	nsAccords      = "policy-graph-accords"
)

// ---------------------------------------------------------------------------
// Stateless pod bundle opening all four encrypted SQL checkpoint stores.
// ---------------------------------------------------------------------------

type podStores struct {
	db       *sql.DB
	goals    *nex.GoalStore
	attempts *nex.ProtocolV3Store
	tasks    *nex.CoordinationStore
	accords  *nex.AccordV3Store
}

func openPodStores(ctx context.Context, dsn string, key []byte) (*podStores, error) {
	db, err := sql.Open(memPGDriverName, dsn)
	if err != nil {
		return nil, err
	}
	goals, err := nex.OpenSQLGoalStore(ctx, db, nex.SQLDialectPostgres, nsGoals, key)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	attempts, err := nex.OpenSQLProtocolV3Store(ctx, db, nex.SQLDialectPostgres, nsProtocols, key)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	tasks, err := nex.OpenSQLCoordinationStore(ctx, db, nex.SQLDialectPostgres, nsCoordination, key, goals, attempts)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	accords, err := nex.OpenSQLAccordV3Store(ctx, db, nex.SQLDialectPostgres, nsAccords, key)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &podStores{
		db:       db,
		goals:    goals,
		attempts: attempts,
		tasks:    tasks,
		accords:  accords,
	}, nil
}

func (p *podStores) close() error {
	if p == nil || p.db == nil {
		return nil
	}
	return p.db.Close()
}

// ---------------------------------------------------------------------------
// Domain helpers: actors, artifacts, upstream & downstream native V3 tasks.
// ---------------------------------------------------------------------------

type actor struct {
	identity nex.Identity
	public   nex.Public
}

func newActor() (actor, error) {
	id, err := nex.NewIdentity()
	if err != nil {
		return actor{}, err
	}
	pub, err := id.Public()
	return actor{identity: id, public: pub}, err
}

type artifact struct {
	name, content, mediaType string
}

func (a artifact) named() nex.NamedArtifact {
	digest := sha256.Sum256([]byte(a.content))
	return nex.NamedArtifact{
		Name: a.name,
		Ref: nex.ArtifactRef{
			Digest:    hex.EncodeToString(digest[:]),
			Size:      uint64(len(a.content)),
			MediaType: a.mediaType,
		},
	}
}

type taskAttempt struct {
	lease        nex.TaskLease
	spec         nex.ProtocolSpecV3
	specDigest   string
	worker       actor
	returnHeight uint64
}

func buildAttemptClaim(goalID string, task nex.TaskSpec, owner, worker, witness actor, height uint64) (nex.ProtocolSpecV3, string, nex.ClaimRequest, []byte, error) {
	protocolID := task.Nonce + "-gen-1"
	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protocolID,
		Nonce:        protocolID,
		Purpose:      task.Purpose,
		Participants: []nex.Public{owner.public, worker.public, witness.public},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Name:             task.Scope,
			Kind:             nex.StageKindWork,
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{worker.public.ID()},
			AllowedWitnesses: []string{witness.public.ID()},
			Quorum: &nex.WitnessQuorum{
				RequiredM:        1,
				TotalN:           1,
				RequiredFamilies: 1,
			},
		}},
		ReviewPolicy: nex.GradedReviewPolicy{
			BlockOnCritical: true,
			MaxAllowedMajor: 1,
			MinAverageScore: 0.50,
		},
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return nex.ProtocolSpecV3{}, "", nex.ClaimRequest{}, nil, err
	}
	req := nex.ClaimRequest{
		GoalID:             goalID,
		TaskID:             task.ID(),
		WorkerID:           worker.public.ID(),
		RequestID:          protocolID,
		ProtocolID:         protocolID,
		ExpectedGeneration: 0,
		LeaseUntilHeight:   height + 14,
	}
	sig := nex.Sign(owner.identity, nex.ClaimSignatureDomain, req)
	return spec, specDigest, req, sig, nil
}

func runTaskProtocol(
	attempts *nex.ProtocolV3Store,
	goalID string,
	owner, witness actor,
	a taskAttempt,
	height uint64,
	inputs []nex.NamedArtifact,
	out artifact,
	review func(string) error,
) (activePhase string, finalHead string, err error) {
	named := out.named()
	stageReport, err := nex.SignStageReport(a.worker.identity, nex.StageReport{
		ProtocolID:  a.spec.ProtocolID,
		SpecDigest:  a.specDigest,
		StageID:     "execute",
		WorkerID:    a.worker.public.ID(),
		ModelFamily: "gemini",
		Digest:      named.Ref.Digest,
		Summary:     "produce " + out.name,
		SubmittedAt: int64(height),
	})
	if err != nil {
		return "", "", err
	}
	if review == nil {
		// Required witness unavailable at returnHeight: close honestly as incomplete
		// while preserving the worker's partial observation artifact.
		transcript := nex.ProtocolV3Transcript{
			ProtocolID: a.spec.ProtocolID,
			Stages: []nex.StageExecution{{
				StageID: "execute",
				Status:  nex.QuorumPending,
				Report:  &stageReport,
			}},
		}
		activeIdx, err := attempts.RecordTranscript(a.lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{})
		if err != nil {
			return "", "", err
		}
		activePhase = activeIdx.ProtocolPhase
		trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.spec, transcript)
		if err != nil {
			return activePhase, "", err
		}
		terminal, err := nex.SignTaskTerminalBindingV3(owner.identity, nex.TaskTerminalBindingV3{
			GoalID:               goalID,
			TaskID:               a.lease.TaskID,
			AuthorityID:          owner.public.ID(),
			WorkerID:             a.worker.public.ID(),
			ProtocolID:           a.spec.ProtocolID,
			SpecDigest:           a.specDigest,
			TranscriptDigest:     trDigest,
			Generation:           a.lease.Generation,
			FinalizedAtHeight:    a.returnHeight,
			SelectedStageID:      "execute",
			SelectedReportDigest: stageReport.Digest,
			WorkOutcome:          nex.WorkAttempted,
			ResolutionOutcome:    "incomplete",
			Outcome:              nex.TaskIncomplete,
			ProtocolPhase:        "incomplete",
			IncompleteArtifacts:  []nex.NamedArtifact{named},
			Artifacts:            []nex.TaskArtifact{{Slot: named.Name, Digest: named.Ref.Digest}},
			ReasonHash:           nex.Hash("required safety witness did not respond before deadline"),
		})
		if err != nil {
			return activePhase, "", err
		}
		idx, err := attempts.Finalize(a.lease.ProtocolID, owner.public, terminal, nil, nex.TrustedSoDContextV3{})
		if err != nil {
			return activePhase, "", err
		}
		return activePhase, idx.TerminalHead, nil
	}

	if err := named.Ref.Verify(strings.NewReader(out.content)); err != nil {
		return "", "", err
	}
	if err := review(out.content); err != nil {
		return "", "", err
	}
	challenge, err := nex.ComputeReviewChallengeDigestFromDigest(a.specDigest, "execute", stageReport.Digest)
	if err != nil {
		return "", "", err
	}
	gradedReview, err := nex.SignGradedReview(witness.identity, nex.GradedReview{
		ProtocolID:      a.spec.ProtocolID,
		StageID:         "execute",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      witness.public.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "independent fixture check passed",
		ChallengeDigest: challenge,
	})
	if err != nil {
		return "", "", err
	}
	transcript := nex.ProtocolV3Transcript{
		ProtocolID: a.spec.ProtocolID,
		Stages: []nex.StageExecution{{
			StageID: "execute",
			Status:  nex.QuorumAccepted,
			Report:  &stageReport,
			Reviews: []nex.GradedReview{gradedReview},
		}},
	}
	activeIdx, err := attempts.RecordTranscript(a.lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return "", "", err
	}
	activePhase = activeIdx.ProtocolPhase
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.spec, transcript)
	if err != nil {
		return activePhase, "", err
	}
	terminal, err := nex.SignTaskTerminalBindingV3(owner.identity, nex.TaskTerminalBindingV3{
		GoalID:               goalID,
		TaskID:               a.lease.TaskID,
		AuthorityID:          owner.public.ID(),
		WorkerID:             a.worker.public.ID(),
		ProtocolID:           a.spec.ProtocolID,
		SpecDigest:           a.specDigest,
		TranscriptDigest:     trDigest,
		Generation:           a.lease.Generation,
		FinalizedAtHeight:    height,
		SelectedStageID:      "execute",
		SelectedReportDigest: stageReport.Digest,
		WorkOutcome:          nex.WorkCompleted,
		ResolutionOutcome:    "accept",
		Outcome:              nex.TaskAccepted,
		ProtocolPhase:        "complete",
		Disposition:          nex.DispositionContinue,
		Manifest: &nex.EvidenceManifest{
			MethodHash: nex.Hash("local fixture"),
			Inputs:     inputs,
			Outputs:    []nex.NamedArtifact{named},
		},
		Artifacts:  []nex.TaskArtifact{{Slot: named.Name, Digest: named.Ref.Digest}},
		ReasonHash: nex.Hash("witness confirmed output"),
	})
	if err != nil {
		return activePhase, "", err
	}
	idx, err := attempts.Finalize(a.lease.ProtocolID, owner.public, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return activePhase, "", err
	}
	return activePhase, idx.TerminalHead, nil
}

// ---------------------------------------------------------------------------
// Deterministic structured report & execution driver.
// ---------------------------------------------------------------------------

type optionSummary struct {
	OptionID                string   `json:"option_id"`
	GuardPassed             bool     `json:"guard_passed"`
	ApproveCount            uint64   `json:"approve_count"`
	ApproveWeight           uint64   `json:"approve_weight"`
	DissentCount            uint64   `json:"dissent_count"`
	DissentWeight           uint64   `json:"dissent_weight"`
	VetoEffective           bool     `json:"veto_effective"`
	Eligible                bool     `json:"eligible"`
	DisqualificationReasons []string `json:"disqualification_reasons,omitempty"`
}

type gateTaskSummary struct {
	TaskName             string `json:"task_name"`
	StatusBeforeGate     string `json:"status_before_gate"`
	GatesReadyBefore     bool   `json:"gates_ready_before"`
	GatesReadyAfter      bool   `json:"gates_ready_after"`
	GatesMismatchAfter   bool   `json:"gates_mismatch_after"`
	DependenciesReady    bool   `json:"dependencies_ready"`
	DependenciesMismatch bool   `json:"dependencies_mismatch"`
}

type report struct {
	Example                     string                     `json:"example"`
	SQLDialect                  nex.SQLDialect             `json:"sql_dialect"`
	SQLNamespaces               map[string]int             `json:"sql_namespaces"`
	ZeroDirectoryCopyFailover   bool                       `json:"zero_directory_copy_failover"`
	UpstreamOutcomes            map[string]nex.TaskOutcome `json:"upstream_outcomes"`
	BallotPrivacy               nex.BallotPrivacy          `json:"ballot_privacy"`
	BallotMode                  nex.BallotMode             `json:"ballot_mode"`
	SealedBallotsRecorded       int                        `json:"sealed_ballots_recorded"`
	PlaintextVotesExposed       int                        `json:"plaintext_votes_exposed"`
	OpaqueCiphertextsVerified   int                        `json:"opaque_ciphertexts_verified"`
	OutboxLostResponseRecovered bool                       `json:"outbox_lost_response_recovered"`
	OutboxRecoveryAttempts      int                        `json:"outbox_recovery_attempts"`
	OutboxUnresolvedCount       int                        `json:"outbox_unresolved_count"`
	AccordPhase                 nex.AccordPhase            `json:"accord_phase"`
	WinningOption               string                     `json:"winning_option"`
	ParticipatingCount          uint64                     `json:"participating_count"`
	ParticipatingWeight         uint64                     `json:"participating_weight"`
	Options                     []optionSummary            `json:"options"`
	OfflineBundleVerified       bool                       `json:"offline_bundle_verified"`
	OfflineGoalPlanVerified     bool                       `json:"offline_goal_plan_verified"`
	GateRecordedPhase           nex.AccordPhase            `json:"gate_recorded_phase"`
	GateWinningOption           string                     `json:"gate_winning_option"`
	GateRetryIdempotent         bool                       `json:"gate_retry_idempotent"`
	DownstreamTasks             []gateTaskSummary          `json:"downstream_tasks"`
	FullRolloutClaimRefused     bool                       `json:"full_rollout_claim_refused"`
	HoldRemediationClaimRefused bool                       `json:"hold_remediation_claim_refused"`
	CanaryTaskClaimed           bool                       `json:"canary_task_claimed"`
	CanaryCommittedPhase        string                     `json:"canary_committed_phase"`
	CanaryFinalOutcome          nex.TaskOutcome            `json:"canary_final_outcome"`
}

type runArtifacts struct {
	report     report
	bundleJSON []byte
	accordID   string
	finalHead  string
	planJSON   []byte
	goalID     string
	planHead   string
}

func main() {
	dir, err := os.MkdirTemp("", "nex-policy-graph-")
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

func execute(dir string) (runArtifacts, error) {
	tallyKey, err := nex.NewSealedTallyKey(3072)
	if err != nil {
		return runArtifacts{}, err
	}
	return executeWithKey(dir, tallyKey)
}

func executeWithKey(dir string, tallyKey *nex.SealedTallyKey) (runArtifacts, error) {
	ctx := context.Background()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return runArtifacts{}, err
	}

	// Distinct Ed25519 identities for planning, witness review, sealed deliberation,
	// independent homomorphic tallying, and outbox response authentication.
	planner, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	witness, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	release, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	sre, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	safety, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	security, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	tallyAuthority, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	respAuthority, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}

	// Pillar 1: Shared encrypted SQL checkpoint cluster (Postgres dialect) backing Pod A & Pod B.
	cluster := newMemPGCluster()
	defer cluster.cleanup()

	podA, err := openPodStores(ctx, cluster.dsn, key)
	if err != nil {
		return runArtifacts{}, err
	}
	defer podA.close()

	// Pillar 2: Pod A creates the GoalSpec and runs three upstream native V3 tasks,
	// exporting portable TaskHandoffV3 proofs (patch=accepted, window=accepted, safety=incomplete).
	goalID, err := podA.goals.Create(nex.GoalSpec{
		Nonce:                "release-policy-graph-v3",
		Purpose:              "Gate mutually exclusive rollout branches on sealed deliberation over verified handoffs",
		ConstraintsHash:      nex.Hash("Shared encrypted SQL checkpoints; no live deployment side effects"),
		CompletionPolicyHash: nex.Hash("Unlock exactly one downstream branch from a verified sealed AccordGate"),
		Planners:             []nex.Public{planner.public},
	})
	if err != nil {
		return runArtifacts{}, err
	}

	makeUpstreamTask := func(name, purpose, acceptance, output string) nex.TaskSpec {
		return nex.TaskSpec{
			GoalID:            goalID,
			Nonce:             name,
			Purpose:           purpose,
			Scope:             "release/" + name,
			Authority:         planner.public,
			SpecificationHash: nex.Hash(purpose),
			AcceptanceHash:    nex.Hash(acceptance),
			FailurePolicyHash: nex.Hash("Preserve partial observation when required witness is absent"),
			Outputs:           []string{output},
		}
	}

	patchTask := makeUpstreamTask("patch", "Prepare retry configuration", "Retry limit is between 1 and 3", "config")
	windowTask := makeUpstreamTask("window", "Confirm release maintenance window", "Schedules agree on Monday 16:00 UTC", "window")
	safetyTask := makeUpstreamTask("safety", "Verify staging rollback snapshot", "Independent witness confirms rollback readiness", "observation")

	rev1 := nex.PlanRevision{
		GoalID:    goalID,
		Head:      goalID,
		Planner:   planner.public.ID(),
		RequestID: "plan-upstream-1",
		Tasks:     []nex.TaskSpec{patchTask, windowTask, safetyTask},
	}
	planHead1, err := podA.goals.Apply(rev1, nex.Sign(planner.identity, nex.PlanSignatureDomain, rev1))
	if err != nil {
		return runArtifacts{}, err
	}

	const upstreamHeight = 1
	claimOn := func(stores *podStores, task nex.TaskSpec, worker, wit actor, h uint64) (taskAttempt, error) {
		spec, specDigest, req, sig, err := buildAttemptClaim(goalID, task, planner, worker, wit, h)
		if err != nil {
			return taskAttempt{}, err
		}
		lease, err := stores.tasks.Claim(req, sig, spec, h)
		if err != nil {
			return taskAttempt{}, err
		}
		return taskAttempt{
			lease:        lease,
			spec:         spec,
			specDigest:   specDigest,
			worker:       worker,
			returnHeight: h + 12,
		}, nil
	}

	patchWorker, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	windowWorker, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}
	safetyWorker, err := newActor()
	if err != nil {
		return runArtifacts{}, err
	}

	patchAttempt, err := claimOn(podA, patchTask, patchWorker, witness, upstreamHeight)
	if err != nil {
		return runArtifacts{}, err
	}
	windowAttempt, err := claimOn(podA, windowTask, windowWorker, witness, upstreamHeight)
	if err != nil {
		return runArtifacts{}, err
	}
	safetyAttempt, err := claimOn(podA, safetyTask, safetyWorker, witness, upstreamHeight)
	if err != nil {
		return runArtifacts{}, err
	}

	configArt := artifact{"config", `{"max_attempts":3}`, "application/json"}
	windowArt := artifact{"window", "Monday 16:00 UTC", "text/plain"}
	safetyArt := artifact{"observation", "No rollback snapshot is referenced in staging", "text/plain"}

	checkConfig := func(body string) error {
		var cfg struct {
			MaxAttempts int `json:"max_attempts"`
		}
		if err := json.Unmarshal([]byte(body), &cfg); err != nil {
			return err
		}
		if cfg.MaxAttempts < 1 || cfg.MaxAttempts > 3 {
			return errors.New("retry limit outside reviewed range")
		}
		return nil
	}
	checkWindow := func(body string) error {
		if body != "Monday 16:00 UTC" {
			return errors.New("window outside shared schedule")
		}
		return nil
	}

	type upstreamJob struct {
		name    string
		task    nex.TaskSpec
		attempt taskAttempt
		out     artifact
		review  func(string) error
	}
	jobs := []upstreamJob{
		{"patch", patchTask, patchAttempt, configArt, checkConfig},
		{"window", windowTask, windowAttempt, windowArt, checkWindow},
		{"safety", safetyTask, safetyAttempt, safetyArt, nil},
	}

	type jobResult struct {
		index int
		head  string
		err   error
	}
	doneCh := make(chan jobResult, len(jobs))
	for i, job := range jobs {
		go func() {
			_, head, err := runTaskProtocol(podA.attempts, goalID, planner, witness, job.attempt, upstreamHeight+1, nil, job.out, job.review)
			doneCh <- jobResult{index: i, head: head, err: err}
		}()
	}

	type verifiedUpstream struct {
		name        string
		task        nex.TaskSpec
		result      nex.TaskResult
		out         artifact
		handoffJSON []byte
	}
	var upstreamDone [3]verifiedUpstream
	for range jobs {
		jr := <-doneCh
		job := jobs[jr.index]
		if jr.err != nil {
			return runArtifacts{}, fmt.Errorf("upstream task %q: %w", job.name, jr.err)
		}
		res, err := podA.tasks.Finalize(job.attempt.lease, jr.head, safetyAttempt.returnHeight)
		if err != nil {
			return runArtifacts{}, fmt.Errorf("finalize %q: %w", job.name, err)
		}
		claimV3, err := nex.SignTaskClaimV3(planner.identity, nex.TaskClaimV3{
			GoalID:             goalID,
			TaskID:             job.attempt.lease.TaskID,
			AuthorityID:        planner.public.ID(),
			WorkerID:           job.attempt.worker.public.ID(),
			RequestID:          job.attempt.lease.RequestID,
			ProtocolID:         job.attempt.lease.ProtocolID,
			SpecDigest:         job.attempt.specDigest,
			ExpectedGeneration: job.attempt.lease.Generation - 1,
			Generation:         job.attempt.lease.Generation,
			LeaseUntilHeight:   job.attempt.lease.LeaseUntilHeight,
		})
		if err != nil {
			return runArtifacts{}, fmt.Errorf("sign claim %q: %w", job.name, err)
		}
		handoff, err := podA.tasks.ExportHandoffV3(claimV3, res.Head, nex.TrustedSoDContextV3{})
		if err != nil {
			return runArtifacts{}, fmt.Errorf("export handoff %q: %w", job.name, err)
		}
		wire, err := json.Marshal(handoff)
		if err != nil {
			return runArtifacts{}, err
		}
		upstreamDone[jr.index] = verifiedUpstream{
			name:        job.name,
			task:        job.task,
			result:      res,
			out:         job.out,
			handoffJSON: wire,
		}
	}
	patchVerified, windowVerified, safetyVerified := upstreamDone[0], upstreamDone[1], upstreamDone[2]

	// Pillar 3: Pod A drives a native V3 Two-Phase Sealed Paillier Accord
	// (BallotPrivacyTwoPhaseSealed + BallotSingleChoice + mandatory safety role +
	// 3 competing options) and registers a conditional DAG PlanRevision with an
	// AccordGate gating 3 mutually exclusive downstream tasks.

	fullBinding := nex.OptionBinding{
		Kind:           nex.BindingDisposition,
		Disposition:    "continue",
		ActionHash:     nex.Hash("Execute full production rollout across all regions"),
		ParametersHash: nex.Hash(`{"mode":"full","percent":100}`),
	}
	canaryBinding := nex.OptionBinding{
		Kind:           nex.BindingDisposition,
		Disposition:    "continue",
		ActionHash:     nex.Hash("Execute bounded 5% canary rollout with heightened rollback monitoring"),
		ParametersHash: nex.Hash(`{"mode":"canary","percent":5}`),
	}
	holdBinding := nex.OptionBinding{
		Kind:           nex.BindingDisposition,
		Disposition:    "hold",
		ActionHash:     nex.Hash("Hold Monday 16:00 UTC release and remediate staging rollback snapshot"),
		ParametersHash: nex.Hash(`{"mode":"hold","reason":"missing_rollback_snapshot"}`),
	}

	accordID := nex.Hash("release-policy-gate-v3")
	accordSpec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            accordID,
		Nonce:               "release-policy-gate-v3",
		Purpose:             "Two-phase sealed single-choice release governance Accord gating conditional DAG branches",
		Scope:               accordScope,
		PolicyHash:          nex.Hash("Full rollout requires accepted safety handoff; canary requires mandatory safety sealed approval"),
		Participants:        []nex.Public{planner.public, release.public, sre.public, safety.public, security.public, tallyAuthority.public},
		AuthorizedProposers: []string{planner.public.ID()},
		AuthorizedAttesters: []string{planner.public.ID()},
		FreezeAuthority:     planner.public.ID(),
		TallyAuthority:      tallyAuthority.public.ID(),
		PaillierPublicKey:   tallyKey.PublicKey(),
		Voters: []nex.TwoPhaseVoter{
			{Actor: release.public.ID(), Weight: 2, DomainRoles: []string{"release"}},
			{Actor: sre.public.ID(), Weight: 2, DomainRoles: []string{"sre"}},
			{Actor: safety.public.ID(), Weight: 3, DomainRoles: []string{"safety"}},
			{Actor: security.public.ID(), Weight: 2, DomainRoles: []string{"security"}},
		},
		Evidence: []nex.EvidenceSlot{
			{
				ID: "patch", Kind: nex.EvidenceTaskHandoffV3,
				GoalID: goalID, TaskID: patchVerified.task.ID(),
				ExpectedAuthority:  planner.public.ID(),
				ExpectedResultHash: nex.Hash(patchVerified.result),
				MinGeneration:      1,
			},
			{
				ID: "window", Kind: nex.EvidenceTaskHandoffV3,
				GoalID: goalID, TaskID: windowVerified.task.ID(),
				ExpectedAuthority:  planner.public.ID(),
				ExpectedResultHash: nex.Hash(windowVerified.result),
				MinGeneration:      1,
			},
			{
				ID: "safety", Kind: nex.EvidenceTaskHandoffV3,
				GoalID: goalID, TaskID: safetyVerified.task.ID(),
				ExpectedAuthority: planner.public.ID(),
				MinGeneration:     1,
				RequiredAttester:  planner.public.ID(),
			},
		},
		GenesisOptions: []nex.AccordOption{
			{
				ID: "full-rollout", Title: "Full production rollout across all regions", Priority: 1,
				Guard: nex.OptionGuard{
					AllOf: []nex.EvidencePredicate{
						{EvidenceID: "patch", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}, Slot: "config", Digest: configArt.named().Ref.Digest},
						{EvidenceID: "window", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}, Slot: "window", Digest: windowArt.named().Ref.Digest},
						{EvidenceID: "safety", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}},
						{EvidenceID: "safety", Op: nex.GuardNoWitnessDissent},
					},
				},
				Binding: fullBinding,
			},
			{
				ID: "canary-rollout", Title: "Bounded 5% canary rollout while rollback snapshot is remediated", Priority: 2,
				Guard: nex.OptionGuard{
					AllOf: []nex.EvidencePredicate{
						{EvidenceID: "patch", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}, Slot: "config", Digest: configArt.named().Ref.Digest},
						{EvidenceID: "window", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}, Slot: "window", Digest: windowArt.named().Ref.Digest},
						{EvidenceID: "safety", Op: nex.GuardArtifactSlot, Outcomes: []nex.TaskOutcome{nex.TaskAccepted, nex.TaskIncomplete}, Slot: "observation", Digest: safetyArt.named().Ref.Digest},
					},
				},
				ExtraMandatoryRoles: []nex.RoleRequirement{{Role: "safety", MinApprovals: 1, MinWeight: 3}},
				Binding:             canaryBinding,
			},
			{
				ID: "hold-and-remediate", Title: "Hold release and remediate staging rollback snapshot", Priority: 3,
				Guard: nex.OptionGuard{
					AnyOf: []nex.EvidencePredicate{
						{EvidenceID: "safety", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskIncomplete, nex.TaskRejected}},
						{EvidenceID: "safety", Op: nex.GuardHasWitnessDissent},
					},
				},
				Binding: holdBinding,
			},
		},
		MinProposals:            0,
		MaxOptions:              3,
		BallotMode:              nex.BallotSingleChoice,
		TieBreak:                nex.TieBreakLowestPriority,
		MinParticipationCount:   3,
		MinParticipationWeight:  6,
		MinApprovalCount:        2,
		MinApprovalWeight:       5,
		MinApprovalMarginWeight: 3,
	}

	sealedAcc, err := nex.NewTwoPhaseSealedAccord(accordSpec)
	if err != nil {
		return runArtifacts{}, err
	}

	// Register Revision 2 with the AccordGate and 3 mutually exclusive downstream tasks.
	patchDep := nex.TaskDependency{
		Input:      "config",
		TaskID:     patchVerified.task.ID(),
		ProtocolID: patchVerified.result.Lease.ProtocolID,
		Head:       patchVerified.result.Head,
		Slot:       "config",
		Digest:     configArt.named().Ref.Digest,
		Outcome:    nex.TaskAccepted,
	}
	windowDep := nex.TaskDependency{
		Input:      "window",
		TaskID:     windowVerified.task.ID(),
		ProtocolID: windowVerified.result.Lease.ProtocolID,
		Head:       windowVerified.result.Head,
		Slot:       "window",
		Digest:     windowArt.named().Ref.Digest,
		Outcome:    nex.TaskAccepted,
	}
	safetyDep := nex.TaskDependency{
		Input:      "observation",
		TaskID:     safetyVerified.task.ID(),
		ProtocolID: safetyVerified.result.Lease.ProtocolID,
		Head:       safetyVerified.result.Head,
		Slot:       "observation",
		Digest:     safetyArt.named().Ref.Digest,
		Outcome:    nex.TaskIncomplete,
	}

	makeGatedTask := func(name, purpose, acceptance, output, optionID, commitment string, deps []nex.TaskDependency) nex.TaskSpec {
		return nex.TaskSpec{
			GoalID:            goalID,
			Nonce:             name,
			Purpose:           purpose,
			Scope:             "release/" + name,
			Authority:         planner.public,
			SpecificationHash: nex.Hash(purpose),
			AcceptanceHash:    nex.Hash(acceptance),
			FailurePolicyHash: nex.Hash("Abort downstream branch and preserve diagnostic record"),
			Outputs:           []string{output},
			Dependencies:      deps,
			GateDependencies: []nex.TaskGateDependency{
				{
					GateID:             gateID,
					RequiredPhase:      nex.AccordPhaseDecided,
					OptionID:           optionID,
					ExpectedCommitment: commitment,
				},
			},
		}
	}

	fullRolloutTask := makeGatedTask(
		"full-rollout-task",
		"Execute full production rollout across all regions",
		"All regions healthy after full rollout",
		"full-report",
		"full-rollout",
		fullBinding.Commitment(),
		[]nex.TaskDependency{patchDep, windowDep},
	)
	canaryRolloutTask := makeGatedTask(
		"canary-rollout-task",
		"Execute bounded 5% canary rollout with heightened rollback monitoring",
		"Canary error budget remains green while staging snapshot is remediated",
		"canary-report",
		"canary-rollout",
		canaryBinding.Commitment(),
		[]nex.TaskDependency{patchDep, windowDep, safetyDep},
	)
	holdRemediationTask := makeGatedTask(
		"hold-remediation-task",
		"Hold release and remediate missing staging rollback snapshot",
		"Staging rollback snapshot verified before rescheduling release",
		"remediation-report",
		"hold-and-remediate",
		holdBinding.Commitment(),
		[]nex.TaskDependency{safetyDep},
	)

	rev2 := nex.PlanRevision{
		GoalID:    goalID,
		Head:      planHead1,
		Planner:   planner.public.ID(),
		RequestID: "plan-policy-gates-2",
		Gates: []nex.AccordGate{
			{
				ID:             gateID,
				GoalID:         goalID,
				AccordID:       accordID,
				Purpose:        "Unlock exactly one rollout branch from the sealed release governance Accord",
				AllowedOptions: []string{"full-rollout", "canary-rollout", "hold-and-remediate"},
			},
		},
		Tasks: []nex.TaskSpec{fullRolloutTask, canaryRolloutTask, holdRemediationTask},
	}
	planHead2, err := podA.goals.Apply(rev2, nex.Sign(planner.identity, nex.PlanSignatureDomain, rev2))
	if err != nil {
		return runArtifacts{}, err
	}

	// Attest all three wire-decoded TaskHandoffV3 proofs and freeze options before sealed voting.
	for i, vu := range upstreamDone {
		var wireHandoff nex.TaskHandoffV3
		if err := json.Unmarshal(vu.handoffJSON, &wireHandoff); err != nil {
			return runArtifacts{}, err
		}
		if _, err := sealedAcc.AttestEvidenceV3(planner.identity, nex.AttestPayload{
			EvidenceID: vu.name,
			HandoffV3:  &wireHandoff,
		}, uint64(i+1), nex.TrustedSoDContextV3{}); err != nil {
			return runArtifacts{}, fmt.Errorf("attest %s: %w", vu.name, err)
		}
	}
	freeze, err := sealedAcc.FreezeProposals(planner.identity, 4)
	if err != nil {
		return runArtifacts{}, err
	}

	// Four voters submit encrypted NXOR01 CDS94 {0,1} sealed ballots (single-choice).
	type sealedVoteStep struct {
		who       actor
		name      string
		castAt    int64
		choices   map[string]nex.BallotPosition
		rationale string
	}
	voteSteps := []sealedVoteStep{
		{
			who: release, name: "release", castAt: 5,
			choices: map[string]nex.BallotPosition{
				"full-rollout":   nex.BallotApprove,
				"canary-rollout": nex.BallotDissent,
			},
			rationale: "Prefer full rollout if rollback check were waived",
		},
		{
			who: safety, name: "safety", castAt: 6,
			choices: map[string]nex.BallotPosition{
				"full-rollout":   nex.BallotDissent,
				"canary-rollout": nex.BallotApprove,
			},
			rationale: "5% canary keeps blast radius contained while staging rollback is restored",
		},
		{
			who: sre, name: "sre", castAt: 7,
			choices: map[string]nex.BallotPosition{
				"canary-rollout": nex.BallotApprove,
			},
			rationale: "SRE can monitor 5% canary and trigger rapid rollback",
		},
		{
			who: security, name: "security", castAt: 8,
			choices: map[string]nex.BallotPosition{
				"canary-rollout": nex.BallotApprove,
			},
			rationale: "Retry limits are within reviewed bounds; canary preserves containment",
		},
	}

	for _, vs := range voteSteps {
		ballot, err := nex.EncryptTwoPhaseSealedBallot(
			accordSpec, freeze, vs.who.identity, vs.choices, nex.Hash(vs.rationale), vs.castAt,
		)
		if err != nil {
			return runArtifacts{}, fmt.Errorf("encrypt sealed ballot %s: %w", vs.name, err)
		}
		if err := sealedAcc.CastSealedBallot(ballot); err != nil {
			return runArtifacts{}, fmt.Errorf("cast sealed ballot %s: %w", vs.name, err)
		}
	}

	// Prove individual ballots remain opaque 3072-bit Paillier ciphertexts during voting.
	preTallyBundle := sealedAcc.Bundle()
	if sealedAcc.Phase() != nex.TwoPhaseSealedVoting || len(preTallyBundle.Ballots) != 4 {
		return runArtifacts{}, fmt.Errorf("unexpected pre-tally sealed state: phase=%q ballots=%d",
			sealedAcc.Phase(), len(preTallyBundle.Ballots))
	}
	opaqueCiphertexts := 0
	for _, sb := range preTallyBundle.Ballots {
		for _, ob := range sb.Ballot.Options {
			if len(ob.ApproveCT) < 384 || len(ob.DissentCT) < 384 {
				return runArtifacts{}, fmt.Errorf("expected opaque 3072-bit Paillier ciphertexts, got lens %d/%d",
					len(ob.ApproveCT), len(ob.DissentCT))
			}
			opaqueCiphertexts += 2
		}
	}

	// Tally homomorphically with GMR equality proofs, producing a signed V3 export bundle.
	if _, err := sealedAcc.Tally(tallyAuthority.identity, tallyKey, 10); err != nil {
		return runArtifacts{}, fmt.Errorf("two-phase sealed tally failed: %w", err)
	}
	talliedBundle := sealedAcc.Bundle()
	finalHead, err := nex.TwoPhaseSealedAccordHead(talliedBundle)
	if err != nil {
		return runArtifacts{}, err
	}
	exportBundle := nex.NewV3TwoPhaseSealedAccordExportBundle(talliedBundle)

	// Pillar 4: Commit the verified V3 sealed Accord through adapter.Outbox +
	// adapter.AccordAuthority (KindAccord) into Pod A's SQL AccordV3Store,
	// exercising a simulated lost response (DropNext: true) recovered via exact signed retry.
	fixedNow := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	outbox, err := adapter.OpenOutbox(filepath.Join(dir, "outbox"), key)
	if err != nil {
		return runArtifacts{}, err
	}
	outbox.SetNow(func() time.Time { return fixedNow })

	accordAuth := &adapter.AccordAuthority{
		Tenant: outboxTenant,
		Store:  podA.accords,
	}
	const accordReqID = "commit-sealed-release-accord"
	accordCmd := adapter.AccordCommandV3{
		AccordID:  accordID,
		RequestID: accordReqID,
		Bundle:    exportBundle,
	}
	accordSig, err := adapter.SignAccordCommandV3(tallyAuthority.identity, accordCmd)
	if err != nil {
		return runArtifacts{}, err
	}
	accordRaw, err := adapter.EncodeAccord(accordCmd, accordSig)
	if err != nil {
		return runArtifacts{}, err
	}
	item := adapter.OutboundItem{
		Version:      adapter.Version,
		Tenant:       outboxTenant,
		AgreementID:  accordID,
		OperationID:  accordReqID,
		Kind:         adapter.KindAccord,
		SignedObject: accordRaw,
		Destination:  "accord-sql-pod-a",
		CreatedAt:    fixedNow,
	}
	if err := outbox.Enqueue(item); err != nil {
		return runArtifacts{}, err
	}
	accordAuth.DropNext = true
	if _, err := outbox.Reconcile(outboxTenant, accordReqID, accordAuth); !errors.Is(err, adapter.ErrLostResponse) {
		return runArtifacts{}, fmt.Errorf("expected ErrLostResponse on %s, got %v", accordReqID, err)
	}
	mid, err := outbox.Get(outboxTenant, accordReqID)
	if err != nil {
		return runArtifacts{}, err
	}
	if mid.Status != adapter.StatusUnknown || mid.Attempts != 1 {
		return runArtifacts{}, fmt.Errorf("unexpected mid-retry outbox state: status=%q attempts=%d", mid.Status, mid.Attempts)
	}
	resp, err := outbox.Reconcile(outboxTenant, accordReqID, accordAuth)
	if err != nil {
		return runArtifacts{}, fmt.Errorf("reconcile %s: %w", accordReqID, err)
	}
	if err := outbox.RecordVerified(outboxTenant, accordReqID, resp, respAuthority.public, adapter.SignAuthorityResponse(respAuthority.identity, resp)); err != nil {
		return runArtifacts{}, fmt.Errorf("record verified %s: %w", accordReqID, err)
	}
	rec, err := outbox.Get(outboxTenant, accordReqID)
	if err != nil {
		return runArtifacts{}, err
	}
	recoveryAttempts := rec.Attempts
	lostResponseRecovered := recoveryAttempts == 2 && resp.ReceiptHead == finalHead
	unresolvedOutbox, err := outbox.Unresolved(outboxTenant)
	if err != nil {
		return runArtifacts{}, err
	}

	// Pillar 5: Stateless Pod Failover (Pod A closes; Pod B opens brand-new SQL store handles
	// against the SAME shared SQL DB with ZERO directory copy!).
	if err := podA.close(); err != nil {
		return runArtifacts{}, err
	}
	podB, err := openPodStores(ctx, cluster.dsn, key)
	if err != nil {
		return runArtifacts{}, err
	}
	defer podB.close()

	// Verify the GoalPlan offline directly from Pod B's SQL-backed GoalStore.
	goalPlan, err := podB.goals.View(goalID)
	if err != nil {
		return runArtifacts{}, err
	}
	if err := nex.VerifyGoalPlan(goalPlan, goalID, planHead2); err != nil {
		return runArtifacts{}, fmt.Errorf("VerifyGoalPlan failed on Pod B: %w", err)
	}
	planJSON, err := json.Marshal(goalPlan)
	if err != nil {
		return runArtifacts{}, err
	}

	// Snapshot DiscoverGoal on Pod B BEFORE recording the AccordGate resolution.
	beforeDisc, _, err := podB.tasks.DiscoverGoal(goalID, 14)
	if err != nil {
		return runArtifacts{}, err
	}
	beforeByName := make(map[string]nex.TaskDiscovery, len(beforeDisc))
	for _, d := range beforeDisc {
		beforeByName[d.Task.Nonce] = d
	}

	// Pod B exports the persisted V3 sealed Accord bundle from SQL and verifies offline with ZERO private keys.
	bundleJSON, err := podB.accords.ExportSignedBytes(accordID)
	if err != nil {
		return runArtifacts{}, err
	}
	wireBundle, err := nex.DecodeV3AccordExportBundleStrict(bundleJSON)
	if err != nil {
		return runArtifacts{}, err
	}
	verified, err := nex.VerifyV3AccordBundle(wireBundle, accordID, finalHead, nex.TrustedSoDContextV3{})
	if err != nil {
		return runArtifacts{}, fmt.Errorf("offline VerifyV3AccordBundle failed: %w", err)
	}
	if verified.Phase != nex.AccordPhaseDecided || verified.Privacy != nex.BallotPrivacyTwoPhaseSealed {
		return runArtifacts{}, fmt.Errorf("unexpected verified sealed accord: phase=%q privacy=%q", verified.Phase, verified.Privacy)
	}

	// Pod B records the offline-verified V3AccordExportBundle on the AccordGate (plus idempotent exact retry).
	gateRes, err := podB.tasks.RecordAccord(goalID, gateID, wireBundle, finalHead, nex.TrustedSoDContextV3{})
	if err != nil {
		return runArtifacts{}, fmt.Errorf("RecordAccord failed on Pod B: %w", err)
	}
	gateResRetry, err := podB.tasks.RecordAccord(goalID, gateID, wireBundle, finalHead, nex.TrustedSoDContextV3{})
	if err != nil {
		return runArtifacts{}, fmt.Errorf("RecordAccord retry failed: %w", err)
	}
	gateRetryOK := gateResRetry == gateRes

	// Pod B runs DiscoverGoal proving ONLY canary-rollout-task unlocked while
	// full-rollout-task and hold-remediation-task show GatesMismatch: true.
	afterDisc, _, err := podB.tasks.DiscoverGoal(goalID, 14)
	if err != nil {
		return runArtifacts{}, err
	}
	afterByName := make(map[string]nex.TaskDiscovery, len(afterDisc))
	for _, d := range afterDisc {
		afterByName[d.Task.Nonce] = d
	}

	// Prove Claim refuses full-rollout-task and hold-remediation-task with ErrTaskDependency.
	fullSpec, _, fullReq, fullSig, err := buildAttemptClaim(goalID, fullRolloutTask, planner, sre, safety, 14)
	if err != nil {
		return runArtifacts{}, err
	}
	_, fullClaimErr := podB.tasks.Claim(fullReq, fullSig, fullSpec, 14)
	if !errors.Is(fullClaimErr, nex.ErrTaskDependency) {
		return runArtifacts{}, fmt.Errorf("full-rollout-task Claim got %v, want ErrTaskDependency", fullClaimErr)
	}

	holdSpec, _, holdReq, holdSig, err := buildAttemptClaim(goalID, holdRemediationTask, planner, sre, safety, 14)
	if err != nil {
		return runArtifacts{}, err
	}
	_, holdClaimErr := podB.tasks.Claim(holdReq, holdSig, holdSpec, 14)
	if !errors.Is(holdClaimErr, nex.ErrTaskDependency) {
		return runArtifacts{}, fmt.Errorf("hold-remediation-task Claim got %v, want ErrTaskDependency", holdClaimErr)
	}

	// Pod B claims, executes, and finalizes the unlocked canary-rollout-task.
	canaryAttempt, err := claimOn(podB, canaryRolloutTask, sre, safety, 14)
	if err != nil {
		return runArtifacts{}, fmt.Errorf("canary-rollout-task Claim failed: %w", err)
	}
	canaryReportArt := artifact{
		name:      "canary-report",
		content:   `{"mode":"canary","percent":5,"error_budget":"green"}`,
		mediaType: "application/json",
	}
	canaryCommittedPhase, canaryHead, err := runTaskProtocol(
		podB.attempts,
		goalID,
		planner,
		safety,
		canaryAttempt,
		15,
		[]nex.NamedArtifact{configArt.named(), windowArt.named(), safetyArt.named()},
		canaryReportArt,
		func(body string) error {
			if !strings.Contains(body, `"error_budget":"green"`) {
				return errors.New("canary error budget not green")
			}
			return nil
		},
	)
	if err != nil {
		return runArtifacts{}, fmt.Errorf("canary-rollout-task protocol failed: %w", err)
	}
	canaryResult, err := podB.tasks.Finalize(canaryAttempt.lease, canaryHead, 16)
	if err != nil {
		return runArtifacts{}, fmt.Errorf("canary-rollout-task Finalize failed: %w", err)
	}

	// Assemble deterministic structured report.
	optSummaries := make([]optionSummary, 0, len(verified.Decision.Tallies))
	for _, t := range verified.Decision.Tallies {
		optSummaries = append(optSummaries, optionSummary{
			OptionID:                t.OptionID,
			GuardPassed:             t.GuardPassed,
			ApproveCount:            t.ApproveCount,
			ApproveWeight:           t.ApproveWeight,
			DissentCount:            t.DissentCount,
			DissentWeight:           t.DissentWeight,
			VetoEffective:           t.VetoEffective,
			Eligible:                t.Eligible,
			DisqualificationReasons: slices.Clone(t.DisqualificationReasons),
		})
	}

	downstreamNames := []string{"canary-rollout-task", "full-rollout-task", "hold-remediation-task"}
	downstreamSummaries := make([]gateTaskSummary, 0, len(downstreamNames))
	for _, name := range downstreamNames {
		bef := beforeByName[name]
		aft := afterByName[name]
		downstreamSummaries = append(downstreamSummaries, gateTaskSummary{
			TaskName:             name,
			StatusBeforeGate:     bef.Status,
			GatesReadyBefore:     bef.GatesReady,
			GatesReadyAfter:      aft.GatesReady,
			GatesMismatchAfter:   aft.GatesMismatch,
			DependenciesReady:    aft.DependenciesReady,
			DependenciesMismatch: aft.DependenciesMismatch,
		})
	}

	rep := report{
		Example:                   "policy-graph",
		SQLDialect:                nex.SQLDialectPostgres,
		SQLNamespaces:             cluster.namespaceRowCounts(),
		ZeroDirectoryCopyFailover: true,
		UpstreamOutcomes: map[string]nex.TaskOutcome{
			"patch":  patchVerified.result.Outcome,
			"window": windowVerified.result.Outcome,
			"safety": safetyVerified.result.Outcome,
		},
		BallotPrivacy:               verified.Privacy,
		BallotMode:                  nex.BallotSingleChoice,
		SealedBallotsRecorded:       len(preTallyBundle.Ballots),
		PlaintextVotesExposed:       0,
		OpaqueCiphertextsVerified:   opaqueCiphertexts,
		OutboxLostResponseRecovered: lostResponseRecovered,
		OutboxRecoveryAttempts:      recoveryAttempts,
		OutboxUnresolvedCount:       len(unresolvedOutbox),
		AccordPhase:                 verified.Phase,
		WinningOption:               verified.Decision.WinningOptionID,
		ParticipatingCount:          verified.Decision.ParticipatingCount,
		ParticipatingWeight:         verified.Decision.ParticipatingWeight,
		Options:                     optSummaries,
		OfflineBundleVerified:       true,
		OfflineGoalPlanVerified:     true,
		GateRecordedPhase:           gateRes.Phase,
		GateWinningOption:           gateRes.WinningOptionID,
		GateRetryIdempotent:         gateRetryOK,
		DownstreamTasks:             downstreamSummaries,
		FullRolloutClaimRefused:     errors.Is(fullClaimErr, nex.ErrTaskDependency),
		HoldRemediationClaimRefused: errors.Is(holdClaimErr, nex.ErrTaskDependency),
		CanaryTaskClaimed:           canaryAttempt.lease.Generation == 1,
		CanaryCommittedPhase:        canaryCommittedPhase,
		CanaryFinalOutcome:          canaryResult.Outcome,
	}

	return runArtifacts{
		report:     rep,
		bundleJSON: bundleJSON,
		accordID:   accordID,
		finalHead:  finalHead,
		planJSON:   planJSON,
		goalID:     goalID,
		planHead:   planHead2,
	}, nil
}
