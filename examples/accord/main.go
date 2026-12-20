// Run an evidence-gated native V3 release governance Accord over real upstream
// V3 coordination handoffs. Simulated agents use separate Ed25519 keys in one
// local process; temporary keys and directories are discarded on exit.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	releaseDissentRationale = "Prefer single-step Monday 16:00 UTC rollout once staging rollback snapshot is restored"
	accordScope             = "release/governance"
)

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

type upstream struct {
	goal     string
	planner  actor
	witness  actor
	plans    *nex.GoalStore
	attempts *nex.ProtocolV3Store
	tasks    *nex.CoordinationStore
}

func openUpstream(dir string, key []byte, planner, witness actor) (*upstream, error) {
	plans, err := nex.OpenGoalStore(filepath.Join(dir, "plans"), key)
	if err != nil {
		return nil, err
	}
	attempts, err := nex.OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
	if err != nil {
		return nil, err
	}
	tasks, err := nex.OpenCoordinationStore(filepath.Join(dir, "tasks"), key, plans, attempts)
	if err != nil {
		return nil, err
	}
	goal, err := plans.Create(nex.GoalSpec{
		Nonce:                "release-evidence-v1",
		Purpose:              "Collect independently verified release readiness handoffs",
		ConstraintsHash:      nex.Hash("Use local fixtures and perform no deployment"),
		CompletionPolicyHash: nex.Hash("Feed verified V3 task handoffs into a collective governance Accord"),
		Planners:             []nex.Public{planner.public},
	})
	if err != nil {
		return nil, err
	}
	return &upstream{
		goal: goal, planner: planner, witness: witness,
		plans: plans, attempts: attempts, tasks: tasks,
	}, nil
}

func (u *upstream) task(name, purpose, acceptance, output string) nex.TaskSpec {
	return nex.TaskSpec{
		GoalID:            u.goal,
		Nonce:             name,
		Purpose:           purpose,
		Scope:             "release/" + name,
		Authority:         u.planner.public,
		SpecificationHash: nex.Hash(purpose),
		AcceptanceHash:    nex.Hash(acceptance),
		FailurePolicyHash: nex.Hash("Preserve partial evidence and missing witness obligations"),
		Outputs:           []string{output},
	}
}

type taskAttempt struct {
	lease        nex.TaskLease
	spec         nex.ProtocolSpecV3
	specDigest   string
	worker       actor
	returnHeight uint64
}

func (u *upstream) claim(task nex.TaskSpec, height uint64) (taskAttempt, error) {
	worker, err := newActor()
	if err != nil {
		return taskAttempt{}, err
	}
	protocolID := task.Nonce + "-gen-1"
	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protocolID,
		Nonce:        protocolID,
		Purpose:      task.Purpose,
		Participants: []nex.Public{u.planner.public, worker.public, u.witness.public},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Name:             task.Scope,
			Kind:             nex.StageKindWork,
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{worker.public.ID()},
			AllowedWitnesses: []string{u.witness.public.ID()},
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
		return taskAttempt{}, err
	}
	req := nex.ClaimRequest{
		GoalID: u.goal, TaskID: task.ID(), WorkerID: worker.public.ID(),
		RequestID: protocolID, ProtocolID: protocolID,
		ExpectedGeneration: 0, LeaseUntilHeight: height + 14,
	}
	sig := nex.Sign(u.planner.identity, nex.ClaimSignatureDomain, req)
	lease, err := u.tasks.Claim(req, sig, spec, height)
	return taskAttempt{
		lease:        lease,
		spec:         spec,
		specDigest:   specDigest,
		worker:       worker,
		returnHeight: height + 12,
	}, err
}

func (u *upstream) work(a taskAttempt, height uint64, out artifact, review func(string) error) (string, error) {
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
		return "", err
	}
	if review == nil {
		// Witness unavailable at the return deadline: close honestly as incomplete
		// while preserving the worker's partial observation artifact.
		transcript := nex.ProtocolV3Transcript{
			ProtocolID: a.spec.ProtocolID,
			Stages: []nex.StageExecution{{
				StageID: "execute",
				Status:  nex.QuorumPending,
				Report:  &stageReport,
			}},
		}
		if _, err := u.attempts.RecordTranscript(a.lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
			return "", err
		}
		trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.spec, transcript)
		if err != nil {
			return "", err
		}
		terminal, err := nex.SignTaskTerminalBindingV3(u.planner.identity, nex.TaskTerminalBindingV3{
			GoalID:               u.goal,
			TaskID:               a.lease.TaskID,
			AuthorityID:          u.planner.public.ID(),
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
			return "", err
		}
		idx, err := u.attempts.Finalize(a.lease.ProtocolID, u.planner.public, terminal, nil, nex.TrustedSoDContextV3{})
		if err != nil {
			return "", err
		}
		return idx.TerminalHead, nil
	}

	if err := named.Ref.Verify(strings.NewReader(out.content)); err != nil {
		return "", err
	}
	if err := review(out.content); err != nil {
		return "", err
	}
	challenge, err := nex.ComputeReviewChallengeDigestFromDigest(a.specDigest, "execute", stageReport.Digest)
	if err != nil {
		return "", err
	}
	gradedReview, err := nex.SignGradedReview(u.witness.identity, nex.GradedReview{
		ProtocolID:      a.spec.ProtocolID,
		StageID:         "execute",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      u.witness.public.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "independent fixture check passed",
		ChallengeDigest: challenge,
	})
	if err != nil {
		return "", err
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
	if _, err := u.attempts.RecordTranscript(a.lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
		return "", err
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.spec, transcript)
	if err != nil {
		return "", err
	}
	terminal, err := nex.SignTaskTerminalBindingV3(u.planner.identity, nex.TaskTerminalBindingV3{
		GoalID:               u.goal,
		TaskID:               a.lease.TaskID,
		AuthorityID:          u.planner.public.ID(),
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
			Outputs:    []nex.NamedArtifact{named},
			MethodHash: nex.Hash("local fixture"),
		},
		Artifacts:  []nex.TaskArtifact{{Slot: named.Name, Digest: named.Ref.Digest}},
		ReasonHash: nex.Hash("witness confirmed output"),
	})
	if err != nil {
		return "", err
	}
	idx, err := u.attempts.Finalize(a.lease.ProtocolID, u.planner.public, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return "", err
	}
	return idx.TerminalHead, nil
}

type verifiedTask struct {
	name        string
	task        nex.TaskSpec
	result      nex.TaskResult
	artifact    artifact
	handoffJSON []byte
}

func downstreamRolloutSpec(release, sre, safety actor, protocolID, scope, purpose string) nex.ProtocolSpecV3 {
	return nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protocolID,
		Nonce:        protocolID,
		Purpose:      purpose,
		Participants: []nex.Public{release.public, sre.public, safety.public},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Name:             scope,
			Kind:             nex.StageKindWork,
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{sre.public.ID()},
			AllowedWitnesses: []string{safety.public.ID()},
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
}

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

type report struct {
	Example                     string                     `json:"example"`
	UpstreamOutcomes            map[string]nex.TaskOutcome `json:"upstream_outcomes"`
	AccordPhase                 nex.AccordPhase            `json:"accord_phase"`
	WinningOption               string                     `json:"winning_option"`
	WinningBindingKind          nex.BindingKind            `json:"winning_binding_kind"`
	ParticipatingCount          uint64                     `json:"participating_count"`
	ParticipatingWeight         uint64                     `json:"participating_weight"`
	Options                     []optionSummary            `json:"options"`
	WinningDissentsPreserved    int                        `json:"winning_dissents_preserved"`
	WinningDissentRationaleHash string                     `json:"winning_dissent_rationale_hash"`
	BoundedVetoCapEnforced      bool                       `json:"bounded_veto_cap_enforced"`
	ReopenRetryIdempotent       bool                       `json:"reopen_retry_idempotent"`
	TerminalRetryIdempotent     bool                       `json:"terminal_retry_idempotent"`
	OfflineBundleVerified       bool                       `json:"offline_bundle_verified"`
	OfflineArtifactsVerified    int                        `json:"offline_artifacts_verified"`
	DisqualifiedBindingRejected bool                       `json:"disqualified_binding_rejected"`
	AuthorizedDownstreamPhase   string                     `json:"authorized_downstream_phase"`
	DownstreamMatchesCommitment bool                       `json:"downstream_matches_commitment"`
}

type runArtifacts struct {
	report     report
	bundleJSON []byte
	accordID   string
	finalHead  string
}

func main() {
	dir, err := os.MkdirTemp("", "nex-accord-")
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

func run(dir string) (report, error) {
	res, err := execute(dir)
	if err != nil {
		return report{}, err
	}
	return res.report, nil
}

func execute(dir string) (runArtifacts, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return runArtifacts{}, err
	}

	// Distinct authenticated identities for upstream coordination and multi-role deliberation.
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

	// Stage 1: Execute three real upstream coordination tasks producing portable V3 TaskHandoffV3 proofs.
	up, err := openUpstream(dir, key, planner, witness)
	if err != nil {
		return runArtifacts{}, err
	}
	patchTask := up.task("patch", "Prepare retry configuration", "Retry limit is between 1 and 3", "config")
	windowTask := up.task("window", "Confirm release maintenance window", "Schedules agree on the selected window", "window")
	safetyTask := up.task("safety", "Verify staging rollback snapshot", "Independent witness confirms rollback readiness", "observation")
	rev := nex.PlanRevision{
		GoalID: up.goal, Head: up.goal, Planner: planner.public.ID(),
		RequestID: "upstream-plan-1", Tasks: []nex.TaskSpec{patchTask, windowTask, safetyTask},
	}
	if _, err := up.plans.Apply(rev, nex.Sign(planner.identity, nex.PlanSignatureDomain, rev)); err != nil {
		return runArtifacts{}, err
	}

	const upstreamHeight = 1
	patchAttempt, err := up.claim(patchTask, upstreamHeight)
	if err != nil {
		return runArtifacts{}, err
	}
	windowAttempt, err := up.claim(windowTask, upstreamHeight)
	if err != nil {
		return runArtifacts{}, err
	}
	safetyAttempt, err := up.claim(safetyTask, upstreamHeight)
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

	jobs := []struct {
		name    string
		task    nex.TaskSpec
		attempt taskAttempt
		out     artifact
		review  func(string) error
	}{
		{"patch", patchTask, patchAttempt, configArt, checkConfig},
		{"window", windowTask, windowAttempt, windowArt, checkWindow},
		{"safety", safetyTask, safetyAttempt, safetyArt, nil},
	}

	type jobDone struct {
		index int
		head  string
		err   error
	}
	doneCh := make(chan jobDone, len(jobs))
	for i, job := range jobs {
		go func() {
			head, err := up.work(job.attempt, upstreamHeight+1, job.out, job.review)
			doneCh <- jobDone{index: i, head: head, err: err}
		}()
	}
	var finished [3]verifiedTask
	for range jobs {
		ev := <-doneCh
		job := jobs[ev.index]
		if ev.err != nil {
			return runArtifacts{}, fmt.Errorf("upstream task %q: %w", job.name, ev.err)
		}
		res, err := up.tasks.Finalize(job.attempt.lease, ev.head, safetyAttempt.returnHeight)
		if err != nil {
			return runArtifacts{}, err
		}
		claimV3, err := nex.SignTaskClaimV3(planner.identity, nex.TaskClaimV3{
			GoalID:             up.goal,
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
			return runArtifacts{}, err
		}
		handoff, err := up.tasks.ExportHandoffV3(claimV3, res.Head, nex.TrustedSoDContextV3{})
		if err != nil {
			return runArtifacts{}, err
		}
		wire, err := json.Marshal(handoff)
		if err != nil {
			return runArtifacts{}, err
		}
		finished[ev.index] = verifiedTask{
			name: job.name, task: job.task, result: res, artifact: job.out, handoffJSON: wire,
		}
	}
	patchVerified, windowVerified, safetyVerified := finished[0], finished[1], finished[2]

	// Stage 2: Define competing native V3 downstream commitments and a public V3 Accord.
	fullRolloutSpec := downstreamRolloutSpec(
		release, sre, safety,
		"full-rollout-v3", "release/full",
		"Execute full production rollout of retry configuration",
	)
	canaryRolloutSpec := downstreamRolloutSpec(
		release, sre, safety,
		"canary-rollout-v3", "release/canary",
		"Execute bounded 5% canary rollout with heightened rollback monitoring",
	)
	holdActionHash := nex.Hash("Hold Monday 16:00 UTC release until rollback snapshot is independently verified")
	holdParamsHash := nex.Hash(`{"window":"Monday 16:00 UTC","block_reason":"missing_rollback_snapshot"}`)

	const accordID = "release-governance-v1"
	accordSpec := nex.PublicAccordV3Spec{
		WireGeneration:      nex.WireGenerationV3,
		WireSchema:          nex.WireSchemaV3,
		WireKind:            nex.WireKindAccordPublicV3,
		AccordID:            accordID,
		Nonce:               accordID,
		Purpose:             "Select release execution plan gated by cryptographically verified upstream task handoffs",
		Scope:               accordScope,
		PolicyHash:          nex.Hash("Full rollout requires accepted patch, window, and complete unwitnessed-free safety handoffs; canary requires safety and SRE approval"),
		Privacy:             nex.BallotPrivacyPublic,
		Participants:        []nex.Public{planner.public, release.public, sre.public, safety.public, security.public},
		AuthorizedAttesters: []string{planner.public.ID()},
		AuthorizedVetoers:   []string{safety.public.ID(), security.public.ID()},
		ResolveAuthorities:  []string{planner.public.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: release.public.ID(), Weight: 2, DomainRoles: []string{"release"}},
			{Actor: sre.public.ID(), Weight: 2, DomainRoles: []string{"sre"}},
			{Actor: safety.public.ID(), Weight: 3, DomainRoles: []string{"safety"}},
			{Actor: security.public.ID(), Weight: 2, DomainRoles: []string{"security"}},
		},
		Evidence: []nex.EvidenceSlot{
			{
				ID: "patch", Kind: nex.EvidenceTaskHandoffV3,
				GoalID: up.goal, TaskID: patchVerified.task.ID(),
				ExpectedAuthority:  planner.public.ID(),
				ExpectedResultHash: nex.Hash(patchVerified.result),
				MinGeneration:      1,
			},
			{
				ID: "window", Kind: nex.EvidenceTaskHandoffV3,
				GoalID: up.goal, TaskID: windowVerified.task.ID(),
				ExpectedAuthority:  planner.public.ID(),
				ExpectedResultHash: nex.Hash(windowVerified.result),
				MinGeneration:      1,
			},
			{
				// Demonstrates RequiredAttester + MinGeneration delegation alongside exact ExpectedResultHash pinning.
				ID: "safety", Kind: nex.EvidenceTaskHandoffV3,
				GoalID: up.goal, TaskID: safetyVerified.task.ID(),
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
						// Fails closed on incomplete/unwitnessed handoffs even though HasWitnessDissent is false.
						{EvidenceID: "safety", Op: nex.GuardNoWitnessDissent},
					},
				},
				ExtraMandatoryRoles: []nex.RoleRequirement{{Role: "security", MinApprovals: 1, MinWeight: 2}},
				Binding:             nex.OptionBinding{Kind: nex.BindingProtocolSpecV3, ProtocolSpecV3: &fullRolloutSpec},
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
				ExtraMandatoryRoles: []nex.RoleRequirement{{Role: "sre", MinApprovals: 1, MinWeight: 2}},
				Binding:             nex.OptionBinding{Kind: nex.BindingProtocolSpecV3, ProtocolSpecV3: &canaryRolloutSpec},
			},
			{
				ID: "hold-and-remediate", Title: "Hold release and remediate staging rollback snapshot", Priority: 3,
				Guard: nex.OptionGuard{
					AnyOf: []nex.EvidencePredicate{
						{EvidenceID: "safety", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskIncomplete, nex.TaskRejected}},
						{EvidenceID: "safety", Op: nex.GuardHasWitnessDissent},
					},
				},
				Binding: nex.OptionBinding{
					Kind:           nex.BindingDisposition,
					Disposition:    "hold",
					ActionHash:     holdActionHash,
					ParametersHash: holdParamsHash,
				},
			},
		},
		MaxOptions:              3,
		VoteCloseAt:             10,
		ResolveByAt:             20,
		BallotMode:              nex.BallotSingleChoice,
		MinParticipationCount:   3,
		MinParticipationWeight:  6,
		MinApprovalCount:        2,
		MinApprovalWeight:       5,
		MinApprovalMarginWeight: 3,
		MandatoryRoles:          []nex.RoleRequirement{{Role: "safety", MinApprovals: 1, MinWeight: 3}},
		Veto: nex.VetoPolicy{
			Mode:               nex.VetoBlocking,
			MaxVetoesPerActor:  1,
			RequireEvidence:    true,
			AllowedDomainRoles: []string{"safety", "security"},
		},
		TieBreak:                   nex.TieBreakLowestPriority,
		RequireIndependentResolver: true,
	}

	// Stage 3: Execute native V3 PublicAccordV3 deliberation and persist to encrypted AccordV3Store.
	acc, err := nex.NewPublicAccordV3(accordSpec)
	if err != nil {
		return runArtifacts{}, err
	}

	// Attest all three wire-decoded TaskHandoffV3 proofs before voting.
	for i, vt := range finished {
		var wireHandoff nex.TaskHandoffV3
		if err := json.Unmarshal(vt.handoffJSON, &wireHandoff); err != nil {
			return runArtifacts{}, err
		}
		if _, err := acc.AttestEvidence(planner.identity, nex.AttestPayload{
			EvidenceID: vt.name,
			HandoffV3:  &wireHandoff,
		}, uint64(i+1)); err != nil {
			return runArtifacts{}, fmt.Errorf("attest %s: %w", vt.name, err)
		}
	}

	propDigest := acc.ProposalStateDigest()

	// Release prefers full-rollout and explicitly dissents on canary-rollout with a rationale digest.
	releaseBallot, err := nex.SignPublicAccordV3Ballot(
		release.identity, accordSpec, propDigest, 1,
		map[string]nex.BallotPosition{
			"full-rollout":   nex.BallotApprove,
			"canary-rollout": nex.BallotDissent,
		},
		nex.Hash(releaseDissentRationale), 5,
	)
	if err != nil {
		return runArtifacts{}, err
	}
	if err := acc.CastBallot(releaseBallot); err != nil {
		return runArtifacts{}, err
	}

	// Safety records dissent + evidence-cited blocking veto on full-rollout, verifies the
	// MaxVetoesPerActor=1 cap, and approves canary-rollout.
	safetyBallot, err := nex.SignPublicAccordV3Ballot(
		safety.identity, accordSpec, propDigest, 1,
		map[string]nex.BallotPosition{
			"full-rollout":   nex.BallotDissent,
			"canary-rollout": nex.BallotApprove,
		},
		nex.Hash("5% blast radius is acceptable while staging rollback snapshot is restored"), 6,
	)
	if err != nil {
		return runArtifacts{}, err
	}
	if err := acc.CastBallot(safetyBallot); err != nil {
		return runArtifacts{}, err
	}
	safetyVeto, err := nex.SignPublicAccordV3Veto(
		safety.identity, accordSpec, propDigest,
		"full-rollout",
		nex.Hash("Blocking full rollout due to incomplete staging rollback handoff"),
		[]string{"safety"}, 6,
	)
	if err != nil {
		return runArtifacts{}, err
	}
	if err := acc.CastVeto(safetyVeto); err != nil {
		return runArtifacts{}, err
	}
	// Attempting a second veto violates MaxVetoesPerActor=1 and must fail closed.
	excessVeto, err := nex.SignPublicAccordV3Veto(
		safety.identity, accordSpec, propDigest,
		"hold-and-remediate",
		nex.Hash("Excess second veto beyond per-actor cap"),
		[]string{"safety"}, 6,
	)
	if err != nil {
		return runArtifacts{}, err
	}
	secondVetoErr := acc.CastVeto(excessVeto)
	if !errors.Is(secondVetoErr, nex.ErrPublicAccordV3Veto) {
		return runArtifacts{}, fmt.Errorf("second veto got %v, want ErrPublicAccordV3Veto", secondVetoErr)
	}

	sreBallot, err := nex.SignPublicAccordV3Ballot(
		sre.identity, accordSpec, propDigest, 1,
		map[string]nex.BallotPosition{"canary-rollout": nex.BallotApprove},
		nex.Hash("SRE can monitor 5% canary and abort rapidly"), 8,
	)
	if err != nil {
		return runArtifacts{}, err
	}
	if err := acc.CastBallot(sreBallot); err != nil {
		return runArtifacts{}, err
	}

	securityBallot, err := nex.SignPublicAccordV3Ballot(
		security.identity, accordSpec, propDigest, 1,
		map[string]nex.BallotPosition{"canary-rollout": nex.BallotApprove},
		nex.Hash("Retry config within reviewed bounds; canary preserves containment"), 9,
	)
	if err != nil {
		return runArtifacts{}, err
	}
	if err := acc.CastBallot(securityBallot); err != nil {
		return runArtifacts{}, err
	}

	// Independent resolver closes deliberation deterministically at VoteCloseAt (10).
	outcome, err := acc.Resolve(
		planner.identity,
		nex.Hash("Voting window closed; evaluate evidence guards and collective tally"),
		10,
	)
	if err != nil {
		return runArtifacts{}, err
	}
	finalHead := outcome.Head

	// Persist verified V3 Accord bundle in encrypted AccordV3Store, reopen with the
	// same key, and confirm idempotent exact-retry persistence before and after reopen.
	exportBundle := nex.NewV3PublicAccordExportBundle(acc.Bundle())
	accordDir := filepath.Join(dir, "accords")
	accords, err := nex.OpenAccordV3Store(accordDir, key)
	if err != nil {
		return runArtifacts{}, err
	}
	firstIdx, err := accords.PutVerified(exportBundle, nex.TrustedSoDContextV3{})
	if err != nil {
		return runArtifacts{}, err
	}

	// Simulate a lost response and process restart: reopen AccordV3Store with the SAME key
	// and retry the exact verified bundle submission.
	accords, err = nex.OpenAccordV3Store(accordDir, key)
	if err != nil {
		return runArtifacts{}, err
	}
	retryIdx, err := accords.PutVerified(exportBundle, nex.TrustedSoDContextV3{})
	if err != nil {
		return runArtifacts{}, fmt.Errorf("reopen idempotent retry failed: %w", err)
	}
	reopenRetryOK := retryIdx.Head == firstIdx.Head && retryIdx.AccordID == firstIdx.AccordID

	reopenedFinal, err := nex.OpenAccordV3Store(accordDir, key)
	if err != nil {
		return runArtifacts{}, err
	}
	terminalIdx, err := reopenedFinal.PutVerified(exportBundle, nex.TrustedSoDContextV3{})
	if err != nil {
		return runArtifacts{}, fmt.Errorf("post-terminal idempotent retry failed: %w", err)
	}
	terminalRetryOK := terminalIdx.Head == firstIdx.Head

	// Stage 4: Export portable V3AccordExportBundle across an offline wire boundary (zero private keys, zero source store).
	bundleJSON, err := reopenedFinal.ExportSignedBytes(accordID)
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
	if verified.Phase != nex.AccordPhaseDecided || verified.WinningBinding == nil {
		return runArtifacts{}, fmt.Errorf("unexpected verified phase: %q", verified.Phase)
	}

	// Offline consumer verifies raw upstream artifact bytes against kernel-derived ArtifactRefs.
	rawArtifacts := map[string]string{
		"config":      configArt.content,
		"window":      windowArt.content,
		"observation": safetyArt.content,
	}
	offlineArtifacts := 0
	for _, fact := range verified.Evidence {
		for _, ref := range fact.ArtifactRefs {
			content, ok := rawArtifacts[ref.Name]
			if !ok {
				return runArtifacts{}, fmt.Errorf("unexpected artifact ref %q", ref.Name)
			}
			if err := ref.Ref.Verify(strings.NewReader(content)); err != nil {
				return runArtifacts{}, fmt.Errorf("offline artifact %q verify: %w", ref.Name, err)
			}
			offlineArtifacts++
		}
	}

	// Stage 5: Enforceable downstream binding — disqualified full-rollout is rejected;
	// winning canary-rollout is authorized via AuthorizeProtocolV3FromAccord and activated in ProtocolV3Store.
	if _, err := nex.AuthorizeProtocolV3FromAccord(wireBundle, accordID, finalHead, nex.TrustedSoDContextV3{}, fullRolloutSpec); !errors.Is(err, nex.ErrAccordBinding) {
		return runArtifacts{}, fmt.Errorf("disqualified full-rollout authorize got %v, want ErrAccordBinding", err)
	}
	if _, err := nex.AuthorizeDispositionFromV3Accord(wireBundle, accordID, finalHead, nex.TrustedSoDContextV3{}, "hold", holdActionHash, holdParamsHash); !errors.Is(err, nex.ErrAccordBinding) {
		return runArtifacts{}, fmt.Errorf("non-winning disposition authorize got %v, want ErrAccordBinding", err)
	}
	authReceipt, err := nex.AuthorizeProtocolV3FromAccord(wireBundle, accordID, finalHead, nex.TrustedSoDContextV3{}, canaryRolloutSpec)
	if err != nil {
		return runArtifacts{}, fmt.Errorf("AuthorizeProtocolV3FromAccord failed: %w", err)
	}

	downstreamStore, err := nex.OpenProtocolV3Store(filepath.Join(dir, "downstream-protocols"), key)
	if err != nil {
		return runArtifacts{}, err
	}
	downstreamID, err := downstreamStore.Create(canaryRolloutSpec)
	if err != nil {
		return runArtifacts{}, fmt.Errorf("create authorized downstream ProtocolV3 failed: %w", err)
	}
	canarySpecDigest, err := canaryRolloutSpec.Digest()
	if err != nil {
		return runArtifacts{}, err
	}
	canaryReport, err := nex.SignStageReport(sre.identity, nex.StageReport{
		ProtocolID:  downstreamID,
		SpecDigest:  canarySpecDigest,
		StageID:     "execute",
		WorkerID:    sre.public.ID(),
		ModelFamily: "gemini",
		Digest:      nex.Hash("5% canary rollout initiated with live rollback telemetry"),
		Summary:     "canary rollout stage active",
		SubmittedAt: 11,
	})
	if err != nil {
		return runArtifacts{}, err
	}
	downstreamView, err := downstreamStore.RecordTranscript(downstreamID, nex.ProtocolV3Transcript{
		ProtocolID: downstreamID,
		Stages: []nex.StageExecution{{
			StageID: "execute",
			Status:  nex.QuorumPending,
			Report:  &canaryReport,
		}},
	}, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return runArtifacts{}, err
	}

	// Build concise deterministic report.
	optSummaries := make([]optionSummary, 0, len(verified.Decision.Tallies))
	for _, t := range verified.Decision.Tallies {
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
	if len(verified.Decision.WinningOptionDissents) > 0 {
		dissentHash = verified.Decision.WinningOptionDissents[0].RationaleHash
	}

	rep := report{
		Example: "accord",
		UpstreamOutcomes: map[string]nex.TaskOutcome{
			"patch":  patchVerified.result.Outcome,
			"window": windowVerified.result.Outcome,
			"safety": safetyVerified.result.Outcome,
		},
		AccordPhase:                 verified.Phase,
		WinningOption:               verified.Decision.WinningOptionID,
		WinningBindingKind:          verified.WinningBinding.Kind,
		ParticipatingCount:          verified.Decision.ParticipatingCount,
		ParticipatingWeight:         verified.Decision.ParticipatingWeight,
		Options:                     optSummaries,
		WinningDissentsPreserved:    len(verified.Decision.WinningOptionDissents),
		WinningDissentRationaleHash: dissentHash,
		BoundedVetoCapEnforced:      errors.Is(secondVetoErr, nex.ErrPublicAccordV3Veto),
		ReopenRetryIdempotent:       reopenRetryOK,
		TerminalRetryIdempotent:     terminalRetryOK,
		OfflineBundleVerified:       true,
		OfflineArtifactsVerified:    offlineArtifacts,
		DisqualifiedBindingRejected: true,
		AuthorizedDownstreamPhase:   downstreamView.ProtocolPhase,
		DownstreamMatchesCommitment: downstreamView.SpecDigest == verified.WinningCommitment &&
			downstreamView.SpecDigest == authReceipt.AuthorizedTargetDigest,
	}
	return runArtifacts{
		report:     rep,
		bundleJSON: bundleJSON,
		accordID:   accordID,
		finalHead:  finalHead,
	}, nil
}
