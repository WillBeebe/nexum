// Run a small release-planning goal with independent native V3 attempts and
// verified V3 handoffs. The simulated agents use separate signing keys in one
// local process.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex"
)

type actor struct {
	identity nex.Identity
	public   nex.Public
}

func newActor() (actor, error) {
	identity, err := nex.NewIdentity()
	if err != nil {
		return actor{}, err
	}
	public, err := identity.Public()
	return actor{identity, public}, err
}

type artifact struct {
	name, content, mediaType string
}

func (a artifact) named() nex.NamedArtifact {
	digest := sha256.Sum256([]byte(a.content))
	return nex.NamedArtifact{Name: a.name, Ref: nex.ArtifactRef{
		Digest: hex.EncodeToString(digest[:]), Size: uint64(len(a.content)), MediaType: a.mediaType,
	}}
}

type demo struct {
	goal     string
	planner  actor
	witness  actor
	plans    *nex.GoalStore
	attempts *nex.ProtocolV3Store
	tasks    *nex.CoordinationStore
}

func openDemo(dir string) (*demo, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	planner, err := newActor()
	if err != nil {
		return nil, err
	}
	witness, err := newActor()
	if err != nil {
		return nil, err
	}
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
		Nonce: "release-decision", Purpose: "Prepare a release recommendation",
		ConstraintsHash:      nex.Hash("Use synthetic fixtures and perform no deployment"),
		CompletionPolicyHash: nex.Hash("Combine an independently reviewed patch and window with the safety handoff"),
		Planners:             []nex.Public{planner.public},
	})
	if err != nil {
		return nil, err
	}
	return &demo{goal: goal, planner: planner, witness: witness, plans: plans, attempts: attempts, tasks: tasks}, nil
}

func (d *demo) task(name, purpose, acceptance, output string, deps ...nex.TaskDependency) nex.TaskSpec {
	return nex.TaskSpec{
		GoalID: d.goal, Nonce: name, Purpose: purpose, Scope: "release/" + name, Authority: d.planner.public,
		SpecificationHash: nex.Hash(purpose), AcceptanceHash: nex.Hash(acceptance),
		FailurePolicyHash: nex.Hash("Preserve the available evidence and name missing obligations"),
		Outputs:           []string{output}, Dependencies: deps,
	}
}

func (d *demo) appendTasks(head, request string, tasks ...nex.TaskSpec) (string, error) {
	revision := nex.PlanRevision{GoalID: d.goal, Head: head, Planner: d.planner.public.ID(), RequestID: request, Tasks: tasks}
	return d.plans.Apply(revision, nex.Sign(d.planner.identity, nex.PlanSignatureDomain, revision))
}

type attempt struct {
	lease        nex.TaskLease
	spec         nex.ProtocolSpecV3
	specDigest   string
	worker       actor
	returnHeight uint64
}

func (d *demo) claim(task nex.TaskSpec, generation, height uint64) (attempt, error) {
	worker, err := newActor()
	if err != nil {
		return attempt{}, err
	}
	nextGen := generation + 1
	protocolID := fmt.Sprintf("%s-%d", task.Nonce, nextGen)
	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protocolID,
		Nonce:        protocolID,
		Purpose:      task.Purpose,
		Participants: []nex.Public{d.planner.public, worker.public, d.witness.public},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Name:             task.Scope,
			Kind:             nex.StageKindWork,
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{worker.public.ID()},
			AllowedWitnesses: []string{d.witness.public.ID()},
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
		return attempt{}, err
	}
	request := nex.ClaimRequest{
		GoalID: d.goal, TaskID: task.ID(), WorkerID: worker.public.ID(), RequestID: protocolID,
		ProtocolID: protocolID, ExpectedGeneration: generation, LeaseUntilHeight: height + 14,
	}
	signature := nex.Sign(d.planner.identity, nex.ClaimSignatureDomain, request)
	lease, err := d.tasks.Claim(request, signature, spec, height)
	return attempt{
		lease:        lease,
		spec:         spec,
		specDigest:   specDigest,
		worker:       worker,
		returnHeight: height + 12,
	}, err
}

func (d *demo) work(a attempt, height uint64, inputs []nex.NamedArtifact, output artifact, review func(string) error) (string, error) {
	named := output.named()
	stageReport, err := nex.SignStageReport(a.worker.identity, nex.StageReport{
		ProtocolID:  a.spec.ProtocolID,
		SpecDigest:  a.specDigest,
		StageID:     "execute",
		WorkerID:    a.worker.public.ID(),
		ModelFamily: "gemini",
		Digest:      named.Ref.Digest,
		Summary:     "produce " + output.name,
		SubmittedAt: int64(height),
	})
	if err != nil {
		return "", err
	}
	if review == nil {
		// Advance the host's clock to the return deadline while the required
		// witness is unavailable. Finalize honestly as incomplete while
		// preserving the worker's artifact.
		transcript := nex.ProtocolV3Transcript{
			ProtocolID: a.spec.ProtocolID,
			Stages: []nex.StageExecution{{
				StageID: "execute",
				Status:  nex.QuorumPending,
				Report:  &stageReport,
			}},
		}
		if _, err := d.attempts.RecordTranscript(a.lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
			return "", err
		}
		trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.spec, transcript)
		if err != nil {
			return "", err
		}
		terminal, err := nex.SignTaskTerminalBindingV3(d.planner.identity, nex.TaskTerminalBindingV3{
			GoalID:               d.goal,
			TaskID:               a.lease.TaskID,
			AuthorityID:          d.planner.public.ID(),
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
			ReasonHash:           nex.Hash("required witness did not respond before the deadline"),
		})
		if err != nil {
			return "", err
		}
		idx, err := d.attempts.Finalize(a.lease.ProtocolID, d.planner.public, terminal, nil, nex.TrustedSoDContextV3{})
		if err != nil {
			return "", err
		}
		return idx.TerminalHead, nil
	}

	if err := named.Ref.Verify(strings.NewReader(output.content)); err != nil {
		return "", err
	}
	if err := review(output.content); err != nil {
		return "", err
	}
	challenge, err := nex.ComputeReviewChallengeDigestFromDigest(a.specDigest, "execute", stageReport.Digest)
	if err != nil {
		return "", err
	}
	gradedReview, err := nex.SignGradedReview(d.witness.identity, nex.GradedReview{
		ProtocolID:      a.spec.ProtocolID,
		StageID:         "execute",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      d.witness.public.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "fixture check passed",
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
	if _, err := d.attempts.RecordTranscript(a.lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
		return "", err
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.spec, transcript)
	if err != nil {
		return "", err
	}
	terminal, err := nex.SignTaskTerminalBindingV3(d.planner.identity, nex.TaskTerminalBindingV3{
		GoalID:               d.goal,
		TaskID:               a.lease.TaskID,
		AuthorityID:          d.planner.public.ID(),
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
			Inputs:     inputs,
			Outputs:    []nex.NamedArtifact{named},
			MethodHash: nex.Hash("local fixture"),
		},
		Artifacts:  []nex.TaskArtifact{{Slot: named.Name, Digest: named.Ref.Digest}},
		ReasonHash: nex.Hash("witness confirmed output"),
	})
	if err != nil {
		return "", err
	}
	idx, err := d.attempts.Finalize(a.lease.ProtocolID, d.planner.public, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return "", err
	}
	return idx.TerminalHead, nil
}

type completedTask struct {
	result      nex.TaskResult
	authorityID string
	artifact    artifact
	handoff     []byte
}

func (c completedTask) dependency(input string, outcome nex.TaskOutcome) nex.TaskDependency {
	return nex.TaskDependency{
		Input: input, TaskID: c.result.Lease.TaskID, ProtocolID: c.result.Lease.ProtocolID,
		Head: c.result.Head, Slot: c.artifact.name, Digest: c.artifact.named().Ref.Digest, Outcome: outcome,
	}
}

func (c completedTask) input(name string) (nex.NamedArtifact, error) {
	// The receiver has only the transported V3 bundle and the task/result pins
	// obtained separately from its authenticated coordination channel.
	var handoff nex.TaskHandoffV3
	if err := json.Unmarshal(c.handoff, &handoff); err != nil {
		return nex.NamedArtifact{}, err
	}
	result, _, err := nex.VerifyTaskHandoffV3(handoff, nex.TaskHandoffV3Pins{
		ExpectedGoalID:     c.result.Lease.GoalID,
		ExpectedTaskID:     c.result.Lease.TaskID,
		ExpectedAuthority:  c.authorityID,
		ExpectedResultHash: nex.Hash(c.result),
	})
	if err != nil {
		return nex.NamedArtifact{}, err
	}
	ref := c.artifact.named().Ref
	for _, binding := range result.Artifacts {
		if binding.Slot == c.artifact.name && binding.Digest == ref.Digest {
			return nex.NamedArtifact{Name: name, Ref: ref}, ref.Verify(strings.NewReader(c.artifact.content))
		}
	}
	return nex.NamedArtifact{}, fmt.Errorf("missing verified binding for %q", c.artifact.name)
}

type report struct {
	Patch              nex.TaskOutcome `json:"patch"`
	Window             nex.TaskOutcome `json:"window"`
	Safety             nex.TaskOutcome `json:"safety"`
	Recommendation     nex.TaskOutcome `json:"recommendation"`
	Decision           string          `json:"decision"`
	StaleClaimRejected bool            `json:"stale_claim_rejected"`
	IncompleteBlocked  bool            `json:"incomplete_blocked_as_success"`
	PortableHandoffs   int             `json:"portable_handoffs_verified"`
}

func main() {
	dir, err := os.MkdirTemp("", "nex-coordination-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := func() error {
		defer os.RemoveAll(dir)
		result, err := run(dir)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// All four contributions use the same native V3 protocol and coordination API.
// The application supplies the work and review logic as well as logical height.
func run(dir string) (report, error) {
	d, err := openDemo(dir)
	if err != nil {
		return report{}, err
	}
	patch := d.task("patch", "Prepare retry configuration", "Retry count is between 1 and 3", "config")
	window := d.task("window", "Find a mutually available release window", "Both schedules include the selected window", "window")
	safety := d.task("safety", "Check staging rollback readiness", "An independent review confirms a rollback snapshot", "observation")
	planHead, err := d.appendTasks(d.goal, "first-tasks", patch, window, safety)
	if err != nil {
		return report{}, err
	}

	config := artifact{"config", `{"max_attempts":3}`, "application/json"}
	checkConfig := func(body string) error {
		var value struct {
			MaxAttempts int `json:"max_attempts"`
		}
		if err := json.Unmarshal([]byte(body), &value); err != nil {
			return err
		}
		if value.MaxAttempts < 1 || value.MaxAttempts > 3 {
			return errors.New("retry limit outside the reviewed range")
		}
		return nil
	}

	oldPatch, err := d.claim(patch, 0, 1)
	if err != nil {
		return report{}, err
	}
	oldHead, err := d.work(oldPatch, 2, nil, config, checkConfig)
	if err != nil {
		return report{}, err
	}
	// The first worker completed an agreement but never finalized it.
	// Once its lease expires, a new worker must sign a fresh attempt.
	const workHeight = 16
	newPatch, err := d.claim(patch, oldPatch.lease.Generation, workHeight)
	if err != nil {
		return report{}, err
	}
	if _, err := d.tasks.Finalize(oldPatch.lease, oldHead, workHeight); !errors.Is(err, nex.ErrTaskStale) {
		return report{}, fmt.Errorf("old generation finalize got %v, want stale lease", err)
	}
	windowAttempt, err := d.claim(window, 0, workHeight)
	if err != nil {
		return report{}, err
	}
	safetyAttempt, err := d.claim(safety, 0, workHeight)
	if err != nil {
		return report{}, err
	}

	availability := []map[string]bool{
		{"Monday 09:00 UTC": true, "Monday 16:00 UTC": true},
		{"Monday 16:00 UTC": true, "Tuesday 09:00 UTC": true},
	}
	checkWindow := func(candidate string) error {
		for _, schedule := range availability {
			if !schedule[candidate] {
				return errors.New("selected window is missing from a schedule")
			}
		}
		return nil
	}
	findWindow := func() (artifact, error) {
		for _, candidate := range []string{"Monday 09:00 UTC", "Monday 16:00 UTC", "Tuesday 09:00 UTC"} {
			if checkWindow(candidate) == nil {
				return artifact{"window", candidate, "text/plain"}, nil
			}
		}
		return artifact{}, errors.New("no common release window")
	}
	parallel := []struct {
		attempt attempt
		produce func() (artifact, error)
		review  func(string) error
	}{
		{newPatch, func() (artifact, error) { return config, nil }, checkConfig},
		{windowAttempt, findWindow, checkWindow},
		{safetyAttempt, func() (artifact, error) {
			return artifact{"observation", "No rollback snapshot is referenced in staging", "text/plain"}, nil
		}, nil},
	}

	type completion struct {
		index  int
		head   string
		output artifact
		err    error
	}
	done := make(chan completion, len(parallel))
	for i, job := range parallel {
		go func() {
			output, err := job.produce()
			if err != nil {
				done <- completion{index: i, err: err}
				return
			}
			head, err := d.work(job.attempt, workHeight+1, nil, output, job.review)
			done <- completion{i, head, output, err}
		}()
	}
	completed := make([]completion, 0, len(parallel))
	for range parallel {
		completed = append(completed, <-done)
	}
	var finished [3]completedTask
	for _, event := range completed {
		job := parallel[event.index]
		if event.err != nil {
			return report{}, fmt.Errorf("task %q: %w", job.attempt.spec.Purpose, event.err)
		}
		result, err := d.tasks.Finalize(job.attempt.lease, event.head, safetyAttempt.returnHeight)
		if err != nil {
			return report{}, err
		}
		claimV3, err := nex.SignTaskClaimV3(d.planner.identity, nex.TaskClaimV3{
			GoalID:             d.goal,
			TaskID:             job.attempt.lease.TaskID,
			AuthorityID:        d.planner.public.ID(),
			WorkerID:           job.attempt.worker.public.ID(),
			RequestID:          job.attempt.lease.RequestID,
			ProtocolID:         job.attempt.lease.ProtocolID,
			SpecDigest:         job.attempt.specDigest,
			ExpectedGeneration: job.attempt.lease.Generation - 1,
			Generation:         job.attempt.lease.Generation,
			LeaseUntilHeight:   job.attempt.lease.LeaseUntilHeight,
		})
		if err != nil {
			return report{}, err
		}
		handoff, err := d.tasks.ExportHandoffV3(claimV3, result.Head, nex.TrustedSoDContextV3{})
		if err != nil {
			return report{}, err
		}
		wire, err := json.Marshal(handoff)
		if err != nil {
			return report{}, err
		}
		finished[event.index] = completedTask{
			result:      result,
			authorityID: d.planner.public.ID(),
			artifact:    event.output,
			handoff:     wire,
		}
	}
	patchResult, windowResult, safetyResult := finished[0], finished[1], finished[2]

	// One possible follow-up incorrectly expects a successful safety check.
	// A separate follow-up explicitly requests the incomplete observation.
	requireSafety := d.task("deploy", "Prepare a deployment", "A reviewed rollback plan is required", "plan",
		safetyResult.dependency("rollback", nex.TaskAccepted))
	synthesis := d.task("recommend", "Synthesize the release recommendation", "Honor the safety observation", "recommendation",
		patchResult.dependency("candidate-config", nex.TaskAccepted),
		windowResult.dependency("preferred-window", nex.TaskAccepted),
		safetyResult.dependency("rollback-observation", nex.TaskIncomplete))
	if _, err := d.appendTasks(planHead, "follow-ups", requireSafety, synthesis); err != nil {
		return report{}, err
	}
	nextHeight := safetyAttempt.returnHeight + 1
	if _, err := d.claim(requireSafety, 0, nextHeight); !errors.Is(err, nex.ErrTaskDependency) {
		return report{}, fmt.Errorf("success-only dependency got %v, want dependency rejection", err)
	}

	inputs := make([]nex.NamedArtifact, 0, len(finished))
	for i, task := range finished {
		input, err := task.input(synthesis.Dependencies[i].Input)
		if err != nil {
			return report{}, err
		}
		inputs = append(inputs, input)
	}
	recommendation := "Hold " + windowResult.artifact.content + " release until rollback readiness is independently verified"
	synthesisAttempt, err := d.claim(synthesis, 0, nextHeight)
	if err != nil {
		return report{}, err
	}
	head, err := d.work(synthesisAttempt, nextHeight+1, inputs, artifact{"recommendation", recommendation, "text/plain"}, func(body string) error {
		if !strings.HasPrefix(body, "Hold ") || safetyResult.result.Outcome != nex.TaskIncomplete {
			return errors.New("recommendation must hold release when rollback readiness is incomplete")
		}
		return nil
	})
	if err != nil {
		return report{}, err
	}
	result, err := d.tasks.Finalize(synthesisAttempt.lease, head, nextHeight+1)
	if err != nil {
		return report{}, err
	}
	return report{
		Patch: patchResult.result.Outcome, Window: windowResult.result.Outcome, Safety: safetyResult.result.Outcome,
		Recommendation: result.Outcome, Decision: recommendation, StaleClaimRejected: true, IncompleteBlocked: true,
		PortableHandoffs: len(inputs),
	}, nil
}
