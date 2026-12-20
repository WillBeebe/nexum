package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	"github.com/WillBeebe/nexum/v3/nex"
)

// Actor pairs a local Ed25519 signing identity with its public descriptor.
type Actor struct {
	Identity nex.Identity
	Public   nex.Public
}

// NewActor generates a fresh Ed25519 signing identity.
func NewActor() (Actor, error) {
	id, err := nex.NewIdentity()
	if err != nil {
		return Actor{}, err
	}
	pub, err := id.Public()
	if err != nil {
		return Actor{}, err
	}
	return Actor{Identity: id, Public: pub}, nil
}

// Artifact holds an application payload alongside its slot name and MIME media type.
type Artifact struct {
	Name      string
	Content   []byte
	MediaType string
}

// Named computes the canonical SHA-256 ArtifactRef binding for a.
func (a Artifact) Named() nex.NamedArtifact {
	sum := sha256.Sum256(a.Content)
	return nex.NamedArtifact{
		Name: a.Name,
		Ref: nex.ArtifactRef{
			Digest:    hex.EncodeToString(sum[:]),
			Size:      uint64(len(a.Content)),
			MediaType: a.MediaType,
		},
	}
}

// TaskAttempt tracks one generation-fenced lease and its native ProtocolSpecV3.
type TaskAttempt struct {
	Task         nex.TaskSpec
	Lease        nex.TaskLease
	Spec         nex.ProtocolSpecV3
	SpecDigest   string
	Worker       Actor
	Witness      Actor
	ReturnHeight uint64
}

// CompletedTask pairs a finalized coordination outcome with its wire-portable
// TaskHandoffV3 JSON and raw artifact payload for offline verification between waves.
type CompletedTask struct {
	Name        string
	Task        nex.TaskSpec
	AuthorityID string
	Result      nex.TaskResult
	Artifact    Artifact
	HandoffJSON []byte
}

// Dependency builds an exact downstream TaskDependency pinned to c's attempt,
// head, output slot, SHA-256 digest, and finalized outcome.
func (c CompletedTask) Dependency(inputName string, outcome nex.TaskOutcome) nex.TaskDependency {
	return nex.TaskDependency{
		Input:      inputName,
		TaskID:     c.Result.Lease.TaskID,
		ProtocolID: c.Result.Lease.ProtocolID,
		Head:       c.Result.Head,
		Slot:       c.Artifact.Name,
		Digest:     c.Artifact.Named().Ref.Digest,
		Outcome:    outcome,
	}
}

// VerifyOffline checks c.HandoffJSON away from any store or private key using
// nex.VerifyTaskHandoffV3 against independently pinned (GoalID, TaskID, Authority, Hash(Result)),
// then verifies the raw artifact bytes against the committed SHA-256 digest.
func (c CompletedTask) VerifyOffline(inputName string) (nex.NamedArtifact, error) {
	var handoff nex.TaskHandoffV3
	if err := json.Unmarshal(c.HandoffJSON, &handoff); err != nil {
		return nex.NamedArtifact{}, fmt.Errorf("decode handoff for %q: %w", c.Name, err)
	}
	verified, _, err := nex.VerifyTaskHandoffV3(handoff, nex.TaskHandoffV3Pins{
		ExpectedGoalID:     c.Task.GoalID,
		ExpectedTaskID:     c.Task.ID(),
		ExpectedAuthority:  c.AuthorityID,
		ExpectedResultHash: nex.Hash(c.Result),
	})
	if err != nil {
		return nex.NamedArtifact{}, fmt.Errorf("verify handoff for %q: %w", c.Name, err)
	}
	expectedRef := c.Artifact.Named().Ref
	for _, binding := range verified.Artifacts {
		if binding.Slot != c.Artifact.Name {
			continue
		}
		ref := nex.ArtifactRef{
			Digest:    binding.Digest,
			Size:      uint64(len(c.Artifact.Content)),
			MediaType: expectedRef.MediaType,
		}
		if err := ref.Verify(bytes.NewReader(c.Artifact.Content)); err != nil {
			return nex.NamedArtifact{}, fmt.Errorf("verify artifact %q digest for %q: %w", c.Artifact.Name, c.Name, err)
		}
		return nex.NamedArtifact{Name: inputName, Ref: ref}, nil
	}
	return nex.NamedArtifact{}, fmt.Errorf("verified handoff for %q missing artifact slot %q", c.Name, c.Artifact.Name)
}

// RunLedger wraps Nexum's four encrypted local stores (GoalStore, ProtocolV3Store,
// CoordinationStore, and AccordV3Store) for an in-process single-host multi-agent
// DAG orchestrator.
//
// It centralizes plan revisions, generation-fenced lease claims, native V3
// protocol execution (accepted, rejected, and incomplete closeouts), offline
// handoff verification, and concurrent PublicAccordV3 deliberation.
type RunLedger struct {
	goalID  string
	planner Actor

	goals     *nex.GoalStore
	protocols *nex.ProtocolV3Store
	tasks     *nex.CoordinationStore
	accords   *nex.AccordV3Store

	planMu   sync.Mutex
	planHead string

	accordMu    sync.Mutex
	openAccords map[string]*nex.PublicAccordV3
	accordSpecs map[string]nex.PublicAccordV3Spec
}

// OpenRunLedger creates four isolated AES-256-GCM encrypted stores under dir
// and initializes a signed GoalSpec owned by planner.
func OpenRunLedger(dir string, key []byte, planner Actor, spec nex.GoalSpec) (*RunLedger, error) {
	goals, protocols, tasks, accords, err := openEncryptedStores(dir, key)
	if err != nil {
		return nil, err
	}
	goalID, err := goals.Create(spec)
	if err != nil {
		return nil, err
	}
	return &RunLedger{
		goalID:      goalID,
		planner:     planner,
		goals:       goals,
		protocols:   protocols,
		tasks:       tasks,
		accords:     accords,
		planHead:    goalID,
		openAccords: make(map[string]*nex.PublicAccordV3),
		accordSpecs: make(map[string]nex.PublicAccordV3Spec),
	}, nil
}

// ReopenRunLedger reopens all four encrypted stores under dir with the same
// 32-byte key and restores the verified GoalPlan head.
func ReopenRunLedger(dir string, key []byte, planner Actor, goalID string) (*RunLedger, error) {
	goals, protocols, tasks, accords, err := openEncryptedStores(dir, key)
	if err != nil {
		return nil, err
	}
	plan, err := goals.View(goalID)
	if err != nil {
		return nil, err
	}
	if err := nex.VerifyGoalPlan(plan, goalID, plan.Head); err != nil {
		return nil, err
	}
	return &RunLedger{
		goalID:      goalID,
		planner:     planner,
		goals:       goals,
		protocols:   protocols,
		tasks:       tasks,
		accords:     accords,
		planHead:    plan.Head,
		openAccords: make(map[string]*nex.PublicAccordV3),
		accordSpecs: make(map[string]nex.PublicAccordV3Spec),
	}, nil
}

func openEncryptedStores(dir string, key []byte) (*nex.GoalStore, *nex.ProtocolV3Store, *nex.CoordinationStore, *nex.AccordV3Store, error) {
	goals, err := nex.OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	protocols, err := nex.OpenProtocolV3Store(filepath.Join(dir, "protocols"), key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tasks, err := nex.OpenCoordinationStore(filepath.Join(dir, "coordination"), key, goals, protocols)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	accords, err := nex.OpenAccordV3Store(filepath.Join(dir, "accords"), key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return goals, protocols, tasks, accords, nil
}

// GoalID returns the immutable goal commitment.
func (l *RunLedger) GoalID() string { return l.goalID }

// PlanHead returns the latest committed GoalPlan head.
func (l *RunLedger) PlanHead() string {
	l.planMu.Lock()
	defer l.planMu.Unlock()
	return l.planHead
}

// TaskSpec constructs a signed-plan TaskSpec owned by the ledger's planner.
func (l *RunLedger) TaskSpec(
	nonce, purpose, acceptance string,
	outputs, failureOutputs []string,
	deps []nex.TaskDependency,
	gates []nex.TaskGateDependency,
) nex.TaskSpec {
	return nex.TaskSpec{
		GoalID:            l.goalID,
		Nonce:             nonce,
		Purpose:           purpose,
		Scope:             "dag/" + nonce,
		Authority:         l.planner.Public,
		SpecificationHash: nex.Hash(purpose),
		AcceptanceHash:    nex.Hash(acceptance),
		FailurePolicyHash: nex.Hash("Preserve diagnostics on rejection or partial evidence on deadline closeout"),
		Outputs:           outputs,
		FailureOutputs:    failureOutputs,
		Dependencies:      deps,
		GateDependencies:  gates,
	}
}

// AppendRevision signs and appends tasks and optional AccordGates to the GoalPlan.
func (l *RunLedger) AppendRevision(requestID string, tasks []nex.TaskSpec, gates []nex.AccordGate) (string, error) {
	l.planMu.Lock()
	defer l.planMu.Unlock()

	rev := nex.PlanRevision{
		GoalID:    l.goalID,
		Head:      l.planHead,
		Planner:   l.planner.Public.ID(),
		RequestID: requestID,
		Tasks:     tasks,
		Gates:     gates,
	}
	sig := nex.Sign(l.planner.Identity, nex.PlanSignatureDomain, rev)
	head, err := l.goals.Apply(rev, sig)
	if err != nil {
		return "", err
	}
	l.planHead = head
	return head, nil
}

// VerifyPlan loads and offline-verifies the entire signed GoalPlan history.
func (l *RunLedger) VerifyPlan() error {
	plan, err := l.goals.View(l.goalID)
	if err != nil {
		return err
	}
	return nex.VerifyGoalPlan(plan, l.goalID, l.PlanHead())
}

// ReadyTasksWithGates evaluates GoalPlan.ReadyTasksWithGates over the current plan.
func (l *RunLedger) ReadyTasksWithGates(completed map[string]nex.TaskOutcome, gates map[string]nex.GateResolution) ([]nex.TaskSpec, error) {
	plan, err := l.goals.View(l.goalID)
	if err != nil {
		return nil, err
	}
	return plan.ReadyTasksWithGates(completed, gates), nil
}

// StoreReadyTasks queries CoordinationStore.ReadyTasks at height.
func (l *RunLedger) StoreReadyTasks(height uint64) ([]nex.TaskSpec, error) {
	return l.tasks.ReadyTasks(l.goalID, height)
}

// DiscoverGoal snapshots all task and gate readiness states at height.
func (l *RunLedger) DiscoverGoal(height uint64) ([]nex.TaskDiscovery, error) {
	discovered, _, err := l.tasks.DiscoverGoal(l.goalID, height)
	return discovered, err
}

// ClaimTask creates a native ProtocolSpecV3 attempt specification and installs
// a generation-fenced TaskLease via CoordinationStore.Claim.
func (l *RunLedger) ClaimTask(task nex.TaskSpec, worker, witness Actor, expectedGen, height uint64) (TaskAttempt, error) {
	const (
		returnWindow = 12
		leaseWindow  = 14
	)
	nextGen := expectedGen + 1
	protocolID := fmt.Sprintf("%s-gen-%d", task.Nonce, nextGen)
	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protocolID,
		Nonce:        protocolID,
		Purpose:      task.Purpose,
		Participants: []nex.Public{l.planner.Public, worker.Public, witness.Public},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Name:             task.Scope,
			Kind:             nex.StageKindWork,
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{worker.Public.ID()},
			AllowedWitnesses: []string{witness.Public.ID()},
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
		return TaskAttempt{}, err
	}
	req := nex.ClaimRequest{
		GoalID:             l.goalID,
		TaskID:             task.ID(),
		WorkerID:           worker.Public.ID(),
		RequestID:          protocolID,
		ProtocolID:         protocolID,
		ExpectedGeneration: expectedGen,
		LeaseUntilHeight:   height + leaseWindow,
	}
	sig := nex.Sign(l.planner.Identity, nex.ClaimSignatureDomain, req)
	lease, err := l.tasks.Claim(req, sig, spec, height)
	if err != nil {
		return TaskAttempt{}, err
	}
	return TaskAttempt{
		Task:         task,
		Lease:        lease,
		Spec:         spec,
		SpecDigest:   specDigest,
		Worker:       worker,
		Witness:      witness,
		ReturnHeight: height + returnWindow,
	}, nil
}

// ExecuteAccepted runs the native V3 accept lifecycle:
// StageReport -> independent GradedReview(approve) -> RecordTranscript -> SignTaskTerminalBindingV3(accept) -> Finalize.
func (l *RunLedger) ExecuteAccepted(
	a TaskAttempt,
	height uint64,
	inputs []nex.NamedArtifact,
	output Artifact,
	review func([]byte) error,
) (string, error) {
	named := output.Named()
	stageReport, err := nex.SignStageReport(a.Worker.Identity, nex.StageReport{
		ProtocolID:  a.Spec.ProtocolID,
		SpecDigest:  a.SpecDigest,
		StageID:     "execute",
		WorkerID:    a.Worker.Public.ID(),
		ModelFamily: "gemini",
		Digest:      named.Ref.Digest,
		Summary:     "produce " + output.Name,
		SubmittedAt: int64(height),
	})
	if err != nil {
		return "", err
	}
	if err := named.Ref.Verify(bytes.NewReader(output.Content)); err != nil {
		return "", err
	}
	if review != nil {
		if err := review(output.Content); err != nil {
			return "", err
		}
	}
	challenge, err := nex.ComputeReviewChallengeDigestFromDigest(a.SpecDigest, "execute", stageReport.Digest)
	if err != nil {
		return "", err
	}
	gradedReview, err := nex.SignGradedReview(a.Witness.Identity, nex.GradedReview{
		ProtocolID:      a.Spec.ProtocolID,
		StageID:         "execute",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      a.Witness.Public.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "independent witness check passed",
		ChallengeDigest: challenge,
	})
	if err != nil {
		return "", err
	}
	transcript := nex.ProtocolV3Transcript{
		ProtocolID: a.Spec.ProtocolID,
		Stages: []nex.StageExecution{{
			StageID: "execute",
			Status:  nex.QuorumAccepted,
			Report:  &stageReport,
			Reviews: []nex.GradedReview{gradedReview},
		}},
	}
	if _, err := l.protocols.RecordTranscript(a.Lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
		return "", err
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.Spec, transcript)
	if err != nil {
		return "", err
	}
	terminal, err := nex.SignTaskTerminalBindingV3(l.planner.Identity, nex.TaskTerminalBindingV3{
		GoalID:               l.goalID,
		TaskID:               a.Lease.TaskID,
		AuthorityID:          l.planner.Public.ID(),
		WorkerID:             a.Worker.Public.ID(),
		ProtocolID:           a.Spec.ProtocolID,
		SpecDigest:           a.SpecDigest,
		TranscriptDigest:     trDigest,
		Generation:           a.Lease.Generation,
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
			MethodHash: nex.Hash("in-process worker"),
		},
		Artifacts:  []nex.TaskArtifact{{Slot: named.Name, Digest: named.Ref.Digest}},
		ReasonHash: nex.Hash("witness approved reviewed output"),
	})
	if err != nil {
		return "", err
	}
	idx, err := l.protocols.Finalize(a.Lease.ProtocolID, l.planner.Public, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return "", err
	}
	return idx.TerminalHead, nil
}

// ExecuteRejected runs an honest native V3 reject closeout: the worker submits
// a candidate output that fails independent witness verification, the witness
// records a blocking critical review (QuorumRejected), an attempted TaskAccepted
// terminal binding is confirmed blocked by ErrTerminalBindingMismatch, and the
// authority finalizes honestly as TaskRejected preserving the diagnostic artifact.
func (l *RunLedger) ExecuteRejected(
	a TaskAttempt,
	height uint64,
	inputs []nex.NamedArtifact,
	candidate Artifact,
	diagnostic Artifact,
	review func([]byte) error,
) (head string, acceptBlocked bool, err error) {
	candNamed := candidate.Named()
	stageReport, err := nex.SignStageReport(a.Worker.Identity, nex.StageReport{
		ProtocolID:  a.Spec.ProtocolID,
		SpecDigest:  a.SpecDigest,
		StageID:     "execute",
		WorkerID:    a.Worker.Public.ID(),
		ModelFamily: "gemini",
		Digest:      candNamed.Ref.Digest,
		Summary:     "produce " + candidate.Name,
		SubmittedAt: int64(height),
	})
	if err != nil {
		return "", false, err
	}
	if err := candNamed.Ref.Verify(bytes.NewReader(candidate.Content)); err != nil {
		return "", false, err
	}
	reviewErr := review(candidate.Content)
	if reviewErr == nil {
		return "", false, errors.New("expected witness review to detect defect for rejected closeout")
	}
	challenge, err := nex.ComputeReviewChallengeDigestFromDigest(a.SpecDigest, "execute", stageReport.Digest)
	if err != nil {
		return "", false, err
	}
	gradedReview, err := nex.SignGradedReview(a.Witness.Identity, nex.GradedReview{
		ProtocolID:      a.Spec.ProtocolID,
		StageID:         "execute",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      a.Witness.Public.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityCritical,
		Approve:         false,
		Score:           0.20,
		Assessment:      reviewErr.Error(),
		ChallengeDigest: challenge,
	})
	if err != nil {
		return "", false, err
	}
	transcript := nex.ProtocolV3Transcript{
		ProtocolID: a.Spec.ProtocolID,
		Stages: []nex.StageExecution{{
			StageID: "execute",
			Status:  nex.QuorumRejected,
			Report:  &stageReport,
			Reviews: []nex.GradedReview{gradedReview},
		}},
	}
	if _, err := l.protocols.RecordTranscript(a.Lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
		return "", false, err
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.Spec, transcript)
	if err != nil {
		return "", false, err
	}

	// Confirm native V3 terminal verification prevents finalizing TaskAccepted over witness dissent.
	blockedTerminal, err := nex.SignTaskTerminalBindingV3(l.planner.Identity, nex.TaskTerminalBindingV3{
		GoalID:               l.goalID,
		TaskID:               a.Lease.TaskID,
		AuthorityID:          l.planner.Public.ID(),
		WorkerID:             a.Worker.Public.ID(),
		ProtocolID:           a.Spec.ProtocolID,
		SpecDigest:           a.SpecDigest,
		TranscriptDigest:     trDigest,
		Generation:           a.Lease.Generation,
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
			Outputs:    []nex.NamedArtifact{candNamed},
			MethodHash: nex.Hash("in-process worker"),
		},
		Artifacts:  []nex.TaskArtifact{{Slot: candNamed.Name, Digest: candNamed.Ref.Digest}},
		ReasonHash: nex.Hash("attempt accept despite witness dissent"),
	})
	if err != nil {
		return "", false, err
	}
	_, blockedErr := l.protocols.Finalize(a.Lease.ProtocolID, l.planner.Public, blockedTerminal, nil, nex.TrustedSoDContextV3{})
	if !errors.Is(blockedErr, nex.ErrTerminalBindingMismatch) {
		return "", false, fmt.Errorf("accept over witness dissent got %v, want ErrTerminalBindingMismatch", blockedErr)
	}

	diagNamed := diagnostic.Named()
	terminal, err := nex.SignTaskTerminalBindingV3(l.planner.Identity, nex.TaskTerminalBindingV3{
		GoalID:               l.goalID,
		TaskID:               a.Lease.TaskID,
		AuthorityID:          l.planner.Public.ID(),
		WorkerID:             a.Worker.Public.ID(),
		ProtocolID:           a.Spec.ProtocolID,
		SpecDigest:           a.SpecDigest,
		TranscriptDigest:     trDigest,
		Generation:           a.Lease.Generation,
		FinalizedAtHeight:    height,
		SelectedStageID:      "execute",
		SelectedReportDigest: stageReport.Digest,
		WorkOutcome:          nex.WorkRejected,
		ResolutionOutcome:    "reject",
		Outcome:              nex.TaskRejected,
		ProtocolPhase:        "complete",
		Disposition:          nex.DispositionRetry,
		Manifest: &nex.EvidenceManifest{
			Inputs:     inputs,
			Outputs:    []nex.NamedArtifact{diagNamed},
			MethodHash: nex.Hash("in-process worker"),
		},
		Artifacts:  []nex.TaskArtifact{{Slot: diagNamed.Name, Digest: diagNamed.Ref.Digest}},
		ReasonHash: nex.Hash("witness dissented: " + reviewErr.Error()),
	})
	if err != nil {
		return "", true, err
	}
	idx, err := l.protocols.Finalize(a.Lease.ProtocolID, l.planner.Public, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return "", true, err
	}
	return idx.TerminalHead, true, nil
}

// ExecuteIncomplete runs an honest native V3 deadline closeout when a required
// witness is unavailable at ReturnHeight, preserving the worker's partial artifact.
func (l *RunLedger) ExecuteIncomplete(
	a TaskAttempt,
	height uint64,
	inputs []nex.NamedArtifact,
	partial Artifact,
) (string, error) {
	named := partial.Named()
	stageReport, err := nex.SignStageReport(a.Worker.Identity, nex.StageReport{
		ProtocolID:  a.Spec.ProtocolID,
		SpecDigest:  a.SpecDigest,
		StageID:     "execute",
		WorkerID:    a.Worker.Public.ID(),
		ModelFamily: "gemini",
		Digest:      named.Ref.Digest,
		Summary:     "produce " + partial.Name,
		SubmittedAt: int64(height),
	})
	if err != nil {
		return "", err
	}
	transcript := nex.ProtocolV3Transcript{
		ProtocolID: a.Spec.ProtocolID,
		Stages: []nex.StageExecution{{
			StageID: "execute",
			Status:  nex.QuorumPending,
			Report:  &stageReport,
		}},
	}
	if _, err := l.protocols.RecordTranscript(a.Lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
		return "", err
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(a.Spec, transcript)
	if err != nil {
		return "", err
	}
	terminal, err := nex.SignTaskTerminalBindingV3(l.planner.Identity, nex.TaskTerminalBindingV3{
		GoalID:               l.goalID,
		TaskID:               a.Lease.TaskID,
		AuthorityID:          l.planner.Public.ID(),
		WorkerID:             a.Worker.Public.ID(),
		ProtocolID:           a.Spec.ProtocolID,
		SpecDigest:           a.SpecDigest,
		TranscriptDigest:     trDigest,
		Generation:           a.Lease.Generation,
		FinalizedAtHeight:    a.ReturnHeight,
		SelectedStageID:      "execute",
		SelectedReportDigest: stageReport.Digest,
		WorkOutcome:          nex.WorkAttempted,
		ResolutionOutcome:    "incomplete",
		Outcome:              nex.TaskIncomplete,
		ProtocolPhase:        "incomplete",
		IncompleteArtifacts:  []nex.NamedArtifact{named},
		Artifacts:            []nex.TaskArtifact{{Slot: named.Name, Digest: named.Ref.Digest}},
		ReasonHash:           nex.Hash("required witness unavailable at return deadline"),
	})
	if err != nil {
		return "", err
	}
	idx, err := l.protocols.Finalize(a.Lease.ProtocolID, l.planner.Public, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return "", err
	}
	return idx.TerminalHead, nil
}

// FinalizeAndExport finalizes a terminal attempt in CoordinationStore and
// exports a wire-portable JSON TaskHandoffV3 bundle.
func (l *RunLedger) FinalizeAndExport(name string, a TaskAttempt, head string, height uint64, out Artifact) (CompletedTask, error) {
	res, err := l.tasks.Finalize(a.Lease, head, height)
	if err != nil {
		return CompletedTask{}, err
	}
	claimV3, err := nex.SignTaskClaimV3(l.planner.Identity, nex.TaskClaimV3{
		GoalID:             l.goalID,
		TaskID:             a.Lease.TaskID,
		AuthorityID:        l.planner.Public.ID(),
		WorkerID:           a.Worker.Public.ID(),
		RequestID:          a.Lease.RequestID,
		ProtocolID:         a.Lease.ProtocolID,
		SpecDigest:         a.SpecDigest,
		ExpectedGeneration: a.Lease.Generation - 1,
		Generation:         a.Lease.Generation,
		LeaseUntilHeight:   a.Lease.LeaseUntilHeight,
	})
	if err != nil {
		return CompletedTask{}, err
	}
	handoff, err := l.tasks.ExportHandoffV3(claimV3, res.Head, nex.TrustedSoDContextV3{})
	if err != nil {
		return CompletedTask{}, err
	}
	wire, err := json.Marshal(handoff)
	if err != nil {
		return CompletedTask{}, err
	}
	return CompletedTask{
		Name:        name,
		Task:        a.Task,
		AuthorityID: l.planner.Public.ID(),
		Result:      res,
		Artifact:    out,
		HandoffJSON: wire,
	}, nil
}

// CreateAccord initializes a native V3 PublicAccordV3 in the ledger.
func (l *RunLedger) CreateAccord(spec nex.PublicAccordV3Spec) (string, error) {
	acc, err := nex.NewPublicAccordV3(spec)
	if err != nil {
		return "", err
	}
	l.accordMu.Lock()
	defer l.accordMu.Unlock()
	l.openAccords[spec.AccordID] = acc
	l.accordSpecs[spec.AccordID] = spec
	return spec.AccordID, nil
}

func (l *RunLedger) getAccord(accordID string) (*nex.PublicAccordV3, nex.PublicAccordV3Spec, error) {
	l.accordMu.Lock()
	defer l.accordMu.Unlock()
	acc, ok := l.openAccords[accordID]
	if !ok {
		return nil, nex.PublicAccordV3Spec{}, fmt.Errorf("unknown open accord %q", accordID)
	}
	return acc, l.accordSpecs[accordID], nil
}

// AttestHandoff decodes a wire TaskHandoffV3 and attests it to an Accord evidence slot.
func (l *RunLedger) AttestHandoff(accordID, evidenceID string, height uint64, handoffJSON []byte) error {
	var handoff nex.TaskHandoffV3
	if err := json.Unmarshal(handoffJSON, &handoff); err != nil {
		return err
	}
	acc, _, err := l.getAccord(accordID)
	if err != nil {
		return err
	}
	_, err = acc.AttestEvidence(l.planner.Identity, nex.AttestPayload{
		EvidenceID: evidenceID,
		HandoffV3:  &handoff,
	}, height)
	return err
}

// CastBallot signs and commits one reviewer ballot covering choices. Safe for
// concurrent reviewer goroutines.
func (l *RunLedger) CastBallot(
	accordID string,
	voter Actor,
	choices map[string]nex.BallotPosition,
	rationale string,
	castAt int64,
) error {
	acc, spec, err := l.getAccord(accordID)
	if err != nil {
		return err
	}
	ballot, err := nex.SignPublicAccordV3Ballot(
		voter.Identity, spec, acc.ProposalStateDigest(), 1,
		choices, nex.Hash(rationale), castAt,
	)
	if err != nil {
		return err
	}
	return acc.CastBallot(ballot)
}

// CastVeto signs and commits one bounded evidence-cited veto on optionID.
func (l *RunLedger) CastVeto(
	accordID string,
	voter Actor,
	optionID, reason string,
	evidenceIDs []string,
	vetoedAt int64,
) error {
	acc, spec, err := l.getAccord(accordID)
	if err != nil {
		return err
	}
	veto, err := nex.SignPublicAccordV3Veto(
		voter.Identity, spec, acc.ProposalStateDigest(),
		optionID, nex.Hash(reason), evidenceIDs, vetoedAt,
	)
	if err != nil {
		return err
	}
	return acc.CastVeto(veto)
}

// ResolveAccord resolves the Accord at resolvedAt, persists the verified V3
// bundle in the encrypted AccordV3Store, and exports canonical signed JSON bytes.
func (l *RunLedger) ResolveAccord(accordID, reason string, resolvedAt int64) (string, []byte, error) {
	acc, _, err := l.getAccord(accordID)
	if err != nil {
		return "", nil, err
	}
	out, err := acc.Resolve(l.planner.Identity, nex.Hash(reason), resolvedAt)
	if err != nil {
		return "", nil, err
	}
	exportBundle := nex.NewV3PublicAccordExportBundle(acc.Bundle())
	if _, err := l.accords.PutVerified(exportBundle, nex.TrustedSoDContextV3{}); err != nil {
		return "", nil, err
	}
	wire, err := l.accords.ExportSignedBytes(accordID)
	if err != nil {
		return "", nil, err
	}
	return out.Head, wire, nil
}

// RecordAccordGate offline-verifies wireJSON via nex.VerifyV3AccordBundle and
// records the terminal GateResolution on gateID in CoordinationStore.
func (l *RunLedger) RecordAccordGate(gateID string, wireJSON []byte, expectedAccordID, expectedHead string) (nex.V3AccordVerifiedResult, nex.GateResolution, error) {
	bundle, err := nex.DecodeV3AccordExportBundleStrict(wireJSON)
	if err != nil {
		return nex.V3AccordVerifiedResult{}, nex.GateResolution{}, err
	}
	verified, err := nex.VerifyV3AccordBundle(bundle, expectedAccordID, expectedHead, nex.TrustedSoDContextV3{})
	if err != nil {
		return nex.V3AccordVerifiedResult{}, nex.GateResolution{}, err
	}
	res, err := l.tasks.RecordAccord(l.goalID, gateID, bundle, expectedHead, nex.TrustedSoDContextV3{})
	if err != nil {
		return nex.V3AccordVerifiedResult{}, nex.GateResolution{}, err
	}
	return verified, res, nil
}
