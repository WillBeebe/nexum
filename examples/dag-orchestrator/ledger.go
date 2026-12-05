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

	"github.com/WillBeebe/nexum/v2/nex"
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

// TaskAttempt tracks one generation-fenced lease and its ProtocolV2 specification.
type TaskAttempt struct {
	Task           nex.TaskSpec
	Lease          nex.TaskLease
	Spec           nex.ProtocolSpec
	Worker         Actor
	Witness        Actor
	Claim          nex.ClaimRequest
	ClaimSignature []byte
}

// CompletedTask pairs a finalized coordination outcome with its wire-portable
// TaskHandoff JSON and raw artifact payload for offline verification between waves.
type CompletedTask struct {
	Name        string
	Task        nex.TaskSpec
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
// nex.VerifyTaskHandoff against independently pinned (TaskID, Hash(Result)),
// then verifies the raw artifact bytes against the committed SHA-256 digest.
func (c CompletedTask) VerifyOffline(inputName string) (nex.NamedArtifact, error) {
	var handoff nex.TaskHandoff
	if err := json.Unmarshal(c.HandoffJSON, &handoff); err != nil {
		return nex.NamedArtifact{}, fmt.Errorf("decode handoff for %q: %w", c.Name, err)
	}
	verified, err := nex.VerifyTaskHandoff(handoff, c.Task.ID(), nex.Hash(c.Result))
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

// RunLedger wraps Nexum's four encrypted local stores (GoalStore, ProtocolStore,
// CoordinationStore, and AccordStore) for an in-process single-host multi-agent
// DAG orchestrator.
//
// It centralizes plan revisions, generation-fenced lease claims, ProtocolV2
// transitions (accepted, rejected, and incomplete closeouts), offline handoff
// verification, and serialized Accord commits for concurrent reviewers.
type RunLedger struct {
	goalID  string
	planner Actor

	goals     *nex.GoalStore
	protocols *nex.ProtocolStore
	tasks     *nex.CoordinationStore
	accords   *nex.AccordStore

	planMu   sync.Mutex
	planHead string

	accordMu sync.Mutex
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
		goalID:    goalID,
		planner:   planner,
		goals:     goals,
		protocols: protocols,
		tasks:     tasks,
		accords:   accords,
		planHead:  goalID,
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
		goalID:    goalID,
		planner:   planner,
		goals:     goals,
		protocols: protocols,
		tasks:     tasks,
		accords:   accords,
		planHead:  plan.Head,
	}, nil
}

func openEncryptedStores(dir string, key []byte) (*nex.GoalStore, *nex.ProtocolStore, *nex.CoordinationStore, *nex.AccordStore, error) {
	goals, err := nex.OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	protocols, err := nex.OpenProtocolStore(filepath.Join(dir, "protocols"), key)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tasks, err := nex.OpenCoordinationStore(filepath.Join(dir, "coordination"), key, goals, protocols)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	accords, err := nex.OpenAccordStore(filepath.Join(dir, "accords"), key)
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

// ClaimTask creates a ProtocolV2 attempt specification and installs a
// generation-fenced TaskLease via CoordinationStore.Claim.
func (l *RunLedger) ClaimTask(task nex.TaskSpec, worker, witness Actor, expectedGen, height uint64) (TaskAttempt, error) {
	const (
		workWindow   = 8
		returnWindow = 12
		leaseWindow  = 14
	)
	grant := func(id string, who Actor, perms ...nex.ProtocolPermission) nex.RoleGrant {
		return nex.RoleGrant{
			ID:                 id,
			Actor:              who.Public.ID(),
			Label:              id,
			Scope:              task.Scope,
			Permissions:        perms,
			ExpiresAtHeight:    height + returnWindow,
			LimitsHash:         nex.Hash(task.Scope + ":" + id),
			EvidenceObligation: task.AcceptanceHash,
		}
	}
	nextGen := expectedGen + 1
	spec := nex.ProtocolSpec{
		Version:           nex.ProtocolVersionV2,
		TaskID:            task.ID(),
		Generation:        nextGen,
		Nonce:             fmt.Sprintf("%s-gen-%d", task.Nonce, nextGen),
		Purpose:           task.Purpose,
		IntendedOutcome:   task.Purpose,
		Scope:             task.Scope,
		SpecificationHash: task.SpecificationHash,
		AcceptanceHash:    task.AcceptanceHash,
		FailurePolicyHash: task.FailurePolicyHash,
		Initiator:         l.planner.Public.ID(),
		Participants:      []nex.Public{l.planner.Public, worker.Public, witness.Public},
		Roles: []nex.RoleGrant{
			grant("owner", l.planner, nex.PermitCommit, nex.PermitDecide, nex.PermitReturn),
			grant("worker", worker, nex.PermitWork, nex.PermitReturn),
			grant("witness", witness, nex.PermitReview),
		},
		WorkByHeight:      height + workWindow,
		ReturnByHeight:    height + returnWindow,
		RequiredWitnesses: []string{witness.Public.ID()},
		DissentPolicy:     "block",
		MaxEvents:         16,
		Return: nex.ReturnRequirements{
			SuccessArtifacts:   task.Outputs,
			FailureArtifacts:   task.FailureOutputs,
			AllowedDisposition: []string{nex.DispositionContinue, nex.DispositionRetry, nex.DispositionRefuse},
		},
	}
	proto, err := nex.NewProtocol(spec)
	if err != nil {
		return TaskAttempt{}, err
	}
	req := nex.ClaimRequest{
		GoalID:             l.goalID,
		TaskID:             task.ID(),
		WorkerID:           worker.Public.ID(),
		RequestID:          spec.Nonce,
		ProtocolID:         proto.View().ID,
		ExpectedGeneration: expectedGen,
		LeaseUntilHeight:   height + leaseWindow,
	}
	sig := nex.Sign(l.planner.Identity, nex.ClaimSignatureDomain, req)
	lease, err := l.tasks.Claim(req, sig, spec, height)
	if err != nil {
		return TaskAttempt{}, err
	}
	return TaskAttempt{
		Task:           task,
		Lease:          lease,
		Spec:           spec,
		Worker:         worker,
		Witness:        witness,
		Claim:          req,
		ClaimSignature: sig,
	}, nil
}

func (l *RunLedger) applyProtocol(
	a TaskAttempt,
	who Actor,
	grant, action, requestID string,
	height uint64,
	fill func(*nex.ProtocolCommand),
) (string, error) {
	scope := a.Spec.Scope
	if action == "admit" {
		scope = ""
	}
	cmd, err := l.protocols.Prepare(a.Lease.ProtocolID, who.Public.ID(), grant, scope, action, requestID, height)
	if err != nil {
		return "", err
	}
	if fill != nil {
		fill(&cmd)
	}
	return l.protocols.Apply(a.Lease.ProtocolID, cmd, nex.Sign(who.Identity, "protocol", cmd), height)
}

func (l *RunLedger) admitAndCommit(a TaskAttempt, height uint64) error {
	for i, participant := range []Actor{l.planner, a.Worker, a.Witness} {
		reqID := fmt.Sprintf("admit-%d", i+1)
		if _, err := l.applyProtocol(a, participant, "", "admit", reqID, height, nil); err != nil {
			return err
		}
	}
	_, err := l.applyProtocol(a, l.planner, "owner", "commit", "commit", height, nil)
	return err
}

// ExecuteAccepted runs the full ProtocolV2 accept lifecycle:
// admit -> commit -> report -> witness review -> resolve("accept") -> return.
func (l *RunLedger) ExecuteAccepted(
	a TaskAttempt,
	height uint64,
	inputs []nex.NamedArtifact,
	output Artifact,
	review func([]byte) error,
) (string, error) {
	if err := l.admitAndCommit(a, height); err != nil {
		return "", err
	}
	named := output.Named()
	report := nex.WorkReport{
		Outcome:    nex.WorkCompleted,
		Stage:      "produce " + output.Name,
		ReasonHash: nex.Hash(a.Spec.Purpose),
		Evidence:   []string{named.Ref.Digest},
		Manifest: &nex.EvidenceManifest{
			Inputs:     inputs,
			Outputs:    []nex.NamedArtifact{named},
			MethodHash: nex.Hash("in-process worker"),
		},
	}
	if _, err := l.applyProtocol(a, a.Worker, "worker", "report", "report", height, func(cmd *nex.ProtocolCommand) {
		cmd.Report = &report
	}); err != nil {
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
	if _, err := l.applyProtocol(a, a.Witness, "witness", "review", "review", height, func(cmd *nex.ProtocolCommand) {
		cmd.Review = &nex.WitnessReview{
			ReportHash:     nex.Hash(report),
			AssessmentHash: nex.Hash("independent witness check passed"),
		}
	}); err != nil {
		return "", err
	}
	res := &nex.Resolution{
		ReportHash: nex.Hash(report),
		Outcome:    "accept",
		ReasonHash: nex.Hash("witness approved reviewed output"),
	}
	if _, err := l.applyProtocol(a, l.planner, "owner", "resolve", "resolve", height, func(cmd *nex.ProtocolCommand) {
		cmd.Resolution = res
	}); err != nil {
		return "", err
	}
	view, err := l.protocols.View(a.Lease.ProtocolID)
	if err != nil {
		return "", err
	}
	return l.applyProtocol(a, a.Worker, "worker", "return", "return", height, func(cmd *nex.ProtocolCommand) {
		cmd.Return = &nex.ReturnManifest{
			ResolutionHash: nex.Hash(res),
			ReviewsHash:    nex.Hash(view.Reviews),
			Evidence:       report.Evidence,
			Artifacts: []nex.ReturnArtifact{{
				ID:                named.Name,
				Commitment:        named.Ref.Digest,
				ReuseRestrictions: "Verify TaskHandoff and artifact SHA-256 digest before use",
			}},
			Uncertainty:     "Verified against synthetic local fixtures only",
			SafeAssumptions: []string{"No external side effects were executed"},
			Disposition:     nex.DispositionContinue,
		}
	})
}

// ExecuteRejected runs an honest ProtocolV2 reject closeout: the worker submits
// a candidate output that fails independent witness verification, the witness
// records Dissent=true, an attempted "accept" resolution is confirmed blocked by
// DissentPolicy="block", the owner resolves "reject", and the worker returns
// the FailureOutputs diagnostic artifact with Disposition="retry".
func (l *RunLedger) ExecuteRejected(
	a TaskAttempt,
	height uint64,
	inputs []nex.NamedArtifact,
	candidate Artifact,
	diagnostic Artifact,
	review func([]byte) error,
) (head string, acceptBlocked bool, err error) {
	if err := l.admitAndCommit(a, height); err != nil {
		return "", false, err
	}
	candNamed := candidate.Named()
	report := nex.WorkReport{
		Outcome:    nex.WorkCompleted,
		Stage:      "produce " + candidate.Name,
		ReasonHash: nex.Hash(a.Spec.Purpose),
		Evidence:   []string{candNamed.Ref.Digest},
		Manifest: &nex.EvidenceManifest{
			Inputs:     inputs,
			Outputs:    []nex.NamedArtifact{candNamed},
			MethodHash: nex.Hash("in-process worker"),
		},
	}
	if _, err := l.applyProtocol(a, a.Worker, "worker", "report", "report", height, func(cmd *nex.ProtocolCommand) {
		cmd.Report = &report
	}); err != nil {
		return "", false, err
	}
	if err := candNamed.Ref.Verify(bytes.NewReader(candidate.Content)); err != nil {
		return "", false, err
	}
	reviewErr := review(candidate.Content)
	if reviewErr == nil {
		return "", false, errors.New("expected witness review to detect defect for rejected closeout")
	}
	if _, err := l.applyProtocol(a, a.Witness, "witness", "review", "review", height, func(cmd *nex.ProtocolCommand) {
		cmd.Review = &nex.WitnessReview{
			ReportHash:     nex.Hash(report),
			AssessmentHash: nex.Hash(reviewErr.Error()),
			Dissent:        true,
		}
	}); err != nil {
		return "", false, err
	}

	// Confirm DissentPolicy="block" prevents resolving "accept" over witness dissent.
	_, blockedErr := l.applyProtocol(a, l.planner, "owner", "resolve", "resolve-blocked", height, func(cmd *nex.ProtocolCommand) {
		cmd.Resolution = &nex.Resolution{
			ReportHash: nex.Hash(report),
			Outcome:    "accept",
			ReasonHash: nex.Hash("attempt accept despite witness dissent"),
		}
	})
	if !errors.Is(blockedErr, nex.ErrProtocolEvidence) {
		return "", false, fmt.Errorf("accept over witness dissent got %v, want ErrProtocolEvidence", blockedErr)
	}

	res := &nex.Resolution{
		ReportHash: nex.Hash(report),
		Outcome:    "reject",
		ReasonHash: nex.Hash("witness dissented: " + reviewErr.Error()),
	}
	if _, err := l.applyProtocol(a, l.planner, "owner", "resolve", "resolve-reject", height, func(cmd *nex.ProtocolCommand) {
		cmd.Resolution = res
	}); err != nil {
		return "", true, err
	}
	view, err := l.protocols.View(a.Lease.ProtocolID)
	if err != nil {
		return "", true, err
	}
	diagNamed := diagnostic.Named()
	evidence := append([]string(nil), report.Evidence...)
	if diagNamed.Ref.Digest != candNamed.Ref.Digest {
		evidence = append(evidence, diagNamed.Ref.Digest)
	}
	head, err = l.applyProtocol(a, a.Worker, "worker", "return", "return-reject", height, func(cmd *nex.ProtocolCommand) {
		cmd.Return = &nex.ReturnManifest{
			ResolutionHash: nex.Hash(res),
			ReviewsHash:    nex.Hash(view.Reviews),
			Evidence:       evidence,
			Artifacts: []nex.ReturnArtifact{{
				ID:                diagNamed.Name,
				Commitment:        diagNamed.Ref.Digest,
				ReuseRestrictions: "Failure diagnostic only; do not treat as accepted output",
			}},
			Uncertainty:     "Attempt failed independent witness review; diagnostic preserved for retry or triage",
			SafeAssumptions: []string{"No unreviewed output was promoted"},
			Disposition:     nex.DispositionRetry,
		}
	})
	return head, true, err
}

// ExecuteIncomplete runs an honest ProtocolV2 deadline closeout when a required
// witness is unavailable at ReturnByHeight, preserving the worker's partial artifact.
func (l *RunLedger) ExecuteIncomplete(
	a TaskAttempt,
	height uint64,
	inputs []nex.NamedArtifact,
	partial Artifact,
) (string, error) {
	if err := l.admitAndCommit(a, height); err != nil {
		return "", err
	}
	named := partial.Named()
	report := nex.WorkReport{
		Outcome:    nex.WorkCompleted,
		Stage:      "produce " + partial.Name,
		ReasonHash: nex.Hash(a.Spec.Purpose),
		Evidence:   []string{named.Ref.Digest},
		Manifest: &nex.EvidenceManifest{
			Inputs:     inputs,
			Outputs:    []nex.NamedArtifact{named},
			MethodHash: nex.Hash("in-process worker"),
		},
	}
	if _, err := l.applyProtocol(a, a.Worker, "worker", "report", "report", height, func(cmd *nex.ProtocolCommand) {
		cmd.Report = &report
	}); err != nil {
		return "", err
	}
	return l.applyProtocol(a, l.planner, "owner", "incomplete", "incomplete", a.Spec.ReturnByHeight, func(cmd *nex.ProtocolCommand) {
		cmd.Incomplete = &nex.IncompleteReturn{
			ReasonHash: nex.Hash("required witness unavailable at return deadline"),
			Evidence:   report.Evidence,
			Artifacts:  []nex.NamedArtifact{named},
		}
	})
}

// FinalizeAndExport finalizes a terminal attempt in CoordinationStore and
// exports a wire-portable JSON TaskHandoff bundle.
func (l *RunLedger) FinalizeAndExport(name string, a TaskAttempt, head string, height uint64, out Artifact) (CompletedTask, error) {
	res, err := l.tasks.Finalize(a.Lease, head, height)
	if err != nil {
		return CompletedTask{}, err
	}
	handoff, err := l.tasks.ExportHandoff(a.Claim, a.ClaimSignature)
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
		Result:      res,
		Artifact:    out,
		HandoffJSON: wire,
	}, nil
}

// CreateAccord persists a new AccordSpec in the encrypted AccordStore.
func (l *RunLedger) CreateAccord(spec nex.AccordSpec) (string, error) {
	return l.accords.Create(spec)
}

func (l *RunLedger) applyAccord(
	accordID, scope string,
	who Actor,
	grantID, action, requestID string,
	height uint64,
	fill func(*nex.AccordCommand),
) (string, error) {
	l.accordMu.Lock()
	defer l.accordMu.Unlock()

	cmd, err := l.accords.Prepare(accordID, who.Public.ID(), grantID, scope, action, requestID, height)
	if err != nil {
		return "", err
	}
	if fill != nil {
		fill(&cmd)
	}
	sig, err := nex.SignAccordCommand(who.Identity, cmd)
	if err != nil {
		return "", err
	}
	return l.accords.Apply(accordID, cmd, sig, height)
}

// AttestHandoff decodes a wire TaskHandoff and attests it to an Accord evidence slot.
func (l *RunLedger) AttestHandoff(accordID, scope, grantID, requestID, evidenceID string, height uint64, handoffJSON []byte) (string, error) {
	var handoff nex.TaskHandoff
	if err := json.Unmarshal(handoffJSON, &handoff); err != nil {
		return "", err
	}
	return l.applyAccord(accordID, scope, l.planner, grantID, "attest", requestID, height, func(cmd *nex.AccordCommand) {
		cmd.Attest = &nex.AttestPayload{
			EvidenceID: evidenceID,
			Handoff:    &handoff,
		}
	})
}

// CastVote signs and commits one reviewer ballot on optionID. Safe for concurrent
// reviewer goroutines: commits are serialized cleanly against the advancing head.
func (l *RunLedger) CastVote(
	accordID, scope string,
	voter Actor,
	grantID, requestID, optionID string,
	pos nex.BallotPosition,
	rationale string,
	height uint64,
) (string, error) {
	return l.applyAccord(accordID, scope, voter, grantID, "vote", requestID, height, func(cmd *nex.AccordCommand) {
		cmd.Vote = &nex.VotePayload{
			OptionID:      optionID,
			Position:      pos,
			RationaleHash: nex.Hash(rationale),
		}
	})
}

// CastVeto signs and commits one bounded evidence-cited veto on optionID.
func (l *RunLedger) CastVeto(
	accordID, scope string,
	voter Actor,
	grantID, requestID, optionID, reason string,
	evidenceIDs []string,
	height uint64,
) (string, error) {
	return l.applyAccord(accordID, scope, voter, grantID, "veto", requestID, height, func(cmd *nex.AccordCommand) {
		cmd.Veto = &nex.VetoPayload{
			OptionID:    optionID,
			ReasonHash:  nex.Hash(reason),
			EvidenceIDs: evidenceIDs,
		}
	})
}

// ResolveAccord resolves the Accord at height and exports its portable JSON bundle.
func (l *RunLedger) ResolveAccord(accordID, scope, grantID, requestID, reason string, height uint64) (string, []byte, error) {
	head, err := l.applyAccord(accordID, scope, l.planner, grantID, "resolve", requestID, height, func(cmd *nex.AccordCommand) {
		cmd.Resolve = &nex.ResolvePayload{ReasonHash: nex.Hash(reason)}
	})
	if err != nil {
		return "", nil, err
	}
	bundle, err := l.accords.Export(accordID)
	if err != nil {
		return "", nil, err
	}
	wire, err := json.Marshal(bundle)
	if err != nil {
		return "", nil, err
	}
	return head, wire, nil
}

// RecordAccordGate offline-verifies wireJSON via nex.VerifyAccordBundle and
// records the terminal GateResolution on gateID in CoordinationStore.
func (l *RunLedger) RecordAccordGate(gateID string, wireJSON []byte, expectedAccordID, expectedHead string) (nex.AccordView, nex.GateResolution, error) {
	var bundle nex.AccordBundle
	if err := json.Unmarshal(wireJSON, &bundle); err != nil {
		return nex.AccordView{}, nex.GateResolution{}, err
	}
	view, err := nex.VerifyAccordBundle(bundle, expectedAccordID, expectedHead)
	if err != nil {
		return nex.AccordView{}, nex.GateResolution{}, err
	}
	res, err := l.tasks.RecordAccord(l.goalID, gateID, bundle, expectedHead)
	if err != nil {
		return nex.AccordView{}, nex.GateResolution{}, err
	}
	return view, res, nil
}
