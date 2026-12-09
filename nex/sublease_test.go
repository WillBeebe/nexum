package nex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

type subleaseWorld struct {
	owner     Identity
	ownerPub  Public
	goals     *GoalStore
	attempts  *ProtocolStore
	tasks     *CoordinationStore
	goalID    string
	goalHead  string
	planCount int
}

func newSubleaseWorld(t *testing.T) *subleaseWorld {
	t.Helper()
	owner, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, err := owner.Public()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key := bytes.Repeat([]byte{73}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := OpenProtocolStore(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}
	goalID, err := goals.Create(GoalSpec{
		Nonce:                "sublease-goal",
		Purpose:              "Verify kernel-enforced attenuated subleases",
		ConstraintsHash:      Hash("sublease-constraints"),
		CompletionPolicyHash: Hash("sublease-policy"),
		Planners:             []Public{ownerPub},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &subleaseWorld{
		owner:    owner,
		ownerPub: ownerPub,
		goals:    goals,
		attempts: attempts,
		tasks:    tasks,
		goalID:   goalID,
		goalHead: goalID,
	}
}

func newSubleaseActor(t *testing.T) (Identity, Public) {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func (w *subleaseWorld) addTask(t *testing.T, nonce, scope string) TaskSpec {
	t.Helper()
	w.planCount++
	task := TaskSpec{
		GoalID:            w.goalID,
		Nonce:             nonce,
		Purpose:           "Execute " + nonce,
		Scope:             scope,
		SpecificationHash: Hash("spec:" + nonce),
		AcceptanceHash:    Hash("acc:" + nonce),
		FailurePolicyHash: Hash("fail:" + nonce),
		Authority:         w.ownerPub,
		Outputs:           []string{"answer"},
		FailureOutputs:    []string{"failure"},
	}
	rev := PlanRevision{
		GoalID:    w.goalID,
		Head:      w.goalHead,
		Planner:   w.ownerPub.ID(),
		RequestID: fmt.Sprintf("plan-%d-%s", w.planCount, nonce),
		Tasks:     []TaskSpec{task},
	}
	head, err := w.goals.Apply(rev, Sign(w.owner, PlanSignatureDomain, rev))
	if err != nil {
		t.Fatalf("goals.Apply(%s): %v", nonce, err)
	}
	w.goalHead = head
	return task
}

func (w *subleaseWorld) buildSpec(task TaskSpec, workerPub, witnessPub, deciderPub Public, generation uint64) ProtocolSpec {
	participants := []Public{w.ownerPub}
	addPart := func(p Public) {
		for _, existing := range participants {
			if existing.ID() == p.ID() {
				return
			}
		}
		participants = append(participants, p)
	}
	addPart(workerPub)
	addPart(witnessPub)
	addPart(deciderPub)

	roles := []RoleGrant{
		{
			ID: "owner-commit", Actor: w.ownerPub.ID(), Label: "owner", Scope: task.Scope,
			Permissions:     []ProtocolPermission{PermitCommit, PermitReturn},
			ExpiresAtHeight: 40, LimitsHash: Hash("owner-limits"), EvidenceObligation: Hash("ev"),
		},
		{
			ID: "worker", Actor: workerPub.ID(), Label: "worker", Scope: task.Scope,
			Permissions:     []ProtocolPermission{PermitWork, PermitReturn},
			ExpiresAtHeight: 40, LimitsHash: Hash("worker-limits"), EvidenceObligation: Hash("ev"),
		},
		{
			ID: "witness", Actor: witnessPub.ID(), Label: "witness", Scope: task.Scope,
			Permissions:     []ProtocolPermission{PermitReview},
			ExpiresAtHeight: 40, LimitsHash: Hash("witness-limits"), EvidenceObligation: Hash("ev"),
		},
		{
			ID: "decider", Actor: deciderPub.ID(), Label: "decider", Scope: task.Scope,
			Permissions:     []ProtocolPermission{PermitDecide, PermitReturn},
			ExpiresAtHeight: 40, LimitsHash: Hash("decider-limits"), EvidenceObligation: Hash("ev"),
		},
	}
	return ProtocolSpec{
		Version:           ProtocolVersionV2,
		Nonce:             fmt.Sprintf("attempt-%s-g%d", task.Nonce, generation),
		Purpose:           task.Purpose,
		IntendedOutcome:   "Verified deliverable",
		Scope:             task.Scope,
		SpecificationHash: task.SpecificationHash,
		AcceptanceHash:    task.AcceptanceHash,
		FailurePolicyHash: task.FailurePolicyHash,
		Initiator:         w.ownerPub.ID(),
		Participants:      participants,
		Roles:             roles,
		WorkByHeight:      20,
		ReturnByHeight:    40,
		RequiredWitnesses: []string{witnessPub.ID()},
		DissentPolicy:     "block_fast",
		Return: ReturnRequirements{
			SuccessArtifacts:   []string{"answer"},
			FailureArtifacts:   []string{"failure"},
			AllowedDisposition: []string{"continue", "retry", "refuse"},
			AllowSuccessors:    true,
		},
		MaxEvents:  32,
		TaskID:     task.ID(),
		Generation: generation,
	}
}

func (w *subleaseWorld) completeAttempt(t *testing.T, spec ProtocolSpec, workerID, witnessID, deciderID Identity, content string) (ProtocolView, ProtocolBundle) {
	t.Helper()
	p, err := NewProtocol(spec)
	if err != nil {
		t.Fatalf("NewProtocol: %v", err)
	}
	pid := p.View().ID
	var h uint64 = 1
	apply := func(actor Identity, grant, scope, action, reqID string, fill func(*ProtocolCommand)) {
		t.Helper()
		pub, err := actor.Public()
		if err != nil {
			t.Fatal(err)
		}
		cmd := p.Prepare(pub.ID(), grant, scope, action, reqID, h)
		if fill != nil {
			fill(&cmd)
		}
		sig := Sign(actor, "protocol", cmd)
		if _, err := p.Apply(cmd, sig, h); err != nil {
			t.Fatalf("p.Apply(%s/%s): %v", action, reqID, err)
		}
		if _, err := w.attempts.Apply(pid, cmd, sig, h); err != nil {
			t.Fatalf("attempts.Apply(%s/%s): %v", action, reqID, err)
		}
		h++
	}

	identities := map[string]Identity{
		w.ownerPub.ID(): w.owner,
	}
	for _, id := range []Identity{workerID, witnessID, deciderID} {
		pub, _ := id.Public()
		identities[pub.ID()] = id
	}
	for i, part := range spec.Participants {
		apply(identities[part.ID()], "", "", "admit", fmt.Sprintf("admit-%d", i), nil)
	}
	apply(w.owner, "owner-commit", spec.Scope, "commit", "commit", nil)

	ref := testArtifactRef(content)
	apply(workerID, "worker", spec.Scope, "report", "report", func(c *ProtocolCommand) {
		c.Report = &WorkReport{
			Outcome:    WorkCompleted,
			Stage:      "work",
			ReasonHash: Hash("done"),
			Evidence:   []string{ref.Digest},
			Manifest: &EvidenceManifest{
				MethodHash: Hash("method"),
				Outputs:    []NamedArtifact{{Name: "answer", Ref: ref}},
			},
		}
	})
	apply(witnessID, "witness", spec.Scope, "review", "review", func(c *ProtocolCommand) {
		c.Review = &WitnessReview{
			ReportHash:     Hash(p.View().Report),
			AssessmentHash: Hash("verified"),
			Dissent:        false,
		}
	})
	apply(deciderID, "decider", spec.Scope, "resolve", "resolve", func(c *ProtocolCommand) {
		c.Resolution = &Resolution{
			ReportHash: Hash(p.View().Report),
			Outcome:    "accept",
			ReasonHash: Hash("accepted"),
		}
	})
	apply(workerID, "worker", spec.Scope, "return", "return", func(c *ProtocolCommand) {
		v := p.View()
		c.Return = &ReturnManifest{
			ResolutionHash:  Hash(v.Resolution),
			ReviewsHash:     Hash(v.Reviews),
			Evidence:        []string{ref.Digest},
			Uncertainty:     "bounded",
			SafeAssumptions: []string{"verified"},
			Artifacts:       []ReturnArtifact{{ID: "answer", Commitment: ref.Digest, ReuseRestrictions: "cite"}},
			Disposition:     "continue",
		}
	})
	return p.View(), p.Bundle()
}

func TestSubLeaseV24BackwardCompatibility(t *testing.T) {
	w := newSubleaseWorld(t)
	workerID, workerPub := newSubleaseActor(t)
	witnessID, witnessPub := newSubleaseActor(t)
	task := w.addTask(t, "v24-compat", "compat/v24")
	spec := w.buildSpec(task, workerPub, witnessPub, w.ownerPub, 1)
	p, err := NewProtocol(spec)
	if err != nil {
		t.Fatal(err)
	}

	req := ClaimRequest{
		GoalID:             w.goalID,
		TaskID:             task.ID(),
		WorkerID:           workerPub.ID(),
		RequestID:          "v24-req",
		ProtocolID:         p.View().ID,
		ExpectedGeneration: 0,
		LeaseUntilHeight:   41,
	}

	// Exact byte-for-byte JSON parity with legacy v2.4 ClaimRequest & TaskLease.
	type legacyClaimRequest struct {
		GoalID, TaskID, WorkerID, RequestID, ProtocolID string
		ExpectedGeneration, LeaseUntilHeight            uint64
		ResolvedDependencies                            []TaskDependency `json:"resolved_dependencies,omitempty"`
	}
	type legacyTaskLease struct {
		GoalID, TaskID, ProtocolID, WorkerID, RequestID string
		Generation, LeaseUntilHeight                    uint64
	}
	legacyReq := legacyClaimRequest{
		GoalID: req.GoalID, TaskID: req.TaskID, WorkerID: req.WorkerID,
		RequestID: req.RequestID, ProtocolID: req.ProtocolID,
		ExpectedGeneration: req.ExpectedGeneration, LeaseUntilHeight: req.LeaseUntilHeight,
	}
	rawNew, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rawLegacy, err := json.Marshal(legacyReq)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawNew, rawLegacy) {
		t.Fatalf("v2.4 ClaimRequest JSON drifted:\n new:    %s\n legacy: %s", rawNew, rawLegacy)
	}
	if Hash(req) != Hash(legacyReq) {
		t.Fatal("v2.4 ClaimRequest hash drifted")
	}

	sig := Sign(w.owner, ClaimSignatureDomain, req)
	lease, err := w.tasks.Claim(req, sig, spec, 1)
	if err != nil {
		t.Fatalf("v2.4 Claim: %v", err)
	}
	if lease.ParentLease != nil || lease.Envelope != nil {
		t.Fatalf("v2.4 TaskLease unexpectedly populated sublease fields: %+v", lease)
	}
	legacyLease := legacyTaskLease{
		GoalID: lease.GoalID, TaskID: lease.TaskID, ProtocolID: lease.ProtocolID,
		WorkerID: lease.WorkerID, RequestID: lease.RequestID,
		Generation: lease.Generation, LeaseUntilHeight: lease.LeaseUntilHeight,
	}
	rawLeaseNew, _ := json.Marshal(lease)
	rawLeaseLegacy, _ := json.Marshal(legacyLease)
	if !bytes.Equal(rawLeaseNew, rawLeaseLegacy) {
		t.Fatalf("v2.4 TaskLease JSON drifted:\n new:    %s\n legacy: %s", rawLeaseNew, rawLeaseLegacy)
	}
	if Hash(lease) != Hash(legacyLease) {
		t.Fatal("v2.4 TaskLease hash drifted")
	}

	view, _ := w.completeAttempt(t, spec, workerID, witnessID, w.owner, "v2.4 deliverable")
	res, err := w.tasks.Finalize(lease, view.Head, view.Height)
	if err != nil {
		t.Fatalf("v2.4 Finalize: %v", err)
	}
	ho, err := w.tasks.ExportHandoff(req, sig)
	if err != nil {
		t.Fatalf("v2.4 ExportHandoff: %v", err)
	}
	wire, err := json.Marshal(ho)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte(`"parent_lease"`)) || bytes.Contains(wire, []byte(`"attenuated_envelope"`)) {
		t.Fatalf("v2.4 TaskHandoff unexpectedly serialized sublease keys: %s", wire)
	}
	var decoded TaskHandoff
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyTaskHandoff(decoded, task.ID(), Hash(res))
	if err != nil || !reflect.DeepEqual(verified, res) {
		t.Fatalf("v2.4 VerifyTaskHandoff got %+v err=%v", verified, err)
	}
}

func TestSubLeaseValidNarrowedLifecycleAndChain(t *testing.T) {
	w := newSubleaseWorld(t)
	wRoot, wRootPub := newSubleaseActor(t)
	wL1, wL1Pub := newSubleaseActor(t)
	wL2, wL2Pub := newSubleaseActor(t)
	wit1, wit1Pub := newSubleaseActor(t)
	wit2, wit2Pub := newSubleaseActor(t)
	decider, deciderPub := newSubleaseActor(t)

	// Level 0 (root) lease with initial AttenuatedEnvelope.
	rootTask := w.addTask(t, "root", "sublease/root")
	rootSpec := w.buildSpec(rootTask, wRootPub, wit1Pub, deciderPub, 1)
	rootProto, err := NewProtocol(rootSpec)
	if err != nil {
		t.Fatal(err)
	}
	rootEnv := &AttenuatedEnvelope{
		PathPrefixes:   []string{"nex/", "internal"},
		MaxBudgetUnits: 1000,
		MaxDepth:       3,
		CurrentDepth:   0,
	}
	rootReq := ClaimRequest{
		GoalID: w.goalID, TaskID: rootTask.ID(), WorkerID: wRootPub.ID(),
		RequestID: "claim-root", ProtocolID: rootProto.View().ID,
		LeaseUntilHeight: 41, Envelope: rootEnv,
	}
	rootSig := Sign(w.owner, ClaimSignatureDomain, rootReq)
	rootLease, err := w.tasks.Claim(rootReq, rootSig, rootSpec, 1)
	if err != nil {
		t.Fatalf("root Claim: %v", err)
	}
	// Idempotent resend returns deep-equal lease.
	rootRetry, err := w.tasks.Claim(rootReq, rootSig, rootSpec, 2)
	if err != nil || !TaskLeasesEqual(rootLease, rootRetry) {
		t.Fatalf("root idempotent Claim got %+v err=%v", rootRetry, err)
	}

	// Level 1 sublease derived from root, narrowing paths/budget while reusing wit1 (inherit_verifiers=true).
	l1Task := w.addTask(t, "child-l1", "sublease/l1")
	l1Spec := w.buildSpec(l1Task, wL1Pub, wit1Pub, deciderPub, 1)
	l1Proto, err := NewProtocol(l1Spec)
	if err != nil {
		t.Fatal(err)
	}
	l1ParentRef, err := DeriveParentLeaseRef(rootLease, []string{wit1Pub.ID()})
	if err != nil {
		t.Fatalf("DeriveParentLeaseRef(root): %v", err)
	}
	l1Env, err := NarrowAttenuatedEnvelope(rootLease.Envelope, []string{"nex/coordination.go", "internal/he"}, 500, 3)
	if err != nil {
		t.Fatalf("NarrowAttenuatedEnvelope(root->l1): %v", err)
	}
	if l1Env.CurrentDepth != 1 || l1Env.ParentMaxDepth != 3 || l1Env.ParentMaxBudgetUnits != 1000 {
		t.Fatalf("unexpected l1 envelope: %+v", l1Env)
	}
	l1Req := ClaimRequest{
		GoalID: w.goalID, TaskID: l1Task.ID(), WorkerID: wL1Pub.ID(),
		RequestID: "claim-l1", ProtocolID: l1Proto.View().ID,
		LeaseUntilHeight: 41, ParentLease: l1ParentRef, Envelope: l1Env,
	}
	l1Sig := Sign(w.owner, ClaimSignatureDomain, l1Req)
	l1Lease, err := w.tasks.Claim(l1Req, l1Sig, l1Spec, 1)
	if err != nil {
		t.Fatalf("l1 Claim: %v", err)
	}
	if err := VerifySubLeaseChain(rootLease, l1Lease, []string{wit1Pub.ID()}); err != nil {
		t.Fatalf("VerifySubLeaseChain(root->l1): %v", err)
	}

	// Mutating returned l1Lease must NOT corrupt store state.
	l1Mut := cloneTaskLease(l1Lease)
	l1Mut.Envelope.PathPrefixes[0] = "MUTATED"
	storedL1, err := w.tasks.Current(w.goalID, l1Task.ID())
	if err != nil || !TaskLeasesEqual(storedL1, l1Lease) {
		t.Fatalf("store Current mutated or mismatched: %+v err=%v", storedL1, err)
	}

	// Level 2 grandchild sublease derived from L1, further narrowing MaxDepth 3->2 and adding wit2.
	l2Task := w.addTask(t, "grandchild-l2", "sublease/l2")
	l2Spec := w.buildSpec(l2Task, wL2Pub, wit2Pub, deciderPub, 1)
	l2Proto, err := NewProtocol(l2Spec)
	if err != nil {
		t.Fatal(err)
	}
	l2ParentRef, err := DeriveParentLeaseRef(l1Lease, []string{wit1Pub.ID()})
	if err != nil {
		t.Fatalf("DeriveParentLeaseRef(l1): %v", err)
	}
	l2Env, err := NarrowAttenuatedEnvelope(l1Lease.Envelope, []string{"nex/coordination.go"}, 250, 2)
	if err != nil {
		t.Fatalf("NarrowAttenuatedEnvelope(l1->l2): %v", err)
	}
	if l2Env.CurrentDepth != 2 || l2Env.MaxDepth != 2 || l2Env.ParentMaxDepth != 3 {
		t.Fatalf("unexpected l2 envelope: %+v", l2Env)
	}
	l2Req := ClaimRequest{
		GoalID: w.goalID, TaskID: l2Task.ID(), WorkerID: wL2Pub.ID(),
		RequestID: "claim-l2", ProtocolID: l2Proto.View().ID,
		LeaseUntilHeight: 41, ParentLease: l2ParentRef, Envelope: l2Env,
	}
	l2Sig := Sign(w.owner, ClaimSignatureDomain, l2Req)
	l2Lease, err := w.tasks.Claim(l2Req, l2Sig, l2Spec, 1)
	if err != nil {
		t.Fatalf("l2 Claim: %v", err)
	}
	if err := VerifySubLeaseChain(l1Lease, l2Lease, []string{wit1Pub.ID()}); err != nil {
		t.Fatalf("VerifySubLeaseChain(l1->l2): %v", err)
	}

	// Leaf L2 at CurrentDepth == MaxDepth == 2 cannot narrow further.
	if _, err := NarrowAttenuatedEnvelope(l2Lease.Envelope, []string{"nex/coordination.go"}, 100, 2); !errors.Is(err, ErrSubLease) {
		t.Fatalf("expected ErrSubLease spawning past leaf max_depth, got %v", err)
	}

	// Complete, finalize (including idempotent retry), export, JSON round-trip, and VerifyTaskHandoff on L2.
	l2View, _ := w.completeAttempt(t, l2Spec, wL2, wit2, decider, "l2 verified output")
	l2Res, err := w.tasks.Finalize(l2Lease, l2View.Head, l2View.Height)
	if err != nil {
		t.Fatalf("l2 Finalize: %v", err)
	}
	l2ResRetry, err := w.tasks.Finalize(cloneTaskLease(l2Lease), l2View.Head, l2View.Height)
	if err != nil || !reflect.DeepEqual(l2ResRetry, l2Res) {
		t.Fatalf("l2 Finalize retry mismatch: %+v err=%v", l2ResRetry, err)
	}
	ho, err := w.tasks.ExportHandoff(l2Req, l2Sig)
	if err != nil {
		t.Fatalf("l2 ExportHandoff: %v", err)
	}
	wire, err := json.Marshal(ho)
	if err != nil {
		t.Fatal(err)
	}
	var decoded TaskHandoff
	if err := json.Unmarshal(wire, &decoded); err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyTaskHandoff(decoded, l2Task.ID(), Hash(l2Res))
	if err != nil || !TaskLeasesEqual(verified.Lease, l2Lease) {
		t.Fatalf("l2 VerifyTaskHandoff failed: %+v err=%v", verified, err)
	}

	// Tampering Result.Lease in TaskHandoff (stripping envelope or widening budget) fails closed even if re-pinned!
	tampered := cloneTaskHandoff(decoded)
	tampered.Result.Lease.Envelope.MaxBudgetUnits = 9999
	if _, err := VerifyTaskHandoff(tampered, l2Task.ID(), Hash(tampered.Result)); !errors.Is(err, ErrTaskHandoff) {
		t.Fatalf("VerifyTaskHandoff accepted tampered lease budget: %v", err)
	}
	stripped := cloneTaskHandoff(decoded)
	stripped.Result.Lease.Envelope = nil
	if _, err := VerifyTaskHandoff(stripped, l2Task.ID(), Hash(stripped.Result)); !errors.Is(err, ErrTaskHandoff) {
		t.Fatalf("VerifyTaskHandoff accepted stripped lease envelope: %v", err)
	}

	// Complete root & L1 as well so unused identities are exercised cleanly.
	rView, _ := w.completeAttempt(t, rootSpec, wRoot, wit1, decider, "root output")
	if _, err := w.tasks.Finalize(rootLease, rView.Head, rView.Height); err != nil {
		t.Fatalf("root Finalize: %v", err)
	}
	l1View, _ := w.completeAttempt(t, l1Spec, wL1, wit1, decider, "l1 output")
	if _, err := w.tasks.Finalize(l1Lease, l1View.Head, l1View.Height); err != nil {
		t.Fatalf("l1 Finalize: %v", err)
	}

	// Workspace root "." parent contains any valid relative path prefix.
	if !SubLeasePathContained("nex/coordination.go", ".") || SubLeasePathContained(".", "nex") {
		t.Fatal("root '.' containment invariant broken")
	}
}

func TestSubLeasePathEscapeRejection(t *testing.T) {
	w := newSubleaseWorld(t)
	_, parentWorkerPub := newSubleaseActor(t)
	workerID, workerPub := newSubleaseActor(t)
	witnessID, witnessPub := newSubleaseActor(t)
	deciderID, deciderPub := newSubleaseActor(t)

	parentRef := &ParentLeaseRef{
		ParentGoalID:     Hash("parent-goal"),
		ParentTaskID:     Hash("parent-task"),
		ParentGeneration: 1,
		ParentWorkerID:   parentWorkerPub.ID(),
		ParentProtocolID: Hash("parent-proto"),
	}

	cases := []struct {
		name   string
		parent []string
		child  []string
	}{
		{"sibling prefix spoof", []string{"nex"}, []string{"nex-evil/coordination.go"}},
		{"parent traversal mid", []string{"nex"}, []string{"nex/../secret.go"}},
		{"parent traversal leading", []string{"nex"}, []string{"../nex/coordination.go"}},
		{"parent traversal trailing", []string{"nex"}, []string{"nex/sub/.."}},
		{"bare dotdot", []string{"nex"}, []string{".."}},
		{"absolute path", []string{"nex"}, []string{"/nex/coordination.go"}},
		{"file uri", []string{"nex"}, []string{"file:///nex/coordination.go"}},
		{"windows backslash", []string{"nex"}, []string{`nex\coordination.go`}},
		{"windows drive", []string{"nex"}, []string{"C:nex/coordination.go"}},
		{"embedded dot", []string{"nex"}, []string{"nex/./coordination.go"}},
		{"leading dot slash", []string{"nex"}, []string{"./nex/coordination.go"}},
		{"double slash", []string{"nex"}, []string{"nex//coordination.go"}},
		{"double trailing slash", []string{"nex"}, []string{"nex//"}},
		{"nul byte", []string{"nex"}, []string{"nex/\x00foo"}},
		{"control char", []string{"nex"}, []string{"nex/\nfoo"}},
		{"whitespace padded", []string{"nex"}, []string{" nex/foo.go"}},
		{"escape to root dot", []string{"nex"}, []string{"."}},
		{"drop parent restriction", []string{"nex"}, nil},
		{"outside sibling dir", []string{"nex"}, []string{"adapter/outbox.go"}},
		{"duplicate child prefix", []string{"nex"}, []string{"nex/a.go", "nex/a.go"}},
		{"invalid parent prefix", []string{"../etc"}, []string{"nex/a.go"}},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task := w.addTask(t, fmt.Sprintf("path-esc-%d", i), "sublease/path")
			spec := w.buildSpec(task, workerPub, witnessPub, deciderPub, 1)
			p, err := NewProtocol(spec)
			if err != nil {
				t.Fatal(err)
			}
			env := &AttenuatedEnvelope{
				PathPrefixes:       tc.child,
				ParentPathPrefixes: tc.parent,
			}
			req := ClaimRequest{
				GoalID: w.goalID, TaskID: task.ID(), WorkerID: workerPub.ID(),
				RequestID: fmt.Sprintf("req-path-%d", i), ProtocolID: p.View().ID,
				LeaseUntilHeight: 41, ParentLease: parentRef, Envelope: env,
			}
			sig := Sign(w.owner, ClaimSignatureDomain, req)

			if _, err := w.tasks.Claim(req, sig, spec, 1); !errors.Is(err, ErrSubLease) || !errors.Is(err, ErrTaskResult) {
				t.Fatalf("Claim expected ErrSubLease+ErrTaskResult, got %v", err)
			}

			// Verify offline VerifyTaskHandoff ALSO rejects the signed bad claim fail-closed.
			if _, err := w.attempts.Create(spec); err != nil {
				t.Fatal(err)
			}
			view, bundle := w.completeAttempt(t, spec, workerID, witnessID, deciderID, "forged-path")
			badLease := TaskLease{
				GoalID: req.GoalID, TaskID: req.TaskID, ProtocolID: req.ProtocolID,
				WorkerID: req.WorkerID, RequestID: req.RequestID,
				Generation: 1, LeaseUntilHeight: req.LeaseUntilHeight,
				ParentLease: parentRef, Envelope: env,
			}
			badRes := TaskResult{Lease: badLease, Head: view.Head, Outcome: TaskAccepted}
			ho := TaskHandoff{Task: task, Claim: req, ClaimSignature: sig, Protocol: bundle, Result: badRes}
			if _, err := VerifyTaskHandoff(ho, task.ID(), Hash(badRes)); !errors.Is(err, ErrTaskHandoff) || !errors.Is(err, ErrSubLease) {
				t.Fatalf("VerifyTaskHandoff expected ErrTaskHandoff+ErrSubLease, got %v", err)
			}
		})
	}
}

func TestSubLeaseBudgetEscalationRejection(t *testing.T) {
	w := newSubleaseWorld(t)
	_, parentWorkerPub := newSubleaseActor(t)
	_, workerPub := newSubleaseActor(t)
	_, witnessPub := newSubleaseActor(t)
	_, deciderPub := newSubleaseActor(t)

	parentRef := &ParentLeaseRef{
		ParentGoalID:     Hash("parent-goal"),
		ParentTaskID:     Hash("parent-task"),
		ParentGeneration: 1,
		ParentWorkerID:   parentWorkerPub.ID(),
		ParentProtocolID: Hash("parent-proto"),
	}

	cases := []struct {
		name   string
		parent *ParentLeaseRef
		env    *AttenuatedEnvelope
	}{
		{
			name:   "budget exceeds parent cap",
			parent: parentRef,
			env:    &AttenuatedEnvelope{MaxBudgetUnits: 501, ParentMaxBudgetUnits: 500},
		},
		{
			name:   "zero budget drops parent cap",
			parent: parentRef,
			env:    &AttenuatedEnvelope{MaxBudgetUnits: 0, ParentMaxBudgetUnits: 500},
		},
		{
			name:   "root lease sets parent_max_budget_units",
			parent: nil,
			env:    &AttenuatedEnvelope{MaxBudgetUnits: 100, ParentMaxBudgetUnits: 500},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task := w.addTask(t, fmt.Sprintf("budget-%d", i), "sublease/budget")
			spec := w.buildSpec(task, workerPub, witnessPub, deciderPub, 1)
			p, err := NewProtocol(spec)
			if err != nil {
				t.Fatal(err)
			}
			req := ClaimRequest{
				GoalID: w.goalID, TaskID: task.ID(), WorkerID: workerPub.ID(),
				RequestID: fmt.Sprintf("req-budget-%d", i), ProtocolID: p.View().ID,
				LeaseUntilHeight: 41, ParentLease: tc.parent, Envelope: tc.env,
			}
			sig := Sign(w.owner, ClaimSignatureDomain, req)
			if _, err := w.tasks.Claim(req, sig, spec, 1); !errors.Is(err, ErrSubLease) || !errors.Is(err, ErrTaskResult) {
				t.Fatalf("Claim expected ErrSubLease+ErrTaskResult, got %v", err)
			}
		})
	}
}

func TestSubLeaseDepthOverflowRejection(t *testing.T) {
	w := newSubleaseWorld(t)
	_, parentWorkerPub := newSubleaseActor(t)
	_, workerPub := newSubleaseActor(t)
	_, witnessPub := newSubleaseActor(t)
	_, deciderPub := newSubleaseActor(t)

	parentRef := &ParentLeaseRef{
		ParentGoalID:     Hash("parent-goal"),
		ParentTaskID:     Hash("parent-task"),
		ParentGeneration: 1,
		ParentWorkerID:   parentWorkerPub.ID(),
		ParentProtocolID: Hash("parent-proto"),
	}

	cases := []struct {
		name   string
		parent *ParentLeaseRef
		env    *AttenuatedEnvelope
	}{
		{
			name:   "current_depth exceeds max_depth",
			parent: parentRef,
			env:    &AttenuatedEnvelope{CurrentDepth: 3, MaxDepth: 2, ParentMaxDepth: 3},
		},
		{
			name:   "max_depth exceeds parent_max_depth",
			parent: parentRef,
			env:    &AttenuatedEnvelope{CurrentDepth: 1, MaxDepth: 4, ParentMaxDepth: 3},
		},
		{
			name:   "spawn under leaf parent_max_depth 0",
			parent: parentRef,
			env:    &AttenuatedEnvelope{CurrentDepth: 1, MaxDepth: 1, ParentMaxDepth: 0},
		},
		{
			name:   "infinite depth-0 delegation bypass",
			parent: parentRef,
			env:    &AttenuatedEnvelope{CurrentDepth: 0, MaxDepth: 3, ParentMaxDepth: 3},
		},
		{
			name:   "negative current_depth",
			parent: parentRef,
			env:    &AttenuatedEnvelope{CurrentDepth: -1, MaxDepth: 2, ParentMaxDepth: 2},
		},
		{
			name:   "negative max_depth",
			parent: parentRef,
			env:    &AttenuatedEnvelope{CurrentDepth: 0, MaxDepth: -1, ParentMaxDepth: 2},
		},
		{
			name:   "root lease nonzero current_depth",
			parent: nil,
			env:    &AttenuatedEnvelope{CurrentDepth: 1, MaxDepth: 2},
		},
		{
			name:   "root lease nonzero parent_max_depth",
			parent: nil,
			env:    &AttenuatedEnvelope{CurrentDepth: 0, MaxDepth: 2, ParentMaxDepth: 2},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task := w.addTask(t, fmt.Sprintf("depth-%d", i), "sublease/depth")
			spec := w.buildSpec(task, workerPub, witnessPub, deciderPub, 1)
			p, err := NewProtocol(spec)
			if err != nil {
				t.Fatal(err)
			}
			req := ClaimRequest{
				GoalID: w.goalID, TaskID: task.ID(), WorkerID: workerPub.ID(),
				RequestID: fmt.Sprintf("req-depth-%d", i), ProtocolID: p.View().ID,
				LeaseUntilHeight: 41, ParentLease: tc.parent, Envelope: tc.env,
			}
			sig := Sign(w.owner, ClaimSignatureDomain, req)
			if _, err := w.tasks.Claim(req, sig, spec, 1); !errors.Is(err, ErrSubLease) || !errors.Is(err, ErrTaskResult) {
				t.Fatalf("Claim expected ErrSubLease+ErrTaskResult, got %v", err)
			}
		})
	}
}

func TestSubLeaseLineageSoDRejection(t *testing.T) {
	w := newSubleaseWorld(t)
	_, grandWorkerPub := newSubleaseActor(t)
	_, parentWorkerPub := newSubleaseActor(t)
	childWorkerID, childWorkerPub := newSubleaseActor(t)
	witnessID, witnessPub := newSubleaseActor(t)
	deciderID, deciderPub := newSubleaseActor(t)
	_, ancWitnessPub := newSubleaseActor(t)

	cases := []struct {
		name       string
		worker     Public
		witness    Public
		decider    Public
		parentRef  func(task TaskSpec, protoID string) *ParentLeaseRef
		runHandoff bool
	}{
		{
			name:   "parent worker acts as child reviewer",
			worker: childWorkerPub, witness: parentWorkerPub, decider: deciderPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
				}
			},
		},
		{
			name:   "parent worker acts as child decider",
			worker: childWorkerPub, witness: witnessPub, decider: parentWorkerPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
				}
			},
		},
		{
			name:   "ancestor worker acts as child reviewer",
			worker: childWorkerPub, witness: grandWorkerPub, decider: deciderPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
					AncestorWorkers: []string{grandWorkerPub.ID()},
				}
			},
		},
		{
			name:   "ancestor worker acts as child decider",
			worker: childWorkerPub, witness: witnessPub, decider: grandWorkerPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
					AncestorWorkers: []string{grandWorkerPub.ID()},
				}
			},
		},
		{
			name:   "ancestor witness becomes child worker",
			worker: childWorkerPub, witness: witnessPub, decider: deciderPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
					AncestorWitnesses: []string{childWorkerPub.ID()},
				}
			},
			runHandoff: true,
		},
		{
			name:   "ancestor witness overlaps parent worker",
			worker: childWorkerPub, witness: witnessPub, decider: deciderPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
					AncestorWitnesses: []string{parentWorkerPub.ID()},
				}
			},
		},
		{
			name:   "ancestor witness overlaps ancestor worker",
			worker: childWorkerPub, witness: witnessPub, decider: deciderPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
					AncestorWorkers:   []string{ancWitnessPub.ID()},
					AncestorWitnesses: []string{ancWitnessPub.ID()},
				}
			},
		},
		{
			name:   "self-parenting task cycle",
			worker: childWorkerPub, witness: witnessPub, decider: deciderPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: w.goalID, ParentTaskID: task.ID(), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
				}
			},
		},
		{
			name:   "self-parenting protocol cycle",
			worker: childWorkerPub, witness: witnessPub, decider: deciderPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 1,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: protoID,
				}
			},
		},
		{
			name:   "zero parent generation",
			worker: childWorkerPub, witness: witnessPub, decider: deciderPub,
			parentRef: func(task TaskSpec, protoID string) *ParentLeaseRef {
				return &ParentLeaseRef{
					ParentGoalID: Hash("pg"), ParentTaskID: Hash("pt"), ParentGeneration: 0,
					ParentWorkerID: parentWorkerPub.ID(), ParentProtocolID: Hash("pp"),
				}
			},
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task := w.addTask(t, fmt.Sprintf("sod-%d", i), "sublease/sod")
			spec := w.buildSpec(task, tc.worker, tc.witness, tc.decider, 1)
			p, err := NewProtocol(spec)
			if err != nil {
				t.Fatal(err)
			}
			pref := tc.parentRef(task, p.View().ID)
			req := ClaimRequest{
				GoalID: w.goalID, TaskID: task.ID(), WorkerID: tc.worker.ID(),
				RequestID: fmt.Sprintf("req-sod-%d", i), ProtocolID: p.View().ID,
				LeaseUntilHeight: 41, ParentLease: pref,
			}
			sig := Sign(w.owner, ClaimSignatureDomain, req)
			if _, err := w.tasks.Claim(req, sig, spec, 1); !errors.Is(err, ErrSubLease) || !errors.Is(err, ErrTaskResult) {
				t.Fatalf("Claim expected ErrSubLease+ErrTaskResult, got %v", err)
			}

			if tc.runHandoff {
				if _, err := w.attempts.Create(spec); err != nil {
					t.Fatal(err)
				}
				view, bundle := w.completeAttempt(t, spec, childWorkerID, witnessID, deciderID, "sod-breach")
				badLease := TaskLease{
					GoalID: req.GoalID, TaskID: req.TaskID, ProtocolID: req.ProtocolID,
					WorkerID: req.WorkerID, RequestID: req.RequestID,
					Generation: 1, LeaseUntilHeight: req.LeaseUntilHeight,
					ParentLease: pref,
				}
				badRes := TaskResult{Lease: badLease, Head: view.Head, Outcome: TaskAccepted}
				ho := TaskHandoff{Task: task, Claim: req, ClaimSignature: sig, Protocol: bundle, Result: badRes}
				if _, err := VerifyTaskHandoff(ho, task.ID(), Hash(badRes)); !errors.Is(err, ErrTaskHandoff) || !errors.Is(err, ErrSubLease) {
					t.Fatalf("VerifyTaskHandoff expected ErrTaskHandoff+ErrSubLease, got %v", err)
				}
			}
		})
	}
}

func TestSubLeaseVerifyChainTampering(t *testing.T) {
	_, w0Pub := newSubleaseActor(t)
	_, w1Pub := newSubleaseActor(t)
	_, w2Pub := newSubleaseActor(t)
	_, wit0Pub := newSubleaseActor(t)
	_, wit1Pub := newSubleaseActor(t)

	parent := TaskLease{
		GoalID: Hash("g"), TaskID: Hash("t1"), ProtocolID: Hash("p1"),
		WorkerID: w1Pub.ID(), RequestID: "r1", Generation: 1, LeaseUntilHeight: 40,
		ParentLease: &ParentLeaseRef{
			ParentGoalID: Hash("g"), ParentTaskID: Hash("t0"), ParentGeneration: 1,
			ParentWorkerID: w0Pub.ID(), ParentProtocolID: Hash("p0"),
			AncestorWitnesses: []string{wit0Pub.ID()},
		},
		Envelope: &AttenuatedEnvelope{
			PathPrefixes: []string{"nex/coordination.go"}, MaxBudgetUnits: 500, MaxDepth: 3, CurrentDepth: 1,
			ParentPathPrefixes: []string{"nex"}, ParentMaxBudgetUnits: 1000, ParentMaxDepth: 3,
		},
	}

	childRef, err := DeriveParentLeaseRef(parent, []string{wit1Pub.ID()})
	if err != nil {
		t.Fatal(err)
	}
	childEnv, err := NarrowAttenuatedEnvelope(parent.Envelope, []string{"nex/coordination.go"}, 250, 2)
	if err != nil {
		t.Fatal(err)
	}
	validChild := TaskLease{
		GoalID: Hash("g"), TaskID: Hash("t2"), ProtocolID: Hash("p2"),
		WorkerID: w2Pub.ID(), RequestID: "r2", Generation: 1, LeaseUntilHeight: 35,
		ParentLease: childRef, Envelope: childEnv,
	}
	if err := VerifySubLeaseChain(parent, validChild, []string{wit1Pub.ID()}); err != nil {
		t.Fatalf("valid VerifySubLeaseChain failed: %v", err)
	}

	mutations := []struct {
		name   string
		mutate func(*TaskLease)
	}{
		{"drop parent_lease", func(c *TaskLease) { c.ParentLease = nil }},
		{"wrong parent_task_id", func(c *TaskLease) { c.ParentLease.ParentTaskID = Hash("other") }},
		{"drop ancestor worker", func(c *TaskLease) { c.ParentLease.AncestorWorkers = nil }},
		{"drop ancestor witness", func(c *TaskLease) { c.ParentLease.AncestorWitnesses = []string{wit1Pub.ID()} }},
		{"drop parent witness", func(c *TaskLease) { c.ParentLease.AncestorWitnesses = []string{wit0Pub.ID()} }},
		{"drop envelope", func(c *TaskLease) { c.Envelope = nil }},
		{"forge parent_path_prefixes", func(c *TaskLease) { c.Envelope.ParentPathPrefixes = []string{"."} }},
		{"forge parent_max_budget", func(c *TaskLease) { c.Envelope.ParentMaxBudgetUnits = 9999 }},
		{"forge parent_max_depth", func(c *TaskLease) { c.Envelope.ParentMaxDepth = 99 }},
		{"skip depth step", func(c *TaskLease) { c.Envelope.CurrentDepth = 1 }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			bad := cloneTaskLease(validChild)
			tc.mutate(&bad)
			if err := VerifySubLeaseChain(parent, bad, []string{wit1Pub.ID()}); !errors.Is(err, ErrSubLease) {
				t.Fatalf("expected ErrSubLease for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestSubLeaseConcurrentRace(t *testing.T) {
	w := newSubleaseWorld(t)
	_, rootWorkerPub := newSubleaseActor(t)
	witID, witPub := newSubleaseActor(t)
	decID, decPub := newSubleaseActor(t)

	rootTask := w.addTask(t, "race-root", "race/root")
	rootSpec := w.buildSpec(rootTask, rootWorkerPub, witPub, decPub, 1)
	rootP, err := NewProtocol(rootSpec)
	if err != nil {
		t.Fatal(err)
	}
	rootReq := ClaimRequest{
		GoalID: w.goalID, TaskID: rootTask.ID(), WorkerID: rootWorkerPub.ID(),
		RequestID: "race-root-claim", ProtocolID: rootP.View().ID, LeaseUntilHeight: 41,
		Envelope: &AttenuatedEnvelope{PathPrefixes: []string{"nex"}, MaxBudgetUnits: 1000, MaxDepth: 2},
	}
	rootLease, err := w.tasks.Claim(rootReq, Sign(w.owner, ClaimSignatureDomain, rootReq), rootSpec, 1)
	if err != nil {
		t.Fatal(err)
	}

	const N = 8
	childTasks := make([]TaskSpec, N)
	for i := 0; i < N; i++ {
		childTasks[i] = w.addTask(t, fmt.Sprintf("race-child-%d", i), fmt.Sprintf("race/child/%d", i))
	}

	var wg sync.WaitGroup
	errs := make(chan error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cwID, cwPub := newSubleaseActor(t)
			spec := w.buildSpec(childTasks[idx], cwPub, witPub, decPub, 1)
			p, err := NewProtocol(spec)
			if err != nil {
				errs <- err
				return
			}
			pref, err := DeriveParentLeaseRef(rootLease, []string{witPub.ID()})
			if err != nil {
				errs <- err
				return
			}
			env, err := NarrowAttenuatedEnvelope(rootLease.Envelope, []string{fmt.Sprintf("nex/file_%d.go", idx)}, 100, 2)
			if err != nil {
				errs <- err
				return
			}
			req := ClaimRequest{
				GoalID: w.goalID, TaskID: childTasks[idx].ID(), WorkerID: cwPub.ID(),
				RequestID: fmt.Sprintf("race-claim-%d", idx), ProtocolID: p.View().ID,
				LeaseUntilHeight: 41, ParentLease: pref, Envelope: env,
			}
			sig := Sign(w.owner, ClaimSignatureDomain, req)
			lease, err := w.tasks.Claim(req, sig, spec, 1)
			if err != nil {
				errs <- err
				return
			}
			if err := VerifySubLeaseChain(rootLease, lease, []string{witPub.ID()}); err != nil {
				errs <- err
				return
			}
			view, _ := w.completeAttempt(t, spec, cwID, witID, decID, fmt.Sprintf("race-out-%d", idx))
			res, err := w.tasks.Finalize(lease, view.Head, view.Height)
			if err != nil {
				errs <- err
				return
			}
			ho, err := w.tasks.ExportHandoff(req, sig)
			if err != nil {
				errs <- err
				return
			}
			if _, err := VerifyTaskHandoff(ho, childTasks[idx].ID(), Hash(res)); err != nil {
				errs <- err
				return
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent sublease race error: %v", err)
	}
}
