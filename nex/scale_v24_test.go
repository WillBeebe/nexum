package nex

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
)

func TestPublicValidateLowOrderAndCache(t *testing.T) {
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	// First call warms cache; repeated calls must succeed cleanly.
	for i := 0; i < 64; i++ {
		if err := pub.Validate(); err != nil {
			t.Fatalf("valid key failed on iteration %d: %v", i, err)
		}
	}
	// RFC 7748 low-order points (canonical + non-canonical with high bit set) must ALWAYS fail.
	lowOrder := [][]byte{
		make([]byte, 32), // 0
		func() []byte { b := make([]byte, 32); b[0] = 1; return b }(),
		func() []byte {
			b := make([]byte, 32)
			b[0] = 0xe0
			b[1] = 0xeb
			b[2] = 0x7a
			b[3] = 0x7c
			b[4] = 0x3b
			b[5] = 0x41
			b[6] = 0xb8
			b[7] = 0xae
			b[8] = 0x16
			b[9] = 0x56
			b[10] = 0xe3
			b[11] = 0xfa
			b[12] = 0xf1
			b[13] = 0x9f
			b[14] = 0xc4
			b[15] = 0x6a
			b[16] = 0xda
			b[17] = 0x09
			b[18] = 0x8d
			b[19] = 0xeb
			b[20] = 0x9c
			b[21] = 0x32
			b[22] = 0xb1
			b[23] = 0xfd
			b[24] = 0x86
			b[25] = 0x62
			b[26] = 0x05
			b[27] = 0x16
			b[28] = 0x5f
			b[29] = 0x49
			b[30] = 0xb8
			b[31] = 0x00
			return b
		}(),
		func() []byte { b := make([]byte, 32); b[31] = 0x80; return b }(),                            // 0 with top bit set
		func() []byte { b := bytes.Repeat([]byte{0xff}, 32); b[0] = 0xed; b[31] = 0x7f; return b }(), // p = 2^255-19
	}
	for i, badEnc := range lowOrder {
		bad := Public{Signing: pub.Signing, Encryption: badEnc}
		if err := bad.Validate(); err == nil {
			t.Fatalf("low-order point %d unexpectedly passed Validate()", i)
		}
	}
}

func TestBlockFastDissentAndExecutionAttestation(t *testing.T) {
	coord, _ := NewIdentity()
	worker, _ := NewIdentity()
	wit1, _ := NewIdentity()
	wit2, _ := NewIdentity()
	cPub, _ := coord.Public()
	wPub, _ := worker.Public()
	w1Pub, _ := wit1.Public()
	w2Pub, _ := wit2.Public()

	spec := ProtocolSpec{
		Version:           ProtocolVersionV2,
		Nonce:             "block-fast-test",
		Purpose:           "verify block_fast early reject",
		IntendedOutcome:   "artifact produced",
		Scope:             "swarm/test",
		SpecificationHash: Hash("spec"),
		AcceptanceHash:    Hash("accept"),
		FailurePolicyHash: Hash("fail"),
		Initiator:         cPub.ID(),
		Participants:      []Public{cPub, wPub, w1Pub, w2Pub},
		Roles: []RoleGrant{
			{ID: "coord", Actor: cPub.ID(), Label: "coord", Scope: "swarm/test", Permissions: []ProtocolPermission{PermitCommit, PermitDecide, PermitReturn}, ExpiresAtHeight: 20, LimitsHash: Hash("l"), EvidenceObligation: Hash("e")},
			{ID: "worker", Actor: wPub.ID(), Label: "worker", Scope: "swarm/test", Permissions: []ProtocolPermission{PermitWork}, ExpiresAtHeight: 20, LimitsHash: Hash("l"), EvidenceObligation: Hash("e")},
			{ID: "wit1", Actor: w1Pub.ID(), Label: "wit1", Scope: "swarm/test", Permissions: []ProtocolPermission{PermitReview}, ExpiresAtHeight: 20, LimitsHash: Hash("l"), EvidenceObligation: Hash("e")},
			{ID: "wit2", Actor: w2Pub.ID(), Label: "wit2", Scope: "swarm/test", Permissions: []ProtocolPermission{PermitReview}, ExpiresAtHeight: 20, LimitsHash: Hash("l"), EvidenceObligation: Hash("e")},
		},
		WorkByHeight:      10,
		ReturnByHeight:    20,
		RequiredWitnesses: []string{w1Pub.ID(), w2Pub.ID()},
		DissentPolicy:     "block_fast",
		Return: ReturnRequirements{
			SuccessArtifacts:   []string{"out"},
			FailureArtifacts:   []string{"partial"},
			AllowedDisposition: []string{"continue", "retry"},
		},
		MaxEvents: 32,
	}

	p, err := NewProtocol(spec)
	if err != nil {
		t.Fatalf("NewProtocol(block_fast): %v", err)
	}
	apply := func(id Identity, cmd ProtocolCommand, h uint64) string {
		t.Helper()
		cmd.ProtocolID = p.View().ID
		cmd.Head = p.View().Head
		cmd.Height = h
		rec, err := p.Apply(cmd, Sign(id, "protocol", cmd), h)
		if err != nil {
			t.Fatalf("Apply(%s): %v", cmd.Action, err)
		}
		return rec
	}

	apply(coord, ProtocolCommand{RequestID: "a0", Actor: cPub.ID(), Action: "admit"}, 1)
	apply(worker, ProtocolCommand{RequestID: "a1", Actor: wPub.ID(), Action: "admit"}, 1)
	apply(wit1, ProtocolCommand{RequestID: "a2", Actor: w1Pub.ID(), Action: "admit"}, 1)
	apply(wit2, ProtocolCommand{RequestID: "a3", Actor: w2Pub.ID(), Action: "admit"}, 1)
	apply(coord, ProtocolCommand{RequestID: "c1", Actor: cPub.ID(), GrantID: "coord", Scope: "swarm/test", Action: "commit"}, 2)

	outDigest := Hash("payload-v1")
	apply(worker, ProtocolCommand{
		RequestID: "rep1", Actor: wPub.ID(), GrantID: "worker", Scope: "swarm/test", Action: "report",
		Report: &WorkReport{
			Outcome:    WorkCompleted,
			Stage:      "done",
			ReasonHash: Hash("finished"),
			Evidence:   []string{outDigest},
			Manifest: &EvidenceManifest{
				Outputs:    []NamedArtifact{{Name: "out", Ref: ArtifactRef{Digest: outDigest, Size: 10, MediaType: "text/plain"}}},
				MethodHash: Hash("m"),
			},
			Attestation: &ExecutionAttestation{
				ProviderFamily: "google",
				ModelID:        "flash-lite",
				CostTier:       "flash-lite",
				EscalationRung: 0,
				MetadataHash:   Hash("meta-worker"),
			},
		},
	}, 3)

	reportHash := Hash(p.View().Report)

	// Witness 1 submits blocking dissent with Anthropic attestation.
	apply(wit1, ProtocolCommand{
		RequestID: "rev1", Actor: w1Pub.ID(), GrantID: "wit1", Scope: "swarm/test", Action: "review",
		Review: &WitnessReview{
			ReportHash:     reportHash,
			AssessmentHash: Hash("defect found"),
			Dissent:        true,
			Attestation: &ExecutionAttestation{
				ProviderFamily: "anthropic",
				ModelID:        "claude-opus",
				CostTier:       "pro-next",
			},
		},
	}, 4)

	// Under block_fast, accept MUST STILL FAIL (dissent + missing wit2).
	badAccept := ProtocolCommand{
		RequestID: "res-bad", ProtocolID: p.View().ID, Head: p.View().Head, Height: 5,
		Actor: cPub.ID(), GrantID: "coord", Scope: "swarm/test", Action: "resolve",
		Resolution: &Resolution{ReportHash: reportHash, Outcome: "accept", ReasonHash: Hash("try accept")},
	}
	if _, err := p.Apply(badAccept, Sign(coord, "protocol", badAccept), 5); !errors.Is(err, ErrProtocolEvidence) {
		t.Fatalf("expected accept to fail on blocking dissent under block_fast, got %v", err)
	}

	// Under block_fast, reject MUST SUCCEED IMMEDIATELY without waiting for wit2!
	apply(coord, ProtocolCommand{
		RequestID: "res-rej", Actor: cPub.ID(), GrantID: "coord", Scope: "swarm/test", Action: "resolve",
		Resolution: &Resolution{ReportHash: reportHash, Outcome: "reject", ReasonHash: Hash("early reject")},
	}, 5)

	apply(coord, ProtocolCommand{
		RequestID: "ret1", Actor: cPub.ID(), GrantID: "coord", Scope: "swarm/test", Action: "return",
		Return: &ReturnManifest{
			ResolutionHash:  Hash(p.View().Resolution),
			ReviewsHash:     Hash(p.View().Reviews),
			Evidence:        []string{outDigest},
			Uncertainty:     "rejected on first witness defect",
			SafeAssumptions: []string{"rework required"},
			Artifacts:       []ReturnArtifact{{ID: "partial", Commitment: outDigest, ReuseRestrictions: "rework-only"}},
			Disposition:     "retry",
		},
	}, 6)

	// Verify offline replay preserves attestations and terminal state.
	bundle := p.Bundle()
	verified, err := VerifyProtocolBundle(bundle, p.View().ID, p.View().Head)
	if err != nil {
		t.Fatalf("VerifyProtocolBundle(block_fast): %v", err)
	}
	if verified.Report == nil || verified.Report.Attestation == nil || verified.Report.Attestation.ProviderFamily != "google" {
		t.Fatalf("lost worker ExecutionAttestation on offline verify: %+v", verified.Report)
	}
	if len(verified.Reviews) != 1 || verified.Reviews[0].Review.Attestation == nil || verified.Reviews[0].Review.Attestation.ProviderFamily != "anthropic" {
		t.Fatalf("lost witness ExecutionAttestation on offline verify: %+v", verified.Reviews)
	}

	// Verify invalid attestation (control char or non-hex MetadataHash) is rejected.
	p2, _ := NewProtocol(spec)
	badAtt := &ExecutionAttestation{ProviderFamily: "google\x00bad"}
	if err := validateExecutionAttestation(badAtt); err == nil {
		t.Fatal("expected control character in attestation to fail")
	}
	if err := validateExecutionAttestation(&ExecutionAttestation{MetadataHash: "not-a-hash"}); err == nil {
		t.Fatal("expected invalid MetadataHash in attestation to fail")
	}
	_ = p2
}

func TestPlannedDependencies256TasksAndParallelHandoffVerify(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{91}, 32)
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

	coord, _ := NewIdentity()
	worker, _ := NewIdentity()
	wit, _ := NewIdentity()
	cPub, _ := coord.Public()
	wPub, _ := worker.Public()
	witPub, _ := wit.Public()

	goalID, err := goals.Create(GoalSpec{
		Nonce:                "dag-256",
		Purpose:              "single revision 200-task planned DAG",
		ConstraintsHash:      Hash("c"),
		CompletionPolicyHash: Hash("p"),
		Planners:             []Public{cPub},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Build 128 tasks in ONE PlanRevision: 64 layer-0 roots + 64 layer-1 tasks referencing layer-0 via PlannedDependencies!
	const width = 64
	specs := make([]TaskSpec, 0, width*2)
	rootIDs := make([]string, width)
	for i := 0; i < width; i++ {
		ts := TaskSpec{
			GoalID:            goalID,
			Nonce:             fmt.Sprintf("l0-%02d", i),
			Purpose:           fmt.Sprintf("root task %d", i),
			Scope:             fmt.Sprintf("dag/l0/%02d", i),
			SpecificationHash: Hash(fmt.Sprintf("spec-l0-%d", i)),
			AcceptanceHash:    Hash("acc"),
			FailurePolicyHash: Hash("fail"),
			Authority:         cPub,
			Outputs:           []string{"out"},
			FailureOutputs:    []string{"partial"},
		}
		specs = append(specs, ts)
		rootIDs[i] = ts.ID()
	}
	for i := 0; i < width; i++ {
		ts := TaskSpec{
			GoalID:            goalID,
			Nonce:             fmt.Sprintf("l1-%02d", i),
			Purpose:           fmt.Sprintf("downstream task %d", i),
			Scope:             fmt.Sprintf("dag/l1/%02d", i),
			SpecificationHash: Hash(fmt.Sprintf("spec-l1-%d", i)),
			AcceptanceHash:    Hash("acc"),
			FailurePolicyHash: Hash("fail"),
			Authority:         cPub,
			Outputs:           []string{"out"},
			FailureOutputs:    []string{"partial"},
			PlannedDependencies: []PlannedDependency{
				{Input: "up", TaskID: rootIDs[i], Slot: "out", Outcome: TaskAccepted},
			},
		}
		specs = append(specs, ts)
	}

	rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: cPub.ID(), RequestID: "rev-all", Tasks: specs}
	if _, err := goals.Apply(rev, Sign(coord, PlanSignatureDomain, rev)); err != nil {
		t.Fatalf("Apply(128-task single revision): %v", err)
	}

	// Before any task runs, only the 64 root tasks are ready.
	ready0, err := tasks.ReadyTasks(goalID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(ready0) != width {
		t.Fatalf("expected %d ready roots, got %d", width, len(ready0))
	}

	// Warm-cache reads must incur 0 extra DirSyncOps!
	goalSyncBefore := goals.Stats().DirSyncOps
	if _, err := goals.View(goalID); err != nil {
		t.Fatal(err)
	}
	if _, err := goals.Task(goalID, rootIDs[0]); err != nil {
		t.Fatal(err)
	}
	if goals.Stats().DirSyncOps != goalSyncBefore {
		t.Fatalf("expected 0 extra DirSyncOps on warm GoalStore reads, before=%d after=%d", goalSyncBefore, goals.Stats().DirSyncOps)
	}

	// Attempting to claim layer-1 task 0 before root 0 finishes (or without ResolvedDependencies) MUST fail!
	l1Spec := specs[width]
	l1ID := l1Spec.ID()
	makeProto := func(ts TaskSpec, nonce string) ProtocolSpec {
		return ProtocolSpec{
			Version: ProtocolVersionV2, TaskID: ts.ID(), Generation: 1, Nonce: nonce,
			Purpose: ts.Purpose, IntendedOutcome: "done", Scope: ts.Scope,
			SpecificationHash: ts.SpecificationHash, AcceptanceHash: ts.AcceptanceHash, FailurePolicyHash: ts.FailurePolicyHash,
			Initiator: cPub.ID(), Participants: []Public{cPub, wPub, witPub},
			Roles: []RoleGrant{
				{ID: "c", Actor: cPub.ID(), Label: "c", Scope: ts.Scope, Permissions: []ProtocolPermission{PermitCommit, PermitDecide, PermitReturn}, ExpiresAtHeight: 20, LimitsHash: Hash("l"), EvidenceObligation: Hash("e")},
				{ID: "w", Actor: wPub.ID(), Label: "w", Scope: ts.Scope, Permissions: []ProtocolPermission{PermitWork}, ExpiresAtHeight: 20, LimitsHash: Hash("l"), EvidenceObligation: Hash("e")},
				{ID: "v", Actor: witPub.ID(), Label: "v", Scope: ts.Scope, Permissions: []ProtocolPermission{PermitReview}, ExpiresAtHeight: 20, LimitsHash: Hash("l"), EvidenceObligation: Hash("e")},
			},
			WorkByHeight: 10, ReturnByHeight: 20, RequiredWitnesses: []string{witPub.ID()}, DissentPolicy: "block_fast",
			Return:    ReturnRequirements{SuccessArtifacts: ts.Outputs, FailureArtifacts: ts.FailureOutputs, AllowedDisposition: []string{"continue"}},
			MaxEvents: 32,
		}
	}
	badP := makeProto(l1Spec, "l1-early")
	badPP, _ := NewProtocol(badP)
	badClaim := ClaimRequest{GoalID: goalID, TaskID: l1ID, WorkerID: wPub.ID(), RequestID: "c-early", ProtocolID: badPP.View().ID, ExpectedGeneration: 0, LeaseUntilHeight: 25}
	if _, err := tasks.Claim(badClaim, Sign(coord, ClaimSignatureDomain, badClaim), badP, 1); !errors.Is(err, ErrTaskDependency) {
		t.Fatalf("expected ErrTaskDependency claiming planned downstream before upstream ready, got %v", err)
	}

	// Execute & finalize the first 8 roots and their 8 downstream planned-dependency children, then batch-verify all 16 handoffs in parallel!
	var handoffs []TaskHandoff
	var taskPins, resultPins []string
	runTask := func(ts TaskSpec, nonce string, inputs []NamedArtifact, resolved []TaskDependency) TaskResult {
		t.Helper()
		ps := makeProto(ts, nonce)
		pp, err := NewProtocol(ps)
		if err != nil {
			t.Fatal(err)
		}
		claim := ClaimRequest{
			GoalID: goalID, TaskID: ts.ID(), WorkerID: wPub.ID(), RequestID: "claim-" + nonce,
			ProtocolID: pp.View().ID, ExpectedGeneration: 0, LeaseUntilHeight: 25,
			ResolvedDependencies: resolved,
		}
		claimSig := Sign(coord, ClaimSignatureDomain, claim)
		lease, err := tasks.Claim(claim, claimSig, ps, 1)
		if err != nil {
			t.Fatalf("Claim(%s): %v", nonce, err)
		}
		outDigest := Hash("artifact-" + nonce)
		var finalHead string
		v, err := attempts.Transact(lease.ProtocolID, 2,
			func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
				c := ProtocolCommand{RequestID: "a0", ProtocolID: v.ID, Head: v.Head, Height: 2, Actor: cPub.ID(), Action: "admit"}
				return c, Sign(coord, "protocol", c), true, nil
			},
			func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
				c := ProtocolCommand{RequestID: "a1", ProtocolID: v.ID, Head: v.Head, Height: 2, Actor: wPub.ID(), Action: "admit"}
				return c, Sign(worker, "protocol", c), true, nil
			},
			func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
				c := ProtocolCommand{RequestID: "a2", ProtocolID: v.ID, Head: v.Head, Height: 2, Actor: witPub.ID(), Action: "admit"}
				return c, Sign(wit, "protocol", c), true, nil
			},
			func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
				c := ProtocolCommand{RequestID: "cm", ProtocolID: v.ID, Head: v.Head, Height: 2, Actor: cPub.ID(), GrantID: "c", Scope: ts.Scope, Action: "commit"}
				return c, Sign(coord, "protocol", c), true, nil
			},
			func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
				c := ProtocolCommand{
					RequestID: "rp", ProtocolID: v.ID, Head: v.Head, Height: 2, Actor: wPub.ID(), GrantID: "w", Scope: ts.Scope, Action: "report",
					Report: &WorkReport{
						Outcome: WorkCompleted, Stage: "done", ReasonHash: Hash("ok"), Evidence: []string{outDigest},
						Manifest: &EvidenceManifest{
							Inputs:     inputs,
							Outputs:    []NamedArtifact{{Name: "out", Ref: ArtifactRef{Digest: outDigest, Size: 8, MediaType: "text/plain"}}},
							MethodHash: Hash("m"),
						},
					},
				}
				return c, Sign(worker, "protocol", c), true, nil
			},
			func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
				c := ProtocolCommand{
					RequestID: "rv", ProtocolID: v.ID, Head: v.Head, Height: 2, Actor: witPub.ID(), GrantID: "v", Scope: ts.Scope, Action: "review",
					Review: &WitnessReview{ReportHash: Hash(v.Report), AssessmentHash: Hash("good")},
				}
				return c, Sign(wit, "protocol", c), true, nil
			},
			func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
				c := ProtocolCommand{
					RequestID: "rs", ProtocolID: v.ID, Head: v.Head, Height: 2, Actor: cPub.ID(), GrantID: "c", Scope: ts.Scope, Action: "resolve",
					Resolution: &Resolution{ReportHash: Hash(v.Report), Outcome: "accept", ReasonHash: Hash("ok")},
				}
				return c, Sign(coord, "protocol", c), true, nil
			},
			func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
				c := ProtocolCommand{
					RequestID: "rt", ProtocolID: v.ID, Head: v.Head, Height: 2, Actor: cPub.ID(), GrantID: "c", Scope: ts.Scope, Action: "return",
					Return: &ReturnManifest{
						ResolutionHash: Hash(v.Resolution), ReviewsHash: Hash(v.Reviews), Evidence: []string{outDigest},
						Uncertainty: "none", SafeAssumptions: []string{"verified"},
						Artifacts:   []ReturnArtifact{{ID: "out", Commitment: outDigest, ReuseRestrictions: "none"}},
						Disposition: "continue",
					},
				}
				return c, Sign(coord, "protocol", c), true, nil
			},
		)
		if err != nil {
			t.Fatalf("Transact(%s): %v", nonce, err)
		}
		finalHead = v.Head
		res, err := tasks.Finalize(lease, finalHead, 3)
		if err != nil {
			t.Fatalf("Finalize(%s): %v", nonce, err)
		}
		ho, err := tasks.ExportHandoffRaw(claim, claimSig)
		if err != nil {
			t.Fatalf("ExportHandoffRaw(%s): %v", nonce, err)
		}
		handoffs = append(handoffs, ho)
		taskPins = append(taskPins, ts.ID())
		resultPins = append(resultPins, Hash(res))
		return res
	}

	for i := 0; i < 8; i++ {
		upRes := runTask(specs[i], fmt.Sprintf("root-%d", i), nil, nil)
		dep := TaskDependency{
			Input: "up", TaskID: specs[i].ID(), ProtocolID: upRes.Lease.ProtocolID,
			Head: upRes.Head, Slot: "out", Digest: upRes.Artifacts[0].Digest, Outcome: TaskAccepted,
		}
		inArt := []NamedArtifact{{Name: "up", Ref: ArtifactRef{Digest: dep.Digest, Size: 8, MediaType: "text/plain"}}}
		runTask(specs[width+i], fmt.Sprintf("child-%d", i), inArt, []TaskDependency{dep})
	}

	verified, err := VerifyTaskHandoffs(handoffs, taskPins, resultPins, 4)
	if err != nil {
		t.Fatalf("VerifyTaskHandoffs(16): %v", err)
	}
	if len(verified) != 16 {
		t.Fatalf("expected 16 verified results, got %d", len(verified))
	}

	// Tampering with child's ResolvedDependencies must fail offline VerifyTaskHandoff.
	tampered := cloneTaskHandoff(handoffs[1])
	tampered.Claim.ResolvedDependencies = nil
	if _, err := VerifyTaskHandoff(tampered, taskPins[1], resultPins[1]); !errors.Is(err, ErrTaskHandoff) {
		t.Fatalf("expected ErrTaskHandoff on stripped ResolvedDependencies, got %v", err)
	}
}

func BenchmarkPublicValidateCached(b *testing.B) {
	id, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		b.Fatal(err)
	}
	if err := pub.Validate(); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := pub.Validate(); err != nil {
			b.Fatal(err)
		}
	}
}
