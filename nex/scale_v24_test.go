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
	for i := 0; i < 64; i++ {
		if err := pub.Validate(); err != nil {
			t.Fatalf("valid key failed on iteration %d: %v", i, err)
		}
	}
	lowOrder := [][]byte{
		make([]byte, 32),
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
		func() []byte { b := make([]byte, 32); b[31] = 0x80; return b }(),
		func() []byte { b := bytes.Repeat([]byte{0xff}, 32); b[0] = 0xed; b[31] = 0x7f; return b }(),
	}
	for i, badEnc := range lowOrder {
		bad := Public{Signing: pub.Signing, Encryption: badEnc}
		if err := bad.Validate(); err == nil {
			t.Fatalf("low-order point %d unexpectedly passed Validate()", i)
		}
	}
}

func TestBlockOnCriticalDissentAndExecutionAttestation(t *testing.T) {
	// Verify native V3 ProtocolSpecV3 critical dissent blocking and ExecutionAttestation validation.
	fx := govV3BuildNativeTaskFixture(t, "v3-block-critical", TaskRejected, true, false)
	if _, err := VerifyProtocolV3EvidenceBundle(fx.protoBundle, ProtocolV3EvidencePins{
		ExpectedProtocolID: fx.specV3.ProtocolID,
		ExpectedAuthority:  fx.auth.pub.ID(),
		ExpectedHead:       fx.terminalHead,
	}); err != nil {
		t.Fatalf("VerifyProtocolV3EvidenceBundle(rejected): %v", err)
	}
	if err := validateExecutionAttestation(&ExecutionAttestation{
		ProviderFamily: "google", ModelID: "flash-lite", CostTier: "flash-lite", MetadataHash: Hash("meta"),
	}); err != nil {
		t.Fatalf("valid ExecutionAttestation rejected: %v", err)
	}
	if err := validateExecutionAttestation(&ExecutionAttestation{ProviderFamily: "google\x00bad"}); err == nil {
		t.Fatal("expected control character in attestation to fail")
	}
	if err := validateExecutionAttestation(&ExecutionAttestation{MetadataHash: "not-a-hash"}); err == nil {
		t.Fatal("expected invalid MetadataHash in attestation to fail")
	}
}

func TestPlannedDependencies256TasksAndParallelHandoffVerify(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{91}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	attempts, err := OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), key, goals, attempts)
	if err != nil {
		t.Fatal(err)
	}

	w := newV3TestProtoWorld(t)
	cPub := w.ownerPub
	wPub := w.workerPub

	goalID, err := goals.Create(GoalSpec{
		Nonce:                "dag-256",
		Purpose:              "single revision 128-task planned DAG",
		ConstraintsHash:      Hash("c"),
		CompletionPolicyHash: Hash("p"),
		Planners:             []Public{cPub},
	})
	if err != nil {
		t.Fatal(err)
	}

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
	if _, err := goals.Apply(rev, Sign(w.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatalf("Apply(128-task single revision): %v", err)
	}

	ready0, err := tasks.ReadyTasks(goalID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(ready0) != width {
		t.Fatalf("expected %d ready roots, got %d", width, len(ready0))
	}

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

	// Claiming layer-1 task 0 before root 0 finishes MUST fail!
	l1Spec := specs[width]
	badP := makeV3ProtocolSpec(Hash("l1-early"), l1Spec.Purpose, w.ownerPub, w.workerPub, w.witnessPub)
	badClaim := ClaimRequest{GoalID: goalID, TaskID: l1Spec.ID(), WorkerID: wPub.ID(), RequestID: "c-early", ProtocolID: badP.ProtocolID, ExpectedGeneration: 0, LeaseUntilHeight: 25}
	if _, err := tasks.Claim(badClaim, Sign(w.owner, ClaimSignatureDomain, badClaim), badP, 1); !errors.Is(err, ErrTaskDependency) {
		t.Fatalf("expected ErrTaskDependency claiming planned downstream before upstream ready, got %v", err)
	}

	var handoffs []TaskHandoffV3
	var pins []TaskHandoffV3Pins
	runTask := func(ts TaskSpec, nonce string, inputs []NamedArtifact, resolved []TaskDependency) TaskResult {
		t.Helper()
		ps := makeV3ProtocolSpec(Hash("proto-"+nonce), ts.Purpose, w.ownerPub, w.workerPub, w.witnessPub)
		claim := ClaimRequest{
			GoalID: goalID, TaskID: ts.ID(), WorkerID: wPub.ID(), RequestID: "claim-" + nonce,
			ProtocolID: ps.ProtocolID, ExpectedGeneration: 0, LeaseUntilHeight: 25,
			ResolvedDependencies: resolved,
		}
		claimSig := Sign(w.owner, ClaimSignatureDomain, claim)
		lease, err := tasks.Claim(claim, claimSig, ps, 1)
		if err != nil {
			t.Fatalf("Claim(%s): %v", nonce, err)
		}
		outRef := testArtifactRef("artifact-" + nonce)
		_, finalHead := finalizeV3ProtocolInStore(t, attempts, ps, w, v3FinalizeOpts{
			GoalID: goalID, TaskID: ts.ID(), Generation: 1, FinalizedAtHeight: 2,
			Outcome: TaskAccepted,
			Inputs:  inputs,
			Outputs: []NamedArtifact{{Name: "out", Ref: outRef}},
		})
		res, err := tasks.Finalize(lease, finalHead, 3)
		if err != nil {
			t.Fatalf("Finalize(%s): %v", nonce, err)
		}
		sd, _ := ps.Digest()
		claimV3, err := SignTaskClaimV3(w.owner, TaskClaimV3{
			GoalID: goalID, TaskID: ts.ID(), AuthorityID: cPub.ID(),
			WorkerID: wPub.ID(), RequestID: claim.RequestID, ProtocolID: claim.ProtocolID,
			SpecDigest: sd, ExpectedGeneration: 0, Generation: 1, LeaseUntilHeight: claim.LeaseUntilHeight,
			ResolvedDependencies: resolved,
		})
		if err != nil {
			t.Fatal(err)
		}
		ho, err := tasks.ExportHandoffV3(claimV3, finalHead, TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("ExportHandoffV3(%s): %v", nonce, err)
		}
		handoffs = append(handoffs, ho)
		pins = append(pins, TaskHandoffV3Pins{ExpectedTaskID: ts.ID(), ExpectedResultHash: Hash(res)})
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

	verified, err := VerifyTaskHandoffsV3(handoffs, pins, 4)
	if err != nil {
		t.Fatalf("VerifyTaskHandoffsV3(16): %v", err)
	}
	if len(verified) != 16 {
		t.Fatalf("expected 16 verified results, got %d", len(verified))
	}

	// Tampering with child's ResolvedDependencies must fail offline VerifyTaskHandoffV3.
	tampered := handoffs[1]
	tampered.Claim.ResolvedDependencies = nil
	if _, _, err := VerifyTaskHandoffV3(tampered, pins[1]); !errors.Is(err, ErrTaskHandoffV3) {
		t.Fatalf("expected ErrTaskHandoffV3 on stripped ResolvedDependencies, got %v", err)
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
