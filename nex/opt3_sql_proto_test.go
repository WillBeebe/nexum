package nex

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestOpt3ZeroAllocHexValidation(t *testing.T) {
	valid := Hash("opt3-valid-hex-check")
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"valid_hash", valid, true},
		{"all_zeros", strings.Repeat("0", 64), true},
		{"all_digits_and_lower_hex", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", true},
		{"empty", "", false},
		{"too_short", valid[:63], false},
		{"too_long", valid + "0", false},
		{"uppercase", strings.ToUpper(valid), false},
		{"single_uppercase", "A" + valid[1:], false},
		{"non_hex_g", "g" + valid[1:], false},
		{"slash_char", "/" + valid[1:], false},
		{"nul_char", "\x00" + valid[1:], false},
		{"non_ascii", "\xff" + valid[1:], false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			legacyDec, legacyErr := hex.DecodeString(tc.in)
			legacyOK := legacyErr == nil && len(legacyDec) == 32 && hex.EncodeToString(legacyDec) == tc.in
			if legacyOK != tc.want {
				t.Fatalf("test table mismatch for %q: legacy=%v want=%v", tc.in, legacyOK, tc.want)
			}
			if got := protocolHash(tc.in); got != tc.want {
				t.Fatalf("protocolHash(%q) = %v, want %v", tc.in, got, tc.want)
			}
			err := validateStoreID(tc.in)
			if tc.want && err != nil {
				t.Fatalf("validateStoreID(%q) unexpected error: %v", tc.in, err)
			}
			if !tc.want && err == nil {
				t.Fatalf("validateStoreID(%q) succeeded, want error", tc.in)
			}
		})
	}

	if allocs := testing.AllocsPerRun(100, func() {
		if !protocolHash(valid) {
			t.Fatal("unexpected false")
		}
	}); allocs != 0 {
		t.Fatalf("protocolHash allocated %v times/op, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		if err := validateStoreID(valid); err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
	}); allocs != 0 {
		t.Fatalf("validateStoreID allocated %v times/op, want 0", allocs)
	}
}

func TestOpt3TypedProtocolClonersDeepCopy(t *testing.T) {
	idA, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idB, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pubA, _ := idA.Public()
	pubB, _ := idB.Public()

	origSpec := ProtocolSpec{
		Version:           ProtocolVersionV2,
		Nonce:             "opt3-clone",
		Purpose:           "deep clone test",
		IntendedOutcome:   "isolated copies",
		Scope:             "opt3/scope",
		SpecificationHash: Hash("spec"),
		AcceptanceHash:    Hash("acc"),
		FailurePolicyHash: Hash("fail"),
		Initiator:         pubA.ID(),
		Participants:      []Public{pubA, pubB},
		Roles: []RoleGrant{{
			ID:                 "r1",
			Actor:              pubA.ID(),
			Label:              "owner",
			Scope:              "opt3/scope",
			Permissions:        []ProtocolPermission{PermitCommit, PermitDecide, PermitReturn},
			ExpiresAtHeight:    50,
			LimitsHash:         Hash("lim"),
			EvidenceObligation: Hash("ev"),
		}},
		Resources:         []ResourceLimit{{Resource: "cpu", Maximum: 10}},
		WorkByHeight:      20,
		ReturnByHeight:    50,
		RequiredWitnesses: []string{pubB.ID()},
		DissentPolicy:     "block_fast",
		Return: ReturnRequirements{
			SuccessArtifacts:   []string{"out"},
			FailureArtifacts:   []string{},
			AllowedDisposition: []string{"continue"},
			AllowSuccessors:    true,
		},
		MaxEvents: 32,
	}

	clonedSpec := cloneProtocol(origSpec)
	if clonedSpec.Return.FailureArtifacts == nil || len(clonedSpec.Return.FailureArtifacts) != 0 {
		t.Fatalf("empty non-nil slice not preserved: %#v", clonedSpec.Return.FailureArtifacts)
	}
	clonedSpec.Participants[0].Signing[0] ^= 0xff
	clonedSpec.Roles[0].Permissions[0] = PermitWork
	clonedSpec.Resources[0].Maximum = 999
	clonedSpec.RequiredWitnesses[0] = "tampered"
	clonedSpec.Return.SuccessArtifacts[0] = "tampered"
	if bytes.Equal(origSpec.Participants[0].Signing, clonedSpec.Participants[0].Signing) {
		t.Fatal("cloneProtocolSpec aliased Participant.Signing")
	}
	if origSpec.Roles[0].Permissions[0] != PermitCommit || origSpec.Resources[0].Maximum != 10 ||
		origSpec.RequiredWitnesses[0] != pubB.ID() || origSpec.Return.SuccessArtifacts[0] != "out" {
		t.Fatal("cloneProtocolSpec aliased slice field")
	}

	origView := ProtocolView{
		ID:       Hash("id"),
		Head:     Hash("head"),
		Phase:    "complete",
		Height:   12,
		Admitted: []string{pubA.ID(), pubB.ID()},
		Report: &WorkReport{
			Outcome:      WorkCompleted,
			Stage:        "done",
			ReasonHash:   Hash("reason"),
			Evidence:     []string{Hash("e1")},
			Resources:    []ResourceUse{{Resource: "cpu", Used: 3}},
			BreachClaims: []BreachClaim{{Actor: pubB.ID(), EvidenceHash: Hash("b")}},
			Manifest: &EvidenceManifest{
				Inputs:     []NamedArtifact{{Name: "in", Ref: ArtifactRef{Digest: Hash("in"), Size: 4, MediaType: "text/plain"}}},
				Outputs:    []NamedArtifact{{Name: "out", Ref: ArtifactRef{Digest: Hash("out"), Size: 5, MediaType: "text/plain"}}},
				MethodHash: Hash("m"),
				Claims:     []string{Hash("c1")},
			},
			Attestation: &ExecutionAttestation{ProviderFamily: "fam-a", ModelID: "m1", CostTier: "standard", EscalationRung: 1, MetadataHash: Hash("meta")},
		},
		Reviews: []RecordedReview{{
			Actor: pubB.ID(),
			Review: WitnessReview{
				ReportHash:     Hash("rep"),
				AssessmentHash: Hash("ass"),
				Dissent:        false,
				Attestation:    &ExecutionAttestation{ProviderFamily: "fam-b", ModelID: "m2"},
			},
		}},
		Resolution: &Resolution{ReportHash: Hash("rep"), Outcome: "accept", ReasonHash: Hash("ok")},
		Return: &ReturnManifest{
			ResolutionHash:  Hash("res"),
			ReviewsHash:     Hash("revs"),
			Evidence:        []string{Hash("e1")},
			Resources:       []ResourceUse{{Resource: "cpu", Used: 3}},
			Uncertainty:     "low",
			SafeAssumptions: []string{"a1"},
			Artifacts:       []ReturnArtifact{{ID: "out", Commitment: Hash("out"), ReuseRestrictions: "none"}},
			Disposition:     "continue",
			SuccessorSpecs:  []string{Hash("succ")},
		},
		Incomplete: &IncompleteState{
			IncompleteReturn: IncompleteReturn{
				ReasonHash: Hash("inc"),
				Evidence:   []string{Hash("ie")},
				Artifacts:  []NamedArtifact{{Name: "p", Ref: ArtifactRef{Digest: Hash("p"), Size: 1, MediaType: "text/plain"}}},
			},
			MissingAdmissions:  []string{"m1"},
			MissingWitnesses:   []string{"w1"},
			MissingObligations: []string{"return"},
		},
	}
	origJSON, _ := json.Marshal(origView)

	clonedView := cloneProtocolView(origView)
	clonedView.Admitted[0] = "mut"
	clonedView.Report.Evidence[0] = "mut"
	clonedView.Report.Resources[0].Used = 99
	clonedView.Report.BreachClaims[0].Actor = "mut"
	clonedView.Report.Manifest.Inputs[0].Name = "mut"
	clonedView.Report.Manifest.Outputs[0].Name = "mut"
	clonedView.Report.Manifest.Claims[0] = "mut"
	clonedView.Report.Attestation.ModelID = "mut"
	clonedView.Reviews[0].Review.Attestation.ModelID = "mut"
	clonedView.Resolution.Outcome = "reject"
	clonedView.Return.Evidence[0] = "mut"
	clonedView.Return.Resources[0].Used = 99
	clonedView.Return.SafeAssumptions[0] = "mut"
	clonedView.Return.Artifacts[0].ID = "mut"
	clonedView.Return.SuccessorSpecs[0] = "mut"
	clonedView.Incomplete.Evidence[0] = "mut"
	clonedView.Incomplete.Artifacts[0].Name = "mut"
	clonedView.Incomplete.MissingAdmissions[0] = "mut"
	clonedView.Incomplete.MissingWitnesses[0] = "mut"
	clonedView.Incomplete.MissingObligations[0] = "mut"

	afterJSON, _ := json.Marshal(origView)
	if !bytes.Equal(origJSON, afterJSON) {
		t.Fatalf("cloneProtocolView mutated original:\nbefore=%s\nafter=%s", origJSON, afterJSON)
	}

	origEvents := []ProtocolEvent{{
		Command: ProtocolCommand{
			RequestID:  "req-1",
			ProtocolID: origView.ID,
			Head:       origView.Head,
			Actor:      pubA.ID(),
			Action:     "report",
			Height:     2,
			Report:     origView.Report,
		},
		Signature:   []byte{1, 2, 3, 4},
		ReceiptHash: Hash("rcpt"),
	}}
	clonedEvents := cloneProtocolEvents(origEvents)
	clonedEvents[0].Signature[0] ^= 0xff
	clonedEvents[0].Command.Report.Stage = "mut"
	clonedEvents[0].Command.Report.Attestation.ModelID = "mut"
	if origEvents[0].Signature[0] != 1 || origEvents[0].Command.Report.Stage != "done" || origEvents[0].Command.Report.Attestation.ModelID != "m1" {
		t.Fatal("cloneProtocolEvents aliased Signature or nested Report")
	}
}

func TestOpt3GCMScratchPoolCapAndPoisonOnRelease(t *testing.T) {
	// Subtest 1: production zeroization + poison-on-release direct verification.
	key := bytes.Repeat([]byte{0x42}, 32)
	st, err := OpenStore(filepath.Join(t.TempDir(), "s"), key)
	if err != nil {
		t.Fatal(err)
	}
	id := Hash("gcm-scratch-record")
	payload := map[string]string{"secret": "top-secret-checkpoint-payload-1234567890"}
	if err := st.withLocked(id, func(tx checkpointTx) error {
		return st.writeWith(tx, id, payload)
	}); err != nil {
		t.Fatal(err)
	}

	// Production mode (gcmScratchPoisonByte == 0): escaped slice is zeroed on release.
	gcmScratchPoisonByte.Store(0)
	var escapedZero []byte
	if err := st.withReadOnly(id, func(tx checkpointTx) error {
		return st.withDecryptedCheckpoint(tx, id, func(plain []byte, _ checkpointMeta) error {
			if !bytes.Contains(plain, []byte("top-secret-checkpoint-payload")) {
				return fmt.Errorf("unexpected plaintext %q", plain)
			}
			escapedZero = plain
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	for i, b := range escapedZero {
		if b != 0 {
			t.Fatalf("production release did not zero byte %d: got 0x%02x", i, b)
		}
	}

	// Poison-on-release mode (0xA5): every byte is overwritten with 0xA5 immediately on release.
	const poison = byte(0xA5)
	gcmScratchPoisonByte.Store(uint32(poison))
	defer gcmScratchPoisonByte.Store(0)

	var escapedPoison []byte
	if err := st.withReadOnly(id, func(tx checkpointTx) error {
		return st.withDecryptedCheckpoint(tx, id, func(plain []byte, _ checkpointMeta) error {
			if !bytes.Contains(plain, []byte("top-secret-checkpoint-payload")) {
				return fmt.Errorf("unexpected plaintext %q", plain)
			}
			escapedPoison = plain
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if len(escapedPoison) == 0 {
		t.Fatal("empty plaintext")
	}
	for i, b := range escapedPoison {
		if b != poison {
			t.Fatalf("poison-on-release missed byte %d: got 0x%02x want 0x%02x", i, b, poison)
		}
	}

	// Oversized cap (> maxPooledGCMScratch): scrubbed and dropped (not re-pooled).
	bigSize := maxPooledGCMScratch + 4096
	bigBP := getGCMScratch(bigSize)
	bigSlice := (*bigBP)[:bigSize]
	for i := range bigSlice {
		bigSlice[i] = 0x77
	}
	*bigBP = bigSlice
	putGCMScratch(bigBP, len(bigSlice))
	if *bigBP != nil {
		t.Fatalf("oversized scratch buffer was not dropped: cap=%d", cap(*bigBP))
	}
	for i, b := range bigSlice {
		if b != poison {
			t.Fatalf("oversized scratch buffer byte %d not poisoned: got 0x%02x", i, b)
		}
	}

	// End-to-end SQL + ReadDB + GoalStore + ProtocolStore + CoordinationStore
	// concurrent reads under poison-on-release proving zero aliasing.
	ctx := context.Background()
	for _, dialect := range []SQLDialect{SQLDialectSQLite, SQLDialectPostgres} {
		for _, useReadDB := range []bool{false, true} {
			goalsW, goalsR, _ := v31NewSQLPair(t, dialect)
			tasksW, tasksR, _ := v31NewSQLPair(t, dialect)
			attemptsW, attemptsR, _ := v31NewSQLPair(t, dialect)
			var gRead, tRead, pRead *sql.DB
			if useReadDB {
				gRead, tRead, pRead = goalsR, tasksR, attemptsR
			}
			goals, err := OpenSQLGoalStoreWithReadDB(ctx, goalsW, gRead, dialect, "opt3-g", key)
			if err != nil {
				t.Fatal(err)
			}
			attempts, err := OpenSQLProtocolStoreWithReadDB(ctx, attemptsW, pRead, dialect, "opt3-p", key)
			if err != nil {
				t.Fatal(err)
			}
			tasks, err := OpenSQLCoordinationStoreWithReadDB(ctx, tasksW, tRead, dialect, "opt3-c", key, goals, attempts)
			if err != nil {
				t.Fatal(err)
			}
			actors := v31NewSimpleActors(t)
			goalID, err := goals.Create(GoalSpec{
				Nonce: fmt.Sprintf("opt3-%s-%v", dialect, useReadDB), Purpose: "poison-on-release SQL check",
				ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{actors.ownerPub},
			})
			if err != nil {
				t.Fatal(err)
			}
			specs := make([]TaskSpec, 8)
			for i := range specs {
				specs[i] = v31MakeTaskSpec(goalID, fmt.Sprintf("pt-%02d", i), actors.ownerPub, nil)
			}
			rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: actors.ownerPub.ID(), RequestID: "r1", Tasks: specs}
			if _, err := goals.Apply(rev, Sign(actors.owner, PlanSignatureDomain, rev)); err != nil {
				t.Fatal(err)
			}
			ps, rq, sg := v31MakeClaim(t, actors, goalID, specs[0], "pa-0", 1, 50)
			lease, err := tasks.Claim(rq, sg, ps, 2)
			if err != nil {
				t.Fatal(err)
			}
			v31FinalizeTask(t, actors, attempts, tasks, lease, ps, "ans-0", 3)
			protoID := rq.ProtocolID

			var wg sync.WaitGroup
			errCh := make(chan error, 8)
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for iter := 0; iter < 5; iter++ {
						plan, err := goals.View(goalID)
						if err != nil || len(plan.Revisions) == 0 {
							errCh <- fmt.Errorf("GoalStore.View: err=%v revs=%d", err, len(plan.Revisions))
							return
						}
						pv, err := attempts.View(protoID)
						if err != nil || pv.ID != protoID {
							errCh <- fmt.Errorf("ProtocolStore.View: err=%v id=%s", err, pv.ID)
							return
						}
						pb, err := attempts.Export(protoID)
						if err != nil || len(pb.Events) == 0 {
							errCh <- fmt.Errorf("ProtocolStore.Export: err=%v events=%d", err, len(pb.Events))
							return
						}
						disc, _, err := tasks.DiscoverGoal(goalID, 4)
						if err != nil || len(disc) != 8 {
							errCh <- fmt.Errorf("DiscoverGoal: err=%v len=%d", err, len(disc))
							return
						}
						for _, d := range disc {
							if d.TaskID != d.Task.ID() {
								errCh <- fmt.Errorf("DiscoverGoal memoized TaskID mismatch: got %s want %s", d.TaskID, d.Task.ID())
								return
							}
						}
					}
				}()
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatalf("dialect=%s readDB=%v: %v", dialect, useReadDB, err)
			}
		}
	}
}

func TestOpt3GoalRecordTaskIDMemoizationAndIsolation(t *testing.T) {
	planner, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := planner.Public()
	key := bytes.Repeat([]byte{0x55}, 32)
	dir := filepath.Join(t.TempDir(), "goals")
	gs, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := gs.Create(GoalSpec{
		Nonce:                "memo-g1",
		Purpose:              "verify memoized task IDs and slab isolation",
		ConstraintsHash:      Hash("c"),
		CompletionPolicyHash: Hash("p"),
		Planners:             []Public{pub},
	})
	if err != nil {
		t.Fatal(err)
	}
	tasks := make([]TaskSpec, 4)
	wantIDs := make([]string, 4)
	for i := range tasks {
		tasks[i] = TaskSpec{
			GoalID:            gid,
			Nonce:             fmt.Sprintf("t-%d", i),
			Purpose:           "work",
			Scope:             "s/1",
			SpecificationHash: Hash("spec"),
			AcceptanceHash:    Hash("acc"),
			FailurePolicyHash: Hash("fail"),
			Authority:         pub,
			Outputs:           []string{"out"},
			FailureOutputs:    []string{"err"},
		}
		wantIDs[i] = tasks[i].ID()
	}
	rev := PlanRevision{GoalID: gid, Head: gid, Planner: pub.ID(), RequestID: "r1", Tasks: tasks}
	if _, err := gs.Apply(rev, Sign(planner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}

	// Mutate & append to returned TaskSpec slices from View() and Task() to verify
	// 3-index slab capacity isolation prevents cross-task corruption.
	plan, err := gs.View(gid)
	if err != nil {
		t.Fatal(err)
	}
	gotTasks := plan.Revisions[0].Revision.Tasks
	gotTasks[0].Authority.Signing[0] ^= 0xff
	gotTasks[0].Authority.Signing = append(gotTasks[0].Authority.Signing, 0x99)
	gotTasks[0].Outputs = append(gotTasks[0].Outputs, "extra-slot")
	if !bytes.Equal(gotTasks[1].Authority.Signing, pub.Signing) {
		t.Fatal("append to task[0].Authority.Signing corrupted task[1].Authority.Signing")
	}
	if len(gotTasks[1].Outputs) != 1 || gotTasks[1].Outputs[0] != "out" {
		t.Fatalf("append to task[0].Outputs corrupted task[1].Outputs: %v", gotTasks[1].Outputs)
	}

	// Warm-cache Task() returns exact detached task and preserves original bytes.
	t0, err := gs.Task(gid, wantIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(t0.Authority.Signing, pub.Signing) || t0.ID() != wantIDs[0] {
		t.Fatal("cached goalRecord was mutated by caller")
	}

	// Tampered on-disk goalRecord mapping Tasks[wantIDs[0]] -> task index 1 MUST fail closed.
	var gr goalRecord
	if err := gs.store.withLocked(gid, func(tx checkpointTx) error {
		plain, _, err := gs.store.readEncryptedWithMeta(tx, gid)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(plain, &gr); err != nil {
			return err
		}
		gr.Tasks[wantIDs[0]] = goalTaskLocation{Revision: 0, Task: 1}
		return gs.store.writeWith(tx, gid, gr)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := gs.Task(gid, wantIDs[0]); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("tampered Tasks index got %v, want ErrCorruptStore", err)
	}
}

func TestOpt3ProtocolV3ChallengeDigestAndLazyErrors(t *testing.T) {
	w, _ := NewIdentity()
	wp, _ := w.Public()
	r1, _ := NewIdentity()
	r1p, _ := r1.Public()
	dec, _ := NewIdentity()
	decp, _ := dec.Public()

	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "opt3-v3-check",
		Nonce:        "n1",
		Purpose:      "verify challenge digest parity and lazy error field paths",
		Participants: []Public{wp, r1p, decp},
		Stages: []StageSpec{
			{
				ID:               "s0",
				Kind:             StageKindWork,
				Entry:            true,
				AllowedWorkers:   []string{wp.ID()},
				AllowedWitnesses: []string{r1p.ID()},
				AllowedDeciders:  []string{decp.ID()},
				Quorum:           &WitnessQuorum{RequiredM: 1, TotalN: 1},
			},
			{
				ID:       "s1",
				Kind:     StageKindTerminal,
				Terminal: true,
			},
		},
		Transitions: []TransitionRule{{From: "s0", To: "s1", Condition: TransitionOnAccepted}},
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	targetDigest := Hash("stage-0-artifact")
	gotSlow, err := ComputeReviewChallengeDigest(spec, "s0", targetDigest)
	if err != nil {
		t.Fatal(err)
	}
	gotFast, err := ComputeReviewChallengeDigestFromDigest(specDigest, "s0", targetDigest)
	if err != nil {
		t.Fatal(err)
	}
	if gotSlow != gotFast {
		t.Fatalf("challenge digest mismatch: slow=%s fast=%s", gotSlow, gotFast)
	}

	rep, err := SignStageReport(w, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "s0",
		WorkerID:    wp.ID(),
		ModelFamily: "fam-a",
		Digest:      targetDigest,
		SubmittedAt: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	badRev, err := SignGradedReview(r1, GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         "s0",
		TargetDigest:    targetDigest,
		ReviewerID:      r1p.ID(),
		ModelFamily:     "fam-b",
		Severity:        SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "ok",
		ChallengeDigest: Hash("wrong-challenge"),
	})
	if err != nil {
		t.Fatal(err)
	}
	tx := ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []StageExecution{{
			StageID: "s0",
			Report:  &rep,
			Reviews: []GradedReview{badRev},
			Status:  QuorumAccepted,
		}},
	}
	err = VerifyProtocolV3Transcript(spec, tx)
	var ve *ValidationError
	if !errors.As(err, &ve) || !errors.Is(err, ErrProtocolV3Review) || ve.Field != "stages[0].reviews[0].challenge_digest" {
		t.Fatalf("bad challenge got err=%v (ve=%+v), want ErrProtocolV3Review at stages[0].reviews[0].challenge_digest", err, ve)
	}

	// Valid review + valid transition passes cleanly.
	goodRev, err := SignGradedReview(r1, GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         "s0",
		TargetDigest:    targetDigest,
		ReviewerID:      r1p.ID(),
		ModelFamily:     "fam-b",
		Severity:        SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "ok",
		ChallengeDigest: gotFast,
	})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := SignStageTransition(dec, StageTransitionRecord{
		ProtocolID: spec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "s0",
		ToStage:    "s1",
		Condition:  TransitionOnAccepted,
		DeciderID:  decp.ID(),
		Timestamp:  101,
	})
	if err != nil {
		t.Fatal(err)
	}
	tx.Stages[0].Reviews = []GradedReview{goodRev}
	tx.Transitions = []StageTransitionRecord{tr}
	if err := VerifyProtocolV3Transcript(spec, tx); err != nil {
		t.Fatalf("valid transcript rejected: %v", err)
	}
}
