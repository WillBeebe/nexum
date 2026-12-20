package nex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// Surface 2: SQL Checkpoint Stores (Cross-namespace, Cross-ID, Cache, Races)
// ---------------------------------------------------------------------------

func TestV210Adversarial_SQLCrossNamespaceAndCrossIDTransplants(t *testing.T) {
	t.Parallel()
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		ctx := context.Background()
		db, backing := newTestSQLDB(t, dialect)
		key := randomTestKey(t)

		protoStore, err := OpenSQLProtocolV3Store(ctx, db, dialect, "protocol", key)
		if err != nil {
			t.Fatal(err)
		}
		accordStore, err := OpenSQLAccordV3Store(ctx, db, dialect, "accord", key)
		if err != nil {
			t.Fatal(err)
		}
		goalStore, err := OpenSQLGoalStore(ctx, db, dialect, "goal", key)
		if err != nil {
			t.Fatal(err)
		}
		coordStore, err := OpenSQLCoordinationStore(ctx, db, dialect, "coordination", key, goalStore, protoStore)
		if err != nil {
			t.Fatal(err)
		}
		contractStore, err := OpenSQLStore(ctx, db, dialect, "contract", key)
		if err != nil {
			t.Fatal(err)
		}

		// Create a genuine protocol record in "protocol" namespace.
		pf := newV3TestProtoWorld(t)
		spec := makeV3ProtocolSpec(Hash("xns-proto-"+string(dialect)), "cross-ns test", pf.ownerPub, pf.workerPub, pf.witnessPub)
		pid, err := protoStore.Create(spec)
		if err != nil {
			t.Fatal(err)
		}
		ver, protoRow, ok := backing.rawRow("protocol", pid)
		if !ok {
			t.Fatal("missing protocol row")
		}

		// 1. Copy encrypted protocol row verbatim into accord, coordination, goal, and contract namespaces (same key, same id).
		backing.setRawRow("accord", pid, ver, protoRow)
		if _, err := accordStore.View(pid); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("protocol->accord transplant got %v, want ErrCorruptStore", err)
		}
		backing.setRawRow("coordination", pid, ver, protoRow)
		if _, err := coordStore.Current(Hash("g"), pid); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("protocol->coordination transplant got %v, want ErrCorruptStore", err)
		}
		backing.setRawRow("goal", pid, ver, protoRow)
		if _, err := goalStore.View(pid); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("protocol->goal transplant got %v, want ErrCorruptStore", err)
		}
		backing.setRawRow("contract", pid, ver, protoRow)
		if _, err := contractStore.View(pid); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("protocol->contract transplant got %v, want ErrCorruptStore", err)
		}

		// 2. Copy encrypted accord row into protocol & coordination namespaces.
		fx := newV3GateAccordFx(t, "xns-accord-"+string(dialect), false)
		_, bundle := fx.resolvePublicWith(t, "canary-rollout", 10)
		if _, err := accordStore.PutVerified(bundle, TrustedSoDContextV3{}); err != nil {
			t.Fatal(err)
		}
		aid := fx.accordID
		aVer, accordRow, ok := backing.rawRow("accord", aid)
		if !ok {
			t.Fatal("missing accord row")
		}
		backing.setRawRow("protocol", aid, aVer, accordRow)
		if _, err := protoStore.View(aid); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("accord->protocol transplant got %v, want ErrCorruptStore", err)
		}
		backing.setRawRow("coordination", aid, aVer, accordRow)
		if _, err := coordStore.Current(Hash("g"), aid); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("accord->coordination transplant got %v, want ErrCorruptStore", err)
		}

		// 3. Cross-ID row transplant within the same namespace (protocol, accord, goal).
		otherID := Hash("transplanted-other-id")
		backing.setRawRow("protocol", otherID, ver, protoRow)
		if _, err := protoStore.View(otherID); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("protocol cross-ID transplant got %v, want ErrCorruptStore", err)
		}
		backing.setRawRow("accord", otherID, aVer, accordRow)
		if _, err := accordStore.View(otherID); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("accord cross-ID transplant got %v, want ErrCorruptStore", err)
		}
		owner := pf.ownerPub
		gid, err := goalStore.Create(GoalSpec{
			Nonce: "xid-goal", Purpose: "Cross-ID goal test",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
		})
		if err != nil {
			t.Fatal(err)
		}
		gVer, goalRow, ok := backing.rawRow("goal", gid)
		if !ok {
			t.Fatal("missing goal row")
		}
		backing.setRawRow("goal", otherID, gVer, goalRow)
		if _, err := goalStore.View(otherID); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("goal cross-ID transplant got %v, want ErrCorruptStore", err)
		}
	})
}

func TestV210Adversarial_SQLGoalStoreAuthenticatedWarmCache(t *testing.T) {
	t.Parallel()
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		ctx := context.Background()
		dbA, backing := newTestSQLDB(t, dialect)
		dbB := openPeerSQLDB(t, backing)
		key := randomTestKey(t)

		goalsA, err := OpenSQLGoalStore(ctx, dbA, dialect, "goals", key)
		if err != nil {
			t.Fatal(err)
		}
		attemptsA, err := OpenSQLProtocolV3Store(ctx, dbA, dialect, "attempts", key)
		if err != nil {
			t.Fatal(err)
		}
		goalsB, err := OpenSQLGoalStore(ctx, dbB, dialect, "goals", key)
		if err != nil {
			t.Fatal(err)
		}
		attemptsB, err := OpenSQLProtocolV3Store(ctx, dbB, dialect, "attempts", key)
		if err != nil {
			t.Fatal(err)
		}
		tasksB, err := OpenSQLCoordinationStore(ctx, dbB, dialect, "tasks", key, goalsB, attemptsB)
		if err != nil {
			t.Fatal(err)
		}
		_ = attemptsA

		pf := newV3TestProtoWorld(t)
		owner := pf.ownerPub
		goalID, err := goalsA.Create(GoalSpec{
			Nonce: "goal-auth-cache", Purpose: "Test GoalStore authenticated warm cache",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
		})
		if err != nil {
			t.Fatal(err)
		}
		fx := newV3GateAccordFx(t, "goal-auth-accord-"+string(dialect), false)
		gate1 := AccordGate{ID: "g1", GoalID: goalID, AccordID: fx.accordID, Purpose: "Gate 1"}
		task1 := makeBranchTask(goalID, "t1", pf, owner, nil, TaskGateDependency{
			GateID: "g1", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout",
		})
		rev1 := PlanRevision{
			GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1",
			Gates: []AccordGate{gate1}, Tasks: []TaskSpec{task1},
		}
		head1, err := goalsA.Apply(rev1, Sign(pf.owner, PlanSignatureDomain, rev1))
		if err != nil {
			t.Fatal(err)
		}

		if _, err := goalsB.Task(goalID, task1.ID()); err != nil {
			t.Fatal(err)
		}
		before := goalsB.Stats()
		if _, err := goalsB.Gate(goalID, "g1"); err != nil {
			t.Fatal(err)
		}
		after := goalsB.Stats()
		if after.CacheHits != before.CacheHits+1 || after.AuthDecryptOps != before.AuthDecryptOps+1 || after.ReplayValidationOps != before.ReplayValidationOps {
			t.Fatalf("expected authenticated GoalStore cache hit without replay: before=%+v after=%+v", before, after)
		}

		gate2 := AccordGate{ID: "g2", GoalID: goalID, AccordID: fx.accordID, Purpose: "Gate 2"}
		task2 := makeBranchTask(goalID, "t2", pf, owner, nil, TaskGateDependency{
			GateID: "g2", RequiredPhase: AccordPhaseExpired,
		})
		rev2 := PlanRevision{
			GoalID: goalID, Head: head1, Planner: owner.ID(), RequestID: "r2",
			Gates: []AccordGate{gate2}, Tasks: []TaskSpec{task2},
		}
		if _, err := goalsA.Apply(rev2, Sign(pf.owner, PlanSignatureDomain, rev2)); err != nil {
			t.Fatal(err)
		}
		if _, err := goalsB.Gate(goalID, "g2"); err != nil {
			t.Fatalf("Pod B Gate(g2) after Pod A rev2: %v", err)
		}
		if _, err := goalsB.Task(goalID, task2.ID()); err != nil {
			t.Fatalf("Pod B Task(t2) after Pod A rev2: %v", err)
		}

		origVer, origPayload, ok := backing.rawRow("goals", goalID)
		if !ok {
			t.Fatal("missing goals SQL row")
		}
		tampered := bytes.Clone(origPayload)
		tampered[len(tampered)-1] ^= 0xff
		backing.setRawRow("goals", goalID, origVer, tampered)

		if _, err := goalsB.View(goalID); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("GoalStore.View on corrupt row got %v, want ErrCorruptStore", err)
		}
		if _, err := goalsB.Task(goalID, task1.ID()); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("GoalStore.Task on corrupt row (warm cache) got %v, want ErrCorruptStore", err)
		}
		if _, err := goalsB.Gate(goalID, "g1"); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("GoalStore.Gate on corrupt row (warm cache) got %v, want ErrCorruptStore", err)
		}
		if _, err := tasksB.GateStatus(goalID, "g1"); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("CoordinationStore.GateStatus on corrupt GoalStore row got %v, want ErrCorruptStore", err)
		}
		sp, rq, sg := makeClaimForTask(t, pf, goalID, task1, "claim-corrupt-goal", 1, 50)
		if _, err := tasksB.Claim(rq, sg, sp, 11); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("CoordinationStore.Claim on corrupt GoalStore row got %v, want ErrCorruptStore", err)
		}

		backing.setRawRow("goals", goalID, origVer, origPayload)
		if _, err := goalsB.Gate(goalID, "g1"); err != nil {
			t.Fatalf("GoalStore.Gate recovery after restore failed: %v", err)
		}
	})
}

func TestV210Adversarial_SQLWarmCacheSameVersionReencryptedMutation(t *testing.T) {
	t.Parallel()
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		ctx := context.Background()
		dbA, backing := newTestSQLDB(t, dialect)
		dbB := openPeerSQLDB(t, backing)
		key := randomTestKey(t)

		// Even if an attacker re-encrypts DIFFERENT corrupt plaintext with the SAME key
		// and restores the EXACT SAME SQL version number, warm caches on ProtocolV3Store
		// and AccordV3Store detect plainDigest mismatch and fail closed!
		accA, _ := OpenSQLAccordV3Store(ctx, dbA, dialect, "acc-plain", key)
		accB, _ := OpenSQLAccordV3Store(ctx, dbB, dialect, "acc-plain", key)
		fx := newV3GateAccordFx(t, "samever-acc-"+string(dialect), false)
		_, bundle := fx.resolvePublicWith(t, "canary-rollout", 10)
		if _, err := accA.PutVerified(bundle, TrustedSoDContextV3{}); err != nil {
			t.Fatal(err)
		}
		aid := fx.accordID
		if _, err := accB.View(aid); err != nil {
			t.Fatal(err)
		}
		origVer, _, ok := backing.rawRow("acc-plain", aid)
		if !ok {
			t.Fatal("missing accord row")
		}
		if err := accA.store.withLocked(aid, func(tx checkpointTx) error {
			return accA.store.writeWith(tx, aid, storedAccordV3Record{WireGeneration: WireGenerationV3, WireSchema: WireSchemaV3, StoreSchema: StoreSchemaV3, RawSignedBytes: []byte("{}")})
		}); err != nil {
			t.Fatal(err)
		}
		_, badPayload, _ := backing.rawRow("acc-plain", aid)
		backing.setRawRow("acc-plain", aid, origVer, badPayload)
		if _, err := accB.View(aid); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("AccordV3Store warm cache did not detect same-version re-encrypted corrupt payload: %v", err)
		}

		// Same attack on ProtocolV3Store warm cache.
		protoA, _ := OpenSQLProtocolV3Store(ctx, dbA, dialect, "proto-plain", key)
		protoB, _ := OpenSQLProtocolV3Store(ctx, dbB, dialect, "proto-plain", key)
		pf := newV3TestProtoWorld(t)
		spec := makeV3ProtocolSpec(Hash("samever-proto-"+string(dialect)), "samever", pf.ownerPub, pf.workerPub, pf.witnessPub)
		pid, err := protoA.Create(spec)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := protoB.View(pid); err != nil {
			t.Fatal(err)
		}
		pOrigVer, _, _ := backing.rawRow("proto-plain", pid)
		if err := protoA.store.withLocked(pid, func(tx checkpointTx) error {
			return protoA.store.writeWith(tx, pid, storedProtocolV3Record{WireGeneration: WireGenerationV3, WireSchema: WireSchemaV3, StoreSchema: StoreSchemaV3, RawSpecBytes: []byte("{}")})
		}); err != nil {
			t.Fatal(err)
		}
		_, badProtoPayload, _ := backing.rawRow("proto-plain", pid)
		backing.setRawRow("proto-plain", pid, pOrigVer, badProtoPayload)
		if _, err := protoB.View(pid); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("ProtocolV3Store warm cache did not detect same-version re-encrypted corrupt payload: %v", err)
		}
	})
}

// ---------------------------------------------------------------------------
// Surface 3: AccordGate Conditional DAGs & Fail-Closed Consistency
// ---------------------------------------------------------------------------

func TestV210Adversarial_GateCheckpointFailClosedConsistency(t *testing.T) {
	t.Parallel()
	_, _, goals, _, tasks, accords := gateTestStores(t)
	pf := newV3TestProtoWorld(t)
	owner := pf.ownerPub
	fx := newV3GateAccordFx(t, "defect1-gate", false)
	pinnedAccordID := fx.accordID

	goalID, err := goals.Create(GoalSpec{
		Nonce: "defect1-gate-consistency", Purpose: "Verify gate checkpoint AccordID & AllowedOptions fail-closed",
		ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}
	gate := AccordGate{
		ID:             "release-gate",
		GoalID:         goalID,
		AccordID:       pinnedAccordID,
		Purpose:        "Pinned release gate",
		AllowedOptions: []string{"canary-rollout", "full-rollout"},
	}
	canaryCommit := fx.optionCommit("canary-rollout")
	canaryTask := makeBranchTask(goalID, "canary-task", pf, owner, nil, TaskGateDependency{
		GateID:             "release-gate",
		RequiredPhase:      AccordPhaseDecided,
		OptionID:           "canary-rollout",
		ExpectedCommitment: canaryCommit,
	})
	rev := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1",
		Gates: []AccordGate{gate}, Tasks: []TaskSpec{canaryTask},
	}
	if _, err := goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}
	honestHead, honestBundle := driveV3AccordInStore(t, accords, fx, "canary-rollout")
	gateKey := gateRecordKey(goalID, "release-gate")

	// Case A: Persisted gateCheckpoint has mismatched AccordID -> ALL 4 entrypoints return ErrCorruptStore!
	badAccordCP := gateCheckpoint{
		Version: gateCheckpointVersion,
		Resolution: GateResolution{
			GoalID:            goalID,
			GateID:            "release-gate",
			AccordID:          Hash("rogue-unpinned-accord"),
			Head:              Hash("rogue-head"),
			Phase:             AccordPhaseDecided,
			WinningOptionID:   "canary-rollout",
			WinningCommitment: canaryCommit,
			OutcomeHash:       Hash("rogue-outcome"),
			ResolvedAtHeight:  10,
		},
	}
	if err := tasks.store.write(gateKey, badAccordCP); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tasks.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("DiscoverGoal on mismatched AccordID got %v, want ErrCorruptStore", err)
	}
	if _, err := tasks.GateStatus(goalID, "release-gate"); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("GateStatus on mismatched AccordID got %v, want ErrCorruptStore", err)
	}
	sp, rq, sg := makeClaimForTask(t, pf, goalID, canaryTask, "claim-rogue-gate", 1, 50)
	if _, err := tasks.Claim(rq, sg, sp, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("Claim on mismatched AccordID got %v, want ErrCorruptStore", err)
	}
	if _, err := tasks.RecordAccord(goalID, "release-gate", honestBundle, honestHead, TrustedSoDContextV3{}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("RecordAccord on mismatched AccordID got %v, want ErrCorruptStore", err)
	}

	// Case B: Persisted gateCheckpoint has pinned AccordID but WinningOptionID outside gate.AllowedOptions -> ALL 4 return ErrCorruptStore!
	disallowedCP := gateCheckpoint{
		Version: gateCheckpointVersion,
		Resolution: GateResolution{
			GoalID:            goalID,
			GateID:            "release-gate",
			AccordID:          pinnedAccordID,
			Head:              Hash("disallowed-head"),
			Phase:             AccordPhaseDecided,
			WinningOptionID:   "hold-release",
			WinningCommitment: fx.optionCommit("hold-release"),
			OutcomeHash:       Hash("disallowed-outcome"),
			ResolvedAtHeight:  10,
		},
	}
	if err := tasks.store.write(gateKey, disallowedCP); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tasks.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("DiscoverGoal on disallowed WinningOptionID got %v, want ErrCorruptStore", err)
	}
	if _, err := tasks.GateStatus(goalID, "release-gate"); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("GateStatus on disallowed WinningOptionID got %v, want ErrCorruptStore", err)
	}
	if _, err := tasks.Claim(rq, sg, sp, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("Claim on disallowed WinningOptionID got %v, want ErrCorruptStore", err)
	}
	if _, err := tasks.RecordAccord(goalID, "release-gate", honestBundle, honestHead, TrustedSoDContextV3{}); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("RecordAccord on disallowed WinningOptionID got %v, want ErrCorruptStore", err)
	}

	// Case C: Tampered goalRecord with invalid TaskGateDependency (RequiredPhase="open") -> DiscoverGoal returns ErrCorruptStore!
	_ = os.Remove(tasks.store.path(gateKey))
	rawGoal, err := goals.store.readEncrypted(goalID)
	if err != nil {
		t.Fatal(err)
	}
	var gr goalRecord
	if err := json.Unmarshal(rawGoal, &gr); err != nil {
		t.Fatal(err)
	}
	gr.Plan.Revisions[0].Revision.Tasks[0].GateDependencies[0].RequiredPhase = AccordPhaseOpen
	if err := goals.store.write(goalID, gr); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tasks.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("DiscoverGoal on invalid persisted TaskGateDependency got %v, want ErrCorruptStore", err)
	}
}

func TestV210Adversarial_AccordGateCorruptPlanAndSwappedCheckpoints(t *testing.T) {
	t.Parallel()
	_, _, goals, _, tasks, accords := gateTestStores(t)
	pf := newV3TestProtoWorld(t)
	owner := pf.ownerPub
	fx := newV3GateAccordFx(t, "gate-corrupt-matrix", false)
	accordID := fx.accordID

	goalID, err := goals.Create(GoalSpec{
		Nonce: "gate-corrupt-matrix", Purpose: "Verify DiscoverGoal fail-closed on swapped/corrupt checkpoints",
		ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
	})
	if err != nil {
		t.Fatal(err)
	}
	gate1 := AccordGate{ID: "gate-1", GoalID: goalID, AccordID: accordID, Purpose: "Gate 1", AllowedOptions: []string{"canary-rollout"}}
	gate2 := AccordGate{ID: "gate-2", GoalID: goalID, AccordID: accordID, Purpose: "Gate 2", AllowedOptions: []string{"canary-rollout"}}
	task1 := makeBranchTask(goalID, "task-multi-gate", pf, owner, nil,
		TaskGateDependency{GateID: "gate-1", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout"},
		TaskGateDependency{GateID: "gate-2", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout"},
	)
	rev := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1",
		Gates: []AccordGate{gate1, gate2}, Tasks: []TaskSpec{task1},
	}
	if _, err := goals.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}

	winHead, winBundle := driveV3AccordInStore(t, accords, fx, "canary-rollout")
	if _, err := tasks.RecordAccord(goalID, "gate-1", winBundle, winHead, TrustedSoDContextV3{}); err != nil {
		t.Fatal(err)
	}
	sp, rq, sg := makeClaimForTask(t, pf, goalID, task1, "multi-claim-1", 1, 50)
	if _, err := tasks.Claim(rq, sg, sp, 11); !errors.Is(err, ErrTaskDependency) {
		t.Fatalf("Claim with 1/2 gates resolved got %v, want ErrTaskDependency", err)
	}

	key1 := gateRecordKey(goalID, "gate-1")
	key2 := gateRecordKey(goalID, "gate-2")
	raw1, err := os.ReadFile(tasks.store.path(key1))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tasks.store.path(key2), raw1, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tasks.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("swapped gate record file got %v, want ErrCorruptStore", err)
	}
	if _, err := tasks.GateStatus(goalID, "gate-2"); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("GateStatus on swapped gate file got %v, want ErrCorruptStore", err)
	}

	res1, err := tasks.GateStatus(goalID, "gate-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := tasks.store.write(key2, gateCheckpoint{Version: gateCheckpointVersion, Resolution: res1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tasks.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("re-encrypted mismatched GateID checkpoint got %v, want ErrCorruptStore", err)
	}
	if _, err := tasks.GateStatus(goalID, "gate-2"); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("GateStatus on mismatched GateID checkpoint got %v, want ErrCorruptStore", err)
	}

	if err := os.Remove(tasks.store.path(key2)); err != nil {
		t.Fatal(err)
	}
	if _, err := tasks.RecordAccord(goalID, "gate-2", winBundle, winHead, TrustedSoDContextV3{}); err != nil {
		t.Fatal(err)
	}
	if _, err := tasks.Claim(rq, sg, sp, 11); err != nil {
		t.Fatalf("Claim after both gates resolved failed: %v", err)
	}

	rawTask, err := tasks.store.readEncrypted(task1.ID())
	if err != nil {
		t.Fatal(err)
	}
	var tcp taskCheckpoint
	if err := json.Unmarshal(rawTask, &tcp); err != nil {
		t.Fatal(err)
	}
	if err := tasks.store.write(key2, tcp); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tasks.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("task checkpoint written to gate key got %v, want ErrCorruptStore", err)
	}
	if err := os.Remove(tasks.store.path(key2)); err != nil {
		t.Fatal(err)
	}
	if _, err := tasks.RecordAccord(goalID, "gate-2", winBundle, winHead, TrustedSoDContextV3{}); err != nil {
		t.Fatal(err)
	}

	rawGoal, err := goals.store.readEncrypted(goalID)
	if err != nil {
		t.Fatal(err)
	}
	var gr goalRecord
	if err := json.Unmarshal(rawGoal, &gr); err != nil {
		t.Fatal(err)
	}
	gr.Plan.Revisions[0].Revision.Tasks[0].GateDependencies = append(
		gr.Plan.Revisions[0].Revision.Tasks[0].GateDependencies,
		TaskGateDependency{GateID: "ghost-gate", RequiredPhase: AccordPhaseExpired},
	)
	if err := goals.store.write(goalID, gr); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tasks.DiscoverGoal(goalID, 11); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("DiscoverGoal on undeclared gate reference got %v, want ErrCorruptStore", err)
	}
}

func TestV210Adversarial_SQLMultiPodSealedAccordAndGateRace(t *testing.T) {
	t.Parallel()
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		ctx := context.Background()
		dbA, backing := newTestSQLDB(t, dialect)
		dbB := openPeerSQLDB(t, backing)
		if dialect == SQLDialectSQLite {
			dbA.SetMaxOpenConns(1)
			dbB.SetMaxOpenConns(1)
		}
		key := randomTestKey(t)

		goalsA, _ := OpenSQLGoalStore(ctx, dbA, dialect, "adv-goals", key)
		attemptsA, _ := OpenSQLProtocolV3Store(ctx, dbA, dialect, "adv-attempts", key)
		tasksA, _ := OpenSQLCoordinationStore(ctx, dbA, dialect, "adv-tasks", key, goalsA, attemptsA)
		accordsA, _ := OpenSQLAccordV3Store(ctx, dbA, dialect, "adv-accords", key)

		goalsB, _ := OpenSQLGoalStore(ctx, dbB, dialect, "adv-goals", key)
		attemptsB, _ := OpenSQLProtocolV3Store(ctx, dbB, dialect, "adv-attempts", key)
		tasksB, _ := OpenSQLCoordinationStore(ctx, dbB, dialect, "adv-tasks", key, goalsB, attemptsB)
		accordsB, _ := OpenSQLAccordV3Store(ctx, dbB, dialect, "adv-accords", key)

		fx := newV3GateAccordFx(t, "adv-sealed-"+string(dialect), true)
		finalHead, _ := driveV3AccordInStore(t, accordsA, fx, "canary-rollout")
		aid := fx.accordID

		vB, err := accordsB.View(aid)
		if err != nil || vB.Phase != AccordPhaseDecided || vB.Head != finalHead {
			t.Fatalf("Pod B stale sealed accord view: %+v err=%v", vB, err)
		}
		bundle, err := accordsB.ExportBundle(aid)
		if err != nil {
			t.Fatal(err)
		}

		pf := newV3TestProtoWorld(t)
		owner := pf.ownerPub
		goalID, err := goalsA.Create(GoalSpec{
			Nonce: "sql-sealed-dag-race", Purpose: "Multi-pod sealed gate race",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{owner},
		})
		if err != nil {
			t.Fatal(err)
		}
		gate := AccordGate{ID: "sealed-gate", GoalID: goalID, AccordID: aid, Purpose: "Sealed gate", AllowedOptions: []string{"canary-rollout", "full-rollout"}}
		canTask := makeBranchTask(goalID, "can", pf, owner, nil, TaskGateDependency{
			GateID: "sealed-gate", RequiredPhase: AccordPhaseDecided, OptionID: "canary-rollout",
			ExpectedCommitment: fx.optionCommit("canary-rollout"),
		})
		rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: owner.ID(), RequestID: "r1", Gates: []AccordGate{gate}, Tasks: []TaskSpec{canTask}}
		if _, err := goalsA.Apply(rev, Sign(pf.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		if _, _, err := tasksB.DiscoverGoal(goalID, 11); err != nil {
			t.Fatal(err)
		}
		if _, err := tasksA.RecordAccord(goalID, "sealed-gate", bundle, finalHead, TrustedSoDContextV3{}); err != nil {
			t.Fatal(err)
		}
		discB, _, err := tasksB.DiscoverGoal(goalID, 11)
		if err != nil || len(discB) != 1 || !discB[0].GatesReady {
			t.Fatalf("Pod B warm cache did not observe Pod A RecordAccord: %+v err=%v", discB, err)
		}

		const workers = 6
		var wg sync.WaitGroup
		start := make(chan struct{})
		claimErrs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			peerDB := openPeerSQLDB(t, backing)
			if dialect == SQLDialectSQLite {
				peerDB.SetMaxOpenConns(1)
			}
			gP, _ := OpenSQLGoalStore(ctx, peerDB, dialect, "adv-goals", key)
			aP, _ := OpenSQLProtocolV3Store(ctx, peerDB, dialect, "adv-attempts", key)
			tP, _ := OpenSQLCoordinationStore(ctx, peerDB, dialect, "adv-tasks", key, gP, aP)
			sp, rq, sg := makeClaimForTask(t, pf, goalID, canTask, fmt.Sprintf("race-c-%d", i), 1, 50)
			wg.Add(1)
			go func(cs *CoordinationStore, r ClaimRequest, s []byte, p ProtocolSpecV3) {
				defer wg.Done()
				<-start
				_, _, _ = cs.DiscoverGoal(goalID, 11)
				_, _ = cs.GateStatus(goalID, "sealed-gate")
				_, err := cs.Claim(r, s, p, 11)
				claimErrs <- err
			}(tP, rq, sg, sp)
		}
		close(start)
		wg.Wait()
		close(claimErrs)

		wins, stales := 0, 0
		for err := range claimErrs {
			if err == nil {
				wins++
			} else if errors.Is(err, ErrTaskStale) {
				stales++
			} else {
				t.Fatalf("unexpected concurrent gated Claim error: %v", err)
			}
		}
		if wins != 1 || stales != workers-1 {
			t.Fatalf("concurrent gated Claim race: wins=%d stales=%d want 1/%d", wins, stales, workers-1)
		}
	})
}
