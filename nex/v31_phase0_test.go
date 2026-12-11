package nex

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Shared test & benchmark helpers for Blueprint Phase 0 (Nexum v3.1)
// ---------------------------------------------------------------------------

func v31RandomKey(tb testing.TB) []byte {
	tb.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		tb.Fatalf("rand.Read: %v", err)
	}
	return key
}

func v31NewSQLPair(tb testing.TB, dialect SQLDialect) (*sql.DB, *sql.DB, *memSQLDB) {
	tb.Helper()
	dsn := fmt.Sprintf("v31-%s-%d", dialect, testSQLSeq.Add(1))
	backing := &memSQLDB{
		dsn:         dsn,
		dialect:     dialect,
		rows:        make(map[memRowKey]memCheckpointRow),
		locks:       make(map[string]int64),
		pgLocks:     make(map[int64]chan struct{}),
		pgLockOwner: make(map[int64]*memSQLTx),
	}
	testSQLRegistryMu.Lock()
	testSQLRegistry[dsn] = backing
	testSQLRegistryMu.Unlock()

	writeDB, err := sql.Open(testSQLDriverName, dsn)
	if err != nil {
		tb.Fatalf("sql.Open write(%s): %v", dialect, err)
	}
	if dialect == SQLDialectSQLite {
		writeDB.SetMaxOpenConns(1)
	} else {
		writeDB.SetMaxOpenConns(16)
	}
	readDB, err := sql.Open(testSQLDriverName, dsn)
	if err != nil {
		_ = writeDB.Close()
		tb.Fatalf("sql.Open read(%s): %v", dialect, err)
	}
	readDB.SetMaxOpenConns(16)
	tb.Cleanup(func() {
		_ = readDB.Close()
		_ = writeDB.Close()
		testSQLRegistryMu.Lock()
		delete(testSQLRegistry, dsn)
		testSQLRegistryMu.Unlock()
	})
	return writeDB, readDB, backing
}

func v31OpenPeerPool(tb testing.TB, backing *memSQLDB, maxConns int) *sql.DB {
	tb.Helper()
	db, err := sql.Open(testSQLDriverName, backing.dsn)
	if err != nil {
		tb.Fatalf("sql.Open peer(%s): %v", backing.dialect, err)
	}
	db.SetMaxOpenConns(maxConns)
	tb.Cleanup(func() { _ = db.Close() })
	return db
}

func v31NewIdentity(tb testing.TB) (Identity, Public) {
	tb.Helper()
	id, err := NewIdentity()
	if err != nil {
		tb.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		tb.Fatalf("Public: %v", err)
	}
	return id, pub
}

type v31SimpleActors struct {
	owner, worker, witness      Identity
	ownerPub, workerPub, witPub Public
}

func v31NewSimpleActors(tb testing.TB) v31SimpleActors {
	tb.Helper()
	o, op := v31NewIdentity(tb)
	w, wp := v31NewIdentity(tb)
	v, vp := v31NewIdentity(tb)
	return v31SimpleActors{
		owner: o, worker: w, witness: v,
		ownerPub: op, workerPub: wp, witPub: vp,
	}
}

func v31MakeTaskSpec(goalID, nonce string, owner Public, deps []TaskDependency, gateDeps ...TaskGateDependency) TaskSpec {
	return TaskSpec{
		GoalID:            goalID,
		Nonce:             nonce,
		Purpose:           "v3.1 phase 0 task " + nonce,
		Scope:             "v31/phase0/" + nonce,
		SpecificationHash: Hash("spec-" + nonce),
		AcceptanceHash:    Hash("accept-" + nonce),
		FailurePolicyHash: Hash("fail-" + nonce),
		Authority:         owner,
		Outputs:           []string{"answer"},
		FailureOutputs:    []string{"failure"},
		Dependencies:      deps,
		GateDependencies:  gateDeps,
	}
}

func v31MakeClaim(tb testing.TB, actors v31SimpleActors, goalID string, task TaskSpec, nonce string, gen, leaseUntil uint64) (ProtocolSpec, ClaimRequest, []byte) {
	tb.Helper()
	spec := ProtocolSpec{
		Version:           ProtocolVersionV2,
		TaskID:            task.ID(),
		Generation:        gen,
		Nonce:             nonce,
		Purpose:           task.Purpose,
		IntendedOutcome:   "deliver verified output",
		Scope:             task.Scope,
		SpecificationHash: task.SpecificationHash,
		AcceptanceHash:    task.AcceptanceHash,
		FailurePolicyHash: task.FailurePolicyHash,
		Initiator:         actors.ownerPub.ID(),
		Participants:      []Public{actors.ownerPub, actors.workerPub, actors.witPub},
		Roles: []RoleGrant{
			{
				ID: "owner", Actor: actors.ownerPub.ID(), Label: "owner", Scope: task.Scope,
				Permissions:     []ProtocolPermission{PermitCommit, PermitDecide, PermitReturn},
				ExpiresAtHeight: 40, LimitsHash: Hash("lim"), EvidenceObligation: Hash("ev"),
			},
			{
				ID: "worker", Actor: actors.workerPub.ID(), Label: "worker", Scope: task.Scope,
				Permissions:     []ProtocolPermission{PermitWork, PermitReturn},
				ExpiresAtHeight: 40, LimitsHash: Hash("lim"), EvidenceObligation: Hash("ev"),
			},
			{
				ID: "witness", Actor: actors.witPub.ID(), Label: "witness", Scope: task.Scope,
				Permissions:     []ProtocolPermission{PermitReview},
				ExpiresAtHeight: 40, LimitsHash: Hash("lim"), EvidenceObligation: Hash("ev"),
			},
		},
		WorkByHeight:      20,
		ReturnByHeight:    40,
		RequiredWitnesses: []string{actors.witPub.ID()},
		DissentPolicy:     "record",
		Return: ReturnRequirements{
			SuccessArtifacts:   []string{"answer"},
			FailureArtifacts:   []string{"failure"},
			AllowedDisposition: []string{"continue", "retry"},
		},
		MaxEvents: 32,
	}
	p, err := NewProtocol(spec)
	if err != nil {
		tb.Fatalf("NewProtocol(%s): %v", nonce, err)
	}
	req := ClaimRequest{
		GoalID:             goalID,
		TaskID:             task.ID(),
		WorkerID:           actors.workerPub.ID(),
		RequestID:          nonce,
		ProtocolID:         p.View().ID,
		ExpectedGeneration: gen - 1,
		LeaseUntilHeight:   leaseUntil,
	}
	return spec, req, Sign(actors.owner, ClaimSignatureDomain, req)
}

func v31FinalizeTask(tb testing.TB, actors v31SimpleActors, attempts *ProtocolStore, tasks *CoordinationStore, lease TaskLease, spec ProtocolSpec, content string, height uint64) (TaskResult, string, string) {
	tb.Helper()
	ansDigest := Hash(content)
	ansRef := ArtifactRef{Digest: ansDigest, Size: uint64(len(content)), MediaType: "text/plain"}
	v, err := attempts.Transact(lease.ProtocolID, height,
		func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
			c := ProtocolCommand{RequestID: "a0", ProtocolID: v.ID, Head: v.Head, Height: height, Actor: actors.ownerPub.ID(), Action: "admit"}
			return c, Sign(actors.owner, "protocol", c), true, nil
		},
		func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
			c := ProtocolCommand{RequestID: "a1", ProtocolID: v.ID, Head: v.Head, Height: height, Actor: actors.workerPub.ID(), Action: "admit"}
			return c, Sign(actors.worker, "protocol", c), true, nil
		},
		func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
			c := ProtocolCommand{RequestID: "a2", ProtocolID: v.ID, Head: v.Head, Height: height, Actor: actors.witPub.ID(), Action: "admit"}
			return c, Sign(actors.witness, "protocol", c), true, nil
		},
		func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
			c := ProtocolCommand{RequestID: "cm", ProtocolID: v.ID, Head: v.Head, Height: height, Actor: actors.ownerPub.ID(), GrantID: "owner", Scope: spec.Scope, Action: "commit"}
			return c, Sign(actors.owner, "protocol", c), true, nil
		},
		func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
			c := ProtocolCommand{
				RequestID: "rp", ProtocolID: v.ID, Head: v.Head, Height: height,
				Actor: actors.workerPub.ID(), GrantID: "worker", Scope: spec.Scope, Action: "report",
				Report: &WorkReport{
					Outcome: WorkCompleted, Stage: "work", ReasonHash: Hash("done"), Evidence: []string{ansDigest},
					Manifest: &EvidenceManifest{MethodHash: Hash("m"), Outputs: []NamedArtifact{{Name: "answer", Ref: ansRef}}},
				},
			}
			return c, Sign(actors.worker, "protocol", c), true, nil
		},
		func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
			c := ProtocolCommand{
				RequestID: "rv", ProtocolID: v.ID, Head: v.Head, Height: height,
				Actor: actors.witPub.ID(), GrantID: "witness", Scope: spec.Scope, Action: "review",
				Review: &WitnessReview{ReportHash: Hash(v.Report), AssessmentHash: Hash("ok")},
			}
			return c, Sign(actors.witness, "protocol", c), true, nil
		},
		func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
			c := ProtocolCommand{
				RequestID: "rs", ProtocolID: v.ID, Head: v.Head, Height: height,
				Actor: actors.ownerPub.ID(), GrantID: "owner", Scope: spec.Scope, Action: "resolve",
				Resolution: &Resolution{ReportHash: Hash(v.Report), Outcome: "accept", ReasonHash: Hash("ok")},
			}
			return c, Sign(actors.owner, "protocol", c), true, nil
		},
		func(v ProtocolView) (ProtocolCommand, []byte, bool, error) {
			c := ProtocolCommand{
				RequestID: "rt", ProtocolID: v.ID, Head: v.Head, Height: height,
				Actor: actors.workerPub.ID(), GrantID: "worker", Scope: spec.Scope, Action: "return",
				Return: &ReturnManifest{
					ResolutionHash: Hash(v.Resolution), ReviewsHash: Hash(v.Reviews), Evidence: v.Report.Evidence,
					Uncertainty: "bounded", SafeAssumptions: []string{"verified"},
					Artifacts:   []ReturnArtifact{{ID: "answer", Commitment: ansDigest, ReuseRestrictions: "none"}},
					Disposition: "continue",
				},
			}
			return c, Sign(actors.worker, "protocol", c), true, nil
		},
	)
	if err != nil {
		tb.Fatalf("attempts.Transact(%s): %v", lease.ProtocolID, err)
	}
	res, err := tasks.Finalize(lease, v.Head, height)
	if err != nil {
		tb.Fatalf("tasks.Finalize(%s): %v", lease.TaskID, err)
	}
	return res, v.Head, ansDigest
}

func v31MakePlainAccord(tb testing.TB, nonce string) (AccordSpec, Identity, Public) {
	tb.Helper()
	voter, voterPub := v31NewIdentity(tb)
	_, voter2Pub := v31NewIdentity(tb)
	scope := "v31/accord/" + nonce
	spec := AccordSpec{
		Version:      AccordVersion,
		Nonce:        nonce,
		Purpose:      "v3.1 gate decision " + nonce,
		Scope:        scope,
		PolicyHash:   Hash("policy-" + nonce),
		Participants: []Public{voterPub, voter2Pub},
		Roles: []AccordRoleGrant{
			{
				ID:              "voter-1",
				Actor:           voterPub.ID(),
				Scope:           scope,
				DomainRoles:     []string{"release"},
				Permissions:     []AccordPermission{AccordPermitVote, AccordPermitResolve},
				Weight:          1,
				ExpiresAtHeight: 20,
				LimitsHash:      Hash("lim"),
			},
			{
				ID:              "voter-2",
				Actor:           voter2Pub.ID(),
				Scope:           scope,
				DomainRoles:     []string{"release"},
				Permissions:     []AccordPermission{AccordPermitVote},
				Weight:          1,
				ExpiresAtHeight: 20,
				LimitsHash:      Hash("lim2"),
			},
		},
		Options: []AccordOption{
			{
				ID: "canary", Title: "Canary rollout", Priority: 1,
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: Hash("canary"), ParametersHash: Hash("p1")},
			},
			{
				ID: "hold", Title: "Hold rollout", Priority: 2,
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash("hold"), ParametersHash: Hash("p2")},
			},
		},
		VoteByHeight:    10,
		ResolveByHeight: 20,
		Rules: DecisionRules{
			BallotMode:             BallotApproval,
			MinParticipationCount:  1,
			MinParticipationWeight: 1,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			Veto:                   VetoPolicy{Mode: VetoDisabled},
			TieBreak:               TieBreakLowestPriority,
		},
		MaxEvents: 16,
	}
	return spec, voter, voterPub
}

func v31DrivePlainAccord(tb testing.TB, accords *AccordStore, spec AccordSpec, voter Identity, voterPub Public, optionID string) (string, AccordBundle) {
	tb.Helper()
	aid, err := accords.Create(spec)
	if err != nil {
		tb.Fatalf("accords.Create: %v", err)
	}
	vCmd, err := accords.Prepare(aid, voterPub.ID(), "voter-1", spec.Scope, "vote", "v-1", 2)
	if err != nil {
		tb.Fatalf("accords.Prepare(vote): %v", err)
	}
	vCmd.Vote = &VotePayload{OptionID: optionID, Position: BallotApprove, RationaleHash: Hash("ok")}
	vSig, err := SignAccordCommand(voter, vCmd)
	if err != nil {
		tb.Fatalf("SignAccordCommand(vote): %v", err)
	}
	if _, err := accords.Apply(aid, vCmd, vSig, 2); err != nil {
		tb.Fatalf("accords.Apply(vote): %v", err)
	}
	rCmd, err := accords.Prepare(aid, voterPub.ID(), "voter-1", spec.Scope, "resolve", "res-1", 10)
	if err != nil {
		tb.Fatalf("accords.Prepare(resolve): %v", err)
	}
	rCmd.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
	rSig, err := SignAccordCommand(voter, rCmd)
	if err != nil {
		tb.Fatalf("SignAccordCommand(resolve): %v", err)
	}
	head, err := accords.Apply(aid, rCmd, rSig, 10)
	if err != nil {
		tb.Fatalf("accords.Apply(resolve): %v", err)
	}
	bundle, err := accords.Export(aid)
	if err != nil {
		tb.Fatalf("accords.Export: %v", err)
	}
	return head, bundle
}

func v31TamperFileInPlace(t *testing.T, path string) (restore func()) {
	t.Helper()
	origInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", path, err)
	}
	origBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	tampered := bytes.Clone(origBytes)
	tampered[len(tampered)-1] ^= 0xff

	writeExact := func(data []byte) {
		fh, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatalf("OpenFile(%s): %v", path, err)
		}
		if _, err := fh.WriteAt(data, 0); err != nil {
			_ = fh.Close()
			t.Fatalf("WriteAt(%s): %v", path, err)
		}
		if err := fh.Sync(); err != nil {
			_ = fh.Close()
			t.Fatalf("Sync(%s): %v", path, err)
		}
		if err := fh.Close(); err != nil {
			t.Fatalf("Close(%s): %v", path, err)
		}
		if err := os.Chtimes(path, origInfo.ModTime(), origInfo.ModTime()); err != nil {
			t.Fatalf("Chtimes(%s): %v", path, err)
		}
	}
	writeExact(tampered)

	afterInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat after tamper: %v", err)
	}
	if !os.SameFile(origInfo, afterInfo) || afterInfo.Size() != origInfo.Size() || !afterInfo.ModTime().Equal(origInfo.ModTime()) {
		t.Fatalf("in-place tamper failed to preserve inode/size/mtime")
	}
	return func() { writeExact(origBytes) }
}

// ---------------------------------------------------------------------------
// Criterion 1(a): Lock-free SQL readDB reads across GoalStore, ProtocolStore,
// AccordStore, and CoordinationStore on SQLite & Postgres, including
// concurrent readers completing while a writer holds a write lock.
// ---------------------------------------------------------------------------

func TestV31Phase0_SQLReadDBLockFreeAndConcurrentWhileWriteLocked(t *testing.T) {
	t.Parallel()
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		t.Parallel()
		ctx := context.Background()
		writeDB, readDB, backing := v31NewSQLPair(t, dialect)
		key := v31RandomKey(t)

		goals, err := OpenSQLGoalStoreWithReadDB(ctx, writeDB, readDB, dialect, "v31-goals", key)
		if err != nil {
			t.Fatalf("OpenSQLGoalStoreWithReadDB: %v", err)
		}
		attempts, err := OpenSQLProtocolStoreWithReadDB(ctx, writeDB, readDB, dialect, "v31-attempts", key)
		if err != nil {
			t.Fatalf("OpenSQLProtocolStoreWithReadDB: %v", err)
		}
		accords, err := OpenSQLAccordStoreWithReadDB(ctx, writeDB, readDB, dialect, "v31-accords", key)
		if err != nil {
			t.Fatalf("OpenSQLAccordStoreWithReadDB: %v", err)
		}
		tasks, err := OpenSQLCoordinationStoreWithReadDB(ctx, writeDB, readDB, dialect, "v31-tasks", key, goals, attempts)
		if err != nil {
			t.Fatalf("OpenSQLCoordinationStoreWithReadDB: %v", err)
		}

		// Verify SetReadDB on nil stores is a safe no-op.
		var nilStore *Store
		var nilGoal *GoalStore
		var nilProto *ProtocolStore
		var nilAccord *AccordStore
		var nilCoord *CoordinationStore
		nilStore.SetReadDB(readDB)
		nilGoal.SetReadDB(readDB)
		nilProto.SetReadDB(readDB)
		nilAccord.SetReadDB(readDB)
		nilCoord.SetReadDB(readDB)

		actors := v31NewSimpleActors(t)
		goalID, err := goals.Create(GoalSpec{
			Nonce: "v31-ro-goal", Purpose: "verify lock-free SQL readDB across all stores",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{actors.ownerPub},
		})
		if err != nil {
			t.Fatal(err)
		}
		accordSpec, voter, voterPub := v31MakePlainAccord(t, "v31-ro-gate")
		accordID := accordSpec.ID()
		gate := AccordGate{ID: "ship", GoalID: goalID, AccordID: accordID, Purpose: "release gate", AllowedOptions: []string{"canary", "hold"}}
		t1 := v31MakeTaskSpec(goalID, "t1", actors.ownerPub, nil)
		t2 := v31MakeTaskSpec(goalID, "t2", actors.ownerPub, nil, TaskGateDependency{
			GateID: "ship", RequiredPhase: AccordPhaseDecided, OptionID: "canary",
		})
		rev := PlanRevision{
			GoalID: goalID, Head: goalID, Planner: actors.ownerPub.ID(), RequestID: "rev-1",
			Gates: []AccordGate{gate}, Tasks: []TaskSpec{t1, t2},
		}
		if _, err := goals.Apply(rev, Sign(actors.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		// Record gate + claim & finalize t1 so every store holds real checkpoints.
		accHead, accBundle := v31DrivePlainAccord(t, accords, accordSpec, voter, voterPub, "canary")
		if _, err := tasks.RecordAccord(goalID, "ship", accBundle, accHead); err != nil {
			t.Fatalf("RecordAccord: %v", err)
		}
		spec1, req1, sig1 := v31MakeClaim(t, actors, goalID, t1, "c1", 1, 50)
		lease1, err := tasks.Claim(req1, sig1, spec1, 2)
		if err != nil {
			t.Fatalf("Claim: %v", err)
		}
		v31FinalizeTask(t, actors, attempts, tasks, lease1, spec1, "t1-output", 3)

		// 1. Sequential read-only calls across ALL 4 stores must incur:
		//    0 LockAcquisitions, 0 sqliteWriteLocks, 0 advisoryLocks, readOnlyTxs > 0, 0 nonTxQueries.
		mBefore := backing.metrics()
		gLocks0 := goals.Stats().LockAcquisitions
		pLocks0 := attempts.Stats().LockAcquisitions
		aLocks0 := accords.Stats().LockAcquisitions
		cLocks0 := tasks.Stats().LockAcquisitions

		if _, err := goals.View(goalID); err != nil {
			t.Fatalf("GoalStore.View: %v", err)
		}
		if _, err := goals.Task(goalID, t1.ID()); err != nil {
			t.Fatalf("GoalStore.Task: %v", err)
		}
		if _, err := goals.Gate(goalID, "ship"); err != nil {
			t.Fatalf("GoalStore.Gate: %v", err)
		}
		if _, err := attempts.View(req1.ProtocolID); err != nil {
			t.Fatalf("ProtocolStore.View: %v", err)
		}
		if _, err := attempts.Export(req1.ProtocolID); err != nil {
			t.Fatalf("ProtocolStore.Export: %v", err)
		}
		if _, err := accords.View(accordID); err != nil {
			t.Fatalf("AccordStore.View: %v", err)
		}
		if _, err := accords.Export(accordID); err != nil {
			t.Fatalf("AccordStore.Export: %v", err)
		}
		if _, err := tasks.Current(goalID, t1.ID()); err != nil {
			t.Fatalf("CoordinationStore.Current: %v", err)
		}
		if st, err := tasks.StatusAt(goalID, t1.ID(), 4); err != nil || st != "accepted" {
			t.Fatalf("CoordinationStore.StatusAt: st=%q err=%v", st, err)
		}
		if res, err := tasks.Result(goalID, t1.ID(), req1.ProtocolID); err != nil || res.Outcome != TaskAccepted {
			t.Fatalf("CoordinationStore.Result: res=%+v err=%v", res, err)
		}
		if gRes, err := tasks.GateStatus(goalID, "ship"); err != nil || gRes.WinningOptionID != "canary" {
			t.Fatalf("CoordinationStore.GateStatus: res=%+v err=%v", gRes, err)
		}
		if disc, misses, err := tasks.DiscoverGoal(goalID, 4); err != nil || misses != 0 || len(disc) != 2 || !disc[1].GatesReady {
			t.Fatalf("CoordinationStore.DiscoverGoal: misses=%d disc=%+v err=%v", misses, disc, err)
		}
		if ready, err := tasks.ReadyTasks(goalID, 4); err != nil || len(ready) != 1 || ready[0].ID() != t2.ID() {
			t.Fatalf("CoordinationStore.ReadyTasks: ready=%+v err=%v", ready, err)
		}
		if _, err := tasks.ExportHandoff(req1, sig1); err != nil {
			t.Fatalf("CoordinationStore.ExportHandoff: %v", err)
		}

		mAfter := backing.metrics()
		if goals.Stats().LockAcquisitions != gLocks0 ||
			attempts.Stats().LockAcquisitions != pLocks0 ||
			accords.Stats().LockAcquisitions != aLocks0 ||
			tasks.Stats().LockAcquisitions != cLocks0 {
			t.Fatalf("readDB reads incremented LockAcquisitions: goals=%d->%d attempts=%d->%d accords=%d->%d tasks=%d->%d",
				gLocks0, goals.Stats().LockAcquisitions,
				pLocks0, attempts.Stats().LockAcquisitions,
				aLocks0, accords.Stats().LockAcquisitions,
				cLocks0, tasks.Stats().LockAcquisitions)
		}
		if mAfter.sqliteWriteLocks != mBefore.sqliteWriteLocks || mAfter.advisoryLocks != mBefore.advisoryLocks {
			t.Fatalf("readDB reads acquired SQL write/advisory locks: before=%+v after=%+v", mBefore, mAfter)
		}
		if mAfter.readOnlyTxs <= mBefore.readOnlyTxs {
			t.Fatalf("expected readOnlyTxs > 0, before=%d after=%d", mBefore.readOnlyTxs, mAfter.readOnlyTxs)
		}
		if mAfter.nonTxQueries != 0 {
			t.Fatalf("expected 0 nonTxQueries, got %d", mAfter.nonTxQueries)
		}

		// 2. Concurrent readers across ALL 4 stores complete while writers hold exclusive write locks on the EXACT SAME IDs!
		holdWriteLock := func(st *Store, id string) (release func(), wait func()) {
			entered := make(chan struct{})
			rel := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- st.withLocked(id, func(tx checkpointTx) error {
					close(entered)
					<-rel
					return nil
				})
			}()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out acquiring write lock on %s", id)
			}
			return func() { close(rel) }, func() {
				if err := <-done; err != nil {
					t.Fatalf("held write lock failed: %v", err)
				}
			}
		}

		// Hold write locks. On SQLite one held write lock blocks the entire writeDB + SQLite write mutex;
		// on Postgres hold row-level advisory locks on the exact target IDs across all 4 stores simultaneously.
		var releases, waits []func()
		if dialect == SQLDialectSQLite {
			rel, wait := holdWriteLock(tasks.store, t1.ID())
			releases = append(releases, rel)
			waits = append(waits, wait)
		} else {
			for _, pair := range []struct {
				st *Store
				id string
			}{
				{goals.store, goalID},
				{attempts.store, req1.ProtocolID},
				{accords.store, accordID},
				{tasks.store, t1.ID()},
			} {
				rel, wait := holdWriteLock(pair.st, pair.id)
				releases = append(releases, rel)
				waits = append(waits, wait)
			}
		}

		mLockedBefore := backing.metrics()
		gLocks1 := goals.Stats().LockAcquisitions
		pLocks1 := attempts.Stats().LockAcquisitions
		aLocks1 := accords.Stats().LockAcquisitions
		cLocks1 := tasks.Stats().LockAcquisitions

		readersDone := make(chan error, 1)
		go func() {
			var wg sync.WaitGroup
			errCh := make(chan error, 32)
			for g := 0; g < 4; g++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for iter := 0; iter < 5; iter++ {
						if _, err := goals.View(goalID); err != nil {
							errCh <- fmt.Errorf("GoalStore.View: %w", err)
							return
						}
						if _, err := goals.Task(goalID, t1.ID()); err != nil {
							errCh <- fmt.Errorf("GoalStore.Task: %w", err)
							return
						}
						if _, err := goals.Gate(goalID, "ship"); err != nil {
							errCh <- fmt.Errorf("GoalStore.Gate: %w", err)
							return
						}
						if _, err := attempts.View(req1.ProtocolID); err != nil {
							errCh <- fmt.Errorf("ProtocolStore.View: %w", err)
							return
						}
						if _, err := attempts.Export(req1.ProtocolID); err != nil {
							errCh <- fmt.Errorf("ProtocolStore.Export: %w", err)
							return
						}
						if _, err := accords.View(accordID); err != nil {
							errCh <- fmt.Errorf("AccordStore.View: %w", err)
							return
						}
						if _, err := accords.Export(accordID); err != nil {
							errCh <- fmt.Errorf("AccordStore.Export: %w", err)
							return
						}
						if _, err := tasks.Current(goalID, t1.ID()); err != nil {
							errCh <- fmt.Errorf("CoordinationStore.Current: %w", err)
							return
						}
						if _, err := tasks.StatusAt(goalID, t1.ID(), 4); err != nil {
							errCh <- fmt.Errorf("CoordinationStore.StatusAt: %w", err)
							return
						}
						if _, err := tasks.Result(goalID, t1.ID(), req1.ProtocolID); err != nil {
							errCh <- fmt.Errorf("CoordinationStore.Result: %w", err)
							return
						}
						if _, err := tasks.GateStatus(goalID, "ship"); err != nil {
							errCh <- fmt.Errorf("CoordinationStore.GateStatus: %w", err)
							return
						}
						if _, _, err := tasks.DiscoverGoal(goalID, 4); err != nil {
							errCh <- fmt.Errorf("CoordinationStore.DiscoverGoal: %w", err)
							return
						}
					}
				}()
			}
			wg.Wait()
			close(errCh)
			for e := range errCh {
				readersDone <- e
				return
			}
			readersDone <- nil
		}()

		select {
		case rErr := <-readersDone:
			if rErr != nil {
				for _, rel := range releases {
					rel()
				}
				t.Fatalf("concurrent readDB reader failed while write lock held: %v", rErr)
			}
		case <-time.After(5 * time.Second):
			for _, rel := range releases {
				rel()
			}
			t.Fatal("readDB readers blocked on active writer lock")
		}

		mLockedAfter := backing.metrics()
		if goals.Stats().LockAcquisitions != gLocks1 ||
			attempts.Stats().LockAcquisitions != pLocks1 ||
			accords.Stats().LockAcquisitions != aLocks1 ||
			tasks.Stats().LockAcquisitions != cLocks1 {
			t.Fatalf("concurrent readDB reads incremented LockAcquisitions while write-locked")
		}
		if mLockedAfter.sqliteWriteLocks != mLockedBefore.sqliteWriteLocks || mLockedAfter.advisoryLocks != mLockedBefore.advisoryLocks {
			t.Fatalf("concurrent readDB reads acquired SQL locks: before=%+v after=%+v", mLockedBefore, mLockedAfter)
		}
		if mLockedAfter.readOnlyTxs <= mLockedBefore.readOnlyTxs {
			t.Fatalf("expected concurrent readOnlyTxs > 0 while write-locked")
		}

		for _, rel := range releases {
			rel()
		}
		for _, wait := range waits {
			wait()
		}

		// 3. Disabling readDB via SetReadDB(nil) falls back to locked reads cleanly.
		tasks.SetReadDB(nil)
		beforeNil := tasks.Stats().LockAcquisitions
		if _, err := tasks.StatusAt(goalID, t1.ID(), 4); err != nil {
			t.Fatalf("StatusAt with readDB=nil: %v", err)
		}
		if tasks.Stats().LockAcquisitions != beforeNil+1 {
			t.Fatalf("SetReadDB(nil) did not fall back to withLock: before=%d after=%d", beforeNil, tasks.Stats().LockAcquisitions)
		}
		tasks.SetReadDB(readDB)
	})
}

// ---------------------------------------------------------------------------
// Criterion 1(b): Local FS withReadOnly uses LOCK_SH allowing 2 concurrent
// readers simultaneously while withLocked (LOCK_EX) remains mutually exclusive.
// ---------------------------------------------------------------------------

func TestV31Phase0_LocalFSWithReadOnlySharedLockConcurrencyAndExclusion(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := v31RandomKey(t)

	goalsA, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	goalsB, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		t.Fatal(err)
	}
	// Calling SetReadDB on local FS stores must be a safe no-op.
	goalsA.SetReadDB(nil)

	actors := v31NewSimpleActors(t)
	goalID, err := goalsA.Create(GoalSpec{
		Nonce: "local-sh-goal", Purpose: "verify LOCK_SH concurrency and LOCK_EX exclusion",
		ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{actors.ownerPub},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Two concurrent withReadOnly (LOCK_SH) readers across separate local handles enter simultaneously.
	r1In := make(chan struct{})
	r2In := make(chan struct{})
	releaseReaders := make(chan struct{})
	rErrs := make(chan error, 2)

	go func() {
		rErrs <- goalsA.store.withReadOnly(goalID, func(tx checkpointTx) error {
			// Verify read-only local tx fails closed on writeRaw.
			if err := tx.writeRaw(goalID, []byte("forbidden")); !errors.Is(err, errReadOnlyLocalTx) {
				return fmt.Errorf("writeRaw inside local withReadOnly got %v, want errReadOnlyLocalTx", err)
			}
			close(r1In)
			<-releaseReaders
			return nil
		})
	}()
	<-r1In

	go func() {
		rErrs <- goalsB.store.withReadOnly(goalID, func(tx checkpointTx) error {
			close(r2In)
			<-releaseReaders
			return nil
		})
	}()

	select {
	case <-r2In:
	case <-time.After(5 * time.Second):
		close(releaseReaders)
		t.Fatal("2nd concurrent local LOCK_SH reader blocked on 1st LOCK_SH reader")
	}

	// 2. While LOCK_SH readers hold the shared lock, withLocked (LOCK_EX) MUST block until readers release.
	exEntered := make(chan struct{})
	exErr := make(chan error, 1)
	go func() {
		exErr <- goalsA.store.withLocked(goalID, func(tx checkpointTx) error {
			close(exEntered)
			return nil
		})
	}()
	select {
	case <-exEntered:
		close(releaseReaders)
		t.Fatal("LOCK_EX entered while LOCK_SH readers were still active")
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseReaders)
	for i := 0; i < 2; i++ {
		if err := <-rErrs; err != nil {
			t.Fatalf("LOCK_SH reader error: %v", err)
		}
	}
	select {
	case <-exEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("LOCK_EX did not acquire lock after LOCK_SH readers released")
	}
	if err := <-exErr; err != nil {
		t.Fatalf("LOCK_EX error: %v", err)
	}

	// 3. Conversely, active LOCK_EX (withLocked) MUST block LOCK_SH (withReadOnly) until released.
	exHeld := make(chan struct{})
	releaseEx := make(chan struct{})
	shEntered := make(chan struct{})
	exDone := make(chan error, 1)
	shDone := make(chan error, 1)
	go func() {
		exDone <- goalsA.store.withLocked(goalID, func(tx checkpointTx) error {
			close(exHeld)
			<-releaseEx
			return nil
		})
	}()
	<-exHeld
	go func() {
		shDone <- goalsB.store.withReadOnly(goalID, func(tx checkpointTx) error {
			close(shEntered)
			return nil
		})
	}()
	select {
	case <-shEntered:
		close(releaseEx)
		t.Fatal("LOCK_SH bypassed active LOCK_EX")
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseEx)
	select {
	case <-shEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("LOCK_SH did not resume after LOCK_EX release")
	}
	if err := <-exDone; err != nil {
		t.Fatal(err)
	}
	if err := <-shDone; err != nil {
		t.Fatal(err)
	}

	// 4. High-concurrency mixed local readers + writers across GoalStore/CoordinationStore under -race.
	attempts, err := OpenProtocolStore(filepath.Join(dir, "attempts"), key)
	if err != nil {
		t.Fatal(err)
	}
	tasks, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), key, goalsA, attempts)
	if err != nil {
		t.Fatal(err)
	}
	tSpec := v31MakeTaskSpec(goalID, "conc-task", actors.ownerPub, nil)
	rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: actors.ownerPub.ID(), RequestID: "r1", Tasks: []TaskSpec{tSpec}}
	if _, err := goalsA.Apply(rev, Sign(actors.owner, PlanSignatureDomain, rev)); err != nil {
		t.Fatal(err)
	}
	ps, rq, sg := v31MakeClaim(t, actors, goalID, tSpec, "c-conc", 1, 50)
	lease, err := tasks.Claim(rq, sg, ps, 2)
	if err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, err := goalsB.View(goalID); err != nil {
						errCh <- err
						return
					}
					if _, err := tasks.StatusAt(goalID, tSpec.ID(), 3); err != nil {
						errCh <- err
						return
					}
					if _, _, err := tasks.DiscoverGoal(goalID, 3); err != nil {
						errCh <- err
						return
					}
				}
			}
		}()
	}
	v31FinalizeTask(t, actors, attempts, tasks, lease, ps, "conc-out", 3)
	close(stop)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent local reader failed: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Criterion 1(c): DiscoverGoal across 60 tasks (mix of accepted/claimed/unclaimed)
// + gates on SQL readDB runs in 1 readOnlyTx, 0 LockAcquisitions, 0 probes on
// unclaimed tasks, fails closed with ErrCorruptStore on tampered ciphertext,
// and chunks >500 IDs cleanly in 1 readOnlyTx.
// ---------------------------------------------------------------------------

func TestV31Phase0_SQLDiscoverGoal60TasksBatchAndTamper(t *testing.T) {
	t.Parallel()
	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		t.Parallel()
		ctx := context.Background()
		key := v31RandomKey(t)

		// Separate backing for tasks so we measure CoordinationStore's exact 1 readOnlyTx cleanly.
		goalsWriteDB, goalsReadDB, _ := v31NewSQLPair(t, dialect)
		tasksWriteDB, tasksReadDB, tasksBacking := v31NewSQLPair(t, dialect)
		attemptsWriteDB, attemptsReadDB, _ := v31NewSQLPair(t, dialect)
		accordsWriteDB, accordsReadDB, _ := v31NewSQLPair(t, dialect)

		goals, err := OpenSQLGoalStoreWithReadDB(ctx, goalsWriteDB, goalsReadDB, dialect, "g-60", key)
		if err != nil {
			t.Fatal(err)
		}
		attempts, err := OpenSQLProtocolStoreWithReadDB(ctx, attemptsWriteDB, attemptsReadDB, dialect, "p-60", key)
		if err != nil {
			t.Fatal(err)
		}
		accords, err := OpenSQLAccordStoreWithReadDB(ctx, accordsWriteDB, accordsReadDB, dialect, "a-60", key)
		if err != nil {
			t.Fatal(err)
		}
		tasksWriter, err := OpenSQLCoordinationStoreWithReadDB(ctx, tasksWriteDB, tasksReadDB, dialect, "c-60", key, goals, attempts)
		if err != nil {
			t.Fatal(err)
		}
		// Fresh cold-cache reader handle on the same SQL backing with readDB configured.
		peerWriteDB := v31OpenPeerPool(t, tasksBacking, 1)
		peerReadDB := v31OpenPeerPool(t, tasksBacking, 8)
		tasksCold, err := OpenSQLCoordinationStoreWithReadDB(ctx, peerWriteDB, peerReadDB, dialect, "c-60", key, goals, attempts)
		if err != nil {
			t.Fatal(err)
		}

		actors := v31NewSimpleActors(t)
		goalID, err := goals.Create(GoalSpec{
			Nonce: "goal-60-batch", Purpose: "60-task SQL batch DiscoverGoal verification",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{actors.ownerPub},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Two gates: gate-decided (will be recorded) + gate-pending (remains unresolved).
		accSpec1, voter1, voterPub1 := v31MakePlainAccord(t, "gate-decided")
		accSpec2, _, _ := v31MakePlainAccord(t, "gate-pending")
		gates := []AccordGate{
			{ID: "gate-decided", GoalID: goalID, AccordID: accSpec1.ID(), Purpose: "decided gate", AllowedOptions: []string{"canary", "hold"}},
			{ID: "gate-pending", GoalID: goalID, AccordID: accSpec2.ID(), Purpose: "pending gate", AllowedOptions: []string{"canary", "hold"}},
		}

		// 60 tasks: 15 accepted, 15 active/claimed, 30 unclaimed (some gated).
		const (
			numAccepted  = 15
			numClaimed   = 15
			numUnclaimed = 30
			totalTasks   = numAccepted + numClaimed + numUnclaimed
		)
		specs := make([]TaskSpec, 0, totalTasks)
		for i := 0; i < totalTasks; i++ {
			var gDeps []TaskGateDependency
			if i >= numAccepted+numClaimed && i < numAccepted+numClaimed+10 {
				gDeps = []TaskGateDependency{{GateID: "gate-decided", RequiredPhase: AccordPhaseDecided, OptionID: "canary"}}
			} else if i >= numAccepted+numClaimed+10 && i < numAccepted+numClaimed+15 {
				gDeps = []TaskGateDependency{{GateID: "gate-decided", RequiredPhase: AccordPhaseDecided, OptionID: "hold"}}
			} else if i >= numAccepted+numClaimed+15 && i < numAccepted+numClaimed+20 {
				gDeps = []TaskGateDependency{{GateID: "gate-pending", RequiredPhase: AccordPhaseDecided, OptionID: "canary"}}
			}
			specs = append(specs, v31MakeTaskSpec(goalID, fmt.Sprintf("task-%02d", i), actors.ownerPub, nil, gDeps...))
		}
		rev := PlanRevision{
			GoalID: goalID, Head: goalID, Planner: actors.ownerPub.ID(), RequestID: "rev-60",
			Gates: gates, Tasks: specs,
		}
		if _, err := goals.Apply(rev, Sign(actors.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		// Record gate-decided -> "canary".
		accHead, accBundle := v31DrivePlainAccord(t, accords, accSpec1, voter1, voterPub1, "canary")
		if _, err := tasksWriter.RecordAccord(goalID, "gate-decided", accBundle, accHead); err != nil {
			t.Fatalf("RecordAccord: %v", err)
		}

		// Claim & finalize first 15 tasks (accepted).
		for i := 0; i < numAccepted; i++ {
			ps, rq, sg := v31MakeClaim(t, actors, goalID, specs[i], fmt.Sprintf("acc-%02d", i), 1, 50)
			lease, err := tasksWriter.Claim(rq, sg, ps, 2)
			if err != nil {
				t.Fatalf("Claim(%d): %v", i, err)
			}
			v31FinalizeTask(t, actors, attempts, tasksWriter, lease, ps, fmt.Sprintf("out-%02d", i), 3)
		}
		// Claim next 15 tasks (active, not finalized).
		for i := numAccepted; i < numAccepted+numClaimed; i++ {
			ps, rq, sg := v31MakeClaim(t, actors, goalID, specs[i], fmt.Sprintf("act-%02d", i), 1, 50)
			if _, err := tasksWriter.Claim(rq, sg, ps, 2); err != nil {
				t.Fatalf("Claim(%d): %v", i, err)
			}
		}
		// Remaining 30 tasks stay unclaimed; gate-pending stays unresolved.
		const existingCheckpoints = numAccepted + numClaimed + 1 // 31 existing rows out of 62 IDs

		// 1. Cold handle DiscoverGoal: 1 readOnlyTx, 1 chunk query, 0 LockAcquisitions, 0 write locks, 0 probes on unclaimed tasks!
		m0 := tasksBacking.metrics()
		st0 := tasksCold.Stats()
		disc, misses, err := tasksCold.DiscoverGoal(goalID, 4)
		m1 := tasksBacking.metrics()
		st1 := tasksCold.Stats()
		if err != nil {
			t.Fatalf("DiscoverGoal(60 tasks): %v", err)
		}
		if len(disc) != totalTasks {
			t.Fatalf("len(disc) = %d, want %d", len(disc), totalTasks)
		}
		if misses != existingCheckpoints {
			t.Fatalf("cold DiscoverGoal misses=%d, want %d (only existing checkpoints)", misses, existingCheckpoints)
		}
		if m1.readOnlyTxs-m0.readOnlyTxs != 1 {
			t.Fatalf("DiscoverGoal opened %d readOnlyTxs, want 1", m1.readOnlyTxs-m0.readOnlyTxs)
		}
		if m1.readOnlyQueries-m0.readOnlyQueries != 1 {
			t.Fatalf("DiscoverGoal executed %d readOnlyQueries, want 1", m1.readOnlyQueries-m0.readOnlyQueries)
		}
		if m1.sqliteWriteLocks != m0.sqliteWriteLocks || m1.advisoryLocks != m0.advisoryLocks {
			t.Fatalf("DiscoverGoal acquired SQL write/advisory locks: before=%+v after=%+v", m0, m1)
		}
		if st1.LockAcquisitions != st0.LockAcquisitions {
			t.Fatalf("DiscoverGoal incremented LockAcquisitions: %d -> %d", st0.LockAcquisitions, st1.LockAcquisitions)
		}
		if st1.CheckpointReads-st0.CheckpointReads != existingCheckpoints || st1.AuthDecryptOps-st0.AuthDecryptOps != existingCheckpoints {
			t.Fatalf("expected exactly %d CheckpointReads/AuthDecryptOps (0 probes on 30 unclaimed tasks + 1 pending gate), got reads=%d decrypts=%d",
				existingCheckpoints, st1.CheckpointReads-st0.CheckpointReads, st1.AuthDecryptOps-st0.AuthDecryptOps)
		}
		if m1.nonTxQueries != 0 {
			t.Fatalf("nonTxQueries=%d, want 0", m1.nonTxQueries)
		}

		// Verify all 60 task statuses and gate readiness accurately.
		for i, d := range disc {
			switch {
			case i < numAccepted:
				if d.Status != "accepted" || d.Generation != 1 {
					t.Fatalf("task %d want accepted gen=1, got %+v", i, d)
				}
			case i < numAccepted+numClaimed:
				if d.Status != "active" || d.Generation != 1 {
					t.Fatalf("task %d want active gen=1, got %+v", i, d)
				}
			default:
				if d.Status != "unclaimed" || d.Generation != 0 {
					t.Fatalf("task %d want unclaimed gen=0, got %+v", i, d)
				}
				if i < numAccepted+numClaimed+10 && (!d.GatesReady || d.GatesMismatch) {
					t.Fatalf("winning-gate task %d want GatesReady=true: %+v", i, d)
				}
				if i >= numAccepted+numClaimed+10 && i < numAccepted+numClaimed+15 && (d.GatesReady || !d.GatesMismatch) {
					t.Fatalf("losing-gate task %d want GatesMismatch=true: %+v", i, d)
				}
				if i >= numAccepted+numClaimed+15 && i < numAccepted+numClaimed+20 && (d.GatesReady || d.GatesMismatch) {
					t.Fatalf("pending-gate task %d want GatesReady=false GatesMismatch=false: %+v", i, d)
				}
			}
		}

		// 2. Second DiscoverGoal on warm cache: 1 readOnlyTx, 0 misses, 31 CacheHits, 0 ReplayValidationOps, 31 AuthDecryptOps.
		m2 := tasksBacking.metrics()
		st2 := tasksCold.Stats()
		_, missesWarm, err := tasksCold.DiscoverGoal(goalID, 4)
		m3 := tasksBacking.metrics()
		st3 := tasksCold.Stats()
		if err != nil || missesWarm != 0 {
			t.Fatalf("warm DiscoverGoal: misses=%d err=%v", missesWarm, err)
		}
		if m3.readOnlyTxs-m2.readOnlyTxs != 1 || st3.LockAcquisitions != st2.LockAcquisitions {
			t.Fatalf("warm DiscoverGoal tx/lock mismatch: txs=%d locks=%d->%d", m3.readOnlyTxs-m2.readOnlyTxs, st2.LockAcquisitions, st3.LockAcquisitions)
		}
		if st3.CacheHits-st2.CacheHits != existingCheckpoints || st3.ReplayValidationOps != st2.ReplayValidationOps || st3.AuthDecryptOps-st2.AuthDecryptOps != existingCheckpoints {
			t.Fatalf("warm DiscoverGoal cache/AEAD stats mismatch: before=%+v after=%+v", st2, st3)
		}

		// 3. Adversarial tamper in-place (same SQL version, warm cache) on a task row AND on the gate row -> ErrCorruptStore!
		targetTaskID := specs[0].ID()
		origVer, origPayload, ok := tasksBacking.rawRow("c-60", targetTaskID)
		if !ok {
			t.Fatal("missing task row")
		}
		tampered := bytes.Clone(origPayload)
		tampered[len(tampered)-1] ^= 0xff
		tasksBacking.setRawRow("c-60", targetTaskID, origVer, tampered)
		if _, _, err := tasksCold.DiscoverGoal(goalID, 4); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("DiscoverGoal on tampered task row (warm cache) got %v, want ErrCorruptStore", err)
		}
		tasksBacking.setRawRow("c-60", targetTaskID, origVer, origPayload)

		gateKey := gateRecordKey(goalID, "gate-decided")
		gVer, gPayload, ok := tasksBacking.rawRow("c-60", gateKey)
		if !ok {
			t.Fatal("missing gate row")
		}
		tamperedGate := bytes.Clone(gPayload)
		tamperedGate[len(tamperedGate)-1] ^= 0xff
		tasksBacking.setRawRow("c-60", gateKey, gVer, tamperedGate)
		if _, _, err := tasksCold.DiscoverGoal(goalID, 4); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("DiscoverGoal on tampered gate row (warm cache) got %v, want ErrCorruptStore", err)
		}
		tasksBacking.setRawRow("c-60", gateKey, gVer, gPayload)

		// Recovery succeeds cleanly after restoring valid ciphertext.
		if _, missesRec, err := tasksCold.DiscoverGoal(goalID, 4); err != nil || missesRec != 0 {
			t.Fatalf("DiscoverGoal recovery after tamper restore: misses=%d err=%v", missesRec, err)
		}
	})

	// Also verify >500 IDs chunking inside DiscoverGoal (520 tasks -> 1 readOnlyTx, 2 IN(...) chunk queries).
	t.Run("ChunkingOver500TasksSingleReadOnlyTx", func(t *testing.T) {
		t.Parallel()
		ctx := context.Background()
		key := v31RandomKey(t)
		goalsW, goalsR, _ := v31NewSQLPair(t, SQLDialectPostgres)
		tasksW, tasksR, tasksBacking := v31NewSQLPair(t, SQLDialectPostgres)
		attemptsW, attemptsR, _ := v31NewSQLPair(t, SQLDialectPostgres)

		goals, err := OpenSQLGoalStoreWithReadDB(ctx, goalsW, goalsR, SQLDialectPostgres, "g-520", key)
		if err != nil {
			t.Fatal(err)
		}
		attempts, err := OpenSQLProtocolStoreWithReadDB(ctx, attemptsW, attemptsR, SQLDialectPostgres, "p-520", key)
		if err != nil {
			t.Fatal(err)
		}
		tasks, err := OpenSQLCoordinationStoreWithReadDB(ctx, tasksW, tasksR, SQLDialectPostgres, "c-520", key, goals, attempts)
		if err != nil {
			t.Fatal(err)
		}

		actors := v31NewSimpleActors(t)
		goalID, err := goals.Create(GoalSpec{
			Nonce: "goal-520", Purpose: "chunking > 500 IDs in single snapshot",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{actors.ownerPub},
		})
		if err != nil {
			t.Fatal(err)
		}
		const nTasks = 520
		specs := make([]TaskSpec, nTasks)
		for i := 0; i < nTasks; i++ {
			specs[i] = v31MakeTaskSpec(goalID, fmt.Sprintf("chunk-%03d", i), actors.ownerPub, nil)
		}
		rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: actors.ownerPub.ID(), RequestID: "r-520", Tasks: specs}
		if _, err := goals.Apply(rev, Sign(actors.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}
		// Claim 3 tasks spanning both chunks (indices 0, 250, 515).
		for _, idx := range []int{0, 250, 515} {
			ps, rq, sg := v31MakeClaim(t, actors, goalID, specs[idx], fmt.Sprintf("cl-%d", idx), 1, 50)
			if _, err := tasks.Claim(rq, sg, ps, 2); err != nil {
				t.Fatalf("Claim(%d): %v", idx, err)
			}
		}

		m0 := tasksBacking.metrics()
		st0 := tasks.Stats()
		disc, misses, err := tasks.DiscoverGoal(goalID, 3)
		m1 := tasksBacking.metrics()
		st1 := tasks.Stats()
		if err != nil || len(disc) != nTasks || misses != 0 {
			t.Fatalf("DiscoverGoal(520): len=%d misses=%d err=%v", len(disc), misses, err)
		}
		if m1.readOnlyTxs-m0.readOnlyTxs != 1 {
			t.Fatalf("520-task DiscoverGoal opened %d readOnlyTxs, want 1", m1.readOnlyTxs-m0.readOnlyTxs)
		}
		if m1.readOnlyQueries-m0.readOnlyQueries != 2 {
			t.Fatalf("520-task DiscoverGoal ran %d chunk queries, want 2 (500 + 20)", m1.readOnlyQueries-m0.readOnlyQueries)
		}
		if st1.LockAcquisitions != st0.LockAcquisitions || st1.CheckpointReads-st0.CheckpointReads != 3 {
			t.Fatalf("520-task DiscoverGoal unexpected locks/reads: locks=%d->%d reads=%d",
				st0.LockAcquisitions, st1.LockAcquisitions, st1.CheckpointReads-st0.CheckpointReads)
		}
		if disc[0].Status != "active" || disc[250].Status != "active" || disc[515].Status != "active" || disc[519].Status != "unclaimed" {
			t.Fatalf("520-task status mismatch: [0]=%s [250]=%s [515]=%s [519]=%s",
				disc[0].Status, disc[250].Status, disc[515].Status, disc[519].Status)
		}
	})
}

// ---------------------------------------------------------------------------
// Criterion 1(d): Claim / Finalize / RecordAccord warm caches on commit
// (immediate subsequent reads get CacheHits+1, ReplayValidationOps+0) while
// in-place tamper still returns ErrCorruptStore and failed commits stay uncached.
// ---------------------------------------------------------------------------

func TestV31Phase0_OnCommitCacheWarmingAndInPlaceTamperFailClosed(t *testing.T) {
	t.Parallel()

	t.Run("LocalFS", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		key := v31RandomKey(t)
		goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
		if err != nil {
			t.Fatal(err)
		}
		attempts, err := OpenProtocolStore(filepath.Join(dir, "attempts"), key)
		if err != nil {
			t.Fatal(err)
		}
		accords, err := OpenAccordStore(filepath.Join(dir, "accords"), key)
		if err != nil {
			t.Fatal(err)
		}
		tasks, err := OpenCoordinationStore(filepath.Join(dir, "tasks"), key, goals, attempts)
		if err != nil {
			t.Fatal(err)
		}

		actors := v31NewSimpleActors(t)
		goalID, err := goals.Create(GoalSpec{
			Nonce: "warm-local", Purpose: "on-commit warming & tamper",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{actors.ownerPub},
		})
		if err != nil {
			t.Fatal(err)
		}
		accSpec, voter, voterPub := v31MakePlainAccord(t, "warm-local-gate")
		gate := AccordGate{ID: "g-warm", GoalID: goalID, AccordID: accSpec.ID(), Purpose: "gate", AllowedOptions: []string{"canary", "hold"}}
		t1 := v31MakeTaskSpec(goalID, "t1", actors.ownerPub, nil)
		rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: actors.ownerPub.ID(), RequestID: "r1", Gates: []AccordGate{gate}, Tasks: []TaskSpec{t1}}
		if _, err := goals.Apply(rev, Sign(actors.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		// 1. RecordAccord warms gateCache -> immediate GateStatus gets CacheHits+1, ReplayValidationOps+0.
		accHead, accBundle := v31DrivePlainAccord(t, accords, accSpec, voter, voterPub, "canary")
		if _, err := tasks.RecordAccord(goalID, "g-warm", accBundle, accHead); err != nil {
			t.Fatal(err)
		}
		stBefore := tasks.Stats()
		if gRes, err := tasks.GateStatus(goalID, "g-warm"); err != nil || gRes.WinningOptionID != "canary" {
			t.Fatalf("GateStatus: %+v err=%v", gRes, err)
		}
		stAfter := tasks.Stats()
		if stAfter.CacheHits != stBefore.CacheHits+1 || stAfter.ReplayValidationOps != stBefore.ReplayValidationOps {
			t.Fatalf("RecordAccord did not warm gateCache: before=%+v after=%+v", stBefore, stAfter)
		}

		// 2. Claim warms task cache -> immediate StatusAt gets CacheHits+1, ReplayValidationOps+0.
		ps, rq, sg := v31MakeClaim(t, actors, goalID, t1, "c1", 1, 50)
		lease, err := tasks.Claim(rq, sg, ps, 2)
		if err != nil {
			t.Fatal(err)
		}
		stBefore = tasks.Stats()
		if status, err := tasks.StatusAt(goalID, t1.ID(), 3); err != nil || status != "active" {
			t.Fatalf("StatusAt after Claim: %q err=%v", status, err)
		}
		stAfter = tasks.Stats()
		if stAfter.CacheHits != stBefore.CacheHits+1 || stAfter.ReplayValidationOps != stBefore.ReplayValidationOps {
			t.Fatalf("Claim did not warm task cache: before=%+v after=%+v", stBefore, stAfter)
		}

		// 3. Finalize warms task cache -> immediate Result & DiscoverGoal hit cache with 0 replays!
		v31FinalizeTask(t, actors, attempts, tasks, lease, ps, "warm-result", 3)
		stBefore = tasks.Stats()
		if res, err := tasks.Result(goalID, t1.ID(), rq.ProtocolID); err != nil || res.Outcome != TaskAccepted {
			t.Fatalf("Result after Finalize: %+v err=%v", res, err)
		}
		stAfter = tasks.Stats()
		if stAfter.CacheHits != stBefore.CacheHits+1 || stAfter.ReplayValidationOps != stBefore.ReplayValidationOps {
			t.Fatalf("Finalize did not warm task cache for Result: before=%+v after=%+v", stBefore, stAfter)
		}
		stBefore = tasks.Stats()
		if disc, misses, err := tasks.DiscoverGoal(goalID, 4); err != nil || misses != 0 || disc[0].Status != "accepted" {
			t.Fatalf("DiscoverGoal after Finalize+RecordAccord: misses=%d disc=%+v err=%v", misses, disc, err)
		}
		stAfter = tasks.Stats()
		if stAfter.CacheHits != stBefore.CacheHits+2 || stAfter.ReplayValidationOps != stBefore.ReplayValidationOps {
			t.Fatalf("DiscoverGoal expected 2 warm hits (task+gate): before=%+v after=%+v", stBefore, stAfter)
		}

		// 4. In-place ciphertext tamper preserving inode/size/mtime fails closed on task AND gate checkpoints!
		restoreTask := v31TamperFileInPlace(t, tasks.store.path(t1.ID()))
		if _, err := tasks.Current(goalID, t1.ID()); !errors.Is(err, ErrCorruptStore) {
			restoreTask()
			t.Fatalf("Current on tampered task got %v, want ErrCorruptStore", err)
		}
		if _, err := tasks.StatusAt(goalID, t1.ID(), 4); !errors.Is(err, ErrCorruptStore) {
			restoreTask()
			t.Fatalf("StatusAt on tampered task got %v, want ErrCorruptStore", err)
		}
		if _, err := tasks.Result(goalID, t1.ID(), rq.ProtocolID); !errors.Is(err, ErrCorruptStore) {
			restoreTask()
			t.Fatalf("Result on tampered task got %v, want ErrCorruptStore", err)
		}
		if _, _, err := tasks.DiscoverGoal(goalID, 4); !errors.Is(err, ErrCorruptStore) {
			restoreTask()
			t.Fatalf("DiscoverGoal on tampered task got %v, want ErrCorruptStore", err)
		}
		restoreTask()

		restoreGate := v31TamperFileInPlace(t, tasks.store.path(gateRecordKey(goalID, "g-warm")))
		if _, err := tasks.GateStatus(goalID, "g-warm"); !errors.Is(err, ErrCorruptStore) {
			restoreGate()
			t.Fatalf("GateStatus on tampered gate got %v, want ErrCorruptStore", err)
		}
		if _, _, err := tasks.DiscoverGoal(goalID, 4); !errors.Is(err, ErrCorruptStore) {
			restoreGate()
			t.Fatalf("DiscoverGoal on tampered gate got %v, want ErrCorruptStore", err)
		}
		restoreGate()
	})

	forEachSQLDialect(t, func(t *testing.T, dialect SQLDialect) {
		t.Parallel()
		ctx := context.Background()
		writeDB, readDB, backing := v31NewSQLPair(t, dialect)
		key := v31RandomKey(t)

		goals, err := OpenSQLGoalStoreWithReadDB(ctx, writeDB, readDB, dialect, "warm-sql-g", key)
		if err != nil {
			t.Fatal(err)
		}
		attempts, err := OpenSQLProtocolStoreWithReadDB(ctx, writeDB, readDB, dialect, "warm-sql-p", key)
		if err != nil {
			t.Fatal(err)
		}
		accords, err := OpenSQLAccordStoreWithReadDB(ctx, writeDB, readDB, dialect, "warm-sql-a", key)
		if err != nil {
			t.Fatal(err)
		}
		tasks, err := OpenSQLCoordinationStoreWithReadDB(ctx, writeDB, readDB, dialect, "warm-sql-c", key, goals, attempts)
		if err != nil {
			t.Fatal(err)
		}

		actors := v31NewSimpleActors(t)
		goalID, err := goals.Create(GoalSpec{
			Nonce: "warm-sql", Purpose: "SQL on-commit warming, rollback guard & tamper",
			ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{actors.ownerPub},
		})
		if err != nil {
			t.Fatal(err)
		}
		accSpec, voter, voterPub := v31MakePlainAccord(t, "warm-sql-gate")
		gate := AccordGate{ID: "g-sql", GoalID: goalID, AccordID: accSpec.ID(), Purpose: "gate", AllowedOptions: []string{"canary", "hold"}}
		t1 := v31MakeTaskSpec(goalID, "t1", actors.ownerPub, nil)
		rev := PlanRevision{GoalID: goalID, Head: goalID, Planner: actors.ownerPub.ID(), RequestID: "r1", Gates: []AccordGate{gate}, Tasks: []TaskSpec{t1}}
		if _, err := goals.Apply(rev, Sign(actors.owner, PlanSignatureDomain, rev)); err != nil {
			t.Fatal(err)
		}

		// Failed SQL commit on RecordAccord must NOT warm gateCache.
		accHead, accBundle := v31DrivePlainAccord(t, accords, accSpec, voter, voterPub, "canary")
		backing.setFailNextCommit(errors.New("injected gate commit failure"))
		if _, err := tasks.RecordAccord(goalID, "g-sql", accBundle, accHead); !errors.Is(err, ErrCommitUncertain) {
			t.Fatalf("RecordAccord failed commit got %v, want ErrCommitUncertain", err)
		}
		tasks.mu.Lock()
		_, gateCachedAfterFail := tasks.gateCache.get(gateRecordKey(goalID, "g-sql"))
		tasks.mu.Unlock()
		if gateCachedAfterFail {
			t.Fatal("RecordAccord warmed gateCache despite SQL commit failure")
		}

		// Retry RecordAccord succeeds and warms gateCache.
		if _, err := tasks.RecordAccord(goalID, "g-sql", accBundle, accHead); err != nil {
			t.Fatalf("RecordAccord retry: %v", err)
		}
		st0 := tasks.Stats()
		if _, err := tasks.GateStatus(goalID, "g-sql"); err != nil {
			t.Fatal(err)
		}
		st1 := tasks.Stats()
		if st1.CacheHits != st0.CacheHits+1 || st1.ReplayValidationOps != st0.ReplayValidationOps {
			t.Fatalf("SQL RecordAccord did not warm gateCache: before=%+v after=%+v", st0, st1)
		}

		// Failed SQL commit on Claim must NOT warm task cache.
		ps, rq, sg := v31MakeClaim(t, actors, goalID, t1, "c1", 1, 50)
		// Pre-create attempt so failNextCommit hits the Claim checkpoint commit itself.
		if _, err := attempts.Create(ps); err != nil {
			t.Fatal(err)
		}
		backing.setFailNextCommit(errors.New("injected claim commit failure"))
		if _, err := tasks.Claim(rq, sg, ps, 2); !errors.Is(err, ErrCommitUncertain) {
			t.Fatalf("Claim failed commit got %v, want ErrCommitUncertain", err)
		}
		tasks.mu.Lock()
		_, taskCachedAfterFail := tasks.cache.get(t1.ID())
		tasks.mu.Unlock()
		if taskCachedAfterFail {
			t.Fatal("Claim warmed task cache despite SQL commit failure")
		}

		// Retry Claim succeeds and warms task cache.
		lease, err := tasks.Claim(rq, sg, ps, 2)
		if err != nil {
			t.Fatalf("Claim retry: %v", err)
		}
		st0 = tasks.Stats()
		if cur, err := tasks.Current(goalID, t1.ID()); err != nil || cur.Generation != 1 {
			t.Fatalf("Current after Claim: %+v err=%v", cur, err)
		}
		st1 = tasks.Stats()
		if st1.CacheHits != st0.CacheHits+1 || st1.ReplayValidationOps != st0.ReplayValidationOps {
			t.Fatalf("SQL Claim did not warm task cache: before=%+v after=%+v", st0, st1)
		}

		// Finalize warms task cache.
		v31FinalizeTask(t, actors, attempts, tasks, lease, ps, "sql-out", 3)
		st0 = tasks.Stats()
		if disc, misses, err := tasks.DiscoverGoal(goalID, 4); err != nil || misses != 0 || disc[0].Status != "accepted" {
			t.Fatalf("SQL DiscoverGoal after Finalize+RecordAccord: misses=%d disc=%+v err=%v", misses, disc, err)
		}
		st1 = tasks.Stats()
		if st1.CacheHits != st0.CacheHits+2 || st1.ReplayValidationOps != st0.ReplayValidationOps {
			t.Fatalf("SQL DiscoverGoal expected 2 warm hits: before=%+v after=%+v", st0, st1)
		}

		// In-place SQL tamper at exact same version -> ErrCorruptStore.
		tVer, tPay, ok := backing.rawRow("warm-sql-c", t1.ID())
		if !ok {
			t.Fatal("missing SQL task row")
		}
		badT := bytes.Clone(tPay)
		badT[len(badT)-1] ^= 0xff
		backing.setRawRow("warm-sql-c", t1.ID(), tVer, badT)
		if _, err := tasks.StatusAt(goalID, t1.ID(), 4); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("SQL StatusAt on in-place tamper got %v, want ErrCorruptStore", err)
		}
		if _, _, err := tasks.DiscoverGoal(goalID, 4); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("SQL DiscoverGoal on in-place tamper got %v, want ErrCorruptStore", err)
		}
		backing.setRawRow("warm-sql-c", t1.ID(), tVer, tPay)
	})
}

// ---------------------------------------------------------------------------
// Criterion 1(e): Structured ValidationError for ProtocolSpecV3 & GradedReview
// (including 4150-byte GradedReview.Assessment -> *ValidationError wrapping
// ErrProtocolV3Review with actual=4150, limit=4096).
// ---------------------------------------------------------------------------

func TestV31Phase0_StructuredValidationErrors(t *testing.T) {
	t.Parallel()
	if MaxProtocolV3TextBytes != 4096 || MaxProtocolV3ModelFamilyBytes != 128 {
		t.Fatalf("unexpected v3 text/family constants: text=%d family=%d", MaxProtocolV3TextBytes, MaxProtocolV3ModelFamilyBytes)
	}

	reviewer, reviewerPub := v31NewIdentity(t)
	_, workerPub := v31NewIdentity(t)
	digest := Hash("v31-review-artifact")
	challenge := Hash("v31-challenge")

	// 1. 4150-byte GradedReview.Assessment -> *ValidationError wrapping ErrProtocolV3Review, Actual=4150, Limit=4096.
	longAssessment := strings.Repeat("x", 4150)
	rev4150 := GradedReview{
		ProtocolID:      "proto-v31",
		StageID:         "verify",
		TargetDigest:    digest,
		ReviewerID:      reviewerPub.ID(),
		ModelFamily:     "google",
		Severity:        SeverityMinor,
		Approve:         true,
		Score:           0.88,
		Assessment:      longAssessment,
		ChallengeDigest: challenge,
	}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"SignGradedReview", func() error { _, err := SignGradedReview(reviewer, rev4150); return err }()},
		{"VerifyGradedReview", VerifyGradedReview(reviewerPub, rev4150)},
	} {
		t.Run(tc.name+"_4150ByteAssessment", func(t *testing.T) {
			if !errors.Is(tc.err, ErrProtocolV3Review) {
				t.Fatalf("errors.Is(err, ErrProtocolV3Review) = false; err=%v", tc.err)
			}
			var ve *ValidationError
			if !errors.As(tc.err, &ve) {
				t.Fatalf("errors.As(*ValidationError) = false; err=%v", tc.err)
			}
			if ve.Sentinel != ErrProtocolV3Review || ve.Field != "assessment" || ve.Actual != 4150 || ve.Limit != 4096 || ve.Hint == "" {
				t.Fatalf("unexpected ValidationError: %+v", ve)
			}
			msg := tc.err.Error()
			if !strings.Contains(msg, "4150") || !strings.Contains(msg, "4096") || !strings.Contains(msg, "assessment") {
				t.Fatalf("ValidationError.Error() missing diagnostic details: %q", msg)
			}
		})
	}

	// Exact 4096-byte boundary succeeds cleanly.
	rev4096 := rev4150
	rev4096.Assessment = strings.Repeat("y", MaxProtocolV3TextBytes)
	signed4096, err := SignGradedReview(reviewer, rev4096)
	if err != nil {
		t.Fatalf("4096-byte GradedReview.Assessment failed: %v", err)
	}
	if err := VerifyGradedReview(reviewerPub, signed4096); err != nil {
		t.Fatalf("VerifyGradedReview(4096 bytes): %v", err)
	}

	// 2. ProtocolSpecV3 structured ValidationErrors + external CausalSoDValidator dual-wrapping.
	specCases := []struct {
		name         string
		spec         ProtocolSpecV3
		wantSentinel error
		wantField    string
	}{
		{
			name: "cycle",
			spec: ProtocolSpecV3{
				ProtocolID:  "p-cycle",
				Stages:      []StageSpec{{ID: "a", Entry: true}, {ID: "b"}},
				Transitions: []TransitionRule{{From: "a", To: "b"}, {From: "b", To: "a"}},
			},
			wantSentinel: ErrProtocolV3Cycle,
			wantField:    "transitions",
		},
		{
			name: "unreachable",
			spec: ProtocolSpecV3{
				ProtocolID: "p-unreach",
				Stages:     []StageSpec{{ID: "a", Entry: true}, {ID: "island"}},
			},
			wantSentinel: ErrProtocolV3Unreachable,
			wantField:    "stages",
		},
		{
			name: "static_sod_overlap",
			spec: ProtocolSpecV3{
				ProtocolID:   "p-sod",
				Participants: []Public{workerPub},
				Stages: []StageSpec{{
					ID:               "work",
					Entry:            true,
					AllowedWorkers:   []string{workerPub.ID()},
					AllowedWitnesses: []string{workerPub.ID()},
				}},
			},
			wantSentinel: ErrProtocolV3SoD,
			wantField:    "stages[0].allowed_witnesses[0]",
		},
		{
			name: "quorum_m_gt_n",
			spec: ProtocolSpecV3{
				ProtocolID:   "p-quorum",
				Participants: []Public{reviewerPub},
				Stages: []StageSpec{{
					ID:               "review",
					Entry:            true,
					AllowedWitnesses: []string{reviewerPub.ID()},
					Quorum:           &WitnessQuorum{RequiredM: 2, TotalN: 1},
				}},
			},
			wantSentinel: ErrProtocolV3Quorum,
			wantField:    "required_m",
		},
	}
	for _, tc := range specCases {
		t.Run("Spec_"+tc.name, func(t *testing.T) {
			err := tc.spec.Validate()
			if !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantSentinel)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("errors.As(*ValidationError) = false for %v", err)
			}
			if ve.Sentinel != tc.wantSentinel || (tc.wantField != "" && !strings.HasPrefix(ve.Field, tc.wantField)) {
				t.Fatalf("ValidationError mismatch: got %+v want sentinel=%v fieldPrefix=%q", ve, tc.wantSentinel, tc.wantField)
			}
		})
	}

	// CausalSoDValidator violation preserves BOTH *ValidationError (ErrProtocolV3SoD) AND ErrCausalSoDViolation!
	g := NewEmptyCausalSoDGraph(CausalSoDPolicy{})
	if err := g.RegisterActor(ActorIdentity{ID: workerPub.ID(), PubKey: workerPub.Signing, ModelFamily: "google", ForkRootConvID: "fork-root-1"}); err != nil {
		t.Fatal(err)
	}
	if err := g.RegisterActor(ActorIdentity{ID: reviewerPub.ID(), PubKey: reviewerPub.Signing, ModelFamily: "anthropic", ForkRootConvID: "fork-root-1"}); err != nil {
		t.Fatal(err)
	}
	taintedSpec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "p-causal-taint",
		Participants: []Public{workerPub, reviewerPub},
		Stages: []StageSpec{{
			ID:               "s1",
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{workerPub.ID()},
			AllowedWitnesses: []string{reviewerPub.ID()},
			Quorum:           &WitnessQuorum{RequiredM: 1, TotalN: 1},
		}},
		SoDValidator: NewCausalSoDValidator(g),
	}
	err = taintedSpec.Validate()
	if !errors.Is(err, ErrProtocolV3SoD) || !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("expected error wrapping both ErrProtocolV3SoD and ErrCausalSoDViolation, got %v", err)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Sentinel != ErrProtocolV3SoD {
		t.Fatalf("expected *ValidationError(ErrProtocolV3SoD), got %+v (err=%v)", ve, err)
	}
}

// ---------------------------------------------------------------------------
// Criterion 1(f): Benchmarks for SQL readDB DiscoverGoal vs readDB=nil
// and concurrent readers across SQLite & Postgres.
// ---------------------------------------------------------------------------

type v31BenchEnv struct {
	goalID       string
	tasks        *CoordinationStore
	tasksBacking *memSQLDB
	goals        *GoalStore
	attempts     *ProtocolStore
	accords      *AccordStore
	protoID      string
	accordID     string
}

func v31SetupSQLBenchEnv(b *testing.B, dialect SQLDialect, totalTasks, numAccepted, numClaimed int, useReadDB bool) v31BenchEnv {
	b.Helper()
	ctx := context.Background()
	key := v31RandomKey(b)

	goalsW, goalsR, _ := v31NewSQLPair(b, dialect)
	tasksW, tasksR, tasksBacking := v31NewSQLPair(b, dialect)
	attemptsW, attemptsR, _ := v31NewSQLPair(b, dialect)
	accordsW, accordsR, _ := v31NewSQLPair(b, dialect)

	var gRead, tRead, pRead, aRead *sql.DB
	if useReadDB {
		gRead, tRead, pRead, aRead = goalsR, tasksR, attemptsR, accordsR
	}
	goals, err := OpenSQLGoalStoreWithReadDB(ctx, goalsW, gRead, dialect, "bench-g", key)
	if err != nil {
		b.Fatal(err)
	}
	attempts, err := OpenSQLProtocolStoreWithReadDB(ctx, attemptsW, pRead, dialect, "bench-p", key)
	if err != nil {
		b.Fatal(err)
	}
	accords, err := OpenSQLAccordStoreWithReadDB(ctx, accordsW, aRead, dialect, "bench-a", key)
	if err != nil {
		b.Fatal(err)
	}
	tasks, err := OpenSQLCoordinationStoreWithReadDB(ctx, tasksW, tRead, dialect, "bench-c", key, goals, attempts)
	if err != nil {
		b.Fatal(err)
	}

	actors := v31NewSimpleActors(b)
	goalID, err := goals.Create(GoalSpec{
		Nonce: fmt.Sprintf("bench-%s-%d-%v", dialect, totalTasks, useReadDB), Purpose: "bench DiscoverGoal",
		ConstraintsHash: Hash("c"), CompletionPolicyHash: Hash("p"), Planners: []Public{actors.ownerPub},
	})
	if err != nil {
		b.Fatal(err)
	}
	accSpec, voter, voterPub := v31MakePlainAccord(b, fmt.Sprintf("bg-%s-%d-%v", dialect, totalTasks, useReadDB))
	gate := AccordGate{ID: "ship", GoalID: goalID, AccordID: accSpec.ID(), Purpose: "release gate", AllowedOptions: []string{"canary", "hold"}}
	specs := make([]TaskSpec, totalTasks)
	for i := 0; i < totalTasks; i++ {
		if i == totalTasks-1 {
			specs[i] = v31MakeTaskSpec(goalID, fmt.Sprintf("bt-%03d", i), actors.ownerPub, nil, TaskGateDependency{
				GateID: "ship", RequiredPhase: AccordPhaseDecided, OptionID: "canary",
			})
		} else {
			specs[i] = v31MakeTaskSpec(goalID, fmt.Sprintf("bt-%03d", i), actors.ownerPub, nil)
		}
	}
	rev := PlanRevision{
		GoalID: goalID, Head: goalID, Planner: actors.ownerPub.ID(), RequestID: "r1",
		Gates: []AccordGate{gate}, Tasks: specs,
	}
	if _, err := goals.Apply(rev, Sign(actors.owner, PlanSignatureDomain, rev)); err != nil {
		b.Fatal(err)
	}
	accHead, accBundle := v31DrivePlainAccord(b, accords, accSpec, voter, voterPub, "canary")
	if _, err := tasks.RecordAccord(goalID, "ship", accBundle, accHead); err != nil {
		b.Fatal(err)
	}

	var firstProtoID string
	for i := 0; i < numAccepted; i++ {
		ps, rq, sg := v31MakeClaim(b, actors, goalID, specs[i], fmt.Sprintf("ba-%03d", i), 1, 50)
		lease, err := tasks.Claim(rq, sg, ps, 2)
		if err != nil {
			b.Fatal(err)
		}
		if firstProtoID == "" {
			firstProtoID = rq.ProtocolID
		}
		v31FinalizeTask(b, actors, attempts, tasks, lease, ps, fmt.Sprintf("ans-%03d", i), 3)
	}
	for i := numAccepted; i < numAccepted+numClaimed; i++ {
		ps, rq, sg := v31MakeClaim(b, actors, goalID, specs[i], fmt.Sprintf("bc-%03d", i), 1, 50)
		if _, err := tasks.Claim(rq, sg, ps, 2); err != nil {
			b.Fatal(err)
		}
		if firstProtoID == "" {
			firstProtoID = rq.ProtocolID
		}
	}

	// Warm caches with one DiscoverGoal call so steady-state read cost is measured cleanly.
	if disc, _, err := tasks.DiscoverGoal(goalID, 4); err != nil || len(disc) != totalTasks {
		b.Fatalf("warmup DiscoverGoal: len=%d err=%v", len(disc), err)
	}
	return v31BenchEnv{
		goalID:       goalID,
		tasks:        tasks,
		tasksBacking: tasksBacking,
		goals:        goals,
		attempts:     attempts,
		accords:      accords,
		protoID:      firstProtoID,
		accordID:     accSpec.ID(),
	}
}

func BenchmarkV31SQLDiscoverGoal(b *testing.B) {
	sizes := []struct {
		name     string
		total    int
		accepted int
		claimed  int
	}{
		{"60Tasks", 60, 15, 15},
		{"256Tasks", 256, 32, 32},
	}
	for _, dialect := range []SQLDialect{SQLDialectSQLite, SQLDialectPostgres} {
		for _, sz := range sizes {
			for _, useReadDB := range []bool{false, true} {
				mode := "readDB=nil"
				if useReadDB {
					mode = "readDB=batch"
				}
				b.Run(fmt.Sprintf("%s/%s/%s", dialect, sz.name, mode), func(b *testing.B) {
					env := v31SetupSQLBenchEnv(b, dialect, sz.total, sz.accepted, sz.claimed, useReadDB)
					m0 := env.tasksBacking.metrics()
					st0 := env.tasks.Stats()
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						disc, _, err := env.tasks.DiscoverGoal(env.goalID, 4)
						if err != nil || len(disc) != sz.total {
							b.Fatalf("DiscoverGoal: len=%d err=%v", len(disc), err)
						}
					}
					b.StopTimer()
					m1 := env.tasksBacking.metrics()
					st1 := env.tasks.Stats()
					n := float64(b.N)
					b.ReportMetric(float64(m1.readOnlyTxs-m0.readOnlyTxs)/n, "ro_tx/op")
					b.ReportMetric(float64(st1.LockAcquisitions-st0.LockAcquisitions)/n, "locks/op")
					b.ReportMetric(float64((m1.sqliteWriteLocks-m0.sqliteWriteLocks)+(m1.advisoryLocks-m0.advisoryLocks))/n, "sql_locks/op")
				})
			}
		}
	}
}

func BenchmarkV31SQLDiscoverGoalConcurrentReaders(b *testing.B) {
	for _, dialect := range []SQLDialect{SQLDialectSQLite, SQLDialectPostgres} {
		for _, useReadDB := range []bool{false, true} {
			mode := "readDB=nil"
			if useReadDB {
				mode = "readDB=batch"
			}
			b.Run(fmt.Sprintf("%s/60Tasks/%s", dialect, mode), func(b *testing.B) {
				env := v31SetupSQLBenchEnv(b, dialect, 60, 15, 15, useReadDB)
				m0 := env.tasksBacking.metrics()
				st0 := env.tasks.Stats()
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						disc, _, err := env.tasks.DiscoverGoal(env.goalID, 4)
						if err != nil || len(disc) != 60 {
							b.Errorf("DiscoverGoal: len=%d err=%v", len(disc), err)
							return
						}
					}
				})
				b.StopTimer()
				m1 := env.tasksBacking.metrics()
				st1 := env.tasks.Stats()
				n := float64(b.N)
				b.ReportMetric(float64(m1.readOnlyTxs-m0.readOnlyTxs)/n, "ro_tx/op")
				b.ReportMetric(float64(st1.LockAcquisitions-st0.LockAcquisitions)/n, "locks/op")
			})
		}
	}
}

func BenchmarkV31SQLStoreConcurrentReads(b *testing.B) {
	for _, dialect := range []SQLDialect{SQLDialectSQLite, SQLDialectPostgres} {
		for _, useReadDB := range []bool{false, true} {
			mode := "readDB=nil"
			if useReadDB {
				mode = "readDB=pool"
			}
			b.Run(fmt.Sprintf("%s/%s", dialect, mode), func(b *testing.B) {
				env := v31SetupSQLBenchEnv(b, dialect, 8, 2, 2, useReadDB)
				b.ReportAllocs()
				b.ResetTimer()
				b.RunParallel(func(pb *testing.PB) {
					for pb.Next() {
						if _, err := env.goals.View(env.goalID); err != nil {
							b.Errorf("GoalStore.View: %v", err)
							return
						}
						if _, err := env.attempts.View(env.protoID); err != nil {
							b.Errorf("ProtocolStore.View: %v", err)
							return
						}
						if _, err := env.accords.View(env.accordID); err != nil {
							b.Errorf("AccordStore.View: %v", err)
							return
						}
					}
				})
			})
		}
	}
}
