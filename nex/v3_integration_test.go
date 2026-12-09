package nex

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func v3IntegNewKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return key
}

func v3IntegNewIdentity(t *testing.T) (Identity, Public) {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("id.Public: %v", err)
	}
	return id, pub
}

func v3IntegSignedGradedReview(
	t *testing.T,
	spec ProtocolSpecV3,
	reviewer Identity,
	stageID, targetDigest, family string,
	sev ReviewSeverity,
	approve bool,
	score float64,
	assessment string,
) GradedReview {
	t.Helper()
	challenge, err := ComputeReviewChallengeDigest(spec, stageID, targetDigest)
	if err != nil {
		t.Fatalf("ComputeReviewChallengeDigest(%s): %v", stageID, err)
	}
	rev, err := SignGradedReview(reviewer, GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         stageID,
		TargetDigest:    targetDigest,
		ModelFamily:     family,
		Severity:        sev,
		Approve:         approve,
		Score:           score,
		Assessment:      assessment,
		ChallengeDigest: challenge,
	})
	if err != nil {
		t.Fatalf("SignGradedReview(%s): %v", stageID, err)
	}
	return rev
}

// TestV3Integration_SovereignEndToEnd_R1Consensus_ThresholdTwoPhaseAccord_ShardedStore_ProtocolV3_CausalSoD
// exercises all five Nexum v3 pillars (R1a Multi-Authority Consensus, R1b (t,n)-Threshold
// Paillier DKG, R2a ShardedGoalStore & StreamingWorkReport, R2b ProtocolSpecV3 &
// TwoPhaseSealedAccord, and R2c Hardened Causal Stage-Scoped SoD) together end-to-end
// with pure offline verification and adversarial rejection tests.
func TestV3Integration_SovereignEndToEnd_R1Consensus_ThresholdTwoPhaseAccord_ShardedStore_ProtocolV3_CausalSoD(t *testing.T) {
	baseTS := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)

	// =========================================================================
	// 1. Identities & R1a 4-Authority HotStuff BFT Cluster + ReplicatedAuthorityLog
	// =========================================================================
	authIDs := make([]Identity, 4)
	authPubs := make([]Public, 4)
	for i := range authIDs {
		authIDs[i], authPubs[i] = v3IntegNewIdentity(t)
	}
	authSet, err := NewAuthoritySetFromPublics(authPubs)
	if err != nil {
		t.Fatalf("NewAuthoritySetFromPublics: %v", err)
	}
	authSigners, err := SignersFromIdentities(authIDs)
	if err != nil {
		t.Fatalf("SignersFromIdentities: %v", err)
	}
	clusterCfg := AuthorityClusterConfig{
		ClusterID:   "nexum-v3-sovereign-e2e",
		Mode:        QuorumBFT, // n=4, f=1, quorum=3
		Authorities: authSet,
	}

	authLogDir := filepath.Join(t.TempDir(), "authority-log")
	authLogKey := v3IntegNewKey(t)
	authLog, err := OpenReplicatedAuthorityLog(authLogDir, authLogKey, clusterCfg)
	if err != nil {
		t.Fatalf("OpenReplicatedAuthorityLog: %v", err)
	}
	if authLog.Cluster().QuorumSize() != 3 || authLog.Cluster().MaxFaults() != 1 {
		t.Fatalf("unexpected BFT quorum/faults: got (%d,%d), want (3,1)", authLog.Cluster().QuorumSize(), authLog.Cluster().MaxFaults())
	}

	// =========================================================================
	// 2. R2a ShardedGoalStore (on-disk encrypted) + StreamingWorkReport
	// =========================================================================
	shardDir := filepath.Join(t.TempDir(), "sharded-goals")
	shardKey := v3IntegNewKey(t)
	gs, err := OpenLocalShardedGoalStore(shardDir, shardKey, ShardedGoalStoreConfig{
		ShardCount:    16,
		MaxShardBytes: 1 << 20,
		DisableSync:   true,
	})
	if err != nil {
		t.Fatalf("OpenLocalShardedGoalStore: %v", err)
	}
	defer func() { _ = gs.Close() }()

	// Build a 12-task multi-layer DAG across shards.
	dagTasks := make([]ShardedTask, 0, 12)
	for i := 0; i < 4; i++ {
		dagTasks = append(dagTasks, ShardedTask{
			ID:      fmt.Sprintf("v3-ingest-%02d", i),
			GoalID:  "goal-v3-sovereign",
			Purpose: "root ingestion shard task",
			Scope:   "r2a",
		})
	}
	for i := 0; i < 4; i++ {
		dagTasks = append(dagTasks, ShardedTask{
			ID:           fmt.Sprintf("v3-build-%02d", i),
			GoalID:       "goal-v3-sovereign",
			Purpose:      "dependent build shard task",
			Scope:        "r2a",
			Dependencies: []string{fmt.Sprintf("v3-ingest-%02d", i)},
		})
	}
	for i := 0; i < 4; i++ {
		dagTasks = append(dagTasks, ShardedTask{
			ID:           fmt.Sprintf("v3-certify-%02d", i),
			GoalID:       "goal-v3-sovereign",
			Purpose:      "terminal certification shard task",
			Scope:        "r2a",
			Dependencies: []string{fmt.Sprintf("v3-build-%02d", i)},
		})
	}
	if err := gs.PutTasksBatch(dagTasks); err != nil {
		t.Fatalf("PutTasksBatch: %v", err)
	}
	if gs.ReadyCount() != 4 || gs.TaskCount() != 12 {
		t.Fatalf("initial ReadyCount/TaskCount = (%d,%d), want (4,12)", gs.ReadyCount(), gs.TaskCount())
	}

	// Dequeue and complete layer 0 -> unlocks layer 1.
	layer0, err := gs.ReadyBatch(4)
	if err != nil || len(layer0) != 4 {
		t.Fatalf("ReadyBatch layer0: len=%d err=%v", len(layer0), err)
	}
	layer0Done := make([]ShardedTaskCompletion, len(layer0))
	for i, task := range layer0 {
		layer0Done[i] = ShardedTaskCompletion{
			TaskID:       task.ID,
			Outcome:      TaskAccepted,
			ResultDigest: Hash("ingest-out-" + task.ID),
		}
	}
	newlyReady, err := gs.CompleteTasksBatch(layer0Done)
	if err != nil || len(newlyReady) != 4 {
		t.Fatalf("CompleteTasksBatch layer0: newlyReady=%d err=%v", len(newlyReady), err)
	}
	if gs.ReadyCount() != 4 {
		t.Fatalf("after layer0 completion ReadyCount = %d, want 4", gs.ReadyCount())
	}
	if err := gs.CompactAll(); err != nil {
		t.Fatalf("CompactAll: %v", err)
	}
	gsReopened, err := gs.Reopen()
	if err != nil {
		t.Fatalf("ShardedGoalStore.Reopen: %v", err)
	}
	gs = gsReopened
	defer func() { _ = gs.Close() }()
	stats := gs.Stats()
	if stats.CompletedTasks != 4 || stats.ReadyTasks != 4 || stats.PendingTasks != 4 || stats.MaxShardBytes > 1<<20 {
		t.Fatalf("unexpected post-reopen sharded stats: %+v", stats)
	}

	// Stream worker deliverable for v3-build-00 with hash-chained Ed25519 checkpoints + SealSigned.
	workerAID, workerAPub := v3IntegNewIdentity(t)
	workerBID, workerBPub := v3IntegNewIdentity(t)
	workerAForkID, workerAForkPub := v3IntegNewIdentity(t)
	_, subDelegatorPub := v3IntegNewIdentity(t)
	wit1ID, wit1Pub := v3IntegNewIdentity(t)
	wit2ID, wit2Pub := v3IntegNewIdentity(t)
	_, wit3Pub := v3IntegNewIdentity(t)
	freshWit1ID, freshWit1Pub := v3IntegNewIdentity(t)
	freshWit2ID, freshWit2Pub := v3IntegNewIdentity(t)
	coordID, coordPub := v3IntegNewIdentity(t)

	streamRep, err := NewStreamingWorkReport("v3-build-00", 1, workerAPub.ID())
	if err != nil {
		t.Fatalf("NewStreamingWorkReport: %v", err)
	}
	incVerifier, err := NewStreamingReportVerifier(workerAPub, "v3-build-00", 1)
	if err != nil {
		t.Fatalf("NewStreamingReportVerifier: %v", err)
	}
	chunks := []struct {
		body    string
		summary string
		offset  time.Duration
	}{
		{"chunk-1: consensus + threshold bridge", "compiled bridge", 1 * time.Second},
		{"chunk-2: causal SoD validator hook", "wired causal SoD", 2 * time.Second},
		{"chunk-3: full offline proofs verified", "passed -race suite", 3 * time.Second},
	}
	for _, ch := range chunks {
		cp, err := streamRep.AppendCheckpoint(workerAID, []byte(ch.body), ch.summary, baseTS.Add(ch.offset))
		if err != nil {
			t.Fatalf("AppendCheckpoint(%s): %v", ch.summary, err)
		}
		if err := incVerifier.VerifyNext(cp); err != nil {
			t.Fatalf("VerifyNext(seq=%d): %v", cp.Seq, err)
		}
	}
	sealedRoot, err := streamRep.SealSigned(workerAID, "v3-build-00 complete")
	if err != nil {
		t.Fatalf("SealSigned: %v", err)
	}
	if err := incVerifier.VerifySealStrict(streamRep.FinalSummary, sealedRoot, streamRep.SealSignature); err != nil {
		t.Fatalf("VerifySealStrict: %v", err)
	}
	if err := VerifyStreamingWorkReport(workerAPub, streamRep); err != nil {
		t.Fatalf("VerifyStreamingWorkReport: %v", err)
	}
	if err := VerifyStreamingWorkReportStrict(workerAPub, streamRep); err != nil {
		t.Fatalf("VerifyStreamingWorkReportStrict: %v", err)
	}

	// Adversarial streaming check: relay truncates tail checkpoint and re-seals unsigned -> rejected!
	truncRep := streamRep.Clone()
	truncRep.Checkpoints = truncRep.Checkpoints[:2]
	truncRep.Sealed = false
	truncRep.SealedRootDigest = ""
	truncRep.SealSignature = nil
	truncRep.FinalSummary = ""
	if _, err := truncRep.Seal("truncated unsigned seal"); err != nil {
		t.Fatalf("re-seal truncated: %v", err)
	}
	if err := VerifyStreamingWorkReportStrict(workerAPub, truncRep); !errors.Is(err, ErrStreamingSealIntegrity) {
		t.Fatalf("strict verify truncated unsigned seal err = %v, want ErrStreamingSealIntegrity", err)
	}

	// Complete v3-build-00 in ShardedGoalStore and anchor the sealed report in ReplicatedAuthorityLog (Epoch 1).
	if _, err := gs.CompleteTask("v3-build-00", TaskAccepted, sealedRoot); err != nil {
		t.Fatalf("CompleteTask(v3-build-00): %v", err)
	}
	cpGoal, err := AnchorStreamingWorkReport(authLog, workerAPub, streamRep, authSigners, baseTS.Add(5*time.Second))
	if err != nil {
		t.Fatalf("AnchorStreamingWorkReport: %v", err)
	}
	if cpGoal.Commit.Height != 1 {
		t.Fatalf("cpGoal height = %d, want 1", cpGoal.Commit.Height)
	}
	if err := VerifyAnchoredStreamingWorkReport(authSet, workerAPub, streamRep, cpGoal); err != nil {
		t.Fatalf("VerifyAnchoredStreamingWorkReport: %v", err)
	}

	// =========================================================================
	// 3. R2c Hardened CausalSoDGraph + R2b ProtocolSpecV3 (SpeculativeAttemptSet +
	//    M-of-N Graded Reviews + Remediation Transition + Forked Witness Rejection)
	// =========================================================================
	sodPolicy := CausalSoDPolicy{
		RequireCrossFamilyRemediation: true,
		TrustedAuthorizers: map[string]ed25519.PublicKey{
			coordPub.ID(): ed25519.PublicKey(append([]byte(nil), coordPub.Signing...)),
		},
	}
	sodActors := []ActorIdentity{
		{ID: workerAPub.ID(), PubKey: workerAPub.Signing, ModelFamily: "gemini", ConvID: "conv-worker-a", ForkRootConvID: "conv-worker-a"},
		{ID: workerBPub.ID(), PubKey: workerBPub.Signing, ModelFamily: "openai", ConvID: "conv-worker-b", ForkRootConvID: "conv-worker-b"},
		// workerAFork shares KV-prefix lineage with workerA via ForkSourceConvID + ForkRootConvID!
		{ID: workerAForkPub.ID(), PubKey: workerAForkPub.Signing, ModelFamily: "anthropic", ConvID: "conv-worker-a-fork", ForkSourceConvID: "conv-worker-a", ForkRootConvID: "conv-worker-a"},
		{ID: subDelegatorPub.ID(), PubKey: subDelegatorPub.Signing, ModelFamily: "cohere", ConvID: "conv-sub-delegator", ForkRootConvID: "conv-sub-delegator"},
		{ID: wit1Pub.ID(), PubKey: wit1Pub.Signing, ModelFamily: "anthropic", ConvID: "conv-wit-1", ForkRootConvID: "conv-wit-1"},
		{ID: wit2Pub.ID(), PubKey: wit2Pub.Signing, ModelFamily: "openai", ConvID: "conv-wit-2", ForkRootConvID: "conv-wit-2"},
		{ID: wit3Pub.ID(), PubKey: wit3Pub.Signing, ModelFamily: "meta", ConvID: "conv-wit-3", ForkRootConvID: "conv-wit-3"},
		{ID: freshWit1Pub.ID(), PubKey: freshWit1Pub.Signing, ModelFamily: "meta", ConvID: "conv-fresh-1", ForkRootConvID: "conv-fresh-1"},
		{ID: freshWit2Pub.ID(), PubKey: freshWit2Pub.Signing, ModelFamily: "deepseek", ConvID: "conv-fresh-2", ForkRootConvID: "conv-fresh-2"},
		{ID: coordPub.ID(), PubKey: coordPub.Signing, ModelFamily: "gemini", ConvID: "conv-coord", ForkRootConvID: "conv-coord", IsCoordinator: true},
	}

	sodGraph := NewEmptyCausalSoDGraph(sodPolicy)
	for _, a := range sodActors {
		if err := sodGraph.RegisterActor(a); err != nil {
			t.Fatalf("RegisterActor(%s): %v", a.ID, err)
		}
	}
	// Register initial stage DAG in CausalSoDGraph with SubLease edge (subDelegator -> workerA).
	for _, st := range []StageArtifactEvent{
		{StageID: "stage_hedge", Generation: 1},
		{StageID: "stage_review", Generation: 1, ParentStageIDs: []string{"stage_hedge"}, TaintPropagating: true},
	} {
		if err := sodGraph.AddStage(st); err != nil {
			t.Fatalf("AddStage(%s): %v", st.StageID, err)
		}
	}
	if err := sodGraph.AddSubLeaseEdge(SubLeaseEdge{
		ChildActorID:     workerAPub.ID(),
		DelegatorActorID: subDelegatorPub.ID(),
		StageID:          "stage_hedge",
	}); err != nil {
		t.Fatalf("AddSubLeaseEdge: %v", err)
	}

	sodValidator := NewCausalSoDValidator(sodGraph)

	protoParticipants := []Public{
		workerAPub, workerBPub, workerAForkPub, subDelegatorPub,
		wit1Pub, wit2Pub, wit3Pub, freshWit1Pub, freshWit2Pub, coordPub,
	}
	protoSpec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-v3-sovereign-e2e",
		Nonce:        "epoch-1",
		Purpose:      "Nexum v3 end-to-end speculative hedge + 2-of-3 graded review + authorized remediation",
		Participants: protoParticipants,
		Stages: []StageSpec{
			{
				ID:                     "stage_hedge",
				Kind:                   StageKindSpeculative,
				Entry:                  true,
				MaxSpeculativeAttempts: 2,
				AllowedWorkers:         []string{workerAPub.ID(), workerBPub.ID()},
				AllowedDeciders:        []string{coordPub.ID()},
			},
			{
				ID:               "stage_review",
				Kind:             StageKindReview,
				AllowedWorkers:   []string{workerAPub.ID()},
				AllowedWitnesses: []string{wit1Pub.ID(), wit2Pub.ID(), wit3Pub.ID()},
				AllowedDeciders:  []string{coordPub.ID()},
				Quorum: &WitnessQuorum{
					RequiredM:                2,
					TotalN:                   3,
					RequiredFamilies:         2,
					RequireStrictCrossFamily: true,
				},
			},
			{
				ID:               "stage_remediate",
				Kind:             StageKindWork,
				AllowedWorkers:   []string{wit1Pub.ID()},
				AllowedWitnesses: []string{freshWit1Pub.ID(), freshWit2Pub.ID()},
				AllowedDeciders:  []string{coordPub.ID()},
				Quorum: &WitnessQuorum{
					RequiredM:                2,
					TotalN:                   2,
					RequiredFamilies:         2,
					RequireStrictCrossFamily: true,
				},
			},
			{
				ID:       "stage_done",
				Kind:     StageKindTerminal,
				Terminal: true,
			},
		},
		Transitions: []TransitionRule{
			{From: "stage_hedge", To: "stage_review", Condition: TransitionOnWinnerCommit},
			{From: "stage_review", To: "stage_remediate", Condition: TransitionOnRejected},
			{From: "stage_remediate", To: "stage_done", Condition: TransitionOnAccepted},
		},
		ReviewPolicy: GradedReviewPolicy{
			MaxAllowedMajor: 1,
			BlockOnCritical: true,
			MinAverageScore: 0.85,
		},
		SoDValidator: sodValidator,
	}

	// Adversarial static check 1: placing a fork-tainted witness (workerAFork) in
	// stage_review.AllowedWitnesses MUST fail ProtocolSpecV3.Validate() with ErrProtocolV3SoD + ErrForkTaintViolation!
	badForkSpec := protoSpec
	badForkSpec.Stages = append([]StageSpec(nil), protoSpec.Stages...)
	badForkSpec.Stages[1].AllowedWitnesses = []string{workerAForkPub.ID(), wit2Pub.ID(), wit3Pub.ID()}
	if err := badForkSpec.Validate(); !errors.Is(err, ErrProtocolV3SoD) || !errors.Is(err, ErrForkTaintViolation) {
		t.Fatalf("fork-tainted witness in spec.Validate err = %v, want ErrProtocolV3SoD + ErrForkTaintViolation", err)
	}

	// Adversarial static check 2: placing SubLease ancestor delegator (subDelegator) in
	// stage_review.AllowedWitnesses MUST fail ProtocolSpecV3.Validate() with ErrProtocolV3SoD + ErrCausalSoDViolation!
	badSubSpec := protoSpec
	badSubSpec.Stages = append([]StageSpec(nil), protoSpec.Stages...)
	badSubSpec.Stages[1].AllowedWitnesses = []string{subDelegatorPub.ID(), wit2Pub.ID(), wit3Pub.ID()}
	if err := badSubSpec.Validate(); !errors.Is(err, ErrProtocolV3SoD) || !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("sublease delegator witness in spec.Validate err = %v, want ErrProtocolV3SoD + ErrCausalSoDViolation", err)
	}

	// Clean spec validates statically before execution!
	if err := protoSpec.Validate(); err != nil {
		t.Fatalf("protoSpec.Validate: %v", err)
	}
	specDigest, err := protoSpec.Digest()
	if err != nil {
		t.Fatalf("protoSpec.Digest: %v", err)
	}

	// Stage 1: SpeculativeAttemptSet racing workerA vs workerB, committing workerA, pruning workerB.
	for _, act := range []SoDAction{
		{ProtocolID: protoSpec.ProtocolID, StageID: "stage_hedge", ActorID: workerAPub.ID(), Role: "worker", ModelFamily: "gemini"},
		{ProtocolID: protoSpec.ProtocolID, StageID: "stage_hedge", ActorID: workerBPub.ID(), Role: "worker", ModelFamily: "openai"},
		{ProtocolID: protoSpec.ProtocolID, StageID: "stage_hedge", ActorID: coordPub.ID(), Role: "decider", ModelFamily: "gemini"},
	} {
		if err := sodValidator.AdmitAction(protoSpec, act); err != nil {
			t.Fatalf("AdmitAction(stage_hedge, %s): %v", act.Role, err)
		}
	}
	hedgeSet, err := NewSpeculativeAttemptSet(protoSpec.ProtocolID, "stage_hedge", 2, protoParticipants)
	if err != nil {
		t.Fatalf("NewSpeculativeAttemptSet: %v", err)
	}
	if _, err := hedgeSet.RegisterAttempt(workerAID, "att-a", "gemini"); err != nil {
		t.Fatalf("RegisterAttempt(att-a): %v", err)
	}
	if _, err := hedgeSet.RegisterAttempt(workerBID, "att-b", "openai"); err != nil {
		t.Fatalf("RegisterAttempt(att-b): %v", err)
	}
	if _, err := hedgeSet.SubmitAttemptReport(workerAID, "att-a", sealedRoot, "streaming report verified"); err != nil {
		t.Fatalf("SubmitAttemptReport(att-a): %v", err)
	}
	if _, err := hedgeSet.SubmitAttemptReport(workerBID, "att-b", Hash("worker-b-alt"), "slower candidate"); err != nil {
		t.Fatalf("SubmitAttemptReport(att-b): %v", err)
	}
	if _, err := hedgeSet.CommitSpeculativeWinner(coordID, "att-a", "verified streaming report digest", 100); err != nil {
		t.Fatalf("CommitSpeculativeWinner: %v", err)
	}
	// Adversarial double-commit must fail closed with ErrWinnerAlreadyCommitted.
	if _, err := hedgeSet.CommitSpeculativeWinner(coordID, "att-b", "second winner", 101); !errors.Is(err, ErrWinnerAlreadyCommitted) {
		t.Fatalf("double commit err = %v, want ErrWinnerAlreadyCommitted", err)
	}
	if _, err := hedgeSet.PruneSpeculativeLoser(coordID, "att-b", "att-a committed", 102); err != nil {
		t.Fatalf("PruneSpeculativeLoser: %v", err)
	}
	hedgeSnap := hedgeSet.Snapshot()

	trHedgeToReview, err := SignStageTransition(coordID, StageTransitionRecord{
		ProtocolID: protoSpec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "stage_hedge",
		ToStage:    "stage_review",
		Condition:  TransitionOnWinnerCommit,
		Timestamp:  105,
	})
	if err != nil {
		t.Fatalf("SignStageTransition(hedge->review): %v", err)
	}

	// Stage 2: stage_review receives workerA's report + blocking dissents from wit1 & wit2 -> QuorumRejected.
	// Every action (report, blocking reviews, transition) flows strictly through the exported bridge API.
	reviewReport, err := SignStageReport(workerAID, StageReport{
		ProtocolID:  protoSpec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "stage_review",
		ModelFamily: "gemini",
		Digest:      sealedRoot,
		Summary:     "submit sealed streaming report for 2-of-3 review",
		SubmittedAt: 110,
	})
	if err != nil {
		t.Fatalf("SignStageReport(stage_review): %v", err)
	}
	if err := sodValidator.AdmitStageReport(protoSpec, reviewReport); err != nil {
		t.Fatalf("AdmitStageReport(stage_review): %v", err)
	}
	revDissent1 := v3IntegSignedGradedReview(t, protoSpec, wit1ID, "stage_review", reviewReport.Digest, "anthropic", SeverityBlocking, false, 0.25, "found edge-case race")
	revDissent2 := v3IntegSignedGradedReview(t, protoSpec, wit2ID, "stage_review", reviewReport.Digest, "openai", SeverityBlocking, false, 0.30, "confirmed blocking defect")
	// AdmitGradedReview verifies Ed25519 signature + ChallengeDigest and automatically calls
	// CausalSoDGraph.RecordBlockingDissent for blocking severities (zero private field access!).
	if err := sodValidator.AdmitGradedReview(protoSpec, revDissent1); err != nil {
		t.Fatalf("AdmitGradedReview(revDissent1): %v", err)
	}
	if err := sodValidator.AdmitGradedReview(protoSpec, revDissent2); err != nil {
		t.Fatalf("AdmitGradedReview(revDissent2): %v", err)
	}
	trReviewToRemediate, err := SignStageTransition(coordID, StageTransitionRecord{
		ProtocolID: protoSpec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "stage_review",
		ToStage:    "stage_remediate",
		Condition:  TransitionOnRejected,
		Timestamp:  120,
	})
	if err != nil {
		t.Fatalf("SignStageTransition(review->remediate): %v", err)
	}
	if err := sodValidator.AdmitStageTransition(protoSpec, trReviewToRemediate); err != nil {
		t.Fatalf("AdmitStageTransition(review->remediate): %v", err)
	}

	// Stage 3: Anti-Dissent-to-Seize-Remediation enforcement!
	// Adversarial 3a: Unilateral seizure by dissenting witness wit1 without RemediationAuthorization -> REJECTED!
	if err := sodGraph.AddStage(StageArtifactEvent{
		StageID:        "stage_remediate",
		Generation:     2,
		ParentStageIDs: []string{"stage_review"},
	}); err != nil {
		t.Fatalf("AddStage(stage_remediate): %v", err)
	}
	if err := sodGraph.AddStage(StageArtifactEvent{
		StageID:        "stage_done",
		Generation:     2,
		ParentStageIDs: []string{"stage_remediate"},
	}); err != nil {
		t.Fatalf("AddStage(stage_done): %v", err)
	}
	if err := sodValidator.AdmitAction(protoSpec, SoDAction{
		ProtocolID:  protoSpec.ProtocolID,
		StageID:     "stage_remediate",
		ActorID:     wit1Pub.ID(),
		Role:        "worker",
		ModelFamily: "anthropic",
	}); !errors.Is(err, ErrDissentSeizeViolation) {
		t.Fatalf("unilateral dissent seizure err = %v, want ErrDissentSeizeViolation", err)
	}

	// Coordinator issues signed RemediationAuthorization for wit1 on stage_remediate (Generation 2).
	remedAuth := RemediationAuthorization{
		TargetStageID:      "stage_remediate",
		FromStageID:        "stage_review",
		AuthorizedWorkerID: wit1Pub.ID(),
		Kind:               "coordinator",
		AuthorizerID:       coordPub.ID(),
		AuthorizerPub:      ed25519.PublicKey(append([]byte(nil), coordPub.Signing...)),
	}
	if err := SignRemediationAuthorization(coordID.Signing, &remedAuth); err != nil {
		t.Fatalf("SignRemediationAuthorization: %v", err)
	}
	remedStage := StageArtifactEvent{
		StageID:        "stage_remediate",
		Generation:     2,
		ParentStageIDs: []string{"stage_review"},
	}
	if err := sodGraph.AuthorizeRemediationTransition("stage_review", &remedStage, remedAuth); err != nil {
		t.Fatalf("AuthorizeRemediationTransition: %v", err)
	}

	// Adversarial 3b: Remediator wit1 cannot review its own remediation; stale witness wit2 cannot review;
	// decider coord cannot decide before a fresh unforked witness has reviewed!
	if err := sodValidator.AdmitAction(protoSpec, SoDAction{ProtocolID: protoSpec.ProtocolID, StageID: "stage_remediate", ActorID: wit1Pub.ID(), Role: "witness", ModelFamily: "anthropic"}); !errors.Is(err, ErrDissentSeizeViolation) {
		t.Fatalf("remediator self-review err = %v, want ErrDissentSeizeViolation", err)
	}
	if err := sodValidator.AdmitAction(protoSpec, SoDAction{ProtocolID: protoSpec.ProtocolID, StageID: "stage_remediate", ActorID: wit2Pub.ID(), Role: "witness", ModelFamily: "openai"}); !errors.Is(err, ErrDissentSeizeViolation) {
		t.Fatalf("stale prior-stage reviewer on remediation err = %v, want ErrDissentSeizeViolation", err)
	}
	if err := sodValidator.AdmitAction(protoSpec, SoDAction{ProtocolID: protoSpec.ProtocolID, StageID: "stage_remediate", ActorID: coordPub.ID(), Role: "decider", ModelFamily: "gemini"}); !errors.Is(err, ErrDissentSeizeViolation) {
		t.Fatalf("decider before fresh witness err = %v, want ErrDissentSeizeViolation", err)
	}

	// Fresh unforked cross-family witnesses (meta + deepseek) review wit1's remediated report
	// strictly through the exported bridge methods.
	remedReport, err := SignStageReport(wit1ID, StageReport{
		ProtocolID:  protoSpec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "stage_remediate",
		ModelFamily: "anthropic",
		Digest:      Hash("remediated-artifact-v3"),
		Summary:     "fixed blocking defect with verified regression test",
		SubmittedAt: 130,
	})
	if err != nil {
		t.Fatalf("SignStageReport(stage_remediate): %v", err)
	}
	if err := sodValidator.AdmitStageReport(protoSpec, remedReport); err != nil {
		t.Fatalf("AdmitStageReport(stage_remediate): %v", err)
	}
	freshRev1 := v3IntegSignedGradedReview(t, protoSpec, freshWit1ID, "stage_remediate", remedReport.Digest, "meta", SeverityAdvisory, true, 0.96, "verified fix cleanly")
	freshRev2 := v3IntegSignedGradedReview(t, protoSpec, freshWit2ID, "stage_remediate", remedReport.Digest, "deepseek", SeverityMinor, true, 0.92, "confirmed cross-family PASS")
	if err := sodValidator.AdmitGradedReview(protoSpec, freshRev1); err != nil {
		t.Fatalf("AdmitGradedReview(freshRev1): %v", err)
	}
	if err := sodValidator.AdmitGradedReview(protoSpec, freshRev2); err != nil {
		t.Fatalf("AdmitGradedReview(freshRev2): %v", err)
	}

	trRemediateToDone, err := SignStageTransition(coordID, StageTransitionRecord{
		ProtocolID: protoSpec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "stage_remediate",
		ToStage:    "stage_done",
		Condition:  TransitionOnAccepted,
		Timestamp:  140,
	})
	if err != nil {
		t.Fatalf("SignStageTransition(remediate->done): %v", err)
	}
	if err := sodValidator.AdmitStageTransition(protoSpec, trRemediateToDone); err != nil {
		t.Fatalf("AdmitStageTransition(remediate->done): %v", err)
	}

	transcript := ProtocolV3Transcript{
		ProtocolID: protoSpec.ProtocolID,
		Stages: []StageExecution{
			{StageID: "stage_hedge", Speculative: &hedgeSnap},
			{StageID: "stage_review", Report: &reviewReport, Reviews: []GradedReview{revDissent1, revDissent2}, Status: QuorumRejected},
			{StageID: "stage_remediate", Report: &remedReport, Reviews: []GradedReview{freshRev1, freshRev2}, Status: QuorumAccepted},
			{StageID: "stage_done"},
		},
		Transitions: []StageTransitionRecord{trHedgeToReview, trReviewToRemediate, trRemediateToDone},
	}

	// Pure offline verification of ProtocolV3Transcript + CausalSoDProofBundle!
	if err := VerifyProtocolV3Transcript(protoSpec, transcript); err != nil {
		t.Fatalf("VerifyProtocolV3Transcript: %v", err)
	}
	if err := sodValidator.VerifyTranscriptAndProof(protoSpec, transcript); err != nil {
		t.Fatalf("VerifyTranscriptAndProof: %v", err)
	}
	sodProofBundle, err := sodGraph.ExportProofBundle()
	if err != nil {
		t.Fatalf("ExportProofBundle: %v", err)
	}
	if err := VerifyCausalSoDProof(sodProofBundle); err != nil {
		t.Fatalf("VerifyCausalSoDProof: %v", err)
	}

	// Adversarial runtime/transcript check: forked witness workerAFork sneaks a GradedReview
	// into a spec with open AllowedWitnesses -> VerifyProtocolV3Transcript rejects via CausalSoDValidator!
	openWitSpec := protoSpec
	openWitSpec.Stages = append([]StageSpec(nil), protoSpec.Stages...)
	openWitSpec.Stages[1].AllowedWitnesses = nil
	openSpecDigest, err := openWitSpec.Digest()
	if err != nil {
		t.Fatalf("openWitSpec.Digest: %v", err)
	}
	openRevReport, err := SignStageReport(workerAID, StageReport{
		ProtocolID:  openWitSpec.ProtocolID,
		SpecDigest:  openSpecDigest,
		StageID:     "stage_review",
		ModelFamily: "gemini",
		Digest:      sealedRoot,
		Summary:     "open witness review report",
		SubmittedAt: 110,
	})
	if err != nil {
		t.Fatalf("SignStageReport(open): %v", err)
	}
	forkedWitReview := v3IntegSignedGradedReview(t, openWitSpec, workerAForkID, "stage_review", openRevReport.Digest, "anthropic", SeverityAdvisory, true, 0.99, "rubber-stamp from worker fork")
	cleanWitReview := v3IntegSignedGradedReview(t, openWitSpec, wit2ID, "stage_review", openRevReport.Digest, "openai", SeverityAdvisory, true, 0.95, "ok")
	badForkTranscript := ProtocolV3Transcript{
		ProtocolID: openWitSpec.ProtocolID,
		Stages: []StageExecution{
			{StageID: "stage_hedge", Speculative: &hedgeSnap},
			{StageID: "stage_review", Report: &openRevReport, Reviews: []GradedReview{forkedWitReview, cleanWitReview}, Status: QuorumAccepted},
		},
	}
	if err := VerifyProtocolV3Transcript(openWitSpec, badForkTranscript); !errors.Is(err, ErrProtocolV3SoD) || !errors.Is(err, ErrForkTaintViolation) {
		t.Fatalf("forked witness review transcript err = %v, want ErrProtocolV3SoD + ErrForkTaintViolation", err)
	}

	// Anchor verified ProtocolV3Transcript into ReplicatedAuthorityLog (Epoch 2).
	cpProto, err := AnchorProtocolV3Transcript(authLog, protoSpec, transcript, authSigners, baseTS.Add(10*time.Second))
	if err != nil {
		t.Fatalf("AnchorProtocolV3Transcript: %v", err)
	}
	if cpProto.Commit.Height != 2 {
		t.Fatalf("cpProto height = %d, want 2", cpProto.Commit.Height)
	}
	if err := VerifyAnchoredProtocolV3Transcript(authSet, protoSpec, transcript, cpProto); err != nil {
		t.Fatalf("VerifyAnchoredProtocolV3Transcript: %v", err)
	}

	// =========================================================================
	// 4. R1b (t,n)-Threshold Paillier DKG + Direct ThresholdAccord +
	//    TwoPhaseSealedAccord Threshold Tally Bridge + EpochCommit Anchoring
	// =========================================================================
	// (3, 4)-Threshold Paillier DKG over 1024-bit safe-prime modulus (zero single-host secret custody).
	dist, err := NewThresholdKeyDistribution(1024, 3, authPubs)
	if err != nil {
		t.Fatalf("NewThresholdKeyDistribution(1024, 3, 4): %v", err)
	}
	// Transfer shares to each authority and immediately wipe distributor map.
	s0, ok := dist.TakeShare(authPubs[0].ID())
	if !ok {
		t.Fatal("missing share 0")
	}
	defer s0.Wipe()
	s1, ok := dist.TakeShare(authPubs[1].ID())
	if !ok {
		t.Fatal("missing share 1")
	}
	defer s1.Wipe()
	s2, ok := dist.TakeShare(authPubs[2].ID())
	if !ok {
		t.Fatal("missing share 2")
	}
	defer s2.Wipe()
	s3, ok := dist.TakeShare(authPubs[3].ID())
	if !ok {
		t.Fatal("missing share 3")
	}
	defer s3.Wipe()
	dist.WipeShares()

	// 4a. Direct R1b ThresholdAccordSession + VerifyThresholdAccordTally offline check.
	directCfg := ThresholdAccordConfig{
		AccordID:   "accord-v3-direct-threshold",
		BallotMode: BallotSingleChoice,
		Options:    []string{"opt-cutover", "opt-hold"},
		Voters: []ThresholdVoter{
			{Actor: wit1Pub.ID(), Public: wit1Pub, Weight: 2},
			{Actor: wit2Pub.ID(), Public: wit2Pub, Weight: 1},
			{Actor: freshWit1Pub.ID(), Public: freshWit1Pub, Weight: 2},
		},
		PublicKey:   dist.PublicKey,
		Authorities: dist.Authorities,
	}
	directSess, err := NewThresholdAccordSession(directCfg)
	if err != nil {
		t.Fatalf("NewThresholdAccordSession: %v", err)
	}
	for _, vb := range []struct {
		id      Identity
		choices map[string]BallotPosition
	}{
		{wit1ID, map[string]BallotPosition{"opt-cutover": BallotApprove, "opt-hold": BallotDissent}},
		{wit2ID, map[string]BallotPosition{"opt-cutover": BallotDissent, "opt-hold": BallotApprove}},
		{freshWit1ID, map[string]BallotPosition{"opt-cutover": BallotApprove, "opt-hold": BallotAbstain}},
	} {
		b, err := EncryptThresholdBallot(directCfg, vb.id, vb.choices, Hash("direct-rationale"))
		if err != nil {
			t.Fatalf("EncryptThresholdBallot: %v", err)
		}
		if err := directSess.SubmitBallot(b); err != nil {
			t.Fatalf("SubmitBallot: %v", err)
		}
	}
	directSnap, err := directSess.CloseVoting()
	if err != nil {
		t.Fatalf("CloseVoting: %v", err)
	}
	// Subset {1, 2, 4} of 4 authorities compute Chaum-Pedersen verifiable partial decryptions.
	dp0, err := ComputeThresholdPartialDecryption(directCfg, directSnap, authIDs[0], s0)
	if err != nil {
		t.Fatalf("ComputeThresholdPartialDecryption(0): %v", err)
	}
	dp1, err := ComputeThresholdPartialDecryption(directCfg, directSnap, authIDs[1], s1)
	if err != nil {
		t.Fatalf("ComputeThresholdPartialDecryption(1): %v", err)
	}
	dp3, err := ComputeThresholdPartialDecryption(directCfg, directSnap, authIDs[3], s3)
	if err != nil {
		t.Fatalf("ComputeThresholdPartialDecryption(3): %v", err)
	}
	for _, dp := range []ThresholdPartialDecryption{dp0, dp1, dp3} {
		if err := directSess.SubmitThresholdPartialDecryption(dp); err != nil {
			t.Fatalf("SubmitThresholdPartialDecryption: %v", err)
		}
	}
	directTally, err := directSess.FinalizeThresholdTally()
	if err != nil {
		t.Fatalf("FinalizeThresholdTally: %v", err)
	}
	if err := VerifyThresholdAccordTally(*directTally); err != nil {
		t.Fatalf("VerifyThresholdAccordTally: %v", err)
	}

	// 4b. Bridged TwoPhaseSealedAccord (Phase 1 dynamic proposals -> FreezeOptionsCommitment ->
	//     Phase 2 binary NXOR01 CDS94 ballots -> (3,4)-Threshold Paillier tally -> EpochCommit QC).
	tpSpec := TwoPhaseSealedAccordSpec{
		AccordID:            "accord-v3-twophase-threshold",
		Nonce:               "release-gate-v3",
		Purpose:             "Ratify Nexum v3 release cutover via dynamic proposals + threshold sealed vote",
		Scope:               "release",
		Participants:        []Public{coordPub, wit1Pub, wit2Pub, freshWit1Pub, freshWit2Pub},
		AuthorizedProposers: []string{wit1Pub.ID(), wit2Pub.ID()},
		FreezeAuthority:     coordPub.ID(),
		TallyAuthority:      coordPub.ID(),
		PaillierPublicKey:   dist.PublicKey.NBytes(), // Public threshold modulus only (zero secret key!)
		Voters: []TwoPhaseVoter{
			{Actor: wit1Pub.ID(), Weight: 2, DomainRoles: []string{"security"}},
			{Actor: wit2Pub.ID(), Weight: 1, DomainRoles: []string{"ops"}},
			{Actor: freshWit1Pub.ID(), Weight: 3, DomainRoles: []string{"security"}},
		},
		MinProposals:      2,
		MaxOptions:        4,
		ProposalCloseAt:   200,
		BallotMode:        BallotSingleChoice,
		TieBreak:          TieBreakFewestDissents,
		MinApprovalCount:  2,
		MinApprovalWeight: 4,
		MandatoryRoles:    []RoleRequirement{{Role: "security", MinApprovals: 2, MinWeight: 4}},
	}
	tpAccord, err := NewTwoPhaseSealedAccord(tpSpec)
	if err != nil {
		t.Fatalf("NewTwoPhaseSealedAccord: %v", err)
	}

	// Phase 1: dynamic proposals.
	if _, err := tpAccord.ProposeOption(wit1ID, AccordOption{
		ID:       "opt-ship-v3",
		Title:    "Ship Nexum v3 Sovereign Release",
		Priority: 1,
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: "continue",
			ActionHash:  Hash("action:opt-ship-v3"),
		},
	}, 150); err != nil {
		t.Fatalf("ProposeOption(opt-ship-v3): %v", err)
	}
	if _, err := tpAccord.ProposeOption(wit2ID, AccordOption{
		ID:       "opt-defer-v3",
		Title:    "Defer Release Pending Extra Soak",
		Priority: 2,
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: "retry",
			ActionHash:  Hash("action:opt-defer-v3"),
		},
	}, 160); err != nil {
		t.Fatalf("ProposeOption(opt-defer-v3): %v", err)
	}
	freeze, err := tpAccord.FreezeProposals(coordID, 180)
	if err != nil {
		t.Fatalf("FreezeProposals: %v", err)
	}
	// Adversarial: post-freeze proposal MUST fail closed.
	if _, err := tpAccord.ProposeOption(wit1ID, AccordOption{
		ID:       "opt-late",
		Title:    "Sneak Late Option",
		Priority: 3,
		Binding: OptionBinding{
			Kind:        BindingDisposition,
			Disposition: "continue",
			ActionHash:  Hash("action:opt-late"),
		},
	}, 185); !errors.Is(err, ErrTwoPhasePhase) {
		t.Fatalf("post-freeze proposal err = %v, want ErrTwoPhasePhase", err)
	}

	// Phase 2: binary NXOR01 CDS94 sealed ballots bound to FreezeOptionsCommitment.
	for _, vote := range []struct {
		id      Identity
		choices map[string]BallotPosition
		castAt  int64
	}{
		{wit1ID, map[string]BallotPosition{"opt-ship-v3": BallotApprove, "opt-defer-v3": BallotDissent}, 190},
		{wit2ID, map[string]BallotPosition{"opt-ship-v3": BallotAbstain, "opt-defer-v3": BallotApprove}, 191},
		{freshWit1ID, map[string]BallotPosition{"opt-ship-v3": BallotApprove, "opt-defer-v3": BallotDissent}, 192},
	} {
		ballot, err := EncryptTwoPhaseSealedBallot(tpSpec, freeze, vote.id, vote.choices, Hash("tp-rationale"), vote.castAt)
		if err != nil {
			t.Fatalf("EncryptTwoPhaseSealedBallot: %v", err)
		}
		if err := tpAccord.CastSealedBallot(ballot); err != nil {
			t.Fatalf("CastSealedBallot: %v", err)
		}
	}

	// Prepare homomorphic snapshot and collect 3-of-4 Chaum-Pedersen verifiable partial decryptions.
	tpSnap, err := PrepareTwoPhaseThresholdSnapshot(tpAccord, dist.PublicKey)
	if err != nil {
		t.Fatalf("PrepareTwoPhaseThresholdSnapshot: %v", err)
	}
	tpP0, err := ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, tpSnap, authIDs[0], s0)
	if err != nil {
		t.Fatalf("ComputeTwoPhaseThresholdPartial(0): %v", err)
	}
	tpP2, err := ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, tpSnap, authIDs[2], s2)
	if err != nil {
		t.Fatalf("ComputeTwoPhaseThresholdPartial(2): %v", err)
	}
	tpP3, err := ComputeTwoPhaseThresholdPartial(dist.PublicKey, dist.Authorities, tpSnap, authIDs[3], s3)
	if err != nil {
		t.Fatalf("ComputeTwoPhaseThresholdPartial(3): %v", err)
	}

	// Adversarial threshold checks before finalization:
	// 1. Fewer than t=3 shares -> ErrThresholdQuorum!
	if _, err := FinalizeTwoPhaseThresholdTally(tpAccord, dist.PublicKey, dist.Authorities, []TwoPhaseThresholdPartialDecryption{tpP0, tpP2}, 210); !errors.Is(err, ErrThresholdQuorum) {
		t.Fatalf("<t partials err = %v, want ErrThresholdQuorum", err)
	}
	// 2. Duplicate authority share -> ErrThresholdDuplicateShare!
	if _, err := FinalizeTwoPhaseThresholdTally(tpAccord, dist.PublicKey, dist.Authorities, []TwoPhaseThresholdPartialDecryption{tpP0, tpP0, tpP2}, 210); !errors.Is(err, ErrThresholdDuplicateShare) {
		t.Fatalf("duplicate partial err = %v, want ErrThresholdDuplicateShare", err)
	}
	// 3. Corrupted Chaum-Pedersen ZK proof -> ErrThresholdPartialProof!
	badPartial := cloneTwoPhaseThresholdPartial(tpP3)
	badPartial.Options[0].ApproveCountShare.Proof.Z[0] ^= 0xff
	// Re-sign badPartial with authIDs[3] so signature passes and Chaum-Pedersen catches it!
	badSig, err := twoPhaseSign(authIDs[3], TwoPhaseThresholdPartialSignDomain, twoPhaseThresholdPartialSignPayload{
		AccordID:               badPartial.AccordID,
		FreezeCommitmentDigest: badPartial.FreezeCommitmentDigest,
		AggregateDigest:        badPartial.AggregateDigest,
		AuthorityIndex:         badPartial.AuthorityIndex,
		AuthorityActor:         badPartial.AuthorityActor,
		Options:                badPartial.Options,
	})
	if err != nil {
		t.Fatalf("re-sign badPartial: %v", err)
	}
	badPartial.Signature = badSig
	if _, err := FinalizeTwoPhaseThresholdTally(tpAccord, dist.PublicKey, dist.Authorities, []TwoPhaseThresholdPartialDecryption{tpP0, tpP2, badPartial}, 210); !errors.Is(err, ErrThresholdPartialProof) {
		t.Fatalf("corrupted Chaum-Pedersen partial err = %v, want ErrThresholdPartialProof", err)
	}

	// Finalize with valid 3-of-4 subset {1, 3, 4}!
	tpBundle, err := FinalizeTwoPhaseThresholdTally(tpAccord, dist.PublicKey, dist.Authorities, []TwoPhaseThresholdPartialDecryption{tpP0, tpP2, tpP3}, 210)
	if err != nil {
		t.Fatalf("FinalizeTwoPhaseThresholdTally: %v", err)
	}
	if tpAccord.Phase() != TwoPhaseTallied {
		t.Fatalf("tpAccord.Phase() = %s, want %s", tpAccord.Phase(), TwoPhaseTallied)
	}
	if tpBundle.ThresholdTally.WinningOptionID != "opt-ship-v3" || tpBundle.ThresholdTally.DeadlockReason != "" {
		t.Fatalf("unexpected threshold two-phase winner=%q deadlock=%q", tpBundle.ThresholdTally.WinningOptionID, tpBundle.ThresholdTally.DeadlockReason)
	}
	if err := VerifyTwoPhaseThresholdAccord(tpBundle); err != nil {
		t.Fatalf("VerifyTwoPhaseThresholdAccord: %v", err)
	}
	// Adversarial: post-freeze option title tampering in bundle MUST fail offline verifier!
	tamperedBundle := tpBundle
	tamperedFreeze := cloneFreezeCommitment(*tpBundle.Accord.Freeze)
	tamperedFreeze.Options[1].Title = "Tampered Post-Freeze Title"
	tamperedBundle.Accord.Freeze = &tamperedFreeze
	if err := VerifyTwoPhaseThresholdAccord(tamperedBundle); !errors.Is(err, ErrTwoPhaseFreezeMismatch) {
		t.Fatalf("tampered freeze option err = %v, want ErrTwoPhaseFreezeMismatch", err)
	}

	// Anchor decided threshold two-phase Accord into ReplicatedAuthorityLog (Epoch 3).
	cpAccord, err := AnchorTwoPhaseThresholdAccord(authLog, tpBundle, authSigners, baseTS.Add(15*time.Second))
	if err != nil {
		t.Fatalf("AnchorTwoPhaseThresholdAccord: %v", err)
	}
	if cpAccord.Commit.Height != 3 {
		t.Fatalf("cpAccord height = %d, want 3", cpAccord.Commit.Height)
	}
	if err := VerifyAnchoredTwoPhaseThresholdAccord(authSet, tpBundle, cpAccord); err != nil {
		t.Fatalf("VerifyAnchoredTwoPhaseThresholdAccord: %v", err)
	}

	// =========================================================================
	// 5. Full Offline ReplicatedAuthorityLog Verification Across Restart +
	//    Adversarial Equivocating Authority Slashing Proof
	// =========================================================================
	reopenedLog, err := OpenReplicatedAuthorityLog(authLogDir, authLogKey, clusterCfg)
	if err != nil {
		t.Fatalf("reopen OpenReplicatedAuthorityLog: %v", err)
	}
	if err := reopenedLog.Verify(); err != nil {
		t.Fatalf("reopenedLog.Verify: %v", err)
	}
	checkpoints := reopenedLog.Checkpoints()
	if len(checkpoints) != 3 {
		t.Fatalf("reopenedLog checkpoints len = %d, want 3", len(checkpoints))
	}
	commits := make([]EpochCommit, len(checkpoints))
	for i, cp := range checkpoints {
		commits[i] = cp.Commit
	}
	if err := VerifyEpochChain(authSet, commits); err != nil {
		t.Fatalf("VerifyEpochChain: %v", err)
	}
	if err := VerifyReplicatedCheckpoints(authSet, checkpoints); err != nil {
		t.Fatalf("VerifyReplicatedCheckpoints: %v", err)
	}
	// Confirm every anchored v3 object head is present in the reopened authority log.
	if head, ok := reopenedLog.ObjectHead(CheckpointGoal, AnchorObjectID(CheckpointGoal, "v3-build-00")); !ok || head != sealedRoot {
		t.Fatalf("anchored goal head mismatch: ok=%v head=%q want=%q", ok, head, sealedRoot)
	}
	if head, ok := reopenedLog.ObjectHead(CheckpointAccord, AnchorObjectID(CheckpointAccord, tpSpec.AccordID)); !ok || head != tpBundle.ThresholdTally.TallyDigest {
		t.Fatalf("anchored accord head mismatch: ok=%v head=%q", ok, head)
	}

	// Adversarial R1a check: equivocating authority signs two conflicting PhasePrepare votes
	// at the next (Height=4, View=0) -> EquivocationDetector produces offline-verifiable slashing proof!
	detector, err := NewEquivocationDetector(authSet)
	if err != nil {
		t.Fatalf("NewEquivocationDetector: %v", err)
	}
	evilLeader, err := authSet.LeaderForView(0)
	if err != nil {
		t.Fatalf("LeaderForView(0): %v", err)
	}
	evilPriv := authSigners[evilLeader.ID]
	headHash := reopenedLog.Cluster().HeadHash()

	propA, err := SignConsensusProposal(evilPriv, ConsensusProposal{
		ClusterID:      clusterCfg.ClusterID,
		QuorumMode:     QuorumBFT,
		Height:         4,
		View:           0,
		PrevCommitHash: headHash,
		StateRoot:      Hash("honest-state-root"),
		PayloadHash:    Hash("honest-payload"),
		TimestampUTC:   baseTS.Add(20 * time.Second),
		ProposerID:     evilLeader.ID,
	})
	if err != nil {
		t.Fatalf("SignConsensusProposal(A): %v", err)
	}
	propB, err := SignConsensusProposal(evilPriv, ConsensusProposal{
		ClusterID:      clusterCfg.ClusterID,
		QuorumMode:     QuorumBFT,
		Height:         4,
		View:           0,
		PrevCommitHash: headHash,
		StateRoot:      Hash("forked-evil-state-root"),
		PayloadHash:    Hash("forked-evil-payload"),
		TimestampUTC:   baseTS.Add(20 * time.Second),
		ProposerID:     evilLeader.ID,
	})
	if err != nil {
		t.Fatalf("SignConsensusProposal(B): %v", err)
	}
	if ev, err := detector.ObserveProposal(propA); err != nil || ev != nil {
		t.Fatalf("ObserveProposal(A): ev=%v err=%v", ev, err)
	}
	propEv, err := detector.ObserveProposal(propB)
	if err != nil || propEv == nil || propEv.Kind != EquivocationProposal {
		t.Fatalf("equivocating proposal: ev=%v err=%v, want EquivocationProposal evidence", propEv, err)
	}
	if err := VerifyEquivocation(authSet, *propEv); err != nil {
		t.Fatalf("VerifyEquivocation(proposal): %v", err)
	}
	// Also verify AuthorityCluster.SubmitProposal rejects the conflicting proposal with ErrEquivocation.
	if err := reopenedLog.Cluster().SubmitProposal(propA); err != nil {
		t.Fatalf("Cluster.SubmitProposal(A): %v", err)
	}
	if err := reopenedLog.Cluster().SubmitProposal(propB); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("Cluster.SubmitProposal(B) err = %v, want ErrEquivocation", err)
	}

	voteA, err := NewConsensusVoteFromProposal(evilLeader.ID, evilPriv, propA)
	if err != nil {
		t.Fatalf("NewConsensusVoteFromProposal(A): %v", err)
	}
	voteB, err := NewConsensusVoteFromProposal(evilLeader.ID, evilPriv, propB)
	if err != nil {
		t.Fatalf("NewConsensusVoteFromProposal(B): %v", err)
	}
	if ev, err := detector.ObserveVote(voteA); err != nil || ev != nil {
		t.Fatalf("ObserveVote(A): ev=%v err=%v", ev, err)
	}
	voteEv, err := detector.ObserveVote(voteB)
	if err != nil || voteEv == nil || voteEv.Kind != EquivocationVote {
		t.Fatalf("equivocating vote: ev=%v err=%v, want EquivocationVote evidence", voteEv, err)
	}
	if err := VerifyEquivocation(authSet, *voteEv); err != nil {
		t.Fatalf("VerifyEquivocation(vote): %v", err)
	}
}

// TestV3Integration_BridgeSafetyAndConcurrency verifies fail-closed bridge edge cases
// (nil guards, model-family spoofing rejection, and concurrent non-mutating
// CausalSoDValidator.ValidateSoD under -race).
func TestV3Integration_BridgeSafetyAndConcurrency(t *testing.T) {
	// 1. Nil graph & nil log fail closed.
	nilValidator := NewCausalSoDValidator(nil)
	if err := nilValidator.ValidateSoD(ProtocolSpecV3{}, SoDAction{StageID: "s1", ActorID: "a1", Role: "worker"}); !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("nil graph ValidateSoD err = %v, want ErrCausalSoDViolation", err)
	}
	if err := nilValidator.AdmitAction(ProtocolSpecV3{}, SoDAction{StageID: "s1", ActorID: "a1", Role: "worker"}); !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("nil graph AdmitAction err = %v, want ErrCausalSoDViolation", err)
	}
	if _, err := AnchorTwoPhaseThresholdAccord(nil, TwoPhaseThresholdAccordBundle{}, nil, time.Now()); !errors.Is(err, ErrNilAuthorityCluster) {
		t.Fatalf("nil log AnchorTwoPhaseThresholdAccord err = %v, want ErrNilAuthorityCluster", err)
	}

	// 2. Model-family spoofing rejection + concurrent ValidateSoD race safety.
	wID, wPub := v3IntegNewIdentity(t)
	rID, rPub := v3IntegNewIdentity(t)
	dID, dPub := v3IntegNewIdentity(t)
	_ = wID
	_ = rID
	_ = dID

	g, err := NewCausalSoDGraph([]ActorIdentity{
		{ID: wPub.ID(), PubKey: wPub.Signing, ModelFamily: "gemini", ConvID: "c-w", ForkRootConvID: "c-w"},
		{ID: rPub.ID(), PubKey: rPub.Signing, ModelFamily: "anthropic", ConvID: "c-r", ForkRootConvID: "c-r"},
		{ID: dPub.ID(), PubKey: dPub.Signing, ModelFamily: "openai", ConvID: "c-d", ForkRootConvID: "c-d"},
	}, []StageArtifactEvent{
		{StageID: "work", Generation: 1, WorkerID: wPub.ID()},
	}, nil)
	if err != nil {
		t.Fatalf("NewCausalSoDGraph: %v", err)
	}

	validator := NewCausalSoDValidator(g)
	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-bridge-race",
		Participants: []Public{wPub, rPub, dPub},
		Stages: []StageSpec{
			{
				ID:               "work",
				Kind:             StageKindWork,
				Entry:            true,
				Terminal:         true,
				AllowedWorkers:   []string{wPub.ID()},
				AllowedWitnesses: []string{rPub.ID()},
				AllowedDeciders:  []string{dPub.ID()},
			},
		},
		SoDValidator: validator,
	}

	// Spoofed ModelFamily on registered actor MUST fail closed.
	if err := validator.ValidateSoD(spec, SoDAction{
		ProtocolID:  spec.ProtocolID,
		StageID:     "work",
		ActorID:     rPub.ID(),
		Role:        "witness",
		ModelFamily: "gemini", // registered as anthropic
	}); !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("spoofed model_family err = %v, want ErrCausalSoDViolation", err)
	}

	// Concurrent ProtocolSpecV3.Validate() across 8 goroutines must be 100% race-free
	// and non-mutating against g.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := spec.Validate(); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent spec.Validate failed: %v", err)
	}
	// Verify g was NOT mutated by ValidateSoD (rPub was not added to g.stages["work"].Reviewers).
	bundle, err := g.ExportProofBundle()
	if err != nil {
		t.Fatalf("ExportProofBundle: %v", err)
	}
	if len(bundle.Stages[0].Reviewers) != 0 {
		t.Fatalf("non-destructive ValidateSoD mutated Reviewers: got %v, want empty", bundle.Stages[0].Reviewers)
	}
}

// TestV3Integration_ExternalAPIAntiDissentToSeizeAndOfflineReplay verifies that
// external callers using strictly exported APIs (RecordBlockingDissent,
// AdmitGradedReview, VerifyTranscriptAndProof) enforce Anti-Dissent-to-Seize
// both at runtime and purely offline from transcripts with zero private field access.
func TestV3Integration_ExternalAPIAntiDissentToSeizeAndOfflineReplay(t *testing.T) {
	wID, wPub := v3IntegNewIdentity(t)
	wForkID, wForkPub := v3IntegNewIdentity(t)
	_ = wForkID
	dissentWitID, dissentWitPub := v3IntegNewIdentity(t)
	freshWitID, freshWitPub := v3IntegNewIdentity(t)
	deciderID, deciderPub := v3IntegNewIdentity(t)

	actors := []ActorIdentity{
		{ID: wPub.ID(), PubKey: wPub.Signing, ModelFamily: "gemini", ConvID: "conv-w", ForkRootConvID: "conv-w"},
		{ID: wForkPub.ID(), PubKey: wForkPub.Signing, ModelFamily: "anthropic", ConvID: "conv-w-fork", ForkSourceConvID: "conv-w", ForkRootConvID: "conv-w"},
		{ID: dissentWitPub.ID(), PubKey: dissentWitPub.Signing, ModelFamily: "anthropic", ConvID: "conv-dw", ForkRootConvID: "conv-dw"},
		{ID: freshWitPub.ID(), PubKey: freshWitPub.Signing, ModelFamily: "meta", ConvID: "conv-fw", ForkRootConvID: "conv-fw"},
		{ID: deciderPub.ID(), PubKey: deciderPub.Signing, ModelFamily: "openai", ConvID: "conv-dec", ForkRootConvID: "conv-dec", IsCoordinator: true},
	}

	// 1. Exported RecordBlockingDissent fails closed on writer/fork-tainted actors without mutating state.
	gRuntime := NewEmptyCausalSoDGraph()
	for _, a := range actors {
		if err := gRuntime.RegisterActor(a); err != nil {
			t.Fatalf("RegisterActor: %v", err)
		}
	}
	if err := gRuntime.AddStage(StageArtifactEvent{StageID: "s_review", Generation: 1, WorkerID: wPub.ID()}); err != nil {
		t.Fatalf("AddStage(s_review): %v", err)
	}
	if err := gRuntime.AddStage(StageArtifactEvent{StageID: "s_remed", Generation: 2, ParentStageIDs: []string{"s_review"}}); err != nil {
		t.Fatalf("AddStage(s_remed): %v", err)
	}
	if err := gRuntime.RecordBlockingDissent("s_review", wPub.ID()); !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("writer RecordBlockingDissent err = %v, want ErrCausalSoDViolation", err)
	}
	if err := gRuntime.RecordBlockingDissent("s_review", wForkPub.ID()); !errors.Is(err, ErrForkTaintViolation) {
		t.Fatalf("forked RecordBlockingDissent err = %v, want ErrForkTaintViolation", err)
	}
	if err := gRuntime.RecordBlockingDissent("s_review", dissentWitPub.ID()); err != nil {
		t.Fatalf("clean witness RecordBlockingDissent: %v", err)
	}
	// Downstream unilateral seizure by dissentWit MUST now fail closed with ErrDissentSeizeViolation!
	if err := gRuntime.AdmitStageAction("s_remed", dissentWitPub.ID(), StageRoleWorker); !errors.Is(err, ErrDissentSeizeViolation) {
		t.Fatalf("unilateral seizure after RecordBlockingDissent err = %v, want ErrDissentSeizeViolation", err)
	}

	// 2. Pure offline VerifyTranscriptAndProof catches unilateral seizure from an un-mutated
	//    CausalSoDGraph (zero prior runtime RecordBlockingDissent calls) when a Critical review
	//    is blocking under BlockOnCritical=true.
	gFresh := NewEmptyCausalSoDGraph()
	for _, a := range actors {
		if err := gFresh.RegisterActor(a); err != nil {
			t.Fatalf("RegisterActor(fresh): %v", err)
		}
	}
	freshValidator := NewCausalSoDValidator(gFresh)
	spec := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   "proto-offline-seize-replay",
		Participants: []Public{wPub, dissentWitPub, freshWitPub, deciderPub},
		Stages: []StageSpec{
			{
				ID:               "s_review",
				Kind:             StageKindReview,
				Entry:            true,
				AllowedWorkers:   []string{wPub.ID()},
				AllowedWitnesses: []string{dissentWitPub.ID()},
				AllowedDeciders:  []string{deciderPub.ID()},
				Quorum:           &WitnessQuorum{RequiredM: 1, TotalN: 1},
			},
			{
				ID:               "s_remed",
				Kind:             StageKindWork,
				Terminal:         true,
				AllowedWorkers:   []string{dissentWitPub.ID()},
				AllowedWitnesses: []string{freshWitPub.ID()},
				AllowedDeciders:  []string{deciderPub.ID()},
				Quorum:           &WitnessQuorum{RequiredM: 1, TotalN: 1},
			},
		},
		Transitions: []TransitionRule{
			{From: "s_review", To: "s_remed", Condition: TransitionOnRejected},
		},
		ReviewPolicy: GradedReviewPolicy{BlockOnCritical: true, MinAverageScore: 0.8},
		SoDValidator: freshValidator,
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatalf("spec.Digest: %v", err)
	}
	rep1, err := SignStageReport(wID, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "s_review",
		ModelFamily: "gemini",
		Digest:      Hash("s-review-work"),
		SubmittedAt: 10,
	})
	if err != nil {
		t.Fatalf("SignStageReport(s_review): %v", err)
	}
	// SeverityCritical is blocking because spec.ReviewPolicy.BlockOnCritical == true!
	critDissent := v3IntegSignedGradedReview(t, spec, dissentWitID, "s_review", rep1.Digest, "anthropic", SeverityCritical, false, 0.2, "critical bug blocks stage")
	trRej, err := SignStageTransition(deciderID, StageTransitionRecord{
		ProtocolID: spec.ProtocolID,
		SpecDigest: specDigest,
		FromStage:  "s_review",
		ToStage:    "s_remed",
		Condition:  TransitionOnRejected,
		Timestamp:  15,
	})
	if err != nil {
		t.Fatalf("SignStageTransition: %v", err)
	}
	// dissentWit unilaterally writes s_remed WITHOUT any RemediationAuthorization!
	repSeize, err := SignStageReport(dissentWitID, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "s_remed",
		ModelFamily: "anthropic",
		Digest:      Hash("seized-remediation"),
		SubmittedAt: 20,
	})
	if err != nil {
		t.Fatalf("SignStageReport(s_remed): %v", err)
	}
	freshApprove := v3IntegSignedGradedReview(t, spec, freshWitID, "s_remed", repSeize.Digest, "meta", SeverityAdvisory, true, 0.95, "ok")

	seizeTranscript := ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []StageExecution{
			{StageID: "s_review", Report: &rep1, Reviews: []GradedReview{critDissent}, Status: QuorumRejected},
			{StageID: "s_remed", Report: &repSeize, Reviews: []GradedReview{freshApprove}, Status: QuorumAccepted},
		},
		Transitions: []StageTransitionRecord{trRej},
	}
	if err := freshValidator.VerifyTranscriptAndProof(spec, seizeTranscript); !errors.Is(err, ErrProtocolV3SoD) || !errors.Is(err, ErrDissentSeizeViolation) {
		t.Fatalf("offline replay unilateral seizure err = %v, want ErrProtocolV3SoD + ErrDissentSeizeViolation", err)
	}
}
