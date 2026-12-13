package nex

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

func newCausalTestKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return pub, priv
}

func makeCausalActor(t *testing.T, id, family, convID, forkSource, forkRoot string) ActorIdentity {
	t.Helper()
	pub, _ := newCausalTestKeypair(t)
	return ActorIdentity{
		ID:               id,
		PubKey:           pub,
		ModelFamily:      family,
		ConvID:           convID,
		ForkSourceConvID: forkSource,
		ForkRootConvID:   forkRoot,
	}
}

func signCoordRemediationAuth(t *testing.T, priv ed25519.PrivateKey, authorizerID, targetStage, fromStage, workerID string) *RemediationAuthorization {
	t.Helper()
	auth := &RemediationAuthorization{
		TargetStageID:      targetStage,
		FromStageID:        fromStage,
		AuthorizedWorkerID: workerID,
		Kind:               "coordinator",
		AuthorizerID:       authorizerID,
	}
	if err := SignRemediationAuthorization(priv, auth); err != nil {
		t.Fatalf("SignRemediationAuthorization: %v", err)
	}
	return auth
}

func TestCausalSoDDirectSelfReviewAndDecisionRejected(t *testing.T) {
	w1 := makeCausalActor(t, "w1", "hydrogen", "conv-w1", "", "")
	r1 := makeCausalActor(t, "r1", "opus", "conv-r1", "", "")
	d1 := makeCausalActor(t, "d1", "sonnet", "conv-d1", "", "")
	actors := []ActorIdentity{w1, r1, d1}

	t.Run("static_and_offline_self_review", func(t *testing.T) {
		stages := []StageArtifactEvent{{
			StageID:    "stage-1",
			Generation: 1,
			WorkerID:   "w1",
			Reviewers:  []string{"w1", "r1"},
			Deciders:   []string{"d1"},
		}}
		if err := ValidateStaticPlan(actors, stages); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("ValidateStaticPlan expected ErrCausalSoDViolation, got %v", err)
		}
		bundle := CausalSoDProofBundle{Actors: actors, Stages: stages}
		if err := VerifyCausalSoDProof(bundle); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("VerifyCausalSoDProof expected ErrCausalSoDViolation, got %v", err)
		}
	})

	t.Run("static_and_offline_self_decision", func(t *testing.T) {
		stages := []StageArtifactEvent{{
			StageID:    "stage-1",
			Generation: 1,
			WorkerID:   "w1",
			Reviewers:  []string{"r1"},
			Deciders:   []string{"w1"},
		}}
		if err := ValidateStaticPlan(actors, stages); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("ValidateStaticPlan expected ErrCausalSoDViolation, got %v", err)
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actors, Stages: stages}); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("VerifyCausalSoDProof expected ErrCausalSoDViolation, got %v", err)
		}
	})

	t.Run("dynamic_admit_stage_action_bidirectional", func(t *testing.T) {
		g, err := NewCausalSoDGraph(actors, []StageArtifactEvent{{StageID: "stage-1", Generation: 1}}, nil)
		if err != nil {
			t.Fatalf("NewCausalSoDGraph: %v", err)
		}
		if err := g.AdmitStageAction("stage-1", "w1", StageRoleWorker); err != nil {
			t.Fatalf("admit worker w1: %v", err)
		}
		if err := g.AdmitStageAction("stage-1", "w1", StageRoleReviewer); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("worker attempting review expected ErrCausalSoDViolation, got %v", err)
		}
		if err := g.AdmitStageAction("stage-1", "w1", StageRoleDecider); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("worker attempting decide expected ErrCausalSoDViolation, got %v", err)
		}
		if err := g.AdmitStageAction("stage-1", "r1", StageRoleReviewer); err != nil {
			t.Fatalf("admit clean reviewer r1: %v", err)
		}
		if err := g.AdmitStageAction("stage-1", "r1", StageRoleWorker); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("reviewer attempting worker hijack expected ErrCausalSoDViolation, got %v", err)
		}
		if err := g.AdmitStageAction("stage-1", "d1", StageRoleDecider); err != nil {
			t.Fatalf("admit clean decider d1: %v", err)
		}
		if err := g.Validate(); err != nil {
			t.Fatalf("Validate clean stage: %v", err)
		}
	})
}

func TestCausalSoDFourHopSubLeaseDelegatorLaunderingRejected(t *testing.T) {
	d0 := makeCausalActor(t, "d0-root-delegator", "hydrogen", "conv-d0", "", "")
	d1 := makeCausalActor(t, "d1-hop1", "hydrogen", "conv-d1", "", "")
	d2 := makeCausalActor(t, "d2-hop2", "hydrogen", "conv-d2", "", "")
	d3 := makeCausalActor(t, "d3-hop3", "hydrogen", "conv-d3", "", "")
	d4 := makeCausalActor(t, "d4-leaf-worker", "hydrogen", "conv-d4", "", "")
	rClean := makeCausalActor(t, "r-clean", "opus", "conv-rclean", "", "")
	decClean := makeCausalActor(t, "dec-clean", "sonnet", "conv-decclean", "", "")
	actors := []ActorIdentity{d0, d1, d2, d3, d4, rClean, decClean}

	edges := []SubLeaseEdge{
		{ChildActorID: "d4-leaf-worker", DelegatorActorID: "d3-hop3", StageID: "stage-sub"},
		{ChildActorID: "d3-hop3", DelegatorActorID: "d2-hop2", StageID: "stage-sub"},
		{ChildActorID: "d2-hop2", DelegatorActorID: "d1-hop1", StageID: "stage-sub"},
		{ChildActorID: "d1-hop1", DelegatorActorID: "d0-root-delegator", StageID: "stage-sub"},
	}

	t.Run("sublease_edge_graph_4_hop_closure", func(t *testing.T) {
		cleanStage := StageArtifactEvent{
			StageID:    "stage-sub",
			Generation: 1,
			WorkerID:   "d4-leaf-worker",
			Reviewers:  []string{"r-clean"},
			Deciders:   []string{"dec-clean"},
		}
		g, err := NewCausalSoDGraph(actors, []StageArtifactEvent{cleanStage}, edges)
		if err != nil {
			t.Fatalf("clean 4-hop graph should validate: %v", err)
		}
		writers, err := g.CausalWriters("stage-sub")
		if err != nil {
			t.Fatalf("CausalWriters: %v", err)
		}
		want := []string{"d0-root-delegator", "d1-hop1", "d2-hop2", "d3-hop3", "d4-leaf-worker"}
		if !slices.Equal(writers, want) {
			t.Fatalf("CausalWriters mismatch: got %v, want %v", writers, want)
		}

		// Every ancestor delegator at hop 1..4 must be rejected as reviewer or decider.
		for _, hopActor := range []string{"d0-root-delegator", "d1-hop1", "d2-hop2", "d3-hop3"} {
			if err := g.AdmitStageAction("stage-sub", hopActor, StageRoleReviewer); !errors.Is(err, ErrCausalSoDViolation) {
				t.Fatalf("hop actor %s as reviewer expected ErrCausalSoDViolation, got %v", hopActor, err)
			}
			if err := g.AdmitStageAction("stage-sub", hopActor, StageRoleDecider); !errors.Is(err, ErrCausalSoDViolation) {
				t.Fatalf("hop actor %s as decider expected ErrCausalSoDViolation, got %v", hopActor, err)
			}

			badStage := cleanStage
			badStage.Reviewers = []string{hopActor}
			if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{badStage}, edges, CausalSoDPolicy{}); !errors.Is(err, ErrCausalSoDViolation) {
				t.Fatalf("static check hop actor %s expected ErrCausalSoDViolation, got %v", hopActor, err)
			}
			if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actors, Stages: []StageArtifactEvent{badStage}, Edges: edges}); !errors.Is(err, ErrCausalSoDViolation) {
				t.Fatalf("offline proof hop actor %s expected ErrCausalSoDViolation, got %v", hopActor, err)
			}
		}
	})

	t.Run("cross_stage_parent_sublease_chain_and_delegator_chain", func(t *testing.T) {
		stages := []StageArtifactEvent{
			{StageID: "s1", Generation: 1, WorkerID: "d1-hop1", DelegatorChain: []string{"d0-root-delegator"}, Reviewers: []string{"r-clean"}, Deciders: []string{"dec-clean"}},
			{StageID: "s2", Generation: 1, WorkerID: "d2-hop2", ParentStageIDs: []string{"s1"}, Reviewers: []string{"r-clean"}, Deciders: []string{"dec-clean"}},
			{StageID: "s3", Generation: 1, WorkerID: "d3-hop3", ParentStageIDs: []string{"s2"}, Reviewers: []string{"r-clean"}, Deciders: []string{"dec-clean"}},
			{StageID: "s4", Generation: 1, WorkerID: "d4-leaf-worker", ParentStageIDs: []string{"s3"}, Reviewers: []string{"d0-root-delegator"}, Deciders: []string{"dec-clean"}},
		}
		crossEdges := []SubLeaseEdge{
			{ChildActorID: "d2-hop2", DelegatorActorID: "d1-hop1", StageID: "s2"},
			{ChildActorID: "d3-hop3", DelegatorActorID: "d2-hop2", StageID: "s3"},
			{ChildActorID: "d4-leaf-worker", DelegatorActorID: "d3-hop3", StageID: "s4"},
		}
		if err := ValidateStaticPlanWithEdges(actors, stages, crossEdges, CausalSoDPolicy{}); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("cross-stage 4-hop delegator laundering expected ErrCausalSoDViolation, got %v", err)
		}
	})

	t.Run("taint_propagating_parent_and_artifact_lineage_and_validation_guards", func(t *testing.T) {
		wP := makeCausalActor(t, "w-parent", "hydrogen", "conv-wp", "", "")
		wC := makeCausalActor(t, "w-child", "opus", "conv-wc", "", "")
		rC := makeCausalActor(t, "r-clean", "sonnet", "conv-rc", "", "")
		dC := makeCausalActor(t, "d-clean", "gemini", "conv-dc", "", "")
		localActors := []ActorIdentity{wP, wC, rC, dC}

		// TaintPropagating on parent or child pulls w-parent into CausalWriters(child).
		pStage := StageArtifactEvent{
			StageID: "p1", Generation: 1, WorkerID: "w-parent",
			Reviewers: []string{"r-clean"}, Deciders: []string{"d-clean"}, TaintPropagating: true,
		}
		cBad := StageArtifactEvent{
			StageID: "c1", Generation: 2, WorkerID: "w-child",
			ParentStageIDs: []string{"p1"}, Reviewers: []string{"w-parent"}, Deciders: []string{"d-clean"},
		}
		if err := ValidateStaticPlan(localActors, []StageArtifactEvent{pStage, cBad}); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("taint-propagating parent writer as child reviewer expected ErrCausalSoDViolation, got %v", err)
		}

		// Matching ArtifactLineageID also propagates parent CausalWriters.
		pLin := StageArtifactEvent{
			StageID: "p-lin", Generation: 1, WorkerID: "w-parent",
			Reviewers: []string{"r-clean"}, Deciders: []string{"d-clean"}, ArtifactLineageID: "artifact-42",
		}
		cLinBad := StageArtifactEvent{
			StageID: "c-lin", Generation: 2, WorkerID: "w-child",
			ParentStageIDs: []string{"p-lin"}, Reviewers: []string{"w-parent"}, Deciders: []string{"d-clean"},
			ArtifactLineageID: "artifact-42",
		}
		if err := ValidateStaticPlan(localActors, []StageArtifactEvent{pLin, cLinBad}); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("shared ArtifactLineageID writer as child reviewer expected ErrCausalSoDViolation, got %v", err)
		}

		// Cycle in ParentStageIDs must fail closed.
		cycA := StageArtifactEvent{StageID: "cyc-a", Generation: 1, WorkerID: "w-parent", ParentStageIDs: []string{"cyc-b"}, Reviewers: []string{"r-clean"}}
		cycB := StageArtifactEvent{StageID: "cyc-b", Generation: 1, WorkerID: "w-child", ParentStageIDs: []string{"cyc-a"}, Reviewers: []string{"r-clean"}}
		if err := ValidateStaticPlan(localActors, []StageArtifactEvent{cycA, cycB}); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("ParentStageIDs cycle expected ErrCausalSoDViolation, got %v", err)
		}

		// Duplicate Ed25519 public key Sybil actor must fail closed.
		sybil := ActorIdentity{ID: "sybil-alias", PubKey: wP.PubKey}
		if err := ValidateStaticPlan(append(slices.Clone(localActors), sybil), []StageArtifactEvent{{StageID: "s-ok", Generation: 1, WorkerID: "w-parent", Reviewers: []string{"r-clean"}}}); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("duplicate pubkey Sybil expected ErrCausalSoDViolation, got %v", err)
		}
	})

	t.Run("cycle_safe_sublease_edges", func(t *testing.T) {
		cyclicEdges := []SubLeaseEdge{
			{ChildActorID: "d4-leaf-worker", DelegatorActorID: "d3-hop3", StageID: "stage-cyc"},
			{ChildActorID: "d3-hop3", DelegatorActorID: "d2-hop2", StageID: "stage-cyc"},
			{ChildActorID: "d2-hop2", DelegatorActorID: "d4-leaf-worker", StageID: "stage-cyc"},
		}
		stage := StageArtifactEvent{
			StageID:    "stage-cyc",
			Generation: 1,
			WorkerID:   "d4-leaf-worker",
			Reviewers:  []string{"r-clean"},
			Deciders:   []string{"dec-clean"},
		}
		g, err := NewCausalSoDGraph(actors, []StageArtifactEvent{stage}, cyclicEdges)
		if err != nil {
			t.Fatalf("cycle-safe SubLease graph failed: %v", err)
		}
		writers, err := g.CausalWriters("stage-cyc")
		if err != nil {
			t.Fatalf("CausalWriters: %v", err)
		}
		want := []string{"d2-hop2", "d3-hop3", "d4-leaf-worker"}
		if !slices.Equal(writers, want) {
			t.Fatalf("cyclic CausalWriters got %v, want %v", writers, want)
		}
		if err := g.AdmitStageAction("stage-cyc", "d2-hop2", StageRoleReviewer); !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("cyclic delegator reviewer expected ErrCausalSoDViolation, got %v", err)
		}
	})
}

func TestCausalSoDForkRootAndMultiHopForkSourceTaintLaunderingRejected(t *testing.T) {
	// Root conversation -> w1 & sibling rSib share ForkRootConvID ("root-kv")
	// Multi-hop chain: mRoot (conv-m0) -> m1 (conv-m1<-conv-m0) -> m2 (conv-m2<-conv-m1) -> m3 (conv-m3<-conv-m2)
	// Sibling branch from m1: mSib (conv-msib<-conv-m1)
	// Delegator d0 forked cousin d0Cousin (conv-d0c, fork_root=root-d0)
	w1 := makeCausalActor(t, "w1", "hydrogen", "conv-w1", "root-kv", "root-kv")
	rSib := makeCausalActor(t, "r-sibling", "opus", "conv-rsib", "root-kv", "root-kv")
	rRootOwner := makeCausalActor(t, "r-root-owner", "opus", "root-kv", "", "")

	mRoot := makeCausalActor(t, "m-root", "hydrogen", "conv-m0", "", "")
	m1 := makeCausalActor(t, "m1", "opus", "conv-m1", "conv-m0", "")
	m2 := makeCausalActor(t, "m2", "opus", "conv-m2", "conv-m1", "")
	m3 := makeCausalActor(t, "m3-descendant", "sonnet", "conv-m3", "conv-m2", "")
	mSib := makeCausalActor(t, "m-cousin", "sonnet", "conv-msib", "conv-m1", "")

	d0 := makeCausalActor(t, "d0-del", "hydrogen", "conv-d0", "", "root-d0")
	d0Cousin := makeCausalActor(t, "d0-cousin", "opus", "conv-d0c", "conv-d0", "root-d0")

	clean := makeCausalActor(t, "clean-witness", "opus", "conv-clean", "", "")
	decider := makeCausalActor(t, "clean-decider", "sonnet", "conv-dec", "", "")

	actors := []ActorIdentity{w1, rSib, rRootOwner, mRoot, m1, m2, m3, mSib, d0, d0Cousin, clean, decider}

	t.Run("fork_root_conv_id_sibling_and_root_taint", func(t *testing.T) {
		for _, taintedReviewer := range []string{"r-sibling", "r-root-owner"} {
			stages := []StageArtifactEvent{{
				StageID:    "s-fork-root",
				Generation: 1,
				WorkerID:   "w1",
				Reviewers:  []string{taintedReviewer},
				Deciders:   []string{"clean-decider"},
			}}
			err := ValidateStaticPlan(actors, stages)
			if !errors.Is(err, ErrForkTaintViolation) || !errors.Is(err, ErrCausalSoDViolation) {
				t.Fatalf("tainted reviewer %s expected ErrForkTaintViolation+ErrCausalSoDViolation, got %v", taintedReviewer, err)
			}
			if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actors, Stages: stages}); !errors.Is(err, ErrForkTaintViolation) {
				t.Fatalf("offline proof tainted reviewer %s expected ErrForkTaintViolation, got %v", taintedReviewer, err)
			}
		}

		// Dynamic admission check
		g, err := NewCausalSoDGraph(actors, []StageArtifactEvent{{
			StageID: "s-fork-root", Generation: 1, WorkerID: "w1", Reviewers: []string{"clean-witness"}, Deciders: []string{"clean-decider"},
		}}, nil)
		if err != nil {
			t.Fatalf("clean graph: %v", err)
		}
		if !g.AreForkTainted("w1", "r-sibling") || !g.AreForkTainted("w1", "r-root-owner") || g.AreForkTainted("w1", "clean-witness") {
			t.Fatalf("unexpected AreForkTainted results")
		}
		if err := g.AdmitStageAction("s-fork-root", "r-sibling", StageRoleReviewer); !errors.Is(err, ErrForkTaintViolation) {
			t.Fatalf("AdmitStageAction r-sibling expected ErrForkTaintViolation, got %v", err)
		}
		if err := g.AdmitStageAction("s-fork-root", "r-sibling", StageRoleDecider); !errors.Is(err, ErrForkTaintViolation) {
			t.Fatalf("AdmitStageAction r-sibling decider expected ErrForkTaintViolation, got %v", err)
		}
	})

	t.Run("multi_hop_fork_source_conv_id_descendant_and_cousin", func(t *testing.T) {
		for _, tainted := range []string{"m1", "m2", "m3-descendant", "m-cousin"} {
			stages := []StageArtifactEvent{{
				StageID:    "s-multihop-fork",
				Generation: 1,
				WorkerID:   "m-root",
				Reviewers:  []string{tainted},
				Deciders:   []string{"clean-decider"},
			}}
			err := ValidateStaticPlan(actors, stages)
			if !errors.Is(err, ErrForkTaintViolation) || !errors.Is(err, ErrCausalSoDViolation) {
				t.Fatalf("multi-hop fork descendant %s expected ErrForkTaintViolation, got %v", tainted, err)
			}
		}
	})

	t.Run("forked_cousin_of_sublease_delegator_rejected", func(t *testing.T) {
		stages := []StageArtifactEvent{{
			StageID:        "s-del-fork",
			Generation:     1,
			WorkerID:       "m-root",
			DelegatorChain: []string{"d0-del"},
			Reviewers:      []string{"d0-cousin"},
			Deciders:       []string{"clean-decider"},
		}}
		err := ValidateStaticPlan(actors, stages)
		if !errors.Is(err, ErrForkTaintViolation) || !errors.Is(err, ErrCausalSoDViolation) {
			t.Fatalf("forked cousin of SubLease delegator expected ErrForkTaintViolation, got %v", err)
		}
	})
}

func TestCausalSoDAntiDissentToSeizeAndRemediationInvariants(t *testing.T) {
	coordPub, coordPriv := newCausalTestKeypair(t)
	_, roguePriv := newCausalTestKeypair(t)

	w1 := makeCausalActor(t, "w1", "hydrogen", "conv-w1", "", "")
	witnessDissent := makeCausalActor(t, "w-dissent", "opus", "conv-wdissent", "", "root-wd")
	witnessCousin := makeCausalActor(t, "w-dissent-cousin", "opus", "conv-wdc", "conv-wdissent", "root-wd")
	rOther := makeCausalActor(t, "r-orig-other", "sonnet", "conv-rother", "", "root-rother")
	rOtherCousin := makeCausalActor(t, "r-orig-cousin", "sonnet", "conv-rotherc", "conv-rother", "root-rother")
	dec := makeCausalActor(t, "decider", "gemini", "conv-dec", "", "")
	subChild := makeCausalActor(t, "sub-child", "hydrogen", "conv-sub", "", "")
	freshWitness := makeCausalActor(t, "v-fresh-cross", "gemini", "conv-vfresh", "", "")
	freshSameFamily := makeCausalActor(t, "v-fresh-samefam", "opus", "conv-vsamefam", "", "")
	unrelatedForked := makeCausalActor(t, "v-unrelated-forked", "gemini", "conv-uf", "conv-ext-parent", "root-ext")

	actors := []ActorIdentity{
		w1, witnessDissent, witnessCousin, rOther, rOtherCousin,
		dec, subChild, freshWitness, freshSameFamily, unrelatedForked,
	}

	e1 := StageArtifactEvent{
		StageID:            "e1",
		Generation:         1,
		WorkerID:           "w1",
		Reviewers:          []string{"w-dissent", "r-orig-other"},
		Deciders:           []string{"decider"},
		BlockingDissenters: []string{"w-dissent"},
	}

	basePolicy := CausalSoDPolicy{
		TrustedAuthorizers: map[string]ed25519.PublicKey{"@coordinator": coordPub},
	}

	t.Run("unilateral_dissent_to_seize_rejected", func(t *testing.T) {
		// Direct parented unilateral claim
		e2Unilateral := StageArtifactEvent{
			StageID:        "e2",
			Generation:     2,
			WorkerID:       "w-dissent",
			ParentStageIDs: []string{"e1"},
			Reviewers:      []string{"v-fresh-cross"},
			Deciders:       []string{"decider"},
		}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, e2Unilateral}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("unilateral dissent-to-seize expected ErrDissentSeizeViolation, got %v", err)
		}

		// Unparented cross-generation unilateral claim
		e2Unparented := e2Unilateral
		e2Unparented.ParentStageIDs = nil
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, e2Unparented}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("unparented unilateral dissent-to-seize expected ErrDissentSeizeViolation, got %v", err)
		}

		// 2-hop dummy intermediate stage laundering (e1 -> ePass -> e2)
		ePass := StageArtifactEvent{
			StageID:        "e-pass",
			Generation:     1,
			WorkerID:       "sub-child",
			ParentStageIDs: []string{"e1"},
			Reviewers:      []string{"v-fresh-cross"},
			Deciders:       []string{"decider"},
		}
		e2Launder := StageArtifactEvent{
			StageID:        "e2-launder",
			Generation:     2,
			WorkerID:       "w-dissent",
			ParentStageIDs: []string{"e-pass"},
			Reviewers:      []string{"v-fresh-cross"},
			Deciders:       []string{"decider"},
		}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, ePass, e2Launder}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("2-hop dummy stage dissent-to-seize expected ErrDissentSeizeViolation, got %v", err)
		}

		// Forked cousin of dissenter attempting unilateral seizure
		e2CousinSeize := StageArtifactEvent{
			StageID:        "e2-cousin",
			Generation:     2,
			WorkerID:       "w-dissent-cousin",
			ParentStageIDs: []string{"e1"},
			Reviewers:      []string{"v-fresh-cross"},
			Deciders:       []string{"decider"},
		}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, e2CousinSeize}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("cousin unilateral seizure expected ErrDissentSeizeViolation, got %v", err)
		}

		// SubLease delegation seizure by dissenter without authorization
		e2SubSeize := StageArtifactEvent{
			StageID:        "e2-sub",
			Generation:     2,
			WorkerID:       "sub-child",
			ParentStageIDs: []string{"e1"},
			Reviewers:      []string{"v-fresh-cross"},
			Deciders:       []string{"decider"},
		}
		edges := []SubLeaseEdge{{ChildActorID: "sub-child", DelegatorActorID: "w-dissent", StageID: "e2-sub"}}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, e2SubSeize}, edges, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("sublease unilateral seizure expected ErrDissentSeizeViolation, got %v", err)
		}

		// Dynamic AdmitStageAction rejection
		g, err := NewCausalSoDGraph(actors, []StageArtifactEvent{e1, {StageID: "e2-dyn", Generation: 2, ParentStageIDs: []string{"e1"}}}, nil, basePolicy)
		if err != nil {
			t.Fatalf("NewCausalSoDGraph: %v", err)
		}
		if err := g.AdmitStageAction("e2-dyn", "w-dissent", StageRoleWorker); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("AdmitStageAction unilateral worker expected ErrDissentSeizeViolation, got %v", err)
		}
	})

	t.Run("forged_wrong_stage_untrusted_and_self_signed_auth_rejected", func(t *testing.T) {
		validAuth := signCoordRemediationAuth(t, coordPriv, "@coordinator", "e2", "e1", "w-dissent")

		// 1. Tampered signature bytes
		badSig := cloneRemediationAuth(validAuth)
		badSig.Signature[0] ^= 0xff
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, {
			StageID: "e2", Generation: 2, WorkerID: "w-dissent", ParentStageIDs: []string{"e1"},
			Reviewers: []string{"v-fresh-cross"}, Deciders: []string{"decider"}, RemediationAuth: badSig,
		}}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("tampered signature expected ErrDissentSeizeViolation, got %v", err)
		}

		// 2. Wrong domain signing
		wrongDomainAuth := &RemediationAuthorization{
			TargetStageID: "e2", FromStageID: "e1", AuthorizedWorkerID: "w-dissent",
			Kind: "coordinator", AuthorizerID: "@coordinator", AuthorizerPub: coordPub,
		}
		wrongMsg := append([]byte("wrong/domain/v3\x00"), []byte(`{"target_stage_id":"e2"}`)...)
		wrongDomainAuth.Signature = ed25519.Sign(coordPriv, wrongMsg)
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, {
			StageID: "e2", Generation: 2, WorkerID: "w-dissent", ParentStageIDs: []string{"e1"},
			Reviewers: []string{"v-fresh-cross"}, Deciders: []string{"decider"}, RemediationAuth: wrongDomainAuth,
		}}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("wrong domain expected ErrDissentSeizeViolation, got %v", err)
		}

		// 3. Cross-stage replay (auth for e2 used on e3)
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, {
			StageID: "e3", Generation: 2, WorkerID: "w-dissent", ParentStageIDs: []string{"e1"},
			Reviewers: []string{"v-fresh-cross"}, Deciders: []string{"decider"}, RemediationAuth: validAuth,
		}}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("wrong-stage replay expected ErrDissentSeizeViolation, got %v", err)
		}

		// 4. Untrusted rogue coordinator key
		rogueAuth := signCoordRemediationAuth(t, roguePriv, "@coordinator", "e2", "e1", "w-dissent")
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, {
			StageID: "e2", Generation: 2, WorkerID: "w-dissent", ParentStageIDs: []string{"e1"},
			Reviewers: []string{"v-fresh-cross"}, Deciders: []string{"decider"}, RemediationAuth: rogueAuth,
		}}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("rogue coordinator key expected ErrDissentSeizeViolation, got %v", err)
		}

		// 5. Same generation (not cross-generation)
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, {
			StageID: "e2", Generation: 1, WorkerID: "w-dissent", ParentStageIDs: []string{"e1"},
			Reviewers: []string{"v-fresh-cross"}, Deciders: []string{"decider"}, RemediationAuth: validAuth,
		}}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("same-generation remediation expected ErrDissentSeizeViolation, got %v", err)
		}

		// 6. Dissenter self-signing RemediationAuthorization
		_, dissentPriv := newCausalTestKeypair(t)
		selfAuth := signCoordRemediationAuth(t, dissentPriv, "w-dissent", "e2", "e1", "w-dissent")
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, {
			StageID: "e2", Generation: 2, WorkerID: "w-dissent", ParentStageIDs: []string{"e1"},
			Reviewers: []string{"v-fresh-cross"}, Deciders: []string{"decider"}, RemediationAuth: selfAuth,
		}}, nil, CausalSoDPolicy{}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("self-authorization expected ErrDissentSeizeViolation, got %v", err)
		}

		// 7. Kind=accord missing AccordCommitHash
		missingHashAuth := &RemediationAuthorization{
			TargetStageID: "e2", FromStageID: "e1", AuthorizedWorkerID: "w-dissent",
			Kind: "accord", AuthorizerID: "@coordinator", AuthorizerPub: coordPub,
			Signature: make([]byte, ed25519.SignatureSize),
		}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, {
			StageID: "e2", Generation: 2, WorkerID: "w-dissent", ParentStageIDs: []string{"e1"},
			Reviewers: []string{"v-fresh-cross"}, Deciders: []string{"decider"}, RemediationAuth: missingHashAuth,
		}}, nil, basePolicy); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("accord auth missing AccordCommitHash expected ErrDissentSeizeViolation, got %v", err)
		}
	})

	t.Run("authorized_transition_fresh_witness_succeeds_and_stale_or_forked_rejected", func(t *testing.T) {
		validAuth := signCoordRemediationAuth(t, coordPriv, "@coordinator", "e2", "e1", "w-dissent")

		// Happy path: fresh unforked cross-family witness succeeds!
		crossPolicy := CausalSoDPolicy{
			TrustedAuthorizers:            map[string]ed25519.PublicKey{"@coordinator": coordPub},
			RequireCrossFamilyRemediation: true,
		}
		g, err := NewCausalSoDGraph(actors, []StageArtifactEvent{e1}, nil, crossPolicy)
		if err != nil {
			t.Fatalf("NewCausalSoDGraph: %v", err)
		}
		e2Draft := StageArtifactEvent{
			StageID:        "e2",
			Generation:     2,
			ParentStageIDs: []string{"e1"},
			// Simulate draft containing w-dissent in Reviewers/Deciders: AuthorizeRemediationTransition must strip w-dissent permanently!
			Reviewers: []string{"w-dissent", "v-fresh-cross"},
			Deciders:  []string{"w-dissent", "decider"},
		}
		if err := g.AuthorizeRemediationTransition("e1", &e2Draft, *validAuth); err != nil {
			t.Fatalf("AuthorizeRemediationTransition expected PASS, got %v", err)
		}
		if slices.Contains(e2Draft.Reviewers, "w-dissent") || slices.Contains(e2Draft.Deciders, "w-dissent") {
			t.Fatalf("expected w-dissent stripped from e2Draft oversight, got reviewers=%v deciders=%v", e2Draft.Reviewers, e2Draft.Deciders)
		}
		writers2, err := g.CausalWriters("e2")
		if err != nil {
			t.Fatalf("CausalWriters(e2): %v", err)
		}
		if !slices.Contains(writers2, "w-dissent") || !slices.Contains(writers2, "w-dissent-cousin") {
			t.Fatalf("expected w-dissent and cousin in CausalWriters(e2), got %v", writers2)
		}
		bundle, err := g.ExportProofBundle()
		if err != nil {
			t.Fatalf("ExportProofBundle: %v", err)
		}
		if err := VerifyCausalSoDProof(bundle); err != nil {
			t.Fatalf("VerifyCausalSoDProof clean remediation expected PASS, got %v", err)
		}

		// Re-review / re-decide by w-dissent on e2 must be REJECTED
		if err := g.AdmitStageAction("e2", "w-dissent", StageRoleReviewer); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("re-review by w-dissent expected ErrDissentSeizeViolation, got %v", err)
		}
		if err := g.AdmitStageAction("e2", "w-dissent", StageRoleDecider); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("re-decide by w-dissent expected ErrDissentSeizeViolation, got %v", err)
		}

		// Reject: re-review by original Reviewers(e1), original Writers(e1), forked cousin of w,
		// forked cousin of original reviewer, unrelated forked witness, same-family witness, or zero reviewers.
		rejectCases := []struct {
			name      string
			reviewers []string
			wantErr   error
		}{
			{name: "re_review_by_w_dissent", reviewers: []string{"w-dissent"}, wantErr: ErrDissentSeizeViolation},
			{name: "re_review_by_original_reviewer_e1", reviewers: []string{"r-orig-other"}, wantErr: ErrDissentSeizeViolation},
			{name: "review_by_original_writer_e1", reviewers: []string{"w1"}, wantErr: ErrDissentSeizeViolation},
			{name: "review_by_forked_cousin_of_w", reviewers: []string{"w-dissent-cousin"}, wantErr: ErrForkTaintViolation},
			{name: "review_by_forked_cousin_of_e1_reviewer", reviewers: []string{"r-orig-cousin"}, wantErr: ErrForkTaintViolation},
			{name: "review_by_unrelated_forked_identity", reviewers: []string{"v-unrelated-forked"}, wantErr: ErrForkTaintViolation},
			{name: "review_by_same_family_witness", reviewers: []string{"v-fresh-samefam"}, wantErr: ErrDissentSeizeViolation},
			{name: "zero_reviewers_on_remediation", reviewers: nil, wantErr: ErrDissentSeizeViolation},
		}
		for _, tc := range rejectCases {
			t.Run(tc.name, func(t *testing.T) {
				badE2 := StageArtifactEvent{
					StageID:         "e2",
					Generation:      2,
					WorkerID:        "w-dissent",
					ParentStageIDs:  []string{"e1"},
					Reviewers:       tc.reviewers,
					Deciders:        []string{"decider"},
					RemediationAuth: validAuth,
				}
				err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, badE2}, nil, crossPolicy)
				if !errors.Is(err, tc.wantErr) || !errors.Is(err, ErrCausalSoDViolation) {
					t.Fatalf("%s: expected %v, got %v", tc.name, tc.wantErr, err)
				}
				if err := VerifyCausalSoDProof(CausalSoDProofBundle{
					Actors: actors, Stages: []StageArtifactEvent{e1, badE2}, Policy: crossPolicy,
				}); !errors.Is(err, tc.wantErr) {
					t.Fatalf("%s offline proof: expected %v, got %v", tc.name, tc.wantErr, err)
				}
			})
		}
	})

	t.Run("verified_accord_commit_remediation_authorization", func(t *testing.T) {
		fx := newAccordFixture(t)
		remediationTask := TaskSpec{
			GoalID:            Hash("remediation-goal"),
			Nonce:             "rem-task-e2",
			Purpose:           "Authorized remediation of e1",
			Scope:             fx.spec.Scope,
			SpecificationHash: Hash("rem-spec"),
			AcceptanceHash:    Hash("rem-acc"),
			FailurePolicyHash: Hash("rem-fail"),
			Authority:         fx.release.pub,
			Outputs:           []string{"patch"},
			FailureOutputs:    []string{"diag"},
		}
		fx.spec.Options = []AccordOption{
			{
				ID:      "authorize-rem",
				Title:   "Authorize w-dissent remediation for e2",
				Binding: OptionBinding{Kind: BindingTaskSpec, TaskSpec: &remediationTask},
			},
			{
				ID:      "deny-rem",
				Title:   "Refuse remediation",
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "refuse", ActionHash: Hash("refuse")},
			},
		}
		acc, err := NewAccord(fx.spec)
		if err != nil {
			t.Fatalf("NewAccord: %v", err)
		}
		for _, v := range []struct {
			act   accordActor
			grant string
		}{{fx.release, "release-vote"}, {fx.sre, "sre-vote"}, {fx.safety, "safety-vote"}} {
			accordMustApply(t, acc, v.act, v.grant, "vote", "v-"+v.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "authorize-rem", Position: BallotApprove, RationaleHash: Hash("ok")}
			})
		}
		head := accordMustApply(t, acc, fx.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		accBundle := acc.Bundle()
		accID := acc.View().ID

		accAuth, err := NewAccordRemediationAuthorization("e2", "e1", "w-dissent", "@coordinator", coordPriv, AccordRemediationProof{
			Bundle:           accBundle,
			ExpectedAccordID: accID,
			ExpectedHead:     head,
			Task:             remediationTask,
		})
		if err != nil {
			t.Fatalf("NewAccordRemediationAuthorization: %v", err)
		}

		// Register the Accord voters as independent non-tainted actors so their
		// keys are pinned in CausalSoDGraph (blocking key rotation & puppet voters).
		accordActors := append(slices.Clone(actors),
			ActorIdentity{ID: "accord-release", PubKey: append(ed25519.PublicKey(nil), fx.release.pub.Signing...), ModelFamily: "gemini", ConvID: "conv-acc-rel"},
			ActorIdentity{ID: "accord-sre", PubKey: append(ed25519.PublicKey(nil), fx.sre.pub.Signing...), ModelFamily: "openai", ConvID: "conv-acc-sre"},
			ActorIdentity{ID: "accord-safety", PubKey: append(ed25519.PublicKey(nil), fx.safety.pub.Signing...), ModelFamily: "anthropic", ConvID: "conv-acc-saf"},
		)
		policy := CausalSoDPolicy{
			TrustedAuthorizers:              map[string]ed25519.PublicKey{"@coordinator": coordPub},
			RequireAccordProofForAccordKind: true,
			RequireCrossFamilyRemediation:   true,
		}
		e2 := StageArtifactEvent{
			StageID:         "e2",
			Generation:      2,
			WorkerID:        "w-dissent",
			ParentStageIDs:  []string{"e1"},
			Reviewers:       []string{"v-fresh-cross"},
			Deciders:        []string{"decider"},
			RemediationAuth: accAuth,
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: accordActors, Stages: []StageArtifactEvent{e1, e2}, Policy: policy}); err != nil {
			t.Fatalf("verified Accord remediation expected PASS, got %v", err)
		}

		// Also verify explicit policy.TrustedAccordVoters pinning works when voters are not in Actors.
		policyPinnedVoters := policy
		policyPinnedVoters.TrustedAccordVoters = map[string]ed25519.PublicKey{
			fx.release.pub.ID(): append(ed25519.PublicKey(nil), fx.release.pub.Signing...),
			fx.sre.pub.ID():     append(ed25519.PublicKey(nil), fx.sre.pub.Signing...),
			fx.safety.pub.ID():  append(ed25519.PublicKey(nil), fx.safety.pub.Signing...),
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actors, Stages: []StageArtifactEvent{e1, e2}, Policy: policyPinnedVoters}); err != nil {
			t.Fatalf("verified Accord remediation with TrustedAccordVoters expected PASS, got %v", err)
		}

		// Tampering with AccordProof.ExpectedHead must fail closed!
		tamperedAuth := cloneRemediationAuth(accAuth)
		tamperedAuth.AccordProof.ExpectedHead = Hash("forged-head")
		e2Bad := e2
		e2Bad.RemediationAuth = tamperedAuth
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: accordActors, Stages: []StageArtifactEvent{e1, e2Bad}, Policy: policy}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("tampered AccordProof expected ErrDissentSeizeViolation, got %v", err)
		}

		// Omitting AccordProof when RequireAccordProofForAccordKind is set must fail closed!
		strippedAuth := cloneRemediationAuth(accAuth)
		strippedAuth.AccordProof = nil
		e2Stripped := e2
		e2Stripped.RemediationAuth = strippedAuth
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: accordActors, Stages: []StageArtifactEvent{e1, e2Stripped}, Policy: policy}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("missing AccordProof under strict policy expected ErrDissentSeizeViolation, got %v", err)
		}
	})
}

func TestCausalSoD500Stage100ActorScaleAndConcurrentRace(t *testing.T) {
	const (
		numActors = 100
		numStages = 500
	)
	_, coordPriv := newCausalTestKeypair(t)
	coordPub := coordPriv.Public().(ed25519.PublicKey)

	families := []string{"hydrogen", "opus", "sonnet", "gemini"}
	actors := make([]ActorIdentity, numActors)
	for i := 0; i < numActors; i++ {
		actors[i] = makeCausalActor(
			t,
			fmt.Sprintf("actor-%03d", i),
			families[i%len(families)],
			fmt.Sprintf("conv-%03d", i),
			"",
			"",
		)
	}

	stages := make([]StageArtifactEvent, 0, numStages)
	edges := make([]SubLeaseEdge, 0, numStages/2)
	for s := 0; s < numStages; s++ {
		stageID := fmt.Sprintf("stage-%03d", s)
		workerIdx := (s * 7) % numActors
		del1 := (workerIdx + 1) % numActors
		del2 := (workerIdx + 2) % numActors
		revIdx := (workerIdx + 10) % numActors
		decIdx := (workerIdx + 20) % numActors

		var parents []string
		if s > 0 {
			parents = []string{fmt.Sprintf("stage-%03d", s-1)}
			if s > 4 && s%5 == 0 {
				parents = append(parents, fmt.Sprintf("stage-%03d", s-4))
			}
		}

		st := StageArtifactEvent{
			StageID:        stageID,
			Generation:     1 + s/50,
			WorkerID:       actors[workerIdx].ID,
			DelegatorChain: []string{actors[del1].ID},
			ParentStageIDs: parents,
			Reviewers:      []string{actors[revIdx].ID},
			Deciders:       []string{actors[decIdx].ID},
		}
		edges = append(edges, SubLeaseEdge{
			ChildActorID:     actors[del1].ID,
			DelegatorActorID: actors[del2].ID,
			StageID:          stageID,
		})

		// Inject a clean authorized remediation transition mid-DAG as well.
		if s == 200 {
			st.BlockingDissenters = []string{actors[revIdx].ID}
		}
		if s == 201 {
			remWorker := actors[((200*7)%numActors+10)%numActors].ID
			freshRev := actors[((200*7)%numActors+35)%numActors].ID
			st.WorkerID = remWorker
			st.DelegatorChain = nil
			st.ParentStageIDs = []string{"stage-200"}
			st.Generation = stages[200].Generation + 1
			st.Reviewers = []string{freshRev}
			st.Deciders = []string{actors[((200*7)%numActors+45)%numActors].ID}
			st.RemediationAuth = signCoordRemediationAuth(t, coordPriv, "@coordinator", stageID, "stage-200", remWorker)
		}
		stages = append(stages, st)
	}

	bundle := CausalSoDProofBundle{
		Actors: actors,
		Stages: stages,
		Edges:  edges,
		Policy: CausalSoDPolicy{
			TrustedAuthorizers: map[string]ed25519.PublicKey{"@coordinator": coordPub},
		},
	}

	// Verify JSON round-trip determinism on proof bundle too.
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("Marshal bundle: %v", err)
	}
	var decoded CausalSoDProofBundle
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal bundle: %v", err)
	}

	start := time.Now()
	if err := VerifyCausalSoDProof(decoded); err != nil {
		t.Fatalf("500-stage VerifyCausalSoDProof failed: %v", err)
	}
	elapsed := time.Since(start)
	t.Logf("VerifyCausalSoDProof(500 stages, 100 actors) completed in %v", elapsed)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("scale threshold exceeded: %v > 200ms", elapsed)
	}

	// Concurrent -race safety across graph reads, offline verification, and dynamic admissions.
	g, err := NewCausalSoDGraph(actors, stages, edges, bundle.Policy)
	if err != nil {
		t.Fatalf("NewCausalSoDGraph(500 stages): %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if err := VerifyCausalSoDProof(decoded); err != nil {
				errs <- fmt.Errorf("goroutine %d VerifyCausalSoDProof: %w", id, err)
				return
			}
			writers, err := g.CausalWriters(fmt.Sprintf("stage-%03d", (id*37)%numStages))
			if err != nil || len(writers) == 0 {
				errs <- fmt.Errorf("goroutine %d CausalWriters: err=%v len=%d", id, err, len(writers))
				return
			}
			_ = g.AreForkTainted(actors[0].ID, actors[1].ID)
			if _, err := g.ExportProofBundle(); err != nil {
				errs <- fmt.Errorf("goroutine %d ExportProofBundle: %w", id, err)
				return
			}
			// Concurrent rejection test on stage-000 worker trying self-review
			if err := g.AdmitStageAction("stage-000", actors[0].ID, StageRoleReviewer); !errors.Is(err, ErrCausalSoDViolation) {
				errs <- fmt.Errorf("goroutine %d expected SoD rejection, got %v", id, err)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestCausalSoDRegressionD1DefaultPolicyFailClosed(t *testing.T) {
	coordPub, coordPriv := newCausalTestKeypair(t)
	_, attackerPriv := newCausalTestKeypair(t)
	accomplicePub, accomplicePriv := newCausalTestKeypair(t)

	w1 := makeCausalActor(t, "w1", "hydrogen", "conv-w1", "", "")
	wDissent := makeCausalActor(t, "w-dissent", "opus", "conv-wd", "", "")
	rFresh := makeCausalActor(t, "v-fresh", "gemini", "conv-vf", "", "")
	dec := makeCausalActor(t, "decider", "sonnet", "conv-dec", "", "")
	accomplice := ActorIdentity{
		ID: "accomplice-worker", PubKey: accomplicePub, ModelFamily: "hydrogen", ConvID: "conv-acc",
	}
	actorsNoCoord := []ActorIdentity{w1, wDissent, rFresh, dec, accomplice}
	coordActor := ActorIdentity{
		ID: "@coordinator", PubKey: coordPub, ModelFamily: "gemini", ConvID: "conv-coord", IsCoordinator: true,
	}
	actorsWithCoord := append(slices.Clone(actorsNoCoord), coordActor)

	e1 := StageArtifactEvent{
		StageID: "e1", Generation: 1, WorkerID: "w1",
		Reviewers: []string{"w-dissent"}, Deciders: []string{"decider"},
		BlockingDissenters: []string{"w-dissent"},
	}

	t.Run("unpinned_attacker_forging_coordinator_rejected_under_default_policy", func(t *testing.T) {
		forgedAuth := signCoordRemediationAuth(t, attackerPriv, "@coordinator", "e2", "e1", "w-dissent")
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: forgedAuth,
		}
		if err := ValidateStaticPlan(actorsNoCoord, []StageArtifactEvent{e1, e2}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("ValidateStaticPlan must reject unpinned forged @coordinator auth, got %v", err)
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actorsNoCoord, Stages: []StageArtifactEvent{e1, e2}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("VerifyCausalSoDProof must reject unpinned forged @coordinator auth, got %v", err)
		}
		if _, err := NewCausalSoDGraph(actorsNoCoord, []StageArtifactEvent{e1, e2}, nil); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("NewCausalSoDGraph default policy must reject unpinned forged @coordinator auth, got %v", err)
		}
	})

	t.Run("registered_non_coordinator_forging_coordinator_kind_rejected", func(t *testing.T) {
		nonCoordAuth := signCoordRemediationAuth(t, accomplicePriv, "accomplice-worker", "e2", "e1", "w-dissent")
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: nonCoordAuth,
		}
		if err := ValidateStaticPlan(actorsNoCoord, []StageArtifactEvent{e1, e2}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("non-coordinator actor forging Kind=coordinator must fail, got %v", err)
		}
	})

	t.Run("registered_coordinator_passes_static_plan_and_rogue_key_fails", func(t *testing.T) {
		realAuth := signCoordRemediationAuth(t, coordPriv, "@coordinator", "e2", "e1", "w-dissent")
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: realAuth,
		}
		if err := ValidateStaticPlan(actorsWithCoord, []StageArtifactEvent{e1, e2}); err != nil {
			t.Fatalf("ValidateStaticPlan with registered @coordinator PubKey should PASS, got %v", err)
		}
		rogueAuth := signCoordRemediationAuth(t, attackerPriv, "@coordinator", "e2", "e1", "w-dissent")
		e2Rogue := e2
		e2Rogue.RemediationAuth = rogueAuth
		if err := ValidateStaticPlan(actorsWithCoord, []StageArtifactEvent{e1, e2Rogue}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("rogue key claiming registered @coordinator must fail, got %v", err)
		}
	})

	t.Run("accord_kind_without_accord_proof_rejected_by_default", func(t *testing.T) {
		noProofAuth := &RemediationAuthorization{
			TargetStageID: "e2", FromStageID: "e1", AuthorizedWorkerID: "w-dissent",
			Kind: "accord", AuthorizerID: "@coordinator", AccordCommitHash: Hash("fake-commit"),
		}
		if err := SignRemediationAuthorization(coordPriv, noProofAuth); err != nil {
			t.Fatalf("sign: %v", err)
		}
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: noProofAuth,
		}
		// Rejects under default CausalSoDPolicy{} even with registered @coordinator!
		if err := ValidateStaticPlan(actorsWithCoord, []StageArtifactEvent{e1, e2}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("Kind=accord without AccordProof must fail under default policy, got %v", err)
		}
		// Also rejects even when TrustedAuthorizers is set and RequireAccordProofForAccordKind is false.
		pol := CausalSoDPolicy{TrustedAuthorizers: map[string]ed25519.PublicKey{"@coordinator": coordPub}}
		if err := ValidateStaticPlanWithEdges(actorsNoCoord, []StageArtifactEvent{e1, e2}, nil, pol); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("Kind=accord without AccordProof must fail even when RequireAccordProofForAccordKind is false, got %v", err)
		}
	})

	t.Run("accord_puppet_voted_by_dissenter_and_fork_tainted_coordinator_rejected", func(t *testing.T) {
		// Puppet Accord where w-dissent's own signing key votes to authorize remediation.
		fx := newAccordFixture(t)
		taintedDissenter := ActorIdentity{
			ID: "w-dissent", PubKey: append(ed25519.PublicKey(nil), fx.sre.pub.Signing...),
			ModelFamily: "opus", ConvID: "conv-wd-puppet",
		}
		puppetActors := []ActorIdentity{
			w1, taintedDissenter, rFresh, dec, coordActor,
			{ID: "clean-rel", PubKey: append(ed25519.PublicKey(nil), fx.release.pub.Signing...), ModelFamily: "gemini", ConvID: "conv-clean-rel"},
			{ID: "clean-saf", PubKey: append(ed25519.PublicKey(nil), fx.safety.pub.Signing...), ModelFamily: "openai", ConvID: "conv-clean-saf"},
		}
		remTask := TaskSpec{
			GoalID: Hash("rem-goal"), Nonce: "puppet-rem", Purpose: "Puppet remediation",
			Scope: fx.spec.Scope, SpecificationHash: Hash("s"), AcceptanceHash: Hash("a"),
			FailurePolicyHash: Hash("f"), Authority: fx.release.pub, Outputs: []string{"out"}, FailureOutputs: []string{"err"},
		}
		fx.spec.Options = []AccordOption{
			{ID: "opt-rem", Title: "Authorize puppet", Binding: OptionBinding{Kind: BindingTaskSpec, TaskSpec: &remTask}},
		}
		acc, err := NewAccord(fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []struct {
			act   accordActor
			grant string
		}{{fx.release, "release-vote"}, {fx.sre, "sre-vote"}, {fx.safety, "safety-vote"}} {
			accordMustApply(t, acc, v.act, v.grant, "vote", "v-"+v.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "opt-rem", Position: BallotApprove, RationaleHash: Hash("ok")}
			})
		}
		head := accordMustApply(t, acc, fx.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		accAuth, err := NewAccordRemediationAuthorization("e2", "e1", "w-dissent", "@coordinator", coordPriv, AccordRemediationProof{
			Bundle: acc.Bundle(), ExpectedAccordID: acc.View().ID, ExpectedHead: head, Task: remTask,
		})
		if err != nil {
			t.Fatal(err)
		}
		e2Puppet := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: accAuth,
		}
		if err := ValidateStaticPlan(puppetActors, []StageArtifactEvent{e1, e2Puppet}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("Accord voted by dissenting witness must fail, got %v", err)
		}

		// Fork-tainted coordinator sharing ForkRootConvID with w-dissent must be rejected.
		taintedCoord := ActorIdentity{
			ID: "@coordinator", PubKey: coordPub, ModelFamily: "gemini",
			ConvID: "conv-coord-fork", ForkSourceConvID: "conv-wd", ForkRootConvID: "conv-wd", IsCoordinator: true,
		}
		taintedCoordActors := []ActorIdentity{w1, wDissent, rFresh, dec, taintedCoord}
		coordAuth := signCoordRemediationAuth(t, coordPriv, "@coordinator", "e2", "e1", "w-dissent")
		e2TaintedCoord := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: coordAuth,
		}
		if err := ValidateStaticPlan(taintedCoordActors, []StageArtifactEvent{e1, e2TaintedCoord}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("fork-tainted @coordinator must fail, got %v", err)
		}
	})
}

func TestCausalSoDRegressionD2SecondDissenterCoWritesRemediation(t *testing.T) {
	coordPub, coordPriv := newCausalTestKeypair(t)

	w1 := makeCausalActor(t, "w1", "hydrogen", "conv-w1", "", "")
	wDissent := makeCausalActor(t, "w-dissent", "opus", "conv-wd", "", "")
	rSecondDis := makeCausalActor(t, "r-orig-other", "sonnet", "conv-r2", "", "")
	vFresh := makeCausalActor(t, "v-fresh", "gemini", "conv-vf", "", "")
	dec := makeCausalActor(t, "decider", "gemini", "conv-dec", "", "")
	actors := []ActorIdentity{w1, wDissent, rSecondDis, vFresh, dec}
	pol := CausalSoDPolicy{TrustedAuthorizers: map[string]ed25519.PublicKey{"@coordinator": coordPub}}

	e0 := StageArtifactEvent{
		StageID: "e0", Generation: 1, WorkerID: "w1",
		Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
	}
	e1 := StageArtifactEvent{
		StageID: "e1", Generation: 1, WorkerID: "w1",
		ParentStageIDs:     []string{"e0"},
		Reviewers:          []string{"w-dissent", "r-orig-other"},
		Deciders:           []string{"decider"},
		BlockingDissenters: []string{"w-dissent", "r-orig-other"},
	}
	validAuth := signCoordRemediationAuth(t, coordPriv, "@coordinator", "e2", "e1", "w-dissent")

	t.Run("second_dissenter_in_delegator_chain_rejected", func(t *testing.T) {
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			DelegatorChain:  []string{"r-orig-other"},
			ParentStageIDs:  []string{"e1"},
			Reviewers:       []string{"v-fresh"},
			Deciders:        []string{"decider"},
			RemediationAuth: validAuth,
		}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e0, e1, e2}, nil, pol); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("second unauthorized dissenter in DelegatorChain expected ErrDissentSeizeViolation, got %v", err)
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actors, Stages: []StageArtifactEvent{e0, e1, e2}, Policy: pol}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("offline proof second dissenter expected ErrDissentSeizeViolation, got %v", err)
		}
	})

	t.Run("second_dissenter_via_sublease_edge_and_dynamic_admit_delegator_rejected", func(t *testing.T) {
		e2Clean := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: validAuth,
		}
		edges := []SubLeaseEdge{{ChildActorID: "w-dissent", DelegatorActorID: "r-orig-other", StageID: "e2"}}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e0, e1, e2Clean}, edges, pol); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("second unauthorized dissenter via SubLeaseEdge expected ErrDissentSeizeViolation, got %v", err)
		}

		g, err := NewCausalSoDGraph(actors, []StageArtifactEvent{e0, e1, e2Clean}, nil, pol)
		if err != nil {
			t.Fatalf("clean remediation graph failed: %v", err)
		}
		if err := g.AdmitStageAction("e2", "r-orig-other", StageRoleDelegator); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("AdmitStageAction(e2, second-dissenter, delegator) expected ErrDissentSeizeViolation, got %v", err)
		}
	})

	t.Run("auth_pointing_to_stage_where_worker_did_not_dissent_rejected", func(t *testing.T) {
		spoofFromAuth := signCoordRemediationAuth(t, coordPriv, "@coordinator", "e2", "e0", "w-dissent")
		e2Spoof := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: spoofFromAuth,
		}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e0, e1, e2Spoof}, nil, pol); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("auth naming non-dissenting from_stage e0 expected ErrDissentSeizeViolation, got %v", err)
		}
	})

	t.Run("two_distinct_dissenting_ancestor_stages_cannot_be_covered_by_single_auth", func(t *testing.T) {
		e1b := StageArtifactEvent{
			StageID: "e1b", Generation: 1, WorkerID: "w1",
			ParentStageIDs:     []string{"e0"},
			Reviewers:          []string{"w-dissent"},
			Deciders:           []string{"decider"},
			BlockingDissenters: []string{"w-dissent"},
		}
		e2Multi := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1", "e1b"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: validAuth,
		}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e0, e1, e1b, e2Multi}, nil, pol); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("two distinct dissenting ancestors under single auth expected ErrDissentSeizeViolation, got %v", err)
		}
	})
}

func TestCausalSoDRegressionD3DummyParentAndGenerationSpoofingBypass(t *testing.T) {
	coordPub, coordPriv := newCausalTestKeypair(t)

	w1 := makeCausalActor(t, "w1", "hydrogen", "conv-w1", "", "")
	wOther := makeCausalActor(t, "w-other", "hydrogen", "conv-wo", "", "")
	wDissent := makeCausalActor(t, "w-dissent", "opus", "conv-wd", "", "root-wd")
	wDissentCousin := makeCausalActor(t, "w-dissent-cousin", "opus", "conv-wdc", "conv-wd", "root-wd")
	vFresh := makeCausalActor(t, "v-fresh", "gemini", "conv-vf", "", "")
	dec := makeCausalActor(t, "decider", "sonnet", "conv-dec", "", "")
	actors := []ActorIdentity{w1, wOther, wDissent, wDissentCousin, vFresh, dec}
	pol := CausalSoDPolicy{TrustedAuthorizers: map[string]ed25519.PublicKey{"@coordinator": coordPub}}

	e1 := StageArtifactEvent{
		StageID: "e1", Generation: 1, WorkerID: "w1",
		Reviewers: []string{"w-dissent"}, Deciders: []string{"decider"},
		BlockingDissenters: []string{"w-dissent"},
	}
	eDummyRoot := StageArtifactEvent{
		StageID: "eX", Generation: 1, WorkerID: "w-other",
		Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
	}

	t.Run("dummy_parent_bypass_rejected_at_gen2_gen1_gen0_and_reversed_slice_order", func(t *testing.T) {
		for _, gen := range []int{2, 1, 0} {
			e2Bypass := StageArtifactEvent{
				StageID: fmt.Sprintf("e2-gen%d", gen), Generation: gen, WorkerID: "w-dissent",
				ParentStageIDs: []string{"eX"},
				Reviewers:      []string{"v-fresh"}, Deciders: []string{"decider"},
			}
			if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{e1, eDummyRoot, e2Bypass}, nil, pol); !errors.Is(err, ErrDissentSeizeViolation) {
				t.Fatalf("dummy-parent bypass gen=%d expected ErrDissentSeizeViolation, got %v", gen, err)
			}
			// Reversed slice order (e2 appears BEFORE e1 in stages[]) must STILL reject!
			if err := VerifyCausalSoDProof(CausalSoDProofBundle{
				Actors: actors, Stages: []StageArtifactEvent{eDummyRoot, e2Bypass, e1}, Policy: pol,
			}); !errors.Is(err, ErrDissentSeizeViolation) {
				t.Fatalf("reversed slice order dummy-parent bypass gen=%d expected ErrDissentSeizeViolation, got %v", gen, err)
			}
		}

		// Dynamic AdmitStageAction with dummy parent must also reject.
		g, err := NewCausalSoDGraph(actors, []StageArtifactEvent{e1, eDummyRoot, {
			StageID: "e2-dyn-dummy", Generation: 2, ParentStageIDs: []string{"eX"},
		}}, nil, pol)
		if err != nil {
			t.Fatalf("NewCausalSoDGraph: %v", err)
		}
		if err := g.AdmitStageAction("e2-dyn-dummy", "w-dissent", StageRoleWorker); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("AdmitStageAction dummy-parent bypass expected ErrDissentSeizeViolation, got %v", err)
		}
	})

	t.Run("strict_causal_ancestor_prior_work_at_same_gen_is_allowed", func(t *testing.T) {
		ePrior := StageArtifactEvent{
			StageID: "e-prior", Generation: 1, WorkerID: "w-dissent",
			Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
		}
		eLaterDissent := StageArtifactEvent{
			StageID: "e-later", Generation: 1, WorkerID: "w1",
			ParentStageIDs: []string{"e-prior"}, Reviewers: []string{"w-dissent"}, Deciders: []string{"decider"},
			BlockingDissenters: []string{"w-dissent"},
		}
		if err := ValidateStaticPlanWithEdges(actors, []StageArtifactEvent{ePrior, eLaterDissent}, nil, pol); err != nil {
			t.Fatalf("strict causal ancestor work before later dissent should PASS, got %v", err)
		}
	})

	t.Run("remediation_decider_requires_fresh_reviewer_and_rejects_tainted_deciders", func(t *testing.T) {
		validAuth := signCoordRemediationAuth(t, coordPriv, "@coordinator", "e2", "e1", "w-dissent")
		g := NewEmptyCausalSoDGraph(pol)
		for _, a := range actors {
			if err := g.RegisterActor(a); err != nil {
				t.Fatal(err)
			}
		}
		if err := g.AddStage(e1); err != nil {
			t.Fatal(err)
		}
		if err := g.AddStage(StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, RemediationAuth: validAuth,
		}); err != nil {
			t.Fatal(err)
		}
		// Cannot admit a Decider on remediation stage before any fresh witness has reviewed!
		if err := g.AdmitStageAction("e2", "decider", StageRoleDecider); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("deciding remediation stage with zero reviewers expected ErrDissentSeizeViolation, got %v", err)
		}
		// Admit fresh witness, then verify tainted deciders (w1 and w-dissent-cousin) are rejected with ErrDissentSeizeViolation.
		if err := g.AdmitStageAction("e2", "v-fresh", StageRoleReviewer); err != nil {
			t.Fatalf("admit fresh reviewer: %v", err)
		}
		if err := g.AdmitStageAction("e2", "w1", StageRoleDecider); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("e1 writer w1 as e2 decider expected ErrDissentSeizeViolation, got %v", err)
		}
		if err := g.AdmitStageAction("e2", "w-dissent-cousin", StageRoleDecider); !errors.Is(err, ErrDissentSeizeViolation) || !errors.Is(err, ErrForkTaintViolation) {
			t.Fatalf("forked cousin of w-dissent as e2 decider expected ErrDissentSeizeViolation+ErrForkTaintViolation, got %v", err)
		}
		if err := g.AdmitStageAction("e2", "decider", StageRoleDecider); err != nil {
			t.Fatalf("clean decider after fresh witness review failed: %v", err)
		}
		if err := g.Validate(); err != nil {
			t.Fatalf("Validate after clean dynamic remediation failed: %v", err)
		}
	})
}

func TestCausalSoDFinding4AccordVoterIndependenceHardening(t *testing.T) {
	t.Parallel()
	coordPub, coordPriv := newCausalTestKeypair(t)

	buildAccordProof := func(t *testing.T, fx accordFixture, votes []struct {
		act   accordActor
		grant string
		pos   BallotPosition
	}) (*RemediationAuthorization, AccordRemediationProof) {
		t.Helper()
		remTask := TaskSpec{
			GoalID: Hash("f4-goal"), Nonce: "f4-rem-" + fx.spec.Nonce, Purpose: "Finding 4 remediation",
			Scope: fx.spec.Scope, SpecificationHash: Hash("s"), AcceptanceHash: Hash("a"),
			FailurePolicyHash: Hash("f"), Authority: fx.release.pub, Outputs: []string{"out"}, FailureOutputs: []string{"err"},
		}
		fx.spec.Options = []AccordOption{
			{ID: "opt-rem", Title: "Authorize remediation", Binding: OptionBinding{Kind: BindingTaskSpec, TaskSpec: &remTask}},
			{ID: "opt-deny", Title: "Deny remediation", Binding: OptionBinding{Kind: BindingDisposition, Disposition: "refuse", ActionHash: Hash("deny")}},
		}
		acc, err := NewAccord(fx.spec)
		if err != nil {
			t.Fatalf("NewAccord: %v", err)
		}
		for _, v := range votes {
			accordMustApply(t, acc, v.act, v.grant, "vote", "v-"+v.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "opt-rem", Position: v.pos, RationaleHash: Hash("ok")}
			})
		}
		head := accordMustApply(t, acc, fx.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		proof := AccordRemediationProof{
			Bundle:           acc.Bundle(),
			ExpectedAccordID: acc.View().ID,
			ExpectedHead:     head,
			Task:             remTask,
		}
		auth, err := NewAccordRemediationAuthorization("e2", "e1", "w-dissent", "@coordinator", coordPriv, proof)
		if err != nil {
			t.Fatalf("NewAccordRemediationAuthorization: %v", err)
		}
		return auth, proof
	}

	baseE1 := StageArtifactEvent{
		StageID: "e1", Generation: 1, WorkerID: "w1",
		Reviewers: []string{"w-dissent"}, Deciders: []string{"decider"},
		BlockingDissenters: []string{"w-dissent"},
	}

	t.Run("tainted_actor_without_pubkey_fails_closed_no_empty_taintedPubs_bypass", func(t *testing.T) {
		fx := newAccordFixture(t)
		auth, _ := buildAccordProof(t, fx, []struct {
			act   accordActor
			grant string
			pos   BallotPosition
		}{
			{fx.release, "release-vote", BallotApprove},
			{fx.sre, "sre-vote", BallotApprove},
			{fx.safety, "safety-vote", BallotApprove},
		})
		// ALL tainted actors (w1, w-dissent) lack PubKey -> previously len(taintedPubs)==0 bypassed ALL checks!
		actorsNoTaintedKeys := []ActorIdentity{
			{ID: "w1", ModelFamily: "hydrogen", ConvID: "conv-w1"},
			{ID: "w-dissent", ModelFamily: "opus", ConvID: "conv-wd"},
			makeCausalActor(t, "v-fresh", "gemini", "conv-vf", "", ""),
			makeCausalActor(t, "decider", "sonnet", "conv-dec", "", ""),
			{ID: "@coordinator", PubKey: coordPub, ModelFamily: "gemini", ConvID: "conv-coord", IsCoordinator: true},
			{ID: "acc-rel", PubKey: append(ed25519.PublicKey(nil), fx.release.pub.Signing...), ModelFamily: "gemini", ConvID: "conv-r"},
			{ID: "acc-sre", PubKey: append(ed25519.PublicKey(nil), fx.sre.pub.Signing...), ModelFamily: "openai", ConvID: "conv-s"},
			{ID: "acc-saf", PubKey: append(ed25519.PublicKey(nil), fx.safety.pub.Signing...), ModelFamily: "anthropic", ConvID: "conv-f"},
		}
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: auth,
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actorsNoTaintedKeys, Stages: []StageArtifactEvent{baseE1, e2}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("tainted actors lacking PubKey must fail closed, got %v", err)
		}
		// Even when only ONE tainted actor (w1) lacks PubKey while w-dissent has a PubKey, MUST fail closed!
		actorsOneMissing := slices.Clone(actorsNoTaintedKeys)
		wDisPub, _ := newCausalTestKeypair(t)
		actorsOneMissing[1].PubKey = wDisPub
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actorsOneMissing, Stages: []StageArtifactEvent{baseE1, e2}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("single tainted actor lacking PubKey must fail closed, got %v", err)
		}
	})

	t.Run("tainted_actor_id_match_rejected_even_without_taintedPubs_hit", func(t *testing.T) {
		fx := newAccordFixture(t)
		// Register w-dissent under the exact 64-hex Accord voter ID of fx.sre (with a different/unmatched key in unit check).
		remTask := TaskSpec{
			GoalID: Hash("f4-id-goal"), Nonce: "f4-id", Purpose: "Actor ID match check",
			Scope: fx.spec.Scope, SpecificationHash: Hash("s"), AcceptanceHash: Hash("a"),
			FailurePolicyHash: Hash("f"), Authority: fx.release.pub, Outputs: []string{"out"}, FailureOutputs: []string{"err"},
		}
		fx.spec.Options = []AccordOption{
			{ID: "opt-rem", Title: "Authorize", Binding: OptionBinding{Kind: BindingTaskSpec, TaskSpec: &remTask}},
		}
		acc, err := NewAccord(fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []struct {
			act   accordActor
			grant string
		}{{fx.release, "release-vote"}, {fx.sre, "sre-vote"}, {fx.safety, "safety-vote"}} {
			accordMustApply(t, acc, v.act, v.grant, "vote", "v-"+v.grant, 2, func(c *AccordCommand) {
				c.Vote = &VotePayload{OptionID: "opt-rem", Position: BallotApprove, RationaleHash: Hash("ok")}
			})
		}
		head := accordMustApply(t, acc, fx.release, "release-vote", "resolve", "res-1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("decided")}
		})
		sreID := fx.sre.pub.ID()
		auth, err := NewAccordRemediationAuthorization("e2", "e1", sreID, "@coordinator", coordPriv, AccordRemediationProof{
			Bundle: acc.Bundle(), ExpectedAccordID: acc.View().ID, ExpectedHead: head, Task: remTask,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Direct check: empty taintedPubs, non-empty taintedActorIDs containing sreID -> MUST reject!
		regPubs := map[string]ed25519.PublicKey{
			fx.release.pub.ID(): fx.release.pub.Signing,
			fx.safety.pub.ID():  fx.safety.pub.Signing,
		}
		taint := remediationTaintContext{
			taintedActorIDs: map[string]bool{sreID: true},
			taintedPubs:     map[string]bool{}, // deliberately empty to verify Actor-ID intersection!
			registeredByPub: map[string]string{
				string(fx.release.pub.Signing): fx.release.pub.ID(),
				string(fx.sre.pub.Signing):     sreID,
				string(fx.safety.pub.Signing):  fx.safety.pub.ID(),
			},
		}
		if err := verifyAccordVoterIndependence(*auth, acc.View(), CausalSoDPolicy{}, regPubs, taint); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("actor-ID match with empty taintedPubs must fail closed, got %v", err)
		}
		// Full proof bundle where tainted actor has ID==sreID and a rotated PubKey -> MUST reject!
		rotatedKey, _ := newCausalTestKeypair(t)
		actorsRotated := []ActorIdentity{
			makeCausalActor(t, "w1", "hydrogen", "conv-w1", "", ""),
			{ID: sreID, PubKey: rotatedKey, ModelFamily: "opus", ConvID: "conv-sre-tainted"},
			makeCausalActor(t, "v-fresh", "gemini", "conv-vf", "", ""),
			makeCausalActor(t, "decider", "sonnet", "conv-dec", "", ""),
			{ID: "@coordinator", PubKey: coordPub, ModelFamily: "gemini", ConvID: "conv-coord", IsCoordinator: true},
			{ID: fx.release.pub.ID(), PubKey: fx.release.pub.Signing, ModelFamily: "gemini", ConvID: "conv-rel"},
			{ID: fx.safety.pub.ID(), PubKey: fx.safety.pub.Signing, ModelFamily: "openai", ConvID: "conv-saf"},
		}
		e1ID := StageArtifactEvent{
			StageID: "e1", Generation: 1, WorkerID: "w1",
			Reviewers: []string{sreID}, Deciders: []string{"decider"},
			BlockingDissenters: []string{sreID},
		}
		e2ID := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: sreID,
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: auth,
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actorsRotated, Stages: []StageArtifactEvent{e1ID, e2ID}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("tainted actor ID with rotated key in Accord must fail closed, got %v", err)
		}
	})

	t.Run("key_rotation_and_ephemeral_puppet_voters_rejected", func(t *testing.T) {
		// Dissenting witness w-dissent is pinned with K_w, but rotates to fresh keys (fx.release/sre/safety)
		// that are NOT registered in CausalSoDGraph or policy.TrustedAccordVoters!
		fx := newAccordFixture(t)
		auth, _ := buildAccordProof(t, fx, []struct {
			act   accordActor
			grant string
			pos   BallotPosition
		}{
			{fx.release, "release-vote", BallotApprove},
			{fx.sre, "sre-vote", BallotApprove},
			{fx.safety, "safety-vote", BallotApprove},
		})
		actorsOnlyOriginal := []ActorIdentity{
			makeCausalActor(t, "w1", "hydrogen", "conv-w1", "", ""),
			makeCausalActor(t, "w-dissent", "opus", "conv-wd", "", ""),
			makeCausalActor(t, "v-fresh", "gemini", "conv-vf", "", ""),
			makeCausalActor(t, "decider", "sonnet", "conv-dec", "", ""),
			{ID: "@coordinator", PubKey: coordPub, ModelFamily: "gemini", ConvID: "conv-coord", IsCoordinator: true},
		}
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: auth,
		}
		if err := ValidateStaticPlan(actorsOnlyOriginal, []StageArtifactEvent{baseE1, e2}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("unpinned ephemeral/rotated Accord voters must fail ValidateStaticPlan, got %v", err)
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actorsOnlyOriginal, Stages: []StageArtifactEvent{baseE1, e2}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("unpinned ephemeral/rotated Accord voters must fail VerifyCausalSoDProof, got %v", err)
		}
		// Partial pinning (2 pinned + 1 unpinned rotated puppet voter) must ALSO fail!
		partialActors := append(slices.Clone(actorsOnlyOriginal),
			ActorIdentity{ID: "acc-rel", PubKey: fx.release.pub.Signing, ModelFamily: "gemini", ConvID: "conv-r"},
			ActorIdentity{ID: "acc-saf", PubKey: fx.safety.pub.Signing, ModelFamily: "openai", ConvID: "conv-f"},
		)
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: partialActors, Stages: []StageArtifactEvent{baseE1, e2}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("partial unpinned rotated puppet voter must fail closed, got %v", err)
		}
	})

	t.Run("non_approving_votes_cannot_satisfy_independent_voters", func(t *testing.T) {
		fx := newAccordFixture(t)
		fx.spec.Rules.MinApprovalCount = 1
		fx.spec.Rules.MinApprovalWeight = 1
		fx.spec.Rules.MinApprovalMarginWeight = 0
		fx.spec.Rules.MandatoryRoles = nil
		auth, proof := buildAccordProof(t, fx, []struct {
			act   accordActor
			grant string
			pos   BallotPosition
		}{
			{fx.release, "release-vote", BallotApprove},
			{fx.sre, "sre-vote", BallotDissent},
			{fx.safety, "safety-vote", BallotAbstain},
		})
		// Construct a synthetic bundle with ONLY BallotDissent and BallotAbstain events to test
		// verifyAccordVoterIndependence directly (must reject: zero independent approving voters).
		nonApproveAuth := cloneRemediationAuth(auth)
		filteredEvents := make([]AccordEvent, 0, len(proof.Bundle.Events))
		for _, ev := range nonApproveAuth.AccordProof.Bundle.Events {
			if ev.Command.Action == "vote" && ev.Command.Vote != nil && ev.Command.Vote.Position == BallotApprove {
				continue
			}
			filteredEvents = append(filteredEvents, ev)
		}
		nonApproveAuth.AccordProof.Bundle.Events = filteredEvents
		regPubs := map[string]ed25519.PublicKey{
			fx.release.pub.ID(): fx.release.pub.Signing,
			fx.sre.pub.ID():     fx.sre.pub.Signing,
			fx.safety.pub.ID():  fx.safety.pub.Signing,
		}
		taint := remediationTaintContext{
			taintedActorIDs: map[string]bool{"w-dissent": true},
			taintedPubs:     map[string]bool{},
			registeredByPub: map[string]string{
				string(fx.release.pub.Signing): fx.release.pub.ID(),
				string(fx.sre.pub.Signing):     fx.sre.pub.ID(),
				string(fx.safety.pub.Signing):  fx.safety.pub.ID(),
			},
		}
		view := AccordView{Outcome: &AccordOutcome{WinningOptionID: "opt-rem"}}
		if err := verifyAccordVoterIndependence(*nonApproveAuth, view, CausalSoDPolicy{}, regPubs, taint); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("non-approving votes (dissent/abstain only) must fail closed, got %v", err)
		}
		// Full proof where the ONLY approving vote came from tainted w-dissent while clean voters dissented/abstained -> MUST fail!
		actorsTaintedApprover := []ActorIdentity{
			makeCausalActor(t, "w1", "hydrogen", "conv-w1", "", ""),
			{ID: "w-dissent", PubKey: append(ed25519.PublicKey(nil), fx.release.pub.Signing...), ModelFamily: "opus", ConvID: "conv-wd"},
			makeCausalActor(t, "v-fresh", "gemini", "conv-vf", "", ""),
			makeCausalActor(t, "decider", "sonnet", "conv-dec", "", ""),
			{ID: "@coordinator", PubKey: coordPub, ModelFamily: "gemini", ConvID: "conv-coord", IsCoordinator: true},
			{ID: "acc-sre", PubKey: fx.sre.pub.Signing, ModelFamily: "openai", ConvID: "conv-s"},
			{ID: "acc-saf", PubKey: fx.safety.pub.Signing, ModelFamily: "anthropic", ConvID: "conv-f"},
		}
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: auth,
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: actorsTaintedApprover, Stages: []StageArtifactEvent{baseE1, e2}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("tainted approver with clean dissenters must fail closed, got %v", err)
		}
	})

	t.Run("standalone_VerifyRemediationAuthorization_rejects_unpinned_and_tainted_voters", func(t *testing.T) {
		fx := newAccordFixture(t)
		auth, _ := buildAccordProof(t, fx, []struct {
			act   accordActor
			grant string
			pos   BallotPosition
		}{
			{fx.release, "release-vote", BallotApprove},
			{fx.sre, "sre-vote", BallotApprove},
			{fx.safety, "safety-vote", BallotApprove},
		})
		wDisPub, _ := newCausalTestKeypair(t)
		pol := CausalSoDPolicy{TrustedAuthorizers: map[string]ed25519.PublicKey{"@coordinator": coordPub}}
		// Missing w-dissent PubKey in actorPubs fails closed.
		if err := VerifyRemediationAuthorization(*auth, pol, map[string]ed25519.PublicKey{
			"@coordinator":      coordPub,
			fx.release.pub.ID(): fx.release.pub.Signing,
			fx.sre.pub.ID():     fx.sre.pub.Signing,
			fx.safety.pub.ID():  fx.safety.pub.Signing,
		}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("standalone VerifyRemediationAuthorization missing worker PubKey err = %v, want ErrDissentSeizeViolation", err)
		}
		// Unpinned voter fails closed.
		if err := VerifyRemediationAuthorization(*auth, pol, map[string]ed25519.PublicKey{
			"@coordinator": coordPub,
			"w-dissent":    wDisPub,
		}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("standalone VerifyRemediationAuthorization unpinned voters err = %v, want ErrDissentSeizeViolation", err)
		}
		// All voters pinned & worker pinned (disjoint) PASSES!
		if err := VerifyRemediationAuthorization(*auth, pol, map[string]ed25519.PublicKey{
			"@coordinator":      coordPub,
			"w-dissent":         wDisPub,
			fx.release.pub.ID(): fx.release.pub.Signing,
			fx.sre.pub.ID():     fx.sre.pub.Signing,
			fx.safety.pub.ID():  fx.safety.pub.Signing,
		}); err != nil {
			t.Fatalf("standalone VerifyRemediationAuthorization pinned clean voters expected PASS, got %v", err)
		}
	})

	t.Run("sealed_paillier_accord_remediation_voter_pinning_and_taint", func(t *testing.T) {
		sfx := newSealedAccordFixture(t, tpGetTestPaillierKey(t))
		sfx.fx.spec.Rules.MandatoryRoles = nil
		sfx.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sfx.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		remTask := TaskSpec{
			GoalID: Hash("f4-sealed-goal"), Nonce: "f4-sealed-rem", Purpose: "Sealed Accord remediation",
			Scope: sfx.fx.spec.Scope, SpecificationHash: Hash("s"), AcceptanceHash: Hash("a"),
			FailurePolicyHash: Hash("f"), Authority: sfx.fx.release.pub, Outputs: []string{"out"}, FailureOutputs: []string{"err"},
		}
		sfx.fx.spec.Options = []AccordOption{
			{ID: "opt-rem", Title: "Authorize sealed remediation", Binding: OptionBinding{Kind: BindingTaskSpec, TaskSpec: &remTask}},
		}
		acc, err := NewAccord(sfx.fx.spec)
		if err != nil {
			t.Fatalf("NewAccord(sealed): %v", err)
		}
		castSealedVote(t, acc, sfx.fx.release, "release-vote", 2, "sv-1", map[string]BallotPosition{"opt-rem": BallotApprove}, "ok1")
		castSealedVote(t, acc, sfx.fx.sre, "sre-vote", 3, "sv-2", map[string]BallotPosition{"opt-rem": BallotApprove}, "ok2")
		castSealedVote(t, acc, sfx.fx.safety, "safety-vote", 4, "sv-3", map[string]BallotPosition{"opt-rem": BallotApprove}, "ok3")
		head := resolveSealedAccord(t, acc, sfx.tallyKey, sfx.tally, "tally-resolve", 10, "sres-1")

		sealedAuth, err := NewAccordRemediationAuthorization("e2", "e1", "w-dissent", "@coordinator", coordPriv, AccordRemediationProof{
			Bundle: acc.Bundle(), ExpectedAccordID: acc.View().ID, ExpectedHead: head, Task: remTask,
		})
		if err != nil {
			t.Fatalf("NewAccordRemediationAuthorization(sealed): %v", err)
		}
		baseActors := []ActorIdentity{
			makeCausalActor(t, "w1", "hydrogen", "conv-sw1", "", ""),
			makeCausalActor(t, "w-dissent", "opus", "conv-swd", "", ""),
			makeCausalActor(t, "v-fresh", "gemini", "conv-svf", "", ""),
			makeCausalActor(t, "decider", "sonnet", "conv-sdec", "", ""),
			{ID: "@coordinator", PubKey: coordPub, ModelFamily: "gemini", ConvID: "conv-scoord", IsCoordinator: true},
		}
		e2 := StageArtifactEvent{
			StageID: "e2", Generation: 2, WorkerID: "w-dissent",
			ParentStageIDs: []string{"e1"}, Reviewers: []string{"v-fresh"}, Deciders: []string{"decider"},
			RemediationAuth: sealedAuth,
		}
		// Unpinned sealed Accord voters rejected!
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: baseActors, Stages: []StageArtifactEvent{baseE1, e2}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("unpinned sealed Accord voters err = %v, want ErrDissentSeizeViolation", err)
		}
		// Pinned clean non-tainted sealed Accord voters PASS!
		pinnedActors := append(slices.Clone(baseActors),
			ActorIdentity{ID: "sv-rel", PubKey: sfx.fx.release.pub.Signing, ModelFamily: "gemini", ConvID: "conv-svr"},
			ActorIdentity{ID: "sv-sre", PubKey: sfx.fx.sre.pub.Signing, ModelFamily: "openai", ConvID: "conv-svs"},
			ActorIdentity{ID: "sv-saf", PubKey: sfx.fx.safety.pub.Signing, ModelFamily: "anthropic", ConvID: "conv-svf2"},
		)
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: pinnedActors, Stages: []StageArtifactEvent{baseE1, e2}}); err != nil {
			t.Fatalf("pinned clean sealed Accord remediation expected PASS, got %v", err)
		}
		// Tainted sealed Accord voter (w-dissent holds sfx.fx.sre's key) rejected!
		taintedSealedActors := []ActorIdentity{
			makeCausalActor(t, "w1", "hydrogen", "conv-sw1", "", ""),
			{ID: "w-dissent", PubKey: sfx.fx.sre.pub.Signing, ModelFamily: "opus", ConvID: "conv-swd"},
			makeCausalActor(t, "v-fresh", "gemini", "conv-svf", "", ""),
			makeCausalActor(t, "decider", "sonnet", "conv-sdec", "", ""),
			{ID: "@coordinator", PubKey: coordPub, ModelFamily: "gemini", ConvID: "conv-scoord", IsCoordinator: true},
			{ID: "sv-rel", PubKey: sfx.fx.release.pub.Signing, ModelFamily: "gemini", ConvID: "conv-svr"},
			{ID: "sv-saf", PubKey: sfx.fx.safety.pub.Signing, ModelFamily: "anthropic", ConvID: "conv-svf2"},
		}
		if err := VerifyCausalSoDProof(CausalSoDProofBundle{Actors: taintedSealedActors, Stages: []StageArtifactEvent{baseE1, e2}}); !errors.Is(err, ErrDissentSeizeViolation) {
			t.Fatalf("tainted sealed Accord voter err = %v, want ErrDissentSeizeViolation", err)
		}
	})
}

func TestCausalSoDBitsetMultiWordAndIncrementalAdmit(t *testing.T) {
	t.Parallel()
	const numActors = 75 // >64 actors to exercise multi-word []uint64 bitset boundaries
	g := NewEmptyCausalSoDGraph(CausalSoDPolicy{RequireCrossFamilyAllStages: true})

	families := []string{"hydrogen", "opus", "sonnet", "gemini"}
	for i := 0; i < numActors; i++ {
		forkSrc := ""
		if i == 70 {
			forkSrc = "conv-063" // actor-070 shares fork lineage with actor-063 across word boundary
		}
		if err := g.RegisterActor(makeCausalActor(t, fmt.Sprintf("actor-%03d", i), families[i%len(families)], fmt.Sprintf("conv-%03d", i), forkSrc, "")); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.AddStage(StageArtifactEvent{StageID: "s1", Generation: 1}); err != nil {
		t.Fatal(err)
	}
	if err := g.AddStage(StageArtifactEvent{StageID: "s2", Generation: 1, ParentStageIDs: []string{"s1"}, TaintPropagating: true}); err != nil {
		t.Fatal(err)
	}
	// Prime compiled snapshot before incremental admits.
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}

	// Admit actor-063 (word 0, bit 63) as worker on s1.
	if err := g.AdmitStageAction("s1", "actor-063", StageRoleWorker); err != nil {
		t.Fatalf("AdmitStageAction worker s1: %v", err)
	}
	// Self-review and fork-tainted review across word boundary (actor-070, word 1, bit 6) must fail.
	if err := g.AdmitStageAction("s1", "actor-063", StageRoleReviewer); !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("expected ErrCausalSoDViolation on self-review, got %v", err)
	}
	if err := g.AdmitStageAction("s1", "actor-070", StageRoleReviewer); !errors.Is(err, ErrForkTaintViolation) {
		t.Fatalf("expected ErrForkTaintViolation on fork-tainted actor-070, got %v", err)
	}
	// Same family ("gemini", index 67 % 4 == 3 == 63 % 4) must fail cross-family check.
	if err := g.AdmitStageAction("s1", "actor-067", StageRoleReviewer); !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("expected cross-family rejection for actor-067, got %v", err)
	}
	// Taint-propagating s2 must also reject actor-070 as reviewer/decider.
	if err := g.AdmitStageAction("s2", "actor-070", StageRoleDecider); !errors.Is(err, ErrForkTaintViolation) {
		t.Fatalf("expected ErrForkTaintViolation on taint-propagating s2 decider, got %v", err)
	}

	// Clean reviewer (actor-064, word 1, bit 0, family "hydrogen") and decider (actor-065, "opus") succeed.
	if err := g.AdmitStageAction("s1", "actor-064", StageRoleReviewer); err != nil {
		t.Fatalf("AdmitStageAction clean reviewer actor-064: %v", err)
	}
	if err := g.AdmitStageAction("s1", "actor-065", StageRoleDecider); err != nil {
		t.Fatalf("AdmitStageAction clean decider actor-065: %v", err)
	}
	if err := g.AdmitStageAction("s2", "actor-066", StageRoleWorker); err != nil {
		t.Fatalf("AdmitStageAction clean worker s2: %v", err)
	}
	if err := g.AdmitStageAction("s2", "actor-068", StageRoleReviewer); err != nil {
		t.Fatalf("AdmitStageAction clean reviewer s2: %v", err)
	}
	// Adding actor-064 as delegator on s1 after already being reviewer on s1 must fail cleanly without mutating.
	if err := g.AdmitStageAction("s1", "actor-064", StageRoleDelegator); !errors.Is(err, ErrCausalSoDViolation) {
		t.Fatalf("expected ErrCausalSoDViolation adding reviewer as delegator, got %v", err)
	}
	if err := g.Validate(); err != nil {
		t.Fatalf("graph validation after rejected admit failed: %v", err)
	}
	writers, err := g.CausalWriters("s2")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(writers, "actor-063") || !slices.Contains(writers, "actor-070") || !slices.Contains(writers, "actor-066") {
		t.Fatalf("unexpected CausalWriters(s2): %v", writers)
	}
}
