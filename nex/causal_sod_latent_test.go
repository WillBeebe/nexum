package nex

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestCausalSoD_LatentTaintBlocksOversightTransitively(t *testing.T) {
	w1 := makeCausalActor(t, "w1", "fam-a", "conv-w1", "", "")
	w2 := makeCausalActor(t, "w2", "fam-a", "conv-w2", "", "")
	rLatent := makeCausalActor(t, "r-latent", "fam-b", "conv-rl", "", "")
	rClean := makeCausalActor(t, "r-clean", "fam-b", "conv-rc", "", "")
	decLatent := makeCausalActor(t, "d-latent", "fam-c", "conv-dl", "", "")
	decClean := makeCausalActor(t, "d-clean", "fam-c", "conv-dc", "", "")

	g, err := NewCausalSoDGraph([]ActorIdentity{w1, w2, rLatent, rClean, decLatent, decClean}, []StageArtifactEvent{
		{StageID: "s1", Generation: 1, WorkerID: "w1"},
	}, nil)
	if err != nil {
		t.Fatalf("NewCausalSoDGraph: %v", err)
	}

	// Transitive latent chain: w1 --lt1-- w2 --lt2-- r-latent; w2 --lt3-- d-latent.
	if err := g.RecordLatentTaint("w1", "w2", "lt-coalition-1"); err != nil {
		t.Fatalf("RecordLatentTaint lt1: %v", err)
	}
	if err := g.RecordLatentTaint("w1", "w2", "lt-coalition-1"); err != nil {
		t.Fatalf("RecordLatentTaint idempotent: %v", err)
	}
	if err := g.RecordLatentTaint("w2", "r-latent", "lt-coalition-2"); err != nil {
		t.Fatalf("RecordLatentTaint lt2: %v", err)
	}
	if err := g.RecordLatentTaint("w2", "d-latent", "lt-coalition-3"); err != nil {
		t.Fatalf("RecordLatentTaint lt3: %v", err)
	}

	if !g.AreLatentTainted("w1", "r-latent") {
		t.Fatal("expected w1 and r-latent to be transitively latent-tainted")
	}
	if !g.AreForkTainted("w1", "r-latent") {
		t.Fatal("expected AreForkTainted to include latent taint equivalence class")
	}
	if g.AreLatentTainted("w1", "r-clean") {
		t.Fatal("clean reviewer must not be latent-tainted")
	}

	// Reviewer blocked with all three sentinel errors (backwards compatible with ErrForkTaintViolation).
	err = g.AdmitStageAction("s1", "r-latent", StageRoleReviewer)
	if !errors.Is(err, ErrCausalSoDViolation) || !errors.Is(err, ErrForkTaintViolation) || !errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected ErrLatentTaintViolation for r-latent, got %v", err)
	}
	// Clean reviewer and decider pass, and incremental fast path still blocks d-latent.
	if err := g.AdmitStageAction("s1", "r-clean", StageRoleReviewer); err != nil {
		t.Fatalf("AdmitStageAction r-clean: %v", err)
	}
	err = g.AdmitStageAction("s1", "d-latent", StageRoleDecider)
	if !errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected ErrLatentTaintViolation for d-latent (incremental path), got %v", err)
	}
	if err := g.AdmitStageAction("s1", "d-clean", StageRoleDecider); err != nil {
		t.Fatalf("AdmitStageAction d-clean: %v", err)
	}

	// Offline JSON round-trip preserves latent taint proof.
	bundle, err := g.ExportProofBundle()
	if err != nil {
		t.Fatalf("ExportProofBundle: %v", err)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	var decoded CausalSoDProofBundle
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal bundle: %v", err)
	}
	if err := VerifyCausalSoDProof(decoded); err != nil {
		t.Fatalf("VerifyCausalSoDProof clean bundle: %v", err)
	}
	decoded.Stages[0].Reviewers = append(decoded.Stages[0].Reviewers, "r-latent")
	if err := VerifyCausalSoDProof(decoded); !errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected offline VerifyCausalSoDProof to reject r-latent with ErrLatentTaintViolation, got %v", err)
	}
}

func TestCausalSoD_LatentNamespaceAndForkDistinction(t *testing.T) {
	// A ConvID equal to another actor's LatentTaintID must NOT collide.
	w1 := makeCausalActor(t, "w1", "fam-a", "shared-token-id", "", "")
	rOther := makeCausalActor(t, "r-other", "fam-b", "conv-ro", "", "")
	rOther.LatentTaintIDs = []string{"shared-token-id"}
	rFork := makeCausalActor(t, "r-fork", "fam-b", "conv-rf", "shared-token-id", "shared-token-id")
	dec := makeCausalActor(t, "dec", "fam-c", "conv-dec", "", "")

	g, err := NewCausalSoDGraph([]ActorIdentity{w1, rOther, rFork, dec}, []StageArtifactEvent{
		{StageID: "s1", Generation: 1, WorkerID: "w1", Deciders: []string{"dec"}},
	}, nil)
	if err != nil {
		t.Fatalf("NewCausalSoDGraph: %v", err)
	}
	if g.AreForkTainted("w1", "r-other") || g.AreLatentTainted("w1", "r-other") {
		t.Fatal("ConvID and LatentTaintID namespaces collided")
	}
	if err := g.AdmitStageAction("s1", "r-other", StageRoleReviewer); err != nil {
		t.Fatalf("expected r-other to be allowed, got %v", err)
	}
	// Plain fork without shared latent taint must NOT report ErrLatentTaintViolation.
	if g.AreLatentTainted("w1", "r-fork") {
		t.Fatal("plain fork must not report AreLatentTainted")
	}
	err = g.AdmitStageAction("s1", "r-fork", StageRoleReviewer)
	if !errors.Is(err, ErrForkTaintViolation) || errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected pure ErrForkTaintViolation without ErrLatentTaintViolation, got %v", err)
	}
}

func TestCausalSoD_LatentTaintRejectsRemediationReviewerAndBadInputs(t *testing.T) {
	coordPub, coordPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	coord := ActorIdentity{ID: "coordinator", PubKey: coordPub, IsCoordinator: true, ModelFamily: "fam-c"}
	w1 := makeCausalActor(t, "w1", "fam-a", "conv-w1", "", "")
	r1 := makeCausalActor(t, "r1", "fam-b", "conv-r1", "", "")
	rTainted := makeCausalActor(t, "r-tainted", "fam-d", "conv-rt", "", "")
	rTainted.LatentTaintIDs = []string{"unrelated-coalition"}
	rFresh := makeCausalActor(t, "r-fresh", "fam-d", "conv-rfresh", "", "")

	g, err := NewCausalSoDGraph([]ActorIdentity{coord, w1, r1, rTainted, rFresh}, []StageArtifactEvent{
		{StageID: "s1", Generation: 1, WorkerID: "w1", Reviewers: []string{"r1"}, BlockingDissenters: []string{"r1"}},
	}, nil)
	if err != nil {
		t.Fatalf("NewCausalSoDGraph: %v", err)
	}

	auth := RemediationAuthorization{
		TargetStageID:      "s2",
		FromStageID:        "s1",
		AuthorizedWorkerID: "r1",
		Kind:               "coordinator",
		AuthorizerID:       "coordinator",
		AuthorizerPub:      coordPub,
	}
	if err := SignRemediationAuthorization(coordPriv, &auth); err != nil {
		t.Fatalf("SignRemediationAuthorization: %v", err)
	}
	targetBad := StageArtifactEvent{StageID: "s2", Generation: 2, Reviewers: []string{"r-tainted"}}
	if err := g.AuthorizeRemediationTransition("s1", &targetBad, auth); !errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected latent-tainted remediation reviewer rejection, got %v", err)
	}
	targetOK := StageArtifactEvent{StageID: "s2", Generation: 2, Reviewers: []string{"r-fresh"}}
	if err := g.AuthorizeRemediationTransition("s1", &targetOK, auth); err != nil {
		t.Fatalf("expected fresh remediation reviewer to pass, got %v", err)
	}

	// Input validation & cap checks.
	if err := g.RecordLatentTaint("w1", "r1", ""); !errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected empty taint ID error, got %v", err)
	}
	if err := g.RecordLatentTaint("w1", "r1", "bad\nid"); !errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected control-char taint ID error, got %v", err)
	}
	if err := g.RecordLatentTaint("missing", "r1", "lt-ok"); !errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected missing actor error, got %v", err)
	}
	for i := 0; i < maxActorLatentTaintIDs; i++ {
		if err := g.RecordLatentTaint("w1", "w1", fmt.Sprintf("lt-%02d", i)); err != nil {
			t.Fatalf("RecordLatentTaint %d: %v", i, err)
		}
	}
	if err := g.RecordLatentTaint("w1", "w1", "lt-overflow"); !errors.Is(err, ErrLatentTaintViolation) {
		t.Fatalf("expected taint ID cap error, got %v", err)
	}
}
