package nex

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCausalSoDPreparedValidatorParity(t *testing.T) {
	t.Parallel()
	w1, _ := NewIdentity()
	w1p, _ := w1.Public()
	r1, _ := NewIdentity()
	r1p, _ := r1.Public()
	r1Fork, _ := NewIdentity()
	r1ForkP, _ := r1Fork.Public()
	dec, _ := NewIdentity()
	decp, _ := dec.Public()

	g := NewEmptyCausalSoDGraph(CausalSoDPolicy{RequireCrossFamilyAllStages: true})
	_ = g.RegisterActor(ActorIdentity{ID: w1p.ID(), PubKey: w1p.Signing, ModelFamily: "fam-w", ConvID: "conv-w1"})
	_ = g.RegisterActor(ActorIdentity{ID: r1p.ID(), PubKey: r1p.Signing, ModelFamily: "fam-r"})
	_ = g.RegisterActor(ActorIdentity{ID: r1ForkP.ID(), PubKey: r1ForkP.Signing, ModelFamily: "fam-r", ConvID: "conv-r-fork", ForkSourceConvID: "conv-w1", ForkRootConvID: "conv-w1"})
	_ = g.RegisterActor(ActorIdentity{ID: decp.ID(), PubKey: decp.Signing, ModelFamily: "fam-d", IsCoordinator: true})

	spec := ProtocolSpecV3{
		Version:      3,
		ProtocolID:   "sod-parity-proto",
		Participants: []Public{w1p, r1p, r1ForkP, decp},
		Stages: []StageSpec{
			{
				ID:               "s1",
				Kind:             StageKindWork,
				Entry:            true,
				AllowedWorkers:   []string{w1p.ID()},
				AllowedWitnesses: []string{r1p.ID()},
				AllowedDeciders:  []string{decp.ID()},
			},
			{
				ID:               "s2",
				Kind:             StageKindWork,
				Terminal:         true,
				AllowedWorkers:   []string{w1p.ID()},
				AllowedWitnesses: []string{r1p.ID()},
				AllowedDeciders:  []string{decp.ID()},
			},
		},
		Transitions: []TransitionRule{{From: "s1", To: "s2", Condition: TransitionAlways}},
		ReviewPolicy: GradedReviewPolicy{
			MaxAllowedMajor: 0,
			BlockOnCritical: true,
			MinAverageScore: 0.5,
		},
	}

	rawVal := NewCausalSoDValidator(g)
	prepVal := rawVal.PrepareSoD(spec)

	actions := []SoDAction{
		{ProtocolID: spec.ProtocolID, StageID: "s1", ActorID: w1p.ID(), Role: "worker", ModelFamily: "fam-w"},
		{ProtocolID: spec.ProtocolID, StageID: "s1", ActorID: r1p.ID(), Role: "witness", ModelFamily: "fam-r"},
		{ProtocolID: spec.ProtocolID, StageID: "s2", ActorID: decp.ID(), Role: "decider"},
		// Self-review must fail identically.
		{ProtocolID: spec.ProtocolID, StageID: "s1", ActorID: w1p.ID(), Role: "witness", ModelFamily: "fam-r"},
		// Fork taint must fail with ErrForkTaintViolation identically.
		{ProtocolID: spec.ProtocolID, StageID: "s2", ActorID: r1ForkP.ID(), Role: "witness", ModelFamily: "fam-r"},
		// Model family spoofing must fail identically.
		{ProtocolID: spec.ProtocolID, StageID: "s1", ActorID: r1p.ID(), Role: "witness", ModelFamily: "fam-spoof"},
		// Unregistered actor & unknown stage must fail identically.
		{ProtocolID: spec.ProtocolID, StageID: "s1", ActorID: "unknown-actor", Role: "witness"},
		{ProtocolID: spec.ProtocolID, StageID: "missing-stage", ActorID: r1p.ID(), Role: "witness"},
		// Same-family reviewer collision with worker must fail.
		{ProtocolID: spec.ProtocolID, StageID: "s1", ActorID: r1p.ID(), Role: "worker"},
	}

	for i, act := range actions {
		wantErr := rawVal.ValidateSoD(spec, act)
		gotErr := prepVal.ValidateSoD(spec, act)
		if (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("case %d (%+v): rawErr=%v prepErr=%v", i, act, wantErr, gotErr)
		}
		if errors.Is(wantErr, ErrForkTaintViolation) != errors.Is(gotErr, ErrForkTaintViolation) {
			t.Fatalf("case %d ErrForkTaintViolation mismatch: raw=%v prep=%v", i, wantErr, gotErr)
		}
		if errors.Is(wantErr, ErrCausalSoDViolation) != errors.Is(gotErr, ErrCausalSoDViolation) {
			t.Fatalf("case %d ErrCausalSoDViolation mismatch: raw=%v prep=%v", i, wantErr, gotErr)
		}
	}
}

func TestReplicatedAuthorityLogWALPersistenceAndRecovery(t *testing.T) {
	t.Parallel()
	ids := make([]Identity, 4)
	pubs := make([]Public, 4)
	for i := range 4 {
		id, _ := NewIdentity()
		pub, _ := id.Public()
		ids[i], pubs[i] = id, pub
	}
	set, _ := NewAuthoritySetFromPublics(pubs)
	signers, _ := SignersFromIdentities(ids)
	cfg := AuthorityClusterConfig{
		ClusterID:   "wal-test-cluster",
		Mode:        QuorumBFT,
		Authorities: set,
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}

	logDir := filepath.Join(t.TempDir(), "authlog")
	log, err := OpenReplicatedAuthorityLog(logDir, key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Unix(1700000000, 0).UTC()
	makePayload := func(i int) CheckpointPayload {
		objID := hex.EncodeToString(make([]byte, 32))
		b := []byte(objID)
		b[0] = byte('a' + (i % 6))
		b[1] = byte('0' + (i % 10))
		return CheckpointPayload{
			Domain:      CheckpointProtocol,
			Entries:     []StateRootEntry{{Domain: CheckpointProtocol, ObjectID: string(b), Head: Hash(fmt.Sprintf("h-%d", i))}},
			SummaryHash: Hash(fmt.Sprintf("s-%d", i)),
		}
	}

	// Commit 8 checkpoints -> 1 in .nex, 7 in .wal.
	for i := 0; i < 8; i++ {
		if _, err := log.CommitCheckpoint(makePayload(i), signers, ts.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
	}
	nexMatches, err := filepath.Glob(filepath.Join(logDir, "*.nex"))
	if err != nil || len(nexMatches) != 1 {
		t.Fatalf("expected exactly 1 *.nex file, got %v (err=%v)", nexMatches, err)
	}
	walPath := authorityLogWALPath(log.store, log.storeID)
	if _, err := os.Stat(walPath); err != nil {
		t.Fatalf("expected WAL file %s: %v", walPath, err)
	}

	// Reopen and append 4 more checkpoints -> tests walCreated continuity & seq index consistency.
	reopened, err := OpenReplicatedAuthorityLog(logDir, key, cfg)
	if err != nil {
		t.Fatalf("reopen(8): %v", err)
	}
	if len(reopened.Checkpoints()) != 8 || reopened.StateRoot() != log.StateRoot() {
		t.Fatalf("reopen(8) mismatch: len=%d", len(reopened.Checkpoints()))
	}
	for i := 8; i < 12; i++ {
		if _, err := reopened.CommitCheckpoint(makePayload(i), signers, ts.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("commit %d after reopen: %v", i, err)
		}
	}
	reopened2, err := OpenReplicatedAuthorityLog(logDir, key, cfg)
	if err != nil {
		t.Fatalf("reopen(12): %v", err)
	}
	if len(reopened2.Checkpoints()) != 12 || reopened2.StateRoot() != reopened.StateRoot() {
		t.Fatalf("reopen(12) mismatch: len=%d", len(reopened2.Checkpoints()))
	}

	// Legacy .nex-only backward compatibility: write full slice into .nex and remove .wal, reopen & append.
	legacyDir := filepath.Join(t.TempDir(), "legacy-authlog")
	memLog, _ := NewReplicatedAuthorityLog(mustNewAuthorityCluster(t, cfg))
	for i := 0; i < 3; i++ {
		if _, err := memLog.CommitCheckpoint(makePayload(i), signers, ts.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	legacyLog, err := OpenReplicatedAuthorityLog(legacyDir, key, cfg)
	if err != nil {
		t.Fatal(err)
	}
	legacyRec := storedAuthorityLog{
		Version:          authorityLogStoreVersion,
		ClusterID:        cfg.ClusterID,
		Mode:             cfg.Mode,
		AuthoritySetHash: legacyLog.authoritySetHash,
		Checkpoints:      memLog.Checkpoints(),
	}
	if err := legacyLog.store.write(legacyLog.storeID, legacyRec); err != nil {
		t.Fatal(err)
	}
	reLegacy, err := OpenReplicatedAuthorityLog(legacyDir, key, cfg)
	if err != nil {
		t.Fatalf("open legacy .nex-only store: %v", err)
	}
	if len(reLegacy.Checkpoints()) != 3 {
		t.Fatalf("legacy checkpoints len = %d, want 3", len(reLegacy.Checkpoints()))
	}
	if _, err := reLegacy.CommitCheckpoint(makePayload(3), signers, ts.Add(3*time.Second)); err != nil {
		t.Fatalf("append after legacy open: %v", err)
	}
	reLegacy2, err := OpenReplicatedAuthorityLog(legacyDir, key, cfg)
	if err != nil || len(reLegacy2.Checkpoints()) != 4 {
		t.Fatalf("reopen after legacy+WAL append: len=%d err=%v", len(reLegacy2.Checkpoints()), err)
	}

	// Crash/tamper safety: corrupted WAL bit, truncated WAL frame, trailing bytes, missing .nex -> ErrCorruptStore.
	walBytes, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatal(err)
	}
	corruptBit := append([]byte(nil), walBytes...)
	corruptBit[len(corruptBit)-1] ^= 0xff
	if err := os.WriteFile(walPath, corruptBit, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReplicatedAuthorityLog(logDir, key, cfg); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("corrupt WAL bit err = %v, want ErrCorruptStore", err)
	}

	if err := os.WriteFile(walPath, walBytes[:len(walBytes)-5], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReplicatedAuthorityLog(logDir, key, cfg); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("truncated WAL frame err = %v, want ErrCorruptStore", err)
	}

	if err := os.WriteFile(walPath, append(append([]byte(nil), walBytes...), 0xaa, 0xbb), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReplicatedAuthorityLog(logDir, key, cfg); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("trailing garbage WAL err = %v, want ErrCorruptStore", err)
	}

	// Restore valid WAL, remove .nex -> orphan WAL must return ErrCorruptStore.
	if err := os.WriteFile(walPath, walBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(nexMatches[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReplicatedAuthorityLog(logDir, key, cfg); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("orphan WAL without .nex err = %v, want ErrCorruptStore", err)
	}
}

func mustNewAuthorityCluster(t *testing.T, cfg AuthorityClusterConfig) *AuthorityCluster {
	t.Helper()
	c, err := NewAuthorityCluster(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var _ = ed25519.PublicKeySize
