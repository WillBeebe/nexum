package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type nexAuthFixture struct {
	ids     []Identity
	pubs    []Public
	set     AuthoritySet
	signers map[string]ed25519.PrivateKey
}

func makeNexAuthorityFixture(t *testing.T, n int) nexAuthFixture {
	t.Helper()
	ids := make([]Identity, n)
	pubs := make([]Public, n)
	for i := 0; i < n; i++ {
		id, err := NewIdentity()
		if err != nil {
			t.Fatalf("NewIdentity: %v", err)
		}
		pub, err := id.Public()
		if err != nil {
			t.Fatalf("Identity.Public: %v", err)
		}
		ids[i] = id
		pubs[i] = pub
	}
	set, err := NewAuthoritySetFromPublics(pubs)
	if err != nil {
		t.Fatalf("NewAuthoritySetFromPublics: %v", err)
	}
	signers, err := SignersFromIdentities(ids)
	if err != nil {
		t.Fatalf("SignersFromIdentities: %v", err)
	}
	return nexAuthFixture{ids: ids, pubs: pubs, set: set, signers: signers}
}

func pickNexSigners(set AuthoritySet, all map[string]ed25519.PrivateKey, indices ...int) map[string]ed25519.PrivateKey {
	out := make(map[string]ed25519.PrivateKey, len(indices))
	for _, idx := range indices {
		id := set.Members[idx].ID
		out[id] = all[id]
	}
	return out
}

func makeTestProtocolStoreObject(t *testing.T, dir string, key []byte) (*ProtocolStore, string, ProtocolView) {
	t.Helper()
	ps, err := OpenProtocolStore(dir, key)
	if err != nil {
		t.Fatalf("OpenProtocolStore: %v", err)
	}
	owner, _ := NewIdentity()
	worker, _ := NewIdentity()
	witness, _ := NewIdentity()
	ownerPub, _ := owner.Public()
	workerPub, _ := worker.Public()
	witnessPub, _ := witness.Public()
	scope := "authority-cluster/protocol-check"
	grant := func(id, actor string, perms ...ProtocolPermission) RoleGrant {
		return RoleGrant{
			ID: id, Actor: actor, Label: id, Scope: scope, Permissions: perms,
			ExpiresAtHeight: 40, LimitsHash: Hash("limits:" + id), EvidenceObligation: Hash("ev:" + id),
		}
	}
	spec := ProtocolSpec{
		Version: ProtocolVersionV2, Nonce: "ac-proto-1", Purpose: "Anchor protocol state root",
		IntendedOutcome: "Verified protocol checkpoint", Scope: scope,
		SpecificationHash: Hash("spec"), AcceptanceHash: Hash("accept"), FailurePolicyHash: Hash("fail"),
		Initiator: ownerPub.ID(), Participants: []Public{ownerPub, workerPub, witnessPub},
		Roles: []RoleGrant{
			grant("owner", ownerPub.ID(), PermitCommit, PermitDecide, PermitReturn),
			grant("worker", workerPub.ID(), PermitWork, PermitReturn),
			grant("witness", witnessPub.ID(), PermitReview),
		},
		WorkByHeight: 20, ReturnByHeight: 40, RequiredWitnesses: []string{witnessPub.ID()},
		DissentPolicy: "block_fast", MaxEvents: 32,
		Return: ReturnRequirements{
			SuccessArtifacts: []string{"report"}, FailureArtifacts: []string{"failure"},
			AllowedDisposition: []string{"continue", "retry", "refuse"}, AllowSuccessors: true,
		},
	}
	pid, err := ps.Create(spec)
	if err != nil {
		t.Fatalf("ProtocolStore.Create: %v", err)
	}
	view, err := ps.View(pid)
	if err != nil {
		t.Fatalf("ProtocolStore.View: %v", err)
	}
	return ps, pid, view
}

func makeTestAccordStoreObject(t *testing.T, dir string, key []byte) (*AccordStore, string, AccordView) {
	t.Helper()
	as, err := OpenAccordStore(dir, key)
	if err != nil {
		t.Fatalf("OpenAccordStore: %v", err)
	}
	a1, _ := NewIdentity()
	a2, _ := NewIdentity()
	p1, _ := a1.Public()
	p2, _ := a2.Public()
	scope := "authority-cluster/accord-check"
	spec := AccordSpec{
		Version: AccordVersion, Nonce: "ac-accord-1", Purpose: "Anchor accord state root",
		Scope: scope, PolicyHash: Hash("accord-policy"),
		Participants: []Public{p1, p2},
		Roles: []AccordRoleGrant{
			{ID: "r1", Actor: p1.ID(), Scope: scope, Permissions: []AccordPermission{AccordPermitVote, AccordPermitResolve}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: Hash("l1")},
			{ID: "r2", Actor: p2.ID(), Scope: scope, Permissions: []AccordPermission{AccordPermitVote, AccordPermitResolve}, Weight: 1, ExpiresAtHeight: 40, LimitsHash: Hash("l2")},
		},
		Options: []AccordOption{
			{ID: "opt-a", Title: "Approve", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: Hash("act-a"), ParametersHash: Hash("param-a")}},
			{ID: "opt-b", Title: "Reject", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: "refuse", ActionHash: Hash("act-b"), ParametersHash: Hash("param-b")}},
		},
		VoteByHeight:    10,
		ResolveByHeight: 40,
		Rules: DecisionRules{
			BallotMode:             BallotApproval,
			MinParticipationCount:  2,
			MinParticipationWeight: 2,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			Veto:                   VetoPolicy{Mode: VetoDisabled},
			TieBreak:               TieBreakLowestPriority,
		},
		MaxEvents: 32,
	}
	aid, err := as.Create(spec)
	if err != nil {
		t.Fatalf("AccordStore.Create: %v", err)
	}
	view, err := as.View(aid)
	if err != nil {
		t.Fatalf("AccordStore.View: %v", err)
	}
	return as, aid, view
}

func makeTestGoalStoreObject(t *testing.T, dir string, key []byte) (*GoalStore, string, GoalPlan) {
	t.Helper()
	gs, err := OpenGoalStore(dir, key)
	if err != nil {
		t.Fatalf("OpenGoalStore: %v", err)
	}
	planner, _ := NewIdentity()
	pub, _ := planner.Public()
	goal := GoalSpec{
		Nonce: "ac-goal-1", Purpose: "Anchor goal plan state root",
		ConstraintsHash: Hash("constraints"), CompletionPolicyHash: Hash("completion"),
		Planners: []Public{pub},
	}
	gid, err := gs.Create(goal)
	if err != nil {
		t.Fatalf("GoalStore.Create: %v", err)
	}
	plan, err := gs.View(gid)
	if err != nil {
		t.Fatalf("GoalStore.View: %v", err)
	}
	return gs, gid, plan
}

func TestAuthorityClusterRaftAndHotStuffBFT(t *testing.T) {
	modes := []struct {
		name       string
		n          int
		mode       QuorumMode
		wantQuorum int
	}{
		{"Raft3", 3, QuorumMajority, 2},
		{"HotStuff4", 4, QuorumBFT, 3},
		{"HotStuff7", 7, QuorumBFT, 5},
	}
	ts := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			fx := makeNexAuthorityFixture(t, tc.n)
			cluster, err := NewAuthorityCluster(AuthorityClusterConfig{
				ClusterID:   "nex-" + tc.name,
				Mode:        tc.mode,
				Authorities: fx.set,
			})
			if err != nil {
				t.Fatalf("NewAuthorityCluster: %v", err)
			}
			if cluster.QuorumSize() != tc.wantQuorum {
				t.Fatalf("QuorumSize = %d, want %d", cluster.QuorumSize(), tc.wantQuorum)
			}

			minorityIdx := make([]int, tc.wantQuorum-1)
			for i := range minorityIdx {
				minorityIdx[i] = i
			}
			if _, err := cluster.CommitWithSigners(
				pickNexSigners(fx.set, fx.signers, minorityIdx...),
				Hash("minor-state"), Hash("minor-payload"), ts,
			); !errors.Is(err, ErrInsufficientQuorum) {
				t.Fatalf("expected ErrInsufficientQuorum for %d/%d signers, got %v", len(minorityIdx), tc.n, err)
			}

			quorumIdx := make([]int, tc.wantQuorum)
			for i := range quorumIdx {
				quorumIdx[i] = i
			}
			c1, err := cluster.CommitWithSigners(
				pickNexSigners(fx.set, fx.signers, quorumIdx...),
				Hash(tc.name+"-s1"), Hash(tc.name+"-p1"), ts,
			)
			if err != nil {
				t.Fatalf("CommitWithSigners(1): %v", err)
			}
			c2, err := cluster.CommitWithSigners(
				pickNexSigners(fx.set, fx.signers, quorumIdx...),
				Hash(tc.name+"-s2"), Hash(tc.name+"-p2"), ts.Add(time.Second),
			)
			if err != nil {
				t.Fatalf("CommitWithSigners(2): %v", err)
			}
			if c2.PrevCommitHash != c1.CommitHash || c2.Height != 2 {
				t.Fatalf("broken chain linkage: height=%d prev=%s want=%s", c2.Height, c2.PrevCommitHash, c1.CommitHash)
			}
			if err := VerifyEpochChain(fx.set, cluster.Commits()); err != nil {
				t.Fatalf("VerifyEpochChain: %v", err)
			}
		})
	}
}

func TestAuthorityClusterCrossViewSafetyAndSignerLocks(t *testing.T) {
	fx := makeNexAuthorityFixture(t, 4)
	cfg := AuthorityClusterConfig{
		ClusterID:   "nex-cross-view-safety",
		Mode:        QuorumBFT,
		Authorities: fx.set,
	}
	r1, err := NewAuthorityCluster(cfg)
	if err != nil {
		t.Fatalf("NewAuthorityCluster(r1): %v", err)
	}
	r2, err := NewAuthorityCluster(cfg)
	if err != nil {
		t.Fatalf("NewAuthorityCluster(r2): %v", err)
	}
	signers := make(map[string]*AuthoritySigner, len(fx.ids))
	for _, id := range fx.ids {
		s, err := NewAuthoritySignerFromIdentity(cfg, id)
		if err != nil {
			t.Fatalf("NewAuthoritySignerFromIdentity: %v", err)
		}
		signers[s.AuthorityID()] = s
	}
	ts := time.Date(2026, 12, 9, 22, 5, 0, 0, time.UTC)

	// View 0: R1 prepares and commits A with {m0, m1, m2}.
	tmplA, err := r1.NextProposal(Hash("nex-state-A"), Hash("nex-payload-A"), ts)
	if err != nil {
		t.Fatalf("NextProposal(A): %v", err)
	}
	propA, err := signers[tmplA.ProposerID].SignProposal(tmplA)
	if err != nil {
		t.Fatalf("SignProposal(A): %v", err)
	}
	if err := r1.SubmitProposal(propA); err != nil {
		t.Fatalf("r1.SubmitProposal(A): %v", err)
	}
	for i := 0; i < 3; i++ {
		id := fx.set.Members[i].ID
		pv, err := signers[id].VotePrepare(propA)
		if err != nil {
			t.Fatalf("VotePrepare: %v", err)
		}
		if _, err := r1.SubmitVote(pv); err != nil {
			t.Fatalf("r1.SubmitVote(prepare): %v", err)
		}
	}
	prepQC, ok := r1.PendingPrepareQC()
	if !ok {
		t.Fatalf("expected PrepareQC(A)")
	}
	var commitA *EpochCommit
	for i := 0; i < 3; i++ {
		id := fx.set.Members[i].ID
		cv, err := signers[id].VoteCommit(prepQC)
		if err != nil {
			t.Fatalf("VoteCommit: %v", err)
		}
		c, err := r1.SubmitVote(cv)
		if err != nil {
			t.Fatalf("r1.SubmitVote(commit): %v", err)
		}
		commitA = c
	}
	if commitA == nil {
		t.Fatalf("expected R1 to commit A")
	}

	// R2 missed commitA -> quorum {m0, m1, m2} signs ViewChangeVotes carrying LockedQC(A).
	vcVotes := make([]ViewChangeVote, 0, 3)
	for i := 0; i < 3; i++ {
		vc, err := signers[fx.set.Members[i].ID].SignViewChange(1)
		if err != nil {
			t.Fatalf("SignViewChange(1): %v", err)
		}
		vcVotes = append(vcVotes, vc)
	}
	if _, err := r2.AdvanceViewWithQuorum(1, vcVotes); err != nil {
		t.Fatalf("r2.AdvanceViewWithQuorum(1): %v", err)
	}
	// R2 MUST reject proposing conflicting B!
	if _, err := r2.NextProposal(Hash("nex-state-B"), Hash("nex-payload-B"), ts.Add(time.Second)); !errors.Is(err, ErrSafetyLockViolation) {
		t.Fatalf("expected ErrSafetyLockViolation on R2 conflicting proposal, got %v", err)
	}
	// Re-proposing locked A via NextLockedProposal converges R2 to the EXACT SAME CommitHash as R1!
	reTmpl, err := r2.NextLockedProposal()
	if err != nil {
		t.Fatalf("r2.NextLockedProposal: %v", err)
	}
	reProp, err := signers[reTmpl.ProposerID].SignProposal(reTmpl)
	if err != nil {
		t.Fatalf("SignProposal(reProp): %v", err)
	}
	if err := r2.SubmitProposal(reProp); err != nil {
		t.Fatalf("r2.SubmitProposal(reProp): %v", err)
	}
	for i := 0; i < 3; i++ {
		pv, err := signers[fx.set.Members[i].ID].VotePrepare(reProp)
		if err != nil {
			t.Fatalf("VotePrepare(reProp): %v", err)
		}
		if _, err := r2.SubmitVote(pv); err != nil {
			t.Fatalf("r2.SubmitVote(prepare): %v", err)
		}
	}
	prepQCv1, _ := r2.PendingPrepareQC()
	var commitAv1 *EpochCommit
	for i := 0; i < 3; i++ {
		cv, err := signers[fx.set.Members[i].ID].VoteCommit(prepQCv1)
		if err != nil {
			t.Fatalf("VoteCommit(reProp): %v", err)
		}
		c, err := r2.SubmitVote(cv)
		if err != nil {
			t.Fatalf("r2.SubmitVote(commit): %v", err)
		}
		commitAv1 = c
	}
	if commitAv1 == nil || commitAv1.CommitHash != commitA.CommitHash {
		t.Fatalf("cross-view convergence failed: r2=%v r1=%s", commitAv1, commitA.CommitHash)
	}
}

func TestAuthorityClusterReplicatedLogProtocolAccordGoal(t *testing.T) {
	fx := makeNexAuthorityFixture(t, 4)
	tmp := t.TempDir()
	key := bytes.Repeat([]byte{0x42}, 32)

	ps, pid, pView := makeTestProtocolStoreObject(t, filepath.Join(tmp, "protocols"), key)
	as, aid, aView := makeTestAccordStoreObject(t, filepath.Join(tmp, "accords"), key)
	gs, gid, gPlan := makeTestGoalStoreObject(t, filepath.Join(tmp, "goals"), key)

	cfg := AuthorityClusterConfig{
		ClusterID:   "nex-replicated-checkpoints",
		Mode:        QuorumBFT,
		Authorities: fx.set,
	}
	logDir := filepath.Join(tmp, "authority-log")
	log, err := OpenReplicatedAuthorityLog(logDir, key, cfg)
	if err != nil {
		t.Fatalf("OpenReplicatedAuthorityLog: %v", err)
	}

	ts := time.Date(2026, 12, 9, 22, 10, 0, 0, time.UTC)
	quorumSigners := pickNexSigners(fx.set, fx.signers, 0, 1, 2)

	cp1, err := log.CommitProtocolStoreHead(ps, pid, quorumSigners, ts)
	if err != nil {
		t.Fatalf("CommitProtocolStoreHead: %v", err)
	}
	cp2, err := log.CommitAccordStoreHead(as, aid, quorumSigners, ts.Add(time.Second))
	if err != nil {
		t.Fatalf("CommitAccordStoreHead: %v", err)
	}
	cp3, err := log.CommitGoalStoreHead(gs, gid, quorumSigners, ts.Add(2*time.Second))
	if err != nil {
		t.Fatalf("CommitGoalStoreHead: %v", err)
	}
	if _, err := log.Cluster().AdvanceView(1); err != nil {
		t.Fatalf("AdvanceView(1): %v", err)
	}
	failoverSigners := pickNexSigners(fx.set, fx.signers, 1, 2, 3)
	cp4, err := log.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointBundle,
		Entries: []StateRootEntry{
			{Domain: CheckpointGoal, ObjectID: gid, Head: Hash("goal-rev-2")},
			{Domain: CheckpointProtocol, ObjectID: pid, Head: Hash("proto-rev-2")},
			{Domain: CheckpointAccord, ObjectID: aid, Head: Hash("accord-rev-2")},
		},
		SummaryHash: Hash("epoch-4-bundle-summary"),
	}, failoverSigners, ts.Add(3*time.Second))
	if err != nil {
		t.Fatalf("CommitCheckpoint(bundle): %v", err)
	}
	if cp4.Commit.View != 1 || cp4.Commit.Height != 4 {
		t.Fatalf("expected cp4 view=1 height=4, got view=%d height=%d", cp4.Commit.View, cp4.Commit.Height)
	}

	if head, ok := log.ObjectHead(CheckpointProtocol, pid); !ok || head != Hash("proto-rev-2") {
		t.Fatalf("unexpected protocol head: %q ok=%v", head, ok)
	}
	if head, ok := log.ObjectHead(CheckpointAccord, aid); !ok || head != Hash("accord-rev-2") {
		t.Fatalf("unexpected accord head: %q ok=%v", head, ok)
	}
	if head, ok := log.ObjectHead(CheckpointGoal, gid); !ok || head != Hash("goal-rev-2") {
		t.Fatalf("unexpected goal head: %q ok=%v", head, ok)
	}
	if err := log.Verify(); err != nil {
		t.Fatalf("log.Verify failed: %v", err)
	}
	if err := VerifyReplicatedCheckpoints(fx.set, log.Checkpoints()); err != nil {
		t.Fatalf("VerifyReplicatedCheckpoints failed: %v", err)
	}
	if cp1.Payload.Entries[0].Head != pView.Head || cp2.Payload.Entries[0].Head != aView.Head || cp3.Payload.Entries[0].Head != gPlan.Head {
		t.Fatalf("checkpoint payloads did not capture live store heads")
	}

	reopened, err := OpenReplicatedAuthorityLog(logDir, key, cfg)
	if err != nil {
		t.Fatalf("reopen OpenReplicatedAuthorityLog: %v", err)
	}
	if reopened.Cluster().Height() != 4 || reopened.StateRoot() != log.StateRoot() {
		t.Fatalf("reopened state mismatch: height=%d root=%s want=%s", reopened.Cluster().Height(), reopened.StateRoot(), log.StateRoot())
	}

	followerCluster, _ := NewAuthorityCluster(cfg)
	followerLog, err := NewReplicatedAuthorityLog(followerCluster)
	if err != nil {
		t.Fatalf("NewReplicatedAuthorityLog: %v", err)
	}
	for _, cp := range log.Checkpoints() {
		if err := followerLog.ApplyCertifiedCheckpoint(cp); err != nil {
			t.Fatalf("ApplyCertifiedCheckpoint(height=%d): %v", cp.Commit.Height, err)
		}
	}
	if followerLog.StateRoot() != log.StateRoot() || followerLog.Cluster().HeadHash() != log.Cluster().HeadHash() {
		t.Fatalf("follower replication diverged from primary")
	}

	tampered := log.Checkpoints()
	tampered[1].Payload.Entries[0].Head = Hash("forged-accord-head")
	if err := VerifyReplicatedCheckpoints(fx.set, tampered); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("expected ErrCheckpointMismatch on tampered payload, got %v", err)
	}

	matches, err := filepath.Glob(filepath.Join(logDir, "*.nex"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 encrypted checkpoint file, got %v (err=%v)", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(matches[0], raw, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := OpenReplicatedAuthorityLog(logDir, key, cfg); !errors.Is(err, ErrCorruptStore) {
		t.Fatalf("expected ErrCorruptStore on corrupted ciphertext, got %v", err)
	}
}

func TestAuthorityClusterLeaderFailoverAndMinorityPartition(t *testing.T) {
	fx := makeNexAuthorityFixture(t, 4)
	cfg := AuthorityClusterConfig{
		ClusterID:   "nex-failover-partition",
		Mode:        QuorumBFT,
		Authorities: fx.set,
	}
	primary, err := NewAuthorityCluster(cfg)
	if err != nil {
		t.Fatalf("NewAuthorityCluster: %v", err)
	}
	partitioned, err := NewAuthorityCluster(cfg)
	if err != nil {
		t.Fatalf("NewAuthorityCluster(partitioned): %v", err)
	}
	ts := time.Date(2026, 12, 9, 22, 15, 0, 0, time.UTC)

	if _, err := partitioned.CommitWithSigners(
		pickNexSigners(fx.set, fx.signers, 0, 1),
		Hash("min-s"), Hash("min-p"), ts,
	); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("expected ErrInsufficientQuorum for 2/4 minority, got %v", err)
	}

	c1, err := primary.CommitWithSigners(
		pickNexSigners(fx.set, fx.signers, 0, 1, 2),
		Hash("maj-s1"), Hash("maj-p1"), ts,
	)
	if err != nil {
		t.Fatalf("primary commit 1: %v", err)
	}

	vcVotes := make([]ViewChangeVote, 0, 3)
	for _, idx := range []int{1, 2, 3} {
		id := fx.set.Members[idx].ID
		v, err := SignViewChangeVote(fx.signers[id], ViewChangeVote{
			ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, NewView: 1,
			CommittedHeight: c1.Height, HeadCommitHash: c1.CommitHash, VoterID: id,
		})
		if err != nil {
			t.Fatalf("SignViewChangeVote: %v", err)
		}
		vcVotes = append(vcVotes, v)
	}
	if _, err := primary.AdvanceViewWithQuorum(1, vcVotes[:2]); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("expected ErrInsufficientQuorum on 2/4 view-change, got %v", err)
	}
	newLeader, err := primary.AdvanceViewWithQuorum(1, vcVotes)
	if err != nil || newLeader.ID != fx.set.Members[1].ID {
		t.Fatalf("AdvanceViewWithQuorum failed: leader=%s err=%v", newLeader.ID, err)
	}

	c2, err := primary.CommitWithSigners(
		pickNexSigners(fx.set, fx.signers, 1, 2, 3),
		Hash("maj-s2"), Hash("maj-p2"), ts.Add(time.Second),
	)
	if err != nil {
		t.Fatalf("primary commit 2: %v", err)
	}

	if err := partitioned.ApplyEpochCommit(c1); err != nil {
		t.Fatalf("partitioned ApplyEpochCommit(c1): %v", err)
	}
	if err := partitioned.ApplyEpochCommit(c2); err != nil {
		t.Fatalf("partitioned ApplyEpochCommit(c2): %v", err)
	}
	if err := VerifyEpochChain(fx.set, partitioned.Commits()); err != nil {
		t.Fatalf("VerifyEpochChain(partitioned): %v", err)
	}
}

func TestAuthorityClusterConcurrentAppendsRace(t *testing.T) {
	fx := makeNexAuthorityFixture(t, 4)
	cluster, err := NewAuthorityCluster(AuthorityClusterConfig{
		ClusterID:   "nex-concurrent-log",
		Mode:        QuorumBFT,
		Authorities: fx.set,
	})
	if err != nil {
		t.Fatalf("NewAuthorityCluster: %v", err)
	}
	log, err := NewReplicatedAuthorityLog(cluster)
	if err != nil {
		t.Fatalf("NewReplicatedAuthorityLog: %v", err)
	}
	signers := pickNexSigners(fx.set, fx.signers, 0, 1, 2)
	baseTS := time.Date(2026, 12, 9, 22, 20, 0, 0, time.UTC)

	const goroutines = 20
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, goroutines)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, err := log.CommitCheckpoint(CheckpointPayload{
				Domain: CheckpointProtocol,
				Entries: []StateRootEntry{
					{
						Domain:   CheckpointProtocol,
						ObjectID: Hash(fmt.Sprintf("proto-obj-%d", idx)),
						Head:     Hash(fmt.Sprintf("proto-head-%d", idx)),
					},
				},
			}, signers, baseTS.Add(time.Duration(idx)*time.Millisecond))
			errs[idx] = err
		}(i)
	}

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for k := 0; k < 8; k++ {
				_ = log.StateRoot()
				_, _ = log.LatestCheckpoint()
				if err := log.Verify(); err != nil {
					t.Errorf("concurrent log.Verify failed: %v", err)
				}
			}
		}()
	}

	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent CommitCheckpoint[%d] failed: %v", i, err)
		}
	}
	if log.Cluster().Height() != goroutines {
		t.Fatalf("expected height %d, got %d", goroutines, log.Cluster().Height())
	}
	if err := VerifyReplicatedCheckpoints(fx.set, log.Checkpoints()); err != nil {
		t.Fatalf("VerifyReplicatedCheckpoints failed: %v", err)
	}
}

func TestEpochCommitOfflineVerificationAndAdversarialRejections(t *testing.T) {
	fx := makeNexAuthorityFixture(t, 4)
	cluster, err := NewAuthorityCluster(AuthorityClusterConfig{
		ClusterID:   "nex-offline-verify",
		Mode:        QuorumBFT,
		Authorities: fx.set,
	})
	if err != nil {
		t.Fatalf("NewAuthorityCluster: %v", err)
	}
	ts := time.Date(2026, 12, 9, 22, 25, 0, 0, time.UTC)
	c1, err := cluster.CommitWithSigners(pickNexSigners(fx.set, fx.signers, 0, 1, 2), Hash("s1"), Hash("p1"), ts)
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	c2, err := cluster.CommitWithSigners(pickNexSigners(fx.set, fx.signers, 0, 1, 3), Hash("s2"), Hash("p2"), ts.Add(time.Second))
	if err != nil {
		t.Fatalf("c2: %v", err)
	}

	if err := VerifyEpochCommit(fx.set, c1); err != nil {
		t.Fatalf("VerifyEpochCommit(c1): %v", err)
	}
	if err := VerifyEpochChain(fx.set, []EpochCommit{c1, c2}); err != nil {
		t.Fatalf("VerifyEpochChain: %v", err)
	}

	forged := c1.Clone()
	forged.Signatures[0].Signature[5] ^= 0x80
	if err := VerifyEpochCommit(fx.set, forged); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}

	dup := c1.Clone()
	dup.Signatures[2] = dup.Signatures[0]
	if err := VerifyEpochCommit(fx.set, dup); !errors.Is(err, ErrDuplicateSigner) {
		t.Fatalf("expected ErrDuplicateSigner, got %v", err)
	}

	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	prepCopy := c1.PrepareQC.Clone()
	prepHash, _ := prepCopy.Hash()
	rogueVote, err := SignConsensusVote(roguePriv, ConsensusVote{
		ClusterID: c1.ClusterID, QuorumMode: c1.QuorumMode, Phase: PhaseCommit,
		View: c1.View, Height: c1.Height, PrevCommitHash: c1.PrevCommitHash,
		StateRoot: c1.StateRoot, PayloadHash: c1.PayloadHash, TimestampUTC: c1.TimestampUTC,
		JustifyView: c1.View, JustifyQCHash: prepHash, JustifyQC: &prepCopy, VoterID: "rogue-authority",
	})
	if err != nil {
		t.Fatalf("SignConsensusVote(rogue): %v", err)
	}
	unk := c1.Clone()
	unk.Signatures[2] = AuthoritySignature{AuthorityID: "rogue-authority", Signature: rogueVote.Signature}
	if err := VerifyEpochCommit(fx.set, unk); !errors.Is(err, ErrUnknownAuthority) {
		t.Fatalf("expected ErrUnknownAuthority, got %v", err)
	}

	// Unauthenticated self-attested JustifyView/JustifyQCHash on PrepareQC MUST be rejected offline!
	fakeJustify := c1.Clone()
	fakeJustify.PrepareQC.JustifyView = 0
	fakeJustify.PrepareQC.JustifyQCHash = Hash("fake-justify-qc")
	fakeJustify.PrepareQC.JustifyQC = nil
	if err := VerifyEpochCommit(fx.set, fakeJustify); !errors.Is(err, ErrInvalidEpochCommit) {
		t.Fatalf("expected ErrInvalidEpochCommit for unauthenticated JustifyQCHash, got %v", err)
	}

	brokenC2 := c2.Clone()
	brokenC2.PrevCommitHash = Hash("wrong-prev")
	if err := VerifyEpochChain(fx.set, []EpochCommit{c1, brokenC2}); err == nil {
		t.Fatalf("expected broken chain to be rejected")
	}
}

func TestEquivocationDetectionAndSlashingProofs(t *testing.T) {
	fx := makeNexAuthorityFixture(t, 4)
	cluster, err := NewAuthorityCluster(AuthorityClusterConfig{
		ClusterID:   "nex-equivocation",
		Mode:        QuorumBFT,
		Authorities: fx.set,
	})
	if err != nil {
		t.Fatalf("NewAuthorityCluster: %v", err)
	}
	ts := time.Date(2026, 12, 9, 22, 30, 0, 0, time.UTC)

	tmpl, err := cluster.NextProposal(Hash("state-good"), Hash("payload-good"), ts)
	if err != nil {
		t.Fatalf("NextProposal: %v", err)
	}
	prop, err := SignConsensusProposal(fx.signers[tmpl.ProposerID], tmpl)
	if err != nil {
		t.Fatalf("SignConsensusProposal: %v", err)
	}
	if err := cluster.SubmitProposal(prop); err != nil {
		t.Fatalf("SubmitProposal: %v", err)
	}

	byzID := fx.set.Members[3].ID
	vGood, err := NewConsensusVoteFromProposal(byzID, fx.signers[byzID], prop)
	if err != nil {
		t.Fatalf("NewConsensusVoteFromProposal: %v", err)
	}
	if c, err := cluster.SubmitVote(vGood); err != nil || c != nil {
		t.Fatalf("vGood SubmitVote: commit=%v err=%v", c, err)
	}

	vEvil, err := SignConsensusVote(fx.signers[byzID], ConsensusVote{
		ClusterID: prop.ClusterID, QuorumMode: prop.QuorumMode, Phase: PhasePrepare,
		View: prop.View, Height: prop.Height, PrevCommitHash: prop.PrevCommitHash,
		StateRoot: prop.StateRoot, PayloadHash: Hash("payload-evil"), TimestampUTC: prop.TimestampUTC,
		VoterID: byzID,
	})
	if err != nil {
		t.Fatalf("SignConsensusVote(evil): %v", err)
	}
	_, err = cluster.SubmitVote(vEvil)
	if !errors.Is(err, ErrEquivocation) {
		t.Fatalf("expected ErrEquivocation, got %v", err)
	}
	var eqErr *EquivocationError
	if !errors.As(err, &eqErr) {
		t.Fatalf("expected *EquivocationError, got %T", err)
	}
	if err := VerifyEquivocation(fx.set, eqErr.Evidence); err != nil {
		t.Fatalf("VerifyEquivocation failed: %v", err)
	}

	// Cross-view lock violation slashing via DetectConflictingCommits!
	r1, _ := NewAuthorityCluster(AuthorityClusterConfig{ClusterID: "nex-lock-slash", Mode: QuorumBFT, Authorities: fx.set})
	r2, _ := NewAuthorityCluster(AuthorityClusterConfig{ClusterID: "nex-lock-slash", Mode: QuorumBFT, Authorities: fx.set})
	_, _ = r2.AdvanceView(1)
	commitA, err := r1.CommitWithSigners(pickNexSigners(fx.set, fx.signers, 0, 1, 2), Hash("sA"), Hash("pA"), ts)
	if err != nil {
		t.Fatalf("r1 CommitWithSigners(A): %v", err)
	}
	commitB, err := r2.CommitWithSigners(pickNexSigners(fx.set, fx.signers, 1, 2, 3), Hash("sB"), Hash("pB"), ts.Add(time.Second))
	if err != nil {
		t.Fatalf("r2 CommitWithSigners(B): %v", err)
	}
	proofs, err := DetectConflictingCommits(fx.set, commitA, commitB)
	if err != nil {
		t.Fatalf("DetectConflictingCommits: %v", err)
	}
	if len(proofs) < 2 {
		t.Fatalf("expected >= 2 cross-view lock violation proofs for overlapping signers {m1, m2}, got %d", len(proofs))
	}
	for _, p := range proofs {
		if p.Kind != EquivocationLockViolation {
			t.Fatalf("expected EquivocationLockViolation, got %s", p.Kind)
		}
		if err := VerifyEquivocation(fx.set, p); err != nil {
			t.Fatalf("VerifyEquivocation(lock violation): %v", err)
		}
	}

	// Standalone EquivocationDetector independently catches same-view equivocation.
	det, err := NewEquivocationDetector(fx.set)
	if err != nil {
		t.Fatalf("NewEquivocationDetector: %v", err)
	}
	if ev, err := det.ObserveVote(vGood); err != nil || ev != nil {
		t.Fatalf("ObserveVote(good): ev=%v err=%v", ev, err)
	}
	ev, err := det.ObserveVote(vEvil)
	if err != nil || ev == nil || ev.ProofHash != eqErr.Evidence.ProofHash {
		t.Fatalf("ObserveVote(evil) mismatch: ev=%v err=%v", ev, err)
	}
	badEv := ev.Clone()
	badEv.VoteA.Signature[0] ^= 0x01
	if err := VerifyEquivocation(fx.set, badEv); !errors.Is(err, ErrInvalidEquivocation) {
		t.Fatalf("expected ErrInvalidEquivocation for tampered slashing proof, got %v", err)
	}
}

func TestIncrementalStateRootParityAndRollback(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "authority-log")
	key := bytes.Repeat([]byte{0x44}, 32)

	fx := makeNexAuthorityFixture(t, 4)
	cfg := AuthorityClusterConfig{
		ClusterID:   "inc-root-cluster",
		Authorities: fx.set,
		Mode:        QuorumBFT,
	}
	log, err := OpenReplicatedAuthorityLog(dir, key, cfg)
	if err != nil {
		t.Fatalf("OpenReplicatedAuthorityLog: %v", err)
	}
	followerCluster, err := NewAuthorityCluster(cfg)
	if err != nil {
		t.Fatalf("NewAuthorityCluster: %v", err)
	}
	follower, err := NewReplicatedAuthorityLog(followerCluster)
	if err != nil {
		t.Fatalf("NewReplicatedAuthorityLog: %v", err)
	}

	wantEmptySum := sha256.Sum256([]byte(authorityLogStateDomain + "[]"))
	wantEmptyRoot := hex.EncodeToString(wantEmptySum[:])
	if got := log.StateRoot(); got != wantEmptyRoot {
		t.Fatalf("empty StateRoot = %s, want %s", got, wantEmptyRoot)
	}
	if got, err := ComputeCumulativeStateRoot(nil); err != nil || got != wantEmptyRoot {
		t.Fatalf("ComputeCumulativeStateRoot(nil) = (%s, %v), want %s", got, err, wantEmptyRoot)
	}

	// Verify ComputeCheckpointPayloadHash parity with json.Marshal + sha256, including SummaryHash.
	bundle := CheckpointPayload{
		Domain: CheckpointBundle,
		Entries: []StateRootEntry{
			{Domain: CheckpointGoal, ObjectID: Hash("g-01"), Head: Hash("gh-1")},
			{Domain: CheckpointAccord, ObjectID: Hash("a-01"), Head: Hash("ah-1")},
			{Domain: CheckpointProtocol, ObjectID: Hash("p-02"), Head: Hash("ph-2")},
		},
		SummaryHash: Hash("summary-01"),
	}
	gotHash, canon, err := ComputeCheckpointPayloadHash(bundle)
	if err != nil {
		t.Fatalf("ComputeCheckpointPayloadHash(bundle): %v", err)
	}
	rawCanon, _ := json.Marshal(canon)
	wantHashSum := sha256.Sum256(append([]byte(authorityLogPayloadDomain), rawCanon...))
	if wantHash := hex.EncodeToString(wantHashSum[:]); gotHash != wantHash {
		t.Fatalf("ComputeCheckpointPayloadHash parity mismatch: got %s, want %s", gotHash, wantHash)
	}

	badHex := "A" + strings.Repeat("0", 63)
	if _, err := ComputeCumulativeStateRoot([]StateRootEntry{{Domain: CheckpointProtocol, ObjectID: badHex, Head: Hash("h")}}); err == nil {
		t.Fatalf("expected invalid hex error for uppercase digest")
	}

	expectedMap := make(map[string]StateRootEntry)
	assertParity := func(step string) {
		t.Helper()
		var flat []StateRootEntry
		for _, e := range expectedMap {
			flat = append(flat, e)
		}
		wantRoot, err := ComputeCumulativeStateRoot(flat)
		if err != nil {
			t.Fatalf("%s ComputeCumulativeStateRoot: %v", step, err)
		}
		if got := log.StateRoot(); got != wantRoot {
			t.Fatalf("%s leader StateRoot mismatch: got %s, want %s", step, got, wantRoot)
		}
		if got := follower.StateRoot(); got != wantRoot {
			t.Fatalf("%s follower StateRoot mismatch: got %s, want %s", step, got, wantRoot)
		}
		for _, e := range expectedMap {
			if h, ok := log.ObjectHead(e.Domain, e.ObjectID); !ok || h != e.Head {
				t.Fatalf("%s ObjectHead(%s, %s) = (%s, %v), want (%s, true)", step, e.Domain, e.ObjectID, h, ok, e.Head)
			}
		}
		if _, ok := log.ObjectHead(CheckpointProtocol, Hash("absent")); ok {
			t.Fatalf("%s unexpected ObjectHead hit for absent key", step)
		}
	}

	ts := time.Date(2026, 12, 12, 6, 10, 0, 0, time.UTC)
	steps := []CheckpointPayload{
		{
			Domain: CheckpointProtocol,
			Entries: []StateRootEntry{
				{Domain: CheckpointProtocol, ObjectID: Hash("obj-m"), Head: Hash("h1")},
			},
		},
		bundle, // inserts multiple interleaved domains + entries
		{
			Domain: CheckpointBundle,
			Entries: []StateRootEntry{
				{Domain: CheckpointProtocol, ObjectID: Hash("obj-m"), Head: Hash("h2")}, // update existing key
				{Domain: CheckpointAccord, ObjectID: Hash("a-00"), Head: Hash("ah-0")},  // insert before a-01
				{Domain: CheckpointGoal, ObjectID: Hash("g-01"), Head: Hash("gh-2")},    // update g-01
			},
		},
	}

	for i, pl := range steps {
		cp, err := log.CommitCheckpoint(pl, fx.signers, ts.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("CommitCheckpoint(%d): %v", i, err)
		}
		if err := follower.ApplyCertifiedCheckpoint(cp); err != nil {
			t.Fatalf("ApplyCertifiedCheckpoint(%d): %v", i, err)
		}
		for _, e := range pl.Entries {
			expectedMap[string(e.Domain)+":"+e.ObjectID] = e
		}
		assertParity(fmt.Sprintf("step-%d", i))
	}

	// Rollback safety: insufficient signers must not mutate sortedRoots or cachedStateRoot.
	prevRoot := log.StateRoot()
	prevCount := len(log.Checkpoints())
	if _, err := log.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointProtocol,
		Entries: []StateRootEntry{
			{Domain: CheckpointProtocol, ObjectID: Hash("obj-fail"), Head: Hash("hf")},
		},
	}, pickNexSigners(fx.set, fx.signers, 0, 1), ts.Add(10*time.Second)); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("expected ErrInsufficientQuorum, got %v", err)
	}
	if log.StateRoot() != prevRoot {
		t.Fatalf("StateRoot mutated after failed CommitCheckpoint")
	}
	if _, ok := log.ObjectHead(CheckpointProtocol, Hash("obj-fail")); ok {
		t.Fatalf("ObjectHead leaked entry after failed CommitCheckpoint")
	}
	if len(log.Checkpoints()) != prevCount {
		t.Fatalf("checkpoint count changed after failed CommitCheckpoint")
	}

	// Rollback safety on ApplyCertifiedCheckpoint:
	// (a) unsigned/tampered StateRoot fails VerifyEpochCommit without mutating state,
	// (b) quorum-signed commit with wrong cumulative StateRoot fails ErrCheckpointMismatch
	//     after incremental merge without mutating sortedRoots or cachedStateRoot.
	validNext, err := log.CommitCheckpoint(CheckpointPayload{
		Domain: CheckpointGoal,
		Entries: []StateRootEntry{
			{Domain: CheckpointGoal, ObjectID: Hash("g-99"), Head: Hash("gh-99")},
		},
	}, fx.signers, ts.Add(20*time.Second))
	if err != nil {
		t.Fatalf("CommitCheckpoint(validNext): %v", err)
	}
	tampered := validNext.Clone()
	tampered.Commit.StateRoot = Hash("tampered-root")
	if err := follower.ApplyCertifiedCheckpoint(tampered); !errors.Is(err, ErrInvalidEpochCommit) {
		t.Fatalf("expected ErrInvalidEpochCommit on tampered checkpoint, got %v", err)
	}
	if follower.StateRoot() != prevRoot {
		t.Fatalf("follower StateRoot mutated after rejected tampered checkpoint")
	}
	wrongRootCluster, err := NewAuthorityCluster(cfg)
	if err != nil {
		t.Fatalf("NewAuthorityCluster(wrongRoot): %v", err)
	}
	for _, existing := range follower.Checkpoints() {
		if err := wrongRootCluster.ApplyEpochCommit(existing.Commit); err != nil {
			t.Fatalf("wrongRootCluster.ApplyEpochCommit: %v", err)
		}
	}
	badRootCommit, err := wrongRootCluster.PrepareCommitWithSigners(fx.signers, Hash("wrong-cumulative-root"), validNext.Commit.PayloadHash, ts.Add(20*time.Second))
	if err != nil {
		t.Fatalf("wrongRootCluster.PrepareCommitWithSigners: %v", err)
	}
	if err := follower.ApplyCertifiedCheckpoint(CertifiedCheckpoint{Payload: validNext.Payload, Commit: badRootCommit}); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("expected ErrCheckpointMismatch on wrong state root, got %v", err)
	}
	if follower.StateRoot() != prevRoot {
		t.Fatalf("follower StateRoot mutated after ErrCheckpointMismatch rollback")
	}
	if err := follower.ApplyCertifiedCheckpoint(validNext); err != nil {
		t.Fatalf("follower ApplyCertifiedCheckpoint(validNext) after rollback: %v", err)
	}
	expectedMap[string(CheckpointGoal)+":"+Hash("g-99")] = StateRootEntry{Domain: CheckpointGoal, ObjectID: Hash("g-99"), Head: Hash("gh-99")}
	assertParity("post-rollback")

	// Reopen persisted log from disk and confirm recovered StateRoot + ObjectHead + Verify().
	reopened, err := OpenReplicatedAuthorityLog(dir, key, cfg)
	if err != nil {
		t.Fatalf("reopen OpenReplicatedAuthorityLog: %v", err)
	}
	if reopened.StateRoot() != log.StateRoot() {
		t.Fatalf("reopened StateRoot = %s, want %s", reopened.StateRoot(), log.StateRoot())
	}
	if err := reopened.Verify(); err != nil {
		t.Fatalf("reopened.Verify: %v", err)
	}
}
