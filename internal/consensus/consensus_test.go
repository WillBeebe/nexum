package consensus

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testAuthorities struct {
	set     AuthoritySet
	members []AuthorityMember
	privs   map[string]ed25519.PrivateKey
}

func makeTestAuthorities(t *testing.T, n int) testAuthorities {
	t.Helper()
	members := make([]AuthorityMember, n)
	privs := make(map[string]ed25519.PrivateKey, n)
	for i := 0; i < n; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		id := fmt.Sprintf("auth-%02d", i+1)
		members[i] = AuthorityMember{ID: id, PubKey: pub}
		privs[id] = priv
	}
	set, err := NewAuthoritySet(members)
	if err != nil {
		t.Fatalf("NewAuthoritySet: %v", err)
	}
	return testAuthorities{set: set, members: set.Members, privs: privs}
}

func makeTestSigners(t *testing.T, cfg ClusterConfig, ta testAuthorities) map[string]*AuthoritySigner {
	t.Helper()
	out := make(map[string]*AuthoritySigner, len(ta.members))
	for _, m := range ta.members {
		s, err := NewAuthoritySigner(cfg, m.ID, ta.privs[m.ID])
		if err != nil {
			t.Fatalf("NewAuthoritySigner(%s): %v", m.ID, err)
		}
		out[m.ID] = s
	}
	return out
}

func testHash(label string) string {
	h := sha256.Sum256([]byte(label))
	return hex.EncodeToString(h[:])
}

func subsetSigners(privs map[string]ed25519.PrivateKey, ids ...string) map[string]ed25519.PrivateKey {
	out := make(map[string]ed25519.PrivateKey, len(ids))
	for _, id := range ids {
		out[id] = privs[id]
	}
	return out
}

func TestQuorumFormulasAndAuthoritySetValidation(t *testing.T) {
	cases := []struct {
		n            int
		wantMajority int
		wantBFT      int
		wantMajF     int
		wantBFTF     int
	}{
		{1, 1, 1, 0, 0},
		{2, 2, 2, 0, 0},
		{3, 2, 3, 1, 0},
		{4, 3, 3, 1, 1},
		{5, 3, 4, 2, 1},
		{6, 4, 5, 2, 1},
		{7, 4, 5, 3, 2},
		{8, 5, 6, 3, 2},
		{9, 5, 7, 4, 2},
		{10, 6, 7, 4, 3},
		{13, 7, 9, 6, 4},
	}
	for _, tc := range cases {
		gotMaj, err := QuorumSizeFor(tc.n, QuorumMajority)
		if err != nil || gotMaj != tc.wantMajority {
			t.Fatalf("QuorumSizeFor(%d, Majority) = (%d, %v), want (%d, nil)", tc.n, gotMaj, err, tc.wantMajority)
		}
		gotBFT, err := QuorumSizeFor(tc.n, QuorumBFT)
		if err != nil || gotBFT != tc.wantBFT {
			t.Fatalf("QuorumSizeFor(%d, BFT) = (%d, %v), want (%d, nil)", tc.n, gotBFT, err, tc.wantBFT)
		}
		gotMajF, err := MaxFaultsFor(tc.n, QuorumMajority)
		if err != nil || gotMajF != tc.wantMajF {
			t.Fatalf("MaxFaultsFor(%d, Majority) = (%d, %v), want (%d, nil)", tc.n, gotMajF, err, tc.wantMajF)
		}
		gotBFTF, err := MaxFaultsFor(tc.n, QuorumBFT)
		if err != nil || gotBFTF != tc.wantBFTF {
			t.Fatalf("MaxFaultsFor(%d, BFT) = (%d, %v), want (%d, nil)", tc.n, gotBFTF, err, tc.wantBFTF)
		}
		if 2*gotBFT-tc.n < gotBFTF+1 {
			t.Fatalf("BFT quorum intersection violated for n=%d: 2*%d-%d < %d+1", tc.n, gotBFT, tc.n, gotBFTF)
		}
	}

	if _, err := QuorumSizeFor(0, QuorumMajority); !errors.Is(err, ErrEmptyAuthoritySet) {
		t.Fatalf("expected ErrEmptyAuthoritySet for n=0, got %v", err)
	}
	if _, err := QuorumSizeFor(4, QuorumMode("bogus")); !errors.Is(err, ErrInvalidQuorumMode) {
		t.Fatalf("expected ErrInvalidQuorumMode, got %v", err)
	}
	if _, err := NewAuthoritySet(nil); !errors.Is(err, ErrEmptyAuthoritySet) {
		t.Fatalf("expected ErrEmptyAuthoritySet, got %v", err)
	}

	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	pub1Copy := append([]byte(nil), pub1...)
	set, err := NewAuthoritySet([]AuthorityMember{
		{ID: "zeta", PubKey: pub2},
		{ID: "alpha", PubKey: pub1Copy},
	})
	if err != nil {
		t.Fatalf("NewAuthoritySet: %v", err)
	}
	pub1Copy[0] ^= 0xff
	if set.Members[0].ID != "alpha" || set.Members[1].ID != "zeta" || set.Members[0].PubKey[0] != pub1[0] {
		t.Fatalf("AuthoritySet canonical sort or defensive copy failed")
	}

	if _, err := NewAuthoritySet([]AuthorityMember{{ID: "dup", PubKey: pub1}, {ID: "dup", PubKey: pub2}}); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("expected ErrInvalidAuthority on duplicate ID, got %v", err)
	}
	if _, err := NewAuthoritySet([]AuthorityMember{{ID: "a1", PubKey: pub1}, {ID: "a2", PubKey: pub1}}); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("expected ErrInvalidAuthority on duplicate PubKey, got %v", err)
	}
	badMembers := []AuthorityMember{
		{ID: "", PubKey: pub1},
		{ID: " leading", PubKey: pub1},
		{ID: "ctrl\x00id", PubKey: pub1},
		{ID: "short-key", PubKey: []byte{1, 2, 3}},
		{ID: "zero-key", PubKey: make([]byte, ed25519.PublicKeySize)},
		{ID: "identity-key", PubKey: append([]byte{1}, make([]byte, ed25519.PublicKeySize-1)...)},
	}
	for _, m := range badMembers {
		if _, err := NewAuthoritySet([]AuthorityMember{m}); !errors.Is(err, ErrInvalidAuthority) {
			t.Fatalf("expected ErrInvalidAuthority for member %q, got %v", m.ID, err)
		}
	}
	unsorted := AuthoritySet{Members: []AuthorityMember{{ID: "zeta", PubKey: pub2}, {ID: "alpha", PubKey: pub1}}}
	if err := unsorted.Validate(); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("expected ErrInvalidAuthority for unsorted AuthoritySet, got %v", err)
	}
}

func TestRaft3NodeAndHotStuff4Node7NodeTwoPhaseQuorums(t *testing.T) {
	configs := []struct {
		name       string
		n          int
		mode       QuorumMode
		wantQuorum int
	}{
		{"Raft3NodeMajority", 3, QuorumMajority, 2},
		{"HotStuff4NodeBFT", 4, QuorumBFT, 3},
		{"HotStuff7NodeBFT", 7, QuorumBFT, 5},
	}

	for _, tc := range configs {
		t.Run(tc.name, func(t *testing.T) {
			ta := makeTestAuthorities(t, tc.n)
			cfg := ClusterConfig{
				ClusterID:   "cluster-" + tc.name,
				Mode:        tc.mode,
				Authorities: ta.set,
			}
			cluster, err := NewCluster(cfg)
			if err != nil {
				t.Fatalf("NewCluster: %v", err)
			}
			signers := makeTestSigners(t, cfg, ta)
			if cluster.QuorumSize() != tc.wantQuorum {
				t.Fatalf("QuorumSize = %d, want %d", cluster.QuorumSize(), tc.wantQuorum)
			}

			baseTS := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)
			for epoch := 1; epoch <= 3; epoch++ {
				ts := baseTS.Add(time.Duration(epoch) * time.Second)
				sr := testHash(fmt.Sprintf("%s-state-%d", tc.name, epoch))
				ph := testHash(fmt.Sprintf("%s-payload-%d", tc.name, epoch))

				tmpl, err := cluster.NextProposal(sr, ph, ts)
				if err != nil {
					t.Fatalf("epoch %d NextProposal: %v", epoch, err)
				}
				prop, err := signers[tmpl.ProposerID].SignProposal(tmpl)
				if err != nil {
					t.Fatalf("epoch %d SignProposal: %v", epoch, err)
				}
				if err := cluster.SubmitProposal(prop); err != nil {
					t.Fatalf("epoch %d SubmitProposal: %v", epoch, err)
				}

				// Cross-domain replay check: Proposal signature MUST NOT verify as a Vote.
				crossDomainVote := Vote{
					ClusterID: prop.ClusterID, QuorumMode: prop.QuorumMode, Phase: PhasePrepare,
					View: prop.View, Height: prop.Height, PrevCommitHash: prop.PrevCommitHash,
					StateRoot: prop.StateRoot, PayloadHash: prop.PayloadHash, TimestampUTC: prop.TimestampUTC,
					VoterID: prop.ProposerID, Signature: prop.Signature,
				}
				if err := VerifyVote(ta.set, crossDomainVote); !errors.Is(err, ErrInvalidSignature) {
					t.Fatalf("expected cross-domain Proposal->Vote signature to fail with ErrInvalidSignature, got %v", err)
				}

				// Phase 1 (Prepare): submit Q-1 prepare votes -> PrepareQC MUST NOT form yet.
				for i := 0; i < tc.wantQuorum-1; i++ {
					voterID := ta.members[i].ID
					v, err := signers[voterID].VotePrepare(prop)
					if err != nil {
						t.Fatalf("VotePrepare(%s): %v", voterID, err)
					}
					c, err := cluster.SubmitVote(v)
					if err != nil || c != nil {
						t.Fatalf("Prepare SubmitVote(%s): commit=%v err=%v", voterID, c, err)
					}
					if _, locked := cluster.PendingPrepareQC(); locked {
						t.Fatalf("PrepareQC formed prematurely with %d/%d votes", i+1, tc.wantQuorum)
					}
				}
				// Commit vote before PrepareQC forms on cluster MUST fail with ErrMissingPrepareQC
				// (even when carrying a genuinely quorum-signed PrepareQC from outside cluster).
				if epoch == 1 && tc.n > tc.wantQuorum {
					extVotes := make([]Vote, 0, tc.wantQuorum)
					for j := 0; j < tc.wantQuorum; j++ {
						vid := ta.members[j].ID
						ev, err := NewVoteFromProposal(vid, ta.privs[vid], prop)
						if err != nil {
							t.Fatalf("NewVoteFromProposal(ext): %v", err)
						}
						extVotes = append(extVotes, ev)
					}
					extPrepQC, err := BuildQuorumCertificate(ta.set, extVotes)
					if err != nil {
						t.Fatalf("BuildQuorumCertificate(ext): %v", err)
					}
					extraID := ta.members[tc.n-1].ID
					prematureCommit, err := NewCommitVoteFromPrepareQC(extraID, ta.privs[extraID], extPrepQC)
					if err != nil {
						t.Fatalf("NewCommitVoteFromPrepareQC premature: %v", err)
					}
					if _, err := cluster.SubmitVote(prematureCommit); !errors.Is(err, ErrMissingPrepareQC) {
						t.Fatalf("expected ErrMissingPrepareQC before PrepareQC forms, got %v", err)
					}
				}

				// Qth PhasePrepare vote forms PrepareQC and locks LockedQC (does NOT commit yet).
				qVoter := ta.members[tc.wantQuorum-1].ID
				qPrepVote, err := signers[qVoter].VotePrepare(prop)
				if err != nil {
					t.Fatalf("VotePrepare(q): %v", err)
				}
				if c, err := cluster.SubmitVote(qPrepVote); err != nil || c != nil {
					t.Fatalf("Qth Prepare vote should lock, not commit: commit=%v err=%v", c, err)
				}
				prepQC, hasPrep := cluster.PendingPrepareQC()
				if !hasPrep || prepQC.Phase != PhasePrepare || len(prepQC.Signatures) != tc.wantQuorum {
					t.Fatalf("expected PrepareQC with %d signatures, got has=%v phase=%s len=%d", tc.wantQuorum, hasPrep, prepQC.Phase, len(prepQC.Signatures))
				}
				if _, hasLock := cluster.LockedQC(); !hasLock {
					t.Fatalf("expected Cluster.LockedQC to be set upon PrepareQC")
				}
				if cluster.Height() != uint64(epoch-1) {
					t.Fatalf("height advanced prematurely before PhaseCommit")
				}

				// Phase 2 (Commit): Q-1 commit votes stay pending; Qth finalizes EpochCommit.
				var committed *EpochCommit
				for i := 0; i < tc.wantQuorum; i++ {
					voterID := ta.members[i].ID
					cv, err := signers[voterID].VoteCommit(prepQC)
					if err != nil {
						t.Fatalf("VoteCommit(%s): %v", voterID, err)
					}
					c, err := cluster.SubmitVote(cv)
					if err != nil {
						t.Fatalf("SubmitVote(commit, %s): %v", voterID, err)
					}
					if i < tc.wantQuorum-1 && c != nil {
						t.Fatalf("committed prematurely with %d/%d commit votes", i+1, tc.wantQuorum)
					}
					committed = c
				}
				if committed == nil || committed.Height != uint64(epoch) || len(committed.Signatures) != tc.wantQuorum || len(committed.PrepareQC.Signatures) != tc.wantQuorum {
					t.Fatalf("unexpected commit: %+v", committed)
				}
				if err := VerifyEpochCommit(ta.set, *committed); err != nil {
					t.Fatalf("VerifyEpochCommit failed: %v", err)
				}
				for _, s := range signers {
					if err := s.ObserveCommit(*committed); err != nil {
						t.Fatalf("ObserveCommit(%s): %v", s.AuthorityID(), err)
					}
				}
			}

			commits := cluster.Commits()
			if len(commits) != 3 {
				t.Fatalf("got %d commits, want 3", len(commits))
			}
			if err := VerifyEpochChain(ta.set, commits); err != nil {
				t.Fatalf("VerifyEpochChain failed: %v", err)
			}
			if err := VerifyEpochSubchain(ta.set, commits[0].CommitHash, 2, commits[1:]); err != nil {
				t.Fatalf("VerifyEpochSubchain failed: %v", err)
			}
			if err := cluster.VerifyLog(); err != nil {
				t.Fatalf("cluster.VerifyLog failed: %v", err)
			}
		})
	}
}

// TestCrossViewSafetyTwoReplicaAttackAndLiveness reproduces the exact two-replica cross-view
// safety attack (R1 commits A at (v,h); R2 misses commit and view-changes to v+1) across both
// HotStuff BFT (n=4, q=3) and Raft Majority (n=3, q=2), verifying:
//  1. Quorum view-change propagates LockedQC(A) -> R2 refuses conflicting B and converges to A with identical CommitHash.
//  2. Even if R2 blindly calls AdvanceView without learning LockedQC, honest AuthoritySigners refuse B (ErrSafetyLockViolation).
//  3. Monotonic SignViewChange prevents retroactive PhaseCommit after reporting an unlocked view change.
//  4. If Byzantine authorities manually override locks to fork B at v+1, DetectConflictingCommits and
//     EquivocationDetector (in both arrival orders) emit offline-verifiable EquivocationLockViolation proofs.
//  5. Honest HotStuff liveness unlock (JustifyQC at view > lockedQC.View when A never committed) succeeds with 0 false slashing.
func TestCrossViewSafetyTwoReplicaAttackAndLiveness(t *testing.T) {
	modes := []struct {
		name string
		n    int
		mode QuorumMode
		q    int
	}{
		{"HotStuffBFT4", 4, QuorumBFT, 3},
		{"RaftMajority3", 3, QuorumMajority, 2},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			ta := makeTestAuthorities(t, tc.n)
			cfg := ClusterConfig{
				ClusterID:   "cross-view-" + tc.name,
				Mode:        tc.mode,
				Authorities: ta.set,
			}
			r1, err := NewCluster(cfg)
			if err != nil {
				t.Fatalf("NewCluster R1: %v", err)
			}
			r2, err := NewCluster(cfg)
			if err != nil {
				t.Fatalf("NewCluster R2: %v", err)
			}
			r2Blind, err := NewCluster(cfg)
			if err != nil {
				t.Fatalf("NewCluster R2Blind: %v", err)
			}
			signers := makeTestSigners(t, cfg, ta)
			ts := time.Date(2026, 12, 9, 21, 5, 0, 0, time.UTC)

			// View 0 on R1: leader auth-01 proposes A at height 1.
			tmplA, err := r1.NextProposal(testHash("state-A"), testHash("payload-A"), ts)
			if err != nil {
				t.Fatalf("R1 NextProposal(A): %v", err)
			}
			propA, err := signers["auth-01"].SignProposal(tmplA)
			if err != nil {
				t.Fatalf("SignProposal(A): %v", err)
			}
			if err := r1.SubmitProposal(propA); err != nil {
				t.Fatalf("R1 SubmitProposal(A): %v", err)
			}

			// Quorum {auth-01 .. auth-q} completes Phase 1 (PrepareQC) on R1.
			for i := 0; i < tc.q; i++ {
				id := ta.members[i].ID
				pv, err := signers[id].VotePrepare(propA)
				if err != nil {
					t.Fatalf("VotePrepare(%s): %v", id, err)
				}
				if c, err := r1.SubmitVote(pv); err != nil || c != nil {
					t.Fatalf("R1 Prepare(%s): commit=%v err=%v", id, c, err)
				}
			}
			prepQCA, ok := r1.PendingPrepareQC()
			if !ok {
				t.Fatalf("expected PrepareQC(A) on R1")
			}

			// Quorum {auth-01 .. auth-q} locks on PrepareQC(A) and completes Phase 2 (Commit) on R1.
			// Note: signers do NOT call ObserveCommit yet (simulating commit message dropped before reaching them & R2).
			var commitA *EpochCommit
			for i := 0; i < tc.q; i++ {
				id := ta.members[i].ID
				cv, err := signers[id].VoteCommit(prepQCA)
				if err != nil {
					t.Fatalf("VoteCommit(%s): %v", id, err)
				}
				c, err := r1.SubmitVote(cv)
				if err != nil {
					t.Fatalf("R1 Commit(%s): %v", id, err)
				}
				commitA = c
			}
			if commitA == nil || r1.Height() != 1 {
				t.Fatalf("expected R1 to commit A at height 1")
			}

			// Attack Step 1: R2 never received commitA. Quorum signs ViewChangeVotes for View 1.
			vcVotes := make([]ViewChangeVote, 0, tc.q)
			for i := 0; i < tc.q; i++ {
				id := ta.members[i].ID
				vc, err := signers[id].SignViewChange(1)
				if err != nil {
					t.Fatalf("SignViewChange(%s): %v", id, err)
				}
				if vc.LockedQC == nil {
					t.Fatalf("expected locked authority %s to embed LockedQC in ViewChangeVote", id)
				}
				vcVotes = append(vcVotes, vc)
			}

			// Adversarial relay check: stripping LockedQC from a ViewChangeVote MUST break its signature!
			strippedVC := vcVotes[0].Clone()
			strippedVC.LockedQC = nil
			if err := VerifyViewChangeVote(ta.set, strippedVC); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("expected ErrInvalidSignature when relay strips LockedQC from ViewChangeVote, got %v", err)
			}

			// R2 advances to View 1 via AdvanceViewWithQuorum -> MUST adopt highQC = PrepareQC(A)!
			leader1, err := r2.AdvanceViewWithQuorum(1, vcVotes)
			if err != nil || leader1.ID != "auth-02" {
				t.Fatalf("R2 AdvanceViewWithQuorum(1): leader=%s err=%v", leader1.ID, err)
			}
			r2Lock, hasR2Lock := r2.LockedQC()
			if !hasR2Lock || r2Lock.View != 0 || r2Lock.PayloadHash != testHash("payload-A") {
				t.Fatalf("R2 did not adopt PrepareQC(A) during view change: has=%v lock=%+v", hasR2Lock, r2Lock)
			}

			// R2 MUST reject proposing conflicting B via NextProposal!
			if _, err := r2.NextProposal(testHash("state-B"), testHash("payload-B"), ts.Add(time.Second)); !errors.Is(err, ErrSafetyLockViolation) {
				t.Fatalf("expected ErrSafetyLockViolation from R2.NextProposal(B), got %v", err)
			}
			// On a locked sibling replica r2Reject, a manually signed conflicting proposal B is rejected
			// with ErrSafetyLockViolation (tested on a separate replica so auth-02 doesn't trigger
			// same-view proposal equivocation on r2's honest re-proposal path below).
			r2Reject, err := NewCluster(cfg)
			if err != nil {
				t.Fatalf("NewCluster(r2Reject): %v", err)
			}
			if _, err := r2Reject.AdvanceViewWithQuorum(1, vcVotes); err != nil {
				t.Fatalf("r2Reject.AdvanceViewWithQuorum(1): %v", err)
			}
			evilPropB, err := SignProposal(ta.privs["auth-02"], Proposal{
				ClusterID: cfg.ClusterID, QuorumMode: tc.mode, View: 1, Height: 1,
				PrevCommitHash: GenesisPrevCommitHash, StateRoot: testHash("state-B"),
				PayloadHash: testHash("payload-B"), TimestampUTC: ts.Add(time.Second), ProposerID: "auth-02",
			})
			if err != nil {
				t.Fatalf("SignProposal(evilPropB): %v", err)
			}
			if err := r2Reject.SubmitProposal(evilPropB); !errors.Is(err, ErrSafetyLockViolation) {
				t.Fatalf("expected ErrSafetyLockViolation from r2Reject.SubmitProposal(B), got %v", err)
			}

			// Attack Step 2: Even on R2Blind (which blindly called AdvanceView(1) with NO LockedQC),
			// honest AuthoritySigners {auth-01 .. auth-q} ALL refuse to vote for conflicting evilPropB!
			if _, err := r2Blind.AdvanceView(1); err != nil {
				t.Fatalf("r2Blind.AdvanceView(1): %v", err)
			}
			if err := r2Blind.SubmitProposal(evilPropB); err != nil {
				t.Fatalf("r2Blind.SubmitProposal(evilPropB): %v", err)
			}
			for i := 0; i < tc.q; i++ {
				id := ta.members[i].ID
				if _, err := signers[id].VotePrepare(evilPropB); !errors.Is(err, ErrSafetyLockViolation) {
					t.Fatalf("locked honest authority %s MUST reject conflicting B with ErrSafetyLockViolation, got %v", id, err)
				}
			}
			// Only the single unlocked authority (auth-n) can sign -> strictly < quorum, R2Blind CANNOT lock or commit B!
			unlockedID := ta.members[tc.n-1].ID
			unlockedVote, err := signers[unlockedID].VotePrepare(evilPropB)
			if err != nil {
				t.Fatalf("unlocked authority %s VotePrepare: %v", unlockedID, err)
			}
			if c, err := r2Blind.SubmitVote(unlockedVote); err != nil || c != nil {
				t.Fatalf("r2Blind should stay uncommitted: commit=%v err=%v", c, err)
			}
			if _, hasPrep := r2Blind.PendingPrepareQC(); hasPrep || r2Blind.Height() != 0 {
				t.Fatalf("r2Blind illegally progressed on B without quorum")
			}

			// Safe convergence on R2: leader auth-02 re-proposes locked A via NextLockedProposal (JustifyQC = PrepareQC(A)).
			rePropTmpl, err := r2.NextLockedProposal()
			if err != nil {
				t.Fatalf("R2 NextLockedProposal: %v", err)
			}
			rePropA, err := signers["auth-02"].SignProposal(rePropTmpl)
			if err != nil {
				t.Fatalf("auth-02 SignProposal(rePropA): %v", err)
			}
			if err := r2.SubmitProposal(rePropA); err != nil {
				t.Fatalf("R2 SubmitProposal(rePropA): %v", err)
			}
			for i := 0; i < tc.q; i++ {
				id := ta.members[i].ID
				pv, err := signers[id].VotePrepare(rePropA)
				if err != nil {
					t.Fatalf("rePropA VotePrepare(%s): %v", id, err)
				}
				if _, err := r2.SubmitVote(pv); err != nil {
					t.Fatalf("R2 rePropA SubmitVote(%s): %v", id, err)
				}
			}
			prepQCAv1, ok := r2.PendingPrepareQC()
			if !ok {
				t.Fatalf("expected PrepareQC(A) at view 1 on R2")
			}
			var commitAv1 *EpochCommit
			for i := 0; i < tc.q; i++ {
				id := ta.members[i].ID
				cv, err := signers[id].VoteCommit(prepQCAv1)
				if err != nil {
					t.Fatalf("rePropA VoteCommit(%s): %v", id, err)
				}
				c, err := r2.SubmitVote(cv)
				if err != nil {
					t.Fatalf("R2 rePropA Commit(%s): %v", id, err)
				}
				commitAv1 = c
			}
			if commitAv1 == nil || commitAv1.CommitHash != commitA.CommitHash {
				t.Fatalf("R2 re-proposed commit diverged from R1: r2=%v r1=%s", commitAv1, commitA.CommitHash)
			}
			// Both R1 and R2 now chain Height 2 with the exact same PrevCommitHash!
			if r1.HeadHash() != r2.HeadHash() {
				t.Fatalf("HeadHash mismatch after cross-view convergence")
			}

			// Attack Step 3: Byzantine lock override! Suppose {auth-01 .. auth-q} bypass AuthoritySigner
			// and illegally forge PrepareQC(1, 1, B) + CommitQC(1, 1, B) with JustifyView=0 <= 0.
			byzPrepVotes := make([]Vote, 0, tc.q)
			for i := 0; i < tc.q; i++ {
				id := ta.members[i].ID
				v, err := NewVoteFromProposal(id, ta.privs[id], evilPropB)
				if err != nil {
					t.Fatalf("byz NewVoteFromProposal: %v", err)
				}
				byzPrepVotes = append(byzPrepVotes, v)
			}
			byzPrepQC, err := BuildQuorumCertificate(ta.set, byzPrepVotes)
			if err != nil {
				t.Fatalf("byz BuildQuorumCertificate(prepare): %v", err)
			}
			byzCommitVotes := make([]Vote, 0, tc.q)
			for i := 0; i < tc.q; i++ {
				id := ta.members[i].ID
				cv, err := NewCommitVoteFromPrepareQC(id, ta.privs[id], byzPrepQC)
				if err != nil {
					t.Fatalf("byz NewCommitVoteFromPrepareQC: %v", err)
				}
				byzCommitVotes = append(byzCommitVotes, cv)
			}
			byzCommitQC, err := BuildQuorumCertificate(ta.set, byzCommitVotes)
			if err != nil {
				t.Fatalf("byz BuildQuorumCertificate(commit): %v", err)
			}
			forgedCommitB, err := NewEpochCommit(byzPrepQC, byzCommitQC)
			if err != nil {
				t.Fatalf("byz NewEpochCommit: %v", err)
			}

			// DetectConflictingCommits MUST extract offline-verifiable EquivocationLockViolation proofs!
			slashingProofs, err := DetectConflictingCommits(ta.set, *commitA, forgedCommitB)
			if err != nil {
				t.Fatalf("DetectConflictingCommits: %v", err)
			}
			if len(slashingProofs) < tc.q {
				t.Fatalf("expected >= %d lock-violation slashing proofs, got %d", tc.q, len(slashingProofs))
			}
			for _, proof := range slashingProofs {
				if proof.Kind != EquivocationLockViolation {
					t.Fatalf("expected EquivocationLockViolation, got %s", proof.Kind)
				}
				if err := VerifyEquivocation(ta.set, proof); err != nil {
					t.Fatalf("VerifyEquivocation(lock_violation) failed: %v", err)
				}
			}

			// Reverse arrival order in EquivocationDetector (VoteB at view 1 arrives BEFORE CommitVoteA at view 0).
			revDet, _ := NewEquivocationDetector(ta.set)
			if ev, err := revDet.ObserveVote(byzPrepVotes[0]); err != nil || ev != nil {
				t.Fatalf("revDet ObserveVote(byzPrep): ev=%v err=%v", ev, err)
			}
			commitVoteA0 := votesFromQC(commitA.QC())[0]
			revEv, err := revDet.ObserveVote(commitVoteA0)
			if err != nil || revEv == nil || revEv.Kind != EquivocationLockViolation {
				t.Fatalf("reverse arrival lock violation missed: ev=%v err=%v", revEv, err)
			}
			if err := VerifyEquivocation(ta.set, *revEv); err != nil {
				t.Fatalf("VerifyEquivocation(reverse lock violation): %v", err)
			}

			// Feeding forgedCommitB into R1 via ApplyEpochCommit MUST detect and return ErrEquivocation!
			if err := r1.ApplyEpochCommit(forgedCommitB); !errors.Is(err, ErrEquivocation) {
				t.Fatalf("expected ErrEquivocation when applying conflicting commitB to R1, got %v", err)
			}
		})
	}

	// Subtest: Monotonic SignViewChange prevents retroactive VoteCommit, AND Honest HotStuff Liveness Unlock succeeds without false slashing.
	t.Run("MonotonicViewChangeAndHonestLivenessUnlock", func(t *testing.T) {
		ta := makeTestAuthorities(t, 4)
		cfg := ClusterConfig{ClusterID: "liveness-unlock", Mode: QuorumBFT, Authorities: ta.set}
		signers := makeTestSigners(t, cfg, ta)
		ts := time.Date(2026, 12, 9, 21, 8, 0, 0, time.UTC)

		// View 0: {auth-01, auth-02, auth-03} prepare A -> PrepareQC(0, 1, A).
		propA, _ := signers["auth-01"].SignProposal(Proposal{
			ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, View: 0, Height: 1,
			PrevCommitHash: GenesisPrevCommitHash, StateRoot: testHash("sA"), PayloadHash: testHash("pA"),
			TimestampUTC: ts, ProposerID: "auth-01",
		})
		prepVotesA := make([]Vote, 0, 3)
		for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
			v, err := signers[id].VotePrepare(propA)
			if err != nil {
				t.Fatalf("VotePrepare(%s): %v", id, err)
			}
			prepVotesA = append(prepVotesA, v)
		}
		prepQCA, err := BuildQuorumCertificate(ta.set, prepVotesA)
		if err != nil {
			t.Fatalf("BuildQuorumCertificate(A): %v", err)
		}

		// ONLY auth-01 receives PrepareQC(0, 1, A) and locks + signs CommitVote(0, 1, A). A does NOT commit!
		commitVoteA1, err := signers["auth-01"].VoteCommit(prepQCA)
		if err != nil {
			t.Fatalf("auth-01 VoteCommit(A): %v", err)
		}

		// Meanwhile auth-02, auth-03, auth-04 (never locked!) sign ViewChange(1).
		for _, id := range []string{"auth-02", "auth-03", "auth-04"} {
			if _, err := signers[id].SignViewChange(1); err != nil {
				t.Fatalf("SignViewChange(%s): %v", id, err)
			}
		}
		// Monotonic view-change check: auth-02 CANNOT retroactively VoteCommit(prepQCA) for View 0 after SignViewChange(1)!
		if _, err := signers["auth-02"].VoteCommit(prepQCA); !errors.Is(err, ErrStaleView) {
			t.Fatalf("expected ErrStaleView for retroactive VoteCommit after SignViewChange(1), got %v", err)
		}

		// View 1: unlocked quorum {auth-02, auth-03, auth-04} prepares B -> PrepareQC(1, 1, B).
		propB1, err := signers["auth-02"].SignProposal(Proposal{
			ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, View: 1, Height: 1,
			PrevCommitHash: GenesisPrevCommitHash, StateRoot: testHash("sB"), PayloadHash: testHash("pB"),
			TimestampUTC: ts.Add(time.Second), ProposerID: "auth-02",
		})
		if err != nil {
			t.Fatalf("SignProposal(B1): %v", err)
		}
		prepVotesB1 := make([]Vote, 0, 3)
		for _, id := range []string{"auth-02", "auth-03", "auth-04"} {
			v, err := signers[id].VotePrepare(propB1)
			if err != nil {
				t.Fatalf("VotePrepare(B1, %s): %v", id, err)
			}
			prepVotesB1 = append(prepVotesB1, v)
		}
		prepQCB1, err := BuildQuorumCertificate(ta.set, prepVotesB1)
		if err != nil {
			t.Fatalf("BuildQuorumCertificate(B1): %v", err)
		}

		// View 2: leader auth-03 proposes B with JustifyQC = PrepareQC(1, 1, B) (view 1 > auth-01's lock view 0).
		propB2, err := signers["auth-03"].SignProposal(Proposal{
			ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, View: 2, Height: 1,
			PrevCommitHash: GenesisPrevCommitHash, StateRoot: testHash("sB"), PayloadHash: testHash("pB"),
			TimestampUTC: ts.Add(time.Second), JustifyQC: &prepQCB1, ProposerID: "auth-03",
		})
		if err != nil {
			t.Fatalf("SignProposal(B2): %v", err)
		}
		// auth-01 (locked on A at view 0) MUST legitimately unlock via HotStuff liveness rule (JustifyQC.View=1 > 0)!
		prepVoteB2Auth1, err := signers["auth-01"].VotePrepare(propB2)
		if err != nil {
			t.Fatalf("expected honest liveness unlock for auth-01 on propB2, got %v", err)
		}

		// EquivocationDetector MUST emit ZERO false slashing proofs for honest liveness unlock!
		det, _ := NewEquivocationDetector(ta.set)
		if ev, err := det.ObserveVote(commitVoteA1); err != nil || ev != nil {
			t.Fatalf("ObserveVote(commitVoteA1): ev=%v err=%v", ev, err)
		}
		if ev, err := det.ObserveVote(prepVoteB2Auth1); err != nil || ev != nil {
			t.Fatalf("honest liveness unlock falsely flagged as equivocation: ev=%v err=%v", ev, err)
		}
		if _, err := NewLockViolationEvidence(ta.set, commitVoteA1, prepVoteB2Auth1); !errors.Is(err, ErrInvalidEquivocation) {
			t.Fatalf("expected NewLockViolationEvidence to reject valid liveness unlock, got %v", err)
		}
	})
}

func TestLeaderFailoverAndViewChange(t *testing.T) {
	ta := makeTestAuthorities(t, 4)
	cfg := ClusterConfig{
		ClusterID:   "bft-failover",
		Mode:        QuorumBFT,
		Authorities: ta.set,
	}
	cluster, err := NewCluster(cfg)
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	ts := time.Date(2026, 12, 9, 21, 10, 0, 0, time.UTC)

	c1, err := cluster.CommitWithSigners(
		subsetSigners(ta.privs, "auth-01", "auth-02", "auth-03"),
		testHash("s1"), testHash("p1"), ts,
	)
	if err != nil {
		t.Fatalf("CommitWithSigners height 1: %v", err)
	}

	// View 0: leader auth-01 proposes height 2, gets only 1 prepare vote, then crashes.
	tmpl, err := cluster.NextProposal(testHash("s2-stalled"), testHash("p2-stalled"), ts.Add(time.Second))
	if err != nil {
		t.Fatalf("NextProposal: %v", err)
	}
	stalledProp, err := SignProposal(ta.privs["auth-01"], tmpl)
	if err != nil {
		t.Fatalf("SignProposal: %v", err)
	}
	if err := cluster.SubmitProposal(stalledProp); err != nil {
		t.Fatalf("SubmitProposal: %v", err)
	}
	v1, _ := NewVoteFromProposal("auth-01", ta.privs["auth-01"], stalledProp)
	if c, err := cluster.SubmitVote(v1); err != nil || c != nil {
		t.Fatalf("expected pending vote, got commit=%v err=%v", c, err)
	}

	// Non-leader proposal in View 0 MUST fail with ErrNotLeader.
	badLeaderProp := tmpl
	badLeaderProp.ProposerID = "auth-02"
	badLeaderProp, err = SignProposal(ta.privs["auth-02"], badLeaderProp)
	if err != nil {
		t.Fatalf("SignProposal(non-leader): %v", err)
	}
	if err := cluster.SubmitProposal(badLeaderProp); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("expected ErrNotLeader, got %v", err)
	}

	// Non-monotonic view change rejected.
	if _, err := cluster.AdvanceView(0); !errors.Is(err, ErrStaleView) {
		t.Fatalf("expected ErrStaleView for AdvanceView(0), got %v", err)
	}

	// Minority view-change (2/4) rejected without mutating view.
	vc1, _ := SignViewChangeVote(ta.privs["auth-02"], ViewChangeVote{
		ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, NewView: 1,
		CommittedHeight: c1.Height, HeadCommitHash: c1.CommitHash, VoterID: "auth-02",
	})
	vc2, _ := SignViewChangeVote(ta.privs["auth-03"], ViewChangeVote{
		ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, NewView: 1,
		CommittedHeight: c1.Height, HeadCommitHash: c1.CommitHash, VoterID: "auth-03",
	})
	if _, err := cluster.AdvanceViewWithQuorum(1, []ViewChangeVote{vc1, vc2}); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("expected ErrInsufficientQuorum for 2/4 view-change, got %v", err)
	}
	if cluster.View() != 0 {
		t.Fatalf("view mutated on failed minority view change: got %d", cluster.View())
	}
	if _, err := cluster.AdvanceViewWithQuorum(1, []ViewChangeVote{vc1, vc2, vc1}); !errors.Is(err, ErrDuplicateSigner) {
		t.Fatalf("expected ErrDuplicateSigner in view-change, got %v", err)
	}

	// 3/4 quorum advances to View 1 and rotates leader to auth-02.
	vc3, _ := SignViewChangeVote(ta.privs["auth-04"], ViewChangeVote{
		ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, NewView: 1,
		CommittedHeight: c1.Height, HeadCommitHash: c1.CommitHash, VoterID: "auth-04",
	})
	newLeader, err := cluster.AdvanceViewWithQuorum(1, []ViewChangeVote{vc1, vc2, vc3})
	if err != nil || newLeader.ID != "auth-02" || cluster.View() != 1 {
		t.Fatalf("AdvanceViewWithQuorum(1) = (%s, %v), view=%d", newLeader.ID, err, cluster.View())
	}

	// Stale View-0 proposal and vote rejected after view change.
	if err := cluster.SubmitProposal(stalledProp); !errors.Is(err, ErrStaleView) {
		t.Fatalf("expected ErrStaleView on stale proposal, got %v", err)
	}
	if _, err := cluster.SubmitVote(v1); !errors.Is(err, ErrStaleView) {
		t.Fatalf("expected ErrStaleView on stale vote, got %v", err)
	}

	// New leader commits height 2 without crashed auth-01.
	c2, err := cluster.CommitWithSigners(
		subsetSigners(ta.privs, "auth-02", "auth-03", "auth-04"),
		testHash("s2-live"), testHash("p2-live"), ts.Add(2*time.Second),
	)
	if err != nil || c2.View != 1 || c2.Height != 2 || c2.PrevCommitHash != c1.CommitHash {
		t.Fatalf("CommitWithSigners after failover failed: c2=%+v err=%v", c2, err)
	}

	leader2, err := cluster.AdvanceView(2)
	if err != nil || leader2.ID != "auth-03" {
		t.Fatalf("AdvanceView(2) = (%s, %v), want auth-03", leader2.ID, err)
	}
	if _, err := cluster.CommitWithSigners(
		subsetSigners(ta.privs, "auth-01", "auth-03", "auth-04"),
		testHash("s3"), testHash("p3"), ts.Add(3*time.Second),
	); err != nil {
		t.Fatalf("CommitWithSigners view 2: %v", err)
	}
	if err := VerifyEpochChain(ta.set, cluster.Commits()); err != nil {
		t.Fatalf("VerifyEpochChain failed: %v", err)
	}
}

func TestMinoritySplitBrainRejectionAndPartitionHeal(t *testing.T) {
	t.Run("Raft3NodeMinorityRejected", func(t *testing.T) {
		ta := makeTestAuthorities(t, 3)
		ts := time.Date(2026, 12, 9, 21, 12, 0, 0, time.UTC)

		majorityNode, _ := NewCluster(ClusterConfig{ClusterID: "raft-split", Mode: QuorumMajority, Authorities: ta.set})
		minorityNode, _ := NewCluster(ClusterConfig{ClusterID: "raft-split", Mode: QuorumMajority, Authorities: ta.set})

		if _, err := minorityNode.CommitWithSigners(
			subsetSigners(ta.privs, "auth-01"),
			testHash("minority-state"), testHash("minority-payload"), ts,
		); !errors.Is(err, ErrInsufficientQuorum) {
			t.Fatalf("expected ErrInsufficientQuorum for 1/3 Raft minority, got %v", err)
		}
		if _, err := minorityNode.AdvanceView(1); err != nil {
			t.Fatalf("minority AdvanceView: %v", err)
		}

		c1, err := majorityNode.CommitWithSigners(
			subsetSigners(ta.privs, "auth-01", "auth-02"),
			testHash("majority-state"), testHash("majority-payload"), ts,
		)
		if err != nil {
			t.Fatalf("majority CommitWithSigners: %v", err)
		}
		if err := minorityNode.ApplyEpochCommit(c1); err != nil {
			t.Fatalf("partition heal ApplyEpochCommit failed: %v", err)
		}
		if minorityNode.Height() != 1 || minorityNode.HeadHash() != c1.CommitHash || minorityNode.View() != 1 {
			t.Fatalf("unexpected healed minority state: height=%d view=%d", minorityNode.Height(), minorityNode.View())
		}
	})

	t.Run("HotStuff7Node4v3DeadlockSafe", func(t *testing.T) {
		ta := makeTestAuthorities(t, 7)
		ts := time.Date(2026, 12, 9, 21, 14, 0, 0, time.UTC)

		partA, _ := NewCluster(ClusterConfig{ClusterID: "bft7-split", Mode: QuorumBFT, Authorities: ta.set})
		partB, _ := NewCluster(ClusterConfig{ClusterID: "bft7-split", Mode: QuorumBFT, Authorities: ta.set})
		_, _ = partB.AdvanceView(4)

		if _, err := partA.CommitWithSigners(
			subsetSigners(ta.privs, "auth-01", "auth-02", "auth-03", "auth-04"),
			testHash("partA-state"), testHash("partA-payload"), ts,
		); !errors.Is(err, ErrInsufficientQuorum) {
			t.Fatalf("expected ErrInsufficientQuorum for 4/7 BFT partition, got %v", err)
		}
		if _, err := partB.CommitWithSigners(
			subsetSigners(ta.privs, "auth-05", "auth-06", "auth-07"),
			testHash("partB-state"), testHash("partB-payload"), ts,
		); !errors.Is(err, ErrInsufficientQuorum) {
			t.Fatalf("expected ErrInsufficientQuorum for 3/7 BFT partition, got %v", err)
		}
		if partA.Height() != 0 || partB.Height() != 0 {
			t.Fatalf("split-brain commit occurred")
		}
		c1, err := partA.CommitWithSigners(
			subsetSigners(ta.privs, "auth-01", "auth-02", "auth-03", "auth-04", "auth-05"),
			testHash("healed-state"), testHash("healed-payload"), ts,
		)
		if err != nil {
			t.Fatalf("5/7 BFT commit failed: %v", err)
		}
		if err := partB.ApplyEpochCommit(c1); err != nil {
			t.Fatalf("partB heal ApplyEpochCommit: %v", err)
		}
	})
}

func TestForgedUnknownDuplicateUnsortedSignerAndBrokenChainRejection(t *testing.T) {
	ta := makeTestAuthorities(t, 4)
	cluster, err := NewCluster(ClusterConfig{
		ClusterID:   "adversarial-qc",
		Mode:        QuorumBFT,
		Authorities: ta.set,
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	ts := time.Date(2026, 12, 9, 21, 15, 0, 0, time.UTC)

	c1, err := cluster.CommitWithSigners(
		subsetSigners(ta.privs, "auth-01", "auth-02", "auth-03"),
		testHash("s1"), testHash("p1"), ts,
	)
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	c2, err := cluster.CommitWithSigners(
		subsetSigners(ta.privs, "auth-01", "auth-02", "auth-04"),
		testHash("s2"), testHash("p2"), ts.Add(time.Second),
	)
	if err != nil {
		t.Fatalf("c2: %v", err)
	}

	// 1. Insufficient quorum (2 of 4 in BFT).
	underQuorum := c1.Clone()
	underQuorum.Signatures = underQuorum.Signatures[:2]
	if err := VerifyEpochCommit(ta.set, underQuorum); !errors.Is(err, ErrInsufficientQuorum) {
		t.Fatalf("expected ErrInsufficientQuorum, got %v", err)
	}
	// Missing or stripped PrepareQC rejected.
	noPrep := c1.Clone()
	noPrep.PrepareQC = QuorumCertificate{}
	if err := VerifyEpochCommit(ta.set, noPrep); !errors.Is(err, ErrInvalidEpochCommit) {
		t.Fatalf("expected ErrInvalidEpochCommit on missing PrepareQC, got %v", err)
	}
	// Tampered PrepareQC signature rejected.
	badPrepSig := c1.Clone()
	badPrepSig.PrepareQC.Signatures[0].Signature[0] ^= 0x01
	if err := VerifyEpochCommit(ta.set, badPrepSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on forged PrepareQC signature, got %v", err)
	}

	// 2. Forged commit signature rejected.
	forged := c1.Clone()
	forged.Signatures[1].Signature[0] ^= 0x01
	if err := VerifyEpochCommit(ta.set, forged); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on bit-flip, got %v", err)
	}

	// 3. Quorum valid + 1 forged trailing signature STILL rejected.
	quorumPlusForged := c1.Clone()
	quorumPlusForged.Signatures = append(quorumPlusForged.Signatures, AuthoritySignature{
		AuthorityID: "auth-04",
		Signature:   make([]byte, ed25519.SignatureSize),
	})
	if err := VerifyEpochCommit(ta.set, quorumPlusForged); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on quorum+forged, got %v", err)
	}

	// 4. Unknown authority signer rejected.
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	prepCopy := c1.PrepareQC.Clone()
	prepHash, _ := prepCopy.Hash()
	rogueVote, err := SignVote(roguePriv, Vote{
		ClusterID: c1.ClusterID, QuorumMode: c1.QuorumMode, Phase: PhaseCommit,
		View: c1.View, Height: c1.Height, PrevCommitHash: c1.PrevCommitHash,
		StateRoot: c1.StateRoot, PayloadHash: c1.PayloadHash, TimestampUTC: c1.TimestampUTC,
		JustifyView: c1.View, JustifyQCHash: prepHash, JustifyQC: &prepCopy, VoterID: "rogue-99",
	})
	if err != nil {
		t.Fatalf("SignVote(rogue): %v", err)
	}
	unknownCommit := c1.Clone()
	unknownCommit.Signatures = append(unknownCommit.Signatures[:2], AuthoritySignature{
		AuthorityID: "rogue-99",
		Signature:   rogueVote.Signature,
	})
	if err := VerifyEpochCommit(ta.set, unknownCommit); !errors.Is(err, ErrUnknownAuthority) {
		t.Fatalf("expected ErrUnknownAuthority, got %v", err)
	}

	// 5. Duplicate signer (adjacent and non-adjacent) rejected.
	dupAdj := c1.Clone()
	dupAdj.Signatures = []AuthoritySignature{c1.Signatures[0], c1.Signatures[0], c1.Signatures[1]}
	if err := VerifyEpochCommit(ta.set, dupAdj); !errors.Is(err, ErrDuplicateSigner) {
		t.Fatalf("expected ErrDuplicateSigner (adjacent), got %v", err)
	}
	dupNonAdj := c1.Clone()
	dupNonAdj.Signatures = []AuthoritySignature{c1.Signatures[0], c1.Signatures[1], c1.Signatures[0]}
	if err := VerifyEpochCommit(ta.set, dupNonAdj); !errors.Is(err, ErrDuplicateSigner) {
		t.Fatalf("expected ErrDuplicateSigner (non-adjacent), got %v", err)
	}

	// 6. Unsorted signers rejected.
	unsorted := c1.Clone()
	unsorted.Signatures[0], unsorted.Signatures[1] = unsorted.Signatures[1], unsorted.Signatures[0]
	if err := VerifyEpochCommit(ta.set, unsorted); !errors.Is(err, ErrUnsortedSigners) {
		t.Fatalf("expected ErrUnsortedSigners, got %v", err)
	}

	// 7. Duplicate live SubmitVote rejected on active round.
	tmpl, _ := cluster.NextProposal(testHash("s3"), testHash("p3"), ts.Add(2*time.Second))
	prop3, _ := SignProposal(ta.privs["auth-01"], tmpl)
	if err := cluster.SubmitProposal(prop3); err != nil {
		t.Fatalf("SubmitProposal(3): %v", err)
	}
	v3, _ := NewVoteFromProposal("auth-01", ta.privs["auth-01"], prop3)
	if _, err := cluster.SubmitVote(v3); err != nil {
		t.Fatalf("first SubmitVote: %v", err)
	}
	if _, err := cluster.SubmitVote(v3); !errors.Is(err, ErrDuplicateSigner) {
		t.Fatalf("expected ErrDuplicateSigner on duplicate SubmitVote, got %v", err)
	}

	// 8. Tampered CommitHash and mutated StateRoot rejected.
	badHash := c1.Clone()
	badHash.CommitHash = testHash("tampered-commit-hash")
	if err := VerifyEpochCommit(ta.set, badHash); !errors.Is(err, ErrInvalidEpochCommit) {
		t.Fatalf("expected ErrInvalidEpochCommit on tampered CommitHash, got %v", err)
	}
	badState := c1.Clone()
	badState.StateRoot = testHash("tampered-state")
	badState.CommitHash, _ = ComputeCommitHash(badState)
	if err := VerifyEpochCommit(ta.set, badState); !errors.Is(err, ErrInvalidEpochCommit) {
		t.Fatalf("expected ErrInvalidEpochCommit when StateRoot altered after signing, got %v", err)
	}

	// 9. Broken epoch chain cases.
	if err := VerifyEpochChain(ta.set, nil); !errors.Is(err, ErrEmptyEpochChain) {
		t.Fatalf("expected ErrEmptyEpochChain, got %v", err)
	}
	if err := VerifyEpochChain(ta.set, []EpochCommit{c2}); !errors.Is(err, ErrBrokenEpochChain) {
		t.Fatalf("expected ErrBrokenEpochChain for truncated chain, got %v", err)
	}
	if err := VerifyEpochChain(ta.set, []EpochCommit{c1, c1}); !errors.Is(err, ErrBrokenEpochChain) {
		t.Fatalf("expected ErrBrokenEpochChain for duplicate height, got %v", err)
	}

	// Mode downgrade mid-chain (BFT -> Majority).
	majCluster, _ := NewCluster(ClusterConfig{ClusterID: c1.ClusterID, Mode: QuorumMajority, Authorities: ta.set})
	majPrepVotes := make([]Vote, 0, 3)
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		v, _ := SignVote(ta.privs[id], Vote{
			ClusterID: c1.ClusterID, QuorumMode: QuorumMajority, Phase: PhasePrepare, View: c1.View, Height: 2,
			PrevCommitHash: c1.CommitHash, StateRoot: testHash("s2-down"), PayloadHash: testHash("p2-down"),
			TimestampUTC: ts.Add(2 * time.Second), VoterID: id,
		})
		majPrepVotes = append(majPrepVotes, v)
	}
	majPrepQC, err := BuildQuorumCertificate(ta.set, majPrepVotes)
	if err != nil {
		t.Fatalf("BuildQuorumCertificate(majPrep): %v", err)
	}
	majCommitVotes := make([]Vote, 0, 3)
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		cv, _ := NewCommitVoteFromPrepareQC(id, ta.privs[id], majPrepQC)
		majCommitVotes = append(majCommitVotes, cv)
	}
	majCommitQC, _ := BuildQuorumCertificate(ta.set, majCommitVotes)
	majC2, _ := NewEpochCommit(majPrepQC, majCommitQC)
	_ = majCluster
	if err := VerifyEpochChain(ta.set, []EpochCommit{c1, majC2}); !errors.Is(err, ErrBrokenEpochChain) {
		t.Fatalf("expected ErrBrokenEpochChain on mode downgrade, got %v", err)
	}

	// View regression mid-chain (height 1 at View 2, height 2 at View 1).
	regCluster, _ := NewCluster(ClusterConfig{ClusterID: "reg-test", Mode: QuorumBFT, Authorities: ta.set, InitialView: 2})
	rc1, err := regCluster.CommitWithSigners(subsetSigners(ta.privs, "auth-01", "auth-02", "auth-03"), testHash("rs1"), testHash("rp1"), ts)
	if err != nil {
		t.Fatalf("rc1: %v", err)
	}
	regPrepVotes := make([]Vote, 0, 3)
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		v, _ := SignVote(ta.privs[id], Vote{
			ClusterID: "reg-test", QuorumMode: QuorumBFT, Phase: PhasePrepare, View: 1, Height: 2,
			PrevCommitHash: rc1.CommitHash, StateRoot: testHash("rs2"), PayloadHash: testHash("rp2"),
			TimestampUTC: ts.Add(time.Second), VoterID: id,
		})
		regPrepVotes = append(regPrepVotes, v)
	}
	regPrepQC, _ := BuildQuorumCertificate(ta.set, regPrepVotes)
	regCommitVotes := make([]Vote, 0, 3)
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		cv, _ := NewCommitVoteFromPrepareQC(id, ta.privs[id], regPrepQC)
		regCommitVotes = append(regCommitVotes, cv)
	}
	regCommitQC, _ := BuildQuorumCertificate(ta.set, regCommitVotes)
	rc2, _ := NewEpochCommit(regPrepQC, regCommitQC)
	if err := VerifyEpochChain(ta.set, []EpochCommit{rc1, rc2}); !errors.Is(err, ErrBrokenEpochChain) {
		t.Fatalf("expected ErrBrokenEpochChain on view regression, got %v", err)
	}
	if err := regCluster.ApplyEpochCommit(rc2); !errors.Is(err, ErrStaleView) {
		t.Fatalf("expected ErrStaleView on ApplyEpochCommit with regressed view, got %v", err)
	}
}

func TestEquivocationDetectionAndSlashingVerification(t *testing.T) {
	ta := makeTestAuthorities(t, 4)
	cluster, err := NewCluster(ClusterConfig{
		ClusterID:   "bft-slashing",
		Mode:        QuorumBFT,
		Authorities: ta.set,
	})
	if err != nil {
		t.Fatalf("NewCluster: %v", err)
	}
	ts := time.Date(2026, 12, 9, 21, 20, 0, 0, time.UTC)

	tmpl, _ := cluster.NextProposal(testHash("state-A"), testHash("payload-A"), ts)
	propA, _ := SignProposal(ta.privs["auth-01"], tmpl)
	if err := cluster.SubmitProposal(propA); err != nil {
		t.Fatalf("SubmitProposal(A): %v", err)
	}

	// Byzantine auth-04 double-votes PhasePrepare in the same (View=0, Height=1).
	v4A, _ := NewVoteFromProposal("auth-04", ta.privs["auth-04"], propA)
	if c, err := cluster.SubmitVote(v4A); err != nil || c != nil {
		t.Fatalf("v4A SubmitVote: commit=%v err=%v", c, err)
	}
	if cluster.PendingPrepareVoteCount() != 1 {
		t.Fatalf("expected 1 pending prepare vote, got %d", cluster.PendingPrepareVoteCount())
	}
	v4B, _ := SignVote(ta.privs["auth-04"], Vote{
		ClusterID: propA.ClusterID, QuorumMode: propA.QuorumMode, Phase: PhasePrepare,
		View: propA.View, Height: propA.Height, PrevCommitHash: propA.PrevCommitHash,
		StateRoot: testHash("state-B"), PayloadHash: testHash("payload-B"), TimestampUTC: ts, VoterID: "auth-04",
	})
	_, err = cluster.SubmitVote(v4B)
	if !errors.Is(err, ErrEquivocation) {
		t.Fatalf("expected ErrEquivocation, got %v", err)
	}
	var eqErr *EquivocationError
	if !errors.As(err, &eqErr) || eqErr.Evidence.Kind != EquivocationVote || eqErr.Evidence.AuthorityID != "auth-04" {
		t.Fatalf("unexpected equivocation error: %v", err)
	}
	if err := VerifyEquivocation(ta.set, eqErr.Evidence); err != nil {
		t.Fatalf("VerifyEquivocation failed: %v", err)
	}
	// Tainted pending vote scrubbed.
	if cluster.PendingPrepareVoteCount() != 0 {
		t.Fatalf("expected tainted pending vote scrubbed, got %d", cluster.PendingPrepareVoteCount())
	}

	// Honest majority (auth-01, auth-02, auth-03) completes Phase 1 + Phase 2 cleanly!
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		v, _ := NewVoteFromProposal(id, ta.privs[id], propA)
		if _, err := cluster.SubmitVote(v); err != nil {
			t.Fatalf("honest prepare vote %s failed: %v", id, err)
		}
	}
	prepQC, ok := cluster.PendingPrepareQC()
	if !ok {
		t.Fatalf("expected PrepareQC after 3 honest prepare votes")
	}
	var c1 *EpochCommit
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		cv, _ := NewCommitVoteFromPrepareQC(id, ta.privs[id], prepQC)
		c1, err = cluster.SubmitVote(cv)
		if err != nil {
			t.Fatalf("honest commit vote %s failed: %v", id, err)
		}
	}
	if c1 == nil || c1.Height != 1 {
		t.Fatalf("expected honest 3/4 quorum commit, got %v", c1)
	}

	// Post-replication equivocation on a follower replica that only received c1 via ApplyEpochCommit!
	follower, _ := NewCluster(ClusterConfig{ClusterID: "bft-slashing", Mode: QuorumBFT, Authorities: ta.set})
	if err := follower.ApplyEpochCommit(*c1); err != nil {
		t.Fatalf("follower ApplyEpochCommit: %v", err)
	}
	v1Conflict, _ := SignVote(ta.privs["auth-01"], Vote{
		ClusterID: c1.ClusterID, QuorumMode: c1.QuorumMode, Phase: PhasePrepare,
		View: c1.View, Height: c1.Height, PrevCommitHash: c1.PrevCommitHash,
		StateRoot: testHash("evil-state-A"), PayloadHash: c1.PayloadHash, TimestampUTC: c1.TimestampUTC, VoterID: "auth-01",
	})
	if _, err := follower.SubmitVote(v1Conflict); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("expected post-replication ErrEquivocation, got %v", err)
	}
	if evs := follower.Equivocations(); len(evs) != 1 || VerifyEquivocation(ta.set, evs[0]) != nil {
		t.Fatalf("expected 1 valid post-replication equivocation proof, got %d", len(evs))
	}

	// Proposal equivocation: leader auth-01 double-signs a conflicting proposal at (View=0, Height=1).
	propB := tmpl
	propB.PayloadHash = testHash("payload-B-leader-equivocation")
	propB, _ = SignProposal(ta.privs["auth-01"], propB)
	err = cluster.SubmitProposal(propB)
	if !errors.Is(err, ErrEquivocation) {
		t.Fatalf("expected ErrEquivocation on conflicting proposal, got %v", err)
	}
	var propEqErr *EquivocationError
	if !errors.As(err, &propEqErr) || propEqErr.Evidence.Kind != EquivocationProposal {
		t.Fatalf("expected proposal EquivocationError, got %v", err)
	}
	if err := VerifyEquivocation(ta.set, propEqErr.Evidence); err != nil {
		t.Fatalf("VerifyEquivocation(proposal) failed: %v", err)
	}

	// Adversarial VerifyEquivocation rejections.
	sameVoteEv := eqErr.Evidence.Clone()
	sameVoteEv.VoteB = sameVoteEv.VoteA
	if err := VerifyEquivocation(ta.set, sameVoteEv); !errors.Is(err, ErrInvalidEquivocation) {
		t.Fatalf("expected ErrInvalidEquivocation on identical votes, got %v", err)
	}
	forgedEv := eqErr.Evidence.Clone()
	forgedEv.VoteB.Signature[0] ^= 0xff
	if err := VerifyEquivocation(ta.set, forgedEv); !errors.Is(err, ErrInvalidEquivocation) {
		t.Fatalf("expected ErrInvalidEquivocation on forged vote, got %v", err)
	}
	badProofHash := eqErr.Evidence.Clone()
	badProofHash.ProofHash = testHash("fake-proof-hash")
	if err := VerifyEquivocation(ta.set, badProofHash); !errors.Is(err, ErrInvalidEquivocation) {
		t.Fatalf("expected ErrInvalidEquivocation on tampered proof hash, got %v", err)
	}
}

func TestConcurrentMultiAuthorityVotingAndAppendsRace(t *testing.T) {
	t.Run("ConcurrentTwoPhaseVotesOnSameRound", func(t *testing.T) {
		ta := makeTestAuthorities(t, 7)
		cluster, err := NewCluster(ClusterConfig{
			ClusterID:   "concurrent-votes-7",
			Mode:        QuorumBFT,
			Authorities: ta.set,
		})
		if err != nil {
			t.Fatalf("NewCluster: %v", err)
		}
		ts := time.Date(2026, 12, 9, 21, 30, 0, 0, time.UTC)

		for round := 1; round <= 8; round++ {
			tmpl, err := cluster.NextProposal(
				testHash(fmt.Sprintf("cr-state-%d", round)),
				testHash(fmt.Sprintf("cr-payload-%d", round)),
				ts.Add(time.Duration(round)*time.Second),
			)
			if err != nil {
				t.Fatalf("round %d NextProposal: %v", round, err)
			}
			prop, _ := SignProposal(ta.privs[tmpl.ProposerID], tmpl)
			if err := cluster.SubmitProposal(prop); err != nil {
				t.Fatalf("round %d SubmitProposal: %v", round, err)
			}

			// Phase 1: all 7 authorities submit Prepare votes concurrently + concurrent readers.
			var wg sync.WaitGroup
			start := make(chan struct{})
			for _, m := range ta.members {
				vote, err := NewVoteFromProposal(m.ID, ta.privs[m.ID], prop)
				if err != nil {
					t.Fatalf("NewVoteFromProposal: %v", err)
				}
				wg.Add(1)
				go func(v Vote) {
					defer wg.Done()
					<-start
					if c, err := cluster.SubmitVote(v); err != nil || c != nil {
						t.Errorf("unexpected prepare vote result for %s: commit=%v err=%v", v.VoterID, c, err)
					}
				}(vote)
			}
			for r := 0; r < 4; r++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					_ = cluster.Height()
					_ = cluster.View()
					_ = cluster.PendingPrepareVoteCount()
					_, _ = cluster.LockedQC()
					_ = cluster.Commits()
				}()
			}
			close(start)
			wg.Wait()

			prepQC, ok := cluster.PendingPrepareQC()
			if !ok {
				t.Fatalf("round %d: expected PrepareQC after concurrent Phase 1", round)
			}

			// Phase 2: all 7 authorities submit Commit votes concurrently; exactly 1 goroutine commits!
			var committedCount atomic.Int32
			start2 := make(chan struct{})
			for _, m := range ta.members {
				cv, err := NewCommitVoteFromPrepareQC(m.ID, ta.privs[m.ID], prepQC)
				if err != nil {
					t.Fatalf("NewCommitVoteFromPrepareQC: %v", err)
				}
				wg.Add(1)
				go func(v Vote) {
					defer wg.Done()
					<-start2
					c, err := cluster.SubmitVote(v)
					if err != nil && !errors.Is(err, ErrStaleHeight) {
						t.Errorf("unexpected commit vote error for %s: %v", v.VoterID, err)
					}
					if c != nil {
						committedCount.Add(1)
					}
				}(cv)
			}
			close(start2)
			wg.Wait()

			if committedCount.Load() != 1 {
				t.Fatalf("round %d: expected exactly 1 winning commit, got %d", round, committedCount.Load())
			}
		}

		if cluster.Height() != 8 {
			t.Fatalf("expected height 8, got %d", cluster.Height())
		}
		if err := cluster.VerifyLog(); err != nil {
			t.Fatalf("VerifyLog failed: %v", err)
		}
	})

	t.Run("ConcurrentEpochAppends", func(t *testing.T) {
		ta := makeTestAuthorities(t, 4)
		cluster, err := NewCluster(ClusterConfig{
			ClusterID:   "concurrent-appends-4",
			Mode:        QuorumBFT,
			Authorities: ta.set,
		})
		if err != nil {
			t.Fatalf("NewCluster: %v", err)
		}
		const workers = 24
		ts := time.Date(2026, 12, 9, 21, 35, 0, 0, time.UTC)
		signers := subsetSigners(ta.privs, "auth-01", "auth-02", "auth-03")

		var wg sync.WaitGroup
		start := make(chan struct{})
		heights := make([]uint64, workers)
		errs := make([]error, workers)

		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				c, err := cluster.CommitWithSigners(
					signers,
					testHash(fmt.Sprintf("app-state-%d", idx)),
					testHash(fmt.Sprintf("app-payload-%d", idx)),
					ts.Add(time.Duration(idx)*time.Millisecond),
				)
				errs[idx] = err
				heights[idx] = c.Height
			}(i)
		}
		for r := 0; r < 4; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for j := 0; j < 10; j++ {
					if err := cluster.VerifyLog(); err != nil {
						t.Errorf("concurrent VerifyLog failed: %v", err)
					}
				}
			}()
		}

		close(start)
		wg.Wait()

		seenHeights := make(map[uint64]bool, workers)
		for i := 0; i < workers; i++ {
			if errs[i] != nil {
				t.Fatalf("worker %d failed: %v", i, errs[i])
			}
			if seenHeights[heights[i]] {
				t.Fatalf("duplicate committed height %d", heights[i])
			}
			seenHeights[heights[i]] = true
		}
		if cluster.Height() != workers {
			t.Fatalf("expected height %d, got %d", workers, cluster.Height())
		}
		if err := VerifyEpochChain(ta.set, cluster.Commits()); err != nil {
			t.Fatalf("VerifyEpochChain failed: %v", err)
		}
	})
}

// TestJustifyQCRecursiveVerificationAndMultiHopAccountability proves that:
//  1. Unauthenticated self-attested (JustifyView, JustifyQCHash) without a verified JustifyQC
//     is rejected everywhere (SignVote, VerifyVote, BuildQuorumCertificate, VerifyQuorumCertificate,
//     VerifyEpochCommit, EquivocationDetector.ObserveVote, Cluster.SubmitVote).
//  2. Stripped or signature-tampered nested JustifyQCs are rejected recursively.
//  3. Mismatched JustifyQC value digest (citing PrepareQC(A) to justify B) is rejected.
//  4. A 3-hop Byzantine justification chain (v=0 commit A -> v=1 PrepareQC(B) -> v=2 PrepareQC(B)
//     -> v=3 PrepareQC(B)+CommitQC(B)) CANNOT evade accountability: DetectConflictingCommits,
//     EquivocationDetector (both forward & reverse arrival orders), and Cluster.ApplyEpochCommit
//     recursively walk the embedded JustifyQC chain and extract offline-verifiable
//     EquivocationLockViolation slashing proofs for all overlapping Byzantine authorities.
func TestJustifyQCRecursiveVerificationAndMultiHopAccountability(t *testing.T) {
	ta := makeTestAuthorities(t, 4)
	cfg := ClusterConfig{
		ClusterID:   "justify-qc-accountability",
		Mode:        QuorumBFT,
		Authorities: ta.set,
	}
	r1, err := NewCluster(cfg)
	if err != nil {
		t.Fatalf("NewCluster(r1): %v", err)
	}
	ts := time.Date(2026, 12, 9, 21, 40, 0, 0, time.UTC)

	// Step 1: {auth-01, auth-02, auth-03} commit A at (View=0, Height=1).
	commitA, err := r1.CommitWithSigners(
		subsetSigners(ta.privs, "auth-01", "auth-02", "auth-03"),
		testHash("state-A"), testHash("payload-A"), ts,
	)
	if err != nil {
		t.Fatalf("CommitWithSigners(A): %v", err)
	}

	// Step 2: Attack — Byzantine cartel tries to forge self-attested JustifyView=1,
	// JustifyQCHash=testHash("never-existed"), JustifyQC=nil on View=2 votes for B!
	fakeJHash := testHash("never-existed-prepare-qc")
	rawForgedVote := func(voterID string) Vote {
		v := Vote{
			ClusterID:      cfg.ClusterID,
			QuorumMode:     QuorumBFT,
			Phase:          PhasePrepare,
			View:           2,
			Height:         1,
			PrevCommitHash: GenesisPrevCommitHash,
			StateRoot:      testHash("state-B"),
			PayloadHash:    testHash("payload-B"),
			TimestampUTC:   ts.Add(time.Second),
			JustifyView:    1,
			JustifyQCHash:  fakeJHash,
			JustifyQC:      nil,
			VoterID:        voterID,
		}
		// SignVote itself must refuse unauthenticated JustifyView/JustifyQCHash.
		if _, err := SignVote(ta.privs[voterID], v); !errors.Is(err, ErrInvalidVote) {
			t.Fatalf("SignVote MUST reject unauthenticated JustifyView without JustifyQC, got %v", err)
		}
		// Simulate raw Byzantine Ed25519 signing bypassing SignVote.
		msg, err := voteSigningBytes(v)
		if err != nil {
			t.Fatalf("voteSigningBytes: %v", err)
		}
		v.Signature = ed25519.Sign(ta.privs[voterID], msg)
		return v
	}

	fv1 := rawForgedVote("auth-01")
	fv2 := rawForgedVote("auth-02")
	fv3 := rawForgedVote("auth-03")

	if err := VerifyVote(ta.set, fv1); !errors.Is(err, ErrInvalidQuorumCert) {
		t.Fatalf("VerifyVote MUST reject self-attested JustifyView without JustifyQC, got %v", err)
	}
	if _, err := BuildQuorumCertificate(ta.set, []Vote{fv1, fv2, fv3}); !errors.Is(err, ErrInvalidQuorumCert) {
		t.Fatalf("BuildQuorumCertificate MUST reject unauthenticated JustifyView, got %v", err)
	}

	forgedPrepQC := QuorumCertificate{
		ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, Phase: PhasePrepare,
		View: 2, Height: 1, PrevCommitHash: GenesisPrevCommitHash,
		StateRoot: testHash("state-B"), PayloadHash: testHash("payload-B"), TimestampUTC: ts.Add(time.Second),
		JustifyView: 1, JustifyQCHash: fakeJHash, JustifyQC: nil,
		Signatures: []AuthoritySignature{
			{AuthorityID: "auth-01", Signature: fv1.Signature},
			{AuthorityID: "auth-02", Signature: fv2.Signature},
			{AuthorityID: "auth-03", Signature: fv3.Signature},
		},
	}
	if err := VerifyQuorumCertificate(ta.set, forgedPrepQC); !errors.Is(err, ErrInvalidQuorumCert) {
		t.Fatalf("VerifyQuorumCertificate MUST reject self-attested JustifyView without JustifyQC, got %v", err)
	}

	// Even if cartel signs matching PhaseCommit votes over forgedPrepQC -> VerifyEpochCommit MUST reject!
	forgedPrepHash, _ := forgedPrepQC.Hash()
	forgedCommitSigs := make([]AuthoritySignature, 0, 3)
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		cv := Vote{
			ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, Phase: PhaseCommit,
			View: 2, Height: 1, PrevCommitHash: GenesisPrevCommitHash,
			StateRoot: testHash("state-B"), PayloadHash: testHash("payload-B"), TimestampUTC: ts.Add(time.Second),
			JustifyView: 2, JustifyQCHash: forgedPrepHash, VoterID: id,
		}
		msg, _ := voteSigningBytes(cv)
		forgedCommitSigs = append(forgedCommitSigs, AuthoritySignature{
			AuthorityID: id, Signature: ed25519.Sign(ta.privs[id], msg),
		})
	}
	forgedCommitB := EpochCommit{
		ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, View: 2, Height: 1,
		PrevCommitHash: GenesisPrevCommitHash, StateRoot: testHash("state-B"), PayloadHash: testHash("payload-B"),
		TimestampUTC: ts.Add(time.Second), PrepareQC: forgedPrepQC, Signatures: forgedCommitSigs,
	}
	forgedCommitB.CommitHash, _ = ComputeCommitHash(forgedCommitB)
	if err := VerifyEpochCommit(ta.set, forgedCommitB); !errors.Is(err, ErrInvalidQuorumCert) {
		t.Fatalf("VerifyEpochCommit MUST reject unauthenticated PrepareQC.JustifyView, got %v", err)
	}
	det, _ := NewEquivocationDetector(ta.set)
	if _, err := det.ObserveVote(fv1); !errors.Is(err, ErrInvalidQuorumCert) {
		t.Fatalf("EquivocationDetector.ObserveVote MUST reject unauthenticated JustifyView, got %v", err)
	}
	if _, err := r1.SubmitVote(fv1); !errors.Is(err, ErrInvalidQuorumCert) {
		t.Fatalf("Cluster.SubmitVote MUST reject unauthenticated JustifyView, got %v", err)
	}

	// Step 3: Mismatched JustifyQC value (citing PrepareQC(A) at v=0 to justify B at v=1) MUST be rejected!
	prepQCA := commitA.PrepareQC.Clone()
	prepQCAHash, _ := prepQCA.Hash()
	mismatchedValVote := Vote{
		ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, Phase: PhasePrepare,
		View: 1, Height: 1, PrevCommitHash: GenesisPrevCommitHash,
		StateRoot: testHash("state-B"), PayloadHash: testHash("payload-B"), TimestampUTC: ts.Add(time.Second),
		JustifyView: 0, JustifyQCHash: prepQCAHash, JustifyQC: &prepQCA, VoterID: "auth-01",
	}
	mismatchedMsg, _ := voteSigningBytes(mismatchedValVote)
	mismatchedValVote.Signature = ed25519.Sign(ta.privs["auth-01"], mismatchedMsg)
	if err := VerifyVote(ta.set, mismatchedValVote); !errors.Is(err, ErrSafetyLockViolation) {
		t.Fatalf("VerifyVote MUST reject JustifyQC for value A justifying value B, got %v", err)
	}

	// Step 4: Multi-Hop (3-hop) Byzantine Justification Chain Accountability!
	// Cartel {auth-01, auth-02, auth-03} builds real quorum-signed chain:
	//   Hop 1 (v=1, B, JustifyQC=nil) -> Hop 2 (v=2, B, JustifyQC=v1) -> Hop 3 (v=3, B, JustifyQC=v2) -> CommitQC(v=3, B).
	buildHopPrepQC := func(view uint64, justify *QuorumCertificate) (QuorumCertificate, []Vote) {
		votes := make([]Vote, 0, 3)
		for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
			v := Vote{
				ClusterID: cfg.ClusterID, QuorumMode: QuorumBFT, Phase: PhasePrepare,
				View: view, Height: 1, PrevCommitHash: GenesisPrevCommitHash,
				StateRoot: testHash("state-B"), PayloadHash: testHash("payload-B"), TimestampUTC: ts.Add(time.Second),
				JustifyQC: justify, VoterID: id,
			}
			sv, err := SignVote(ta.privs[id], v)
			if err != nil {
				t.Fatalf("SignVote hop v=%d (%s): %v", view, id, err)
			}
			votes = append(votes, sv)
		}
		qc, err := BuildQuorumCertificate(ta.set, votes)
		if err != nil {
			t.Fatalf("BuildQuorumCertificate hop v=%d: %v", view, err)
		}
		return qc, votes
	}

	hop1QC, _ := buildHopPrepQC(1, nil)
	hop2QC, _ := buildHopPrepQC(2, &hop1QC)
	hop3QC, hop3Votes := buildHopPrepQC(3, &hop2QC)

	commitVotesB3 := make([]Vote, 0, 3)
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		cv, err := NewCommitVoteFromPrepareQC(id, ta.privs[id], hop3QC)
		if err != nil {
			t.Fatalf("NewCommitVoteFromPrepareQC(v3, %s): %v", id, err)
		}
		commitVotesB3 = append(commitVotesB3, cv)
	}
	commitQCB3, err := BuildQuorumCertificate(ta.set, commitVotesB3)
	if err != nil {
		t.Fatalf("BuildQuorumCertificate(commit v3): %v", err)
	}
	commitB3, err := NewEpochCommit(hop3QC, commitQCB3)
	if err != nil {
		t.Fatalf("NewEpochCommit(v3): %v", err)
	}
	if err := VerifyEpochCommit(ta.set, commitB3); err != nil {
		t.Fatalf("expected cryptographically well-formed 3-hop commitB3 to verify, got %v", err)
	}

	// Stripping nested JustifyQC at hop 2 or corrupting a signature 2 hops deep MUST fail VerifyEpochCommit!
	strippedHop := commitB3.Clone()
	strippedHop.PrepareQC.JustifyQC.JustifyQC = nil
	if err := VerifyEpochCommit(ta.set, strippedHop); !errors.Is(err, ErrInvalidQuorumCert) {
		t.Fatalf("expected VerifyEpochCommit to reject stripped nested JustifyQC, got %v", err)
	}
	tamperedNestedSig := commitB3.Clone()
	tamperedNestedSig.PrepareQC.JustifyQC.JustifyQC.Signatures[0].Signature[0] ^= 0xff
	if err := VerifyEpochCommit(ta.set, tamperedNestedSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected VerifyEpochCommit to reject forged signature 2 hops deep, got %v", err)
	}

	// DetectConflictingCommits MUST pierce all 3 hops and slash ALL 3 overlapping Byzantine authorities!
	proofs, err := DetectConflictingCommits(ta.set, commitA, commitB3)
	if err != nil {
		t.Fatalf("DetectConflictingCommits(commitA, commitB3): %v", err)
	}
	if len(proofs) < 3 {
		t.Fatalf("expected >= 3 EquivocationLockViolation proofs piercing 3-hop chain, got %d", len(proofs))
	}
	slashedIDs := make(map[string]bool)
	for _, p := range proofs {
		if p.Kind != EquivocationLockViolation {
			t.Fatalf("expected EquivocationLockViolation, got %s", p.Kind)
		}
		if err := VerifyEquivocation(ta.set, p); err != nil {
			t.Fatalf("VerifyEquivocation(3-hop proof): %v", err)
		}
		slashedIDs[p.AuthorityID] = true
	}
	for _, id := range []string{"auth-01", "auth-02", "auth-03"} {
		if !slashedIDs[id] {
			t.Fatalf("authority %s evaded slashing across 3-hop chain", id)
		}
	}

	// EquivocationDetector.ObserveVote MUST catch 3-hop violation in BOTH forward and reverse arrival orders!
	commitVoteA0 := votesFromQC(commitA.QC())[0]
	fwdDet, _ := NewEquivocationDetector(ta.set)
	if ev, err := fwdDet.ObserveVote(commitVoteA0); err != nil || ev != nil {
		t.Fatalf("fwdDet ObserveVote(commitVoteA0): ev=%v err=%v", ev, err)
	}
	fwdEv, err := fwdDet.ObserveVote(hop3Votes[0])
	if err != nil || fwdEv == nil || fwdEv.Kind != EquivocationLockViolation {
		t.Fatalf("fwdDet missed 3-hop lock violation: ev=%v err=%v", fwdEv, err)
	}
	if err := VerifyEquivocation(ta.set, *fwdEv); err != nil {
		t.Fatalf("VerifyEquivocation(fwd 3-hop): %v", err)
	}

	revDet, _ := NewEquivocationDetector(ta.set)
	if ev, err := revDet.ObserveVote(hop3Votes[0]); err != nil || ev != nil {
		t.Fatalf("revDet ObserveVote(hop3Votes[0]): ev=%v err=%v", ev, err)
	}
	revEv, err := revDet.ObserveVote(commitVoteA0)
	if err != nil || revEv == nil || revEv.Kind != EquivocationLockViolation {
		t.Fatalf("revDet missed reverse 3-hop lock violation: ev=%v err=%v", revEv, err)
	}
	if err := VerifyEquivocation(ta.set, *revEv); err != nil {
		t.Fatalf("VerifyEquivocation(rev 3-hop): %v", err)
	}

	// Applying 3-hop commitB3 to R1 MUST fail with ErrEquivocation and record all 3 slashing proofs!
	if err := r1.ApplyEpochCommit(commitB3); !errors.Is(err, ErrEquivocation) {
		t.Fatalf("expected ErrEquivocation on r1.ApplyEpochCommit(commitB3), got %v", err)
	}
	if len(r1.Equivocations()) < 3 {
		t.Fatalf("expected >= 3 recorded equivocations on R1, got %d", len(r1.Equivocations()))
	}
}
