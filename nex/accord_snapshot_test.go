package nex

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestAccordSnapshotCorrectnessAndReplayEquivalence(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x41}, 32)

	t.Run("public_propose_vote_veto_resolve", func(t *testing.T) {
		fx := newAccordFixture(t)
		fx.spec.AllowProposals = true
		fx.spec.ProposalByHeight = 4
		fx.spec.VoteByHeight = 10
		fx.spec.ResolveByHeight = 20
		fx.spec.Options = nil
		fx.spec.Roles = append(fx.spec.Roles, AccordRoleGrant{
			ID: "release-propose", Actor: fx.release.pub.ID(), Scope: fx.spec.Scope,
			Permissions: []AccordPermission{AccordPermitPropose}, ExpiresAtHeight: 4, LimitsHash: Hash("prop"),
		})

		dir := filepath.Join(t.TempDir(), "acc-pub")
		st, err := OpenAccordStore(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		id, err := st.Create(fx.spec)
		if err != nil {
			t.Fatal(err)
		}

		// Cold reopen right after Create (EventCount == 0, empty Options) must restore via snapshot cleanly.
		re0, err := OpenAccordStore(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		v0, err := re0.View(id)
		if err != nil {
			t.Fatal(err)
		}
		if re0.snapshotRestores.Load() != 1 || re0.snapshotTailEvents.Load() != 0 {
			t.Fatalf("expected 1 snapshot restore / 0 tail, got %d / %d", re0.snapshotRestores.Load(), re0.snapshotTailEvents.Load())
		}
		if v0.Phase != AccordPhaseOpen || len(v0.Options) != 0 {
			t.Fatalf("unexpected initial view: %+v", v0)
		}

		applyOnFresh := func(actor accordActor, grant, action, reqID string, height uint64, fill func(*AccordCommand)) AccordView {
			t.Helper()
			fresh, err := OpenAccordStore(dir, key)
			if err != nil {
				t.Fatal(err)
			}
			cmd, err := fresh.Prepare(id, actor.pub.ID(), grant, fx.spec.Scope, action, reqID, height)
			if err != nil {
				t.Fatal(err)
			}
			fill(&cmd)
			sig, err := SignAccordCommand(actor.id, cmd)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fresh.Apply(id, cmd, sig, height); err != nil {
				t.Fatalf("Apply(%s): %v", reqID, err)
			}
			// Reopen again to force cold-cache snapshot load and compare against full offline replay.
			verifyStore, err := OpenAccordStore(dir, key)
			if err != nil {
				t.Fatal(err)
			}
			gotView, err := verifyStore.View(id)
			if err != nil {
				t.Fatalf("View after %s: %v", reqID, err)
			}
			if verifyStore.snapshotRestores.Load() != 1 {
				t.Fatalf("expected snapshot restore after %s, got %d", reqID, verifyStore.snapshotRestores.Load())
			}
			bundle, err := verifyStore.Export(id)
			if err != nil {
				t.Fatal(err)
			}
			replayedView, err := VerifyAccordBundle(bundle, id, gotView.Head)
			if err != nil {
				t.Fatalf("VerifyAccordBundle after %s: %v", reqID, err)
			}
			if !reflect.DeepEqual(gotView, replayedView) {
				t.Fatalf("snapshot view diverged from full replay after %s:\ngot:  %+v\nwant: %+v", reqID, gotView, replayedView)
			}
			return gotView
		}

		applyOnFresh(fx.release, "release-propose", "propose", "p1", 2, func(c *AccordCommand) {
			c.Propose = &ProposePayload{Option: AccordOption{
				ID: "opt-a", Title: "Option A", Priority: 1,
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: Hash("act-a")},
			}}
		})
		applyOnFresh(fx.release, "release-propose", "propose", "p2", 3, func(c *AccordCommand) {
			c.Propose = &ProposePayload{Option: AccordOption{
				ID: "opt-b", Title: "Option B", Priority: 2,
				Binding: OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash("act-b")},
			}}
		})
		applyOnFresh(fx.release, "release-vote", "vote", "v1", 5, func(c *AccordCommand) {
			c.Vote = &VotePayload{OptionID: "opt-a", Position: BallotApprove, RationaleHash: Hash("r1")}
		})
		applyOnFresh(fx.sre, "sre-vote", "vote", "v2", 5, func(c *AccordCommand) {
			c.Vote = &VotePayload{OptionID: "opt-a", Position: BallotApprove, RationaleHash: Hash("r2")}
		})
		applyOnFresh(fx.safety, "safety-vote", "vote", "v3", 6, func(c *AccordCommand) {
			c.Vote = &VotePayload{OptionID: "opt-a", Position: BallotApprove, RationaleHash: Hash("r3")}
		})
		applyOnFresh(fx.safety, "safety-vote", "veto", "vt1", 7, func(c *AccordCommand) {
			c.Veto = &VetoPayload{OptionID: "opt-b", ReasonHash: Hash("no-b")}
		})
		finalView := applyOnFresh(fx.security, "security-vote", "resolve", "res1", 10, func(c *AccordCommand) {
			c.Resolve = &ResolvePayload{ReasonHash: Hash("done")}
		})
		if finalView.Phase != AccordPhaseDecided || finalView.Outcome == nil || finalView.Outcome.WinningOptionID != "opt-a" {
			t.Fatalf("unexpected resolved outcome: %+v", finalView.Outcome)
		}
	})

	t.Run("sealed_snapshot_tail_replay_and_equivalence", func(t *testing.T) {
		sharedKey := sharedTestSealedTallyKey(t)
		sf := newSealedAccordFixture(t, sharedKey)
		sf.fx.spec.Options = []AccordOption{sf.fx.spec.Options[1]}
		sf.fx.spec.Rules.MandatoryRoles = nil
		sf.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sf.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		dir := filepath.Join(t.TempDir(), "acc-sealed")
		st, err := OpenAccordStore(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		id, err := st.Create(sf.fx.spec)
		if err != nil {
			t.Fatal(err)
		}

		castViaStore := func(actor accordActor, grant, reqID string, height uint64, choices map[string]BallotPosition) {
			t.Helper()
			sealed, err := EncryptSealedBallot(sf.fx.spec, id, actor.pub.ID(), choices, Hash(reqID))
			if err != nil {
				t.Fatal(err)
			}
			cmd, err := st.Prepare(id, actor.pub.ID(), grant, sf.fx.spec.Scope, "vote", reqID, height)
			if err != nil {
				t.Fatal(err)
			}
			cmd.Vote = &VotePayload{Sealed: sealed}
			sig, err := SignAccordCommand(actor.id, cmd)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.Apply(id, cmd, sig, height); err != nil {
				t.Fatalf("Apply(%s): %v", reqID, err)
			}
		}

		// Cast 2 sealed votes and capture the intermediate snapshot at EventCount == 2.
		castViaStore(sf.fx.release, "release-vote", "sv1", 2, map[string]BallotPosition{"canary-rollout": BallotApprove})
		castViaStore(sf.fx.sre, "sre-vote", "sv2", 3, map[string]BallotPosition{"canary-rollout": BallotApprove})

		plainMid, err := st.store.readEncrypted(id)
		if err != nil {
			t.Fatal(err)
		}
		var recMid storedAccord
		if err := json.Unmarshal(plainMid, &recMid); err != nil {
			t.Fatal(err)
		}
		if recMid.Snapshot == nil || recMid.Snapshot.EventCount != 2 {
			t.Fatalf("expected snapshot at EventCount=2, got %+v", recMid.Snapshot)
		}

		// Cast 2 more sealed votes + sealed resolve (total 5 events).
		castViaStore(sf.fx.safety, "safety-vote", "sv3", 4, map[string]BallotPosition{"canary-rollout": BallotApprove})
		castViaStore(sf.fx.security, "security-vote", "sv4", 5, map[string]BallotPosition{"canary-rollout": BallotDissent})

		bundleBeforeResolve, err := st.Export(id)
		if err != nil {
			t.Fatal(err)
		}
		tallyProof, err := sharedKey.TallyAccord(bundleBeforeResolve)
		if err != nil {
			t.Fatal(err)
		}
		resCmd, err := st.Prepare(id, sf.tally.pub.ID(), "tally-resolve", sf.fx.spec.Scope, "resolve", "sres", 10)
		if err != nil {
			t.Fatal(err)
		}
		resCmd.Resolve = &ResolvePayload{ReasonHash: Hash("sealed-done"), SealedTally: tallyProof}
		resSig, err := SignAccordCommand(sf.tally.id, resCmd)
		if err != nil {
			t.Fatal(err)
		}
		finalHead, err := st.Apply(id, resCmd, resSig, 10)
		if err != nil {
			t.Fatal(err)
		}

		// 1) Full snapshot reload (EventCount == 5, tail == 0) on a cold store.
		coldFull, err := OpenAccordStore(dir, key)
		if err != nil {
			t.Fatal(err)
		}
		fullView, err := coldFull.View(id)
		if err != nil {
			t.Fatal(err)
		}
		if coldFull.snapshotRestores.Load() != 1 || coldFull.snapshotTailEvents.Load() != 0 {
			t.Fatalf("full snapshot reload counters = (%d, %d), want (1, 0)",
				coldFull.snapshotRestores.Load(), coldFull.snapshotTailEvents.Load())
		}
		finalBundle, err := coldFull.Export(id)
		if err != nil {
			t.Fatal(err)
		}
		offlineView, err := VerifyAccordBundle(finalBundle, id, finalHead)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(fullView, offlineView) {
			t.Fatalf("sealed full snapshot view diverged from offline VerifyAccordBundle")
		}

		// 2) Incremental snapshot + tail replay: write checkpoint with Snapshot at EventCount=2
		//    and full 5-event Bundle -> cold store restores prefix 0..1 from snapshot and
		//    cryptographically tail-replays events 2..4 (2 sealed votes + 1 sealed resolve).
		tailDir := filepath.Join(t.TempDir(), "acc-tail")
		tailStore, err := OpenAccordStore(tailDir, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := tailStore.store.write(id, storedAccord{
			Version:  accordStoreVersion,
			Bundle:   finalBundle,
			Head:     finalHead,
			Snapshot: cloneAccordSnapshot(recMid.Snapshot),
		}); err != nil {
			t.Fatal(err)
		}
		tailView, err := tailStore.View(id)
		if err != nil {
			t.Fatalf("incremental snapshot+tail load failed: %v", err)
		}
		if tailStore.snapshotRestores.Load() != 1 || tailStore.snapshotTailEvents.Load() != 3 {
			t.Fatalf("incremental tail counters = (%d, %d), want (1, 3)",
				tailStore.snapshotRestores.Load(), tailStore.snapshotTailEvents.Load())
		}
		if !reflect.DeepEqual(tailView, offlineView) {
			t.Fatalf("incremental snapshot+tail view diverged from offline VerifyAccordBundle")
		}

		// 3) Tampering a TAIL event's CDS94 proof MUST be caught during tail replay!
		tamperedTailBundle := AccordBundle{
			Spec:   cloneAccordSpec(finalBundle.Spec),
			Events: cloneAccordEvents(finalBundle.Events),
		}
		tamperedTailBundle.Events[2].Command.Vote.Sealed.Options[0].ApproveProof[5] ^= 0x01
		badTailDir := filepath.Join(t.TempDir(), "acc-bad-tail")
		badTailStore, err := OpenAccordStore(badTailDir, key)
		if err != nil {
			t.Fatal(err)
		}
		if err := badTailStore.store.write(id, storedAccord{
			Version:  accordStoreVersion,
			Bundle:   tamperedTailBundle,
			Head:     finalHead,
			Snapshot: cloneAccordSnapshot(recMid.Snapshot),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := badTailStore.View(id); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("tampered tail CDS94 proof got %v, want ErrCorruptStore", err)
		}

		// 4) Concurrent cold-cache snapshot reloads under -race.
		var wg sync.WaitGroup
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				reader, err := OpenAccordStore(dir, key)
				if err != nil {
					t.Errorf("OpenAccordStore: %v", err)
					return
				}
				v, err := reader.View(id)
				if err != nil {
					t.Errorf("View: %v", err)
					return
				}
				if v.Head != finalHead || v.Phase != AccordPhaseDecided {
					t.Errorf("unexpected view: %+v", v)
				}
			}()
		}
		wg.Wait()
	})
}

func TestAccordSnapshotLegacyV1Migration(t *testing.T) {
	t.Parallel()
	fx := newAccordFixture(t)
	key := bytes.Repeat([]byte{0x42}, 32)
	dir := filepath.Join(t.TempDir(), "acc-legacy")

	// Build a valid 1-event Accord in memory and persist a legacy v1 checkpoint (Snapshot == nil).
	a, err := NewAccord(fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	accordMustApply(t, a, fx.release, "release-vote", "vote", "leg-v1", 2, func(c *AccordCommand) {
		c.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotApprove, RationaleHash: Hash("r1")}
	})
	id := a.View().ID
	legacyRec := storedAccord{
		Version: accordStoreVersion,
		Bundle:  a.Bundle(),
		Head:    a.View().Head,
	}
	legacyJSON, err := json.Marshal(legacyRec)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(legacyJSON, []byte(`"snapshot"`)) {
		t.Fatalf("nil snapshot unexpectedly serialized in legacy v1 checkpoint: %s", legacyJSON)
	}

	st, err := OpenAccordStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.store.write(id, legacyRec); err != nil {
		t.Fatal(err)
	}

	// Reading legacy v1 checkpoint succeeds via full replay (0 snapshot restores).
	v1, err := st.View(id)
	if err != nil {
		t.Fatalf("View(legacy v1): %v", err)
	}
	if st.snapshotRestores.Load() != 0 {
		t.Fatalf("expected 0 snapshot restores on legacy v1 checkpoint, got %d", st.snapshotRestores.Load())
	}
	if v1.Head != a.View().Head || len(v1.Votes) != 1 {
		t.Fatalf("unexpected legacy v1 view: %+v", v1)
	}

	// Applying a new event migrates the checkpoint to include an incremental snapshot.
	cmd2, err := st.Prepare(id, fx.sre.pub.ID(), "sre-vote", fx.spec.Scope, "vote", "leg-v2", 3)
	if err != nil {
		t.Fatal(err)
	}
	cmd2.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotApprove, RationaleHash: Hash("r2")}
	sig2, err := SignAccordCommand(fx.sre.id, cmd2)
	if err != nil {
		t.Fatal(err)
	}
	head2, err := st.Apply(id, cmd2, sig2, 3)
	if err != nil {
		t.Fatalf("Apply after legacy v1 load: %v", err)
	}

	plainAfter, err := st.store.readEncrypted(id)
	if err != nil {
		t.Fatal(err)
	}
	var migrated storedAccord
	if err := json.Unmarshal(plainAfter, &migrated); err != nil {
		t.Fatal(err)
	}
	if migrated.Snapshot == nil || migrated.Snapshot.EventCount != 2 || migrated.Snapshot.Head != head2 {
		t.Fatalf("expected migrated snapshot at EventCount=2 head=%s, got %+v", head2, migrated.Snapshot)
	}

	// Cold reopen now uses the snapshot fast-path.
	reopened, err := OpenAccordStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := reopened.View(id)
	if err != nil {
		t.Fatalf("View(migrated): %v", err)
	}
	if reopened.snapshotRestores.Load() != 1 || reopened.snapshotTailEvents.Load() != 0 {
		t.Fatalf("expected (1, 0) snapshot counters after migration, got (%d, %d)",
			reopened.snapshotRestores.Load(), reopened.snapshotTailEvents.Load())
	}
	if v2.Head != head2 || len(v2.Votes) != 2 {
		t.Fatalf("unexpected migrated view: %+v", v2)
	}
}

func TestAccordSnapshotTamperRejection(t *testing.T) {
	t.Parallel()
	fx := newAccordFixture(t)
	key := bytes.Repeat([]byte{0x43}, 32)
	dir := filepath.Join(t.TempDir(), "acc-tamper")

	st, err := OpenAccordStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.Create(fx.spec)
	if err != nil {
		t.Fatal(err)
	}

	applyVote := func(actor accordActor, grant, reqID string, height uint64) {
		t.Helper()
		cmd, err := st.Prepare(id, actor.pub.ID(), grant, fx.spec.Scope, "vote", reqID, height)
		if err != nil {
			t.Fatal(err)
		}
		cmd.Vote = &VotePayload{OptionID: "canary-rollout", Position: BallotApprove, RationaleHash: Hash(reqID)}
		sig, err := SignAccordCommand(actor.id, cmd)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Apply(id, cmd, sig, height); err != nil {
			t.Fatal(err)
		}
	}
	applyVote(fx.release, "release-vote", "tv1", 2)
	applyVote(fx.sre, "sre-vote", "tv2", 3)
	applyVote(fx.safety, "safety-vote", "tv3", 4)
	resCmd, err := st.Prepare(id, fx.security.pub.ID(), "security-vote", fx.spec.Scope, "resolve", "tres", 10)
	if err != nil {
		t.Fatal(err)
	}
	resCmd.Resolve = &ResolvePayload{ReasonHash: Hash("res")}
	resSig, err := SignAccordCommand(fx.security.id, resCmd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Apply(id, resCmd, resSig, 10); err != nil {
		t.Fatal(err)
	}

	validPlain, err := st.store.readEncrypted(id)
	if err != nil {
		t.Fatal(err)
	}

	rehash := func(r *storedAccord) {
		r.Snapshot.IntegrityDigest = accordSnapshotDigest(*r.Snapshot)
	}

	cases := []struct {
		name   string
		mutate func(*storedAccord)
	}{
		{"wrong_snapshot_version", func(r *storedAccord) { r.Snapshot.Version = 2; rehash(r) }},
		{"wrong_snapshot_accord_id", func(r *storedAccord) { r.Snapshot.AccordID = Hash("other"); rehash(r) }},
		{"negative_event_count", func(r *storedAccord) { r.Snapshot.EventCount = -1; rehash(r) }},
		{"event_count_exceeds_bundle", func(r *storedAccord) { r.Snapshot.EventCount = len(r.Bundle.Events) + 1; rehash(r) }},
		{"wrong_snapshot_head", func(r *storedAccord) { r.Snapshot.Head = Hash("fake-head"); rehash(r) }},
		{"wrong_events_digest", func(r *storedAccord) { r.Snapshot.EventsDigest = Hash("fake-events"); rehash(r) }},
		{"wrong_integrity_digest", func(r *storedAccord) { r.Snapshot.IntegrityDigest = Hash("fake-integrity") }},
		{"view_phase_tampered_without_rehash", func(r *storedAccord) { r.Snapshot.View.Phase = AccordPhaseOpen }},
		{"view_phase_forged_with_rehash", func(r *storedAccord) {
			r.Snapshot.View.Phase = AccordPhaseOpen
			r.Snapshot.View.Outcome = nil
			rehash(r)
		}},
		{"view_vote_weight_forged_with_rehash", func(r *storedAccord) {
			r.Snapshot.View.Votes[0].Weight = 999
			rehash(r)
		}},
		{"view_outcome_winner_forged_with_rehash", func(r *storedAccord) {
			r.Snapshot.View.Outcome.WinningOptionID = "hold-release"
			rehash(r)
		}},
		{"view_height_forged_with_rehash", func(r *storedAccord) {
			r.Snapshot.View.Height = 99
			rehash(r)
		}},
		{"prefix_event_sig_tampered", func(r *storedAccord) {
			r.Bundle.Events[0].Signature[0] ^= 0x80
		}},
		{"prefix_event_receipt_tampered", func(r *storedAccord) {
			r.Bundle.Events[1].ReceiptHash = Hash("bad-rcpt")
		}},
		{"control_char_in_snapshot_view", func(r *storedAccord) {
			r.Snapshot.View.Votes[0].OptionID = "bad\x00opt"
			rehash(r)
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rec storedAccord
			if err := json.Unmarshal(validPlain, &rec); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&rec)
			testDir := filepath.Join(t.TempDir(), tc.name)
			testStore, err := OpenAccordStore(testDir, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := testStore.store.write(id, rec); err != nil {
				t.Fatal(err)
			}
			if _, err := testStore.View(id); !errors.Is(err, ErrCorruptStore) {
				t.Fatalf("tamper %s got %v, want ErrCorruptStore", tc.name, err)
			}
		})
	}

	// Also verify sealed snapshot tamper rejection even when the attacker recomputes IntegrityDigest
	// (e.g. flipping a ciphertext byte or forging a tally count in Snapshot.View).
	t.Run("sealed_snapshot_forged_view_with_rehash", func(t *testing.T) {
		sharedKey := sharedTestSealedTallyKey(t)
		sf := newSealedAccordFixture(t, sharedKey)
		sf.fx.spec.Options = []AccordOption{sf.fx.spec.Options[1]}
		sf.fx.spec.Rules.MandatoryRoles = nil
		sf.fx.spec.Rules.Veto = VetoPolicy{Mode: VetoDisabled}
		sf.fx.spec.Roles[2].Permissions = []AccordPermission{AccordPermitVote}
		sDir := filepath.Join(t.TempDir(), "sealed-tamper")
		sStore, err := OpenAccordStore(sDir, key)
		if err != nil {
			t.Fatal(err)
		}
		sid, err := sStore.Create(sf.fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		sb, err := EncryptSealedBallot(sf.fx.spec, sid, sf.fx.release.pub.ID(), map[string]BallotPosition{"canary-rollout": BallotApprove}, Hash("st1"))
		if err != nil {
			t.Fatal(err)
		}
		vCmd, err := sStore.Prepare(sid, sf.fx.release.pub.ID(), "release-vote", sf.fx.spec.Scope, "vote", "st-v1", 2)
		if err != nil {
			t.Fatal(err)
		}
		vCmd.Vote = &VotePayload{Sealed: sb}
		vSig, err := SignAccordCommand(sf.fx.release.id, vCmd)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sStore.Apply(sid, vCmd, vSig, 2); err != nil {
			t.Fatal(err)
		}
		preB, err := sStore.Export(sid)
		if err != nil {
			t.Fatal(err)
		}
		tp, err := sharedKey.TallyAccord(preB)
		if err != nil {
			t.Fatal(err)
		}
		rCmd, err := sStore.Prepare(sid, sf.tally.pub.ID(), "tally-resolve", sf.fx.spec.Scope, "resolve", "st-res", 10)
		if err != nil {
			t.Fatal(err)
		}
		rCmd.Resolve = &ResolvePayload{ReasonHash: Hash("st-res"), SealedTally: tp}
		rSig, err := SignAccordCommand(sf.tally.id, rCmd)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sStore.Apply(sid, rCmd, rSig, 10); err != nil {
			t.Fatal(err)
		}

		sPlain, err := sStore.store.readEncrypted(sid)
		if err != nil {
			t.Fatal(err)
		}
		sealedMut := []struct {
			name   string
			mutate func(*storedAccord)
		}{
			{"forged_sealed_ct_with_rehash", func(r *storedAccord) {
				r.Snapshot.View.SealedBallots[0].Options[0].ApproveCT[0] ^= 0x01
				rehash(r)
			}},
			{"forged_sealed_outcome_phase_with_rehash", func(r *storedAccord) {
				r.Snapshot.View.Phase = AccordPhaseDecided
				r.Snapshot.View.Outcome.Phase = AccordPhaseDecided
				r.Snapshot.View.Outcome.WinningOptionID = "canary-rollout"
				rehash(r)
			}},
		}
		for _, tc := range sealedMut {
			var rec storedAccord
			if err := json.Unmarshal(sPlain, &rec); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&rec)
			td := filepath.Join(t.TempDir(), tc.name)
			ts, err := OpenAccordStore(td, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := ts.store.write(sid, rec); err != nil {
				t.Fatal(err)
			}
			if _, err := ts.View(sid); !errors.Is(err, ErrCorruptStore) {
				t.Fatalf("%s got %v, want ErrCorruptStore", tc.name, err)
			}
		}
	})

	// Expired Accord snapshot round-trip equivalence.
	t.Run("expired_accord_snapshot_equivalence", func(t *testing.T) {
		eDir := filepath.Join(t.TempDir(), "acc-exp")
		eStore, err := OpenAccordStore(eDir, key)
		if err != nil {
			t.Fatal(err)
		}
		eid, err := eStore.Create(fx.spec)
		if err != nil {
			t.Fatal(err)
		}
		expCmd, err := eStore.Prepare(eid, fx.security.pub.ID(), "security-vote", fx.spec.Scope, "expire", "exp-1", 20)
		if err != nil {
			t.Fatal(err)
		}
		expCmd.Expire = &ExpirePayload{ReasonHash: Hash("timed-out")}
		expSig, err := SignAccordCommand(fx.security.id, expCmd)
		if err != nil {
			t.Fatal(err)
		}
		eHead, err := eStore.Apply(eid, expCmd, expSig, 20)
		if err != nil {
			t.Fatal(err)
		}
		reopenExp, err := OpenAccordStore(eDir, key)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := reopenExp.View(eid)
		if err != nil {
			t.Fatal(err)
		}
		if reopenExp.snapshotRestores.Load() != 1 || ev.Phase != AccordPhaseExpired {
			t.Fatalf("unexpected expired snapshot view: restores=%d phase=%s", reopenExp.snapshotRestores.Load(), ev.Phase)
		}
		eb, err := reopenExp.Export(eid)
		if err != nil {
			t.Fatal(err)
		}
		ov, err := VerifyAccordBundle(eb, eid, eHead)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(ev, ov) {
			t.Fatalf("expired snapshot view diverged from offline VerifyAccordBundle")
		}
	})
}

func TestAccordSnapshotSuccessorSpecsValidation(t *testing.T) {
	t.Parallel()
	fx := newAccordFixture(t)
	succA := makeDownstreamProtocolSpec(t, fx.release, fx.sre, fx.safety, "snap-succ-a-v2", "release/snap-succ-a")
	succB := makeDownstreamProtocolSpec(t, fx.release, fx.sre, fx.safety, "snap-succ-b-v2", "release/snap-succ-b")
	wantSorted := []string{Hash(succA), Hash(succB)}
	slices.Sort(wantSorted)

	upstreamWithSucc, _, _ := makeCompletedProtocolBundleWithSuccessors(
		t, TaskAccepted, false, "report", "snap-succ", []string{wantSorted[1], wantSorted[0]},
	)

	fx.spec.Roles = append(fx.spec.Roles, AccordRoleGrant{
		ID: "release-attest", Actor: fx.release.pub.ID(), Scope: fx.spec.Scope,
		Permissions: []AccordPermission{AccordPermitAttest}, ExpiresAtHeight: 10, LimitsHash: Hash("attest"),
	})
	fx.spec.Evidence = []EvidenceSlot{{
		ID: "up", Kind: EvidenceProtocolBundle,
		ProtocolID: Hash(upstreamWithSucc.Spec), ExpectedAuthority: upstreamWithSucc.Spec.Initiator,
		ExpectedHead: upstreamWithSucc.Events[len(upstreamWithSucc.Events)-1].ReceiptHash,
	}}

	key := bytes.Repeat([]byte{0x44}, 32)
	dir := filepath.Join(t.TempDir(), "acc-succ-snap")
	st, err := OpenAccordStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.Create(fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := st.Prepare(id, fx.release.pub.ID(), "release-attest", fx.spec.Scope, "attest", "att-succ", 1)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Attest = &AttestPayload{EvidenceID: "up", Protocol: &upstreamWithSucc}
	sig, err := SignAccordCommand(fx.release.id, cmd)
	if err != nil {
		t.Fatal(err)
	}
	head, err := st.Apply(id, cmd, sig, 1)
	if err != nil {
		t.Fatalf("Apply(attest): %v", err)
	}

	// Valid 64-hex SuccessorSpecs succeed across cold snapshot reload and match VerifyAccordBundle.
	reopened, err := OpenAccordStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := reopened.View(id)
	if err != nil {
		t.Fatalf("View(valid SuccessorSpecs): %v", err)
	}
	if reopened.snapshotRestores.Load() != 1 || reopened.snapshotTailEvents.Load() != 0 {
		t.Fatalf("expected (1, 0) snapshot counters, got (%d, %d)",
			reopened.snapshotRestores.Load(), reopened.snapshotTailEvents.Load())
	}
	if len(v.Evidence) != 1 || !slices.Equal(v.Evidence[0].SuccessorSpecs, wantSorted) {
		t.Fatalf("snapshot View Evidence[0].SuccessorSpecs = %+v, want %v", v.Evidence, wantSorted)
	}
	if !validVerifiedEvidenceFactStrings(v.Evidence[0]) {
		t.Fatal("validVerifiedEvidenceFactStrings rejected valid 64-hex SuccessorSpecs")
	}
	bundle, err := reopened.Export(id)
	if err != nil {
		t.Fatal(err)
	}
	offlineView, err := VerifyAccordBundle(bundle, id, head)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(v, offlineView) {
		t.Fatalf("snapshot view diverged from VerifyAccordBundle")
	}

	validPlain, err := st.store.readEncrypted(id)
	if err != nil {
		t.Fatal(err)
	}

	badCases := []struct {
		name           string
		successorSpecs []string
	}{
		{"nul_inside_hash_len", []string{Hash("a")[:63] + "\x00"}},
		{"nul_appended", []string{Hash("a") + "\x00"}},
		{"control_char", []string{Hash("a")[:63] + "\n"}},
		{"invalid_utf8", []string{"\xff"}},
		{"non_hash", []string{"not-a-hash"}},
		{"uppercase_hex", []string{strings.ToUpper(Hash("a"))}},
		{"empty_entry", []string{""}},
		{"second_entry_malformed", []string{Hash("a"), "not-a-hash"}},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			var rec storedAccord
			if err := json.Unmarshal(validPlain, &rec); err != nil {
				t.Fatal(err)
			}
			rec.Snapshot.View.Evidence[0].SuccessorSpecs = tc.successorSpecs
			rec.Snapshot.IntegrityDigest = accordSnapshotDigest(*rec.Snapshot)

			if validVerifiedEvidenceFactStrings(rec.Snapshot.View.Evidence[0]) {
				t.Fatalf("validVerifiedEvidenceFactStrings unexpectedly accepted %s", tc.name)
			}
			if _, _, err := restoreAccordFromSnapshot(rec.Bundle, rec.Snapshot, id, rec.Head, 0); !errors.Is(err, ErrAccordSpec) {
				t.Fatalf("restoreAccordFromSnapshot(%s) got %v, want ErrAccordSpec", tc.name, err)
			}

			td := filepath.Join(t.TempDir(), tc.name)
			ts, err := OpenAccordStore(td, key)
			if err != nil {
				t.Fatal(err)
			}
			if err := ts.store.write(id, rec); err != nil {
				t.Fatal(err)
			}
			if _, err := ts.View(id); !errors.Is(err, ErrCorruptStore) {
				t.Fatalf("AccordStore.View(%s) got %v, want ErrCorruptStore", tc.name, err)
			}
		})
	}
}

func TestAccordOpt2CryptographicParity(t *testing.T) {
	t.Parallel()

	refEventsDigest := func(accordID string, events []AccordEvent) string {
		if len(events) == 0 {
			events = nil
		}
		return Hash(struct {
			Domain   string        `json:"domain"`
			AccordID string        `json:"accord_id"`
			Events   []AccordEvent `json:"events,omitempty"`
		}{
			Domain:   AccordEventsHashDomain,
			AccordID: accordID,
			Events:   events,
		})
	}
	refSnapshotDigest := func(snap accordSnapshot) string {
		return Hash(struct {
			Domain       string     `json:"domain"`
			Version      int        `json:"version"`
			AccordID     string     `json:"accord_id"`
			EventCount   int        `json:"event_count"`
			Head         string     `json:"head"`
			EventsDigest string     `json:"events_digest"`
			View         AccordView `json:"view"`
		}{
			Domain:       AccordSnapshotHashDomain,
			Version:      snap.Version,
			AccordID:     snap.AccordID,
			EventCount:   snap.EventCount,
			Head:         snap.Head,
			EventsDigest: snap.EventsDigest,
			View:         snap.View,
		})
	}
	refReceiptHash := func(accordID string, cmd AccordCommand, sig []byte) string {
		return Hash(struct {
			Domain    string        `json:"domain"`
			AccordID  string        `json:"accord_id"`
			Command   AccordCommand `json:"command"`
			Signature []byte        `json:"signature"`
		}{AccordReceiptHashDomain, accordID, cmd, sig})
	}

	// Test HTML/Unicode/escape edge cases in fast JSON string & vote/command encoders.
	specialVote := RecordedVote{
		Actor:         Hash("actor-special"),
		GrantID:       `grant-<"&\u2028>-Ω`,
		OptionID:      `opt-<a&b>"\`,
		Position:      BallotApprove,
		Weight:        42,
		DomainRoles:   []string{`role<&>"`, "émoji-role", "plain"},
		RationaleHash: Hash("rat"),
		Height:        99,
		ReceiptHash:   Hash("rcpt"),
	}
	gotVoteJSON := appendRecordedVoteJSON(nil, specialVote)
	wantVoteJSON, err := json.Marshal(specialVote)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotVoteJSON, wantVoteJSON) {
		t.Fatalf("appendRecordedVoteJSON mismatch:\ngot:  %s\nwant: %s", gotVoteJSON, wantVoteJSON)
	}
	emptyRolesVote := specialVote
	emptyRolesVote.DomainRoles = []string{}
	gotEmptyVoteJSON := appendRecordedVoteJSON(nil, emptyRolesVote)
	wantEmptyVoteJSON, err := json.Marshal(emptyRolesVote)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotEmptyVoteJSON, wantEmptyVoteJSON) {
		t.Fatalf("appendRecordedVoteJSON(empty roles) mismatch:\ngot:  %s\nwant: %s", gotEmptyVoteJSON, wantEmptyVoteJSON)
	}

	specialCmd := AccordCommand{
		RequestID: `req-<"&\>-Ω`,
		AccordID:  Hash("acc"),
		Head:      Hash("head"),
		Actor:     Hash("actor"),
		GrantID:   `grant-"<&>`,
		Scope:     "scope/test",
		Action:    "vote",
		Height:    7,
		Vote: &VotePayload{
			OptionID:      `opt-<1>&"2"`,
			Position:      BallotDissent,
			RationaleHash: Hash("r"),
		},
	}
	gotCmdJSON, err := appendAccordCommandJSON(nil, specialCmd)
	if err != nil {
		t.Fatal(err)
	}
	wantCmdJSON, err := json.Marshal(specialCmd)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotCmdJSON, wantCmdJSON) {
		t.Fatalf("appendAccordCommandJSON mismatch:\ngot:  %s\nwant: %s", gotCmdJSON, wantCmdJSON)
	}

	// Full lifecycle parity: proposals, votes (with & without DomainRoles), veto, resolve, expire.
	fx := newAccordFixture(t)
	fx.spec.AllowProposals = true
	fx.spec.ProposalByHeight = 4
	fx.spec.VoteByHeight = 10
	fx.spec.ResolveByHeight = 20
	fx.spec.Options = nil
	fx.spec.Roles = append(fx.spec.Roles, AccordRoleGrant{
		ID: "release-propose", Actor: fx.release.pub.ID(), Scope: fx.spec.Scope,
		Permissions: []AccordPermission{AccordPermitPropose}, ExpiresAtHeight: 4, LimitsHash: Hash("prop"),
	})

	acc, err := NewAccord(fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	if acc.View().ID != fx.spec.ID() {
		t.Fatalf("NewAccord ID = %s, want spec.ID() = %s", acc.View().ID, fx.spec.ID())
	}

	checkSnapParity := func(label string) {
		t.Helper()
		snap := buildAccordSnapshot(acc)
		wantEv := refEventsDigest(acc.view.ID, acc.events)
		if snap.EventsDigest != wantEv {
			t.Fatalf("%s: EventsDigest = %s, want %s", label, snap.EventsDigest, wantEv)
		}
		if got := accordEventsDigest(acc.view.ID, acc.events); got != wantEv {
			t.Fatalf("%s: accordEventsDigest = %s, want %s", label, got, wantEv)
		}
		wantSnap := refSnapshotDigest(*snap)
		if snap.IntegrityDigest != wantSnap {
			t.Fatalf("%s: IntegrityDigest = %s, want %s", label, snap.IntegrityDigest, wantSnap)
		}
		if got := accordSnapshotDigest(*snap); got != wantSnap {
			t.Fatalf("%s: accordSnapshotDigest = %s, want %s", label, got, wantSnap)
		}
	}

	checkSnapParity("genesis")

	applyChecked := func(label string, actor accordActor, grant, action, reqID string, height uint64, fill func(*AccordCommand)) {
		t.Helper()
		cmd := acc.Prepare(actor.pub.ID(), grant, fx.spec.Scope, action, reqID, height)
		fill(&cmd)
		sig, err := SignAccordCommand(actor.id, cmd)
		if err != nil {
			t.Fatalf("%s SignAccordCommand: %v", label, err)
		}
		wantSig := Sign(actor.id, AccordCommandDomain, cmd)
		if !bytes.Equal(sig, wantSig) {
			t.Fatalf("%s signature diverged from reference Sign()", label)
		}
		rcpt, err := acc.Apply(cmd, sig, height)
		if err != nil {
			t.Fatalf("%s Apply: %v", label, err)
		}
		wantRcpt := refReceiptHash(acc.view.ID, cmd, sig)
		if rcpt != wantRcpt {
			t.Fatalf("%s receipt = %s, want %s", label, rcpt, wantRcpt)
		}
		checkSnapParity(label)
	}

	applyChecked("propose-1", fx.release, "release-propose", "propose", "p1", 2, func(c *AccordCommand) {
		c.Propose = &ProposePayload{Option: AccordOption{
			ID: "opt-a", Title: "Option A <alpha&beta>", Priority: 1,
			Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: Hash("act-a")},
		}}
	})
	applyChecked("propose-2", fx.release, "release-propose", "propose", "p2", 3, func(c *AccordCommand) {
		c.Propose = &ProposePayload{Option: AccordOption{
			ID: "opt-b", Title: "Option B", Priority: 2,
			Binding: OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash("act-b")},
		}}
	})
	applyChecked("vote-1", fx.release, "release-vote", "vote", "v1", 5, func(c *AccordCommand) {
		c.Vote = &VotePayload{OptionID: "opt-a", Position: BallotApprove, RationaleHash: Hash("r1")}
	})
	applyChecked("vote-2", fx.sre, "sre-vote", "vote", "v2", 5, func(c *AccordCommand) {
		c.Vote = &VotePayload{OptionID: "opt-a", Position: BallotApprove, RationaleHash: Hash("r2")}
	})
	applyChecked("vote-3", fx.safety, "safety-vote", "vote", "v3", 6, func(c *AccordCommand) {
		c.Vote = &VotePayload{OptionID: "opt-a", Position: BallotDissent, RationaleHash: Hash("r3")}
	})
	applyChecked("veto-1", fx.safety, "safety-vote", "veto", "vt1", 7, func(c *AccordCommand) {
		c.Veto = &VetoPayload{OptionID: "opt-b", ReasonHash: Hash("no-b")}
	})
	applyChecked("resolve", fx.security, "security-vote", "resolve", "res1", 10, func(c *AccordCommand) {
		c.Resolve = &ResolvePayload{ReasonHash: Hash("done")}
	})
}

func TestAccordCoWSnapshotImmutabilityUnderRace(t *testing.T) {
	t.Parallel()
	const numVoters = 24
	voters := make([]accordActor, numVoters)
	participants := make([]Public, numVoters)
	roles := make([]AccordRoleGrant, numVoters)
	for i := range numVoters {
		id, err := NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := id.Public()
		if err != nil {
			t.Fatal(err)
		}
		voters[i] = accordActor{id: id, pub: pub}
		participants[i] = pub
		roles[i] = AccordRoleGrant{
			ID:              "grant-" + string(rune('a'+i)),
			Actor:           pub.ID(),
			Scope:           "cow/test",
			DomainRoles:     []string{"r-b", "r-a"},
			Permissions:     []AccordPermission{AccordPermitVote, AccordPermitResolve},
			Weight:          1,
			ExpiresAtHeight: 200,
			LimitsHash:      Hash("lim"),
		}
	}
	spec := AccordSpec{
		Version:      AccordVersion,
		Nonce:        "cow-race",
		Purpose:      "Verify CoW snapshot immutability",
		Scope:        "cow/test",
		PolicyHash:   Hash("pol"),
		Participants: participants,
		Roles:        roles,
		Options: []AccordOption{
			{ID: "opt-a", Title: "A", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: "continue", ActionHash: Hash("a")}},
			{ID: "opt-b", Title: "B", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: "hold", ActionHash: Hash("b")}},
		},
		VoteByHeight:    100,
		ResolveByHeight: 200,
		Rules: DecisionRules{
			BallotMode:             BallotSingleChoice,
			MinParticipationCount:  1,
			MinParticipationWeight: 1,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			Veto:                   VetoPolicy{Mode: VetoDisabled},
			TieBreak:               TieBreakLowestPriority,
		},
		MaxEvents: 64,
	}

	acc, err := NewAccord(spec)
	if err != nil {
		t.Fatal(err)
	}

	snaps := make([]*accordSnapshot, 0, numVoters+1)
	deepRefs := make([]accordSnapshot, 0, numVoters+1)

	snap0 := buildAccordSnapshot(acc)
	snaps = append(snaps, snap0)
	deepRefs = append(deepRefs, *cloneAccordSnapshot(snap0))

	var wg sync.WaitGroup
	for i := range numVoters {
		h := uint64(i + 1)
		cmd := acc.Prepare(voters[i].pub.ID(), roles[i].ID, spec.Scope, "vote", "v-"+string(rune('a'+i)), h)
		cmd.Vote = &VotePayload{OptionID: "opt-a", Position: BallotApprove, RationaleHash: Hash("r")}
		sig, err := SignAccordCommand(voters[i].id, cmd)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := acc.Apply(cmd, sig, h); err != nil {
			t.Fatalf("Apply(%d): %v", i, err)
		}
		s := buildAccordSnapshot(acc)
		snaps = append(snaps, s)
		deepRefs = append(deepRefs, *cloneAccordSnapshot(s))

		// Concurrently read & marshal an earlier snapshot while later Apply() mutates acc.
		prev := snaps[len(snaps)-2]
		wg.Add(1)
		go func(sp *accordSnapshot) {
			defer wg.Done()
			if got := accordSnapshotDigest(*sp); got != sp.IntegrityDigest {
				t.Errorf("concurrent snapshot digest mismatch at EventCount=%d", sp.EventCount)
			}
			if _, err := json.Marshal(sp); err != nil {
				t.Errorf("concurrent json.Marshal failed: %v", err)
			}
		}(prev)
	}
	wg.Wait()

	// Every historical snapshot must remain byte-for-byte identical to its capture-time clone.
	for i, s := range snaps {
		if !reflect.DeepEqual(*s, deepRefs[i]) {
			t.Fatalf("CoW snapshot[%d] was mutated by subsequent Apply() calls", i)
		}
		if got := accordSnapshotDigest(*s); got != s.IntegrityDigest {
			t.Fatalf("CoW snapshot[%d] digest drifted after subsequent Apply() calls", i)
		}
	}

	// BallotSingleChoice second approve by same actor must still be rejected in O(1).
	dupCmd := acc.Prepare(voters[0].pub.ID(), roles[0].ID, spec.Scope, "vote", "dup-single-choice", 50)
	dupCmd.Vote = &VotePayload{OptionID: "opt-b", Position: BallotApprove, RationaleHash: Hash("r2")}
	dupSig, err := SignAccordCommand(voters[0].id, dupCmd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acc.Apply(dupCmd, dupSig, 50); !errors.Is(err, ErrAccordEquivocation) {
		t.Fatalf("BallotSingleChoice second approve err = %v, want ErrAccordEquivocation", err)
	}

	// Detached View() mutation must never corrupt Accord or AccordStore cache.
	v := acc.View()
	v.Votes[0].DomainRoles[0] = "MUTATED"
	v.Votes[0].OptionID = "MUTATED"
	v2 := acc.View()
	if v2.Votes[0].DomainRoles[0] != "r-a" || v2.Votes[0].OptionID != "opt-a" {
		t.Fatalf("external View() mutation leaked into Accord: %+v", v2.Votes[0])
	}
}
