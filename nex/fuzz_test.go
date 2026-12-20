package nex

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
)

type fuzzActor struct {
	id  Identity
	pub Public
}

func fuzzNewActor(tb testing.TB) fuzzActor {
	tb.Helper()
	id, err := NewIdentity()
	if err != nil {
		tb.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		tb.Fatal(err)
	}
	return fuzzActor{id: id, pub: pub}
}

func fuzzArtifactRef(contents string) ArtifactRef {
	sum := sha256.Sum256([]byte(contents))
	return ArtifactRef{
		Digest:    hex.EncodeToString(sum[:]),
		Size:      uint64(len(contents)),
		MediaType: "text/plain",
	}
}

func fuzzFlipHex(s string) string {
	if len(s) == 0 {
		return "0"
	}
	b := []byte(s)
	if b[0] == '0' {
		b[0] = '1'
	} else {
		b[0] = '0'
	}
	return string(b)
}

func fuzzBuildV3TaskHandoff(tb testing.TB, outcome TaskOutcome, slotName, content string) (TaskHandoffV3, TaskHandoffV3Pins, ProtocolV3EvidenceBundle) {
	tb.Helper()
	w := newV3TestProtoWorld(tb)
	dir := tb.TempDir()
	key := bytes.Repeat([]byte{0x41}, 32)
	goals, err := OpenGoalStore(filepath.Join(dir, "goals"), key)
	if err != nil {
		tb.Fatal(err)
	}
	attempts, err := OpenProtocolV3Store(filepath.Join(dir, "attempts"), key)
	if err != nil {
		tb.Fatal(err)
	}
	coord, err := OpenCoordinationStore(filepath.Join(dir, "coord"), key, goals, attempts)
	if err != nil {
		tb.Fatal(err)
	}
	goalID, err := goals.Create(GoalSpec{
		Nonce:                "fuzz-v3-goal-" + string(outcome),
		Purpose:              "Fuzz V3 task handoff",
		ConstraintsHash:      Hash("constraints:fuzz-v3"),
		CompletionPolicyHash: Hash("completion:fuzz-v3"),
		Planners:             []Public{w.ownerPub},
	})
	if err != nil {
		tb.Fatal(err)
	}
	task := TaskSpec{
		GoalID:            goalID,
		Nonce:             "fuzz-v3-task-" + string(outcome),
		Purpose:           "Execute fuzz V3 task",
		Scope:             "fuzz/v3/" + string(outcome),
		SpecificationHash: Hash("spec:fuzz-v3:" + string(outcome)),
		AcceptanceHash:    Hash("acc:fuzz-v3:" + string(outcome)),
		FailurePolicyHash: Hash("fail:fuzz-v3:" + string(outcome)),
		Authority:         w.ownerPub,
		Outputs:           []string{slotName},
		FailureOutputs:    []string{"failure"},
	}
	rev := PlanRevision{
		GoalID:    goalID,
		Head:      goalID,
		Planner:   w.ownerPub.ID(),
		RequestID: "rev-1",
		Tasks:     []TaskSpec{task},
	}
	if _, err := goals.Apply(rev, Sign(w.owner, PlanSignatureDomain, rev)); err != nil {
		tb.Fatal(err)
	}
	protoID := "fuzz-proto-" + string(outcome) + "-" + slotName
	spec := makeV3ProtocolSpec(protoID, "Fuzz V3 protocol "+string(outcome), w.ownerPub, w.workerPub, w.witnessPub)
	claimReq := ClaimRequest{
		GoalID:             goalID,
		TaskID:             task.ID(),
		WorkerID:           w.workerPub.ID(),
		RequestID:          "claim-1",
		ProtocolID:         protoID,
		ExpectedGeneration: 0,
		LeaseUntilHeight:   20,
	}
	lease, err := coord.Claim(claimReq, Sign(w.owner, ClaimSignatureDomain, claimReq), spec, 1)
	if err != nil {
		tb.Fatal(err)
	}
	opts := v3FinalizeOpts{
		GoalID:            goalID,
		TaskID:            task.ID(),
		Generation:        1,
		FinalizedAtHeight: 5,
		Outcome:           outcome,
	}
	switch outcome {
	case TaskAccepted:
		opts.Outputs = []NamedArtifact{{Name: slotName, Ref: fuzzArtifactRef(content)}}
	case TaskRejected:
		opts.Outputs = []NamedArtifact{{Name: "failure", Ref: fuzzArtifactRef(content)}}
	case TaskIncomplete:
		opts.IncompleteArtifacts = []NamedArtifact{{Name: slotName, Ref: fuzzArtifactRef(content)}}
	}
	protoBundle, head := finalizeV3ProtocolInStore(tb, attempts, spec, w, opts)
	res, err := coord.Finalize(lease, head, 6)
	if err != nil {
		tb.Fatal(err)
	}
	specDigest, err := spec.Digest()
	if err != nil {
		tb.Fatal(err)
	}
	claimV3, err := SignTaskClaimV3(w.owner, TaskClaimV3{
		GoalID:             goalID,
		TaskID:             task.ID(),
		AuthorityID:        w.ownerPub.ID(),
		WorkerID:           w.workerPub.ID(),
		RequestID:          "claim-1",
		ProtocolID:         protoID,
		SpecDigest:         specDigest,
		ExpectedGeneration: 0,
		Generation:         1,
		LeaseUntilHeight:   20,
	})
	if err != nil {
		tb.Fatal(err)
	}
	handoff, err := coord.ExportHandoffV3(claimV3, head, TrustedSoDContextV3{})
	if err != nil {
		tb.Fatal(err)
	}
	pins := TaskHandoffV3Pins{
		ExpectedGoalID:     goalID,
		ExpectedTaskID:     task.ID(),
		ExpectedAuthority:  w.ownerPub.ID(),
		ExpectedResultHash: Hash(res),
	}
	if _, _, err := VerifyTaskHandoffV3(handoff, pins); err != nil {
		tb.Fatalf("seed TaskHandoffV3(%s) failed verification: %v", outcome, err)
	}
	return handoff, pins, protoBundle
}

func fuzzBuildV3TwoPhaseSealedSeed(tb testing.TB) (V3AccordExportBundle, string, string) {
	tb.Helper()
	key := sharedTestSealedTallyKey(tb)
	proposer := fuzzNewActor(tb)
	freezer := fuzzNewActor(tb)
	tallyAuth := fuzzNewActor(tb)
	v1, v2 := fuzzNewActor(tb), fuzzNewActor(tb)
	spec := TwoPhaseSealedAccordSpec{
		AccordID:            "fuzz-v3-sealed-accord",
		Nonce:               "fuzz-sealed-nonce",
		Purpose:             "Fuzz V3 two-phase sealed accord",
		Scope:               "fuzz/v3/sealed",
		Participants:        []Public{proposer.pub, freezer.pub, tallyAuth.pub, v1.pub, v2.pub},
		AuthorizedProposers: []string{proposer.pub.ID()},
		FreezeAuthority:     freezer.pub.ID(),
		TallyAuthority:      tallyAuth.pub.ID(),
		PaillierPublicKey:   key.PublicKey(),
		Voters: []TwoPhaseVoter{
			{Actor: v1.pub.ID(), Weight: 2},
			{Actor: v2.pub.ID(), Weight: 1},
		},
		MinProposals: 2,
		MaxOptions:   2,
		BallotMode:   BallotSingleChoice,
		TieBreak:     TieBreakLexicographicID,
	}
	acc, err := NewTwoPhaseSealedAccord(spec)
	if err != nil {
		tb.Fatal(err)
	}
	optA := AccordOption{
		ID:       "opt-a",
		Title:    "Option A",
		Priority: 1,
		Binding:  OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("act-a")},
	}
	optB := AccordOption{
		ID:       "opt-b",
		Title:    "Option B",
		Priority: 2,
		Binding:  OptionBinding{Kind: BindingDisposition, Disposition: DispositionRetry, ActionHash: Hash("act-b")},
	}
	if _, err := acc.ProposeOption(proposer.id, optA, 10); err != nil {
		tb.Fatal(err)
	}
	if _, err := acc.ProposeOption(proposer.id, optB, 11); err != nil {
		tb.Fatal(err)
	}
	freeze, err := acc.FreezeProposals(freezer.id, 20)
	if err != nil {
		tb.Fatal(err)
	}
	b1, err := EncryptTwoPhaseSealedBallot(spec, freeze, v1.id, map[string]BallotPosition{"opt-a": BallotApprove, "opt-b": BallotDissent}, Hash("sr1"), 21)
	if err != nil {
		tb.Fatal(err)
	}
	b2, err := EncryptTwoPhaseSealedBallot(spec, freeze, v2.id, map[string]BallotPosition{"opt-a": BallotApprove, "opt-b": BallotAbstain}, Hash("sr2"), 22)
	if err != nil {
		tb.Fatal(err)
	}
	if err := acc.CastSealedBallot(b1); err != nil {
		tb.Fatal(err)
	}
	if err := acc.CastSealedBallot(b2); err != nil {
		tb.Fatal(err)
	}
	if _, err := acc.Tally(tallyAuth.id, key, 30); err != nil {
		tb.Fatal(err)
	}
	bundle := NewV3TwoPhaseSealedAccordExportBundle(acc.Bundle())
	res, err := VerifyV3AccordBundle(bundle, spec.AccordID, "", TrustedSoDContextV3{})
	if err != nil {
		tb.Fatalf("seed TwoPhaseSealedAccord failed verification: %v", err)
	}
	return bundle, res.AccordID, res.Head
}

func FuzzVerifyV3AccordBundle(f *testing.F) {
	opts := []AccordOption{
		{ID: "opt-a", Title: "Approve rollout", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("fuzz-act-a")}},
		{ID: "opt-b", Title: "Hold rollout", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionRefuse, ActionHash: Hash("fuzz-act-b")}},
	}
	_, pubDecided, pubDecidedHead := buildV3ResolvedPublicAccord(f, "fuzz-pub-decided", "n-decided", "fuzz/accord", opts, "opt-a", 20)
	_, pubDeadlocked, pubDeadlockedHead := buildV3ResolvedPublicAccord(f, "fuzz-pub-deadlocked", "n-deadlocked", "fuzz/accord", opts, "", 20)
	sealedBundle, sealedID, sealedHead := fuzzBuildV3TwoPhaseSealedSeed(f)

	type seedEntry struct {
		bundle V3AccordExportBundle
		id     string
		head   string
	}
	seeds := []seedEntry{
		{pubDecided, "fuzz-pub-decided", pubDecidedHead},
		{pubDeadlocked, "fuzz-pub-deadlocked", pubDeadlockedHead},
		{sealedBundle, sealedID, sealedHead},
	}
	seedDigests := make(map[[2]string]string, len(seeds))
	for _, s := range seeds {
		raw, err := EncodeV3AccordExportBundleCanonical(s.bundle)
		if err != nil {
			f.Fatalf("EncodeV3AccordExportBundleCanonical(%s): %v", s.id, err)
		}
		if _, err := VerifyV3AccordBundle(s.bundle, s.id, s.head, TrustedSoDContextV3{}); err != nil {
			f.Fatalf("VerifyV3AccordBundle(%s): %v", s.id, err)
		}
		seedDigests[[2]string{s.id, s.head}] = CanonicalJSONDigest(raw)
		f.Add(raw, s.id, s.head)
	}

	// Targeted adversarial wire mutations.
	baseRaw, err := EncodeV3AccordExportBundleCanonical(pubDecided)
	if err != nil {
		f.Fatal(err)
	}
	addMutated := func(mutate func(*V3AccordExportBundle)) {
		var cp V3AccordExportBundle
		if err := json.Unmarshal(baseRaw, &cp); err != nil {
			f.Fatal(err)
		}
		mutate(&cp)
		if raw, err := json.Marshal(cp); err == nil {
			f.Add(raw, "fuzz-pub-decided", pubDecidedHead)
		}
	}
	addMutated(func(b *V3AccordExportBundle) { b.WireGeneration = 2 })
	addMutated(func(b *V3AccordExportBundle) { b.WireSchema = "nexum.wire/v2" })
	addMutated(func(b *V3AccordExportBundle) { b.WireKind = WireKindAccordTwoPhaseSealedV3 })
	addMutated(func(b *V3AccordExportBundle) {
		if b.Public != nil && len(b.Public.Ballots) > 0 && len(b.Public.Ballots[0].Signature) > 0 {
			b.Public.Ballots[0].Signature[0] ^= 0xff
		}
	})
	addMutated(func(b *V3AccordExportBundle) {
		if b.Public != nil && b.Public.Outcome != nil && len(b.Public.Outcome.Signature) > 0 {
			b.Public.Outcome.Signature[0] ^= 0xff
		}
	})
	f.Add([]byte(`{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","unknown":1}`), "fuzz-pub-decided", pubDecidedHead)
	f.Add([]byte(`{"wire_generation":3,"wire_generation":3}`), "fuzz-pub-decided", pubDecidedHead)
	f.Add([]byte(`{`), "fuzz-pub-decided", pubDecidedHead)
	f.Add([]byte(`null`), "", "")

	checkAccepted := func(t *testing.T, bundle V3AccordExportBundle, expectedID, expectedHead string, res V3AccordVerifiedResult) {
		t.Helper()
		if res.AccordID == "" || res.Head == "" || res.Phase == "" {
			t.Fatalf("verified V3 accord missing core fields: %+v", res)
		}
		if expectedID != "" && res.AccordID != expectedID {
			t.Fatalf("verified accord_id %q != expected %q", res.AccordID, expectedID)
		}
		if expectedHead != "" && res.Head != expectedHead {
			t.Fatalf("verified head %q != expected %q", res.Head, expectedHead)
		}
		res2, err := VerifyV3AccordBundle(bundle, expectedID, expectedHead, TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("non-deterministic VerifyV3AccordBundle: %v", err)
		}
		if res2.AccordID != res.AccordID || res2.Head != res.Head || res2.Phase != res.Phase {
			t.Fatalf("non-deterministic V3 accord result: %+v vs %+v", res, res2)
		}
		if wantDigest, ok := seedDigests[[2]string{res.AccordID, res.Head}]; ok {
			if canon, err := EncodeV3AccordExportBundleCanonical(bundle); err == nil && CanonicalJSONDigest(canon) != wantDigest {
				t.Fatalf("mutated V3 accord verified under original seed pins (%s,%s)", res.AccordID, res.Head)
			}
		}
		// Fail-closed pin and wire generation checks.
		if _, err := VerifyV3AccordBundle(bundle, fuzzFlipHex(res.AccordID), res.Head, TrustedSoDContextV3{}); err == nil {
			t.Fatal("VerifyV3AccordBundle accepted mutated expectedAccordID")
		}
		if _, err := VerifyV3AccordBundle(bundle, res.AccordID, fuzzFlipHex(res.Head), TrustedSoDContextV3{}); err == nil {
			t.Fatal("VerifyV3AccordBundle accepted mutated expectedHead")
		}
		badGen := bundle
		badGen.WireGeneration = 2
		if _, err := VerifyV3AccordBundle(badGen, res.AccordID, res.Head, TrustedSoDContextV3{}); err == nil {
			t.Fatal("VerifyV3AccordBundle accepted WireGeneration=2")
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte, expectedID, expectedHead string) {
		if bundle, err := DecodeV3AccordExportBundleStrict(raw); err == nil {
			if res, err := VerifyV3AccordBundle(bundle, expectedID, expectedHead, TrustedSoDContextV3{}); err == nil {
				checkAccepted(t, bundle, expectedID, expectedHead, res)
			}
			if res, err := VerifyV3AccordBundle(bundle, "", "", TrustedSoDContextV3{}); err == nil {
				checkAccepted(t, bundle, res.AccordID, res.Head, res)
			}
		} else {
			if _, vErr := VerifyV3AccordBundle(V3AccordExportBundle{}, expectedID, expectedHead, TrustedSoDContextV3{}); vErr == nil {
				t.Fatal("VerifyV3AccordBundle accepted zero bundle")
			}
		}
	})
}

func FuzzVerifyTaskHandoffV3(f *testing.F) {
	accepted, acceptedPins, _ := fuzzBuildV3TaskHandoff(f, TaskAccepted, "answer", "accepted v3 deliverable")
	rejected, rejectedPins, _ := fuzzBuildV3TaskHandoff(f, TaskRejected, "answer", "rejected v3 diagnostic")
	incomplete, incompletePins, _ := fuzzBuildV3TaskHandoff(f, TaskIncomplete, "answer", "partial v3 draft")

	type seedEntry struct {
		h    TaskHandoffV3
		pins TaskHandoffV3Pins
	}
	seeds := []seedEntry{
		{accepted, acceptedPins},
		{rejected, rejectedPins},
		{incomplete, incompletePins},
	}
	seedDigests := make(map[[4]string]string, len(seeds))
	for _, s := range seeds {
		raw, err := EncodeCanonicalJSON(s.h, MaxWireBundleBytes)
		if err != nil {
			f.Fatal(err)
		}
		seedDigests[[4]string{s.pins.ExpectedGoalID, s.pins.ExpectedTaskID, s.pins.ExpectedAuthority, s.pins.ExpectedResultHash}] = CanonicalJSONDigest(raw)
		f.Add(raw, s.pins.ExpectedGoalID, s.pins.ExpectedTaskID, s.pins.ExpectedAuthority, s.pins.ExpectedResultHash)
	}

	// Targeted mutations against accepted seed.
	baseRaw, err := EncodeCanonicalJSON(accepted, MaxWireBundleBytes)
	if err != nil {
		f.Fatal(err)
	}
	addMutated := func(mutate func(*TaskHandoffV3)) {
		var cp TaskHandoffV3
		if err := json.Unmarshal(baseRaw, &cp); err != nil {
			f.Fatal(err)
		}
		mutate(&cp)
		if raw, err := json.Marshal(cp); err == nil {
			f.Add(raw, acceptedPins.ExpectedGoalID, acceptedPins.ExpectedTaskID, acceptedPins.ExpectedAuthority, acceptedPins.ExpectedResultHash)
		}
	}
	addMutated(func(h *TaskHandoffV3) { h.WireGeneration = 2 })
	addMutated(func(h *TaskHandoffV3) {
		if len(h.Claim.Signature) > 0 {
			h.Claim.Signature[0] ^= 0xff
		}
	})
	addMutated(func(h *TaskHandoffV3) {
		if len(h.Terminal.Signature) > 0 {
			h.Terminal.Signature[0] ^= 0xff
		}
	})
	addMutated(func(h *TaskHandoffV3) {
		h.Claim.ParentLease = &ParentLeaseRef{
			ParentGoalID:     acceptedPins.ExpectedGoalID,
			ParentTaskID:     acceptedPins.ExpectedTaskID,
			ParentGeneration: 1,
			ParentWorkerID:   h.Claim.WorkerID,
			ParentProtocolID: h.Claim.ProtocolID,
		}
		h.Claim.Envelope = &AttenuatedEnvelope{
			PathPrefixes:       []string{"etc"},
			ParentPathPrefixes: []string{"src"},
			MaxDepth:           2,
			CurrentDepth:       1,
		}
	})
	f.Add([]byte(`{"wire_generation":2}`), acceptedPins.ExpectedGoalID, acceptedPins.ExpectedTaskID, acceptedPins.ExpectedAuthority, acceptedPins.ExpectedResultHash)
	f.Add([]byte(`{`), "", "", "", "")

	f.Fuzz(func(t *testing.T, raw []byte, goalID, taskID, authorityID, resultHash string) {
		var handoff TaskHandoffV3
		if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &handoff); err != nil {
			if _, _, vErr := VerifyTaskHandoffV3(TaskHandoffV3{}, TaskHandoffV3Pins{
				ExpectedGoalID:     goalID,
				ExpectedTaskID:     taskID,
				ExpectedAuthority:  authorityID,
				ExpectedResultHash: resultHash,
			}); vErr == nil {
				t.Fatal("VerifyTaskHandoffV3 accepted zero handoff")
			}
			return
		}
		pins := TaskHandoffV3Pins{
			ExpectedGoalID:     goalID,
			ExpectedTaskID:     taskID,
			ExpectedAuthority:  authorityID,
			ExpectedResultHash: resultHash,
		}
		res, fact, err := VerifyTaskHandoffV3(handoff, pins)
		if err != nil {
			return
		}
		if res.Lease.GoalID != goalID || res.Lease.TaskID != taskID || fact.Outcome != res.Outcome {
			t.Fatalf("verified TaskHandoffV3 invariant mismatch: res=%+v fact=%+v", res, fact)
		}
		res2, fact2, err := VerifyTaskHandoffV3(handoff, pins)
		if err != nil {
			t.Fatalf("non-deterministic VerifyTaskHandoffV3: %v", err)
		}
		if res2.Head != res.Head || fact2.ProofHash != fact.ProofHash {
			t.Fatalf("non-deterministic TaskHandoffV3 verification outputs")
		}
		if wantDigest, ok := seedDigests[[4]string{goalID, taskID, authorityID, resultHash}]; ok {
			if canon, err := EncodeCanonicalJSON(handoff, MaxWireBundleBytes); err == nil && CanonicalJSONDigest(canon) != wantDigest {
				t.Fatalf("mutated TaskHandoffV3 verified under original seed pins")
			}
		}
		// Fail-closed pin checks.
		badPins := pins
		badPins.ExpectedGoalID = fuzzFlipHex(goalID)
		if _, _, err := VerifyTaskHandoffV3(handoff, badPins); err == nil {
			t.Fatal("VerifyTaskHandoffV3 accepted mutated ExpectedGoalID")
		}
		badPins = pins
		badPins.ExpectedAuthority = fuzzFlipHex(authorityID)
		if _, _, err := VerifyTaskHandoffV3(handoff, badPins); err == nil {
			t.Fatal("VerifyTaskHandoffV3 accepted mutated ExpectedAuthority")
		}
	})
}

func FuzzVerifyProtocolV3EvidenceBundle(f *testing.F) {
	_, _, bAccepted := fuzzBuildV3TaskHandoff(f, TaskAccepted, "answer", "accepted evidence")
	_, _, bRejected := fuzzBuildV3TaskHandoff(f, TaskRejected, "answer", "rejected evidence")
	_, _, bIncomplete := fuzzBuildV3TaskHandoff(f, TaskIncomplete, "answer", "incomplete evidence")

	bundles := []ProtocolV3EvidenceBundle{bAccepted, bRejected, bIncomplete}
	seedDigests := make(map[[2]string]string, len(bundles))
	for _, b := range bundles {
		raw, err := EncodeCanonicalJSON(b, MaxWireBundleBytes)
		if err != nil {
			f.Fatal(err)
		}
		pins := ProtocolV3EvidencePins{
			ExpectedProtocolID: b.Spec.ProtocolID,
			ExpectedAuthority:  b.Authority.ID(),
		}
		if _, err := VerifyProtocolV3EvidenceBundle(b, pins); err != nil {
			f.Fatalf("seed ProtocolV3EvidenceBundle(%s) failed: %v", b.Spec.ProtocolID, err)
		}
		seedDigests[[2]string{b.Spec.ProtocolID, b.Authority.ID()}] = CanonicalJSONDigest(raw)
		f.Add(raw, b.Spec.ProtocolID, b.Authority.ID())
	}

	baseRaw, err := EncodeCanonicalJSON(bAccepted, MaxWireBundleBytes)
	if err != nil {
		f.Fatal(err)
	}
	addMutated := func(mutate func(*ProtocolV3EvidenceBundle)) {
		var cp ProtocolV3EvidenceBundle
		if err := json.Unmarshal(baseRaw, &cp); err != nil {
			f.Fatal(err)
		}
		mutate(&cp)
		if raw, err := json.Marshal(cp); err == nil {
			f.Add(raw, bAccepted.Spec.ProtocolID, bAccepted.Authority.ID())
		}
	}
	addMutated(func(b *ProtocolV3EvidenceBundle) { b.WireGeneration = 2 })
	addMutated(func(b *ProtocolV3EvidenceBundle) { b.WireKind = WireKindTaskHandoffV3 })
	addMutated(func(b *ProtocolV3EvidenceBundle) {
		if len(b.Terminal.Signature) > 0 {
			b.Terminal.Signature[0] ^= 0xff
		}
	})
	addMutated(func(b *ProtocolV3EvidenceBundle) {
		b.Terminal.TranscriptDigest = fuzzFlipHex(b.Terminal.TranscriptDigest)
	})
	f.Add([]byte(`{"wire_generation":2}`), bAccepted.Spec.ProtocolID, bAccepted.Authority.ID())
	f.Add([]byte(`{`), "", "")

	f.Fuzz(func(t *testing.T, raw []byte, protocolID, authorityID string) {
		var bundle ProtocolV3EvidenceBundle
		if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &bundle); err != nil {
			if _, vErr := VerifyProtocolV3EvidenceBundle(ProtocolV3EvidenceBundle{}, ProtocolV3EvidencePins{
				ExpectedProtocolID: protocolID,
				ExpectedAuthority:  authorityID,
			}); vErr == nil {
				t.Fatal("VerifyProtocolV3EvidenceBundle accepted zero bundle")
			}
			return
		}
		pins := ProtocolV3EvidencePins{
			ExpectedProtocolID: protocolID,
			ExpectedAuthority:  authorityID,
		}
		fact, err := VerifyProtocolV3EvidenceBundle(bundle, pins)
		if err != nil {
			return
		}
		if fact.ProtocolID != protocolID || fact.ProofHash == "" {
			t.Fatalf("verified ProtocolV3EvidenceBundle invariant mismatch: %+v", fact)
		}
		fact2, err := VerifyProtocolV3EvidenceBundle(bundle, pins)
		if err != nil {
			t.Fatalf("non-deterministic VerifyProtocolV3EvidenceBundle: %v", err)
		}
		if fact2.ProofHash != fact.ProofHash || fact2.ProtocolHead != fact.ProtocolHead {
			t.Fatalf("non-deterministic ProtocolV3EvidenceBundle output")
		}
		if wantDigest, ok := seedDigests[[2]string{protocolID, authorityID}]; ok {
			if canon, err := EncodeCanonicalJSON(bundle, MaxWireBundleBytes); err == nil && CanonicalJSONDigest(canon) != wantDigest {
				t.Fatalf("mutated ProtocolV3EvidenceBundle verified under original seed pins")
			}
		}
		badPins := pins
		badPins.ExpectedAuthority = fuzzFlipHex(authorityID)
		if _, err := VerifyProtocolV3EvidenceBundle(bundle, badPins); err == nil {
			t.Fatal("VerifyProtocolV3EvidenceBundle accepted mutated ExpectedAuthority")
		}
	})
}

func fuzzBuildGoalPlanWithGatesSeeds(tb testing.TB) ([]GoalPlan, map[[2]string]string) {
	tb.Helper()
	planner := fuzzNewActor(tb)
	authority := fuzzNewActor(tb)

	makePlan := func(nonce string, build func(goalID string, apply func(head, reqID string, gates []AccordGate, tasks ...TaskSpec) string)) GoalPlan {
		dir := filepath.Join(tb.TempDir(), nonce)
		key := bytes.Repeat([]byte{0x6b}, 32)
		goals, err := OpenGoalStore(dir, key)
		if err != nil {
			tb.Fatal(err)
		}
		goalID, err := goals.Create(GoalSpec{
			Nonce:                nonce,
			Purpose:              "Fuzz goal plan with gates " + nonce,
			ConstraintsHash:      Hash("constraints:" + nonce),
			CompletionPolicyHash: Hash("completion:" + nonce),
			Planners:             []Public{planner.pub},
		})
		if err != nil {
			tb.Fatal(err)
		}
		apply := func(head, reqID string, gates []AccordGate, tasks ...TaskSpec) string {
			rev := PlanRevision{
				GoalID:    goalID,
				Head:      head,
				Planner:   planner.pub.ID(),
				RequestID: reqID,
				Gates:     gates,
				Tasks:     tasks,
			}
			nextHead, err := goals.Apply(rev, Sign(planner.id, PlanSignatureDomain, rev))
			if err != nil {
				tb.Fatalf("goals.Apply(%s/%s): %v", nonce, reqID, err)
			}
			return nextHead
		}
		if build != nil {
			build(goalID, apply)
		}
		plan, err := goals.View(goalID)
		if err != nil {
			tb.Fatal(err)
		}
		return plan
	}

	makeTask := func(goalID, nonce string, deps []TaskDependency, gateDeps ...TaskGateDependency) TaskSpec {
		return TaskSpec{
			GoalID:            goalID,
			Nonce:             nonce,
			Purpose:           "Task " + nonce,
			Scope:             "fuzz/" + nonce,
			SpecificationHash: Hash("spec:" + nonce),
			AcceptanceHash:    Hash("acc:" + nonce),
			FailurePolicyHash: Hash("fail:" + nonce),
			Authority:         authority.pub,
			Outputs:           []string{"out"},
			FailureOutputs:    []string{"diag"},
			Dependencies:      deps,
			GateDependencies:  gateDeps,
		}
	}

	// 1. Rich multi-revision conditional DAG covering all 3 terminal RequiredPhase values,
	// ExpectedCommitment, ExpectedDeadlockReason, AllowedOptions, and multi-gate fan-in.
	richPlan := makePlan("fuzz-gates-rich", func(goalID string, apply func(string, string, []AccordGate, ...TaskSpec) string) {
		upPatch := makeTask(goalID, "up-patch", nil)
		upSafety := makeTask(goalID, "up-safety", nil)
		h1 := apply(goalID, "rev-1", nil, upPatch, upSafety)

		releaseGate := AccordGate{
			ID:             "release-gate",
			GoalID:         goalID,
			AccordID:       Hash("accord-release"),
			Purpose:        "Select rollout strategy",
			AllowedOptions: []string{"full-rollout", "canary-rollout", "hold-and-remediate"},
		}
		canaryTask := makeTask(
			goalID, "canary-task",
			[]TaskDependency{
				{Input: "patch", TaskID: upPatch.ID(), ProtocolID: Hash("p1"), Head: Hash("h1"), Slot: "out", Digest: Hash("d1"), Outcome: TaskAccepted},
				{Input: "safety", TaskID: upSafety.ID(), ProtocolID: Hash("p2"), Head: Hash("h2"), Slot: "out", Digest: Hash("d2"), Outcome: TaskIncomplete},
			},
			TaskGateDependency{
				GateID:             "release-gate",
				RequiredPhase:      AccordPhaseDecided,
				OptionID:           "canary-rollout",
				ExpectedCommitment: Hash("canary-binding"),
			},
		)
		deadlockTask := makeTask(
			goalID, "deadlock-task", nil,
			TaskGateDependency{
				GateID:                 "release-gate",
				RequiredPhase:          AccordPhaseDeadlocked,
				ExpectedDeadlockReason: DeadlockNoQuorum,
			},
		)
		expiredTask := makeTask(
			goalID, "expired-task", nil,
			TaskGateDependency{
				GateID:        "release-gate",
				RequiredPhase: AccordPhaseExpired,
			},
		)
		h2 := apply(h1, "rev-2", []AccordGate{releaseGate}, canaryTask, deadlockTask, expiredTask)

		auditGate := AccordGate{
			ID:       "audit-gate",
			GoalID:   goalID,
			AccordID: Hash("accord-audit"),
			Purpose:  "Secondary unrestricted audit gate",
		}
		dualGateTask := makeTask(
			goalID, "dual-gate-task", nil,
			TaskGateDependency{GateID: "release-gate", RequiredPhase: AccordPhaseDecided, OptionID: "full-rollout"},
			TaskGateDependency{GateID: "audit-gate", RequiredPhase: AccordPhaseDecided, OptionID: "audit-pass"},
		)
		apply(h2, "rev-3", []AccordGate{auditGate}, dualGateTask)
	})

	// 2. Gate-only revision followed by a task revision referencing the prior-revision gate.
	gateOnlyPlan := makePlan("fuzz-gates-only-rev", func(goalID string, apply func(string, string, []AccordGate, ...TaskSpec) string) {
		g := AccordGate{
			ID:             "policy-gate",
			GoalID:         goalID,
			AccordID:       Hash("accord-policy"),
			Purpose:        "Declare gate before tasks",
			AllowedOptions: []string{"approve"},
		}
		h1 := apply(goalID, "rev-gate-only", []AccordGate{g})
		t1 := makeTask(goalID, "gated-after", nil, TaskGateDependency{
			GateID:        "policy-gate",
			RequiredPhase: AccordPhaseDecided,
			OptionID:      "approve",
		})
		apply(h1, "rev-task", nil, t1)
	})

	// 3. Genesis plan (0 revisions).
	genesisPlan := makePlan("fuzz-gates-genesis", nil)

	plans := []GoalPlan{richPlan, gateOnlyPlan, genesisPlan}
	seedHashes := make(map[[2]string]string, len(plans))
	for _, p := range plans {
		gid := p.Spec.ID()
		if err := VerifyGoalPlan(p, gid, p.Head); err != nil {
			tb.Fatalf("seed GoalPlan %s failed verification: %v", p.Spec.Nonce, err)
		}
		seedHashes[[2]string{gid, p.Head}] = Hash(p)
	}
	return plans, seedHashes
}

func FuzzVerifyGoalPlanWithGates(f *testing.F) {
	plans, seedPlanHashes := fuzzBuildGoalPlanWithGatesSeeds(f)

	for _, p := range plans {
		raw, err := json.Marshal(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw, p.Spec.ID(), p.Head)
	}

	// Targeted adversarial mutations on richPlan.
	rich := plans[0]
	richGoalID := rich.Spec.ID()
	richHead := rich.Head
	addMutated := func(mutate func(*GoalPlan)) {
		rawBase, err := json.Marshal(rich)
		if err != nil {
			f.Fatal(err)
		}
		var clone GoalPlan
		if err := json.Unmarshal(rawBase, &clone); err != nil {
			f.Fatal(err)
		}
		mutate(&clone)
		if raw, err := json.Marshal(clone); err == nil {
			f.Add(raw, richGoalID, richHead)
		}
	}
	addMutated(func(p *GoalPlan) { p.Revisions[1].Signature[0] ^= 0xff })
	addMutated(func(p *GoalPlan) { p.Revisions = p.Revisions[:len(p.Revisions)-1] })
	addMutated(func(p *GoalPlan) {
		p.Revisions[1].Revision.Gates[0].AccordID = fuzzFlipHex(p.Revisions[1].Revision.Gates[0].AccordID)
	})
	addMutated(func(p *GoalPlan) { p.Revisions[1].Revision.Gates[0].ID = "bad\x00gate" })
	addMutated(func(p *GoalPlan) {
		p.Revisions[1].Revision.Tasks[0].GateDependencies[0].RequiredPhase = AccordPhaseOpen
	})
	addMutated(func(p *GoalPlan) { p.Revisions[1].Revision.Tasks[0].GateDependencies[0].OptionID = "disallowed-opt" })
	addMutated(func(p *GoalPlan) { p.Revisions[1].Revision.Tasks[0].GateDependencies[0].GateID = "missing-gate" })
	addMutated(func(p *GoalPlan) {
		p.Revisions[1].Revision.Tasks[1].GateDependencies[0].OptionID = "forbidden-on-deadlock"
	})
	addMutated(func(p *GoalPlan) {
		p.Revisions[1].Revision.Tasks[2].GateDependencies[0].ExpectedCommitment = Hash("forbidden-on-expired")
	})
	addMutated(func(p *GoalPlan) { p.Revisions[2].Revision.Gates[0].ID = "release-gate" })

	f.Add([]byte(`{`), richGoalID, richHead)
	f.Add([]byte(`{}`), richGoalID, richHead)
	f.Add([]byte(`null`), "", "")
	f.Add([]byte(`[]`), "not-hex", "not-hex")

	checkAccepted := func(t *testing.T, plan GoalPlan, goalID, head string) {
		t.Helper()
		if plan.Spec.ID() != goalID || plan.Head != head {
			t.Fatalf("verified GoalPlan pin mismatch: got (%s,%s), want (%s,%s)", plan.Spec.ID(), plan.Head, goalID, head)
		}
		if err := VerifyGoalPlan(plan, goalID, head); err != nil {
			t.Fatalf("non-deterministic VerifyGoalPlan: %v", err)
		}
		if wantHash, ok := seedPlanHashes[[2]string{goalID, head}]; ok && Hash(plan) != wantHash {
			t.Fatalf("mutated GoalPlan verified under original seed pins (%s,%s)", goalID, head)
		}

		// Verify gate and task-gate invariants across all accepted revisions.
		declaredGates := make(map[string]AccordGate)
		for _, signed := range plan.Revisions {
			if len(signed.Revision.Tasks) == 0 && len(signed.Revision.Gates) == 0 {
				t.Fatal("verified GoalPlan contained empty revision")
			}
			for _, g := range signed.Revision.Gates {
				if err := g.validate(goalID); err != nil {
					t.Fatalf("verified GoalPlan has invalid gate %q: %v", g.ID, err)
				}
				if _, dup := declaredGates[g.ID]; dup {
					t.Fatalf("verified GoalPlan has duplicate gate %q", g.ID)
				}
				declaredGates[g.ID] = g
			}
			for _, task := range signed.Revision.Tasks {
				if err := task.validate(goalID); err != nil {
					t.Fatalf("verified GoalPlan has invalid task %q: %v", task.Nonce, err)
				}
				for _, gd := range task.GateDependencies {
					g, ok := declaredGates[gd.GateID]
					if !ok {
						t.Fatalf("verified GoalPlan task %q references undeclared gate %q", task.Nonce, gd.GateID)
					}
					if !isTerminalAccordPhase(gd.RequiredPhase) {
						t.Fatalf("verified GoalPlan task %q has non-terminal gate phase %q", task.Nonce, gd.RequiredPhase)
					}
					if gd.RequiredPhase == AccordPhaseDecided && len(g.AllowedOptions) > 0 && !slices.Contains(g.AllowedOptions, gd.OptionID) {
						t.Fatalf("verified GoalPlan task %q option %q outside AllowedOptions %v", task.Nonce, gd.OptionID, g.AllowedOptions)
					}
				}
			}
		}

		// Fail-closed checks on mutated pins and plan fields.
		if err := VerifyGoalPlan(plan, fuzzFlipHex(goalID), head); err == nil {
			t.Fatal("VerifyGoalPlan accepted mutated expectedGoalID")
		}
		if err := VerifyGoalPlan(plan, goalID, fuzzFlipHex(head)); err == nil {
			t.Fatal("VerifyGoalPlan accepted mutated expectedHead")
		}
		mutSpec := plan
		mutSpec.Spec.Purpose += "-mut"
		if err := VerifyGoalPlan(mutSpec, goalID, head); err == nil {
			t.Fatal("VerifyGoalPlan accepted mutated Spec.Purpose")
		}
		if len(plan.Revisions) > 0 {
			rawCopy, err := json.Marshal(plan)
			if err != nil {
				t.Fatal(err)
			}
			var mutSig GoalPlan
			if err := json.Unmarshal(rawCopy, &mutSig); err != nil {
				t.Fatal(err)
			}
			mutSig.Revisions[0].Signature[0] ^= 0x01
			if err := VerifyGoalPlan(mutSig, goalID, head); err == nil {
				t.Fatal("VerifyGoalPlan accepted flipped revision signature bit")
			}

			mutTrunc := plan
			mutTrunc.Revisions = plan.Revisions[:len(plan.Revisions)-1]
			if err := VerifyGoalPlan(mutTrunc, goalID, head); err == nil {
				t.Fatal("VerifyGoalPlan accepted truncated revision list")
			}
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte, expectedGoalID, expectedHead string) {
		var plan GoalPlan
		if err := json.Unmarshal(raw, &plan); err != nil {
			if vErr := VerifyGoalPlan(GoalPlan{}, expectedGoalID, expectedHead); vErr == nil {
				t.Fatal("VerifyGoalPlan accepted zero GoalPlan")
			}
			return
		}
		if err := VerifyGoalPlan(plan, expectedGoalID, expectedHead); err == nil {
			checkAccepted(t, plan, expectedGoalID, expectedHead)
		}
		if plan.Spec.validate() == nil {
			derivedGoalID := plan.Spec.ID()
			derivedHead := plan.Head
			if derivedGoalID != expectedGoalID || derivedHead != expectedHead {
				if err := VerifyGoalPlan(plan, derivedGoalID, derivedHead); err == nil {
					checkAccepted(t, plan, derivedGoalID, derivedHead)
				}
			}
		}
	})
}
