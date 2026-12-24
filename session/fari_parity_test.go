package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session/internal/sessioncore"
)

func TestFariSessionCoreBoundariesAndFailClosedValidation(t *testing.T) {
	t.Parallel()

	// 1. adapterID exact 128-byte UTF-8 boundary, 129-byte rejection, control/slash/invalid-UTF-8 rejection.
	if err := adapterID(strings.Repeat("a", 128)); err != nil {
		t.Fatalf("128-byte ASCII ID rejected: %v", err)
	}
	if err := adapterID(strings.Repeat("é", 64)); err != nil { // 128 bytes
		t.Fatalf("128-byte UTF-8 ID rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		strings.Repeat("a", 129),
		strings.Repeat("é", 65),
		strings.Repeat("x", 300),
		" lead",
		"trail ",
		"a/b",
		"a\\b",
		"a\x00b",
		string([]byte{0xff, 'a'}),
	} {
		if err := adapterID(bad); !errors.Is(err, adapter.ErrItem) {
			t.Fatalf("adapterID(%q) = %v, want adapter.ErrItem", bad, err)
		}
	}

	// 2. boundedText 4096-byte UTF-8 boundary & control/NUL/surrogate-like byte checks.
	if err := boundedText("αβγ " + strings.Repeat("b", 4088)); err != nil { // 4095 bytes
		t.Fatalf("boundedText within 4096 rejected: %v", err)
	}
	if err := boundedText(strings.Repeat("c", 4096)); err != nil {
		t.Fatalf("boundedText(4096) rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		strings.Repeat("c", 4097),
		strings.Repeat("c", 5000),
		"line\nbreak",
		"tab\there",
		"nul\x00byte",
		"del\x7fchar",
		string([]byte{'a', 0xfe, 'b'}),
	} {
		if err := boundedText(bad); !errors.Is(err, adapter.ErrItem) {
			t.Fatalf("boundedText(%dB) = %v, want adapter.ErrItem", len(bad), err)
		}
	}

	// 3. 64-hex & binary NXOR proof header with arbitrary non-UTF8 tail.
	if !isValid64Hex("0123456789abcdefABCDEF0123456789abcdefABCDEF0123456789abcdef0123") {
		t.Fatal("valid 64-hex string rejected")
	}
	for _, bad := range []string{"", strings.Repeat("0", 63), strings.Repeat("0", 65), strings.Repeat("g", 64)} {
		if isValid64Hex(bad) {
			t.Fatalf("invalid 64-hex %q accepted", bad)
		}
	}
	if !isBinaryNXORProofBool([]byte{'N', 'X', 'O', 'R', 1, 0xff, 0x00, 0xfe}) {
		t.Fatal("valid binary NXOR proof with non-UTF-8 bytes rejected")
	}
	for _, bad := range [][]byte{{'N', 'X', 'O', 'R', 1}, {'N', 'X', 'O', 'R', 2, 1}, []byte("short")} {
		if isBinaryNXORProofBool(bad) {
			t.Fatalf("invalid NXOR proof %x accepted", bad)
		}
	}

	// 4. Envelope prefix classification & multi-payload decode rejection.
	for _, nonEnv := range [][]byte{[]byte("hello\nworld"), []byte{0xff, 0x00, '\n'}, nil} {
		if IsEnvelope(nonEnv) {
			t.Fatalf("non-envelope accepted by IsEnvelope: %x", nonEnv)
		}
		if _, err := decode(nonEnv); !errors.Is(err, errNotEnvelope) {
			t.Fatalf("decode(%x) = %v, want errNotEnvelope", nonEnv, err)
		}
	}
	_, senderPub := newV3TestID(t)
	multiBody, err := json.Marshal(Envelope{
		Version:     versionV3,
		Kind:        kindApply,
		ProtocolID:  "p1",
		CommandHash: strings.Repeat("a", 64),
		Signed:      []byte("{}"),
		CausalSoD:   &nex.CausalSoDProofBundle{},
		Sender:      senderPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	multiWire := append([]byte(magicV3), multiBody...)
	if _, err := decode(multiWire); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("multi-payload decode err=%v, want adapter.ErrForeign", err)
	}

	// 5. peerSyncStore corrupted frame fails closed via Fari frame validator.
	dir := filepath.Join(t.TempDir(), "sync")
	key := make([]byte, 32)
	ps, err := openPeerSyncStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ps.fileForKey("corrupt"), []byte("COMLINKPEERSYNC0\x00short"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Read("corrupt"); err == nil {
		t.Fatal("expected error reading corrupted peer sync frame")
	}

	// 6. Spec MultiPartyWithTerms bounds: 8 witnesses pass, 9 fail, duplicate witness fails.
	_, decPub := newV3TestID(t)
	_, wrkPub := newV3TestID(t)
	w8 := make([]nex.Public, 8)
	for i := range w8 {
		_, w8[i] = newV3TestID(t)
	}
	if _, err := MultiPartyWithTerms(decPub, wrkPub, w8, "8 witnesses", "n-w8", nil); err != nil {
		t.Fatalf("8 distinct witnesses rejected: %v", err)
	}
	_, w9 := newV3TestID(t)
	if _, err := MultiPartyWithTerms(decPub, wrkPub, append(w8, w9), "9 witnesses", "n-w9", nil); !errors.Is(err, nex.ErrProtocolV3Spec) {
		t.Fatalf("9 witnesses err=%v, want ErrProtocolV3Spec", err)
	}
	if _, err := MultiPartyWithTerms(decPub, wrkPub, []nex.Public{w8[0], w8[0]}, "dup", "n-dup", nil); !errors.Is(err, nex.ErrProtocolV3Spec) {
		t.Fatalf("duplicate witness err=%v, want ErrProtocolV3Spec", err)
	}
}

func TestFariSessionCallerConvergenceAndStaleAckRejection(t *testing.T) {
	t.Parallel()

	aliceID, _ := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)
	witID, witPub := newV3TestID(t)

	alice, err := Open(filepath.Join(t.TempDir(), "alice"), aliceID, "t-parity")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(t.TempDir(), "bob"), bobID, "t-parity")
	if err != nil {
		t.Fatal(err)
	}
	wit, err := Open(filepath.Join(t.TempDir(), "wit"), witID, "t-parity")
	if err != nil {
		t.Fatal(err)
	}

	_, openEnv, err := alice.OpenWithWitness(bobPub, witPub, "parity end-to-end", "nonce-parity-1")
	if err != nil {
		t.Fatal(err)
	}
	envOpen, err := decode(openEnv)
	if err != nil {
		t.Fatal(err)
	}
	protoID := envOpen.ProtocolID
	deliverWithAck := func(from, to *Session, raw []byte) {
		t.Helper()
		ack, _, err := to.IncomingWithAck(raw, from.self)
		if err != nil {
			t.Fatalf("IncomingWithAck: %v", err)
		}
		if _, gotAck, err := from.IncomingWithAck(ack, to.self); err != nil || !gotAck {
			t.Fatalf("return ack err=%v gotAck=%v", err, gotAck)
		}
	}

	deliverWithAck(alice, bob, openEnv)
	deliverWithAck(alice, wit, openEnv)

	artBody := []byte("verified parity payload")
	sum := sha256.Sum256(artBody)
	art := nex.NamedArtifact{
		Name: "answer",
		Ref:  nex.ArtifactRef{Digest: hex.EncodeToString(sum[:]), Size: uint64(len(artBody)), MediaType: "text/plain"},
	}

	repIn := agreementInput(protoID, "req-rep-1", "report", "peer")
	repIn.Summary = "parity work report"
	repIn.Artifacts = []nex.NamedArtifact{art}
	repEnv := mustApply(t, bob, repIn)
	repEnvObj, err := decode(repEnv)
	if err != nil {
		t.Fatal(err)
	}

	// Deliver stale "open" ack claiming it satisfies the "report" step (stepIdx=1): must fail closed.
	staleAck := AckPayload{
		ProtocolID:  protoID,
		CommandHash: repEnvObj.CommandHash,
		ReceiptHead: envOpen.CommandHash,
		Phase:       "open",
	}
	// Self-ack is safely ignored, whereas a peer delivering a stale "open" ack claiming it satisfies "report" (stepIdx=1) fails closed.
	staleWire, err := bob.signAckEnvelopeLocked(staleAck)
	if err != nil {
		t.Fatal(err)
	}
	if _, ackOnly, err := bob.IncomingWithAck(staleWire, bobPub); err != nil || !ackOnly {
		t.Fatalf("self-ack err=%v ackOnly=%v, want nil/true", err, ackOnly)
	}
	witStaleWire, err := encode(Envelope{
		Kind:         kindAck,
		ProtocolID:   protoID,
		Ack:          &staleAck,
		AckSignature: nex.Sign(witID, ackSignDomain, staleAck),
		Sender:       witPub,
		CommandHash:  staleAck.CommandHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(witStaleWire, witPub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("stale open ack for report step err=%v, want adapter.ErrForeign", err)
	}

	deliverWithAck(bob, alice, repEnv)
	deliverWithAck(bob, wit, repEnv)

	revIn := agreementInput(protoID, "req-rev-1", "review", "peer")
	revIn.Assessment = "independent check passed"
	revEnv := mustApply(t, wit, revIn)
	deliverWithAck(wit, alice, revEnv)
	deliverWithAck(wit, bob, revEnv)

	// Incomplete finalize without artifacts uses IncompleteArtifacts/attempted defaults via eval_finalize_plan.
	finPlan, err := sessioncore.TryEvalFinalizePlan(sessioncore.FinalizePlanReq{
		DeciderAllowed:  true,
		InOutcome:       "incomplete",
		InArtifactsLen:  0,
		AcceptedStageOk: false,
	})
	if err != nil || !finPlan.Ok || finPlan.Val.ProtocolPhase != "incomplete" || finPlan.Val.WorkOutcome != "attempted" || !finPlan.Val.UseIncompleteArtifacts {
		t.Fatalf("unexpected incomplete finalize plan: %+v err=%v", finPlan, err)
	}

	finIn := agreementInput(protoID, "req-fin-1", "finalize", "peer")
	finIn.Reason = "parity accepted"
	finIn.Artifacts = []nex.NamedArtifact{art}
	finEnv := mustApply(t, alice, finIn)
	deliverWithAck(alice, bob, finEnv)
	deliverWithAck(alice, wit, finEnv)

	conv, err := alice.PeerConvergence(protoID)
	if err != nil {
		t.Fatal(err)
	}
	if !conv[bobPub.ID()].Converged || conv[bobPub.ID()].PendingSteps != 0 {
		t.Fatalf("bob did not converge: %+v", conv[bobPub.ID()])
	}
	if !conv[witPub.ID()].Converged || conv[witPub.ID()].PendingSteps != 0 {
		t.Fatalf("wit did not converge: %+v", conv[witPub.ID()])
	}
}

func TestFariReworkFailClosedSyncErrorsAndStageNameBounds(t *testing.T) {
	t.Parallel()

	// 1. Terms.StageName supports up to 4096 bytes (matching ProtocolSpecV3) and rejects 4097 bytes.
	aliceID, alicePub := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)
	spec513, err := TwoPartyWithTerms(alicePub, bobPub, "stage name >512B", "nonce-stage-513", &Terms{
		StageName: strings.Repeat("a", 513),
	})
	if err != nil {
		t.Fatalf("TwoPartyWithTerms(513B StageName) failed: %v", err)
	}
	if len(spec513.Stages) != 1 || len(spec513.Stages[0].Name) != 513 {
		t.Fatalf("unexpected 513B stage: %+v", spec513.Stages)
	}
	spec4096, err := TwoPartyWithTerms(alicePub, bobPub, "stage name 4096B", "nonce-stage-4096", &Terms{
		StageName: strings.Repeat("b", 4096),
	})
	if err != nil {
		t.Fatalf("TwoPartyWithTerms(4096B StageName) failed: %v", err)
	}
	if len(spec4096.Stages) != 1 || len(spec4096.Stages[0].Name) != 4096 {
		t.Fatalf("unexpected 4096B stage: %+v", spec4096.Stages)
	}
	if _, err := TwoPartyWithTerms(alicePub, bobPub, "stage name 4097B", "nonce-stage-4097", &Terms{
		StageName: strings.Repeat("c", 4097),
	}); !errors.Is(err, nex.ErrProtocolV3Spec) {
		t.Fatalf("TwoPartyWithTerms(4097B StageName) err=%v, want ErrProtocolV3Spec", err)
	}

	// 2. Corrupted v3sync_<id> fails closed in GetCausalSoD, VerifyAndStoreCausalSoD,
	//    GetStreamingReport, VerifyAndStoreStreamingReport, and ackAndSignV3Locked.
	dir := t.TempDir()
	alice, err := Open(filepath.Join(dir, "alice"), aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(dir, "bob"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	_, revPub := newV3TestID(t)
	_, decPub := newV3TestID(t)
	sodBundle := nex.CausalSoDProofBundle{
		Actors: []nex.ActorIdentity{
			{ID: alicePub.ID(), PubKey: alicePub.Signing, ModelFamily: "gemini", ConvID: "cw", ForkRootConvID: "cw"},
			{ID: revPub.ID(), PubKey: revPub.Signing, ModelFamily: "anthropic", ConvID: "cr", ForkRootConvID: "cr"},
			{ID: decPub.ID(), PubKey: decPub.Signing, ModelFamily: "openai", ConvID: "cd", ForkRootConvID: "cd", IsCoordinator: true},
		},
		Stages: []nex.StageArtifactEvent{
			{StageID: "s1", Generation: 1, WorkerID: alicePub.ID(), Reviewers: []string{revPub.ID()}, Deciders: []string{decPub.ID()}, ArtifactLineageID: "a1"},
		},
	}
	if _, _, err := alice.VerifyAndStoreCausalSoD("sod-corrupt-1", sodBundle, []nex.Public{alicePub, bobPub}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alice.v3.fileForKey("v3sync_sod-corrupt-1"), []byte("COMLINKPEERSYNC0\x00corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.GetCausalSoD("sod-corrupt-1"); err == nil {
		t.Fatal("GetCausalSoD succeeded on corrupted v3sync_; expected error")
	}
	if _, _, err := alice.VerifyAndStoreCausalSoD("sod-corrupt-1", sodBundle, []nex.Public{alicePub, bobPub}); err == nil {
		t.Fatal("VerifyAndStoreCausalSoD succeeded on corrupted v3sync_; expected error")
	}

	rep, err := nex.NewStreamingWorkReport("stream-corrupt-1", 1, alicePub.ID())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if _, err := rep.AppendCheckpoint(aliceID, []byte("cp1"), "step", ts); err != nil {
		t.Fatal(err)
	}
	if _, err := rep.SealSigned(aliceID, "sealed"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := alice.VerifyAndStoreStreamingReport(alicePub, *rep, []nex.Public{alicePub, bobPub}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alice.v3.fileForKey("v3sync_stream-corrupt-1"), []byte("COMLINKPEERSYNC0\x00corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.GetStreamingReport("stream-corrupt-1"); err == nil {
		t.Fatal("GetStreamingReport succeeded on corrupted v3sync_; expected error")
	}
	if _, _, err := alice.VerifyAndStoreStreamingReport(alicePub, *rep, []nex.Public{alicePub, bobPub}); err == nil {
		t.Fatal("VerifyAndStoreStreamingReport succeeded on corrupted v3sync_; expected error")
	}

	// 3. ackAndSignV3Locked accepts valid unrecorded peer steps (e.g. peer proposal when v3sync exists),
	//    rejects unsolicited ACK for unseen command hash via incomingAckLocked, and fails closed on corrupt v3sync.
	tallyKey := getTestSealedTallyKey(t)
	tpSpec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            "tp-ack-check",
		Nonce:               "tp-ack-nonce",
		Purpose:             "ack error propagation check",
		Scope:               "release/v3",
		Participants:        []nex.Public{alicePub, bobPub},
		AuthorizedProposers: []string{alicePub.ID(), bobPub.ID()},
		FreezeAuthority:     alicePub.ID(),
		TallyAuthority:      alicePub.ID(),
		PaillierPublicKey:   tallyKey.PublicKey(),
		Voters:              []nex.TwoPhaseVoter{{Actor: bobPub.ID(), Weight: 1}},
		MinProposals:        1,
		MaxOptions:          2,
		BallotMode:          nex.BallotSingleChoice,
		TieBreak:            nex.TieBreakLexicographicID,
	}
	_, tpOpenEnv, err := alice.OpenTwoPhaseAccord(tpSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(tpOpenEnv, alicePub); err != nil {
		t.Fatal(err)
	}
	// Bob proposes an option -> Alice did not record Bob's proposal in Alice's v3sync_, yet Alice's ackAndSignV3Locked succeeds.
	_, bobPropEnv, err := bob.ProposeTwoPhaseOption("tp-ack-check", makeV3Option("opt-1", "One", 1), 100)
	if err != nil {
		t.Fatal(err)
	}
	if ackRaw, _, err := alice.IncomingWithAck(bobPropEnv, bobPub); err != nil || len(ackRaw) == 0 {
		t.Fatalf("alice IncomingWithAck(unrecorded peer proposal) err=%v ackLen=%d", err, len(ackRaw))
	}
	// Unsolicited ack for an unseen command hash MUST still fail closed with ErrForeign in incomingAckLocked.
	bogusAck := AckPayload{ProtocolID: "tp-ack-check", CommandHash: strings.Repeat("f", 64), ReceiptHead: strings.Repeat("f", 64), Phase: string(nex.TwoPhaseOpenProposals)}
	bogusAckWire, err := encode(Envelope{
		Kind:         kindAck,
		ProtocolID:   "tp-ack-check",
		Ack:          &bogusAck,
		AckSignature: nex.Sign(bobID, ackSignDomain, bogusAck),
		Sender:       bobPub,
		CommandHash:  bogusAck.CommandHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := alice.IncomingWithAck(bogusAckWire, bobPub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("unsolicited v3 ack err=%v, want ErrForeign", err)
	}
	// Corrupting v3sync_tp-ack-check on Alice MUST fail closed in ackAndSignV3Locked when Bob sends another proposal.
	_, bobProp2Env, err := bob.ProposeTwoPhaseOption("tp-ack-check", makeV3Option("opt-2", "Two", 2), 110)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alice.v3.fileForKey("v3sync_tp-ack-check"), []byte("COMLINKPEERSYNC0\x00corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := alice.IncomingWithAck(bobProp2Env, bobPub); err == nil {
		t.Fatal("alice IncomingWithAck succeeded with corrupted v3sync_; expected error")
	}

	// 4. ViewAccord returns nil convergence on missing accord_sync_ and fails closed on corrupted accord_sync_;
	//    incomingAccordExportLocked fails closed when savePublicAccordBundleLocked fails;
	//    markAccordPeerAckLocked fails closed on corrupted accord_sync_.
	pubSpec := nex.PublicAccordV3Spec{
		WireGeneration:     nex.WireGenerationV3,
		WireSchema:         nex.WireSchemaV3,
		WireKind:           nex.WireKindAccordPublicV3,
		AccordID:           "acc-conv-check",
		Nonce:              "acc-conv-nonce",
		Purpose:            "ViewAccord error check",
		Scope:              "release/v3",
		PolicyHash:         nex.Hash("policy-v3"),
		Privacy:            nex.BallotPrivacyPublic,
		Participants:       []nex.Public{alicePub, bobPub},
		ResolveAuthorities: []string{alicePub.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: alicePub.ID(), Weight: 1},
			{Actor: bobPub.ID(), Weight: 1},
		},
		GenesisOptions: []nex.AccordOption{
			{
				ID:       "opt-x",
				Title:    "X",
				Priority: 1,
				Binding: nex.OptionBinding{
					Kind:           nex.BindingDisposition,
					Disposition:    "continue",
					ActionHash:     nex.Hash("action:opt-x"),
					ParametersHash: nex.Hash("params:opt-x"),
				},
			},
		},
		MaxOptions:            2,
		BallotMode:            nex.BallotApproval,
		MinParticipationCount: 2,
		MinApprovalCount:      2,
	}
	acc, err := nex.NewPublicAccordV3(pubSpec)
	if err != nil {
		t.Fatal(err)
	}
	balA, err := nex.SignPublicAccordV3Ballot(aliceID, pubSpec, acc.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("ra"), 100)
	if err != nil {
		t.Fatal(err)
	}
	balB, err := nex.SignPublicAccordV3Ballot(bobID, pubSpec, acc.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("rb"), 101)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.CastBallot(balA); err != nil {
		t.Fatal(err)
	}
	if err := acc.CastBallot(balB); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.Resolve(aliceID, nex.Hash("done"), 102); err != nil {
		t.Fatal(err)
	}
	exportBundle := nex.NewV3PublicAccordExportBundle(acc.Bundle())
	// Put directly into bob.accords without accord_sync_ -> ViewAccord returns (idx, nil, nil).
	if _, err := bob.accords.PutVerified(exportBundle, bob.accordAuth.SoDContext); err != nil {
		t.Fatal(err)
	}
	idxNoSync, convNoSync, err := bob.ViewAccord("acc-conv-check")
	if err != nil || convNoSync != nil || idxNoSync.AccordID != "acc-conv-check" {
		t.Fatalf("ViewAccord without accord_sync_ = (%+v, %+v, %v), want nil conv and nil err", idxNoSync, convNoSync, err)
	}
	// Corrupt accord_sync_acc-conv-check on bob -> ViewAccord and markAccordPeerAckLocked MUST fail closed!
	if err := os.WriteFile(bob.handoffs.fileForKey("accord_sync_acc-conv-check"), []byte("COMLINKPEERSYNC0\x00corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.ViewAccord("acc-conv-check"); err == nil {
		t.Fatal("ViewAccord succeeded on corrupted accord_sync_; expected error")
	}
	if err := bob.markAccordPeerAckLocked("acc-conv-check", alicePub.ID(), AckPayload{
		ProtocolID:  "acc-conv-check",
		CommandHash: idxNoSync.Head,
		ReceiptHead: idxNoSync.Head,
		Phase:       string(idxNoSync.Phase),
	}); err == nil {
		t.Fatal("markAccordPeerAckLocked succeeded on corrupted accord_sync_; expected error")
	}

	// Verify incomingAccordExportLocked fails closed if savePublicAccordBundleLocked fails.
	carolID, carolPub := newV3TestID(t)
	carol, err := Open(filepath.Join(dir, "carol"), carolID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	pubSpec2 := pubSpec
	pubSpec2.AccordID = "acc-export-fail"
	pubSpec2.Nonce = "acc-export-fail-nonce"
	pubSpec2.Participants = []nex.Public{alicePub, carolPub}
	pubSpec2.Voters = []nex.TwoPhaseVoter{
		{Actor: alicePub.ID(), Weight: 1},
		{Actor: carolPub.ID(), Weight: 1},
	}
	_, openEnv2, err := alice.OpenAccord(pubSpec2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := carol.IncomingWithAck(openEnv2, alicePub); err != nil {
		t.Fatal(err)
	}
	acc2, err := nex.NewPublicAccordV3(pubSpec2)
	if err != nil {
		t.Fatal(err)
	}
	b2A, err := nex.SignPublicAccordV3Ballot(aliceID, pubSpec2, acc2.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("ra2"), 100)
	if err != nil {
		t.Fatal(err)
	}
	b2C, err := nex.SignPublicAccordV3Ballot(carolID, pubSpec2, acc2.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("rc2"), 101)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc2.CastBallot(b2A); err != nil {
		t.Fatal(err)
	}
	if err := acc2.CastBallot(b2C); err != nil {
		t.Fatal(err)
	}
	if _, err := acc2.Resolve(aliceID, nex.Hash("done2"), 102); err != nil {
		t.Fatal(err)
	}
	exp2 := nex.NewV3PublicAccordExportBundle(acc2.Bundle())
	_, exp2Env, err := alice.PutVerifiedAccord(exp2, alice.accordAuth.SoDContext)
	if err != nil {
		t.Fatal(err)
	}
	pubAccordPath := carol.handoffs.fileForKey("pub_accord_acc-export-fail")
	if err := os.Remove(pubAccordPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pubAccordPath, 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := carol.IncomingWithAck(exp2Env, alicePub); err == nil {
		t.Fatal("carol IncomingWithAck(export) succeeded when savePublicAccordBundleLocked failed; expected error")
	}
}
