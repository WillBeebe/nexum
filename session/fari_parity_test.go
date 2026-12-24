package session

import (
	"bytes"
	"crypto/ed25519"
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

	// 3. Lowercase-only 64-hex protocol hashes & binary NXOR proof header with arbitrary non-UTF8 tail.
	if !isValid64Hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Fatal("valid lowercase 64-hex string rejected")
	}
	for _, bad := range []string{
		"",
		strings.Repeat("0", 63),
		strings.Repeat("0", 65),
		strings.Repeat("g", 64),
		strings.Repeat("A", 64),
		"0123456789abcdefABCDEF0123456789abcdefABCDEF0123456789abcdef0123",
	} {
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
	// Must NOT split-commit s.accords when savePublicAccordBundleLocked failed!
	if _, verr := carol.accords.View("acc-export-fail"); !errors.Is(verr, nex.ErrNotFound) {
		t.Fatalf("carol.accords.View after failed export save err=%v, want nex.ErrNotFound (no split-state commit)", verr)
	}
	// Guard CommandHash mismatch BEFORE committing s.accords / evicting s.publicLive.
	badCmdExpEnv, err := encode(Envelope{
		Kind:         kindAccordExport,
		ProtocolID:   "acc-export-fail",
		AccordExport: &exp2,
		Sender:       alicePub,
		CommandHash:  nex.Hash("wrong-export-head"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := carol.IncomingWithAck(badCmdExpEnv, alicePub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("mismatched CommandHash export err=%v, want adapter.ErrForeign", err)
	}
	if _, verr := carol.accords.View("acc-export-fail"); !errors.Is(verr, nex.ErrNotFound) {
		t.Fatalf("carol.accords.View after mismatched CommandHash err=%v, want nex.ErrNotFound", verr)
	}
	// Stale s.publicLive entry while s.accords is finalized MUST fail closed in loadPublicAccordLiveLocked.
	daveID, davePub := newV3TestID(t)
	dave, err := Open(filepath.Join(dir, "dave"), daveID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	pubSpec3 := pubSpec
	pubSpec3.AccordID = "acc-stale-pub"
	pubSpec3.Nonce = "acc-stale-pub-nonce"
	pubSpec3.Participants = []nex.Public{alicePub, davePub}
	pubSpec3.Voters = []nex.TwoPhaseVoter{
		{Actor: alicePub.ID(), Weight: 1},
		{Actor: davePub.ID(), Weight: 1},
	}
	_, openEnv3, err := alice.OpenAccord(pubSpec3)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := dave.IncomingWithAck(openEnv3, alicePub); err != nil {
		t.Fatal(err)
	}
	if dave.publicLive["acc-stale-pub"] == nil {
		t.Fatal("expected open publicLive entry on dave before commit")
	}
	acc3, err := nex.NewPublicAccordV3(pubSpec3)
	if err != nil {
		t.Fatal(err)
	}
	b3A, err := nex.SignPublicAccordV3Ballot(aliceID, pubSpec3, acc3.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("ra3"), 100)
	if err != nil {
		t.Fatal(err)
	}
	b3D, err := nex.SignPublicAccordV3Ballot(daveID, pubSpec3, acc3.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("rd3"), 101)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc3.CastBallot(b3A); err != nil {
		t.Fatal(err)
	}
	if err := acc3.CastBallot(b3D); err != nil {
		t.Fatal(err)
	}
	if _, err := acc3.Resolve(aliceID, nex.Hash("done3"), 102); err != nil {
		t.Fatal(err)
	}
	exp3 := nex.NewV3PublicAccordExportBundle(acc3.Bundle())
	// Inject finalized accord directly into dave.accords leaving stale open dave.publicLive["acc-stale-pub"].
	if _, err := dave.accords.PutVerified(exp3, dave.accordAuth.SoDContext); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dave.CastPublicBallot("acc-stale-pub", 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("late-pub"), 103); !errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("CastPublicBallot against finalized accords + stale publicLive err=%v, want ErrPublicAccordV3Phase", err)
	}
	if dave.publicLive["acc-stale-pub"] != nil {
		t.Fatal("loadPublicAccordLiveLocked did not evict stale publicLive after seeing finalized s.accords")
	}
}

func TestFariGen3ForgedBallotProposalPartialAndAckErrorPropagation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	aliceID, alicePub := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)
	carolID, carolPub := newV3TestID(t)

	alice, err := Open(filepath.Join(dir, "alice"), aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(dir, "bob"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := Open(filepath.Join(dir, "carol"), carolID, "acme")
	if err != nil {
		t.Fatal(err)
	}

	tallyKey := getTestSealedTallyKey(t)
	spec := nex.TwoPhaseSealedAccordSpec{
		AccordID:            "accord-forged-ballot-g3",
		Nonce:               "forged-ballot-nonce-g3",
		Purpose:             "verify signature and field validation before existing_ballots",
		Scope:               "release/v3",
		Participants:        []nex.Public{alicePub, bobPub, carolPub},
		AuthorizedProposers: []string{alicePub.ID()},
		FreezeAuthority:     alicePub.ID(),
		TallyAuthority:      alicePub.ID(),
		PaillierPublicKey:   tallyKey.PublicKey(),
		Voters: []nex.TwoPhaseVoter{
			{Actor: bobPub.ID(), Weight: 2},
			{Actor: carolPub.ID(), Weight: 1},
		},
		MinProposals: 2,
		MaxOptions:   3,
		BallotMode:   nex.BallotSingleChoice,
		TieBreak:     nex.TieBreakLexicographicID,
	}

	_, openEnv, err := alice.OpenTwoPhaseAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, openEnv)
	deliverV3(t, alice, carol, openEnv)

	_, p1Env, err := alice.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-a", "Choice A", 1), 100)
	if err != nil {
		t.Fatal(err)
	}
	_, p2Env, err := alice.ProposeTwoPhaseOption(spec.AccordID, makeV3Option("opt-b", "Choice B", 2), 110)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]byte{p1Env, p2Env} {
		deliverV3(t, alice, bob, env)
		deliverV3(t, alice, carol, env)
	}

	// Forged proposal keeping (ProposalSeq, Option.ID, Signature) with mutated Title MUST NOT receive idempotent ACK.
	p1EnvObj, err := decode(p1Env)
	if err != nil {
		t.Fatal(err)
	}
	forgedProp := *p1EnvObj.TwoPhaseProposal
	forgedProp.Option.Title = "Backdoor Choice"
	forgedPropHash, err := hashV3Object(nex.TwoPhaseProposalSignDomain, forgedProp)
	if err != nil {
		t.Fatal(err)
	}
	forgedPropRaw, err := encode(Envelope{
		Kind:             kindTwoPhasePropose,
		ProtocolID:       spec.AccordID,
		TwoPhaseProposal: &forgedProp,
		Sender:           carolPub,
		CommandHash:      forgedPropHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(forgedPropRaw, carolPub); err == nil {
		t.Fatal("bob IncomingWithAck accepted forged proposal keeping (ProposalSeq, Option.ID, Signature)")
	}

	_, freezeEnv, err := alice.FreezeTwoPhaseProposals(spec.AccordID, 120)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, freezeEnv)
	deliverV3(t, alice, carol, freezeEnv)

	_, bobBallotEnv, err := bob.VoteTwoPhaseSealed(spec.AccordID, map[string]nex.BallotPosition{
		"opt-a": nex.BallotApprove,
		"opt-b": nex.BallotDissent,
	}, nex.Hash("bob-rationale"), 130)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, bob, alice, bobBallotEnv)
	bobBallotObj, err := decode(bobBallotEnv)
	if err != nil {
		t.Fatal(err)
	}
	b1 := *bobBallotObj.TwoPhaseBallot

	sendBallot := func(target *Session, from nex.Public, bal nex.TwoPhaseSealedBallot) ([]byte, error) {
		ch, herr := hashV3Object(nex.TwoPhaseBallotSignDomain, bal)
		if herr != nil {
			t.Fatal(herr)
		}
		raw, eerr := encode(Envelope{
			Kind:           kindTwoPhaseBallot,
			ProtocolID:     spec.AccordID,
			TwoPhaseBallot: &bal,
			Sender:         from,
			CommandHash:    ch,
		})
		if eerr != nil {
			t.Fatal(eerr)
		}
		ack, _, err := target.IncomingWithAck(raw, from)
		return ack, err
	}

	// 1a. Mutate RationaleHash keeping (VoterID=Bob, CastAt=130, Signature=S1) -> MUST fail with ErrTwoPhaseSignature, NOT Ack!
	bMutRat := b1
	bMutRat.Ballot.RationaleHash = nex.Hash("forged-rationale")
	if ack, err := sendBallot(alice, carolPub, bMutRat); !errors.Is(err, nex.ErrTwoPhaseSignature) || len(ack) != 0 {
		t.Fatalf("forged RationaleHash ballot err=%v ackLen=%d, want ErrTwoPhaseSignature and empty ack", err, len(ack))
	}

	// 1b. Mutate proofs keeping (VoterID=Bob, CastAt=130, Signature=S1) -> MUST fail with ErrTwoPhaseSignature!
	bMutProof := b1
	bMutProof.Ballot.Options = append([]nex.SealedOptionBallot(nil), b1.Ballot.Options...)
	bMutProof.Ballot.Options[0].ApproveProof = []byte{'N', 'X', 'O', 'R', 1, 0xff}
	if ack, err := sendBallot(alice, carolPub, bMutProof); !errors.Is(err, nex.ErrTwoPhaseSignature) || len(ack) != 0 {
		t.Fatalf("forged proof ballot err=%v ackLen=%d, want ErrTwoPhaseSignature and empty ack", err, len(ack))
	}

	// 1c. Mutate digests keeping (VoterID=Bob, CastAt=130, Signature=S1) -> MUST fail with ErrTwoPhaseFreezeMismatch!
	bMutDigest := b1
	bMutDigest.SpecDigest = nex.Hash("forged-spec-digest")
	if ack, err := sendBallot(alice, carolPub, bMutDigest); !errors.Is(err, nex.ErrTwoPhaseFreezeMismatch) || len(ack) != 0 {
		t.Fatalf("forged digest ballot err=%v ackLen=%d, want ErrTwoPhaseFreezeMismatch and empty ack", err, len(ack))
	}

	// 1d. Mutate CastAt keeping (VoterID=Bob, Signature=S1) -> MUST fail with ErrTwoPhaseSignature (cannot forge ErrTwoPhaseEquivocation)!
	bMutCastAt := b1
	bMutCastAt.CastAt = 131
	if ack, err := sendBallot(alice, carolPub, bMutCastAt); !errors.Is(err, nex.ErrTwoPhaseSignature) || len(ack) != 0 {
		t.Fatalf("forged CastAt ballot err=%v ackLen=%d, want ErrTwoPhaseSignature (no forged equivocation)", err, len(ack))
	}

	// 1e. Exact replay of valid B1 by Carol still succeeds idempotently and returns signed ACK.
	if ack, err := sendBallot(alice, carolPub, b1); err != nil || len(ack) == 0 {
		t.Fatalf("exact valid replay of B1 err=%v ackLen=%d, want nil and non-empty ack", err, len(ack))
	}

	// 1f. Genuinely signed second ballot from Bob still fails closed with ErrTwoPhaseEquivocation.
	if _, _, err := bob.VoteTwoPhaseSealed(spec.AccordID, map[string]nex.BallotPosition{
		"opt-a": nex.BallotDissent,
		"opt-b": nex.BallotApprove,
	}, nex.Hash("bob-equiv"), 132); !errors.Is(err, nex.ErrTwoPhaseEquivocation) {
		t.Fatalf("genuine bob equivocation err=%v, want ErrTwoPhaseEquivocation", err)
	}

	// 2. Post-tally forged threshold partial keeping (AuthorityIndex, AuthorityActor, AggregateDigest, Signature)
	//    MUST fail closed (never Ok("noop")) when st.Phase == TwoPhaseTallied.
	dist, err := nex.NewThresholdKeyDistribution(3072, 2, []nex.Public{alicePub, bobPub, carolPub})
	if err != nil {
		t.Fatal(err)
	}
	defer dist.WipeShares()

	tSpec := nex.TwoPhaseSealedAccordSpec{
		AccordID:             "accord-forged-partial-g3",
		Nonce:                "forged-partial-nonce-g3",
		Purpose:              "post-tally forged partial rejection",
		Scope:                "release/v3",
		Participants:         []nex.Public{alicePub, bobPub, carolPub},
		AuthorizedProposers:  []string{alicePub.ID()},
		FreezeAuthority:      alicePub.ID(),
		TallyAuthority:       alicePub.ID(),
		PaillierPublicKey:    dist.PublicKey.NBytes(),
		ThresholdPublicKey:   dist.PublicKey,
		ThresholdAuthorities: dist.Authorities,
		Voters: []nex.TwoPhaseVoter{
			{Actor: bobPub.ID(), Weight: 1},
			{Actor: carolPub.ID(), Weight: 1},
		},
		MinProposals: 2,
		MaxOptions:   2,
		BallotMode:   nex.BallotSingleChoice,
	}
	_, tOpen, err := alice.OpenTwoPhaseAccord(tSpec)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, tOpen)
	deliverV3(t, alice, carol, tOpen)
	_, tp1, err := alice.ProposeTwoPhaseOption(tSpec.AccordID, makeV3Option("opt-a", "A", 1), 100)
	if err != nil {
		t.Fatal(err)
	}
	_, tp2, err := alice.ProposeTwoPhaseOption(tSpec.AccordID, makeV3Option("opt-b", "B", 2), 110)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]byte{tp1, tp2} {
		deliverV3(t, alice, bob, env)
		deliverV3(t, alice, carol, env)
	}
	_, tFrz, err := alice.FreezeTwoPhaseProposals(tSpec.AccordID, 120)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, tFrz)
	deliverV3(t, alice, carol, tFrz)
	_, tbBob, err := bob.VoteTwoPhaseSealed(tSpec.AccordID, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("tr"), 130)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, bob, alice, tbBob)
	deliverV3(t, bob, carol, tbBob)
	_, tbCarol, err := carol.VoteTwoPhaseSealed(tSpec.AccordID, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("trc"), 135)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, carol, alice, tbCarol)
	deliverV3(t, carol, bob, tbCarol)

	snap, snapEnv, err := alice.PrepareTwoPhaseThresholdSnapshot(tSpec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, snapEnv)
	deliverV3(t, alice, carol, snapEnv)
	part0, _, part0Env, err := alice.ComputeTwoPhaseThresholdPartial(tSpec.AccordID, snap, dist, 150)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, part0Env)
	_, _, part1Env, err := bob.ComputeTwoPhaseThresholdPartial(tSpec.AccordID, snap, dist, 155)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, bob, alice, part1Env)
	_, _, tTallyEnv, err := alice.FinalizeTwoPhaseThresholdTally(tSpec.AccordID, 0)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, tTallyEnv)

	forgedPart := part0
	forgedOpts := make([]nex.TwoPhaseThresholdOptionPartialShare, len(part0.Options))
	copy(forgedOpts, part0.Options)
	forgedOpts[0].ApproveCountShare.Proof.Z = bytes.Clone(part0.Options[0].ApproveCountShare.Proof.Z)
	forgedOpts[0].ApproveCountShare.Proof.Z[0] ^= 0xff
	forgedPart.Options = forgedOpts
	forgedPartHash, err := hashV3Object(nex.TwoPhaseThresholdPartialSignDomain, forgedPart)
	if err != nil {
		t.Fatal(err)
	}
	forgedPartRaw, err := encode(Envelope{
		Kind:            kindTwoPhaseThresholdPartial,
		ProtocolID:      tSpec.AccordID,
		TwoPhaseSnap:    &snap,
		TwoPhasePartial: &forgedPart,
		Sender:          carolPub,
		CommandHash:     forgedPartHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ack, _, err := bob.IncomingWithAck(forgedPartRaw, carolPub); (!errors.Is(err, nex.ErrTwoPhaseSignature) && !errors.Is(err, nex.ErrThresholdPartialProof)) || len(ack) != 0 {
		t.Fatalf("bob forged partial in tallied phase err=%v ackLen=%d, want ErrTwoPhaseSignature/ErrThresholdPartialProof and empty ack", err, len(ack))
	}

	// 3. incomingAckLocked propagates non-ErrNotFound store errors instead of mapping to ErrForeign.
	ackErrDir := t.TempDir()
	sA, err := Open(filepath.Join(ackErrDir, "sa"), aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	sB, err := Open(filepath.Join(ackErrDir, "sb"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	pubAckSpec := nex.PublicAccordV3Spec{
		WireGeneration:     nex.WireGenerationV3,
		WireSchema:         nex.WireSchemaV3,
		WireKind:           nex.WireKindAccordPublicV3,
		AccordID:           "pub-ack-corrupt",
		Nonce:              "pub-ack-corrupt-n1",
		Purpose:            "incomingAckLocked corrupt store propagation",
		Scope:              "release/v3",
		PolicyHash:         nex.Hash("policy-v3"),
		Privacy:            nex.BallotPrivacyPublic,
		Participants:       []nex.Public{alicePub, bobPub},
		ResolveAuthorities: []string{alicePub.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: alicePub.ID(), Weight: 1},
			{Actor: bobPub.ID(), Weight: 1},
		},
		GenesisOptions: []nex.AccordOption{{
			ID: "opt-x", Title: "X", Priority: 1,
			Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("ax"), ParametersHash: nex.Hash("px")},
		}},
		MaxOptions: 2, BallotMode: nex.BallotApproval, MinParticipationCount: 2, MinApprovalCount: 2,
	}
	_, pubOpen, err := sA.OpenAccord(pubAckSpec)
	if err != nil {
		t.Fatal(err)
	}
	pubAckPayload := AckPayload{
		ProtocolID:  pubAckSpec.AccordID,
		CommandHash: nex.Hash("cmd"),
		ReceiptHead: nex.Hash("head"),
		Phase:       string(nex.AccordPhaseOpen),
	}
	pubAckWire, err := encode(Envelope{
		Kind:         kindAck,
		ProtocolID:   pubAckSpec.AccordID,
		Ack:          &pubAckPayload,
		AckSignature: nex.Sign(bobID, ackSignDomain, pubAckPayload),
		Sender:       bobPub,
		CommandHash:  pubAckPayload.CommandHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sB.IncomingWithAck(pubOpen, alicePub); err != nil {
		t.Fatal(err)
	}
	// Corrupt pub_accord_pub-ack-corrupt on sA -> incomingAckLocked MUST propagate store error (not ErrForeign).
	if err := os.WriteFile(sA.handoffs.fileForKey("pub_accord_"+pubAckSpec.AccordID), []byte("COMLINKPEERSYNC0\x00corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sA.IncomingWithAck(pubAckWire, bobPub); err == nil || errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("incomingAckLocked with corrupted pub_accord_ err=%v, want non-ErrForeign store error", err)
	}

	// Corrupt .accords checkpoint on sB after finalizing -> incomingAckLocked MUST propagate store error (not ErrForeign).
	_, balSA, err := sA.CastPublicBallot(pubAckSpec.AccordID, 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("rsa"), 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sB.IncomingWithAck(balSA, alicePub); err != nil {
		t.Fatal(err)
	}
	_, balSB, err := sB.CastPublicBallot(pubAckSpec.AccordID, 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("rsb"), 101)
	if err != nil {
		t.Fatal(err)
	}
	// Resolve via fresh instance on sB's accord data to obtain export without touching sA's corrupted handoffs.
	accFin, err := nex.NewPublicAccordV3(pubAckSpec)
	if err != nil {
		t.Fatal(err)
	}
	balObjA, _ := decode(balSA)
	balObjB, _ := decode(balSB)
	if err := accFin.CastBallot(*balObjA.PublicAccordBallot); err != nil {
		t.Fatal(err)
	}
	if err := accFin.CastBallot(*balObjB.PublicAccordBallot); err != nil {
		t.Fatal(err)
	}
	if _, err := accFin.Resolve(aliceID, nex.Hash("fin"), 102); err != nil {
		t.Fatal(err)
	}
	finExp := nex.NewV3PublicAccordExportBundle(accFin.Bundle())
	idxFin, err := sB.accords.PutVerified(finExp, sB.accordAuth.SoDContext)
	if err != nil {
		t.Fatal(err)
	}
	finAck := AckPayload{
		ProtocolID:  pubAckSpec.AccordID,
		CommandHash: idxFin.Head,
		ReceiptHead: idxFin.Head,
		Phase:       string(idxFin.Phase),
	}
	finAckWire, err := encode(Envelope{
		Kind:         kindAck,
		ProtocolID:   pubAckSpec.AccordID,
		Ack:          &finAck,
		AckSignature: nex.Sign(aliceID, ackSignDomain, finAck),
		Sender:       alicePub,
		CommandHash:  finAck.CommandHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	accDir := filepath.Join(ackErrDir, "sb.accords")
	accEntries, err := os.ReadDir(accDir)
	if err != nil {
		t.Fatal(err)
	}
	corruptedAcc := false
	for _, ent := range accEntries {
		name := ent.Name()
		if ent.IsDir() || strings.HasPrefix(name, ".") || strings.Contains(name, "profile") {
			continue
		}
		p := filepath.Join(accDir, name)
		raw, rerr := os.ReadFile(p)
		if rerr == nil && len(raw) > 8 && !strings.Contains(name, "marker") {
			raw[len(raw)-1] ^= 0xff
			if werr := os.WriteFile(p, raw, 0600); werr != nil {
				t.Fatal(werr)
			}
			corruptedAcc = true
		}
	}
	if !corruptedAcc {
		t.Fatalf("expected accord checkpoint file in %s", accDir)
	}
	if _, _, err := sB.IncomingWithAck(finAckWire, alicePub); err == nil || errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("incomingAckLocked with corrupted .accords err=%v, want non-ErrForeign store error", err)
	}
}

func TestFariGen4LowercaseHexAndStoreErrorPropagation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	aliceID, alicePub := newV3TestID(t)
	bobID, bobPub := newV3TestID(t)
	carolID, carolPub := newV3TestID(t)

	alice, err := Open(filepath.Join(dir, "alice"), aliceID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := Open(filepath.Join(dir, "bob"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	carol, err := Open(filepath.Join(dir, "carol"), carolID, "acme")
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := Open(filepath.Join(dir, "outsider"), bobID, "acme")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Uppercase 64-hex RationaleHash rejected identically whether liveOK==true (alice) or liveOK==false (bob),
	//    and uppercase 64-hex SnapAggDigest rejected by validate_v3_apply_threshold_partial.
	proof, proofHead := frozenPeerEvidenceV3(t, aliceID, bobID, alicePub, bobPub, carolPub)
	dist, err := nex.NewThresholdKeyDistribution(3072, 2, []nex.Public{alicePub, bobPub, carolPub})
	if err != nil {
		t.Fatal(err)
	}
	defer dist.WipeShares()

	tpSpec := nex.TwoPhaseSealedAccordSpec{
		AccordID:             "accord-gen4-hex-store",
		Nonce:                "gen4-hex-store-n1",
		Purpose:              "lowercase hex parity and v3 store error propagation",
		Scope:                "release/v3",
		Participants:         []nex.Public{alicePub, bobPub, carolPub},
		AuthorizedProposers:  []string{alicePub.ID()},
		AuthorizedAttesters:  []string{alicePub.ID()},
		FreezeAuthority:      alicePub.ID(),
		TallyAuthority:       alicePub.ID(),
		PaillierPublicKey:    dist.PublicKey.NBytes(),
		ThresholdPublicKey:   dist.PublicKey,
		ThresholdAuthorities: dist.Authorities,
		Evidence: []nex.EvidenceSlot{{
			ID: "ci", Kind: nex.EvidenceProtocolV3, ProtocolID: proof.Spec.ProtocolID,
			ExpectedAuthority: alicePub.ID(), ExpectedHead: proofHead,
			RequiredAttester: alicePub.ID(),
		}},
		Voters: []nex.TwoPhaseVoter{
			{Actor: bobPub.ID(), Weight: 1},
			{Actor: carolPub.ID(), Weight: 1},
		},
		MinProposals: 2,
		MaxOptions:   2,
		BallotMode:   nex.BallotSingleChoice,
		TieBreak:     nex.TieBreakLexicographicID,
	}

	_, tpOpenEnv, err := alice.OpenTwoPhaseAccord(tpSpec)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, tpOpenEnv)
	deliverV3(t, alice, carol, tpOpenEnv)

	_, p1Env, err := alice.ProposeTwoPhaseOption(tpSpec.AccordID, makeV3Option("opt-a", "Choice A", 1), 100)
	if err != nil {
		t.Fatal(err)
	}
	_, p2Env, err := alice.ProposeTwoPhaseOption(tpSpec.AccordID, makeV3Option("opt-b", "Choice B", 2), 110)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]byte{p1Env, p2Env} {
		deliverV3(t, alice, bob, env)
		deliverV3(t, alice, carol, env)
	}
	_, attestEnv, err := alice.AttestTwoPhaseEvidence(tpSpec.AccordID, nex.AttestPayload{EvidenceID: "ci", ProtocolV3: &proof}, 115)
	if err != nil {
		t.Fatal(err)
	}
	_, freezeEnv, err := alice.FreezeTwoPhaseProposals(tpSpec.AccordID, 120)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, alice, bob, freezeEnv)
	deliverV3(t, alice, carol, freezeEnv)
	if bob.twoPhaseLive[tpSpec.AccordID] != nil {
		t.Fatal("expected bob.twoPhaseLive to be cleared after incoming freeze")
	}

	// Build a validly Ed25519-signed ballot with uppercase RationaleHash -> MUST fail with ErrTwoPhaseBallot on both bob (liveOK=false) and alice (liveOK=true).
	bobSt, err := bob.loadTwoPhaseStateLocked(tpSpec.AccordID)
	if err != nil {
		t.Fatal(err)
	}
	validBal, err := nex.EncryptTwoPhaseSealedBallot(bobSt.Bundle.Spec, *bobSt.Bundle.Freeze, bobID, map[string]nex.BallotPosition{
		"opt-a": nex.BallotApprove,
		"opt-b": nex.BallotDissent,
	}, nex.Hash("valid-rationale"), 130)
	if err != nil {
		t.Fatal(err)
	}
	upperBal := validBal
	upperBal.Ballot.RationaleHash = strings.Repeat("A", 64)
	sigRaw, err := json.Marshal(tpBallotSignPayload{
		AccordID:               upperBal.AccordID,
		SpecDigest:             upperBal.SpecDigest,
		FreezeCommitmentDigest: upperBal.FreezeCommitmentDigest,
		ContextDigest:          upperBal.ContextDigest,
		VoterID:                upperBal.VoterID,
		Ballot:                 upperBal.Ballot,
		CastAt:                 upperBal.CastAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	sigSum := sha256.Sum256(sigRaw)
	sigMsg := append([]byte(nex.TwoPhaseBallotSignDomain), sigSum[:]...)
	upperBal.Signature = ed25519.Sign(bobID.Signing, sigMsg)
	upperBalHash, err := hashV3Object(nex.TwoPhaseBallotSignDomain, upperBal)
	if err != nil {
		t.Fatal(err)
	}
	upperBalEnv, err := encode(Envelope{
		Kind:           kindTwoPhaseBallot,
		ProtocolID:     tpSpec.AccordID,
		TwoPhaseBallot: &upperBal,
		Sender:         bobPub,
		CommandHash:    upperBalHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(upperBalEnv, bobPub); !errors.Is(err, nex.ErrTwoPhaseBallot) {
		t.Fatalf("bob (liveOK=false) uppercase RationaleHash err=%v, want ErrTwoPhaseBallot", err)
	}
	if _, _, err := alice.IncomingWithAck(upperBalEnv, bobPub); !errors.Is(err, nex.ErrTwoPhaseBallot) {
		t.Fatalf("alice (liveOK=true) uppercase RationaleHash err=%v, want ErrTwoPhaseBallot", err)
	}

	upperSnapRes, err := sessioncore.TryValidateV3ApplyThresholdPartial(sessioncore.V3ThresholdPartialValidateReq{
		HasThresholdPk:   true,
		HasFreeze:        true,
		SnapAccordId:     tpSpec.AccordID,
		SpecAccordId:     tpSpec.AccordID,
		SnapSpecDigest:   bobSt.SpecDigest,
		StSpecDigest:     bobSt.SpecDigest,
		SnapFreezeDigest: bobSt.Bundle.Freeze.CommitmentDigest,
		StFreezeDigest:   bobSt.Bundle.Freeze.CommitmentDigest,
		SnapAggDigest:    strings.Repeat("F", 64),
		SnapAggCount:     int64(len(bobSt.Bundle.Freeze.Options)),
		FreezeOptCount:   int64(len(bobSt.Bundle.Freeze.Options)),
		Phase:            string(nex.TwoPhaseSealedVoting),
	})
	if err != nil || upperSnapRes.Ok || upperSnapRes.Err != "ErrTwoPhaseFreezeMismatch" {
		t.Fatalf("uppercase SnapAggDigest res=%+v err=%v, want ErrTwoPhaseFreezeMismatch", upperSnapRes, err)
	}

	// Cast real ballots from bob & carol so alice can prepare threshold snapshot.
	_, bobBalEnv, err := bob.VoteTwoPhaseSealed(tpSpec.AccordID, map[string]nex.BallotPosition{
		"opt-a": nex.BallotApprove,
		"opt-b": nex.BallotDissent,
	}, nex.Hash("bob-rat"), 130)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, bob, alice, bobBalEnv)
	deliverV3(t, bob, carol, bobBalEnv)

	_, carolBalEnv, err := carol.VoteTwoPhaseSealed(tpSpec.AccordID, map[string]nex.BallotPosition{
		"opt-a": nex.BallotApprove,
		"opt-b": nex.BallotDissent,
	}, nex.Hash("carol-rat"), 135)
	if err != nil {
		t.Fatal(err)
	}
	deliverV3(t, carol, alice, carolBalEnv)

	_, snapEnv, err := alice.PrepareTwoPhaseThresholdSnapshot(tpSpec.AccordID)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Store-error propagation across all 5 incoming TwoPhase handlers in v3.go.
	// Unknown protocol ID on outsider MUST still fail closed with ErrForeign.
	for name, env := range map[string][]byte{
		"propose": p1Env,
		"attest":  attestEnv,
		"freeze":  freezeEnv,
		"ballot":  carolBalEnv,
		"partial": snapEnv,
	} {
		sender := alicePub
		if name == "ballot" {
			sender = carolPub
		}
		if _, _, err := outsider.IncomingWithAck(env, sender); !errors.Is(err, adapter.ErrForeign) {
			t.Fatalf("outsider %s err=%v, want adapter.ErrForeign", name, err)
		}
	}

	// Corrupt bob's twophase_ record -> all 5 handlers MUST propagate the store error (not ErrForeign).
	if err := os.WriteFile(bob.v3.fileForKey("twophase_"+tpSpec.AccordID), []byte("COMLINKPEERSYNC0\x00corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	for name, env := range map[string][]byte{
		"propose": p1Env,
		"attest":  attestEnv,
		"freeze":  freezeEnv,
		"ballot":  carolBalEnv,
		"partial": snapEnv,
	} {
		sender := alicePub
		if name == "ballot" {
			sender = carolPub
		}
		if _, _, err := bob.IncomingWithAck(env, sender); err == nil || errors.Is(err, adapter.ErrForeign) || !errors.Is(err, errCorruptPeerSync) {
			t.Fatalf("corrupt twophase_ %s err=%v, want errCorruptPeerSync (not ErrForeign)", name, err)
		}
	}

	// 3. Store-error propagation in accord_handoff.go incomingPublicAccordBallotLocked & VetoLocked.
	pubSpec := nex.PublicAccordV3Spec{
		WireGeneration:     nex.WireGenerationV3,
		WireSchema:         nex.WireSchemaV3,
		WireKind:           nex.WireKindAccordPublicV3,
		AccordID:           "pub-gen4-corrupt",
		Nonce:              "pub-gen4-corrupt-n1",
		Purpose:            "incomingPublicAccordBallot/Veto store error propagation",
		Scope:              "release/v3",
		PolicyHash:         nex.Hash("policy-v3"),
		Privacy:            nex.BallotPrivacyPublic,
		Participants:       []nex.Public{alicePub, bobPub},
		AuthorizedVetoers:  []string{alicePub.ID()},
		ResolveAuthorities: []string{alicePub.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: alicePub.ID(), Weight: 1},
			{Actor: bobPub.ID(), Weight: 1},
		},
		GenesisOptions: []nex.AccordOption{{
			ID: "opt-x", Title: "X", Priority: 1,
			Binding: nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("ax"), ParametersHash: nex.Hash("px")},
		}},
		MaxOptions: 2, BallotMode: nex.BallotApproval, MinParticipationCount: 2, MinApprovalCount: 2,
		Veto: nex.VetoPolicy{Mode: nex.VetoBlocking, MaxVetoesPerActor: 1},
	}
	_, pubOpenEnv, err := alice.OpenAccord(pubSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(pubOpenEnv, alicePub); err != nil {
		t.Fatal(err)
	}
	_, pubBalEnv, err := alice.CastPublicBallot(pubSpec.AccordID, 1, map[string]nex.BallotPosition{"opt-x": nex.BallotDissent}, nex.Hash("pub-bal-r"), 100)
	if err != nil {
		t.Fatal(err)
	}
	_, pubVetoEnv, err := alice.VetoPublicOption(pubSpec.AccordID, "opt-x", nex.Hash("pub-veto-r"), nil, 101)
	if err != nil {
		t.Fatal(err)
	}

	// Unknown accord ID on outsider MUST still fail closed with ErrForeign.
	if _, _, err := outsider.IncomingWithAck(pubBalEnv, alicePub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("outsider public ballot err=%v, want adapter.ErrForeign", err)
	}
	if _, _, err := outsider.IncomingWithAck(pubVetoEnv, alicePub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("outsider public veto err=%v, want adapter.ErrForeign", err)
	}

	// Clear in-memory cache and corrupt pub_accord_ -> MUST propagate errCorruptPeerSync (not ErrForeign).
	delete(bob.publicLive, pubSpec.AccordID)
	if err := os.WriteFile(bob.handoffs.fileForKey("pub_accord_"+pubSpec.AccordID), []byte("COMLINKPEERSYNC0\x00corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(pubBalEnv, alicePub); err == nil || errors.Is(err, adapter.ErrForeign) || !errors.Is(err, errCorruptPeerSync) {
		t.Fatalf("corrupt pub_accord_ ballot err=%v, want errCorruptPeerSync (not ErrForeign)", err)
	}
	if _, _, err := bob.IncomingWithAck(pubVetoEnv, alicePub); err == nil || errors.Is(err, adapter.ErrForeign) || !errors.Is(err, errCorruptPeerSync) {
		t.Fatalf("corrupt pub_accord_ veto err=%v, want errCorruptPeerSync (not ErrForeign)", err)
	}

	// Corrupt .accords store while bob.publicLive is still populated -> MUST propagate .accords store error (not ErrForeign).
	pubSpec2 := pubSpec
	pubSpec2.AccordID = "pub-gen4-acc-corrupt"
	pubSpec2.Nonce = "pub-gen4-acc-corrupt-n1"
	_, pub2OpenEnv, err := alice.OpenAccord(pubSpec2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bob.IncomingWithAck(pub2OpenEnv, alicePub); err != nil {
		t.Fatal(err)
	}
	_, pub2BalEnv, err := alice.CastPublicBallot(pubSpec2.AccordID, 1, map[string]nex.BallotPosition{"opt-x": nex.BallotDissent}, nex.Hash("pub2-bal-r"), 100)
	if err != nil {
		t.Fatal(err)
	}
	_, pub2VetoEnv, err := alice.VetoPublicOption(pubSpec2.AccordID, "opt-x", nex.Hash("pub2-veto-r"), nil, 101)
	if err != nil {
		t.Fatal(err)
	}
	accFin, err := nex.NewPublicAccordV3(pubSpec2)
	if err != nil {
		t.Fatal(err)
	}
	b2A, err := nex.SignPublicAccordV3Ballot(aliceID, pubSpec2, accFin.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("p2ra"), 100)
	if err != nil {
		t.Fatal(err)
	}
	b2B, err := nex.SignPublicAccordV3Ballot(bobID, pubSpec2, accFin.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"opt-x": nex.BallotApprove}, nex.Hash("p2rb"), 101)
	if err != nil {
		t.Fatal(err)
	}
	if err := accFin.CastBallot(b2A); err != nil {
		t.Fatal(err)
	}
	if err := accFin.CastBallot(b2B); err != nil {
		t.Fatal(err)
	}
	if _, err := accFin.Resolve(aliceID, nex.Hash("p2done"), 102); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.accords.PutVerified(nex.NewV3PublicAccordExportBundle(accFin.Bundle()), bob.accordAuth.SoDContext); err != nil {
		t.Fatal(err)
	}
	accDir := filepath.Join(dir, "bob.accords")
	accEntries, err := os.ReadDir(accDir)
	if err != nil {
		t.Fatal(err)
	}
	corruptedAcc := false
	for _, ent := range accEntries {
		name := ent.Name()
		if ent.IsDir() || strings.HasPrefix(name, ".") || strings.Contains(name, "profile") || strings.Contains(name, "marker") {
			continue
		}
		p := filepath.Join(accDir, name)
		raw, rerr := os.ReadFile(p)
		if rerr == nil && len(raw) > 8 {
			raw[len(raw)-1] ^= 0xff
			if werr := os.WriteFile(p, raw, 0600); werr != nil {
				t.Fatal(werr)
			}
			corruptedAcc = true
		}
	}
	if !corruptedAcc {
		t.Fatalf("expected accord checkpoint file in %s", accDir)
	}
	if _, _, err := bob.IncomingWithAck(pub2BalEnv, alicePub); err == nil || errors.Is(err, adapter.ErrForeign) || errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("corrupt .accords ballot err=%v, want store corruption error", err)
	}
	if _, _, err := bob.IncomingWithAck(pub2VetoEnv, alicePub); err == nil || errors.Is(err, adapter.ErrForeign) || errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("corrupt .accords veto err=%v, want store corruption error", err)
	}
}
