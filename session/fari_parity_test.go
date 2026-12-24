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
