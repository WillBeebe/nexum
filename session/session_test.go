package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestLocalProtocolWalkFailureReturnIsNotSuccess(t *testing.T) {
	a, b := openPair(t)
	id, open := openBoth(t, a, b)
	deliver(t, b, a.self, open)

	reportIn := agreementInput(id, "b-report", "report", "peer")
	reportIn.Summary = "the requested input was missing"
	report := mustApply(t, b, reportIn)
	deliver(t, a, b.self, report)

	finIn := agreementInput(id, "a-finalize", "finalize", "peer")
	finIn.Outcome = nex.TaskRejected
	finIn.WorkOutcome = nex.WorkFailedSafely
	finIn.Reason = "no verified answer"
	finIn.Disposition = nex.DispositionRetry
	fin := mustApply(t, a, finIn)
	deliver(t, b, a.self, fin)

	view, work, err := a.View(id)
	if err != nil {
		t.Fatal(err)
	}
	if view.ProtocolPhase != "complete" || work || view.Outcome != nex.TaskRejected {
		t.Fatalf("phase=%s work=%v outcome=%s", view.ProtocolPhase, work, view.Outcome)
	}
	peer, peerWork, err := b.View(id)
	if err != nil || peer.TerminalHead != view.TerminalHead || peerWork || peer.Outcome != nex.TaskRejected {
		t.Fatalf("peers diverged head=%s/%s work=%v outcome=%s err=%v", view.TerminalHead, peer.TerminalHead, peerWork, peer.Outcome, err)
	}

	bundle, err := a.ExportBundle(id)
	if err != nil {
		t.Fatal(err)
	}
	fact, err := nex.VerifyProtocolV3EvidenceBundle(bundle, nex.ProtocolV3EvidencePins{
		ExpectedProtocolID: id,
		ExpectedAuthority:  a.self.ID(),
	})
	if err != nil || fact.Outcome != nex.TaskRejected {
		t.Fatalf("offline bundle verification failed: fact=%+v err=%v", fact, err)
	}
}

func TestLostPacketReconcileResendsSameBytes(t *testing.T) {
	aDir := t.TempDir()
	bDir := t.TempDir()
	a := openAt(t, aDir, "a")
	b := openAt(t, bDir, "b")
	id, open := openBoth(t, a, b)
	if err := b.Incoming(open, a.self); err != nil {
		t.Fatal(err)
	}

	reportIn := agreementInput(id, "b-report", "report", "peer")
	reportIn.Summary = "worker completed initial analysis"
	first, firstEnv, send, err := b.Apply(reportIn)
	if err != nil || !send || first.Kind != adapter.ResultAgreement {
		t.Fatalf("apply %+v send %v err %v", first, send, err)
	}
	// Local commit stands. The packet outcome is unknown, so nothing is delivered.
	reopened := openAt(t, bDir, "b")
	again, againEnv, err := reopened.Reconcile("b-report", true)
	if err != nil {
		t.Fatal(err)
	}
	if again.ReceiptHead != first.ReceiptHead || !bytes.Equal(firstEnv, againEnv) {
		t.Fatal("reconcile prepared a new command or changed the receipt")
	}
	if err = a.Incoming(againEnv, b.self); err != nil {
		t.Fatal(err)
	}
	_, beforeTr, _, _, err := a.store.ExportSignedBytes(id)
	if err != nil || len(beforeTr) == 0 {
		t.Fatalf("before transcript len=%d err=%v", len(beforeTr), err)
	}
	if err = a.Incoming(againEnv, b.self); err != nil {
		t.Fatal(err)
	}
	_, afterTr, _, _, err := a.store.ExportSignedBytes(id)
	if err != nil || !bytes.Equal(beforeTr, afterTr) {
		t.Fatalf("duplicate protocol transition mutated transcript: err=%v", err)
	}
}

func TestCrashBeforeRecordReopensOntoSameReceipt(t *testing.T) {
	aDir := t.TempDir()
	bDir := t.TempDir()
	a := openAt(t, aDir, "a")
	b := openAt(t, bDir, "b")
	id, open := openBoth(t, a, b)
	if err := b.Incoming(open, a.self); err != nil {
		t.Fatal(err)
	}

	reportIn := agreementInput(id, "b-report", "report", "peer")
	reportIn.Summary = "unrecorded crash report"
	staged, err := b.applyWithoutRecord(reportIn)
	if err != nil || staged.Kind != adapter.ResultAgreement {
		t.Fatalf("unrecorded apply %+v err %v", staged, err)
	}
	rec, err := b.box.Get(b.tenant, "b-report")
	if err != nil || rec.Status == adapter.StatusResolved {
		t.Fatalf("result was recorded before the crash: %+v err %v", rec.Status, err)
	}
	reopened := openAt(t, bDir, "b")
	again, raw, err := reopened.Reconcile("b-report", true)
	if err != nil {
		t.Fatal(err)
	}
	if again.ReceiptHead != staged.ReceiptHead {
		t.Fatalf("reopen changed receipt %s -> %s", staged.ReceiptHead, again.ReceiptHead)
	}
	viewReopen, _, err := reopened.View(id)
	if err != nil || viewReopen.TranscriptDigest == "" {
		t.Fatalf("reopen view missing transcript: %+v err=%v", viewReopen, err)
	}
	if err = a.Incoming(raw, b.self); err != nil {
		t.Fatal(err)
	}
	if err = a.Incoming(raw, b.self); err != nil {
		t.Fatal(err)
	}
	peerView, _, err := a.View(id)
	if err != nil || peerView.TranscriptDigest != viewReopen.TranscriptDigest {
		t.Fatalf("peer diverged after duplicate delivery: %+v vs %+v err=%v", peerView, viewReopen, err)
	}
}

func TestThreePartyWitnessIsRequired(t *testing.T) {
	a, b := openPair(t)
	w := openAt(t, t.TempDir(), "w")
	resp, raw, err := a.OpenWithWitness(b.self, w.self, "return a usable failure", "nonce-witness")
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, b, a.self, raw)
	deliver(t, w, a.self, raw)

	body := []byte("unverified draft output")
	sum := sha256.Sum256(body)
	ref := nex.ArtifactRef{Digest: hex.EncodeToString(sum[:]), Size: uint64(len(body)), MediaType: "text/plain"}

	reportIn := agreementInput(resp.AgreementID, "b-report", "report", "peer")
	reportIn.Summary = "the requested input was missing"
	reportIn.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
	report := mustApply(t, b, reportIn)
	deliver(t, a, b.self, report)
	deliver(t, w, b.self, report)

	// Finalizing as TaskAccepted BEFORE the required independent witness reviews MUST fail closed.
	earlyAccept := agreementInput(resp.AgreementID, "a-accept-early", "finalize", "peer")
	earlyAccept.Outcome = nex.TaskAccepted
	earlyAccept.Reason = "too soon"
	earlyAccept.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
	if _, _, _, err = a.Apply(earlyAccept); err == nil {
		t.Fatal("finalize(TaskAccepted) skipped the required witness")
	}

	// Independent witness submits blocking dissent.
	reviewIn := agreementInput(resp.AgreementID, "w-review", "review", "local")
	reviewIn.Assessment = "the missing input blocks any answer"
	reviewIn.Dissent = true
	review := mustApply(t, w, reviewIn)
	deliver(t, a, w.self, review)
	deliver(t, b, w.self, review)

	// Finalizing as TaskAccepted AFTER blocking witness dissent MUST still fail closed.
	dissentAccept := agreementInput(resp.AgreementID, "a-accept-after-dissent", "finalize", "peer")
	dissentAccept.Outcome = nex.TaskAccepted
	dissentAccept.Reason = "ignore witness dissent"
	dissentAccept.Artifacts = []nex.NamedArtifact{{Name: "output", Ref: ref}}
	if _, _, _, err = a.Apply(dissentAccept); err == nil {
		t.Fatal("finalize(TaskAccepted) succeeded despite blocking witness dissent")
	}

	// Finalizing as TaskRejected succeeds cleanly and preserves HasWitnessDissent.
	rejectIn := agreementInput(resp.AgreementID, "a-reject", "finalize", "peer")
	rejectIn.Outcome = nex.TaskRejected
	rejectIn.Reason = "no verified answer"
	rejectEnv := mustApply(t, a, rejectIn)
	deliver(t, b, a.self, rejectEnv)
	deliver(t, w, a.self, rejectEnv)

	view, work, err := a.View(resp.AgreementID)
	if err != nil || work || view.ProtocolPhase != "complete" || view.Outcome != nex.TaskRejected || !view.HasWitnessDissent {
		t.Fatalf("witness review/rejection mismatch: %+v work=%v err=%v", view, work, err)
	}
}

func TestIncomingSpeechAndRetiredV1V2EnvelopesFailClosed(t *testing.T) {
	if IsEnvelope([]byte("hello from the peer")) {
		t.Fatal("speech looked like an agreement envelope")
	}
	a := openAt(t, t.TempDir(), "a")
	if err := a.Incoming([]byte("hello from the peer"), a.self); !errors.Is(err, errNotEnvelope) {
		t.Fatalf("speech entered the agreement store: %v", err)
	}

	for name, raw := range map[string][]byte{
		"retired-v1": []byte("comlink-agreement-v1\n{\"version\":1,\"kind\":\"open\"}"),
		"retired-v2": []byte("comlink-agreement-v2\n{\"version\":2,\"kind\":\"open\"}"),
	} {
		if IsEnvelope(raw) {
			t.Fatalf("%s must not be recognized as active V3 envelope", name)
		}
		if err := a.Incoming(raw, a.self); !errors.Is(err, adapter.ErrForeign) {
			t.Fatalf("%s expected adapter.ErrForeign, got %v", name, err)
		}
	}
}

func TestForeignEnvelopeIsRefused(t *testing.T) {
	a, b := openPair(t)
	id, open := openBoth(t, a, b)
	if err := b.Incoming(open, a.self); err != nil {
		t.Fatal(err)
	}
	reportIn := agreementInput(id, "b-report", "report", "peer")
	reportIn.Summary = "report from b"
	raw := mustApply(t, b, reportIn)

	stranger, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := stranger.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Incoming(raw, pub); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("foreign sender applied: %v", err)
	}
	view, _, err := a.View(id)
	if err != nil || view.ProtocolPhase != "open" || view.TranscriptDigest != "" {
		t.Fatalf("foreign envelope mutated the protocol: %+v err=%v", view, err)
	}
}

func TestStorageKeyIsNotTheSigningKey(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "handset.json")
	identity, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Open(profile, identity, "tenant"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(profile + ".agreement-key")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatal("storage key is not private")
	}
	key, err := os.ReadFile(profile + ".agreement-key")
	if err != nil || len(key) != 32 || bytes.Equal(key, identity.Signing) {
		t.Fatal("storage key reused the circuit signing key")
	}
	for _, path := range []string{
		profile + ".agreements",
		profile + ".accords",
		profile + ".outbox",
		profile + ".peersync",
		profile + ".handoffs",
		profile + ".v3",
	} {
		info, err = os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
			t.Fatalf("%s is not a private directory", path)
		}
	}
}

func TestSameRequestIDAcrossPeersDoesNotCollide(t *testing.T) {
	a, b := openPair(t)
	w := openAt(t, t.TempDir(), "w")
	resp, openRaw, err := a.OpenWithWitness(b.self, w.self, "shared request IDs across peers", "nonce-shared-req")
	if err != nil {
		t.Fatal(err)
	}
	id := resp.AgreementID
	deliver(t, b, a.self, openRaw)
	deliver(t, w, a.self, openRaw)

	// Worker, witness, and decider each use the exact same RequestID ("step-1").
	repIn := agreementInput(id, "step-1", "report", "peer")
	repIn.Summary = "worker deliverable"
	repRaw := mustApply(t, b, repIn)
	deliver(t, a, b.self, repRaw)
	deliver(t, w, b.self, repRaw)

	revIn := agreementInput(id, "step-1", "review", "peer")
	revIn.Assessment = "independent witness verified deliverable"
	revRaw := mustApply(t, w, revIn)
	deliver(t, a, w.self, revRaw)
	deliver(t, b, w.self, revRaw)

	body := []byte("verified artifact content")
	sum := sha256.Sum256(body)
	ref := nex.ArtifactRef{Digest: hex.EncodeToString(sum[:]), Size: uint64(len(body)), MediaType: "text/plain"}
	finIn := agreementInput(id, "step-1", "finalize", "peer")
	finIn.Outcome = nex.TaskAccepted
	finIn.Artifacts = []nex.NamedArtifact{{Name: "answer", Ref: ref}}
	finRaw := mustApply(t, a, finIn)
	deliver(t, b, a.self, finRaw)
	deliver(t, w, a.self, finRaw)

	viewA, workA, err := a.View(id)
	if err != nil || !workA {
		t.Fatalf("a view %+v work=%v err=%v", viewA, workA, err)
	}
	viewB, workB, err := b.View(id)
	if err != nil || !workB || viewB.TerminalHead != viewA.TerminalHead {
		t.Fatalf("b view %+v work=%v err=%v", viewB, workB, err)
	}
	viewW, workW, err := w.View(id)
	if err != nil || !workW || viewW.TerminalHead != viewA.TerminalHead {
		t.Fatalf("w view %+v work=%v err=%v", viewW, workW, err)
	}
	for name, sess := range map[string]*Session{"a": a, "b": b, "w": w} {
		due, err := sess.Due()
		if err != nil || len(due) != 0 {
			t.Fatalf("%s peer command leaked into local outbox due list: %+v err=%v", name, due, err)
		}
	}
}

func TestDefinitiveRefusalDoesNotRemainDue(t *testing.T) {
	a, b := openPair(t)
	id, open := openBoth(t, a, b)
	deliver(t, b, a.self, open)

	// Stage a worker report on b before a finalizes the protocol.
	staleRep := agreementInput(id, "stale-report", "report", "peer")
	staleRep.Summary = "staged before finalization"
	if err := b.stage(staleRep); err != nil {
		t.Fatal(err)
	}

	// Decider a finalizes the protocol as TaskIncomplete and delivers it to b.
	finIn := agreementInput(id, "a-finalize", "finalize", "peer")
	finIn.Outcome = nex.TaskIncomplete
	finIn.Reason = "deadline reached before report arrived"
	finRaw := mustApply(t, a, finIn)
	deliver(t, b, a.self, finRaw)

	// Reconciling the staged report against the already-finalized store yields a definitive refusal.
	resp, _, err := b.Reconcile("stale-report", true)
	if !errors.Is(err, nex.ErrProtocolV3Transition) || resp.Kind != adapter.ResultRefused || !resp.Definitive {
		t.Fatalf("expected definitive transition refusal: %+v err=%v", resp, err)
	}
	if _, _, err = b.Reconcile("stale-report", true); !errors.Is(err, adapter.ErrDefinitive) {
		t.Fatalf("retry of definitive refusal did not return ErrDefinitive: %v", err)
	}
	due, err := b.Due()
	if err != nil || len(due) != 0 {
		t.Fatalf("definitive refusal remained due: %+v err=%v", due, err)
	}
}

func TestProtocolV3ReviewedArtifactsAndIncompleteCloseout(t *testing.T) {
	a, b := openPair(t)
	var height uint64 = 1
	a.SetHeight(func() uint64 { return height })
	b.SetHeight(func() uint64 { return height })

	resp, raw, err := a.OpenTerms(b.self, nil, "review verified outputs with duplicate digests", "v3-success", &Terms{
		StageID: "proof",
	})
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, b, a.self, raw)

	body := []byte("verified theorem counterexample")
	sum := sha256.Sum256(body)
	ref := nex.ArtifactRef{Digest: hex.EncodeToString(sum[:]), Size: uint64(len(body)), MediaType: "text/plain"}

	height = 4
	reportIn := agreementInput(resp.AgreementID, "report", "report", "peer")
	reportIn.Stage = "proof"
	reportIn.Summary = "produced counterexample"
	reportIn.Artifacts = []nex.NamedArtifact{{Name: "primary", Ref: ref}}
	deliver(t, a, b.self, mustApply(t, b, reportIn))

	// Accepted finalize without artifacts MUST fail closed with ErrProtocolEvidence.
	height = 5
	missingArts := agreementInput(resp.AgreementID, "finalize-no-artifacts", "finalize", "peer")
	missingArts.Stage = "proof"
	missingArts.Outcome = nex.TaskAccepted
	missingArts.Reason = "missing artifacts"
	if _, _, _, err = a.Apply(missingArts); !errors.Is(err, nex.ErrProtocolEvidence) {
		t.Fatalf("accepted finalize without artifacts succeeded: %v", err)
	}

	// Accepted finalize with two named slots sharing the exact same artifact digest.
	height = 6
	finIn := agreementInput(resp.AgreementID, "finalize-accept", "finalize", "peer")
	finIn.Stage = "proof"
	finIn.Outcome = nex.TaskAccepted
	finIn.Method = "symbolic-check-v3"
	finIn.Claims = []string{"counterexample checked locally"}
	finIn.Reason = "verified digest and predicate"
	finIn.Artifacts = []nex.NamedArtifact{
		{Name: "primary", Ref: ref},
		{Name: "mirror", Ref: ref},
	}
	deliver(t, b, a.self, mustApply(t, a, finIn))

	view, work, err := a.View(resp.AgreementID)
	if err != nil || !work || view.ProtocolPhase != "complete" || view.Outcome != nex.TaskAccepted {
		t.Fatalf("v3 accepted return mismatch: %+v work=%v err=%v", view, work, err)
	}
	bundle, err := a.ExportBundle(resp.AgreementID)
	if err != nil || len(bundle.Terminal.Artifacts) != 2 || bundle.Terminal.Artifacts[0].Digest != ref.Digest || bundle.Terminal.Artifacts[1].Digest != ref.Digest {
		t.Fatalf("duplicate-digest V3 bundle mismatch: %+v err=%v", bundle.Terminal.Artifacts, err)
	}
	if _, err := nex.VerifyProtocolV3EvidenceBundle(bundle, nex.ProtocolV3EvidencePins{
		ExpectedProtocolID: resp.AgreementID,
		ExpectedAuthority:  a.self.ID(),
	}); err != nil {
		t.Fatalf("offline verification of duplicate-digest bundle failed: %v", err)
	}

	// Incomplete closeout records partial artifacts without claiming success.
	height = 10
	incResp, incRaw, err := a.OpenAgreement(b.self, "deadline closeout", "v3-incomplete")
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, b, a.self, incRaw)

	height = 40
	closeIn := agreementInput(incResp.AgreementID, "closeout", "finalize", "peer")
	closeIn.Outcome = nex.TaskIncomplete
	closeIn.Reason = "peer did not submit report before deadline"
	closeIn.IncompleteArtifacts = []nex.NamedArtifact{{Name: "partial", Ref: ref}}
	deliver(t, b, a.self, mustApply(t, a, closeIn))

	incView, incWork, err := b.View(incResp.AgreementID)
	if err != nil || incWork || incView.ProtocolPhase != "incomplete" || incView.Outcome != nex.TaskIncomplete {
		t.Fatalf("incomplete closeout view %+v work=%v err=%v", incView, incWork, err)
	}
	incBundle, err := b.ExportBundle(incResp.AgreementID)
	if err != nil || len(incBundle.Terminal.IncompleteArtifacts) != 1 || incBundle.Terminal.IncompleteArtifacts[0].Name != "partial" {
		t.Fatalf("incomplete artifacts missing: %+v err=%v", incBundle.Terminal.IncompleteArtifacts, err)
	}
}

func TestPeerAckRejectsUnknownCommandHashAndIncompatibleHeadOrPhase(t *testing.T) {
	a, b := openPair(t)
	id, openRaw := openBoth(t, a, b)
	deliver(t, b, a.self, openRaw)

	repIn := agreementInput(id, "b-report", "report", "peer")
	repIn.Summary = "worker deliverable ready"
	repRaw := mustApply(t, b, repIn)
	deliver(t, a, b.self, repRaw)

	viewBeforeFin, _, err := a.View(id)
	if err != nil || viewBeforeFin.TranscriptDigest == "" {
		t.Fatalf("unexpected pre-finalize view: %+v err=%v", viewBeforeFin, err)
	}

	finIn := agreementInput(id, "a-finalize", "finalize", "peer")
	finIn.Outcome = nex.TaskRejected
	finIn.Reason = "rejected pending ack check"
	finRaw := mustApply(t, a, finIn) // Not yet delivered/acked by b!

	psBefore, err := a.ensureProtocolSyncLocked(id)
	if err != nil || len(psBefore.Steps) < 3 {
		t.Fatalf("unexpected steps before forged acks: len=%d err=%v", len(psBefore.Steps), err)
	}
	finCmdHash := psBefore.Steps[len(psBefore.Steps)-1].CommandHash

	sendSignedAck := func(ack AckPayload) error {
		sig := nex.Sign(b.identity, ackSignDomain, ack)
		raw, encErr := encode(Envelope{
			Kind:         kindAck,
			ProtocolID:   id,
			Ack:          &ack,
			AckSignature: sig,
			Sender:       b.self,
			CommandHash:  ack.CommandHash,
		})
		if encErr != nil {
			t.Fatal(encErr)
		}
		return a.Incoming(raw, b.self)
	}

	// 1. Unknown command hash MUST fail closed and MUST NOT mark finCmdHash converged.
	if err := sendSignedAck(AckPayload{
		ProtocolID:  id,
		CommandHash: nex.Hash("unknown-command"),
		ReceiptHead: viewBeforeFin.SpecDigest,
		Phase:       "open",
	}); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("expected ErrForeign for unknown command hash, got %v", err)
	}

	// 2. Ack for finCmdHash claiming open ReceiptHead MUST fail closed.
	if err := sendSignedAck(AckPayload{
		ProtocolID:  id,
		CommandHash: finCmdHash,
		ReceiptHead: viewBeforeFin.SpecDigest,
		Phase:       "open",
	}); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("expected ErrForeign for open head on finalize ack, got %v", err)
	}

	// 3. Ack for finCmdHash claiming older transcript head MUST fail closed.
	if err := sendSignedAck(AckPayload{
		ProtocolID:  id,
		CommandHash: finCmdHash,
		ReceiptHead: viewBeforeFin.TranscriptDigest,
		Phase:       "active",
	}); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("expected ErrForeign for stale transcript head on finalize ack, got %v", err)
	}

	// 4. Ack for finCmdHash with real terminal head but incompatible Phase MUST fail closed.
	viewA, _, err := a.View(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := sendSignedAck(AckPayload{
		ProtocolID:  id,
		CommandHash: finCmdHash,
		ReceiptHead: viewA.TerminalHead,
		Phase:       "active",
	}); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("expected ErrForeign for incompatible phase on finalize ack, got %v", err)
	}

	conv, err := a.PeerConvergence(id)
	if err != nil {
		t.Fatal(err)
	}
	if conv[b.self.ID()].Converged || conv[b.self.ID()].PendingSteps == 0 {
		t.Fatalf("forged/incompatible acks falsely marked peer converged: %+v", conv[b.self.ID()])
	}

	// 5. Deliver actual finRaw and valid ack -> converges cleanly!
	ackRaw, isAck, err := b.IncomingWithAck(finRaw, a.self)
	if err != nil || isAck || len(ackRaw) == 0 {
		t.Fatalf("b.IncomingWithAck failed: isAck=%v err=%v", isAck, err)
	}
	if _, gotAck, err := a.IncomingWithAck(ackRaw, b.self); err != nil || !gotAck {
		t.Fatalf("a.IncomingWithAck on valid ack failed: gotAck=%v err=%v", gotAck, err)
	}
	convAfter, err := a.PeerConvergence(id)
	if err != nil || !convAfter[b.self.ID()].Converged {
		t.Fatalf("expected peer convergence after valid ack, got %+v err=%v", convAfter[b.self.ID()], err)
	}
}

func TestPeerSyncCrashReconstructionAndCorruptionFailsClosed(t *testing.T) {
	dir := t.TempDir()
	a := openAt(t, dir, "a")
	b := openAt(t, t.TempDir(), "b")

	id, _ := openBoth(t, a, b)
	finIn := agreementInput(id, "a-finalize", "finalize", "peer")
	finIn.Outcome = nex.TaskIncomplete
	finIn.Reason = "crash before peersync flush"
	if _, err := a.applyWithoutRecord(finIn); err != nil {
		t.Fatal(err)
	}

	// Simulate crash where ProtocolV3Store committed open + finalize BEFORE peerSync persisted them.
	syncDir := filepath.Join(dir, "handset.json.peersync")
	entries, err := os.ReadDir(syncDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if err := os.Remove(filepath.Join(syncDir, ent.Name())); err != nil {
			t.Fatal(err)
		}
	}

	reopened := openAt(t, dir, "a")
	pending, err := reopened.PendingPeerEnvelopes(b.self.ID(), "")
	if err != nil || len(pending) != 2 {
		t.Fatalf("expected 2 reconstructed pending envelopes ([open, finalize]), got len=%d err=%v", len(pending), err)
	}
	for _, env := range pending {
		deliver(t, b, reopened.self, env)
	}
	viewA, _, _ := reopened.View(id)
	viewB, _, err := b.View(id)
	if err != nil || viewB.TerminalHead != viewA.TerminalHead {
		t.Fatalf("reconstructed envelopes did not converge b: head %s vs %s err=%v", viewB.TerminalHead, viewA.TerminalHead, err)
	}

	// Corrupting a .sync file MUST fail closed on Open and PendingPeerEnvelopes, never appear empty/converged!
	corruptTarget := reopened.peerSync.fileForKey("sync_" + id)
	if err := os.WriteFile(corruptTarget, []byte("COMLINKPEERSYNC1corrupt-ciphertext-bytes-0123456789abcdef"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.PendingPeerEnvelopes(b.self.ID(), ""); err == nil {
		t.Fatal("PendingPeerEnvelopes succeeded despite corrupt .sync record")
	}
	if _, err := reopened.PeerConvergence(id); err == nil {
		t.Fatal("PeerConvergence succeeded despite corrupt .sync record")
	}
	if _, err := Open(filepath.Join(dir, "handset.json"), identities[dir+":a"], "a"); err == nil {
		t.Fatal("Open succeeded despite corrupt .sync record")
	}
}

func TestReconcileNonForcedExecutesOnceAndRespectsBackoff(t *testing.T) {
	a, b := openPair(t)
	id, openRaw := openBoth(t, a, b)
	deliver(t, b, a.self, openRaw)

	// 1. First non-forced reconcile of a definitive refusal must return the underlying
	// refusal error (not ErrDefinitive) and increment Attempts only once.
	staleRep := agreementInput(id, "stale-nonforced", "report", "peer")
	staleRep.Summary = "staged before closeout"
	if err := b.stage(staleRep); err != nil {
		t.Fatal(err)
	}
	finIn := agreementInput(id, "a-finalize", "finalize", "peer")
	finIn.Outcome = nex.TaskIncomplete
	finIn.Reason = "closed before stale report"
	deliver(t, b, a.self, mustApply(t, a, finIn))

	resp, _, err := b.Reconcile("stale-nonforced", false)
	if !errors.Is(err, nex.ErrProtocolV3Transition) || resp.Kind != adapter.ResultRefused || !resp.Definitive {
		t.Fatalf("expected underlying definitive refusal on first non-forced reconcile: %+v err=%v", resp, err)
	}
	rec, err := b.box.Get(b.tenant, "stale-nonforced")
	if err != nil || rec.Attempts != 1 || rec.Status != adapter.StatusRefused {
		t.Fatalf("non-forced reconcile ran more than once or wrong status: %+v err=%v", rec, err)
	}
	if _, _, err = b.Reconcile("stale-nonforced", false); !errors.Is(err, adapter.ErrDefinitive) {
		t.Fatalf("second reconcile of definitive refusal did not return ErrDefinitive: %v", err)
	}

	// 2. Retryable/uncertain failure on non-forced reconcile runs once and respects backoff on immediate retry.
	id2, openRaw2 := openBothWithNonce(t, a, b, "nonce-retry-backoff")
	deliver(t, b, a.self, openRaw2)
	retryRep := agreementInput(id2, "retryable-report", "report", "peer")
	retryRep.Summary = "dropped response on first try"
	if err := b.stage(retryRep); err != nil {
		t.Fatal(err)
	}
	b.auth.DropNext = true
	if _, _, err := b.Reconcile("retryable-report", false); !errors.Is(err, adapter.ErrLostResponse) {
		t.Fatalf("expected retryable ErrLostResponse, got %v", err)
	}
	rec, err = b.box.Get(b.tenant, "retryable-report")
	if err != nil || rec.Attempts != 1 || rec.Status != adapter.StatusUnknown {
		t.Fatalf("retryable non-forced reconcile ran %d times (status=%s) err=%v", rec.Attempts, rec.Status, err)
	}
	if _, _, err := b.Reconcile("retryable-report", false); !errors.Is(err, adapter.ErrNotDue) {
		t.Fatalf("immediate non-forced retry did not honor backoff ErrNotDue: %v", err)
	}
}

func TestDurableOutboxAdmissionGateAndStats(t *testing.T) {
	dir := t.TempDir()
	a := openAt(t, dir, "a")
	b := openAt(t, t.TempDir(), "b")

	id, openRaw := openBoth(t, a, b)
	deliver(t, b, a.self, openRaw)

	// Stage one command before sealing admission.
	preFin := agreementInput(id, "pre-seal-finalize", "finalize", "peer")
	preFin.Outcome = nex.TaskIncomplete
	preFin.Reason = "staged before admission seal"
	if err := a.stage(preFin); err != nil {
		t.Fatal(err)
	}
	if err := a.SealAdmission(2); err != nil {
		t.Fatal(err)
	}
	sealed, gen, err := a.AdmissionSealed()
	if err != nil || !sealed || gen != 2 {
		t.Fatalf("AdmissionSealed=%v gen=%d err=%v", sealed, gen, err)
	}
	// New agreement and new staged apply must fail closed with ErrAdmissionStopped.
	if _, _, err := a.OpenAgreement(b.self, "blocked", "nonce-blocked"); !errors.Is(err, adapter.ErrAdmissionStopped) {
		t.Fatalf("new OpenAgreement succeeded while sealed: %v", err)
	}
	postFin := agreementInput(id, "post-seal-finalize", "finalize", "peer")
	postFin.Outcome = nex.TaskIncomplete
	postFin.Reason = "blocked after seal"
	if _, _, _, err := a.Apply(postFin); !errors.Is(err, adapter.ErrAdmissionStopped) {
		t.Fatalf("new Apply succeeded while sealed: %v", err)
	}
	// Exact retry of already-opened agreement still works while sealed.
	if _, _, err := a.OpenAgreement(b.self, "return a usable failure", "nonce-1"); err != nil {
		t.Fatalf("exact OpenAgreement retry failed while sealed: %v", err)
	}

	// Reopening in a fresh handle preserves the durable seal across restart.
	reopened := openAt(t, dir, "a")
	sealed, gen, err = reopened.AdmissionSealed()
	if err != nil || !sealed || gen != 2 {
		t.Fatalf("reopened AdmissionSealed=%v gen=%d err=%v", sealed, gen, err)
	}
	postRestart := agreementInput(id, "post-restart-blocked", "finalize", "peer")
	postRestart.Outcome = nex.TaskIncomplete
	postRestart.Reason = "blocked after restart seal"
	if _, _, _, err := reopened.Apply(postRestart); !errors.Is(err, adapter.ErrAdmissionStopped) {
		t.Fatalf("reopened Apply bypassed durable seal: %v", err)
	}
	// Previously staged command still drains via Reconcile.
	resp, env, err := reopened.Reconcile("pre-seal-finalize", true)
	if err != nil || resp.Kind != adapter.ResultAgreement || len(env) == 0 {
		t.Fatalf("reconcile of pre-seal staged item failed: %+v err=%v", resp, err)
	}
	// Monotonic generation check on ResumeAdmission.
	if err := reopened.ResumeAdmission(1); !errors.Is(err, adapter.ErrActivation) {
		t.Fatalf("stale ResumeAdmission generation succeeded: %v", err)
	}
	if err := reopened.ResumeAdmission(2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reopened.OpenAgreement(b.self, "unblocked", "nonce-unblocked"); err != nil {
		t.Fatalf("OpenAgreement failed after ResumeAdmission: %v", err)
	}
	stats := reopened.Stats()
	if stats.CheckpointWrites == 0 || stats.DirSyncOps == 0 {
		t.Fatalf("expected nonzero ProtocolV3Store stats, got %+v", stats)
	}
}

func TestV3PublicAccordAndTaskHandoffLifecycle(t *testing.T) {
	a, b := openPair(t)

	// 1. Native V3 Public Accord end-to-end across peers via comlink-agreement-v3.
	accordID := "accord-pub-v3-1"
	spec := nex.PublicAccordV3Spec{
		WireGeneration:     nex.WireGenerationV3,
		WireSchema:         nex.WireSchemaV3,
		WireKind:           nex.WireKindAccordPublicV3,
		AccordID:           accordID,
		Nonce:              "nonce-pub-v3",
		Purpose:            "select deployment strategy",
		Scope:              "release/v3",
		PolicyHash:         nex.Hash("policy-v3"),
		Privacy:            nex.BallotPrivacyPublic,
		Participants:       []nex.Public{a.self, b.self},
		ResolveAuthorities: []string{a.self.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: a.self.ID(), Weight: 1},
			{Actor: b.self.ID(), Weight: 1},
		},
		GenesisOptions: []nex.AccordOption{
			{
				ID:       "opt-canary",
				Title:    "Canary rollout",
				Priority: 1,
				Binding:  nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("canary"), ParametersHash: nex.Hash("canary-params")},
			},
			{
				ID:       "opt-bluegreen",
				Title:    "Blue/green rollout",
				Priority: 2,
				Binding:  nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("bluegreen"), ParametersHash: nex.Hash("bluegreen-params")},
			},
		},
		MaxOptions:            4,
		BallotMode:            nex.BallotApproval,
		MinParticipationCount: 2,
		MinApprovalCount:      2,
	}

	_, openEnv, err := a.OpenAccord(spec)
	if err != nil {
		t.Fatalf("OpenAccord: %v", err)
	}
	ackOpen, isAck, err := b.IncomingWithAck(openEnv, a.self)
	if err != nil || isAck || len(ackOpen) == 0 {
		t.Fatalf("b.IncomingWithAck(openAccord): isAck=%v err=%v", isAck, err)
	}
	if _, gotAck, err := a.IncomingWithAck(ackOpen, b.self); err != nil || !gotAck {
		t.Fatalf("a.IncomingWithAck(openAccord ack): gotAck=%v err=%v", gotAck, err)
	}

	_, balA, err := a.CastPublicBallot(accordID, 1, map[string]nex.BallotPosition{"opt-canary": nex.BallotApprove}, nex.Hash("a-rationale"), 100)
	if err != nil {
		t.Fatalf("a.CastPublicBallot: %v", err)
	}
	if _, _, err := b.IncomingWithAck(balA, a.self); err != nil {
		t.Fatalf("b receive balA: %v", err)
	}
	_, balB, err := b.CastPublicBallot(accordID, 1, map[string]nex.BallotPosition{"opt-canary": nex.BallotApprove}, nex.Hash("b-rationale"), 101)
	if err != nil {
		t.Fatalf("b.CastPublicBallot: %v", err)
	}
	if _, _, err := a.IncomingWithAck(balB, b.self); err != nil {
		t.Fatalf("a receive balB: %v", err)
	}

	idxA, resEnv, err := a.ResolvePublicAccord(accordID, nex.Hash("unanimous approval"), 102)
	if err != nil {
		t.Fatalf("ResolvePublicAccord: %v", err)
	}
	if idxA.Phase != nex.AccordPhaseDecided || idxA.WinningOptionID != "opt-canary" {
		t.Fatalf("unexpected resolved accord index: %+v", idxA)
	}
	ackRes, isAck, err := b.IncomingWithAck(resEnv, a.self)
	if err != nil || isAck || len(ackRes) == 0 {
		t.Fatalf("b.IncomingWithAck(resolveAccord): isAck=%v err=%v", isAck, err)
	}
	if _, gotAck, err := a.IncomingWithAck(ackRes, b.self); err != nil || !gotAck {
		t.Fatalf("a.IncomingWithAck(resolveAccord ack): gotAck=%v err=%v", gotAck, err)
	}

	idxB, _, err := b.ViewAccord(accordID)
	if err != nil || idxB.Head != idxA.Head || idxB.WinningOptionID != "opt-canary" {
		t.Fatalf("b accord view mismatch: %+v vs %+v err=%v", idxB, idxA, err)
	}
	exported, err := b.ExportAccord(accordID)
	if err != nil {
		t.Fatalf("b.ExportAccord: %v", err)
	}
	if exported.Public == nil {
		t.Fatalf("expected exported public accord payload, got %+v", exported)
	}
	if _, err := nex.VerifyPublicAccordV3(*exported.Public, nex.TrustedSoDContextV3{}); err != nil {
		t.Fatalf("offline verification of exported public accord failed: %v", err)
	}

	// 2. Native V3 TaskHandoffV3 verified and exchanged over comlink-agreement-v3.
	id, openProt := openBothWithNonce(t, a, b, "nonce-handoff-v3")
	deliver(t, b, a.self, openProt)
	body := []byte("handoff artifact payload")
	sum := sha256.Sum256(body)
	ref := nex.ArtifactRef{Digest: hex.EncodeToString(sum[:]), Size: uint64(len(body)), MediaType: "text/plain"}

	repIn := agreementInput(id, "b-rep-h", "report", "peer")
	repIn.Summary = "ready for handoff"
	repIn.Artifacts = []nex.NamedArtifact{{Name: "result", Ref: ref}}
	deliver(t, a, b.self, mustApply(t, b, repIn))

	goalID := nex.Hash("goal-handoff-v3")
	taskSpec := nex.TaskSpec{
		GoalID:            goalID,
		Nonce:             "task-nonce-1",
		Purpose:           "deliver verified handoff artifact",
		Scope:             "handoff/v3",
		SpecificationHash: nex.Hash("spec"),
		AcceptanceHash:    nex.Hash("accept"),
		FailurePolicyHash: nex.Hash("fail"),
		Authority:         a.self,
		Outputs:           []string{"result"},
		FailureOutputs:    []string{"failure"},
	}
	taskID := taskSpec.ID()
	finIn := agreementInput(id, "a-fin-h", "finalize", "peer")
	finIn.Outcome = nex.TaskAccepted
	finIn.GoalID = goalID
	finIn.TaskID = taskID
	finIn.Artifacts = []nex.NamedArtifact{{Name: "result", Ref: ref}}
	deliver(t, b, a.self, mustApply(t, a, finIn))

	protBundle, err := a.ExportBundle(id)
	if err != nil {
		t.Fatalf("ExportBundle for handoff: %v", err)
	}
	specDigest, err := protBundle.Spec.Digest()
	if err != nil {
		t.Fatalf("Spec.Digest: %v", err)
	}
	claim, err := nex.SignTaskClaimV3(a.identity, nex.TaskClaimV3{
		GoalID:           goalID,
		TaskID:           taskID,
		AuthorityID:      a.self.ID(),
		WorkerID:         b.self.ID(),
		RequestID:        "claim-1",
		ProtocolID:       id,
		SpecDigest:       specDigest,
		Generation:       1,
		LeaseUntilHeight: 100,
	})
	if err != nil {
		t.Fatalf("SignTaskClaimV3: %v", err)
	}
	handoff, err := nex.BuildTaskHandoffV3(
		taskSpec,
		claim,
		protBundle.Spec,
		protBundle.Transcript,
		protBundle.Terminal,
		protBundle.SoDProof,
		nex.TrustedSoDContextV3{},
	)
	if err != nil {
		t.Fatalf("BuildTaskHandoffV3: %v", err)
	}
	pins := nex.TaskHandoffV3Pins{
		ExpectedGoalID:     goalID,
		ExpectedTaskID:     taskID,
		ExpectedAuthority:  a.self.ID(),
		ExpectedResultHash: nex.Hash(handoff.Result),
	}
	_, handoffEnv, err := a.PrepareHandoff(handoff, pins)
	if err != nil {
		t.Fatalf("PrepareHandoff: %v", err)
	}
	if _, _, err := b.IncomingWithAck(handoffEnv, a.self); err != nil {
		t.Fatalf("b.IncomingWithAck(handoff): %v", err)
	}
	gotHandoff, err := b.GetHandoff(taskID)
	if err != nil || gotHandoff.Task.ID() != taskID || gotHandoff.Spec.ProtocolID != id {
		t.Fatalf("b.GetHandoff mismatch: %+v err=%v", gotHandoff, err)
	}
}

func makePublicAccordSpecV3(accordID, nonce, purpose string, a, b nex.Public) nex.PublicAccordV3Spec {
	return nex.PublicAccordV3Spec{
		WireGeneration:     nex.WireGenerationV3,
		WireSchema:         nex.WireSchemaV3,
		WireKind:           nex.WireKindAccordPublicV3,
		AccordID:           accordID,
		Nonce:              nonce,
		Purpose:            purpose,
		Scope:              "release/v3",
		PolicyHash:         nex.Hash("policy-v3:" + accordID),
		Privacy:            nex.BallotPrivacyPublic,
		Participants:       []nex.Public{a, b},
		ResolveAuthorities: []string{a.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: a.ID(), Weight: 1},
			{Actor: b.ID(), Weight: 1},
		},
		GenesisOptions: []nex.AccordOption{
			{
				ID:       "opt-a",
				Title:    "Option A",
				Priority: 1,
				Binding:  nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("opt-a"), ParametersHash: nex.Hash("opt-a-p")},
			},
			{
				ID:       "opt-b",
				Title:    "Option B",
				Priority: 2,
				Binding:  nex.OptionBinding{Kind: nex.BindingDisposition, Disposition: "continue", ActionHash: nex.Hash("opt-b"), ParametersHash: nex.Hash("opt-b-p")},
			},
		},
		MaxOptions:            4,
		BallotMode:            nex.BallotApproval,
		MinParticipationCount: 2,
		MinApprovalCount:      2,
	}
}

func TestOpenAccordAdmissionGateNonceAndConflictProtection(t *testing.T) {
	a, b := openPair(t)

	spec1 := makePublicAccordSpecV3("pub-guard-1", "pub-nonce-1", "primary choice", a.self, b.self)
	if _, _, err := a.OpenAccord(spec1); err != nil {
		t.Fatalf("OpenAccord(spec1): %v", err)
	}
	if _, _, err := a.CastPublicBallot("pub-guard-1", 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("r1"), 100); err != nil {
		t.Fatalf("CastPublicBallot: %v", err)
	}

	// Exact retry of OpenAccord MUST NOT erase already-cast ballots!
	retried, _, err := a.OpenAccord(spec1)
	if err != nil {
		t.Fatalf("exact OpenAccord retry failed: %v", err)
	}
	if len(retried.Ballots) != 1 {
		t.Fatalf("exact OpenAccord retry overwrote cast ballots: got %d, want 1", len(retried.Ballots))
	}

	// Conflicting spec with the SAME AccordID MUST fail closed with ErrConflict.
	conflicting := makePublicAccordSpecV3("pub-guard-1", "pub-nonce-other", "conflicting purpose", a.self, b.self)
	if _, _, err := a.OpenAccord(conflicting); !errors.Is(err, adapter.ErrConflict) {
		t.Fatalf("conflicting OpenAccord err=%v, want adapter.ErrConflict", err)
	}

	// Reused nonce across a DISTINCT AccordID MUST fail closed with ErrConflict.
	reusedNonce := makePublicAccordSpecV3("pub-guard-2", "pub-nonce-1", "reused nonce", a.self, b.self)
	if _, _, err := a.OpenAccord(reusedNonce); !errors.Is(err, adapter.ErrConflict) {
		t.Fatalf("reused-nonce OpenAccord err=%v, want adapter.ErrConflict", err)
	}

	// Sealed admission gate MUST block brand-new OpenAccord while still permitting exact retry.
	if err := a.SealAdmission(5); err != nil {
		t.Fatal(err)
	}
	brandNew := makePublicAccordSpecV3("pub-guard-3", "pub-nonce-3", "blocked while sealed", a.self, b.self)
	if _, _, err := a.OpenAccord(brandNew); !errors.Is(err, adapter.ErrAdmissionStopped) {
		t.Fatalf("brand-new OpenAccord while sealed err=%v, want adapter.ErrAdmissionStopped", err)
	}
	if _, _, err := a.OpenAccord(spec1); err != nil {
		t.Fatalf("exact OpenAccord retry failed while sealed: %v", err)
	}
}

func TestReopenedResolvedPublicAccordRejectsPostResolutionActions(t *testing.T) {
	aDir := t.TempDir()
	bDir := t.TempDir()
	a := openAt(t, aDir, "a")
	b := openAt(t, bDir, "b")

	// 1. Resolved accord: reject post-resolution actions both in-process and after reopen.
	specRes := makePublicAccordSpecV3("pub-closed-res", "pub-closed-n1", "closed resolution test", a.self, b.self)
	_, openEnv, err := a.OpenAccord(specRes)
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, b, a.self, openEnv)

	_, balA, err := a.CastPublicBallot(specRes.AccordID, 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("ra"), 100)
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, b, a.self, balA)
	_, balB, err := b.CastPublicBallot(specRes.AccordID, 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("rb"), 101)
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, a, b.self, balB)

	idxRes, resEnv, err := a.ResolvePublicAccord(specRes.AccordID, nex.Hash("done"), 102)
	if err != nil || idxRes.Phase != nex.AccordPhaseDecided {
		t.Fatalf("ResolvePublicAccord idx=%+v err=%v", idxRes, err)
	}
	deliver(t, b, a.self, resEnv)

	// In-process post-resolution actions must fail closed immediately.
	if _, _, err := a.CastPublicBallot(specRes.AccordID, 2, map[string]nex.BallotPosition{"opt-b": nex.BallotApprove}, nex.Hash("late"), 103); !errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("in-process post-resolution CastPublicBallot err=%v, want ErrPublicAccordV3Phase", err)
	}
	if _, _, err := a.ResolvePublicAccord(specRes.AccordID, nex.Hash("re-resolve"), 104); !errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("in-process post-resolution ResolvePublicAccord err=%v, want ErrPublicAccordV3Phase", err)
	}

	// Reopen profile (clears in-memory publicLive cache): must still fail closed!
	aReopened := openAt(t, aDir, "a")
	if _, _, err := aReopened.CastPublicBallot(specRes.AccordID, 2, map[string]nex.BallotPosition{"opt-b": nex.BallotApprove}, nex.Hash("late-reopen"), 105); !errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("reopened post-resolution CastPublicBallot err=%v, want ErrPublicAccordV3Phase", err)
	}
	if _, _, err := aReopened.ResolvePublicAccord(specRes.AccordID, nex.Hash("re-resolve-reopen"), 106); !errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("reopened post-resolution ResolvePublicAccord err=%v, want ErrPublicAccordV3Phase", err)
	}
	if _, _, err := aReopened.ExpirePublicAccord(specRes.AccordID, nex.Hash("late-expire"), 107); !errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("reopened post-resolution ExpirePublicAccord err=%v, want ErrPublicAccordV3Phase", err)
	}
	gotIdx, _, err := aReopened.ViewAccord(specRes.AccordID)
	if err != nil || gotIdx.Head != idxRes.Head || gotIdx.Phase != nex.AccordPhaseDecided {
		t.Fatalf("reopened ViewAccord corrupted: %+v vs %+v err=%v", gotIdx, idxRes, err)
	}

	// 2. Expired accord: reopen must also reject post-expiry ballots.
	specExp := makePublicAccordSpecV3("pub-closed-exp", "pub-closed-n2", "closed expiry test", aReopened.self, b.self)
	specExp.VoteCloseAt = 50
	specExp.ResolveByAt = 60
	if _, _, err := aReopened.OpenAccord(specExp); err != nil {
		t.Fatal(err)
	}
	if idxExp, _, err := aReopened.ExpirePublicAccord(specExp.AccordID, nex.Hash("expired"), 70); err != nil || idxExp.Phase != nex.AccordPhaseExpired {
		t.Fatalf("ExpirePublicAccord idx=%+v err=%v", idxExp, err)
	}
	aReopened2 := openAt(t, aDir, "a")
	if _, _, err := aReopened2.CastPublicBallot(specExp.AccordID, 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("post-exp"), 71); !errors.Is(err, nex.ErrPublicAccordV3Phase) {
		t.Fatalf("reopened post-expiry CastPublicBallot err=%v, want ErrPublicAccordV3Phase", err)
	}
}

func TestHandoffAuthImmutabilityAndAccordHandoffAckValidation(t *testing.T) {
	a, b := openPair(t)
	c := openAt(t, t.TempDir(), "c") // Stranger / non-participant

	// Build two distinct finalized protocols/handoffs for the SAME taskSpec (conflicting handoffs).
	body1 := []byte("handoff artifact v1")
	sum1 := sha256.Sum256(body1)
	ref1 := nex.ArtifactRef{Digest: hex.EncodeToString(sum1[:]), Size: uint64(len(body1)), MediaType: "text/plain"}

	body2 := []byte("handoff artifact v2")
	sum2 := sha256.Sum256(body2)
	ref2 := nex.ArtifactRef{Digest: hex.EncodeToString(sum2[:]), Size: uint64(len(body2)), MediaType: "text/plain"}

	goalID := nex.Hash("goal-handoff-conflict")
	taskSpec := nex.TaskSpec{
		GoalID:            goalID,
		Nonce:             "task-conflict-nonce",
		Purpose:           "verify handoff immutability",
		Scope:             "handoff/v3",
		SpecificationHash: nex.Hash("spec-h"),
		AcceptanceHash:    nex.Hash("acc-h"),
		FailurePolicyHash: nex.Hash("fail-h"),
		Authority:         a.self,
		Outputs:           []string{"result"},
		FailureOutputs:    []string{"failure"},
	}
	taskID := taskSpec.ID()

	buildHandoff := func(nonce string, gen uint64, ref nex.ArtifactRef) (nex.TaskHandoffV3, nex.TaskHandoffV3Pins) {
		id, openProt := openBothWithNonce(t, a, b, nonce)
		deliver(t, b, a.self, openProt)
		repIn := agreementInput(id, "rep-"+nonce, "report", "peer")
		repIn.Summary = "deliverable " + nonce
		repIn.Artifacts = []nex.NamedArtifact{{Name: "result", Ref: ref}}
		deliver(t, a, b.self, mustApply(t, b, repIn))

		finIn := agreementInput(id, "fin-"+nonce, "finalize", "peer")
		finIn.Outcome = nex.TaskAccepted
		finIn.GoalID = goalID
		finIn.TaskID = taskID
		finIn.Generation = gen
		finIn.Artifacts = []nex.NamedArtifact{{Name: "result", Ref: ref}}
		deliver(t, b, a.self, mustApply(t, a, finIn))

		protBundle, err := a.ExportBundle(id)
		if err != nil {
			t.Fatal(err)
		}
		specDigest, err := protBundle.Spec.Digest()
		if err != nil {
			t.Fatal(err)
		}
		claim, err := nex.SignTaskClaimV3(a.identity, nex.TaskClaimV3{
			GoalID:             goalID,
			TaskID:             taskID,
			AuthorityID:        a.self.ID(),
			WorkerID:           b.self.ID(),
			RequestID:          "claim-" + nonce,
			ProtocolID:         id,
			SpecDigest:         specDigest,
			ExpectedGeneration: gen - 1,
			Generation:         gen,
			LeaseUntilHeight:   100,
		})
		if err != nil {
			t.Fatal(err)
		}
		ho, err := nex.BuildTaskHandoffV3(taskSpec, claim, protBundle.Spec, protBundle.Transcript, protBundle.Terminal, protBundle.SoDProof, nex.TrustedSoDContextV3{})
		if err != nil {
			t.Fatal(err)
		}
		return ho, nex.TaskHandoffV3Pins{
			ExpectedGoalID:     goalID,
			ExpectedTaskID:     taskID,
			ExpectedAuthority:  a.self.ID(),
			ExpectedResultHash: nex.Hash(ho.Result),
		}
	}

	h1, pins1 := buildHandoff("ho-n1", 1, ref1)
	h2, pins2 := buildHandoff("ho-n2", 2, ref2)

	_, env1, err := a.PrepareHandoff(h1, pins1)
	if err != nil {
		t.Fatalf("PrepareHandoff(h1): %v", err)
	}
	// Non-participant recipient c MUST reject h1 with ErrForeign!
	if err := c.Incoming(env1, a.self); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("non-participant c accepted handoff: %v", err)
	}
	// Non-participant sender c forwarding h1 to b MUST fail closed with ErrForeign!
	forgedSenderEnv, err := encode(Envelope{
		Kind:        kindHandoff,
		ProtocolID:  taskID,
		HandoffV3:   &h1,
		HandoffPins: &pins1,
		Sender:      c.self,
		CommandHash: pins1.ExpectedResultHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Incoming(forgedSenderEnv, c.self); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("non-participant sender c handoff accepted by b: %v", err)
	}

	// Valid delivery to b succeeds; exact duplicate redelivery is idempotent.
	validHandoffAck, _, err := b.IncomingWithAck(env1, a.self)
	if err != nil || len(validHandoffAck) == 0 {
		t.Fatalf("b.IncomingWithAck(env1) err=%v", err)
	}
	if err := b.Incoming(env1, a.self); err != nil {
		t.Fatalf("idempotent handoff redelivery failed: %v", err)
	}

	// Conflicting handoff h2 for the SAME taskID MUST fail closed with ErrConflict (both locally and on wire)!
	if _, _, err := a.PrepareHandoff(h2, pins2); !errors.Is(err, adapter.ErrConflict) {
		t.Fatalf("conflicting PrepareHandoff(h2) err=%v, want ErrConflict", err)
	}
	env2, err := encode(Envelope{
		Kind:        kindHandoff,
		ProtocolID:  taskID,
		HandoffV3:   &h2,
		HandoffPins: &pins2,
		Sender:      a.self,
		CommandHash: pins2.ExpectedResultHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Incoming(env2, a.self); !errors.Is(err, adapter.ErrConflict) {
		t.Fatalf("conflicting incoming handoff h2 err=%v, want ErrConflict", err)
	}
	gotH, err := b.GetHandoff(taskID)
	if err != nil || gotH.Result.Head != h1.Result.Head {
		t.Fatalf("stored handoff overwritten after conflict: %+v err=%v", gotH.Result, err)
	}

	// Forged / mismatched handoff acks MUST fail closed with ErrForeign.
	sendAck := func(from *Session, to *Session, ack AckPayload) error {
		sig := nex.Sign(from.identity, ackSignDomain, ack)
		raw, encErr := encode(Envelope{
			Kind:         kindAck,
			ProtocolID:   ack.ProtocolID,
			Ack:          &ack,
			AckSignature: sig,
			Sender:       from.self,
			CommandHash:  ack.CommandHash,
		})
		if encErr != nil {
			t.Fatal(encErr)
		}
		return to.Incoming(raw, from.self)
	}
	// Stranger ack on stored handoff -> ErrForeign
	if err := sendAck(c, a, AckPayload{ProtocolID: taskID, CommandHash: pins1.ExpectedResultHash, ReceiptHead: h1.Result.Head, Phase: string(h1.Result.Outcome)}); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("stranger handoff ack err=%v, want ErrForeign", err)
	}
	// Wrong CommandHash / ReceiptHead / Phase from participant b -> ErrForeign
	for name, badAck := range map[string]AckPayload{
		"bad-cmd":   {ProtocolID: taskID, CommandHash: nex.Hash("wrong"), ReceiptHead: h1.Result.Head, Phase: string(h1.Result.Outcome)},
		"bad-head":  {ProtocolID: taskID, CommandHash: pins1.ExpectedResultHash, ReceiptHead: nex.Hash("bogus"), Phase: string(h1.Result.Outcome)},
		"bad-phase": {ProtocolID: taskID, CommandHash: pins1.ExpectedResultHash, ReceiptHead: h1.Result.Head, Phase: "rejected"},
	} {
		if err := sendAck(b, a, badAck); !errors.Is(err, adapter.ErrForeign) {
			t.Fatalf("forged handoff ack %s err=%v, want ErrForeign", name, err)
		}
	}
	// Real ack produced by b.IncomingWithAck succeeds!
	if _, gotAck, err := a.IncomingWithAck(validHandoffAck, b.self); err != nil || !gotAck {
		t.Fatalf("valid handoff ack rejected: gotAck=%v err=%v", gotAck, err)
	}

	// Accord export ack validation: bogus head or incompatible phase MUST fail closed!
	accordSpec := makePublicAccordSpecV3("pub-ack-guard", "pub-ack-n1", "accord ack guard", a.self, b.self)
	_, accOpen, err := a.OpenAccord(accordSpec)
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, b, a.self, accOpen)
	_, balA, err := a.CastPublicBallot(accordSpec.AccordID, 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("r-a"), 100)
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, b, a.self, balA)
	_, balB, err := b.CastPublicBallot(accordSpec.AccordID, 1, map[string]nex.BallotPosition{"opt-a": nex.BallotApprove}, nex.Hash("r-b"), 101)
	if err != nil {
		t.Fatal(err)
	}
	deliver(t, a, b.self, balB)
	idxA, exportEnv, err := a.ResolvePublicAccord(accordSpec.AccordID, nex.Hash("approved"), 102)
	if err != nil {
		t.Fatal(err)
	}

	// Bogus ReceiptHead + wrong Phase "open" on finalized Accord export -> ErrForeign!
	if err := sendAck(b, a, AckPayload{ProtocolID: accordSpec.AccordID, CommandHash: idxA.Head, ReceiptHead: "bogus", Phase: string(nex.AccordPhaseOpen)}); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("bogus-head accord export ack err=%v, want ErrForeign", err)
	}
	// Real ReceiptHead + wrong Phase "open" on finalized Accord export -> ErrForeign!
	if err := sendAck(b, a, AckPayload{ProtocolID: accordSpec.AccordID, CommandHash: idxA.Head, ReceiptHead: idxA.Head, Phase: string(nex.AccordPhaseOpen)}); !errors.Is(err, adapter.ErrForeign) {
		t.Fatalf("wrong-phase accord export ack err=%v, want ErrForeign", err)
	}
	_, convBefore, err := a.ViewAccord(accordSpec.AccordID)
	if err != nil || convBefore[b.self.ID()].Converged {
		t.Fatalf("forged accord ack falsely converged peer: %+v err=%v", convBefore[b.self.ID()], err)
	}

	// Real export delivery + ack converges cleanly with ConfirmedPhase == "decided".
	accAck, _, err := b.IncomingWithAck(exportEnv, a.self)
	if err != nil || len(accAck) == 0 {
		t.Fatalf("b.IncomingWithAck(exportEnv) err=%v", err)
	}
	if _, gotAck, err := a.IncomingWithAck(accAck, b.self); err != nil || !gotAck {
		t.Fatalf("a.IncomingWithAck(accAck) gotAck=%v err=%v", gotAck, err)
	}
	_, convAfter, err := a.ViewAccord(accordSpec.AccordID)
	if err != nil || !convAfter[b.self.ID()].Converged || convAfter[b.self.ID()].ConfirmedPhase != string(nex.AccordPhaseDecided) {
		t.Fatalf("expected converged decided accord: %+v err=%v", convAfter[b.self.ID()], err)
	}

	// Corrupted accord_sync record with mismatched AccordID MUST fail closed in loadAccordSyncLocked.
	if err := a.handoffs.Write("accord_sync_mismatched-id", []byte(`{"accord_id":"other-id","participants":[],"steps":[],"acked":{}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := a.loadAccordSyncLocked("mismatched-id"); err == nil {
		t.Fatal("loadAccordSyncLocked succeeded on mismatched AccordID")
	}
}

func openPair(t *testing.T) (*Session, *Session) {
	t.Helper()
	return openAt(t, t.TempDir(), "a"), openAt(t, t.TempDir(), "b")
}

func openAt(t *testing.T, dir, tenant string) *Session {
	t.Helper()
	key := dir + ":" + tenant
	var identity nex.Identity
	if saved, ok := identities[key]; ok {
		identity = saved
	} else {
		var err error
		identity, err = nex.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if identities == nil {
			identities = map[string]nex.Identity{}
		}
		identities[key] = identity
	}
	sess, err := Open(filepath.Join(dir, "handset.json"), identity, tenant)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

var identities map[string]nex.Identity

func openBoth(t *testing.T, a, b *Session) (string, []byte) {
	t.Helper()
	return openBothWithNonce(t, a, b, "nonce-1")
}

func openBothWithNonce(t *testing.T, a, b *Session, nonce string) (string, []byte) {
	t.Helper()
	resp, raw, err := a.OpenAgreement(b.self, "return a usable failure", nonce)
	if err != nil || resp.Phase != "open" || resp.Kind != adapter.ResultAgreement {
		t.Fatalf("open %+v err %v", resp, err)
	}
	again, retry, err := a.OpenAgreement(b.self, "return a usable failure", nonce)
	if err != nil || again.AgreementID != resp.AgreementID || !bytes.Equal(raw, retry) {
		t.Fatalf("open retry changed the spec: %v %s", err, again.AgreementID)
	}
	return resp.AgreementID, raw
}

func agreementInput(id, request, action, dest string) ApplyInput {
	return ApplyInput{ProtocolID: id, Request: request, Action: action, Destination: dest}
}

func mustApply(t *testing.T, s *Session, in ApplyInput) []byte {
	t.Helper()
	resp, raw, _, err := s.Apply(in)
	if err != nil || resp.Kind != adapter.ResultAgreement || len(raw) == 0 {
		t.Fatalf("apply %s: %+v err %v", in.Action, resp, err)
	}
	return raw
}

func deliver(t *testing.T, to *Session, from nex.Public, raw []byte) {
	t.Helper()
	if err := to.Incoming(raw, from); err != nil {
		t.Fatal(err)
	}
}
