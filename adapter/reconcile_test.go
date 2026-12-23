package adapter

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

func TestLostResponseExactRetryStore(t *testing.T) {
	w := newStoreWorld(t)
	o := testOutbox(t)
	item := w.enqueueLock(t, o, "lock-1")
	w.inner.DropNext = true
	_, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if !errors.Is(err, ErrLostResponse) {
		t.Fatalf("lost: %v", err)
	}
	got, err := o.Get(tenant, item.OperationID)
	if err != nil || got.Status != StatusUnknown {
		t.Fatalf("status %+v %v", got, err)
	}
	first, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil || first.Result == nil {
		t.Fatal(first, err)
	}
	recordOK(t, o, w, item.OperationID, first)
	again, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil || again.Result == nil || again.Result.Head != first.Result.Head {
		t.Fatal(again, err)
	}
	view, err := w.inner.View(tenant, w.contract.ID())
	if err != nil || view.Status != nex.StatusLocked {
		t.Fatal(view, err)
	}
}

func TestLostResponseExactRetryProtocol(t *testing.T) {
	w := newProtocolWorld(t)
	o := testOutbox(t)
	tr, _ := w.buildTranscript(t, true)
	w.enqueueTranscript(t, o, "proto-transcript-1", tr)
	w.inner.DropNext = true
	_, err := o.Reconcile(tenant, "proto-transcript-1", w.inner)
	if !errors.Is(err, ErrLostResponse) {
		t.Fatal(err)
	}
	resp, err := o.Reconcile(tenant, "proto-transcript-1", w.inner)
	if err != nil || resp.ReceiptHead == "" {
		t.Fatal(resp, err)
	}
	retry, err := o.Reconcile(tenant, "proto-transcript-1", w.inner)
	if err != nil || retry.ReceiptHead != resp.ReceiptHead {
		t.Fatal(retry, err)
	}
	v, err := w.store.View(w.id)
	if err != nil || v.TranscriptDigest != resp.ReceiptHead || v.ExecutedStages != 1 {
		t.Fatal(v, err)
	}
}

func TestProtocolV3AuthorityRejectsV2AndFinalizesWork(t *testing.T) {
	w := newProtocolWorld(t)
	o := testOutbox(t)

	// Legacy V2 wire_generation / command / height payloads must fail closed.
	legacyPayloads := [][]byte{
		[]byte(`{"version":1,"kind":"protocol","command":{"protocol_id":"p1","request_id":"r1"},"signature":"AQ==","height":1}`),
		[]byte(`{"version":1,"kind":"protocol","protocol":{"wire_generation":2,"wire_schema":"nexum.wire/v3","wire_kind":"protocol_transcript_v3","protocol_id":"` + w.id + `","request_id":"r-v2","action":"transcript","transcript":{"protocol_id":"` + w.id + `","stages":[]}},"signature":"AQ=="}`),
	}
	for i, raw := range legacyPayloads {
		if _, err := DecodePayload(raw); !errors.Is(err, ErrItem) {
			t.Fatalf("case %d: DecodePayload accepted V2 payload: %v", i, err)
		}
		badItem := OutboundItem{
			Version: Version, Tenant: tenant, AgreementID: w.id, OperationID: "r-v2",
			Kind: KindProtocol, SignedObject: raw, Destination: "authority-1",
		}
		if err := o.Enqueue(badItem); !errors.Is(err, ErrItem) {
			t.Fatalf("case %d: Outbox.Enqueue accepted V2 payload: %v", i, err)
		}
		if resp, err := w.inner.Apply(badItem); !errors.Is(err, ErrItem) || resp.Kind != ResultRefused || !resp.Definitive {
			t.Fatalf("case %d: ProtocolAuthority.Apply accepted V2 payload: %+v %v", i, resp, err)
		}
	}

	// Execute valid native V3 transcript + finalize flow and verify WorkSucceeded.
	tr, repDigest := w.buildTranscript(t, true)
	w.applyCmd(t, o, ProtocolCommandV3{
		ProtocolID: w.id,
		RequestID:  "v3-tr-1",
		Action:     ProtocolActionTranscriptV3,
		Transcript: &tr,
	})
	term := w.buildTerminal(t, tr, repDigest, true, 12)
	auth := w.ownerPub
	finResp := w.applyCmd(t, o, ProtocolCommandV3{
		ProtocolID: w.id,
		RequestID:  "v3-fin-1",
		Action:     ProtocolActionFinalizeV3,
		Authority:  &auth,
		Terminal:   &term,
	})
	v := mustView(t, w)
	if v.TerminalHead != finResp.ReceiptHead || !WorkSucceeded(v) {
		t.Fatalf("expected WorkSucceeded(v), got view=%+v resp=%+v", v, finResp)
	}
}

func TestProtocolV3AuthorityGen2SecurityAndOutOfOrderRecovery(t *testing.T) {
	t.Run("RejectsGarbageAndOutsiderSignatures", func(t *testing.T) {
		w := newProtocolWorld(t)
		outsider, err := nex.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}

		makeRawItem := func(cmd ProtocolCommandV3, sig []byte) OutboundItem {
			raw, err := EncodeProtocol(cmd, sig)
			if err != nil {
				t.Fatalf("EncodeProtocol %s: %v", cmd.RequestID, err)
			}
			return OutboundItem{
				Version:      Version,
				Tenant:       tenant,
				AgreementID:  cmd.ProtocolID,
				OperationID:  cmd.RequestID,
				Kind:         KindProtocol,
				SignedObject: raw,
				Destination:  "authority-1",
				CreatedAt:    time.Now().UTC(),
			}
		}
		signOutsider := func(cmd ProtocolCommandV3) []byte {
			sig, err := SignProtocolCommandV3(outsider, cmd)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
		assertRejected := func(name string, item OutboundItem) {
			t.Helper()
			resp, err := w.inner.Apply(item)
			if !errors.Is(err, nex.ErrProtocolV3Signature) || resp.Kind != ResultRefused || !resp.Definitive {
				t.Fatalf("%s: expected definitive ErrProtocolV3Signature, got resp=%+v err=%v", name, resp, err)
			}
		}

		// CreateV3 on a fresh protocol ID: neither garbage nor non-participant sig commits spec.
		newSpec := w.spec
		newSpec.ProtocolID = "forged-create-v3"
		createGarbage := ProtocolCommandV3{
			ProtocolID: newSpec.ProtocolID,
			RequestID:  "bad-create-garbage",
			Action:     ProtocolActionCreateV3,
			Spec:       &newSpec,
		}
		createOutsider := createGarbage
		createOutsider.RequestID = "bad-create-outsider"
		assertRejected("CreateGarbageSig", makeRawItem(createGarbage, []byte{0x01, 0x02, 0x03}))
		assertRejected("CreateOutsiderSig", makeRawItem(createOutsider, signOutsider(createOutsider)))
		if _, err := w.store.View(newSpec.ProtocolID); !errors.Is(err, nex.ErrNotFound) {
			t.Fatalf("expected uncreated protocol %q after forged CreateV3, got err=%v", newSpec.ProtocolID, err)
		}

		// TranscriptV3 & FinalizeV3 on existing protocol ID: both rejected definitively without state change.
		tr, repDigest := w.buildTranscript(t, true)
		trGarbage := ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "bad-tr-garbage",
			Action:     ProtocolActionTranscriptV3,
			Transcript: &tr,
		}
		trOutsider := trGarbage
		trOutsider.RequestID = "bad-tr-outsider"
		assertRejected("TranscriptGarbageSig", makeRawItem(trGarbage, []byte{0x01}))
		assertRejected("TranscriptOutsiderSig", makeRawItem(trOutsider, signOutsider(trOutsider)))
		if _, rawTr, _, _, expErr := w.store.ExportSignedBytes(w.id); expErr != nil || len(rawTr) != 0 {
			t.Fatalf("expected empty stored transcript after forged TranscriptV3, got len=%d err=%v", len(rawTr), expErr)
		}

		term := w.buildTerminal(t, tr, repDigest, true, 12)
		auth := w.ownerPub
		finGarbage := ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "bad-fin-garbage",
			Action:     ProtocolActionFinalizeV3,
			Authority:  &auth,
			Terminal:   &term,
		}
		finOutsider := finGarbage
		finOutsider.RequestID = "bad-fin-outsider"
		assertRejected("FinalizeGarbageSig", makeRawItem(finGarbage, []byte{0x01}))
		assertRejected("FinalizeOutsiderSig", makeRawItem(finOutsider, signOutsider(finOutsider)))
		if v := mustView(t, w); WorkSucceeded(v) || v.TerminalHead != "" {
			t.Fatalf("expected unfinalized protocol after forged FinalizeV3, got %+v", v)
		}
	})

	t.Run("OutOfOrderFinalizeRecoversAfterTranscript", func(t *testing.T) {
		w := newProtocolWorld(t)
		o, err := OpenOutbox(filepath.Join(t.TempDir(), "outbox"), w.key)
		if err != nil {
			t.Fatal(err)
		}
		tr, repDigest := w.buildTranscript(t, true)
		term := w.buildTerminal(t, tr, repDigest, true, 12)

		// Queue finalize first and attempt reconcile before transcript commits.
		finItem := w.enqueueFinalize(t, o, "ooo-fin-1", term)
		resp, err := o.Reconcile(tenant, finItem.OperationID, w.inner)
		if err == nil || resp.Kind != ResultRefused || resp.Definitive {
			t.Fatalf("expected non-definitive refusal for out-of-order finalize, got resp=%+v err=%v", resp, err)
		}
		rec, gerr := o.Get(tenant, finItem.OperationID)
		if gerr != nil || rec.Status != StatusUnknown {
			t.Fatalf("expected outbox StatusUnknown (retryable), got rec=%+v err=%v", rec, gerr)
		}

		// Commit transcript, then retry the same outbox finalize item.
		w.applyCmd(t, o, ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "ooo-tr-1",
			Action:     ProtocolActionTranscriptV3,
			Transcript: &tr,
		})
		finResp, err := o.Reconcile(tenant, finItem.OperationID, w.inner)
		if err != nil || finResp.Kind != ResultAgreement {
			t.Fatalf("expected finalize recovery after transcript commit, got resp=%+v err=%v", finResp, err)
		}
		if err := o.RecordVerified(tenant, finItem.OperationID, finResp, w.authPub, SignResponse(w.authority, finResp)); err != nil {
			t.Fatalf("RecordVerified after finalize recovery: %v", err)
		}
		rec, gerr = o.Get(tenant, finItem.OperationID)
		if gerr != nil || rec.Status != StatusResolved {
			t.Fatalf("expected StatusResolved after finalize recovery, got rec=%+v err=%v", rec, gerr)
		}
		if v := mustView(t, w); !WorkSucceeded(v) || v.TerminalHead != finResp.ReceiptHead {
			t.Fatalf("expected WorkSucceeded(v), got view=%+v resp=%+v", v, finResp)
		}
	})

	t.Run("CreateDropNextAndPostFinalizeExactRetryReceiptMatches", func(t *testing.T) {
		base := newProtocolWorld(t)
		emptyStore, err := nex.OpenProtocolV3Store(filepath.Join(t.TempDir(), "empty-protos"), base.key)
		if err != nil {
			t.Fatal(err)
		}
		w := base
		w.store = emptyStore
		w.inner = &ProtocolAuthority{Tenant: tenant, Store: emptyStore}

		o, err := OpenOutbox(filepath.Join(t.TempDir(), "outbox"), w.key)
		if err != nil {
			t.Fatal(err)
		}

		// Reference first-apply response on a parallel clean store for exact sameTerminal parity.
		refStore, err := nex.OpenProtocolV3Store(filepath.Join(t.TempDir(), "ref-protos"), w.key)
		if err != nil {
			t.Fatal(err)
		}
		refAuth := &ProtocolAuthority{Tenant: tenant, Store: refStore}
		createCmd := ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "create-1",
			Action:     ProtocolActionCreateV3,
			Spec:       &w.spec,
		}
		createItem := w.enqueueCmd(t, o, createCmd)
		refResp, err := refAuth.Apply(createItem)
		if err != nil {
			t.Fatalf("reference CreateV3 Apply: %v", err)
		}

		// Drop response on first CreateV3 reconcile (create commits inside emptyStore).
		w.inner.DropNext = true
		if _, err := o.Reconcile(tenant, createItem.OperationID, w.inner); !errors.Is(err, ErrLostResponse) {
			t.Fatalf("expected ErrLostResponse on DropNext CreateV3, got %v", err)
		}

		// Advance the protocol all the way to terminal before retrying CreateV3.
		tr, repDigest := w.buildTranscript(t, true)
		w.applyCmd(t, o, ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "create-tr-1",
			Action:     ProtocolActionTranscriptV3,
			Transcript: &tr,
		})
		term := w.buildTerminal(t, tr, repDigest, true, 12)
		auth := w.ownerPub
		w.applyCmd(t, o, ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "create-fin-1",
			Action:     ProtocolActionFinalizeV3,
			Authority:  &auth,
			Terminal:   &term,
		})

		// Exact retry of CreateV3 must return identical open receipt and pass RecordVerified.
		retryResp, err := o.Reconcile(tenant, createItem.OperationID, w.inner)
		if err != nil {
			t.Fatalf("exact CreateV3 retry after Finalize failed: %v", err)
		}
		if err := o.RecordVerified(tenant, createItem.OperationID, retryResp, w.authPub, SignResponse(w.authority, retryResp)); err != nil {
			t.Fatalf("RecordVerified on CreateV3 retry: %v", err)
		}
		if retryResp.ReceiptHead != refResp.ReceiptHead || retryResp.Phase != "open" || retryResp.WorkOutcome != "" {
			t.Fatalf("create retry receipt mismatch: retry=%+v ref=%+v", retryResp, refResp)
		}
		if retryResp.Phase != refResp.Phase || retryResp.WorkOutcome != refResp.WorkOutcome {
			t.Fatalf("first-apply vs retry receipt diverged: first=%+v retry=%+v", refResp, retryResp)
		}
		// Verify RecordVerified sameTerminal accepts retryResp after refResp was already recorded.
		o2, err := OpenOutbox(filepath.Join(t.TempDir(), "outbox2"), w.key)
		if err != nil {
			t.Fatal(err)
		}
		if err := o2.Enqueue(createItem); err != nil {
			t.Fatal(err)
		}
		if err := o2.RecordVerified(tenant, createItem.OperationID, refResp, w.authPub, SignResponse(w.authority, refResp)); err != nil {
			t.Fatalf("o2 initial RecordVerified: %v", err)
		}
		if err := o2.RecordVerified(tenant, createItem.OperationID, retryResp, w.authPub, SignResponse(w.authority, retryResp)); err != nil {
			t.Fatalf("o2 post-finalize RecordVerified hit conflict: %v", err)
		}
	})

	t.Run("SubmittersAnchorCreateAndTranscriptDropNextPostFinalizeParity", func(t *testing.T) {
		base := newProtocolWorld(t)
		deployer, err := nex.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		deployerPub := mustPublic(t, deployer)

		emptyStore, err := nex.OpenProtocolV3Store(filepath.Join(t.TempDir(), "sub-protos"), base.key)
		if err != nil {
			t.Fatal(err)
		}
		w := base
		w.store = emptyStore
		w.inner = &ProtocolAuthority{
			Tenant:     tenant,
			Store:      emptyStore,
			Submitters: []nex.Public{deployerPub},
		}

		o, err := OpenOutbox(filepath.Join(t.TempDir(), "outbox"), w.key)
		if err != nil {
			t.Fatal(err)
		}

		// Unanchored CreateV3 signed by owner (not in Submitters) must fail closed.
		createCmd := ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "sub-create-unanchored",
			Action:     ProtocolActionCreateV3,
			Spec:       &w.spec,
		}
		unanchoredItem := w.enqueueCmd(t, o, createCmd)
		if resp, err := w.inner.Apply(unanchoredItem); !errors.Is(err, nex.ErrProtocolV3Signature) || resp.Kind != ResultRefused || !resp.Definitive {
			t.Fatalf("expected definitive ErrProtocolV3Signature for unanchored CreateV3, got resp=%+v err=%v", resp, err)
		}
		if _, err := w.store.View(w.id); !errors.Is(err, nex.ErrNotFound) {
			t.Fatalf("expected ErrNotFound before anchored deployer CreateV3, got %v", err)
		}

		// Anchored deployer CreateV3 succeeds.
		anchoredCmd := ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "sub-create-anchored",
			Action:     ProtocolActionCreateV3,
			Spec:       &w.spec,
		}
		sig, err := SignProtocolCommandV3(deployer, anchoredCmd)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := EncodeProtocol(anchoredCmd, sig)
		if err != nil {
			t.Fatal(err)
		}
		anchoredItem := OutboundItem{
			Version:      Version,
			Tenant:       tenant,
			AgreementID:  w.id,
			OperationID:  anchoredCmd.RequestID,
			Kind:         KindProtocol,
			SignedObject: raw,
			Destination:  "authority-1",
			CreatedAt:    time.Now().UTC(),
		}
		if err := o.Enqueue(anchoredItem); err != nil {
			t.Fatal(err)
		}
		createResp, err := o.Reconcile(tenant, anchoredItem.OperationID, w.inner)
		if err != nil || createResp.Kind != ResultAgreement || createResp.Phase != "open" {
			t.Fatalf("anchored deployer CreateV3 failed: resp=%+v err=%v", createResp, err)
		}

		// TranscriptV3 DropNext + FinalizeV3 + exact TranscriptV3 retry returns identical active/"" receipt.
		tr, repDigest := w.buildTranscript(t, true)
		trItem := w.enqueueTranscript(t, o, "sub-tr-1", tr)
		w.inner.DropNext = true
		if _, err := o.Reconcile(tenant, trItem.OperationID, w.inner); !errors.Is(err, ErrLostResponse) {
			t.Fatalf("expected ErrLostResponse on TranscriptV3 DropNext, got %v", err)
		}
		term := w.buildTerminal(t, tr, repDigest, true, 12)
		auth := w.ownerPub
		w.applyCmd(t, o, ProtocolCommandV3{
			ProtocolID: w.id,
			RequestID:  "sub-fin-1",
			Action:     ProtocolActionFinalizeV3,
			Authority:  &auth,
			Terminal:   &term,
		})
		retryTrResp, err := o.Reconcile(tenant, trItem.OperationID, w.inner)
		if err != nil || retryTrResp.Kind != ResultAgreement || retryTrResp.Phase != "active" || retryTrResp.WorkOutcome != "" {
			t.Fatalf("exact TranscriptV3 retry after FinalizeV3 failed: resp=%+v err=%v", retryTrResp, err)
		}
		if err := o.RecordVerified(tenant, trItem.OperationID, retryTrResp, w.authPub, SignResponse(w.authority, retryTrResp)); err != nil {
			t.Fatalf("RecordVerified TranscriptV3 retry: %v", err)
		}
	})
}

func TestCrashBeforeSubmitAndAfterResult(t *testing.T) {
	w := newStoreWorld(t)
	key := testKey(t)
	dir := filepath.Join(t.TempDir(), "outbox")
	o, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	item := w.enqueueLock(t, o, "lock-crash")
	reopened, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := reopened.Get(tenant, item.OperationID)
	if err != nil || pending.Status != StatusPending || !bytes.Equal(pending.Item.SignedObject, item.SignedObject) {
		t.Fatal(pending, err)
	}
	resp, err := reopened.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil {
		t.Fatal(err)
	}
	// Crash after result, before RecordVerified.
	again, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := again.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil || retry.Result == nil || retry.Result.Head != resp.Result.Head {
		t.Fatal(retry, err)
	}
	recordOK(t, again, w, item.OperationID, retry)
	resolved, err := again.Get(tenant, item.OperationID)
	if err != nil || resolved.Status != StatusResolved || resolved.Original == nil {
		t.Fatal(resolved, err)
	}
	view, err := w.inner.View(tenant, w.contract.ID())
	if err != nil || view.Head != resolved.Original.ReceiptHead {
		t.Fatal("original result must remain distinct from later views only after more ops", view, resolved.Original)
	}
}

func TestOperationConflictPreserved(t *testing.T) {
	w := newStoreWorld(t)
	o := testOutbox(t)
	item := w.enqueueLock(t, o, "lock-conflict")
	resp, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil {
		t.Fatal(err)
	}
	recordOK(t, o, w, item.OperationID, resp)
	payload, err := DecodePayload(item.SignedObject)
	if err != nil {
		t.Fatal(err)
	}
	changed := *payload.Operation
	changed.Command.Evidence = "different"
	raw, err := EncodeOperation(changed, nex.Sign(w.buyer, "operation", changed), w.now)
	if err != nil {
		t.Fatal(err)
	}
	foreign := item
	foreign.SignedObject = raw
	got, err := w.inner.Apply(foreign)
	if !errors.Is(err, nex.ErrOperationConflict) || got.Kind != ResultConflict {
		t.Fatalf("conflict: %+v %v", got, err)
	}
}

func TestRefuseForeignTenantCommandAgreement(t *testing.T) {
	w := newStoreWorld(t)
	o := testOutbox(t)
	item := w.enqueueLock(t, o, "lock-foreign")
	resp, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil {
		t.Fatal(err)
	}
	other := resp
	other.Tenant = "other-tenant"
	if err = o.RecordVerified(tenant, item.OperationID, other, w.authPub, SignResponse(w.authority, other)); !errors.Is(err, ErrTenant) {
		t.Fatal(err)
	}
	other = resp
	other.AgreementID = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if err = o.RecordVerified(tenant, item.OperationID, other, w.authPub, SignResponse(w.authority, other)); !errors.Is(err, ErrForeign) {
		t.Fatal(err)
	}
	other = resp
	other.CommandHash = nex.Hash("not-this-command")
	if err = o.RecordVerified(tenant, item.OperationID, other, w.authPub, SignResponse(w.authority, other)); !errors.Is(err, ErrForeign) {
		t.Fatal(err)
	}
	w.inner.Tenant = tenant
	cross := item
	cross.Tenant = "other-tenant"
	if _, err = w.inner.Apply(cross); !errors.Is(err, ErrTenant) {
		t.Fatal(err)
	}
}

func TestFailureReturnIsNotWorkSuccess(t *testing.T) {
	w := newProtocolWorld(t)
	o := testOutbox(t)
	tr, repDigest := w.buildTranscript(t, false)
	w.applyCmd(t, o, ProtocolCommandV3{
		ProtocolID: w.id,
		RequestID:  "fail-tr-1",
		Action:     ProtocolActionTranscriptV3,
		Transcript: &tr,
	})
	term := w.buildTerminal(t, tr, repDigest, false, 8)
	auth := w.ownerPub
	w.applyCmd(t, o, ProtocolCommandV3{
		ProtocolID: w.id,
		RequestID:  "fail-fin-1",
		Action:     ProtocolActionFinalizeV3,
		Authority:  &auth,
		Terminal:   &term,
	})
	v := mustView(t, w)
	if v.ProtocolPhase != "complete" || !v.HasWitnessDissent || v.Outcome != nex.TaskRejected {
		t.Fatalf("%+v", v)
	}
	if WorkSucceeded(v) {
		t.Fatal("complete failure return reported as success")
	}
}

func TestLostEffectDoesNotReexecute(t *testing.T) {
	key := testKey(t)
	effects, err := OpenEffects(filepath.Join(t.TempDir(), "effects"), key)
	if err != nil {
		t.Fatal(err)
	}
	intent := EffectIntent{Tenant: tenant, EffectID: "effect-1", AgreementID: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", Evidence: "tool"}
	if err = effects.Intend(intent); err != nil {
		t.Fatal(err)
	}
	dest := NewMemoryDestination()
	dest.Fence = Fence{Version: Version, Generation: 1, Owner: "a", Token: bytes.Repeat([]byte{1}, 32)}
	dest.LoseNext = true
	if err = effects.Apply(tenant, intent.EffectID, dest, dest.Fence); !errors.Is(err, ErrEffectUnknown) {
		t.Fatal(err)
	}
	if dest.Executions(intent.EffectID) != 1 {
		t.Fatal(dest.Executions(intent.EffectID))
	}
	if err = effects.Apply(tenant, intent.EffectID, dest, dest.Fence); !errors.Is(err, ErrEffectReexecute) {
		t.Fatal(err)
	}
	if dest.Executions(intent.EffectID) != 1 {
		t.Fatal("reexecuted", dest.Executions(intent.EffectID))
	}
	rec, err := effects.Get(tenant, intent.EffectID)
	if err != nil || rec.Phase != EffectPhaseUnknown || rec.Confirmed {
		t.Fatal(rec, err)
	}
}

func TestOriginalResultDistinctFromLaterView(t *testing.T) {
	w := newStoreWorld(t)
	o := testOutbox(t)
	item := w.enqueueLock(t, o, "lock-then-later")
	lock, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil {
		t.Fatal(err)
	}
	recordOK(t, o, w, item.OperationID, lock)
	for _, step := range []struct{ action, id string }{{"agree", "agree-1"}, {"settle", "settle-1"}} {
		signer := w.seller
		if step.action == "settle" {
			signer = w.buyer
		}
		op, err := w.store.Prepare(w.contract.ID(), step.id, step.action, "checked artifact")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := EncodeOperation(op, nex.Sign(signer, "operation", op), w.now)
		if err != nil {
			t.Fatal(err)
		}
		next := OutboundItem{Version: Version, Tenant: tenant, AgreementID: w.contract.ID(), OperationID: step.id, Kind: KindAgreement, SignedObject: raw, Destination: "authority-1", CreatedAt: w.now}
		if err = o.Enqueue(next); err != nil {
			t.Fatal(err)
		}
		resp, err := o.Reconcile(tenant, step.id, w.inner)
		if err != nil {
			t.Fatal(step.action, err)
		}
		recordOK(t, o, w, step.id, resp)
	}
	held, err := o.Get(tenant, item.OperationID)
	if err != nil || held.Original == nil || held.Original.Result == nil {
		t.Fatal(held, err)
	}
	view, err := w.inner.View(tenant, w.contract.ID())
	if err != nil || view.Status != nex.StatusAccepted {
		t.Fatal(view, err)
	}
	if held.Original.Result.Head == view.Head || held.Original.Result.Status != nex.StatusLocked {
		t.Fatal("original lock result overwritten by current state", held.Original.Result, view)
	}
	retry, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil || retry.Result == nil || retry.Result.Head != held.Original.Result.Head {
		t.Fatal(retry, err)
	}
}

func TestBackoffDueAndStopAdmission(t *testing.T) {
	w := newStoreWorld(t)
	o := testOutbox(t)
	now := w.now
	o.SetNow(func() time.Time { return now })
	item := w.enqueueLock(t, o, "lock-backoff")
	w.inner.DropNext = true
	if _, err := o.Reconcile(tenant, item.OperationID, w.inner); !errors.Is(err, ErrLostResponse) {
		t.Fatal(err)
	}
	due, err := o.Due(tenant)
	if err != nil || len(due) != 0 {
		t.Fatal("backoff not applied", due, err)
	}
	if _, err = o.ReconcileDue(tenant, item.OperationID, w.inner); !errors.Is(err, ErrNotDue) {
		t.Fatal(err)
	}
	now = now.Add(3 * time.Second)
	due, err = o.Due(tenant)
	if err != nil || len(due) != 1 {
		t.Fatal(due, err)
	}
	if _, err = o.ReconcileDue(tenant, item.OperationID, w.inner); err != nil {
		t.Fatal(err)
	}
	o.StopAdmission()
	op, err := w.store.Prepare(w.contract.ID(), "lock-late", "lock", "checked artifact")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), w.now)
	if err != nil {
		t.Fatal(err)
	}
	late := OutboundItem{Version: Version, Tenant: tenant, AgreementID: w.contract.ID(), OperationID: "lock-late", Kind: KindAgreement, SignedObject: raw, Destination: "authority-1", CreatedAt: w.now}
	if err = o.Enqueue(late); !errors.Is(err, ErrAdmissionStopped) {
		t.Fatal(err)
	}
	if unresolved, err := o.Unresolved(tenant); err != nil || len(unresolved) != 1 {
		t.Fatal("stopped admission evicted work")
	}
}

func TestOutboxDurableAdmissionGateAcrossReopenAndCopy(t *testing.T) {
	w := newStoreWorld(t)
	key := testKey(t)
	dir := filepath.Join(t.TempDir(), "outbox")
	o, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if sealed, gen, err := o.AdmissionSealed(); err != nil || sealed || gen != 0 {
		t.Fatalf("initial gate: sealed=%v gen=%d err=%v", sealed, gen, err)
	}
	item := w.enqueueLock(t, o, "lock-before-seal")
	if err := o.SealAdmission(1); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenOutbox(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if sealed, gen, err := reopened.AdmissionSealed(); err != nil || !sealed || gen != 1 {
		t.Fatalf("reopened gate: sealed=%v gen=%d err=%v", sealed, gen, err)
	}
	op2, err := w.store.Prepare(w.contract.ID(), "lock-blocked", "lock", "checked artifact")
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := EncodeOperation(op2, nex.Sign(w.buyer, "operation", op2), w.now)
	if err != nil {
		t.Fatal(err)
	}
	blocked := OutboundItem{Version: Version, Tenant: tenant, AgreementID: w.contract.ID(), OperationID: "lock-blocked", Kind: KindAgreement, SignedObject: raw2, Destination: "authority-1", CreatedAt: w.now}
	if err := reopened.Enqueue(blocked); !errors.Is(err, ErrAdmissionStopped) {
		t.Fatalf("expected ErrAdmissionStopped on reopened outbox, got %v", err)
	}
	if _, err := reopened.Reconcile(tenant, item.OperationID, w.inner); err != nil {
		t.Fatalf("reconcile existing item while sealed failed: %v", err)
	}

	copiedDir := filepath.Join(t.TempDir(), "outbox-copy")
	if err := CopyPrivateDir(dir, copiedDir); err != nil {
		t.Fatal(err)
	}
	copied, err := OpenOutbox(copiedDir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := copied.Enqueue(blocked); !errors.Is(err, ErrAdmissionStopped) {
		t.Fatalf("expected copied outbox to preserve sealed gate, got %v", err)
	}
	if err := copied.ResumeAdmission(0); !errors.Is(err, ErrActivation) {
		t.Fatalf("expected stale generation resume refusal, got %v", err)
	}
	if err := copied.ResumeAdmission(2); err != nil {
		t.Fatal(err)
	}
	if sealed, gen, err := copied.AdmissionSealed(); err != nil || sealed || gen != 2 {
		t.Fatalf("resumed gate: sealed=%v gen=%d err=%v", sealed, gen, err)
	}
	if err := copied.Enqueue(blocked); err != nil {
		t.Fatalf("enqueue after ResumeAdmission failed: %v", err)
	}
}

func TestIdempotentEffectReconcilesWithoutReexecute(t *testing.T) {
	effects, err := OpenEffects(filepath.Join(t.TempDir(), "effects"), testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	intent := EffectIntent{Tenant: tenant, EffectID: "effect-ok", AgreementID: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", Evidence: "tool"}
	if err = effects.Intend(intent); err != nil {
		t.Fatal(err)
	}
	dest := NewMemoryDestination()
	dest.Fence = Fence{Version: Version, Generation: 1, Owner: "a", Token: bytes.Repeat([]byte{2}, 32)}
	dest.Idempotent = true
	dest.LoseNext = true
	if err = effects.Apply(tenant, intent.EffectID, dest, dest.Fence); !errors.Is(err, ErrEffectUnknown) {
		t.Fatal(err)
	}
	if err = effects.Apply(tenant, intent.EffectID, dest, dest.Fence); err != nil {
		t.Fatal(err)
	}
	rec, err := effects.Get(tenant, intent.EffectID)
	if err != nil || rec.Phase != EffectPhaseConfirmed || !rec.Confirmed || dest.Executions(intent.EffectID) != 1 {
		t.Fatal(rec, dest.Executions(intent.EffectID), err)
	}
}

func TestQuotaRefusesWithoutEvicting(t *testing.T) {
	w := newStoreWorld(t)
	o := testOutbox(t)
	o.Quota = 1
	item := w.enqueueLock(t, o, "lock-quota")
	op, err := w.store.Prepare(w.contract.ID(), "lock-quota-2", "lock", "checked artifact")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), w.now)
	if err != nil {
		t.Fatal(err)
	}
	second := OutboundItem{Version: Version, Tenant: tenant, AgreementID: w.contract.ID(), OperationID: "lock-quota-2", Kind: KindAgreement, SignedObject: raw, Destination: "authority-1", CreatedAt: w.now}
	if err = o.Enqueue(second); !errors.Is(err, ErrQuota) {
		t.Fatal(err)
	}
	unresolved, err := o.Unresolved(tenant)
	if err != nil || len(unresolved) != 1 || unresolved[0].Item.OperationID != item.OperationID {
		t.Fatal(unresolved, err)
	}
}

func TestOutboxRejectsMismatchedPayloadKind(t *testing.T) {
	w := newStoreWorld(t)
	o := testOutbox(t)
	op, err := w.store.Prepare(w.contract.ID(), "lock-mismatch", "lock", "checked artifact")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), w.now)
	if err != nil {
		t.Fatal(err)
	}
	// Envelope claims KindProtocol while SignedObject encodes KindAgreement.
	bad := OutboundItem{
		Version:      Version,
		Tenant:       tenant,
		AgreementID:  w.contract.ID(),
		OperationID:  "lock-mismatch",
		Kind:         KindProtocol,
		SignedObject: raw,
		Destination:  "authority-1",
		CreatedAt:    w.now,
	}
	if err := o.Enqueue(bad); !errors.Is(err, ErrItem) {
		t.Fatalf("mismatched kind Enqueue = %v, want ErrItem", err)
	}
}

func mustView(t *testing.T, w protocolWorld) nex.ProtocolV3DerivedIndex {
	t.Helper()
	v, err := w.store.View(w.id)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestEffectReconcileMaterRecoveryInvariants(t *testing.T) {
	t.Run("QueryFenceAndAdmissionErrorsHoldEvenWithOutcomeNotDispatchedAndIdempotent", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			qerr error
		}{
			{name: "ErrFenced", qerr: ErrFenced},
			{name: "ErrAdmissionStopped", qerr: ErrAdmissionStopped},
		} {
			t.Run(tc.name, func(t *testing.T) {
				effects, err := OpenEffects(filepath.Join(t.TempDir(), "effects"), testKey(t))
				if err != nil {
					t.Fatal(err)
				}
				intent := EffectIntent{
					Tenant:      tenant,
					EffectID:    "eff-query-gate-" + tc.name,
					AgreementID: "agreement-gate",
					Evidence:    "tool",
				}
				if err := effects.Intend(intent); err != nil {
					t.Fatal(err)
				}
				dest := &scriptDest{space: "gate", idem: true}
				dest.execute = func(EffectIntent, EffectRef, Fence) (DestinationOutcome, error) {
					dest.execs++
					return OutcomeConfirmed, nil
				}
				effects.beforeExecute = func() error { return errors.New("crash before execute") }
				if err := effects.Apply(tenant, intent.EffectID, dest, crashFence()); err == nil {
					t.Fatal("expected pre-execute crash error")
				}
				effects.beforeExecute = nil

				dest.query = func(EffectRef, Fence) (DestinationOutcome, error) {
					return OutcomeNotDispatched, tc.qerr
				}
				if err := effects.Apply(tenant, intent.EffectID, dest, crashFence()); !errors.Is(err, tc.qerr) || dest.execs != 0 {
					t.Fatalf("expected %v with 0 executions, got err=%v execs=%d", tc.qerr, err, dest.execs)
				}
				rec, err := effects.Get(tenant, intent.EffectID)
				if err != nil || rec.Phase != EffectPhaseUnknown || !rec.Reconcile || rec.Confirmed {
					t.Fatalf("expected EffectPhaseUnknown with Reconcile=true, got %+v err=%v", rec, err)
				}
			})
		}
	})

	t.Run("QueryConfirmedWithErrorHoldsAndDoesNotConfirm", func(t *testing.T) {
		effects, err := OpenEffects(filepath.Join(t.TempDir(), "effects"), testKey(t))
		if err != nil {
			t.Fatal(err)
		}
		intent := EffectIntent{
			Tenant:      tenant,
			EffectID:    "eff-confirm-err",
			AgreementID: "agreement-confirm-err",
			Evidence:    "tool",
		}
		if err := effects.Intend(intent); err != nil {
			t.Fatal(err)
		}
		dest := &scriptDest{space: "confirm-err", idem: true}
		dest.execute = func(EffectIntent, EffectRef, Fence) (DestinationOutcome, error) {
			dest.execs++
			return OutcomeConfirmed, nil
		}
		effects.beforeExecute = func() error { return errors.New("crash before execute") }
		if err := effects.Apply(tenant, intent.EffectID, dest, crashFence()); err == nil {
			t.Fatal("expected pre-execute crash error")
		}
		effects.beforeExecute = nil

		queryErr := errors.New("unverified confirmation")
		dest.query = func(EffectRef, Fence) (DestinationOutcome, error) {
			return OutcomeConfirmed, queryErr
		}
		if err := effects.Apply(tenant, intent.EffectID, dest, crashFence()); !errors.Is(err, queryErr) || dest.execs != 0 {
			t.Fatalf("expected %v with 0 execs, got err=%v execs=%d", queryErr, err, dest.execs)
		}
		rec, err := effects.Get(tenant, intent.EffectID)
		if err != nil || rec.Phase != EffectPhaseUnknown || rec.Confirmed || rec.ConfirmEvidence != "" {
			t.Fatalf("expected unconfirmed unknown record, got %+v err=%v", rec, err)
		}
	})

	t.Run("QueryProvenAbsentWithNonFenceRejectionReturnsToIntendedAndReexecutes", func(t *testing.T) {
		effects, err := OpenEffects(filepath.Join(t.TempDir(), "effects"), testKey(t))
		if err != nil {
			t.Fatal(err)
		}
		intent := EffectIntent{
			Tenant:      tenant,
			EffectID:    "eff-query-absent",
			AgreementID: "agreement-absent",
			Evidence:    "tool",
		}
		if err := effects.Intend(intent); err != nil {
			t.Fatal(err)
		}
		dest := &scriptDest{space: "absent", idem: false}
		dest.execute = func(EffectIntent, EffectRef, Fence) (DestinationOutcome, error) {
			dest.execs++
			return OutcomeConfirmed, nil
		}
		effects.beforeExecute = func() error { return errors.New("crash before execute") }
		if err := effects.Apply(tenant, intent.EffectID, dest, crashFence()); err == nil {
			t.Fatal("expected pre-execute crash error")
		}
		effects.beforeExecute = nil

		dest.query = func(EffectRef, Fence) (DestinationOutcome, error) {
			return OutcomeNotDispatched, ErrEffectRejected
		}
		if err := effects.Apply(tenant, intent.EffectID, dest, crashFence()); err != nil || dest.execs != 1 {
			t.Fatalf("expected clean re-execution after proven absent query, got err=%v execs=%d", err, dest.execs)
		}
		rec, err := effects.Get(tenant, intent.EffectID)
		if err != nil || rec.Phase != EffectPhaseConfirmed || !rec.Confirmed {
			t.Fatalf("expected confirmed record, got %+v err=%v", rec, err)
		}
	})
}
