package adapter

import (
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

const tenant = "lab"

func testKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func testOutbox(t *testing.T) *Outbox {
	t.Helper()
	o, err := OpenOutbox(filepath.Join(t.TempDir(), "outbox"), testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func mustPublic(t *testing.T, i nex.Identity) nex.Public {
	t.Helper()
	p, err := i.Public()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type storeWorld struct {
	buyer, seller, authority nex.Identity
	authPub                  nex.Public
	store                    *nex.Store
	dir                      string
	key                      []byte
	contract                 *nex.Contract
	now                      time.Time
	inner                    *StoreAuthority
}

func newStoreWorld(t *testing.T) storeWorld {
	t.Helper()
	now := time.Date(2026, 9, 12, 12, 0, 0, 0, time.UTC)
	buyer, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	seller, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bp, err := buyer.Public()
	if err != nil {
		t.Fatal(err)
	}
	sp, err := seller.Public()
	if err != nil {
		t.Fatal(err)
	}
	c, err := nex.New("work.bounty", bp, sp, 10, "adapter fixture", now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	key := testKey(t)
	dir := filepath.Join(t.TempDir(), "agreements")
	store, err := nex.OpenStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Create(c); err != nil {
		t.Fatal(err)
	}
	inner := &StoreAuthority{Tenant: tenant, Store: store, Now: func() time.Time { return now }}
	return storeWorld{buyer, seller, authority, mustPublic(t, authority), store, dir, key, c, now, inner}
}

func (w storeWorld) enqueueLock(t *testing.T, o *Outbox, opID string) OutboundItem {
	t.Helper()
	op, err := w.store.Prepare(w.contract.ID(), opID, "lock", "checked artifact")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeOperation(op, nex.Sign(w.buyer, "operation", op), w.now)
	if err != nil {
		t.Fatal(err)
	}
	item := OutboundItem{Version: Version, Tenant: tenant, AgreementID: w.contract.ID(), OperationID: opID, Kind: KindAgreement, SignedObject: raw, Destination: "authority-1", CreatedAt: w.now}
	if err = o.Enqueue(item); err != nil {
		t.Fatal(err)
	}
	return item
}

func recordOK(t *testing.T, o *Outbox, w storeWorld, opID string, resp AuthenticatedResponse) {
	t.Helper()
	if err := o.RecordVerified(tenant, opID, resp, w.authPub, SignResponse(w.authority, resp)); err != nil {
		t.Fatal(err)
	}
}

type protocolWorld struct {
	owner, worker, witness, authority nex.Identity
	authPub                           nex.Public
	ownerPub                          nex.Public
	store                             *nex.ProtocolV3Store
	dir                               string
	key                               []byte
	id                                string
	spec                              nex.ProtocolSpecV3
	specDigest                        string
	inner                             *ProtocolAuthority
}

func newProtocolWorld(t *testing.T) protocolWorld {
	t.Helper()
	a, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	c, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub := func(i nex.Identity) nex.Public { return mustPublic(t, i) }
	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   "adapter-protocol-v3",
		Nonce:        "adapter-v3-run",
		Purpose:      "Reconcile a lost response without claiming success",
		Participants: []nex.Public{pub(a), pub(b), pub(c)},
		Stages: []nex.StageSpec{
			{
				ID:               "work",
				Entry:            true,
				Terminal:         true,
				Kind:             nex.StageKindWork,
				AllowedWorkers:   []string{pub(b).ID()},
				AllowedWitnesses: []string{pub(c).ID()},
				AllowedDeciders:  []string{pub(a).ID()},
				Quorum:           &nex.WitnessQuorum{RequiredM: 1, TotalN: 1, RequiredFamilies: 1},
			},
		},
		ReviewPolicy: nex.GradedReviewPolicy{
			BlockOnCritical: true,
			MaxAllowedMajor: 0,
			MinAverageScore: 0.75,
		},
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	key := testKey(t)
	dir := filepath.Join(t.TempDir(), "protocols-v3")
	store, err := nex.OpenProtocolV3Store(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Create(spec)
	if err != nil {
		t.Fatal(err)
	}
	return protocolWorld{
		owner:      a,
		worker:     b,
		witness:    c,
		authority:  authority,
		authPub:    pub(authority),
		ownerPub:   pub(a),
		store:      store,
		dir:        dir,
		key:        key,
		id:         id,
		spec:       spec,
		specDigest: specDigest,
		inner:      &ProtocolAuthority{Tenant: tenant, Store: store},
	}
}

func (w protocolWorld) buildTranscript(t *testing.T, approve bool) (nex.ProtocolV3Transcript, string) {
	t.Helper()
	repDigest := nex.Hash("report-payload:" + w.id)
	rep, err := nex.SignStageReport(w.worker, nex.StageReport{
		ProtocolID:  w.id,
		SpecDigest:  w.specDigest,
		StageID:     "work",
		WorkerID:    mustPublic(t, w.worker).ID(),
		ModelFamily: "gemini",
		Digest:      repDigest,
		Summary:     "stage work output",
		SubmittedAt: 1700000010,
	})
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := nex.ComputeReviewChallengeDigest(w.spec, "work", rep.Digest)
	if err != nil {
		t.Fatal(err)
	}
	sev := nex.SeverityAdvisory
	score := 0.95
	assess := "verified output"
	status := nex.QuorumAccepted
	if !approve {
		sev = nex.SeverityBlocking
		score = 0.10
		assess = "missing reproduction inputs"
		status = nex.QuorumRejected
	}
	rev, err := nex.SignGradedReview(w.witness, nex.GradedReview{
		ProtocolID:      w.id,
		StageID:         "work",
		TargetDigest:    rep.Digest,
		ReviewerID:      mustPublic(t, w.witness).ID(),
		ModelFamily:     "anthropic",
		Severity:        sev,
		Approve:         approve,
		Score:           score,
		Assessment:      assess,
		ChallengeDigest: challenge,
	})
	if err != nil {
		t.Fatal(err)
	}
	return nex.ProtocolV3Transcript{
		ProtocolID: w.id,
		Stages: []nex.StageExecution{
			{
				StageID: "work",
				Status:  status,
				Report:  &rep,
				Reviews: []nex.GradedReview{rev},
			},
		},
	}, rep.Digest
}

func (w protocolWorld) buildTerminal(t *testing.T, tr nex.ProtocolV3Transcript, reportDigest string, accept bool, height uint64) nex.TaskTerminalBindingV3 {
	t.Helper()
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(w.spec, tr)
	if err != nil {
		t.Fatal(err)
	}
	outDigest := nex.Hash("answer-artifact")
	ref := nex.ArtifactRef{Digest: outDigest, Size: 128, MediaType: "application/octet-stream"}
	manifest := &nex.EvidenceManifest{
		MethodHash: nex.Hash("method"),
		Outputs:    []nex.NamedArtifact{{Name: "answer", Ref: ref}},
		Claims:     []string{nex.Hash("claim")},
	}
	outcome := nex.TaskAccepted
	workOutcome := nex.WorkCompleted
	resOutcome := "accept"
	disposition := nex.DispositionContinue
	artifacts := []nex.TaskArtifact{{Slot: "answer", Digest: outDigest}}
	reasonHash := nex.Hash("accepted")
	if !accept {
		outcome = nex.TaskRejected
		workOutcome = nex.WorkSpecDefect
		resOutcome = "reject"
		disposition = nex.DispositionRetry
		failDigest := nex.Hash("failure-record")
		manifest.Outputs = []nex.NamedArtifact{{Name: "failure", Ref: nex.ArtifactRef{Digest: failDigest, Size: 64, MediaType: "application/json"}}}
		artifacts = []nex.TaskArtifact{{Slot: "failure", Digest: failDigest}}
		reasonHash = nex.Hash("no answer")
	}
	term, err := nex.SignTaskTerminalBindingV3(w.owner, nex.TaskTerminalBindingV3{
		AuthorityID:          w.ownerPub.ID(),
		WorkerID:             mustPublic(t, w.worker).ID(),
		ProtocolID:           w.id,
		SpecDigest:           w.specDigest,
		TranscriptDigest:     trDigest,
		FinalizedAtHeight:    height,
		SelectedStageID:      "work",
		SelectedReportDigest: reportDigest,
		WorkOutcome:          workOutcome,
		ResolutionOutcome:    resOutcome,
		Outcome:              outcome,
		ProtocolPhase:        "complete",
		Disposition:          disposition,
		Manifest:             manifest,
		Artifacts:            artifacts,
		ReasonHash:           reasonHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	return term
}

func (w protocolWorld) enqueueCmd(t *testing.T, o *Outbox, cmd ProtocolCommandV3) OutboundItem {
	t.Helper()
	sig, err := SignProtocolCommandV3(w.owner, cmd)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeProtocol(cmd, sig)
	if err != nil {
		t.Fatal(err)
	}
	item := OutboundItem{
		Version:      Version,
		Tenant:       tenant,
		AgreementID:  cmd.ProtocolID,
		OperationID:  cmd.RequestID,
		Kind:         KindProtocol,
		SignedObject: raw,
		Destination:  "authority-1",
		CreatedAt:    time.Now().UTC(),
	}
	if err = o.Enqueue(item); err != nil {
		t.Fatal(err)
	}
	return item
}

func (w protocolWorld) enqueueTranscript(t *testing.T, o *Outbox, reqID string, tr nex.ProtocolV3Transcript) OutboundItem {
	t.Helper()
	return w.enqueueCmd(t, o, ProtocolCommandV3{
		ProtocolID: w.id,
		RequestID:  reqID,
		Action:     ProtocolActionTranscriptV3,
		Transcript: &tr,
	})
}

func (w protocolWorld) enqueueFinalize(t *testing.T, o *Outbox, reqID string, term nex.TaskTerminalBindingV3) OutboundItem {
	t.Helper()
	auth := w.ownerPub
	return w.enqueueCmd(t, o, ProtocolCommandV3{
		ProtocolID: w.id,
		RequestID:  reqID,
		Action:     ProtocolActionFinalizeV3,
		Authority:  &auth,
		Terminal:   &term,
	})
}

func (w protocolWorld) applyCmd(t *testing.T, o *Outbox, cmd ProtocolCommandV3) AuthenticatedResponse {
	t.Helper()
	w.enqueueCmd(t, o, cmd)
	resp, err := o.Reconcile(tenant, cmd.RequestID, w.inner)
	if err != nil {
		t.Fatal(cmd.Action, err)
	}
	if err = o.RecordVerified(tenant, cmd.RequestID, resp, w.authPub, SignResponse(w.authority, resp)); err != nil {
		t.Fatal(err)
	}
	return resp
}
