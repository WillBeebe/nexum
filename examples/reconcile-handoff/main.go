// Local demonstration of exact-command reconcile over native V3 protocols,
// a failure return that stays a failure, an unknown external effect, and a
// stopped-writer fenced handoff.
// Temporary keys and directories are discarded on exit; do not copy that
// lifecycle into an application.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

func run() error {
	return runTo(os.Stdout)
}

func runTo(out io.Writer) error {
	parent, err := os.MkdirTemp("", "nex-reconcile-handoff-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(parent)
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return err
	}
	now := time.Date(2026, 9, 12, 20, 0, 0, 0, time.UTC)
	buyer, seller, authority, err := identities()
	if err != nil {
		return err
	}
	authPub, err := authority.Public()
	if err != nil {
		return err
	}
	bp, err := buyer.Public()
	if err != nil {
		return err
	}
	sp, err := seller.Public()
	if err != nil {
		return err
	}
	c, err := nex.New("work.bounty", bp, sp, 10, "reconcile fixture", now, now.Add(time.Hour))
	if err != nil {
		return err
	}
	store, err := nex.OpenStore(filepath.Join(parent, "agreements"), key)
	if err != nil {
		return err
	}
	if err = store.Create(c); err != nil {
		return err
	}
	outbox, err := adapter.OpenOutbox(filepath.Join(parent, "outbox"), key)
	if err != nil {
		return err
	}
	inner := &adapter.StoreAuthority{Tenant: "lab", Store: store, Now: func() time.Time { return now }}
	op, err := store.Prepare(c.ID(), "lock-1", "lock", "")
	if err != nil {
		return err
	}
	raw, err := adapter.EncodeOperation(op, nex.Sign(buyer, "operation", op), now)
	if err != nil {
		return err
	}
	item := adapter.OutboundItem{Version: adapter.Version, Tenant: "lab", AgreementID: c.ID(), OperationID: "lock-1", Kind: adapter.KindAgreement, SignedObject: raw, Destination: "authority-1", CreatedAt: now}
	if err = outbox.Enqueue(item); err != nil {
		return err
	}
	inner.DropNext = true
	if _, err = outbox.Reconcile("lab", "lock-1", inner); !errors.Is(err, adapter.ErrLostResponse) {
		return fmt.Errorf("expected lost response: %w", err)
	}
	lock, err := outbox.Reconcile("lab", "lock-1", inner)
	if err != nil {
		return err
	}
	if err = outbox.RecordVerified("lab", "lock-1", lock, authPub, adapter.SignResponse(authority, lock)); err != nil {
		return err
	}

	owner, worker, witness, err := identities()
	if err != nil {
		return err
	}
	ownerPub, err := owner.Public()
	if err != nil {
		return err
	}
	workerPub, err := worker.Public()
	if err != nil {
		return err
	}
	witnessPub, err := witness.Public()
	if err != nil {
		return err
	}

	spec := protocolSpecV3(ownerPub, workerPub, witnessPub)
	specDigest, err := spec.Digest()
	if err != nil {
		return err
	}
	id := spec.ProtocolID
	protocols, err := nex.OpenProtocolV3Store(filepath.Join(parent, "protocols"), key)
	if err != nil {
		return err
	}
	pAuth := &adapter.ProtocolAuthority{Tenant: "lab", Store: protocols}
	submit := func(signer nex.Identity, cmd adapter.ProtocolCommandV3) error {
		sig, err := adapter.SignProtocolCommandV3(signer, cmd)
		if err != nil {
			return err
		}
		rawCmd, err := adapter.EncodeProtocol(cmd, sig)
		if err != nil {
			return err
		}
		item := adapter.OutboundItem{
			Version:      adapter.Version,
			Tenant:       "lab",
			AgreementID:  id,
			OperationID:  cmd.RequestID,
			Kind:         adapter.KindProtocol,
			SignedObject: rawCmd,
			Destination:  "authority-1",
			CreatedAt:    now,
		}
		if err = outbox.Enqueue(item); err != nil {
			return err
		}
		resp, err := outbox.Reconcile("lab", cmd.RequestID, pAuth)
		if err != nil {
			return err
		}
		return outbox.RecordVerified("lab", cmd.RequestID, resp, authPub, adapter.SignResponse(authority, resp))
	}

	if err = submit(owner, adapter.ProtocolCommandV3{
		ProtocolID: id,
		RequestID:  "create-1",
		Action:     adapter.ProtocolActionCreateV3,
		Spec:       &spec,
	}); err != nil {
		return err
	}

	failureBody := "missing dataset; no answer was verified"
	failureSum := sha256.Sum256([]byte(failureBody))
	failureArt := nex.NamedArtifact{
		Name: "failure",
		Ref: nex.ArtifactRef{
			Digest:    hex.EncodeToString(failureSum[:]),
			Size:      uint64(len(failureBody)),
			MediaType: "text/plain",
		},
	}
	stageReport, err := nex.SignStageReport(worker, nex.StageReport{
		ProtocolID:  id,
		SpecDigest:  specDigest,
		StageID:     "execute",
		WorkerID:    workerPub.ID(),
		ModelFamily: "gemini",
		Digest:      failureArt.Ref.Digest,
		Summary:     failureBody,
		SubmittedAt: 5,
	})
	if err != nil {
		return err
	}
	challenge, err := nex.ComputeReviewChallengeDigestFromDigest(specDigest, "execute", stageReport.Digest)
	if err != nil {
		return err
	}
	review, err := nex.SignGradedReview(witness, nex.GradedReview{
		ProtocolID:      id,
		StageID:         "execute",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      witnessPub.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityCritical,
		Approve:         false,
		Score:           0.20,
		Assessment:      "dissent: inputs were missing",
		ChallengeDigest: challenge,
	})
	if err != nil {
		return err
	}
	transcript := nex.ProtocolV3Transcript{
		ProtocolID: id,
		Stages: []nex.StageExecution{{
			StageID: "execute",
			Status:  nex.QuorumRejected,
			Report:  &stageReport,
			Reviews: []nex.GradedReview{review},
		}},
	}
	if err = submit(worker, adapter.ProtocolCommandV3{
		ProtocolID: id,
		RequestID:  "transcript-1",
		Action:     adapter.ProtocolActionTranscriptV3,
		Transcript: &transcript,
	}); err != nil {
		return err
	}

	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(spec, transcript)
	if err != nil {
		return err
	}
	terminal, err := nex.SignTaskTerminalBindingV3(owner, nex.TaskTerminalBindingV3{
		AuthorityID:          ownerPub.ID(),
		WorkerID:             workerPub.ID(),
		ProtocolID:           id,
		SpecDigest:           specDigest,
		TranscriptDigest:     trDigest,
		FinalizedAtHeight:    8,
		SelectedStageID:      "execute",
		SelectedReportDigest: stageReport.Digest,
		WorkOutcome:          nex.WorkSpecDefect,
		ResolutionOutcome:    "reject",
		Outcome:              nex.TaskRejected,
		ProtocolPhase:        "complete",
		Disposition:          nex.DispositionRetry,
		Manifest: &nex.EvidenceManifest{
			Outputs:    []nex.NamedArtifact{failureArt},
			MethodHash: nex.Hash("retain failure"),
		},
		Artifacts:  []nex.TaskArtifact{{Slot: failureArt.Name, Digest: failureArt.Ref.Digest}},
		ReasonHash: nex.Hash("no answer"),
	})
	if err != nil {
		return err
	}
	if err = submit(owner, adapter.ProtocolCommandV3{
		ProtocolID: id,
		RequestID:  "finalize-1",
		Action:     adapter.ProtocolActionFinalizeV3,
		Authority:  &ownerPub,
		Terminal:   &terminal,
	}); err != nil {
		return err
	}

	final, err := protocols.View(id)
	if err != nil {
		return err
	}

	effects, err := adapter.OpenEffects(filepath.Join(parent, "effects"), key)
	if err != nil {
		return err
	}
	intent := adapter.EffectIntent{Tenant: "lab", EffectID: "tool-1", AgreementID: id, Evidence: "external-tool"}
	if err = effects.Intend(intent); err != nil {
		return err
	}
	dest := adapter.NewMemoryDestination()
	dest.Fence = adapter.Fence{Version: adapter.Version, Generation: 1, Owner: "owner-a", Token: make([]byte, 32)}
	copy(dest.Fence.Token, key)
	dest.LoseNext = true
	if err = effects.Apply("lab", "tool-1", dest, dest.Fence); !errors.Is(err, adapter.ErrEffectUnknown) {
		return fmt.Errorf("expected unknown effect: %w", err)
	}

	coordDir := filepath.Join(parent, "coordinator")
	coord, err := adapter.OpenCoordinator(coordDir, key)
	if err != nil {
		return err
	}
	srcFence, err := coord.Issue("owner-a")
	if err != nil {
		return err
	}
	src := adapter.BindCoordinatorOwner(coord, "owner-a", srcFence, pAuth)
	if err = coord.RecordCheckpoint(final.TerminalHead); err != nil {
		return err
	}
	if err = outbox.SealAdmission(srcFence.Generation); err != nil {
		return err
	}
	reopenedOldOutbox, err := adapter.OpenOutbox(filepath.Join(parent, "outbox"), key)
	if err != nil {
		return err
	}
	if sealed, gen, err := reopenedOldOutbox.AdmissionSealed(); err != nil || !sealed || gen != srcFence.Generation {
		return fmt.Errorf("expected durable sealed outbox at gen %d: sealed=%v gen=%d err=%v", srcFence.Generation, sealed, gen, err)
	}
	if err = reopenedOldOutbox.Enqueue(item); !errors.Is(err, adapter.ErrAdmissionStopped) {
		return fmt.Errorf("expected reopened outbox to refuse admission: %v", err)
	}
	if _, err = coord.StopAndFence("owner-a"); err != nil {
		return err
	}
	src.Deactivate()

	reopenedCoord, err := adapter.OpenCoordinator(coordDir, key)
	if err != nil {
		return err
	}
	if _, err = reopenedCoord.Issue("owner-b"); !errors.Is(err, adapter.ErrActivation) {
		return fmt.Errorf("expected duplicate issue after restart to fail: %v", err)
	}
	dstDir := filepath.Join(parent, "protocols-b")
	if err = adapter.HandoffCoordinatorDir(reopenedCoord, filepath.Join(parent, "protocols"), dstDir); err != nil {
		return err
	}
	outboxBDir := filepath.Join(parent, "outbox-b")
	if err = adapter.HandoffCoordinatorDir(reopenedCoord, filepath.Join(parent, "outbox"), outboxBDir); err != nil {
		return err
	}
	outboxB, err := adapter.OpenOutbox(outboxBDir, key)
	if err != nil {
		return err
	}
	if sealed, gen, err := outboxB.AdmissionSealed(); err != nil || !sealed || gen != srcFence.Generation {
		return fmt.Errorf("expected copied outbox to remain sealed: sealed=%v gen=%d err=%v", sealed, gen, err)
	}
	if err = outboxB.Enqueue(item); !errors.Is(err, adapter.ErrAdmissionStopped) {
		return fmt.Errorf("expected copied outbox to refuse admission before resume: %v", err)
	}
	dstStore, err := nex.OpenProtocolV3Store(dstDir, key)
	if err != nil {
		return err
	}
	dst, err := adapter.ActivateCoordinatorReplacement(reopenedCoord, src, "owner-b", final.TerminalHead, &adapter.ProtocolAuthority{Tenant: "lab", Store: dstStore})
	if err != nil {
		return err
	}
	current, err := reopenedCoord.Current()
	if err != nil {
		return err
	}
	if err = outboxB.ResumeAdmission(current.Generation); err != nil {
		return err
	}
	if err = outboxB.ResumeAdmission(srcFence.Generation); !errors.Is(err, adapter.ErrActivation) {
		return fmt.Errorf("expected stale generation resume to fail: %v", err)
	}
	sealedAfter, resumedGen, err := outboxB.AdmissionSealed()
	if err != nil || sealedAfter || resumedGen != current.Generation {
		return fmt.Errorf("expected resumed outbox at gen %d: sealed=%v gen=%d err=%v", current.Generation, sealedAfter, resumedGen, err)
	}
	_, oldErr := src.Submit(adapter.RoutingEnvelope{Item: item, Generation: srcFence.Generation}, srcFence)
	if !errors.Is(oldErr, adapter.ErrFenced) {
		return fmt.Errorf("old owner still writable: %v", oldErr)
	}

	return json.NewEncoder(out).Encode(map[string]any{
		"example":              "reconcile-handoff",
		"lock_status":          lock.Result.Status,
		"same_retry_result":    lock.Result.Head == lock.ReceiptHead,
		"protocol_phase":       final.ProtocolPhase,
		"work_succeeded":       adapter.WorkSucceeded(final),
		"dissent_preserved":    final.HasWitnessDissent,
		"effect_unknown":       true,
		"durable_coordinator":  true,
		"old_owner_rejected":   errors.Is(oldErr, adapter.ErrFenced),
		"new_owner_active":     dst.Active && dst.ID == "owner-b",
		"fence_generation":     current.Generation,
		"admission_generation": resumedGen,
	})
}

func identities() (nex.Identity, nex.Identity, nex.Identity, error) {
	a, err := nex.NewIdentity()
	if err != nil {
		return nex.Identity{}, nex.Identity{}, nex.Identity{}, err
	}
	b, err := nex.NewIdentity()
	if err != nil {
		return nex.Identity{}, nex.Identity{}, nex.Identity{}, err
	}
	c, err := nex.NewIdentity()
	if err != nil {
		return nex.Identity{}, nex.Identity{}, nex.Identity{}, err
	}
	return a, b, c, nil
}

func protocolSpecV3(owner, worker, witness nex.Public) nex.ProtocolSpecV3 {
	return nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   "reconcile-handoff-example-v1",
		Nonce:        "reconcile-handoff-example-v1",
		Purpose:      "Return a useful failure after a lost transport response",
		Participants: []nex.Public{owner, worker, witness},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Name:             "research/reconcile",
			Kind:             nex.StageKindWork,
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{worker.ID()},
			AllowedWitnesses: []string{witness.ID()},
			Quorum: &nex.WitnessQuorum{
				RequiredM:        1,
				TotalN:           1,
				RequiredFamilies: 1,
			},
		}},
		ReviewPolicy: nex.GradedReviewPolicy{
			BlockOnCritical: true,
			MaxAllowedMajor: 1,
			MinAverageScore: 0.50,
		},
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
