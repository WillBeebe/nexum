package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

type accordActor struct {
	id  nex.Identity
	pub nex.Public
}

func newAccordActor(t *testing.T) accordActor {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return accordActor{id: id, pub: mustPublic(t, id)}
}

type accordWorld struct {
	release   accordActor
	sre       accordActor
	safety    accordActor
	security  accordActor
	authority accordActor
	store     *nex.AccordV3Store
	dir       string
	key       []byte
	id        string
	spec      nex.PublicAccordV3Spec
	inner     *AccordAuthority
}

func makeCompletedProtocolV3Evidence(t *testing.T, large bool) (nex.ProtocolV3EvidenceBundle, accordActor) {
	t.Helper()
	owner := newAccordActor(t)
	worker := newAccordActor(t)
	witness := newAccordActor(t)
	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   "ev-proto-v3-" + nex.Hash(fmt.Sprintf("%v-%s", large, owner.pub.ID()))[:12],
		Nonce:        "ev-proto-v3",
		Purpose:      "Produce verified V3 audit bundle",
		Participants: []nex.Public{owner.pub, worker.pub, witness.pub},
		Stages: []nex.StageSpec{
			{
				ID:               "audit",
				Entry:            true,
				Terminal:         true,
				Kind:             nex.StageKindWork,
				AllowedWorkers:   []string{worker.pub.ID()},
				AllowedWitnesses: []string{witness.pub.ID()},
				AllowedDeciders:  []string{owner.pub.ID()},
				Quorum:           &nex.WitnessQuorum{RequiredM: 1, TotalN: 1},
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
	store, err := nex.OpenProtocolV3Store(filepath.Join(t.TempDir(), "ev-protos-v3"), testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := store.Create(spec)
	if err != nil {
		t.Fatal(err)
	}

	artPayload := []byte("verified-audit-artifact-payload")
	artSum := sha256.Sum256(artPayload)
	artRef := nex.ArtifactRef{
		Digest:    hex.EncodeToString(artSum[:]),
		Size:      uint64(len(artPayload)),
		MediaType: "application/octet-stream",
	}

	inputs := []nex.NamedArtifact{{Name: "dataset", Ref: artRef}}
	outputs := []nex.NamedArtifact{{Name: "audit", Ref: artRef}}
	claims := []string{nex.Hash("audit-claim")}
	if large {
		longRef := artRef
		longRef.MediaType = "application/octet-stream; desc=" + strings.Repeat("m", 200)
		for i := 0; i < 63; i++ {
			inName := fmt.Sprintf("in-%02d-%s", i, strings.Repeat("i", 110))
			inputs = append(inputs, nex.NamedArtifact{Name: inName, Ref: longRef})
			claims = append(claims, nex.Hash(fmt.Sprintf("claim-%d", i)))
		}
		for i := 0; i < 63; i++ {
			outName := fmt.Sprintf("out-%02d-%s", i, strings.Repeat("o", 110))
			outputs = append(outputs, nex.NamedArtifact{Name: outName, Ref: longRef})
		}
	}

	summary := "verified audit summary"
	assessment := "audit verified"
	if large {
		summary = strings.Repeat("s", 3500)
		assessment = strings.Repeat("r", 3500)
	}

	rep, err := nex.SignStageReport(worker.id, nex.StageReport{
		ProtocolID:  pid,
		SpecDigest:  specDigest,
		StageID:     "audit",
		WorkerID:    worker.pub.ID(),
		ModelFamily: "gemini",
		Digest:      artRef.Digest,
		Summary:     summary,
		SubmittedAt: 1700000010,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := nex.ComputeReviewChallengeDigest(spec, "audit", rep.Digest)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := nex.SignGradedReview(witness.id, nex.GradedReview{
		ProtocolID:      pid,
		StageID:         "audit",
		TargetDigest:    rep.Digest,
		ReviewerID:      witness.pub.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityAdvisory,
		Approve:         true,
		Score:           0.96,
		Assessment:      assessment,
		ChallengeDigest: ch,
	})
	if err != nil {
		t.Fatal(err)
	}
	tr := nex.ProtocolV3Transcript{
		ProtocolID: pid,
		Stages: []nex.StageExecution{
			{
				StageID: "audit",
				Status:  nex.QuorumAccepted,
				Report:  &rep,
				Reviews: []nex.GradedReview{rev},
			},
		},
	}
	if _, err := store.RecordTranscript(pid, tr, nil, nex.TrustedSoDContextV3{}); err != nil {
		t.Fatal(err)
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(spec, tr)
	if err != nil {
		t.Fatal(err)
	}
	term, err := nex.SignTaskTerminalBindingV3(owner.id, nex.TaskTerminalBindingV3{
		AuthorityID:          owner.pub.ID(),
		WorkerID:             worker.pub.ID(),
		ProtocolID:           pid,
		SpecDigest:           specDigest,
		TranscriptDigest:     trDigest,
		FinalizedAtHeight:    8,
		SelectedStageID:      "audit",
		SelectedReportDigest: rep.Digest,
		WorkOutcome:          nex.WorkCompleted,
		ResolutionOutcome:    "accept",
		Outcome:              nex.TaskAccepted,
		ProtocolPhase:        "complete",
		Disposition:          nex.DispositionContinue,
		Manifest: &nex.EvidenceManifest{
			MethodHash: nex.Hash("method"),
			Inputs:     inputs,
			Outputs:    outputs,
			Claims:     claims,
		},
		Artifacts:  []nex.TaskArtifact{{Slot: "audit", Digest: artRef.Digest}},
		ReasonHash: nex.Hash("accept-audit"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Finalize(pid, owner.pub, term, nil, nex.TrustedSoDContextV3{}); err != nil {
		t.Fatal(err)
	}
	bundle, err := store.ExportBundle(pid)
	if err != nil {
		t.Fatal(err)
	}
	return bundle, owner
}

func makeAccordWorldSpec(t *testing.T, allowProposals bool, bundle nex.ProtocolV3EvidenceBundle, release, sre, safety, security accordActor) nex.PublicAccordV3Spec {
	t.Helper()
	termHead, err := bundle.Terminal.Digest()
	if err != nil {
		t.Fatal(err)
	}
	specDigest, err := bundle.Spec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	accordID := "accord-v3-" + nex.Hash(fmt.Sprintf("%v-%s", allowProposals, release.pub.ID()))[:16]
	spec := nex.PublicAccordV3Spec{
		WireGeneration:      nex.WireGenerationV3,
		WireSchema:          nex.WireSchemaV3,
		WireKind:            nex.WireKindAccordPublicV3,
		AccordID:            accordID,
		Nonce:               "adapter-accord-v3",
		Purpose:             "Choose rollout path via V3 adapter outbox",
		Scope:               "release/v3",
		PolicyHash:          nex.Hash("policy-v3"),
		Privacy:             nex.BallotPrivacyPublic,
		Participants:        []nex.Public{release.pub, sre.pub, safety.pub, security.pub},
		AuthorizedAttesters: []string{release.pub.ID()},
		AuthorizedVetoers:   []string{safety.pub.ID()},
		ResolveAuthorities:  []string{security.pub.ID()},
		Voters: []nex.TwoPhaseVoter{
			{Actor: release.pub.ID(), Weight: 2, DomainRoles: []string{"release"}},
			{Actor: sre.pub.ID(), Weight: 2, DomainRoles: []string{"sre"}},
			{Actor: safety.pub.ID(), Weight: 2, DomainRoles: []string{"safety"}},
			{Actor: security.pub.ID(), Weight: 1, DomainRoles: []string{"security"}},
		},
		Evidence: []nex.EvidenceSlot{
			{
				ID:                 "audit",
				Kind:               nex.EvidenceProtocolV3,
				ProtocolID:         bundle.Spec.ProtocolID,
				ExpectedAuthority:  bundle.Authority.ID(),
				ExpectedHead:       termHead,
				ExpectedSpecDigest: specDigest,
			},
		},
		MaxOptions:              4,
		VoteCloseAt:             100,
		ResolveByAt:             200,
		BallotMode:              nex.BallotApproval,
		MinParticipationCount:   2,
		MinParticipationWeight:  4,
		MinApprovalCount:        2,
		MinApprovalWeight:       4,
		MinApprovalMarginWeight: 1,
		MandatoryRoles:          []nex.RoleRequirement{{Role: "safety", MinApprovals: 1, MinWeight: 2}},
		Veto: nex.VetoPolicy{
			Mode:               nex.VetoBlocking,
			MaxVetoesPerActor:  1,
			RequireEvidence:    true,
			AllowedDomainRoles: []string{"safety"},
		},
		TieBreak: nex.TieBreakLowestPriority,
	}

	if allowProposals {
		spec.AllowProposals = true
		spec.MinProposals = 1
		spec.ProposalCloseAt = 50
		spec.AuthorizedProposers = []string{release.pub.ID()}
		spec.FreezeAuthority = security.pub.ID()
	} else {
		spec.GenesisOptions = []nex.AccordOption{
			{
				ID:       "canary-rollout",
				Title:    "Canary rollout",
				Priority: 1,
				Guard: nex.OptionGuard{
					AllOf: []nex.EvidencePredicate{
						{EvidenceID: "audit", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}},
						{EvidenceID: "audit", Op: nex.GuardNoWitnessDissent},
					},
				},
				Binding: nex.OptionBinding{
					Kind:           nex.BindingDisposition,
					Disposition:    nex.DispositionContinue,
					ActionHash:     nex.Hash("canary-act"),
					ParametersHash: nex.Hash("canary-params"),
				},
			},
			{
				ID:       "hold-release",
				Title:    "Hold release",
				Priority: 2,
				Binding: nex.OptionBinding{
					Kind:           nex.BindingDisposition,
					Disposition:    nex.DispositionHold,
					ActionHash:     nex.Hash("hold-act"),
					ParametersHash: nex.Hash("hold-params"),
				},
			},
		}
	}
	return spec
}

func newAccordWorld(t *testing.T, allowProposals bool) (accordWorld, nex.ProtocolV3EvidenceBundle) {
	t.Helper()
	release := newAccordActor(t)
	sre := newAccordActor(t)
	safety := newAccordActor(t)
	security := newAccordActor(t)
	authority := newAccordActor(t)

	bundle, _ := makeCompletedProtocolV3Evidence(t, false)
	spec := makeAccordWorldSpec(t, allowProposals, bundle, release, sre, safety, security)

	key := testKey(t)
	dir := filepath.Join(t.TempDir(), "accords-v3")
	store, err := nex.OpenAccordV3Store(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	w := accordWorld{
		release:   release,
		sre:       sre,
		safety:    safety,
		security:  security,
		authority: authority,
		store:     store,
		dir:       dir,
		key:       key,
		id:        spec.AccordID,
		spec:      spec,
		inner:     &AccordAuthority{Tenant: tenant, Store: store},
	}
	return w, bundle
}

func (w accordWorld) newDecidedBundle(t *testing.T, voteAt, resolveAt int64, approveOpt string, ev *nex.ProtocolV3EvidenceBundle) nex.V3AccordExportBundle {
	t.Helper()
	spec := w.spec
	if ev == nil {
		// Remove evidence slot/guard when building lightweight non-attested fixtures.
		spec.Evidence = nil
		for i := range spec.GenesisOptions {
			spec.GenesisOptions[i].Guard = nex.OptionGuard{}
		}
	}
	acc, err := nex.NewPublicAccordV3(spec)
	if err != nil {
		t.Fatal(err)
	}
	if ev != nil {
		if _, err := acc.AttestEvidence(w.release.id, nex.AttestPayload{EvidenceID: "audit", ProtocolV3: ev}, 1); err != nil {
			t.Fatal(err)
		}
	}
	propDigest := acc.ProposalStateDigest()
	cast := func(who accordActor, choices map[string]nex.BallotPosition, reason string) {
		b, err := nex.SignPublicAccordV3Ballot(who.id, spec, propDigest, 1, choices, nex.Hash(reason), voteAt)
		if err != nil {
			t.Fatal(err)
		}
		if err := acc.CastBallot(b); err != nil {
			t.Fatal(err)
		}
	}
	cast(w.safety, map[string]nex.BallotPosition{approveOpt: nex.BallotApprove}, "safety-vote")
	cast(w.sre, map[string]nex.BallotPosition{approveOpt: nex.BallotApprove}, "sre-vote")
	if _, err := acc.Resolve(w.security.id, nex.Hash("resolve-"+approveOpt), resolveAt); err != nil {
		t.Fatal(err)
	}
	return nex.NewV3PublicAccordExportBundle(acc.Bundle())
}

func (w accordWorld) buildItem(t *testing.T, actor accordActor, reqID string, bundle nex.V3AccordExportBundle) OutboundItem {
	t.Helper()
	cmd := AccordCommandV3{
		AccordID:  w.id,
		RequestID: reqID,
		Bundle:    bundle,
	}
	sig, err := SignAccordCommandV3(actor.id, cmd)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeAccord(cmd, sig)
	if err != nil {
		t.Fatal(err)
	}
	return OutboundItem{
		Version:      Version,
		Tenant:       tenant,
		AgreementID:  w.id,
		OperationID:  reqID,
		Kind:         KindAccord,
		SignedObject: raw,
		Destination:  "accord-authority-1",
		CreatedAt:    time.Now().UTC(),
	}
}

func (w accordWorld) enqueue(t *testing.T, o *Outbox, actor accordActor, reqID string, bundle nex.V3AccordExportBundle) OutboundItem {
	t.Helper()
	item := w.buildItem(t, actor, reqID, bundle)
	if err := o.Enqueue(item); err != nil {
		t.Fatal(err)
	}
	return item
}

func (w accordWorld) apply(t *testing.T, o *Outbox, actor accordActor, reqID string, bundle nex.V3AccordExportBundle) AuthenticatedResponse {
	t.Helper()
	w.enqueue(t, o, actor, reqID, bundle)
	resp, err := o.Reconcile(tenant, reqID, w.inner)
	if err != nil {
		t.Fatalf("%s Reconcile: %v (resp=%+v)", reqID, err, resp)
	}
	if err := o.RecordVerified(tenant, reqID, resp, w.authority.pub, SignAuthorityResponse(w.authority.id, resp)); err != nil {
		t.Fatalf("%s RecordVerified: %v", reqID, err)
	}
	return resp
}

func TestEncodeDecodeAccordAndStrictPayload(t *testing.T) {
	w, ev := newAccordWorld(t, false)
	bundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
	cmd := AccordCommandV3{
		AccordID:  w.id,
		RequestID: "accord-enc-1",
		Bundle:    bundle,
	}
	sig, err := SignAccordCommandV3(w.sre.id, cmd)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeAccord(cmd, sig)
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodePayload(raw)
	if err != nil || p.Kind != KindAccord || p.Accord == nil || p.Operation != nil || p.Protocol != nil {
		t.Fatalf("DecodePayload valid accord failed: %+v %v", p, err)
	}
	if p.Accord.AccordID != w.id || p.Accord.RequestID != "accord-enc-1" ||
		p.Accord.WireGeneration != nex.WireGenerationV3 ||
		p.Accord.WireSchema != nex.WireSchemaV3 ||
		p.Accord.WireKind != nex.WireKindAccordPublicV3 {
		t.Fatalf("unexpected decoded accord payload: %+v", p)
	}

	validPublicBody := fmt.Sprintf(`{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","public":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","spec":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","accord_id":"a","purpose":"p","scope":"s","policy_hash":"h","participants":[],"resolve_authorities":[],"voters":[],"max_options":1,"ballot_mode":"single_choice","veto":{"mode":"disabled"}}}}`)

	badPayloads := []struct {
		name string
		raw  string
	}{
		{"zero_populated", `{"version":1,"kind":"accord","signature":"YQ=="}`},
		{"op_and_accord", `{"version":1,"kind":"accord","operation":{"ID":"r"},"accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","accord_id":"a","bundle":` + validPublicBody + `},"signature":"YQ=="}`},
		{"legacy_command_field", `{"version":1,"kind":"accord","command":{"protocol_id":"p","request_id":"r"},"signature":"YQ=="}`},
		{"legacy_height_field", `{"version":1,"kind":"accord","accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","accord_id":"a","bundle":` + validPublicBody + `},"signature":"YQ==","height":1}`},
		{"wire_gen_2", `{"version":1,"kind":"accord","accord":{"wire_generation":2,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","accord_id":"a","bundle":` + validPublicBody + `},"signature":"YQ=="}`},
		{"mismatched_bundle_accord_id", `{"version":1,"kind":"accord","accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","accord_id":"other-accord","bundle":` + validPublicBody + `},"signature":"YQ=="}`},
		{"missing_request_id", `{"version":1,"kind":"accord","accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","accord_id":"a","bundle":` + validPublicBody + `},"signature":"YQ=="}`},
		{"missing_accord_id", `{"version":1,"kind":"accord","accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","bundle":` + validPublicBody + `},"signature":"YQ=="}`},
		{"missing_signature", `{"version":1,"kind":"accord","accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","accord_id":"a","bundle":` + validPublicBody + `}}`},
		{"wrong_version", `{"version":2,"kind":"accord","accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","accord_id":"a","bundle":` + validPublicBody + `},"signature":"YQ=="}`},
		{"duplicate_key", `{"version":1,"version":1,"kind":"accord","accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","accord_id":"a","bundle":` + validPublicBody + `},"signature":"YQ=="}`},
		{"unknown_kind", `{"version":1,"kind":"other","accord":{"wire_generation":3,"wire_schema":"nexum.wire/v3","wire_kind":"accord_public_v3","request_id":"r","accord_id":"a","bundle":` + validPublicBody + `},"signature":"YQ=="}`},
	}
	for _, tc := range badPayloads {
		if _, err := DecodePayload([]byte(tc.raw)); !errors.Is(err, ErrItem) {
			t.Fatalf("%s: expected ErrItem, got %v", tc.name, err)
		}
	}
}

func TestAccordOutboxValidateAndResponseShape(t *testing.T) {
	w, ev := newAccordWorld(t, false)
	o := testOutbox(t)

	item := w.buildItem(t, w.sre, "v-shape", w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev))

	badAccordID := item
	badAccordID.AgreementID = "different-accord"
	if err := o.Enqueue(badAccordID); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for AccordID mismatch, got %v", err)
	}

	badReqID := item
	badReqID.OperationID = "different-op"
	if err := o.Enqueue(badReqID); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for RequestID mismatch, got %v", err)
	}

	badKind := item
	badKind.Kind = KindProtocol
	if err := o.Enqueue(badKind); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for Kind mismatch, got %v", err)
	}

	if err := o.Enqueue(item); err != nil {
		t.Fatal(err)
	}
	badRespResultAuth := &scriptedAuthority{
		apply: func(it OutboundItem) (AuthenticatedResponse, error) {
			return AuthenticatedResponse{
				Version:     Version,
				Tenant:      it.Tenant,
				AgreementID: it.AgreementID,
				RequestID:   it.OperationID,
				CommandHash: CommandHash(it.SignedObject),
				Kind:        ResultAgreement,
				Result:      &nex.Result{Head: nex.Hash("unexpected-result")},
				ReceiptHead: nex.Hash("unexpected-result"),
			}, nil
		},
	}
	if _, err := o.Reconcile(tenant, item.OperationID, badRespResultAuth); !errors.Is(err, ErrResponse) {
		t.Fatalf("expected ErrResponse for non-nil Result on KindAccord, got %v", err)
	}
	missingHeadAuth := &scriptedAuthority{
		apply: func(it OutboundItem) (AuthenticatedResponse, error) {
			return AuthenticatedResponse{
				Version:     Version,
				Tenant:      it.Tenant,
				AgreementID: it.AgreementID,
				RequestID:   it.OperationID,
				CommandHash: CommandHash(it.SignedObject),
				Kind:        ResultAgreement,
			}, nil
		},
	}
	if _, err := o.Reconcile(tenant, item.OperationID, missingHeadAuth); !errors.Is(err, ErrResponse) {
		t.Fatalf("expected ErrResponse for empty ReceiptHead on KindAccord, got %v", err)
	}
	badRecordResp := AuthenticatedResponse{
		Version:     Version,
		Tenant:      tenant,
		AgreementID: w.id,
		RequestID:   item.OperationID,
		CommandHash: CommandHash(item.SignedObject),
		Kind:        ResultAgreement,
		Result:      &nex.Result{Head: nex.Hash("h")},
		ReceiptHead: nex.Hash("h"),
	}
	if err := o.RecordVerified(tenant, item.OperationID, badRecordResp, w.authority.pub, SignAuthorityResponse(w.authority.id, badRecordResp)); !errors.Is(err, ErrResponse) {
		t.Fatalf("expected ErrResponse on RecordVerified with non-nil Result, got %v", err)
	}
}

func TestAccordAuthorityLifecycleProposeAttestVoteVetoResolve(t *testing.T) {
	w, evBundle := newAccordWorld(t, true)
	o := testOutbox(t)

	// Open before any bundle commits -> ErrNotFound.
	if _, err := w.inner.View(tenant, w.id); !errors.Is(err, nex.ErrNotFound) {
		t.Fatalf("expected ErrNotFound before PutVerified, got %v", err)
	}

	acc, err := nex.NewPublicAccordV3(w.spec)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Propose two options.
	optCanary := nex.AccordOption{
		ID:       "canary-rollout",
		Title:    "Canary rollout",
		Priority: 1,
		Guard: nex.OptionGuard{
			AllOf: []nex.EvidencePredicate{
				{EvidenceID: "audit", Op: nex.GuardOutcomeIn, Outcomes: []nex.TaskOutcome{nex.TaskAccepted}},
				{EvidenceID: "audit", Op: nex.GuardNoWitnessDissent},
			},
		},
		Binding: nex.OptionBinding{
			Kind:           nex.BindingDisposition,
			Disposition:    nex.DispositionContinue,
			ActionHash:     nex.Hash("canary-act"),
			ParametersHash: nex.Hash("canary-params"),
		},
	}
	optHold := nex.AccordOption{
		ID:       "hold-release",
		Title:    "Hold release",
		Priority: 2,
		Binding: nex.OptionBinding{
			Kind:           nex.BindingDisposition,
			Disposition:    nex.DispositionHold,
			ActionHash:     nex.Hash("hold-act"),
			ParametersHash: nex.Hash("hold-params"),
		},
	}
	if _, err := acc.ProposeOption(w.release.id, optCanary, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.ProposeOption(w.release.id, optHold, 20); err != nil {
		t.Fatal(err)
	}

	// 2. Attest native ProtocolV3EvidenceBundle & freeze proposals.
	if _, err := acc.AttestEvidence(w.release.id, nex.AttestPayload{EvidenceID: "audit", ProtocolV3: &evBundle}, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.FreezeProposals(w.security.id, 30); err != nil {
		t.Fatal(err)
	}
	propDigest := acc.ProposalStateDigest()

	// 3. Blocking evidence-cited veto on hold-release.
	veto, err := nex.SignPublicAccordV3Veto(w.safety.id, w.spec, propDigest, "hold-release", nex.Hash("unsafe-hold"), []string{"audit"}, 40)
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.CastVeto(veto); err != nil {
		t.Fatal(err)
	}

	// 4. Cast weighted ballots: safety(2)+sre(2)+security(1) approve canary-rollout, release(2) dissents -> margin 3 >= 1.
	cast := func(who accordActor, choices map[string]nex.BallotPosition, at int64, reason string) {
		b, err := nex.SignPublicAccordV3Ballot(who.id, w.spec, propDigest, 1, choices, nex.Hash(reason), at)
		if err != nil {
			t.Fatal(err)
		}
		if err := acc.CastBallot(b); err != nil {
			t.Fatal(err)
		}
	}
	cast(w.safety, map[string]nex.BallotPosition{"canary-rollout": nex.BallotApprove, "hold-release": nex.BallotDissent}, 41, "safety-ok")
	cast(w.sre, map[string]nex.BallotPosition{"canary-rollout": nex.BallotApprove}, 42, "sre-ok")
	cast(w.security, map[string]nex.BallotPosition{"canary-rollout": nex.BallotApprove}, 43, "sec-ok")
	cast(w.release, map[string]nex.BallotPosition{"canary-rollout": nex.BallotDissent}, 44, "rel-dissent")

	// 5. Resolve and submit complete V3AccordExportBundle through Outbox + AccordAuthority.
	if _, err := acc.Resolve(w.security.id, nex.Hash("complete"), 80); err != nil {
		t.Fatal(err)
	}
	exportBundle := nex.NewV3PublicAccordExportBundle(acc.Bundle())
	resResp := w.apply(t, o, w.security, "put-accord-1", exportBundle)
	if resResp.Result != nil || resResp.ReceiptHead == "" {
		t.Fatalf("unexpected resolve response: %+v", resResp)
	}

	snap, err := w.inner.View(tenant, w.id)
	if err != nil {
		t.Fatal(err)
	}
	if snap.AgreementID != w.id || snap.Head != resResp.ReceiptHead || snap.Phase != string(nex.AccordPhaseDecided) || snap.WorkOutcome != "canary-rollout" {
		t.Fatalf("unexpected decided ViewSnapshot: %+v", snap)
	}

	exported, err := w.store.ExportBundle(w.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nex.VerifyV3AccordBundle(exported, w.id, resResp.ReceiptHead, nex.TrustedSoDContextV3{}); err != nil {
		t.Fatalf("VerifyV3AccordBundle failed: %v", err)
	}
	if _, err := nex.AuthorizeDispositionFromV3Accord(exported, w.id, resResp.ReceiptHead, nex.TrustedSoDContextV3{}, nex.DispositionContinue, optCanary.Binding.ActionHash, optCanary.Binding.ParametersHash); err != nil {
		t.Fatalf("AuthorizeDispositionFromV3Accord failed: %v", err)
	}
}

func TestAccordAuthorityLargeAttestAndExpireView(t *testing.T) {
	release := newAccordActor(t)
	sre := newAccordActor(t)
	safety := newAccordActor(t)
	security := newAccordActor(t)
	auth := newAccordActor(t)

	largeBundle, _ := makeCompletedProtocolV3Evidence(t, true) // >64 KiB JSON
	spec := makeAccordWorldSpec(t, false, largeBundle, release, sre, safety, security)
	spec.Nonce = "large-attest-accord-v3"

	store, err := nex.OpenAccordV3Store(filepath.Join(t.TempDir(), "accords-large"), testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	w := accordWorld{
		release: release, sre: sre, safety: safety, security: security, authority: auth,
		store: store, id: spec.AccordID, spec: spec, inner: &AccordAuthority{Tenant: tenant, Store: store},
	}

	acc, err := nex.NewPublicAccordV3(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acc.AttestEvidence(release.id, nex.AttestPayload{EvidenceID: "audit", ProtocolV3: &largeBundle}, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := acc.Expire(security.id, nex.Hash("deadline-reached"), spec.ResolveByAt); err != nil {
		t.Fatal(err)
	}

	o := testOutbox(t)
	expItem := w.buildItem(t, security, "exp-large-1", nex.NewV3PublicAccordExportBundle(acc.Bundle()))
	if len(expItem.SignedObject) <= 64<<10 {
		t.Fatalf("expected >64 KiB large attest item for boundary check, got %d bytes", len(expItem.SignedObject))
	}
	if err := o.Enqueue(expItem); err != nil {
		t.Fatalf("Outbox.Enqueue rejected valid large attest (%d bytes): %v", len(expItem.SignedObject), err)
	}
	expResp, err := o.Reconcile(tenant, expItem.OperationID, w.inner)
	if err != nil || expResp.ReceiptHead == "" {
		t.Fatalf("large attest expire Reconcile: %v", err)
	}
	if err := o.RecordVerified(tenant, expItem.OperationID, expResp, auth.pub, SignAuthorityResponse(auth.id, expResp)); err != nil {
		t.Fatal(err)
	}

	snap, err := w.inner.View(tenant, w.id)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Head != expResp.ReceiptHead || snap.Phase != string(nex.AccordPhaseExpired) || snap.WorkOutcome != "" {
		t.Fatalf("unexpected expired ViewSnapshot: %+v", snap)
	}
}

func TestAccordAuthorityDropNextAndExactRetry(t *testing.T) {
	w, ev := newAccordWorld(t, false)
	o := testOutbox(t)
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	o.SetNow(func() time.Time { return now })

	bundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
	item := w.enqueue(t, o, w.sre, "put-drop-1", bundle)

	w.inner.DropNext = true
	resp, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if !errors.Is(err, ErrLostResponse) || resp.Kind != ResultUncertain {
		t.Fatalf("expected ErrLostResponse/ResultUncertain, got %+v %v", resp, err)
	}
	if w.inner.DropNext {
		t.Fatal("DropNext remained true after firing")
	}

	got, err := o.Get(tenant, item.OperationID)
	if err != nil || got.Status != StatusUnknown {
		t.Fatalf("expected StatusUnknown after dropped response, got %+v %v", got, err)
	}
	if due, err := o.Due(tenant); err != nil || len(due) != 0 {
		t.Fatalf("expected no due items during backoff, got %+v %v", due, err)
	}
	if _, err := o.ReconcileDue(tenant, item.OperationID, w.inner); !errors.Is(err, ErrNotDue) {
		t.Fatalf("expected ErrNotDue before backoff elapsed, got %v", err)
	}

	// Advance clock and recover exact receipt via ReconcileDue.
	now = now.Add(3 * time.Second)
	due, err := o.Due(tenant)
	if err != nil || len(due) != 1 || due[0].Item.OperationID != item.OperationID {
		t.Fatalf("expected 1 due item after backoff, got %+v %v", due, err)
	}
	recovered, err := o.ReconcileDue(tenant, item.OperationID, w.inner)
	if err != nil || recovered.Kind != ResultAgreement || recovered.ReceiptHead == "" || recovered.Result != nil {
		t.Fatalf("ReconcileDue recovery failed: %+v %v", recovered, err)
	}
	if err := o.RecordVerified(tenant, item.OperationID, recovered, w.authority.pub, SignAuthorityResponse(w.authority.id, recovered)); err != nil {
		t.Fatal(err)
	}

	// Direct exact retry on AccordAuthority returns identical ReceiptHead.
	directRetry, err := w.inner.Apply(item)
	if err != nil || directRetry.ReceiptHead != recovered.ReceiptHead {
		t.Fatalf("direct exact retry mismatch: %+v %v (want head %s)", directRetry, err, recovered.ReceiptHead)
	}

	// Outbox Reconcile after StatusResolved returns recorded Original.
	outboxRetry, err := o.Reconcile(tenant, item.OperationID, w.inner)
	if err != nil || outboxRetry.ReceiptHead != recovered.ReceiptHead {
		t.Fatalf("outbox retry mismatch: %+v %v", outboxRetry, err)
	}
}

func TestAccordAuthorityConflictDetection(t *testing.T) {
	w, ev := newAccordWorld(t, false)
	o := testOutbox(t)

	b1 := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
	first := w.apply(t, o, w.sre, "shared-req", b1)
	if first.ReceiptHead == "" {
		t.Fatal("missing receipt head")
	}

	// Different terminal bundle for the same AccordID under a new RequestID.
	b2 := w.newDecidedBundle(t, 10, 25, "canary-rollout", &ev)
	conflicting := w.buildItem(t, w.sre, "shared-req-2", b2)
	got, err := w.inner.Apply(conflicting)
	if !errors.Is(err, nex.ErrOperationConflict) || got.Kind != ResultConflict || got.Definitive {
		t.Fatalf("expected ResultConflict / ErrOperationConflict, got %+v %v", got, err)
	}

	// Outbox records StatusConflict terminally when applying conflicting bundle from another outbox.
	o2 := testOutbox(t)
	if err := o2.Enqueue(conflicting); err != nil {
		t.Fatal(err)
	}
	if _, err := o2.Reconcile(tenant, conflicting.OperationID, w.inner); !errors.Is(err, nex.ErrOperationConflict) {
		t.Fatalf("expected ErrOperationConflict on Reconcile, got %v", err)
	}
	rec, err := o2.Get(tenant, conflicting.OperationID)
	if err != nil || rec.Status != StatusConflict {
		t.Fatalf("expected StatusConflict, got %+v %v", rec, err)
	}
	if _, err := o2.Reconcile(tenant, conflicting.OperationID, w.inner); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected terminal ErrConflict on second Reconcile, got %v", err)
	}
}

func TestAccordAuthorityForeignTenantAndFailClosedConfig(t *testing.T) {
	w, ev := newAccordWorld(t, false)
	o := testOutbox(t)

	valid := w.enqueue(t, o, w.sre, "cfg-accord", w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev))

	// 1. Tenant mismatch on Apply and View.
	cross := valid
	cross.Tenant = "other-tenant"
	if resp, err := w.inner.Apply(cross); !errors.Is(err, ErrTenant) || resp.Kind != ResultRefused || resp.Definitive {
		t.Fatalf("expected non-definitive ErrTenant, got %+v %v", resp, err)
	}
	if _, err := w.inner.View("other-tenant", w.id); !errors.Is(err, ErrTenant) {
		t.Fatalf("expected View ErrTenant, got %v", err)
	}

	// 2. Wrong Kind -> Definitive ErrItem.
	wrongKind := valid
	wrongKind.Kind = KindProtocol
	if resp, err := w.inner.Apply(wrongKind); !errors.Is(err, ErrItem) || resp.Kind != ResultRefused || !resp.Definitive {
		t.Fatalf("expected definitive ErrItem on wrong kind, got %+v %v", resp, err)
	}

	// 3. Foreign AgreementID / OperationID -> Definitive ErrForeign.
	foreignAg := valid
	foreignAg.AgreementID = "other-agreement"
	if resp, err := w.inner.Apply(foreignAg); !errors.Is(err, ErrForeign) || resp.Kind != ResultRefused || !resp.Definitive {
		t.Fatalf("expected definitive ErrForeign on AgreementID mismatch, got %+v %v", resp, err)
	}
	foreignOp := valid
	foreignOp.OperationID = "other-op"
	if resp, err := w.inner.Apply(foreignOp); !errors.Is(err, ErrForeign) || resp.Kind != ResultRefused || !resp.Definitive {
		t.Fatalf("expected definitive ErrForeign on OperationID mismatch, got %+v %v", resp, err)
	}

	// 4. Nil Store -> Fail closed, non-definitive, do not consume DropNext.
	nilStoreAuth := &AccordAuthority{Tenant: tenant, Store: nil, DropNext: true}
	if resp, err := nilStoreAuth.Apply(valid); !errors.Is(err, ErrItem) || resp.Kind != ResultRefused || resp.Definitive {
		t.Fatalf("expected non-definitive ErrItem for nil Store, got %+v %v", resp, err)
	}
	if !nilStoreAuth.DropNext {
		t.Fatal("nil Store check consumed DropNext")
	}
	if _, err := nilStoreAuth.View(tenant, w.id); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for nil Store View, got %v", err)
	}

	// 5. Nil Receiver -> Fail closed without panic.
	var nilAuth *AccordAuthority
	if resp, err := nilAuth.Apply(valid); !errors.Is(err, ErrItem) || resp.Kind != ResultRefused {
		t.Fatalf("expected ErrItem for nil receiver Apply, got %+v %v", resp, err)
	}
	if _, err := nilAuth.View(tenant, w.id); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for nil receiver View, got %v", err)
	}
}

func TestAccordAuthorityRefusalClassification(t *testing.T) {
	w, ev := newAccordWorld(t, false)
	o := testOutbox(t)

	// Non-definitive unit checks.
	if resp, err := classifyAccord(AuthenticatedResponse{}, "", "", "", nex.ErrPublicAccordV3Phase); !errors.Is(err, nex.ErrPublicAccordV3Phase) || resp.Kind != ResultRefused || resp.Definitive {
		t.Fatalf("expected non-definitive ErrPublicAccordV3Phase, got %+v %v", resp, err)
	}
	if resp, err := classifyAccord(AuthenticatedResponse{}, "", "", "", nex.ErrAccordEvidence); !errors.Is(err, nex.ErrAccordEvidence) || resp.Kind != ResultRefused || resp.Definitive {
		t.Fatalf("expected non-definitive ErrAccordEvidence, got %+v %v", resp, err)
	}
	if resp, err := classifyAccord(AuthenticatedResponse{}, "", "", "", nex.ErrSoDContextMissingV3); !errors.Is(err, nex.ErrSoDContextMissingV3) || resp.Kind != ResultRefused || resp.Definitive {
		t.Fatalf("expected non-definitive ErrSoDContextMissingV3, got %+v %v", resp, err)
	}
	if resp, err := classifyAccord(AuthenticatedResponse{}, "", "", "", fmt.Errorf("%w: dir sync", nex.ErrCommitUncertain)); resp.Kind != ResultUncertain || resp.Definitive || !errors.Is(err, nex.ErrCommitUncertain) {
		t.Fatalf("expected ResultUncertain for ErrCommitUncertain, got %+v %v", resp, err)
	}

	assertDefinitive := func(name string, item OutboundItem, wantErr error) {
		t.Helper()
		if err := o.Enqueue(item); err != nil {
			t.Fatalf("%s Enqueue: %v", name, err)
		}
		resp, err := o.Reconcile(tenant, item.OperationID, w.inner)
		if err == nil || (wantErr != nil && !errors.Is(err, wantErr)) {
			t.Fatalf("%s: got err=%v, want %v (resp=%+v)", name, err, wantErr, resp)
		}
		if resp.Kind != ResultRefused || !resp.Definitive {
			t.Fatalf("%s: expected Definitive ResultRefused, got %+v", name, resp)
		}
		rec, gerr := o.Get(tenant, item.OperationID)
		if gerr != nil || rec.Status != StatusRefused {
			t.Fatalf("%s: expected StatusRefused, got %+v %v", name, rec, gerr)
		}
		if _, rerr := o.Reconcile(tenant, item.OperationID, w.inner); !errors.Is(rerr, ErrDefinitive) {
			t.Fatalf("%s: expected ErrDefinitive on retry, got %v", name, rerr)
		}
	}

	// 1. Tampered ballot signature inside PublicAccordV3Bundle -> ErrProtocolV3Signature.
	badSigBundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
	badSigBundle.Public.Ballots[0].Signature[0] ^= 0xff
	assertDefinitive("BadBallotSignature", w.buildItem(t, w.sre, "def-bad-sig", badSigBundle), nex.ErrProtocolV3Signature)

	// 2. Unauthorized resolver ID in PublicAccordV3Outcome -> ErrPublicAccordV3Authority.
	badResBundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
	badResBundle.Public.Outcome.ResolvedBy = w.sre.pub.ID()
	assertDefinitive("WrongResolverAuthority", w.buildItem(t, w.sre, "def-bad-resolver", badResBundle), nex.ErrPublicAccordV3Authority)

	// 3. Retired BallotPrivacy("sealed_paillier") inside PublicAccordV3Spec -> ErrPublicAccordV3Spec / ErrGovernanceRetiredPrivacy.
	retiredBundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
	retiredBundle.Public.Spec.Privacy = nex.BallotPrivacy("sealed_paillier")
	assertDefinitive("RetiredSealedPrivacy", w.buildItem(t, w.sre, "def-retired-priv", retiredBundle), nex.ErrPublicAccordV3Spec)

	// 4. V2 Generation inside V3AccordExportBundle rejected by Encode/DecodePayload as ErrItem wrapping ErrWireUnsupportedGeneration.
	v2Bundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
	v2Bundle.WireGeneration = 2
	if _, err := EncodeAccord(AccordCommandV3{AccordID: w.id, RequestID: "def-v2", Bundle: v2Bundle}, []byte{1}); !errors.Is(err, ErrItem) || !errors.Is(err, nex.ErrWireUnsupportedGeneration) {
		t.Fatalf("expected ErrItem + ErrWireUnsupportedGeneration for wire_generation=2, got %v", err)
	}
}

func TestAccordAuthorityOuterSignatureRejectsUnauthenticated(t *testing.T) {
	w, ev := newAccordWorld(t, false)
	outsider := newAccordActor(t)

	// Build an open AccordPhaseOpen bundle with zero ballots/outcomes.
	openAcc, err := nex.NewPublicAccordV3(w.spec)
	if err != nil {
		t.Fatal(err)
	}
	openBundle := nex.NewV3PublicAccordExportBundle(openAcc.Bundle())
	decidedBundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)

	assertOuterSigRejected := func(name string, bundle nex.V3AccordExportBundle, outsiderSign bool) {
		t.Helper()
		cmd := AccordCommandV3{
			AccordID:  w.id,
			RequestID: "unauth-" + name,
			Bundle:    bundle,
		}
		sig := []byte{0x01, 0x02, 0x03}
		if outsiderSign {
			var serr error
			sig, serr = SignAccordCommandV3(outsider.id, cmd)
			if serr != nil {
				t.Fatal(serr)
			}
		}
		raw, err := EncodeAccord(cmd, sig)
		if err != nil {
			t.Fatal(err)
		}
		item := OutboundItem{
			Version:      Version,
			Tenant:       tenant,
			AgreementID:  w.id,
			OperationID:  cmd.RequestID,
			Kind:         KindAccord,
			SignedObject: raw,
			Destination:  "accord-authority-1",
			CreatedAt:    time.Now().UTC(),
		}
		resp, err := w.inner.Apply(item)
		if !errors.Is(err, nex.ErrPublicAccordV3Signature) || resp.Kind != ResultRefused || !resp.Definitive {
			t.Fatalf("%s: expected definitive ErrPublicAccordV3Signature, got resp=%+v err=%v", name, resp, err)
		}
	}

	assertOuterSigRejected("open-garbage", openBundle, false)
	assertOuterSigRejected("open-outsider", openBundle, true)
	assertOuterSigRejected("decided-garbage", decidedBundle, false)
	assertOuterSigRejected("decided-outsider", decidedBundle, true)

	if _, err := w.inner.View(tenant, w.id); !errors.Is(err, nex.ErrNotFound) {
		t.Fatalf("expected unstored accord %q after rejected unauthenticated writes, got err=%v", w.id, err)
	}
}

func TestAccordAuthorityPinsStoredSpecAndRejectsSelfCertifyingHijack(t *testing.T) {
	makeAttackerDecidedBundle := func(t *testing.T, accordID string, attacker accordActor) nex.V3AccordExportBundle {
		t.Helper()
		attackerPeer := newAccordActor(t)
		atkSpec := nex.PublicAccordV3Spec{
			WireGeneration:         nex.WireGenerationV3,
			WireSchema:             nex.WireSchemaV3,
			WireKind:               nex.WireKindAccordPublicV3,
			AccordID:               accordID,
			Nonce:                  "hijack-nonce",
			Purpose:                "Hijack existing AccordID",
			Scope:                  "release/v3",
			PolicyHash:             nex.Hash("attacker-policy"),
			Privacy:                nex.BallotPrivacyPublic,
			Participants:           []nex.Public{attacker.pub, attackerPeer.pub},
			ResolveAuthorities:     []string{attacker.pub.ID()},
			Voters:                 []nex.TwoPhaseVoter{{Actor: attacker.pub.ID(), Weight: 1}, {Actor: attackerPeer.pub.ID(), Weight: 1}},
			MaxOptions:             2,
			VoteCloseAt:            100,
			ResolveByAt:            200,
			BallotMode:             nex.BallotApproval,
			MinParticipationCount:  1,
			MinParticipationWeight: 1,
			MinApprovalCount:       1,
			MinApprovalWeight:      1,
			Veto:                   nex.VetoPolicy{Mode: nex.VetoDisabled},
			TieBreak:               nex.TieBreakLowestPriority,
			GenesisOptions: []nex.AccordOption{
				{
					ID:       "attacker-wins",
					Title:    "Attacker takes over",
					Priority: 1,
					Binding: nex.OptionBinding{
						Kind:           nex.BindingDisposition,
						Disposition:    nex.DispositionContinue,
						ActionHash:     nex.Hash("atk-act"),
						ParametersHash: nex.Hash("atk-params"),
					},
				},
			},
		}
		acc, err := nex.NewPublicAccordV3(atkSpec)
		if err != nil {
			t.Fatal(err)
		}
		b, err := nex.SignPublicAccordV3Ballot(attacker.id, atkSpec, acc.ProposalStateDigest(), 1, map[string]nex.BallotPosition{"attacker-wins": nex.BallotApprove}, nex.Hash("hijack"), 10)
		if err != nil {
			t.Fatal(err)
		}
		if err := acc.CastBallot(b); err != nil {
			t.Fatal(err)
		}
		if _, err := acc.Resolve(attacker.id, nex.Hash("atk-resolve"), 20); err != nil {
			t.Fatal(err)
		}
		bundle := nex.NewV3PublicAccordExportBundle(acc.Bundle())
		if _, err := nex.VerifyV3AccordBundle(bundle, accordID, "", nex.TrustedSoDContextV3{}); err != nil {
			t.Fatalf("attacker bundle must be internally valid to prove hijack defense: %v", err)
		}
		return bundle
	}

	t.Run("OpenAccordHijackBySelfAuthoredSpecRejected", func(t *testing.T) {
		w, ev := newAccordWorld(t, false)
		o := testOutbox(t)
		attacker := newAccordActor(t)

		// 1. Legitimate participant commits an open Accord.
		openAcc, err := nex.NewPublicAccordV3(w.spec)
		if err != nil {
			t.Fatal(err)
		}
		openBundle := nex.NewV3PublicAccordExportBundle(openAcc.Bundle())
		openResp := w.apply(t, o, w.sre, "open-legit-1", openBundle)
		wantView, err := w.inner.View(tenant, w.id)
		if err != nil || wantView.Phase != string(nex.AccordPhaseOpen) || wantView.WorkOutcome != "" || wantView.Head != openResp.ReceiptHead {
			t.Fatalf("unexpected open View: %+v %v", wantView, err)
		}

		// 2. Attacker submits a self-authored valid decided bundle for the SAME AccordID signed by attacker.
		hijackBundle := makeAttackerDecidedBundle(t, w.id, attacker)
		hijackItem := w.buildItem(t, attacker, "open-hijack-1", hijackBundle)
		if err := o.Enqueue(hijackItem); err != nil {
			t.Fatal(err)
		}
		resp, err := o.Reconcile(tenant, hijackItem.OperationID, w.inner)
		if !errors.Is(err, nex.ErrAccordBinding) || resp.Kind != ResultRefused || !resp.Definitive {
			t.Fatalf("expected definitive ErrAccordBinding on open-accord hijack, got resp=%+v err=%v", resp, err)
		}
		if rec, gerr := o.Get(tenant, hijackItem.OperationID); gerr != nil || rec.Status != StatusRefused {
			t.Fatalf("expected StatusRefused on hijack outbox item, got %+v %v", rec, gerr)
		}
		if _, rerr := o.Reconcile(tenant, hijackItem.OperationID, w.inner); !errors.Is(rerr, ErrDefinitive) {
			t.Fatalf("expected ErrDefinitive on hijack retry, got %v", rerr)
		}
		// View must remain untouched.
		gotView, err := w.inner.View(tenant, w.id)
		if err != nil || gotView != wantView {
			t.Fatalf("open Accord mutated after hijack attempt: got=%+v want=%+v err=%v", gotView, wantView, err)
		}

		// 3. Attacker reusing victim's exact spec with attacker outer signature is also refused definitively.
		decidedBundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
		spoofItem := w.buildItem(t, attacker, "open-spoof-sig", decidedBundle)
		spoofResp, spoofErr := w.inner.Apply(spoofItem)
		if !errors.Is(spoofErr, nex.ErrPublicAccordV3Signature) || spoofResp.Kind != ResultRefused || !spoofResp.Definitive {
			t.Fatalf("expected definitive ErrPublicAccordV3Signature on outsider outer sig, got resp=%+v err=%v", spoofResp, spoofErr)
		}
		if gotView2, err := w.inner.View(tenant, w.id); err != nil || gotView2 != wantView {
			t.Fatalf("open Accord mutated after outsider outer-sig attempt: got=%+v want=%+v err=%v", gotView2, wantView, err)
		}

		// 4. Legitimate participant advancing the same pinned spec to decided still succeeds.
		decidedResp := w.apply(t, o, w.sre, "open-to-decided-legit", decidedBundle)
		finalView, err := w.inner.View(tenant, w.id)
		if err != nil || finalView.Phase != string(nex.AccordPhaseDecided) || finalView.WorkOutcome != "canary-rollout" || finalView.Head != decidedResp.ReceiptHead {
			t.Fatalf("legitimate open->decided progression failed: view=%+v resp=%+v err=%v", finalView, decidedResp, err)
		}
	})

	t.Run("DecidedAccordHijackBySelfAuthoredSpecRejected", func(t *testing.T) {
		w, ev := newAccordWorld(t, false)
		o := testOutbox(t)
		attacker := newAccordActor(t)

		decidedBundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
		decidedResp := w.apply(t, o, w.sre, "decided-legit-1", decidedBundle)
		wantView, err := w.inner.View(tenant, w.id)
		if err != nil || wantView.Phase != string(nex.AccordPhaseDecided) || wantView.WorkOutcome != "canary-rollout" || wantView.Head != decidedResp.ReceiptHead {
			t.Fatalf("unexpected decided View: %+v %v", wantView, err)
		}

		// Attacker self-authored spec hijack on decided Accord -> definitive ErrAccordBinding, View unchanged.
		hijackItem := w.buildItem(t, attacker, "decided-hijack-1", makeAttackerDecidedBundle(t, w.id, attacker))
		resp, err := w.inner.Apply(hijackItem)
		if !errors.Is(err, nex.ErrAccordBinding) || resp.Kind != ResultRefused || !resp.Definitive {
			t.Fatalf("expected definitive ErrAccordBinding on decided-accord hijack, got resp=%+v err=%v", resp, err)
		}
		// Attacker outer signature on victim's spec -> definitive ErrPublicAccordV3Signature, View unchanged.
		spoofItem := w.buildItem(t, attacker, "decided-spoof-sig", decidedBundle)
		spoofResp, spoofErr := w.inner.Apply(spoofItem)
		if !errors.Is(spoofErr, nex.ErrPublicAccordV3Signature) || spoofResp.Kind != ResultRefused || !spoofResp.Definitive {
			t.Fatalf("expected definitive ErrPublicAccordV3Signature, got resp=%+v err=%v", spoofResp, spoofErr)
		}
		if gotView, err := w.inner.View(tenant, w.id); err != nil || gotView != wantView {
			t.Fatalf("decided Accord mutated after hijack attempts: got=%+v want=%+v err=%v", gotView, wantView, err)
		}
	})

	t.Run("SubmittersTrustAnchorGatesCreationAndDropNextRetry", func(t *testing.T) {
		w, ev := newAccordWorld(t, false)
		o := testOutbox(t)
		deployer := newAccordActor(t) // Not in w.spec.Participants
		attacker := newAccordActor(t)
		w.inner.Submitters = []nex.Public{deployer.pub}

		openAcc, err := nex.NewPublicAccordV3(w.spec)
		if err != nil {
			t.Fatal(err)
		}
		openBundle := nex.NewV3PublicAccordExportBundle(openAcc.Bundle())

		// Unanchored self-certifying attacker and non-submitter participant are both refused before state becomes visible.
		w.inner.DropNext = true
		for name, item := range map[string]OutboundItem{
			"attacker-squat": w.buildItem(t, attacker, "sub-atk-1", makeAttackerDecidedBundle(t, w.id, attacker)),
			"non-submitter":  w.buildItem(t, w.sre, "sub-sre-1", openBundle),
		} {
			resp, err := w.inner.Apply(item)
			if !errors.Is(err, nex.ErrPublicAccordV3Signature) || resp.Kind != ResultRefused || !resp.Definitive {
				t.Fatalf("%s: expected definitive ErrPublicAccordV3Signature, got resp=%+v err=%v", name, resp, err)
			}
		}
		if !w.inner.DropNext {
			t.Fatal("rejected initial Apply consumed DropNext")
		}
		if _, err := w.inner.View(tenant, w.id); !errors.Is(err, nex.ErrNotFound) {
			t.Fatalf("expected ErrNotFound before anchored deployer write, got %v", err)
		}

		// Anchored deployer submits initial open Accord with DropNext=true (state becomes visible, response dropped).
		openItem := w.enqueue(t, o, deployer, "sub-deployer-open", openBundle)
		if _, err := o.Reconcile(tenant, openItem.OperationID, w.inner); !errors.Is(err, ErrLostResponse) {
			t.Fatalf("expected ErrLostResponse on deployer DropNext, got %v", err)
		}
		// Exact retry by deployer after state became visible must recover cleanly (not fail auth against stored Participants).
		recovered, err := o.Reconcile(tenant, openItem.OperationID, w.inner)
		if err != nil || recovered.Kind != ResultAgreement || recovered.ReceiptHead == "" {
			t.Fatalf("deployer exact retry after DropNext failed: resp=%+v err=%v", recovered, err)
		}
		if err := o.RecordVerified(tenant, openItem.OperationID, recovered, w.authority.pub, SignAuthorityResponse(w.authority.id, recovered)); err != nil {
			t.Fatalf("RecordVerified deployer retry: %v", err)
		}

		// Stored participant can now advance the pinned Accord to decided.
		decidedBundle := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
		decidedResp := w.apply(t, o, w.sre, "sub-sre-decided", decidedBundle)
		if snap, err := w.inner.View(tenant, w.id); err != nil || snap.Phase != string(nex.AccordPhaseDecided) || snap.Head != decidedResp.ReceiptHead {
			t.Fatalf("unexpected View after anchored create + participant decide: %+v %v", snap, err)
		}
	})
}

func TestAccordAuthorityFencedOwnerHandoffAndConcurrency(t *testing.T) {
	t.Run("OwnerFenceHandoff", func(t *testing.T) {
		w, ev := newAccordWorld(t, false)
		o := testOutbox(t)
		coord := &Coordinator{}
		f1, err := coord.Issue("owner-a")
		if err != nil {
			t.Fatal(err)
		}
		ownerA := BindCoordinatorOwner(coord, "owner-a", f1, w.inner)

		b1 := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
		item1 := w.enqueue(t, o, w.sre, "fence-b1", b1)
		resp1, err := ownerA.Submit(RoutingEnvelope{Item: item1, Generation: f1.Generation}, f1)
		if err != nil || resp1.ReceiptHead == "" {
			t.Fatalf("ownerA Submit failed: %+v %v", resp1, err)
		}
		if err := o.RecordVerified(tenant, item1.OperationID, resp1, w.authority.pub, SignAuthorityResponse(w.authority.id, resp1)); err != nil {
			t.Fatal(err)
		}

		// Record checkpoint head, stop admission, fence owner-a, and copy V3 store to owner-b.
		view1, err := w.inner.View(tenant, w.id)
		if err != nil {
			t.Fatal(err)
		}
		if err := coord.RecordCheckpoint(view1.Head); err != nil {
			t.Fatal(err)
		}
		o.StopAdmission()
		if _, err := coord.StopAndFence("owner-a"); err != nil {
			t.Fatal(err)
		}
		ownerA.Deactivate()

		dstDir := filepath.Join(t.TempDir(), "accords-v3-handoff")
		if err := CopyPrivateDir(w.dir, dstDir); err != nil {
			t.Fatal(err)
		}
		dstStore, err := nex.OpenAccordV3Store(dstDir, w.key)
		if err != nil {
			t.Fatal(err)
		}
		dstAuth := &AccordAuthority{Tenant: tenant, Store: dstStore}
		ownerB, err := ActivateCoordinatorReplacement(coord, ownerA, "owner-b", view1.Head, dstAuth)
		if err != nil {
			t.Fatal(err)
		}

		// Retired ownerA must fail with ErrFenced.
		if _, err := ownerA.Submit(RoutingEnvelope{Item: item1, Generation: f1.Generation}, f1); !errors.Is(err, ErrFenced) {
			t.Fatalf("fenced ownerA accepted submission: %v", err)
		}
		// ownerB presenting stale fence f1 must fail with ErrFenced.
		if _, err := ownerB.Submit(RoutingEnvelope{Item: item1, Generation: f1.Generation}, f1); !errors.Is(err, ErrFenced) {
			t.Fatalf("ownerB accepted stale fence: %v", err)
		}

		f2, err := coord.Current()
		if err != nil {
			t.Fatal(err)
		}
		retry2, err := ownerB.Submit(RoutingEnvelope{Item: item1, Generation: f2.Generation}, f2)
		if err != nil || retry2.ReceiptHead != resp1.ReceiptHead {
			t.Fatalf("ownerB exact retry failed: %+v %v (want %s)", retry2, err, resp1.ReceiptHead)
		}
		view2, err := dstAuth.View(tenant, w.id)
		if err != nil || view2.Head != resp1.ReceiptHead {
			t.Fatalf("unexpected dstAuth View after handoff: %+v %v", view2, err)
		}
	})

	t.Run("ConcurrentApplyAndViewRace", func(t *testing.T) {
		w, ev := newAccordWorld(t, false)
		b := w.newDecidedBundle(t, 10, 20, "canary-rollout", &ev)
		item := w.buildItem(t, w.sre, "race-v1", b)
		first, err := w.inner.Apply(item)
		if err != nil || first.ReceiptHead == "" {
			t.Fatalf("initial Apply: %+v %v", first, err)
		}

		const workers = 8
		var wg sync.WaitGroup
		errs := make(chan error, workers*2)
		for i := 0; i < workers; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				resp, err := w.inner.Apply(item)
				if err != nil {
					errs <- err
					return
				}
				if resp.ReceiptHead != first.ReceiptHead {
					errs <- fmt.Errorf("head mismatch: got %s want %s", resp.ReceiptHead, first.ReceiptHead)
				}
			}()
			go func() {
				defer wg.Done()
				snap, err := w.inner.View(tenant, w.id)
				if err != nil {
					errs <- err
					return
				}
				if snap.Head != first.ReceiptHead || snap.Phase != string(nex.AccordPhaseDecided) {
					errs <- fmt.Errorf("unexpected concurrent View: %+v", snap)
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	})
}

func TestAccordAuthorityMaxOptionSealedBallotAndTally(t *testing.T) {
	voter1 := newAccordActor(t)
	voter2 := newAccordActor(t)
	tallyAuth := newAccordActor(t)
	respAuth := newAccordActor(t)

	// 3072-bit Paillier (minimum enforced modulus) with 2 options produces real
	// 8-round binary CDS94 TwoPhaseSealedAccord bundles exceeding 256 KiB while
	// keeping -race test runtime comfortably within BuildBroker budgets.
	tallyKey, err := nex.NewSealedTallyKey(3072)
	if err != nil {
		t.Fatal(err)
	}

	const numOptions = 2
	opts := make([]nex.AccordOption, numOptions)
	for i := 0; i < numOptions; i++ {
		opts[i] = nex.AccordOption{
			ID:       fmt.Sprintf("opt-%02d", i),
			Title:    fmt.Sprintf("Candidate rollout plan %02d", i),
			Priority: uint32(i + 1),
			Binding: nex.OptionBinding{
				Kind:           nex.BindingDisposition,
				Disposition:    nex.DispositionContinue,
				ActionHash:     nex.Hash(fmt.Sprintf("sealed-max-act-%d", i)),
				ParametersHash: nex.Hash(fmt.Sprintf("sealed-max-param-%d", i)),
			},
		}
	}

	accordID := "accord-sealed-v3-18"
	spec := nex.TwoPhaseSealedAccordSpec{
		AccordID:                accordID,
		Nonce:                   "adapter-sealed-18-options",
		Purpose:                 "Verify 18-option 3072-bit Paillier TwoPhaseSealedAccord bundle through Outbox",
		Scope:                   "release/sealed-v3",
		PolicyHash:              nex.Hash("sealed-max-policy"),
		Participants:            []nex.Public{voter1.pub, voter2.pub, tallyAuth.pub},
		AuthorizedProposers:     []string{tallyAuth.pub.ID()},
		FreezeAuthority:         tallyAuth.pub.ID(),
		TallyAuthority:          tallyAuth.pub.ID(),
		PaillierPublicKey:       tallyKey.PublicKey(),
		Voters:                  []nex.TwoPhaseVoter{{Actor: voter1.pub.ID(), Weight: 2, DomainRoles: []string{"safety"}}, {Actor: voter2.pub.ID(), Weight: 1, DomainRoles: []string{"sre"}}},
		GenesisOptions:          opts,
		MinProposals:            0,
		MaxOptions:              numOptions,
		BallotMode:              nex.BallotSingleChoice,
		MinParticipationCount:   2,
		MinParticipationWeight:  3,
		MinApprovalCount:        2,
		MinApprovalWeight:       3,
		MinApprovalMarginWeight: 1,
		MandatoryRoles:          []nex.RoleRequirement{{Role: "safety", MinApprovals: 1, MinWeight: 2}},
		TieBreak:                nex.TieBreakLowestPriority,
	}

	acc, err := nex.NewTwoPhaseSealedAccord(spec)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := acc.FreezeProposals(tallyAuth.id, 1)
	if err != nil {
		t.Fatalf("FreezeProposals: %v", err)
	}
	freeze := &fr

	const winningOpt = "opt-01"
	castSealed := func(actor accordActor, at int64, tag string) {
		t.Helper()
		b, err := nex.EncryptTwoPhaseSealedBallot(spec, *freeze, actor.id, map[string]nex.BallotPosition{winningOpt: nex.BallotApprove}, nex.Hash(tag), at)
		if err != nil {
			t.Fatalf("EncryptTwoPhaseSealedBallot(%s): %v", tag, err)
		}
		if err := acc.CastSealedBallot(b); err != nil {
			t.Fatalf("CastSealedBallot(%s): %v", tag, err)
		}
	}
	castSealed(voter1, 10, "voter-1")
	castSealed(voter2, 11, "voter-2")

	if _, err := acc.Tally(tallyAuth.id, tallyKey, 20); err != nil {
		t.Fatalf("TwoPhaseSealedAccord.Tally: %v", err)
	}

	exportBundle := nex.NewV3TwoPhaseSealedAccordExportBundle(acc.Bundle())
	cmd := AccordCommandV3{
		AccordID:  accordID,
		RequestID: "sealed-put-18",
		Bundle:    exportBundle,
	}
	sig, err := SignAccordCommandV3(tallyAuth.id, cmd)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeAccord(cmd, sig)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("3072-bit TwoPhaseSealedAccord bundle size = %d bytes", len(raw))
	if len(raw) <= 256<<10 || len(raw) > maxAccordSealedSignedObjectBytes {
		t.Fatalf("expected 2-option sealed V3 bundle (%d bytes) in (256 KiB, %d]", len(raw), maxAccordSealedSignedObjectBytes)
	}

	outboxDir := filepath.Join(t.TempDir(), "sealed-outbox")
	outboxKey := testKey(t)
	o, err := OpenOutbox(outboxDir, outboxKey)
	if err != nil {
		t.Fatal(err)
	}
	item := OutboundItem{
		Version:      Version,
		Tenant:       tenant,
		AgreementID:  accordID,
		OperationID:  cmd.RequestID,
		Kind:         KindAccord,
		SignedObject: raw,
		Destination:  "accord-authority-sealed",
		CreatedAt:    time.Now().UTC(),
	}
	if err := o.Enqueue(item); err != nil {
		t.Fatalf("Outbox.Enqueue(%d bytes): %v", len(raw), err)
	}

	// Reopen Outbox from disk to verify persisted >512 KiB vault record passes validateStored.
	reopenedOutbox, err := OpenOutbox(outboxDir, outboxKey)
	if err != nil {
		t.Fatal(err)
	}
	if rec, err := reopenedOutbox.Get(tenant, item.OperationID); err != nil || rec.Status != StatusPending {
		t.Fatalf("reopened Outbox.Get: %+v %v", rec, err)
	}

	storeDir := filepath.Join(t.TempDir(), "sealed-accords-v3")
	store, err := nex.OpenAccordV3Store(storeDir, testKey(t))
	if err != nil {
		t.Fatal(err)
	}
	auth := &AccordAuthority{
		Tenant:   tenant,
		Store:    store,
		DropNext: true,
	}
	if _, err := reopenedOutbox.Reconcile(tenant, item.OperationID, auth); !errors.Is(err, ErrLostResponse) {
		t.Fatalf("expected ErrLostResponse on dropped response, got %v", err)
	}
	resp, err := reopenedOutbox.Reconcile(tenant, item.OperationID, auth)
	if err != nil || resp.ReceiptHead == "" {
		t.Fatalf("exact retry Reconcile: %+v %v", resp, err)
	}
	if err := reopenedOutbox.RecordVerified(tenant, item.OperationID, resp, respAuth.pub, SignAuthorityResponse(respAuth.id, resp)); err != nil {
		t.Fatal(err)
	}

	snap, err := auth.View(tenant, accordID)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Phase != string(nex.AccordPhaseDecided) || snap.WorkOutcome != winningOpt || snap.Head != resp.ReceiptHead {
		t.Fatalf("unexpected resolved ViewSnapshot: %+v", snap)
	}
	finalBundle, err := store.ExportBundle(accordID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nex.VerifyV3AccordBundle(finalBundle, accordID, resp.ReceiptHead, nex.TrustedSoDContextV3{}); err != nil {
		t.Fatalf("VerifyV3AccordBundle(2-option sealed): %v", err)
	}

	// Negative boundary checks:
	// 1) Public accord without attests exceeding maxAccordPublicSignedObjectBytes fails closed.
	oversizedPublic := AccordCommandV3{
		WireGeneration: nex.WireGenerationV3,
		WireSchema:     nex.WireSchemaV3,
		WireKind:       nex.WireKindAccordPublicV3,
		AccordID:       accordID,
		RequestID:      "oversized-public",
		Bundle: nex.NewV3PublicAccordExportBundle(nex.PublicAccordV3Bundle{
			WireGeneration: nex.WireGenerationV3,
			WireSchema:     nex.WireSchemaV3,
			WireKind:       nex.WireKindAccordPublicV3,
			Spec: nex.PublicAccordV3Spec{
				WireGeneration:     nex.WireGenerationV3,
				WireSchema:         nex.WireSchemaV3,
				WireKind:           nex.WireKindAccordPublicV3,
				AccordID:           accordID,
				Purpose:            strings.Repeat("p", maxAccordPublicSignedObjectBytes),
				Scope:              "release/v3",
				PolicyHash:         nex.Hash("pol"),
				ResolveAuthorities: []string{voter1.pub.ID()},
				MaxOptions:         1,
				BallotMode:         nex.BallotSingleChoice,
			},
		}),
	}
	if _, err := EncodeAccord(oversizedPublic, []byte{1}); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for oversized public Accord, got %v", err)
	}

	// 2) Sealed accord exceeding maxAccordSealedSignedObjectBytes fails closed before Outbox.Enqueue.
	oversizedSealedRaw := make([]byte, maxAccordSealedSignedObjectBytes+16)
	copy(oversizedSealedRaw, raw)
	if err := reopenedOutbox.Enqueue(OutboundItem{
		Version:      Version,
		Tenant:       tenant,
		AgreementID:  accordID,
		OperationID:  "oversized-sealed-v3",
		Kind:         KindAccord,
		SignedObject: oversizedSealedRaw,
		Destination:  "accord-authority-sealed",
	}); !errors.Is(err, ErrItem) {
		t.Fatalf("expected ErrItem for >maxAccordSealedSignedObjectBytes (%d bytes), got %v", len(oversizedSealedRaw), err)
	}
}
