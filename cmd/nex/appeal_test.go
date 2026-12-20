package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

func buildAppealFixture(t *testing.T) (nex.AppealCase, nex.TaskHandoffV3, nex.AppealProof, nex.OptionBinding) {
	t.Helper()
	mustID := func() (nex.Identity, nex.Public) {
		id, err := nex.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := id.Public()
		if err != nil {
			t.Fatal(err)
		}
		return id, pub
	}
	authID, authPub := mustID()
	workerID, workerPub := mustID()
	witID, witPub := mustID()
	rev1ID, rev1Pub := mustID()
	rev2ID, rev2Pub := mustID()
	resolverID, resolverPub := mustID()

	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   "cmd-appeal-proto-v3",
		Nonce:        "cmd-appeal",
		Purpose:      "Build release artifact for CLI appeal verification",
		Participants: []nex.Public{authPub, workerPub, witPub},
		Stages: []nex.StageSpec{
			{
				ID:               "build",
				Entry:            true,
				Terminal:         true,
				Kind:             nex.StageKindWork,
				AllowedWorkers:   []string{workerPub.ID()},
				AllowedWitnesses: []string{witPub.ID()},
				AllowedDeciders:  []string{authPub.ID()},
				Quorum:           &nex.WitnessQuorum{RequiredM: 1, TotalN: 1},
			},
		},
		ReviewPolicy: nex.GradedReviewPolicy{BlockOnCritical: true, MinAverageScore: 0.75},
	}
	specDigest, err := spec.Digest()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := nex.SignStageReport(workerID, nex.StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "build",
		WorkerID:    workerPub.ID(),
		ModelFamily: "gemini",
		Digest:      nex.Hash("release-bin"),
		Summary:     "built release binary",
		SubmittedAt: 1700000010,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := nex.ComputeReviewChallengeDigest(spec, "build", rep.Digest)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := nex.SignGradedReview(witID, nex.GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         "build",
		TargetDigest:    rep.Digest,
		ReviewerID:      witPub.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityAdvisory,
		Approve:         true,
		Score:           0.95,
		Assessment:      "verified build",
		ChallengeDigest: ch,
	})
	if err != nil {
		t.Fatal(err)
	}
	tr := nex.ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []nex.StageExecution{
			{StageID: "build", Status: nex.QuorumAccepted, Report: &rep, Reviews: []nex.GradedReview{rev}},
		},
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(spec, tr)
	if err != nil {
		t.Fatal(err)
	}
	artDigest := nex.Hash("release-tarball")
	goalID := nex.Hash("cmd-appeal-goal")
	taskSpec := nex.TaskSpec{
		GoalID:            goalID,
		Nonce:             "cmd-appeal-task",
		Purpose:           "Produce release tarball",
		Scope:             "release/v3",
		SpecificationHash: nex.Hash("spec"),
		AcceptanceHash:    nex.Hash("accept"),
		FailurePolicyHash: nex.Hash("fail"),
		Authority:         authPub,
		Outputs:           []string{"tarball"},
		FailureOutputs:    []string{"failure"},
	}
	claim, err := nex.SignTaskClaimV3(authID, nex.TaskClaimV3{
		GoalID:             goalID,
		TaskID:             taskSpec.ID(),
		AuthorityID:        authPub.ID(),
		WorkerID:           workerPub.ID(),
		RequestID:          "claim-1",
		ProtocolID:         spec.ProtocolID,
		SpecDigest:         specDigest,
		ExpectedGeneration: 0,
		Generation:         1,
		LeaseUntilHeight:   100,
	})
	if err != nil {
		t.Fatal(err)
	}
	term, err := nex.SignTaskTerminalBindingV3(authID, nex.TaskTerminalBindingV3{
		GoalID:               goalID,
		TaskID:               taskSpec.ID(),
		AuthorityID:          authPub.ID(),
		WorkerID:             workerPub.ID(),
		ProtocolID:           spec.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     trDigest,
		Generation:           1,
		FinalizedAtHeight:    10,
		SelectedStageID:      "build",
		SelectedReportDigest: rep.Digest,
		WorkOutcome:          nex.WorkCompleted,
		ResolutionOutcome:    "accept",
		Outcome:              nex.TaskAccepted,
		ProtocolPhase:        "complete",
		Disposition:          nex.DispositionContinue,
		Manifest: &nex.EvidenceManifest{
			MethodHash: nex.Hash("method"),
			Outputs: []nex.NamedArtifact{
				{Name: "tarball", Ref: nex.ArtifactRef{Digest: artDigest, Size: 512, MediaType: "application/octet-stream"}},
			},
			Claims: []string{nex.Hash("verified")},
		},
		Artifacts:  []nex.TaskArtifact{{Slot: "tarball", Digest: artDigest}},
		ReasonHash: nex.Hash("accept-build"),
	})
	if err != nil {
		t.Fatal(err)
	}
	handoff, err := nex.BuildTaskHandoffV3(taskSpec, claim, spec, tr, term, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		t.Fatal(err)
	}

	appeal := nex.AppealCase{
		Nonce:        "checksum-dispute",
		Dispute:      "Rollback checksum was missing from the release tarball.",
		TaskID:       handoff.Task.ID(),
		ResultHash:   nex.Hash(handoff.Result),
		ArtifactSlot: "tarball",
		Panel: []nex.AppealReviewer{
			{Identity: rev1Pub},
			{Identity: rev2Pub},
		},
		Resolver:    resolverPub,
		Rules:       nex.AppealRules{Quorum: 2, MinWinningVotes: 2},
		VoteCloseAt: 20,
		ResolveByAt: 30,
	}
	accSpec, err := nex.BuildAppealAccordSpec(appeal, handoff)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := nex.NewPublicAccordV3(accSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acc.AttestEvidence(resolverID, nex.AttestPayload{EvidenceID: nex.AppealHandoffEvidence, HandoffV3: &handoff}, 1); err != nil {
		t.Fatal(err)
	}
	rText1 := "Checksum verified missing; remand required."
	rText2 := "Confirmed rollback checksum must be reissued."
	cast := func(who nex.Identity, rationale string, at int64) {
		b, err := nex.SignPublicAccordV3Ballot(who, accSpec, acc.ProposalStateDigest(), 1, map[string]nex.BallotPosition{nex.AppealRemand: nex.BallotApprove}, nex.AppealRationaleHash(rationale), at)
		if err != nil {
			t.Fatal(err)
		}
		if err := acc.CastBallot(b); err != nil {
			t.Fatal(err)
		}
	}
	cast(rev1ID, rText1, 10)
	cast(rev2ID, rText2, 11)
	if _, err := acc.Resolve(resolverID, nex.Hash("closed"), 20); err != nil {
		t.Fatal(err)
	}
	bundle := acc.Bundle()
	proof := nex.AppealProof{
		Accord: bundle,
		Rationales: map[string]string{
			rev1Pub.ID(): rText1,
			rev2Pub.ID(): rText2,
		},
	}
	var remandBinding nex.OptionBinding
	for _, opt := range accSpec.GenesisOptions {
		if opt.ID == nex.AppealRemand {
			remandBinding = opt.Binding
			break
		}
	}
	return appeal, handoff, proof, remandBinding
}

func TestRunAppealV3SpecVerifyAuthorizeAndRejectsV2(t *testing.T) {
	appeal, handoff, proof, binding := buildAppealFixture(t)
	dir := t.TempDir()

	writeJSON := func(name string, v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	casePath := writeJSON("case.json", appeal)
	handoffPath := writeJSON("handoff.json", handoff)
	proofPath := writeJSON("proof.json", proof)
	bindingPath := writeJSON("binding.json", binding)

	var specOut bytes.Buffer
	if err := runAppeal([]string{"spec", casePath, handoffPath}, nil, &specOut); err != nil {
		t.Fatalf("runAppeal spec: %v", err)
	}
	var decodedSpec nex.PublicAccordV3Spec
	if err := json.Unmarshal(specOut.Bytes(), &decodedSpec); err != nil {
		t.Fatalf("decode spec output: %v", err)
	}
	if decodedSpec.WireGeneration != nex.WireGenerationV3 || decodedSpec.WireKind != nex.WireKindAccordPublicV3 {
		t.Fatalf("unexpected spec header: %+v", decodedSpec)
	}

	type decodedAppealDecision struct {
		Accord struct {
			AccordID string
			Phase    nex.AccordPhase
			Outcome  *nex.PublicAccordV3Outcome
		} `json:"accord"`
		Votes []nex.AppealVote `json:"votes"`
	}

	var verifyOut bytes.Buffer
	if err := runAppeal([]string{"verify", casePath, proof.Accord.Outcome.Head, proofPath}, nil, &verifyOut); err != nil {
		t.Fatalf("runAppeal verify: %v", err)
	}
	var verifyRaw map[string]any
	if err := json.Unmarshal(verifyOut.Bytes(), &verifyRaw); err != nil {
		t.Fatalf("decode verify JSON: %v", err)
	}
	var verifyDecision decodedAppealDecision
	if err := json.Unmarshal(verifyOut.Bytes(), &verifyDecision); err != nil {
		t.Fatalf("decode verify projection: %v", err)
	}
	if verifyDecision.Accord.Phase != nex.AccordPhaseDecided || verifyDecision.Accord.Outcome == nil || verifyDecision.Accord.Outcome.WinningOptionID != nex.AppealRemand || len(verifyDecision.Votes) != 2 {
		t.Fatalf("unexpected verify decision: %+v", verifyDecision)
	}

	var authOut bytes.Buffer
	if err := runAppeal([]string{"authorize", casePath, proof.Accord.Outcome.Head, proofPath, bindingPath}, nil, &authOut); err != nil {
		t.Fatalf("runAppeal authorize: %v", err)
	}
	var authDecision decodedAppealDecision
	if err := json.Unmarshal(authOut.Bytes(), &authDecision); err != nil {
		t.Fatalf("decode authorize projection: %v", err)
	}
	if authDecision.Accord.Phase != nex.AccordPhaseDecided || authDecision.Accord.Outcome == nil || authDecision.Accord.Outcome.WinningOptionID != nex.AppealRemand {
		t.Fatalf("unexpected authorize decision: %+v", authDecision)
	}

	// Retired V2 handoff fixture with legacy unknown fields must fail closed.
	legacyHandoffPath := filepath.Join(dir, "legacy_handoff.json")
	if err := os.WriteFile(legacyHandoffPath, []byte(`{"Task":{},"Protocol":{},"Result":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAppeal([]string{"spec", casePath, legacyHandoffPath}, nil, new(bytes.Buffer)); !errors.Is(err, nex.ErrWireUnknownField) {
		t.Fatalf("expected ErrWireUnknownField on retired V2 handoff, got %v", err)
	}
}

func TestRunAppealRejectsNonStrictWireJSON(t *testing.T) {
	appeal, handoff, proof, _ := buildAppealFixture(t)
	dir := t.TempDir()

	writeRaw := func(name string, raw []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	marshal := func(name string, v any) ([]byte, string) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw, writeRaw(name, raw)
	}

	caseRaw, casePath := marshal("case.json", appeal)
	handoffRaw, handoffPath := marshal("handoff.json", handoff)
	proofRaw, _ := marshal("proof.json", proof)

	// 1. Duplicate JSON key rejected via ErrWireDuplicateKey.
	dupCase := append([]byte(`{"nonce":"dup-1",`), caseRaw[1:]...)
	if err := runAppeal([]string{"spec", writeRaw("dup_case.json", dupCase), handoffPath}, nil, new(bytes.Buffer)); !errors.Is(err, nex.ErrWireDuplicateKey) {
		t.Fatalf("expected ErrWireDuplicateKey, got %v", err)
	}

	// 2. Case-mismatched field name rejected via ErrWireUnknownField.
	caseMismatch := bytes.Replace(handoffRaw, []byte(`"wire_generation"`), []byte(`"WIRE_GENERATION"`), 1)
	if err := runAppeal([]string{"spec", casePath, writeRaw("case_mismatch_handoff.json", caseMismatch)}, nil, new(bytes.Buffer)); !errors.Is(err, nex.ErrWireUnknownField) {
		t.Fatalf("expected ErrWireUnknownField on case-mismatched field, got %v", err)
	}

	// 3. Unsafe integer > 2^53-1 rejected via ErrWireUnsafeNumber.
	unsafeInt := bytes.Replace(handoffRaw, []byte(`"wire_generation":3`), []byte(`"wire_generation":9007199254740992`), 1)
	if err := runAppeal([]string{"spec", casePath, writeRaw("unsafe_int_handoff.json", unsafeInt)}, nil, new(bytes.Buffer)); !errors.Is(err, nex.ErrWireUnsafeNumber) {
		t.Fatalf("expected ErrWireUnsafeNumber, got %v", err)
	}

	// 4. UTF-8 BOM prefix rejected via ErrWireInvalidUTF8.
	bomCase := append([]byte{0xEF, 0xBB, 0xBF}, caseRaw...)
	if err := runAppeal([]string{"spec", writeRaw("bom_case.json", bomCase), handoffPath}, nil, new(bytes.Buffer)); !errors.Is(err, nex.ErrWireInvalidUTF8) {
		t.Fatalf("expected ErrWireInvalidUTF8 on BOM, got %v", err)
	}

	// 5. \u0000 escape inside string rejected via ErrWireInvalidUTF8.
	nulProof := bytes.Replace(proofRaw, []byte(proof.Accord.Spec.AccordID), []byte(proof.Accord.Spec.AccordID+`\u0000`), 1)
	if err := runAppeal([]string{"verify", casePath, proof.Accord.Outcome.Head, writeRaw("nul_proof.json", nulProof)}, nil, new(bytes.Buffer)); !errors.Is(err, nex.ErrWireInvalidUTF8) {
		t.Fatalf("expected ErrWireInvalidUTF8 on \\u0000 escape, got %v", err)
	}

	// 6. Explicit null for required non-pointer struct rejected via ErrWireNullValue.
	nullProof := []byte(`{"accord":null,"rationales":{}}`)
	if err := runAppeal([]string{"verify", casePath, proof.Accord.Outcome.Head, writeRaw("null_proof.json", nullProof)}, nil, new(bytes.Buffer)); !errors.Is(err, nex.ErrWireNullValue) {
		t.Fatalf("expected ErrWireNullValue on explicit null struct, got %v", err)
	}
}
