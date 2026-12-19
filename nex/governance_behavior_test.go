package nex

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

// Self-contained test helpers (zero dependency on legacy V2 *_test.go files so
// these behavioral tests remain durable across V2 retirement).

type govV3Actor struct {
	id  Identity
	pub Public
}

func govV3NewActor(t *testing.T) govV3Actor {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("Public: %v", err)
	}
	return govV3Actor{id: id, pub: pub}
}

func govV3RandKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return k
}

var (
	govV3SealedKeyOnce sync.Once
	govV3SealedKey     *SealedTallyKey
	govV3SealedKeyErr  error

	govV3ThreshOnce   sync.Once
	govV3ThreshAuths  []govV3Actor
	govV3ThreshPK     *he.ThresholdPublicKey
	govV3ThreshShares []*he.ThresholdKeyShare
	govV3ThreshRoster []ThresholdAuthority
	govV3ThreshErr    error
)

func govV3SharedSealedKey(t *testing.T) *SealedTallyKey {
	t.Helper()
	govV3SealedKeyOnce.Do(func() {
		govV3SealedKey, govV3SealedKeyErr = NewSealedTallyKey(he.DefaultPaillierBits)
	})
	if govV3SealedKeyErr != nil {
		t.Fatalf("NewSealedTallyKey: %v", govV3SealedKeyErr)
	}
	return govV3SealedKey
}

func govV3SharedThreshold2of3(t *testing.T) ([]govV3Actor, *he.ThresholdPublicKey, []*he.ThresholdKeyShare, []ThresholdAuthority) {
	t.Helper()
	govV3ThreshOnce.Do(func() {
		pk, shares, err := he.GenerateThresholdKey(he.ThresholdParams{
			Bits:      he.DefaultThresholdPaillierBits,
			Threshold: 2,
			Total:     3,
		})
		if err != nil {
			govV3ThreshErr = err
			return
		}
		auths := make([]govV3Actor, 3)
		roster := make([]ThresholdAuthority, 3)
		for i := 0; i < 3; i++ {
			id, err := NewIdentity()
			if err != nil {
				govV3ThreshErr = err
				return
			}
			pub, err := id.Public()
			if err != nil {
				govV3ThreshErr = err
				return
			}
			auths[i] = govV3Actor{id: id, pub: pub}
			roster[i] = ThresholdAuthority{
				Index:  shares[i].Index,
				Actor:  pub.ID(),
				Public: pub,
			}
		}
		govV3ThreshAuths = auths
		govV3ThreshPK = pk
		govV3ThreshShares = shares
		govV3ThreshRoster = roster
	})
	if govV3ThreshErr != nil {
		t.Fatalf("GenerateThresholdKey(2048,2,3): %v", govV3ThreshErr)
	}
	return govV3ThreshAuths, govV3ThreshPK, govV3ThreshShares, govV3ThreshRoster
}

type govV3TaskArtifactFixture struct {
	auth         govV3Actor
	worker       govV3Actor
	wit1         govV3Actor
	wit2         govV3Actor
	goalID       string
	taskSpec     TaskSpec
	specV3       ProtocolSpecV3
	successorV3  ProtocolSpecV3
	claimV3      TaskClaimV3
	transcript   ProtocolV3Transcript
	terminalV3   TaskTerminalBindingV3
	sodProof     *CausalSoDProofBundle
	sodCtx       TrustedSoDContextV3
	handoffV3    TaskHandoffV3
	protoBundle  ProtocolV3EvidenceBundle
	terminalHead string
}

func govV3BuildNativeTaskFixture(t *testing.T, protocolID string, outcome TaskOutcome, withDissent bool, withCausalSoD bool) govV3TaskArtifactFixture {
	t.Helper()
	auth := govV3NewActor(t)
	worker := govV3NewActor(t)
	wit1 := govV3NewActor(t)
	wit2 := govV3NewActor(t)

	var sodGraph *CausalSoDGraph
	var sodPolicy CausalSoDPolicy
	var sodPolicyDigest string
	var sodValidator SoDValidator
	if withCausalSoD {
		sodPolicy = CausalSoDPolicy{
			RequireCrossFamilyAllStages:   true,
			RequireCrossFamilyRemediation: true,
		}
		var err error
		sodPolicyDigest, err = ComputeSoDPolicyDigest(sodPolicy)
		if err != nil {
			t.Fatalf("ComputeSoDPolicyDigest: %v", err)
		}
		sodGraph = NewEmptyCausalSoDGraph(sodPolicy)
		for _, a := range []ActorIdentity{
			{ID: worker.pub.ID(), ModelFamily: "gemini", PubKey: worker.pub.Signing},
			{ID: wit1.pub.ID(), ModelFamily: "anthropic", PubKey: wit1.pub.Signing},
			{ID: wit2.pub.ID(), ModelFamily: "openai", PubKey: wit2.pub.Signing},
		} {
			if err := sodGraph.RegisterActor(a); err != nil {
				t.Fatalf("RegisterActor: %v", err)
			}
		}
		if err := sodGraph.AddStage(StageArtifactEvent{
			StageID:    "execute",
			Generation: 1,
		}); err != nil {
			t.Fatalf("AddStage: %v", err)
		}
		sodValidator = NewCausalSoDValidator(sodGraph)
	}

	specV3 := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   protocolID,
		Purpose:      "Native V3 behavioral task execution",
		Participants: []Public{auth.pub, worker.pub, wit1.pub, wit2.pub},
		Stages: []StageSpec{
			{
				ID:               "execute",
				Entry:            true,
				Terminal:         true,
				Kind:             StageKindWork,
				AllowedWorkers:   []string{worker.pub.ID()},
				AllowedWitnesses: []string{wit1.pub.ID(), wit2.pub.ID()},
				Quorum:           &WitnessQuorum{RequiredM: 1, TotalN: 2, RequiredFamilies: 1},
			},
		},
		ReviewPolicy: GradedReviewPolicy{BlockOnCritical: true, MaxAllowedMajor: 1, MinAverageScore: 0.50},
		SoDValidator: sodValidator,
	}
	specDigest, err := specV3.Digest()
	if err != nil {
		t.Fatalf("specV3.Digest: %v", err)
	}

	successorV3 := ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   protocolID + "-succ",
		Purpose:      "Native V3 successor workflow",
		Participants: []Public{auth.pub, worker.pub, wit1.pub},
		Stages: []StageSpec{
			{ID: "deploy", Entry: true, Terminal: true, Kind: StageKindWork, AllowedWorkers: []string{worker.pub.ID()}},
		},
	}
	succDigest, err := successorV3.Digest()
	if err != nil {
		t.Fatalf("successorV3.Digest: %v", err)
	}

	// Build transcript.
	report, err := SignStageReport(worker.id, StageReport{
		ProtocolID:  specV3.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "execute",
		WorkerID:    worker.pub.ID(),
		ModelFamily: "gemini",
		Digest:      Hash("payload:" + protocolID),
		Summary:     "native v3 stage report",
		SubmittedAt: 1700000010,
	})
	if err != nil {
		t.Fatalf("SignStageReport: %v", err)
	}
	reportDigest := report.Digest
	if sodGraph != nil {
		if err := sodGraph.AdmitStageAction("execute", worker.pub.ID(), StageRoleWorker); err != nil {
			t.Fatalf("AdmitStageAction worker: %v", err)
		}
	}

	challenge, err := ComputeReviewChallengeDigest(specV3, "execute", reportDigest)
	if err != nil {
		t.Fatalf("ComputeReviewChallengeDigest: %v", err)
	}
	var reviews []GradedReview
	stageStatus := QuorumAccepted
	if outcome != TaskIncomplete {
		r1Approve := outcome == TaskAccepted
		r1Sev := SeverityAdvisory
		r1Score := 0.92
		if !r1Approve {
			r1Sev = SeverityCritical
			r1Score = 0.20
		}
		rev1, err := SignGradedReview(wit1.id, GradedReview{
			ProtocolID:      specV3.ProtocolID,
			StageID:         "execute",
			TargetDigest:    reportDigest,
			ReviewerID:      wit1.pub.ID(),
			ModelFamily:     "anthropic",
			Severity:        r1Sev,
			Approve:         r1Approve,
			Score:           r1Score,
			Assessment:      "witness-1 review",
			ChallengeDigest: challenge,
		})
		if err != nil {
			t.Fatalf("SignGradedReview 1: %v", err)
		}
		reviews = append(reviews, rev1)
		if sodGraph != nil {
			if err := sodGraph.AdmitStageAction("execute", wit1.pub.ID(), StageRoleReviewer); err != nil {
				t.Fatalf("AdmitStageAction wit1: %v", err)
			}
		}

		r2Approve := outcome == TaskAccepted && !withDissent
		r2Sev := SeverityMinor
		r2Score := 0.85
		if !r2Approve {
			if outcome == TaskRejected {
				r2Sev = SeverityCritical
				r2Score = 0.10
			} else {
				// Non-blocking or blocking dissent alongside approving witness 1.
				r2Sev = SeverityMajor
				r2Score = 0.60
			}
		}
		rev2, err := SignGradedReview(wit2.id, GradedReview{
			ProtocolID:      specV3.ProtocolID,
			StageID:         "execute",
			TargetDigest:    reportDigest,
			ReviewerID:      wit2.pub.ID(),
			ModelFamily:     "openai",
			Severity:        r2Sev,
			Approve:         r2Approve,
			Score:           r2Score,
			Assessment:      "witness-2 review",
			ChallengeDigest: challenge,
		})
		if err != nil {
			t.Fatalf("SignGradedReview 2: %v", err)
		}
		reviews = append(reviews, rev2)
		if sodGraph != nil {
			if err := sodGraph.AdmitStageAction("execute", wit2.pub.ID(), StageRoleReviewer); err != nil {
				t.Fatalf("AdmitStageAction wit2: %v", err)
			}
		}
		if outcome == TaskRejected {
			stageStatus = QuorumRejected
		}
	} else {
		stageStatus = QuorumPending
	}

	transcript := ProtocolV3Transcript{
		ProtocolID: specV3.ProtocolID,
		Stages: []StageExecution{
			{
				StageID: "execute",
				Status:  stageStatus,
				Report:  &report,
				Reviews: reviews,
			},
		},
	}
	transcriptDigest, err := ComputeProtocolV3TranscriptDigest(specV3, transcript)
	if err != nil {
		t.Fatalf("ComputeProtocolV3TranscriptDigest: %v", err)
	}

	var sodProof *CausalSoDProofBundle
	var sodCtx TrustedSoDContextV3
	if sodGraph != nil {
		b, err := sodGraph.ExportProofBundle()
		if err != nil {
			t.Fatalf("ExportProofBundle: %v", err)
		}
		sodProof = &b
		po := sodPolicy
		sodCtx = TrustedSoDContextV3{
			RequireCausalSoD:     true,
			PolicyOverride:       &po,
			ExpectedPolicyDigest: sodPolicyDigest,
		}
	}

	goalID := Hash("goal:" + protocolID)
	taskSpec := TaskSpec{
		GoalID:            goalID,
		Nonce:             "nonce-" + protocolID,
		Purpose:           "Execute native V3 task",
		Scope:             "v3/behavior",
		SpecificationHash: Hash("spec:" + protocolID),
		AcceptanceHash:    Hash("accept:" + protocolID),
		FailurePolicyHash: Hash("fail:" + protocolID),
		Authority:         auth.pub,
		Outputs:           []string{"build_out"},
		FailureOutputs:    []string{"reject_log"},
	}
	claimV3, err := SignTaskClaimV3(auth.id, TaskClaimV3{
		GoalID:             goalID,
		TaskID:             taskSpec.ID(),
		AuthorityID:        auth.pub.ID(),
		WorkerID:           worker.pub.ID(),
		RequestID:          "req-" + protocolID,
		ProtocolID:         specV3.ProtocolID,
		SpecDigest:         specDigest,
		ExpectedGeneration: 1,
		Generation:         2,
		LeaseUntilHeight:   120,
		RequireCausalSoD:   withCausalSoD,
		SoDPolicyDigest:    sodPolicyDigest,
	})
	if err != nil {
		t.Fatalf("SignTaskClaimV3: %v", err)
	}

	outArtDigest := Hash("artifact:" + protocolID)
	inArtDigest := Hash("input:" + protocolID)
	tb := TaskTerminalBindingV3{
		GoalID:               goalID,
		TaskID:               taskSpec.ID(),
		AuthorityID:          auth.pub.ID(),
		WorkerID:             worker.pub.ID(),
		ProtocolID:           specV3.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     transcriptDigest,
		Generation:           2,
		FinalizedAtHeight:    55,
		SelectedStageID:      "execute",
		SelectedReportDigest: reportDigest,
		ReasonHash:           Hash("reason:" + protocolID),
		RequireCausalSoD:     withCausalSoD,
		SoDPolicyDigest:      sodPolicyDigest,
	}
	switch outcome {
	case TaskAccepted:
		tb.Outcome = TaskAccepted
		tb.ProtocolPhase = "complete"
		tb.ResolutionOutcome = "accept"
		tb.WorkOutcome = WorkCompleted
		tb.Disposition = DispositionContinue
		tb.Manifest = &EvidenceManifest{
			MethodHash: Hash("method:" + protocolID),
			Inputs:     []NamedArtifact{{Name: "src_tree", Ref: ArtifactRef{Digest: inArtDigest, MediaType: "application/tar", Size: 2048}}},
			Outputs:    []NamedArtifact{{Name: "build_out", Ref: ArtifactRef{Digest: outArtDigest, MediaType: "application/octet-stream", Size: 512}}},
			Claims:     []string{Hash("tests_passed"), Hash("sod_verified")},
		}
		tb.Artifacts = []TaskArtifact{{Slot: "build_out", Digest: outArtDigest}}
		tb.SuccessorSpecDigests = []string{succDigest}
	case TaskRejected:
		tb.Outcome = TaskRejected
		tb.ProtocolPhase = "complete"
		tb.ResolutionOutcome = "reject"
		tb.WorkOutcome = WorkRejected
		tb.Disposition = DispositionRetry
		tb.Manifest = &EvidenceManifest{
			MethodHash: Hash("method-rej:" + protocolID),
			Outputs:    []NamedArtifact{{Name: "reject_log", Ref: ArtifactRef{Digest: outArtDigest, MediaType: "text/plain", Size: 256}}},
			Claims:     []string{Hash("audit_failed")},
		}
		tb.Artifacts = []TaskArtifact{{Slot: "reject_log", Digest: outArtDigest}}
		tb.SuccessorSpecDigests = []string{succDigest}
	case TaskIncomplete:
		tb.Outcome = TaskIncomplete
		tb.ProtocolPhase = "incomplete"
		tb.ResolutionOutcome = "incomplete"
		tb.WorkOutcome = WorkAttempted
		tb.IncompleteArtifacts = []NamedArtifact{{Name: "partial_log", Ref: ArtifactRef{Digest: outArtDigest, MediaType: "text/plain", Size: 128}}}
		tb.Artifacts = []TaskArtifact{{Slot: "partial_log", Digest: outArtDigest}}
	}

	terminalV3, err := SignTaskTerminalBindingV3(auth.id, tb)
	if err != nil {
		t.Fatalf("SignTaskTerminalBindingV3(%s): %v", outcome, err)
	}
	head, err := terminalV3.Digest()
	if err != nil {
		t.Fatalf("terminalV3.Digest: %v", err)
	}

	handoffV3, err := BuildTaskHandoffV3(taskSpec, claimV3, specV3, transcript, terminalV3, sodProof, sodCtx)
	if err != nil {
		t.Fatalf("BuildTaskHandoffV3(%s): %v", outcome, err)
	}
	protoBundle, err := BuildProtocolV3EvidenceBundle(auth.pub, specV3, transcript, terminalV3, sodProof, sodCtx)
	if err != nil {
		t.Fatalf("BuildProtocolV3EvidenceBundle(%s): %v", outcome, err)
	}

	return govV3TaskArtifactFixture{
		auth:         auth,
		worker:       worker,
		wit1:         wit1,
		wit2:         wit2,
		goalID:       goalID,
		taskSpec:     taskSpec,
		specV3:       specV3,
		successorV3:  successorV3,
		claimV3:      claimV3,
		transcript:   transcript,
		terminalV3:   terminalV3,
		sodProof:     sodProof,
		sodCtx:       sodCtx,
		handoffV3:    handoffV3,
		protoBundle:  protoBundle,
		terminalHead: head,
	}
}

// TestGovernanceBehavior_ThinNativeV3EndToEnd verifies the complete native V3
// vertical slice: V3 Task -> V3 Handoff -> PublicAccordV3 (dynamic proposals +
// freeze + V3 evidence + attributable ballots) -> Promotion to TwoPhaseSealed ->
// Sealed Tally -> Offline V3 Verification -> Native V3 Successor Authorization
// & Persistence in ProtocolV3Store + AccordV3Store.
func TestGovernanceBehavior_ThinNativeV3EndToEnd(t *testing.T) {
	t.Parallel()

	// 1. Execute native V3 task with CausalSoD and proposed successor ProtocolSpecV3.
	tfx := govV3BuildNativeTaskFixture(t, "e2e-v3-task", TaskAccepted, false, true)
	succDigest, err := tfx.successorV3.Digest()
	if err != nil {
		t.Fatalf("successorV3.Digest: %v", err)
	}

	// 2. Stage-1 Native V3 Public Accord (zero sealed provider!).
	proposer := govV3NewActor(t)
	freezer := govV3NewActor(t)
	resolver := govV3NewActor(t)
	tallyAuth := govV3NewActor(t)
	v1 := govV3NewActor(t)
	v2 := govV3NewActor(t)
	v3 := govV3NewActor(t)

	pubSpec := PublicAccordV3Spec{
		WireGeneration:         WireGenerationV3,
		WireSchema:             WireSchemaV3,
		WireKind:               WireKindAccordPublicV3,
		AccordID:               "e2e-public-stage1",
		Nonce:                  "e2e-n1",
		Purpose:                "Stage-1 public shortlist for V3 successor",
		Scope:                  "release/v3",
		PolicyHash:             Hash("e2e-policy-v3"),
		Privacy:                BallotPrivacyPublic,
		Participants:           []Public{proposer.pub, freezer.pub, resolver.pub, tallyAuth.pub, v1.pub, v2.pub, v3.pub},
		AuthorizedProposers:    []string{proposer.pub.ID()},
		AuthorizedAttesters:    []string{proposer.pub.ID()},
		FreezeAuthority:        freezer.pub.ID(),
		ResolveAuthorities:     []string{resolver.pub.ID()},
		Voters:                 []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 3, DomainRoles: []string{"security"}}, {Actor: v2.pub.ID(), Weight: 2, DomainRoles: []string{"sre"}}, {Actor: v3.pub.ID(), Weight: 1, DomainRoles: []string{"release"}}},
		Evidence:               []EvidenceSlot{{ID: "ev-task", Kind: EvidenceTaskHandoffV3, GoalID: tfx.goalID, TaskID: tfx.taskSpec.ID(), ExpectedAuthority: tfx.auth.pub.ID(), ExpectedResultHash: Hash(tfx.handoffV3.Result), RequireCausalSoD: true, ExpectedSoDPolicyHash: tfx.terminalV3.SoDPolicyDigest}},
		AllowProposals:         true,
		MinProposals:           2,
		MaxOptions:             3,
		ProposalCloseAt:        1700001000,
		VoteCloseAt:            1700002000,
		ResolveByAt:            1700003000,
		BallotMode:             BallotApproval,
		MinParticipationCount:  2,
		MinParticipationWeight: 3,
		MinApprovalWeight:      3,
		TieBreak:               TieBreakDeadlock,
	}
	pubAcc, err := NewPublicAccordV3(pubSpec)
	if err != nil {
		t.Fatalf("NewPublicAccordV3: %v", err)
	}
	pubAcc.SetTrustedSoDContext(tfx.sodCtx)

	// Attest native V3 task handoff evidence.
	if _, err := pubAcc.AttestEvidence(proposer.id, AttestPayload{EvidenceID: "ev-task", HandoffV3: &tfx.handoffV3}, 10); err != nil {
		t.Fatalf("AttestEvidence: %v", err)
	}

	// Propose 2 options (one bound directly to BindingProtocolSpecV3 for the proposed successor).
	optSucc := AccordOption{
		ID:       "opt-deploy-v3",
		Title:    "Authorize V3 successor protocol",
		Priority: 1,
		Guard: OptionGuard{
			AllOf: []EvidencePredicate{
				{EvidenceID: "ev-task", Op: GuardOutcomeIn, Outcomes: []TaskOutcome{TaskAccepted}},
				{EvidenceID: "ev-task", Op: GuardNoWitnessDissent},
			},
		},
		Binding: OptionBinding{Kind: BindingProtocolSpecV3, ProtocolSpecV3: &tfx.successorV3},
	}
	optHold := AccordOption{
		ID:       "opt-hold",
		Title:    "Hold release",
		Priority: 2,
		Binding:  OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("hold")},
	}
	if _, err := pubAcc.ProposeOption(proposer.id, optSucc, 1700000100); err != nil {
		t.Fatalf("ProposeOption 1: %v", err)
	}
	if _, err := pubAcc.ProposeOption(proposer.id, optHold, 1700000101); err != nil {
		t.Fatalf("ProposeOption 2: %v", err)
	}
	if _, err := pubAcc.FreezeProposals(freezer.id, 1700000200); err != nil {
		t.Fatalf("FreezeProposals: %v", err)
	}

	// Cast attributable public ballots.
	for i, voter := range []govV3Actor{v1, v2} {
		b, err := SignPublicAccordV3Ballot(voter.id, pubSpec, pubAcc.ProposalStateDigest(), 1, map[string]BallotPosition{
			"opt-deploy-v3": BallotApprove,
			"opt-hold":      BallotDissent,
		}, Hash("e2e-pub-rationale"), 1700000300+int64(i))
		if err != nil {
			t.Fatalf("SignPublicAccordV3Ballot %d: %v", i, err)
		}
		if err := pubAcc.CastBallot(b); err != nil {
			t.Fatalf("CastBallot %d: %v", i, err)
		}
	}
	pubOut, err := pubAcc.Resolve(resolver.id, Hash("e2e-pub-resolve"), 1700000400)
	if err != nil {
		t.Fatalf("Resolve public accord: %v", err)
	}
	if pubOut.Phase != AccordPhaseDecided || pubOut.WinningOptionID != "opt-deploy-v3" {
		t.Fatalf("public outcome = (%q, %q), want (decided, opt-deploy-v3)", pubOut.Phase, pubOut.WinningOptionID)
	}

	// 3. Stage-2 Promotion: public -> two_phase_sealed (fixed options, immediate freeze).
	sealedKey := govV3SharedSealedKey(t)
	promotedSpec, lineage, err := PreparePromotionFromPublicAccordV3(
		pubAcc.Bundle(),
		pubSpec.AccordID,
		pubOut.Head,
		tfx.sodCtx,
		PromotePublicAccordV3Request{
			TargetAccordID:         "e2e-sealed-stage2",
			CarryGuards:            true,
			TopK:                   2,
			AuthorizedAttesters:    []string{proposer.pub.ID()},
			FreezeAuthority:        freezer.pub.ID(),
			TallyAuthority:         tallyAuth.pub.ID(),
			PaillierPublicKey:      sealedKey.PublicKey(),
			BallotMode:             BallotSingleChoice,
			MinParticipationCount:  2,
			MinParticipationWeight: 3,
			MinApprovalWeight:      3,
		},
	)
	if err != nil {
		t.Fatalf("PreparePromotionFromPublicAccordV3: %v", err)
	}
	if lineage.SourceHead != pubOut.Head || !slices.Equal(lineage.FrozenOptionIDs, []string{"opt-deploy-v3", "opt-hold"}) {
		t.Fatalf("unexpected promotion lineage: %+v", lineage)
	}

	sealedAcc, freeze2, err := OpenAndFreezePromotedTwoPhaseAccord(promotedSpec, freezer.id, 1700000500)
	if err != nil {
		t.Fatalf("OpenAndFreezePromotedTwoPhaseAccord: %v", err)
	}
	sealedAcc.SetTrustedSoDContext(tfx.sodCtx)
	if _, err := sealedAcc.AttestEvidenceV3(proposer.id, AttestPayload{EvidenceID: "ev-task", HandoffV3: &tfx.handoffV3}, 20, tfx.sodCtx); err != nil {
		t.Fatalf("sealed AttestEvidenceV3: %v", err)
	}
	for i, voter := range []govV3Actor{v1, v2} {
		sb, err := EncryptTwoPhaseSealedBallot(promotedSpec, freeze2, voter.id, map[string]BallotPosition{
			"opt-deploy-v3": BallotApprove,
			"opt-hold":      BallotDissent,
		}, Hash("e2e-sealed-rat"), 1700000600+int64(i))
		if err != nil {
			t.Fatalf("EncryptTwoPhaseSealedBallot %d: %v", i, err)
		}
		if err := sealedAcc.CastSealedBallot(sb); err != nil {
			t.Fatalf("CastSealedBallot %d: %v", i, err)
		}
	}
	if _, err := sealedAcc.Tally(tallyAuth.id, sealedKey, 1700000700); err != nil {
		t.Fatalf("sealed Tally: %v", err)
	}
	sealedBundle := sealedAcc.Bundle()
	sealedHead, err := TwoPhaseSealedAccordHead(sealedBundle)
	if err != nil {
		t.Fatalf("TwoPhaseSealedAccordHead: %v", err)
	}
	exportBundle := NewV3TwoPhaseSealedAccordExportBundle(sealedBundle)

	// 4. Persist verified V3 Accord & authorize + persist V3 successor protocol!
	accordStore, err := OpenAccordV3Store(filepath.Join(t.TempDir(), "accords-v3"), govV3RandKey(t))
	if err != nil {
		t.Fatalf("OpenAccordV3Store: %v", err)
	}
	accIdx, err := accordStore.PutVerified(exportBundle, tfx.sodCtx)
	if err != nil {
		t.Fatalf("AccordV3Store.PutVerified: %v", err)
	}
	if accIdx.Phase != AccordPhaseDecided || accIdx.PromotedFromAccordID != pubSpec.AccordID || accIdx.Head != sealedHead {
		t.Fatalf("unexpected AccordV3DerivedIndex: %+v", accIdx)
	}

	protoStore, err := OpenProtocolV3Store(filepath.Join(t.TempDir(), "protos-v3"), govV3RandKey(t))
	if err != nil {
		t.Fatalf("OpenProtocolV3Store: %v", err)
	}
	createdIDs, receipt, err := CreateV3SuccessorsFromAccord(protoStore, exportBundle, promotedSpec.AccordID, sealedHead, "ev-task", tfx.sodCtx, []ProtocolSpecV3{tfx.successorV3})
	if err != nil {
		t.Fatalf("CreateV3SuccessorsFromAccord: %v", err)
	}
	if len(createdIDs) != 1 || createdIDs[0] != tfx.successorV3.ProtocolID || receipt.WinningCommitment != succDigest {
		t.Fatalf("unexpected successor creation result: ids=%v receipt=%+v", createdIDs, receipt)
	}
}

// TestGovernanceBehavior_S1_PublicAccordAndPromotion covers S1: dynamic
// proposals, freeze, attributable ballots, optional revision, margin/quorum/
// roles/evidence guards, blocking & overridable vetoes, TieBreakDeadlock,
// expiry, promotion (TopK + explicit OptionIDs + CarryGuards), and all S1 refusals.
func TestGovernanceBehavior_S1_PublicAccordAndPromotion(t *testing.T) {
	t.Parallel()

	t.Run("dynamic_proposals_revision_margin_and_refusals", func(t *testing.T) {
		p := govV3NewActor(t)
		f := govV3NewActor(t)
		r := govV3NewActor(t)
		v1 := govV3NewActor(t)
		v2 := govV3NewActor(t)
		v3 := govV3NewActor(t)

		spec := PublicAccordV3Spec{
			WireGeneration:          WireGenerationV3,
			WireSchema:              WireSchemaV3,
			WireKind:                WireKindAccordPublicV3,
			AccordID:                "s1-dynamic-rev",
			Purpose:                 "S1 dynamic proposals + ballot revision + margin",
			Scope:                   "s1",
			PolicyHash:              Hash("s1-policy"),
			Participants:            []Public{p.pub, f.pub, r.pub, v1.pub, v2.pub, v3.pub},
			AuthorizedProposers:     []string{p.pub.ID()},
			FreezeAuthority:         f.pub.ID(),
			ResolveAuthorities:      []string{r.pub.ID()},
			Voters:                  []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 3, DomainRoles: []string{"sec"}}, {Actor: v2.pub.ID(), Weight: 2, DomainRoles: []string{"sre"}}, {Actor: v3.pub.ID(), Weight: 2, DomainRoles: []string{"ops"}}},
			AllowProposals:          true,
			MinProposals:            2,
			MaxOptions:              3,
			ProposalCloseAt:         1000,
			VoteCloseAt:             2000,
			ResolveByAt:             3000,
			BallotMode:              BallotSingleChoice,
			AllowBallotRevision:     true,
			MinParticipationCount:   2,
			MinParticipationWeight:  4,
			MinApprovalWeight:       3,
			MinApprovalMarginWeight: 2,
			MandatoryRoles:          []RoleRequirement{{Role: "sec", MinApprovals: 1, MinWeight: 3}},
		}
		acc, err := NewPublicAccordV3(spec)
		if err != nil {
			t.Fatalf("NewPublicAccordV3: %v", err)
		}

		// Refusal: cannot cast ballot before proposals are frozen.
		fakeFreezeDigest := Hash("fake-freeze")
		earlyBallot, err := SignPublicAccordV3Ballot(v1.id, spec, fakeFreezeDigest, 1, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("r"), 500)
		if err != nil {
			t.Fatalf("SignPublicAccordV3Ballot early: %v", err)
		}
		if err := acc.CastBallot(earlyBallot); !errors.Is(err, ErrPublicAccordV3Phase) {
			t.Fatalf("vote before freeze got %v, want ErrPublicAccordV3Phase", err)
		}

		// Refusal: propose past ProposalCloseAt fails closed.
		if _, err := acc.ProposeOption(p.id, AccordOption{
			ID: "opt-late", Title: "Late", Priority: 1,
			Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("late")},
		}, 1000); !errors.Is(err, ErrTwoPhaseProposalWindow) {
			t.Fatalf("late proposal got %v, want ErrTwoPhaseProposalWindow", err)
		}

		// Valid proposals within window.
		optA := AccordOption{ID: "opt-a", Title: "Option A", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("a")}}
		optB := AccordOption{ID: "opt-b", Title: "Option B", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("b")}}
		if _, err := acc.ProposeOption(p.id, optA, 500); err != nil {
			t.Fatalf("ProposeOption 1: %v", err)
		}
		if _, err := acc.ProposeOption(p.id, optB, 501); err != nil {
			t.Fatalf("ProposeOption 2: %v", err)
		}
		if _, err := acc.FreezeProposals(f.id, 600); err != nil {
			t.Fatalf("FreezeProposals: %v", err)
		}

		// Refusal: propose after freeze fails closed.
		if _, err := acc.ProposeOption(p.id, AccordOption{ID: "opt-c", Title: "C", Priority: 3, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("c")}}, 601); !errors.Is(err, ErrPublicAccordV3Phase) {
			t.Fatalf("propose after freeze got %v, want ErrPublicAccordV3Phase", err)
		}

		// v1 initially approves opt-b (rev 1), then revises to opt-a (rev 2); v2 approves opt-a; v3 dissents opt-a (weight 2).
		// Final for opt-a: approve weight = 3 + 2 = 5, dissent weight = 2 -> margin = 3 >= 2, sec role met!
		psd := acc.ProposalStateDigest()
		b1r1, _ := SignPublicAccordV3Ballot(v1.id, spec, psd, 1, map[string]BallotPosition{"opt-b": BallotApprove}, Hash("r1"), 700)
		b1r2, _ := SignPublicAccordV3Ballot(v1.id, spec, psd, 2, map[string]BallotPosition{"opt-a": BallotApprove, "opt-b": BallotAbstain}, Hash("r2"), 705)
		b2, _ := SignPublicAccordV3Ballot(v2.id, spec, psd, 1, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("r3"), 710)
		b3, _ := SignPublicAccordV3Ballot(v3.id, spec, psd, 1, map[string]BallotPosition{"opt-a": BallotDissent, "opt-b": BallotApprove}, Hash("r4"), 715)
		for _, b := range []PublicAccordV3Ballot{b1r1, b1r2, b2, b3} {
			if err := acc.CastBallot(b); err != nil {
				t.Fatalf("CastBallot: %v", err)
			}
		}

		out, err := acc.Resolve(r.id, Hash("resolve-ok"), 800)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if out.Phase != AccordPhaseDecided || out.WinningOptionID != "opt-a" {
			t.Fatalf("outcome = (%q, %q), want (decided, opt-a)", out.Phase, out.WinningOptionID)
		}
		if len(out.WinningOptionDissents) != 1 || out.WinningOptionDissents[0].Actor != v3.pub.ID() {
			t.Fatalf("expected 1 attributable dissent from v3, got %+v", out.WinningOptionDissents)
		}

		// Offline verification with zero sealed provider matches live outcome.
		view, err := VerifyPublicAccordV3(acc.Bundle(), TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("VerifyPublicAccordV3: %v", err)
		}
		if view.Phase != AccordPhaseDecided || view.Head != out.Head {
			t.Fatalf("offline view mismatch: %+v vs %+v", view, out)
		}
	})

	t.Run("vetoes_blocking_and_overridable_and_equivocation_refusal", func(t *testing.T) {
		tfx := govV3BuildNativeTaskFixture(t, "s1-veto-ev", TaskAccepted, false, false)
		r := govV3NewActor(t)
		v1 := govV3NewActor(t)
		v2 := govV3NewActor(t)
		vetoer := govV3NewActor(t)

		makeSpec := func(mode VetoMode, overrideWeight uint64) PublicAccordV3Spec {
			return PublicAccordV3Spec{
				WireGeneration:     WireGenerationV3,
				WireSchema:         WireSchemaV3,
				WireKind:           WireKindAccordPublicV3,
				AccordID:           "s1-veto-" + string(mode),
				Purpose:            "Veto mode test",
				Scope:              "s1/veto",
				PolicyHash:         Hash("s1-veto-policy"),
				Participants:       []Public{r.pub, v1.pub, v2.pub, vetoer.pub},
				AuthorizedVetoers:  []string{vetoer.pub.ID()},
				ResolveAuthorities: []string{r.pub.ID()},
				Voters:             []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 3}, {Actor: v2.pub.ID(), Weight: 2}, {Actor: vetoer.pub.ID(), Weight: 1, DomainRoles: []string{"sec"}}},
				Evidence:           []EvidenceSlot{{ID: "ev1", Kind: EvidenceProtocolV3, ProtocolID: tfx.specV3.ProtocolID, ExpectedAuthority: tfx.auth.pub.ID(), ExpectedHead: tfx.terminalHead}},
				GenesisOptions: []AccordOption{
					{ID: "opt-1", Title: "Opt 1", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("o1")}},
					{ID: "opt-2", Title: "Opt 2", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("o2")}},
				},
				MaxOptions: 2,
				BallotMode: BallotSingleChoice,
				Veto: VetoPolicy{
					Mode:               mode,
					MaxVetoesPerActor:  1,
					OverrideWeight:     overrideWeight,
					RequireEvidence:    true,
					AllowedDomainRoles: []string{"sec"},
				},
			}
		}

		// Blocking veto eliminates opt-1 even though v1+v2 (weight 5) approved it.
		blockSpec := makeSpec(VetoBlocking, 0)
		accBlock, err := NewPublicAccordV3(blockSpec)
		if err != nil {
			t.Fatalf("NewPublicAccordV3 blocking: %v", err)
		}
		if _, err := accBlock.AttestEvidence(vetoer.id, AttestPayload{EvidenceID: "ev1", ProtocolV3: &tfx.protoBundle}, 5); err != nil {
			t.Fatalf("AttestEvidence: %v", err)
		}
		b1, _ := SignPublicAccordV3Ballot(v1.id, blockSpec, accBlock.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-1": BallotApprove}, Hash("b1"), 100)
		b2, _ := SignPublicAccordV3Ballot(v2.id, blockSpec, accBlock.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-1": BallotApprove}, Hash("b2"), 101)
		if err := accBlock.CastBallot(b1); err != nil {
			t.Fatalf("CastBallot b1: %v", err)
		}
		// Refusal: duplicate ballot equivocation when AllowBallotRevision == false.
		b1Dup, _ := SignPublicAccordV3Ballot(v1.id, blockSpec, accBlock.ProposalStateDigest(), 2, map[string]BallotPosition{"opt-2": BallotApprove}, Hash("b1d"), 102)
		if err := accBlock.CastBallot(b1Dup); !errors.Is(err, ErrAccordEquivocation) {
			t.Fatalf("duplicate ballot equivocation got %v, want ErrAccordEquivocation", err)
		}
		if err := accBlock.CastBallot(b2); err != nil {
			t.Fatalf("CastBallot b2: %v", err)
		}
		vt, err := SignPublicAccordV3Veto(vetoer.id, blockSpec, accBlock.ProposalStateDigest(), "opt-1", Hash("veto-reason"), []string{"ev1"}, 105)
		if err != nil {
			t.Fatalf("SignPublicAccordV3Veto: %v", err)
		}
		if err := accBlock.CastVeto(vt); err != nil {
			t.Fatalf("CastVeto: %v", err)
		}
		outBlock, err := accBlock.Resolve(r.id, Hash("res"), 110)
		if err != nil {
			t.Fatalf("Resolve blocking: %v", err)
		}
		if outBlock.Phase != AccordPhaseDeadlocked || outBlock.DeadlockReason != DeadlockAllVetoed {
			t.Fatalf("blocking veto outcome = (%q, %q), want (deadlocked, %q)", outBlock.Phase, outBlock.DeadlockReason, DeadlockAllVetoed)
		}

		// Overridable veto: approval weight 5 >= OverrideWeight 4 overrides the veto.
		ovSpec := makeSpec(VetoOverridable, 4)
		accOv, err := NewPublicAccordV3(ovSpec)
		if err != nil {
			t.Fatalf("NewPublicAccordV3 overridable: %v", err)
		}
		_, _ = accOv.AttestEvidence(vetoer.id, AttestPayload{EvidenceID: "ev1", ProtocolV3: &tfx.protoBundle}, 5)
		b1Ov, _ := SignPublicAccordV3Ballot(v1.id, ovSpec, accOv.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-1": BallotApprove}, Hash("b1"), 100)
		b2Ov, _ := SignPublicAccordV3Ballot(v2.id, ovSpec, accOv.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-1": BallotApprove}, Hash("b2"), 101)
		_ = accOv.CastBallot(b1Ov)
		_ = accOv.CastBallot(b2Ov)
		vtOv, _ := SignPublicAccordV3Veto(vetoer.id, ovSpec, accOv.ProposalStateDigest(), "opt-1", Hash("veto-reason"), []string{"ev1"}, 105)
		_ = accOv.CastVeto(vtOv)
		outOv, err := accOv.Resolve(r.id, Hash("res-ov"), 110)
		if err != nil {
			t.Fatalf("Resolve overridable: %v", err)
		}
		if outOv.Phase != AccordPhaseDecided || outOv.WinningOptionID != "opt-1" || len(outOv.WinningOptionVetoes) != 1 {
			t.Fatalf("overridable veto outcome = (%q, %q, vetoes=%d), want (decided, opt-1, 1)", outOv.Phase, outOv.WinningOptionID, len(outOv.WinningOptionVetoes))
		}
	})

	t.Run("tie_defaults_to_deadlock_expiry_and_promotion_refusals", func(t *testing.T) {
		r := govV3NewActor(t)
		f := govV3NewActor(t)
		ta := govV3NewActor(t)
		v1 := govV3NewActor(t)
		v2 := govV3NewActor(t)
		sealedKey := govV3SharedSealedKey(t)

		tieSpec := PublicAccordV3Spec{
			WireGeneration:     WireGenerationV3,
			WireSchema:         WireSchemaV3,
			WireKind:           WireKindAccordPublicV3,
			AccordID:           "s1-tie-default",
			Purpose:            "Default TieBreak must deadlock on tie",
			Scope:              "s1/tie",
			PolicyHash:         Hash("s1-tie-policy"),
			Participants:       []Public{r.pub, f.pub, ta.pub, v1.pub, v2.pub},
			ResolveAuthorities: []string{r.pub.ID()},
			Voters:             []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 2}, {Actor: v2.pub.ID(), Weight: 2}},
			GenesisOptions: []AccordOption{
				{ID: "opt-a", Title: "A", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("ta")}},
				{ID: "opt-b", Title: "B", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("tb")}},
				{ID: "opt-c", Title: "C", Priority: 3, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionRetry, ActionHash: Hash("tc")}},
			},
			MaxOptions:  3,
			ResolveByAt: 500,
			BallotMode:  BallotSingleChoice,
			// TieBreak intentionally omitted -> MUST default to TieBreakDeadlock!
		}
		accTie, err := NewPublicAccordV3(tieSpec)
		if err != nil {
			t.Fatalf("NewPublicAccordV3 tie: %v", err)
		}

		// Refusal: cannot promote an open (non-terminal) public Accord.
		if _, _, err := PreparePromotionFromPublicAccordV3(accTie.Bundle(), tieSpec.AccordID, accTie.Bundle().Spec.PolicyHash, TrustedSoDContextV3{}, PromotePublicAccordV3Request{
			TargetAccordID:    "s1-promo-open",
			TopK:              2,
			FreezeAuthority:   f.pub.ID(),
			TallyAuthority:    ta.pub.ID(),
			PaillierPublicKey: sealedKey.PublicKey(),
		}); !errors.Is(err, ErrGovernancePromotion) {
			t.Fatalf("promote open accord got %v, want ErrGovernancePromotion", err)
		}

		b1, _ := SignPublicAccordV3Ballot(v1.id, tieSpec, accTie.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("r1"), 100)
		b2, _ := SignPublicAccordV3Ballot(v2.id, tieSpec, accTie.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-b": BallotApprove}, Hash("r2"), 101)
		_ = accTie.CastBallot(b1)
		_ = accTie.CastBallot(b2)
		outTie, err := accTie.Resolve(r.id, Hash("tie-res"), 200)
		if err != nil {
			t.Fatalf("Resolve tie: %v", err)
		}
		if outTie.Phase != AccordPhaseDeadlocked || outTie.DeadlockReason != DeadlockTie || !slices.Equal(outTie.TiedOptionIDs, []string{"opt-a", "opt-b"}) {
			t.Fatalf("tie outcome = (%q, %q, %v), want (deadlocked, tie, [opt-a opt-b])", outTie.Phase, outTie.DeadlockReason, outTie.TiedOptionIDs)
		}

		// Refusal: promote with retired BallotPrivacySealedPaillier fails closed.
		if _, _, err := PreparePromotionFromPublicAccordV3(accTie.Bundle(), tieSpec.AccordID, outTie.Head, TrustedSoDContextV3{}, PromotePublicAccordV3Request{
			TargetAccordID:    "s1-promo-retired",
			TargetPrivacy:     BallotPrivacySealedPaillier,
			TopK:              2,
			FreezeAuthority:   f.pub.ID(),
			TallyAuthority:    ta.pub.ID(),
			PaillierPublicKey: sealedKey.PublicKey(),
		}); !errors.Is(err, ErrGovernanceRetiredPrivacy) {
			t.Fatalf("retired sealed_paillier promotion got %v, want ErrGovernanceRetiredPrivacy", err)
		}

		// Refusal: promote with veto enabled fails closed before any key work.
		if _, _, err := PreparePromotionFromPublicAccordV3(accTie.Bundle(), tieSpec.AccordID, outTie.Head, TrustedSoDContextV3{}, PromotePublicAccordV3Request{
			TargetAccordID: "s1-promo-veto",
			TopK:           2,
			Veto:           VetoPolicy{Mode: VetoBlocking, MaxVetoesPerActor: 1},
		}); !errors.Is(err, ErrGovernancePromotion) {
			t.Fatalf("veto carry-over promotion got %v, want ErrGovernancePromotion", err)
		}

		// Explicit OptionIDs promotion with CarryGuards=false succeeds cleanly.
		promoSpec, lin, err := PreparePromotionFromPublicAccordV3(accTie.Bundle(), tieSpec.AccordID, outTie.Head, TrustedSoDContextV3{}, PromotePublicAccordV3Request{
			TargetAccordID:    "s1-promo-explicit",
			OptionIDs:         []string{"opt-b", "opt-a"},
			CarryGuards:       false,
			FreezeAuthority:   f.pub.ID(),
			TallyAuthority:    ta.pub.ID(),
			PaillierPublicKey: sealedKey.PublicKey(),
		})
		if err != nil {
			t.Fatalf("explicit promotion: %v", err)
		}
		if !slices.Equal(lin.FrozenOptionIDs, []string{"opt-a", "opt-b"}) || len(promoSpec.GenesisOptions) != 2 {
			t.Fatalf("unexpected explicit promotion options: %+v", lin)
		}

		// Expiry path at ResolveByAt.
		expSpec := tieSpec
		expSpec.AccordID = "s1-expire"
		accExp, err := NewPublicAccordV3(expSpec)
		if err != nil {
			t.Fatalf("NewPublicAccordV3 exp: %v", err)
		}
		if _, err := accExp.Expire(r.id, Hash("early-exp"), 499); !errors.Is(err, ErrPublicAccordV3Phase) {
			t.Fatalf("early expire got %v, want ErrPublicAccordV3Phase", err)
		}
		expOut, err := accExp.Expire(r.id, Hash("expired"), 500)
		if err != nil {
			t.Fatalf("Expire: %v", err)
		}
		if expOut.Phase != AccordPhaseExpired {
			t.Fatalf("expire phase = %q, want expired", expOut.Phase)
		}
		if v, err := VerifyPublicAccordV3(accExp.Bundle(), TrustedSoDContextV3{}); err != nil || v.Phase != AccordPhaseExpired {
			t.Fatalf("VerifyPublicAccordV3 expired: view=%+v err=%v", v, err)
		}
	})
}

// TestGovernanceBehavior_S2_TwoPhaseSealedConsistency verifies S2:
// TieBreak="" -> TieBreakDeadlock, MinParticipationCount/Weight -> DeadlockNoQuorum,
// MinApprovalMarginWeight -> below_approval_margin, native V3 AttestEvidenceV3,
// and fail-closed rejection of V2 evidence & V2 BindingProtocolSpec.
func TestGovernanceBehavior_S2_TwoPhaseSealedConsistency(t *testing.T) {
	t.Parallel()
	key := govV3SharedSealedKey(t)

	runCase := func(t *testing.T, name string, minPartCount, minPartWeight, minMargin uint64, votes [][2]BallotPosition) (TwoPhaseTallyResult, TwoPhaseSealedAccordBundle) {
		t.Helper()
		f := govV3NewActor(t)
		ta := govV3NewActor(t)
		v1 := govV3NewActor(t)
		v2 := govV3NewActor(t)
		v3 := govV3NewActor(t)
		voters := []govV3Actor{v1, v2, v3}

		spec := TwoPhaseSealedAccordSpec{
			AccordID:            "s2-" + name,
			Purpose:             "S2 governance consistency",
			Scope:               "s2",
			PolicyHash:          Hash("s2-policy-" + name),
			Participants:        []Public{f.pub, ta.pub, v1.pub, v2.pub, v3.pub},
			AuthorizedProposers: []string{f.pub.ID()},
			FreezeAuthority:     f.pub.ID(),
			TallyAuthority:      ta.pub.ID(),
			PaillierPublicKey:   key.PublicKey(),
			Voters:              []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 2}, {Actor: v2.pub.ID(), Weight: 2}, {Actor: v3.pub.ID(), Weight: 1}},
			GenesisOptions: []AccordOption{
				{ID: "opt-a", Title: "A", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("s2a")}},
				{ID: "opt-b", Title: "B", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("s2b")}},
			},
			MinProposals:            0,
			MaxOptions:              2,
			BallotMode:              BallotSingleChoice,
			MinParticipationCount:   minPartCount,
			MinParticipationWeight:  minPartWeight,
			MinApprovalMarginWeight: minMargin,
			// TieBreak intentionally omitted -> MUST default to TieBreakDeadlock!
		}
		acc, err := NewTwoPhaseSealedAccord(spec)
		if err != nil {
			t.Fatalf("NewTwoPhaseSealedAccord(%s): %v", name, err)
		}
		freeze, err := acc.FreezeProposals(f.id, 100)
		if err != nil {
			t.Fatalf("FreezeProposals: %v", err)
		}
		for i, pair := range votes {
			sb, err := EncryptTwoPhaseSealedBallot(spec, freeze, voters[i].id, map[string]BallotPosition{
				"opt-a": pair[0],
				"opt-b": pair[1],
			}, Hash("s2-rat"), 200+int64(i))
			if err != nil {
				t.Fatalf("EncryptTwoPhaseSealedBallot %d: %v", i, err)
			}
			if err := acc.CastSealedBallot(sb); err != nil {
				t.Fatalf("CastSealedBallot %d: %v", i, err)
			}
		}
		tr, err := acc.Tally(ta.id, key, 300)
		if err != nil {
			t.Fatalf("Tally(%s): %v", name, err)
		}
		bundle := acc.Bundle()
		head, err := TwoPhaseSealedAccordHead(bundle)
		if err != nil {
			t.Fatalf("TwoPhaseSealedAccordHead: %v", err)
		}
		verified, err := VerifyV3AccordBundle(NewV3TwoPhaseSealedAccordExportBundle(bundle), spec.AccordID, head, TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("VerifyV3AccordBundle(%s): %v", name, err)
		}
		if verified.Decision.DeadlockReason != tr.DeadlockReason || verified.Decision.WinningOptionID != tr.WinningOptionID {
			t.Fatalf("offline decision mismatch: got (%q,%q), want (%q,%q)", verified.Decision.WinningOptionID, verified.Decision.DeadlockReason, tr.WinningOptionID, tr.DeadlockReason)
		}
		return tr, bundle
	}

	// 1. TieBreak="" defaults to TieBreakDeadlock (no longer TieBreakLexicographicID!).
	t.Run("default_tie_deadlock", func(t *testing.T) {
		tr, _ := runCase(t, "tie", 2, 0, 0, [][2]BallotPosition{
			{BallotApprove, BallotAbstain}, // v1 weight 2 -> opt-a
			{BallotAbstain, BallotApprove}, // v2 weight 2 -> opt-b
		})
		if tr.WinningOptionID != "" || tr.DeadlockReason != DeadlockTie {
			t.Fatalf("tie result = (%q, %q), want (\"\", %q)", tr.WinningOptionID, tr.DeadlockReason, DeadlockTie)
		}
	})

	// 2. MinParticipationCount / MinParticipationWeight -> DeadlockNoQuorum.
	t.Run("no_quorum_participation", func(t *testing.T) {
		tr, _ := runCase(t, "quorum", 3, 4, 0, [][2]BallotPosition{
			{BallotApprove, BallotAbstain}, // only 2 of 3 voters participated
			{BallotApprove, BallotAbstain},
		})
		if tr.WinningOptionID != "" || tr.DeadlockReason != DeadlockNoQuorum {
			t.Fatalf("no-quorum result = (%q, %q), want (\"\", %q)", tr.WinningOptionID, tr.DeadlockReason, DeadlockNoQuorum)
		}
	})

	// 3. MinApprovalMarginWeight rejects slim margin (approve=2, dissent=2 -> margin 0 < 2).
	t.Run("below_approval_margin", func(t *testing.T) {
		tr, _ := runCase(t, "margin", 2, 4, 2, [][2]BallotPosition{
			{BallotApprove, BallotDissent}, // v1: +2 a, -2 b
			{BallotDissent, BallotApprove}, // v2: -2 a, +2 b
		})
		if tr.WinningOptionID != "" || tr.DeadlockReason != DeadlockNoThresholdMet {
			t.Fatalf("margin result = (%q, %q), want (\"\", %q)", tr.WinningOptionID, tr.DeadlockReason, DeadlockNoThresholdMet)
		}
		if len(tr.OptionTallies) == 0 || !slices.Contains(tr.OptionTallies[0].DisqualificationReasons, "below_approval_margin") {
			t.Fatalf("expected below_approval_margin reason in tallies, got %+v", tr.OptionTallies)
		}
	})

	// 4. Fail-closed V2 refusals on V3 paths: V2 evidence rejected on AttestEvidenceV3;
	// V2 BindingProtocolSpec rejected on VerifyV3AccordBundle.
	t.Run("v2_refusals_on_v3_paths", func(t *testing.T) {
		f := govV3NewActor(t)
		ta := govV3NewActor(t)
		v1 := govV3NewActor(t)

		// V2 EvidenceProtocolBundle rejected by AttestEvidenceV3.
		specV2Ev := TwoPhaseSealedAccordSpec{
			AccordID:            "s2-v2-ev-refusal",
			Purpose:             "Refuse V2 evidence on AttestEvidenceV3",
			Scope:               "s2",
			Participants:        []Public{f.pub, ta.pub, v1.pub},
			AuthorizedProposers: []string{f.pub.ID()},
			FreezeAuthority:     f.pub.ID(),
			TallyAuthority:      ta.pub.ID(),
			PaillierPublicKey:   key.PublicKey(),
			Voters:              []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 1}},
			Evidence:            []EvidenceSlot{{ID: "ev-v2", Kind: EvidenceProtocolBundle, ProtocolID: Hash("p"), ExpectedAuthority: f.pub.ID(), ExpectedHead: Hash("h")}},
			GenesisOptions:      []AccordOption{{ID: "opt-a", Title: "A", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("a")}}},
			MaxOptions:          1,
			BallotMode:          BallotSingleChoice,
		}
		accV2Ev, err := NewTwoPhaseSealedAccord(specV2Ev)
		if err != nil {
			t.Fatalf("NewTwoPhaseSealedAccord: %v", err)
		}
		if _, err := accV2Ev.AttestEvidenceV3(f.id, AttestPayload{EvidenceID: "ev-v2", Protocol: &ProtocolBundle{}}, 10, TrustedSoDContextV3{}); !errors.Is(err, ErrAccordEvidence) {
			t.Fatalf("AttestEvidenceV3 with V2 payload got %v, want ErrAccordEvidence", err)
		}

		// V2 BindingProtocolSpec rejected by VerifyV3AccordBundle.
		legacySpec := ProtocolSpec{
			Version:           ProtocolVersionV2,
			Nonce:             "legacy-v2-nonce",
			Purpose:           "Legacy V2 spec",
			IntendedOutcome:   "Legacy outcome",
			Scope:             "legacy",
			SpecificationHash: Hash("legacy-spec"),
			AcceptanceHash:    Hash("legacy-accept"),
			FailurePolicyHash: Hash("legacy-fail"),
			Initiator:         f.pub.ID(),
			Participants:      []Public{f.pub, v1.pub},
			Roles:             []RoleGrant{{ID: "w1", Actor: v1.pub.ID(), Label: "worker", Scope: "legacy", Permissions: []ProtocolPermission{PermitCommit, PermitWork, PermitReturn}, ExpiresAtHeight: 90, LimitsHash: Hash("lim"), EvidenceObligation: Hash("obs")}, {ID: "d1", Actor: f.pub.ID(), Label: "decider", Scope: "legacy", Permissions: []ProtocolPermission{PermitCommit, PermitReview, PermitDecide}, ExpiresAtHeight: 90, LimitsHash: Hash("lim2"), EvidenceObligation: Hash("obs2")}},
			RequiredWitnesses: []string{f.pub.ID()},
			DissentPolicy:     "block",
			WorkByHeight:      50,
			ReturnByHeight:    90,
			Return:            ReturnRequirements{AllowedDisposition: []string{DispositionContinue}},
			MaxEvents:         16,
		}
		specV2Bind := TwoPhaseSealedAccordSpec{
			AccordID:            "s2-v2-bind-refusal",
			Purpose:             "Refuse V2 BindingProtocolSpec on VerifyV3AccordBundle",
			Scope:               "s2",
			Participants:        []Public{f.pub, ta.pub, v1.pub},
			AuthorizedProposers: []string{f.pub.ID()},
			FreezeAuthority:     f.pub.ID(),
			TallyAuthority:      ta.pub.ID(),
			PaillierPublicKey:   key.PublicKey(),
			Voters:              []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 1}},
			GenesisOptions:      []AccordOption{{ID: "opt-v2", Title: "Legacy", Priority: 1, Binding: OptionBinding{Kind: BindingProtocolSpec, ProtocolSpec: &legacySpec}}},
			MaxOptions:          1,
			BallotMode:          BallotSingleChoice,
		}
		accV2Bind, err := NewTwoPhaseSealedAccord(specV2Bind)
		if err != nil {
			t.Fatalf("NewTwoPhaseSealedAccord legacy bind: %v", err)
		}
		freeze, err := accV2Bind.FreezeProposals(f.id, 100)
		if err != nil {
			t.Fatalf("FreezeProposals: %v", err)
		}
		sb, err := EncryptTwoPhaseSealedBallot(specV2Bind, freeze, v1.id, map[string]BallotPosition{"opt-v2": BallotApprove}, Hash("v2-bind-rat"), 110)
		if err != nil {
			t.Fatalf("EncryptTwoPhaseSealedBallot legacy bind: %v", err)
		}
		_ = accV2Bind.CastSealedBallot(sb)
		if _, err := accV2Bind.Tally(ta.id, key, 120); err != nil {
			t.Fatalf("Tally: %v", err)
		}
		b := accV2Bind.Bundle()
		head, _ := TwoPhaseSealedAccordHead(b)
		if _, err := VerifyV3AccordBundle(NewV3TwoPhaseSealedAccordExportBundle(b), specV2Bind.AccordID, head, TrustedSoDContextV3{}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("VerifyV3AccordBundle with V2 BindingProtocolSpec got %v, want ErrAccordBinding", err)
		}
	})
}

// TestGovernanceBehavior_S3_ThresholdPaillierConsistency verifies S3:
// (2,3) threshold Paillier with unified governance rules (participation quorum,
// margin, TieBreakDeadlock default), VerifyV3AccordBundle + authorization, and
// refusals (<t partials, duplicate authority share, tampered tally).
func TestGovernanceBehavior_S3_ThresholdPaillierConsistency(t *testing.T) {
	t.Parallel()
	auths, pk, shares, roster := govV3SharedThreshold2of3(t)

	runThreshold := func(t *testing.T, name string, minPartCount, minMargin uint64, votes [][2]BallotPosition) (*TwoPhaseSealedAccord, TwoPhaseThresholdSnapshot, []TwoPhaseThresholdPartialDecryption, TwoPhaseThresholdAccordBundle) {
		t.Helper()
		f := govV3NewActor(t)
		v1 := govV3NewActor(t)
		v2 := govV3NewActor(t)
		voters := []govV3Actor{v1, v2}

		parts := []Public{f.pub, v1.pub, v2.pub, auths[0].pub, auths[1].pub, auths[2].pub}
		spec := TwoPhaseSealedAccordSpec{
			AccordID:             "s3-thresh-" + name,
			Purpose:              "S3 threshold Paillier governance consistency",
			Scope:                "s3",
			PolicyHash:           Hash("s3-policy-" + name),
			Participants:         parts,
			AuthorizedProposers:  []string{f.pub.ID()},
			FreezeAuthority:      f.pub.ID(),
			TallyAuthority:       auths[0].pub.ID(),
			PaillierPublicKey:    pk.NBytes(),
			ThresholdPublicKey:   pk.Clone(),
			ThresholdAuthorities: roster,
			Voters:               []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 2}, {Actor: v2.pub.ID(), Weight: 2}},
			GenesisOptions: []AccordOption{
				{ID: "opt-a", Title: "Alpha", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("s3a-" + name)}},
				{ID: "opt-b", Title: "Beta", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("s3b-" + name)}},
			},
			MinProposals:            0,
			MaxOptions:              2,
			BallotMode:              BallotSingleChoice,
			MinParticipationCount:   minPartCount,
			MinApprovalMarginWeight: minMargin,
			// TieBreak omitted -> MUST default to TieBreakDeadlock!
		}
		acc, err := NewTwoPhaseSealedAccord(spec)
		if err != nil {
			t.Fatalf("NewTwoPhaseSealedAccord(%s): %v", name, err)
		}
		freeze, err := acc.FreezeProposals(f.id, 100)
		if err != nil {
			t.Fatalf("FreezeProposals: %v", err)
		}
		for i, pair := range votes {
			sb, err := EncryptTwoPhaseSealedBallot(spec, freeze, voters[i].id, map[string]BallotPosition{
				"opt-a": pair[0],
				"opt-b": pair[1],
			}, Hash("s3-rat"), 200+int64(i))
			if err != nil {
				t.Fatalf("EncryptTwoPhaseSealedBallot %d: %v", i, err)
			}
			if err := acc.CastSealedBallot(sb); err != nil {
				t.Fatalf("CastSealedBallot %d: %v", i, err)
			}
		}
		snap, err := PrepareTwoPhaseThresholdSnapshot(acc, pk)
		if err != nil {
			t.Fatalf("PrepareTwoPhaseThresholdSnapshot: %v", err)
		}
		p0, err := ComputeTwoPhaseThresholdPartial(pk, roster, snap, auths[0].id, shares[0], 300)
		if err != nil {
			t.Fatalf("ComputeTwoPhaseThresholdPartial 0: %v", err)
		}
		p1, err := ComputeTwoPhaseThresholdPartial(pk, roster, snap, auths[1].id, shares[1], 301)
		if err != nil {
			t.Fatalf("ComputeTwoPhaseThresholdPartial 1: %v", err)
		}
		// Refusals before finalization: <t partials and duplicate share!
		if _, err := FinalizeTwoPhaseThresholdTally(acc, pk, roster, []TwoPhaseThresholdPartialDecryption{p0}, 0); !errors.Is(err, ErrThresholdQuorum) {
			t.Fatalf("<t partials got %v, want ErrThresholdQuorum", err)
		}
		if _, err := FinalizeTwoPhaseThresholdTally(acc, pk, roster, []TwoPhaseThresholdPartialDecryption{p0, p0}, 0); !errors.Is(err, ErrThresholdDuplicateShare) {
			t.Fatalf("duplicate partial got %v, want ErrThresholdDuplicateShare", err)
		}
		bundle, err := FinalizeTwoPhaseThresholdTally(acc, pk, roster, []TwoPhaseThresholdPartialDecryption{p0, p1}, 0)
		if err != nil {
			t.Fatalf("FinalizeTwoPhaseThresholdTally(%s): %v", name, err)
		}
		return acc, snap, []TwoPhaseThresholdPartialDecryption{p0, p1}, bundle
	}

	// 1. Tie defaults to DeadlockTie on threshold Paillier.
	t.Run("threshold_tie_deadlock", func(t *testing.T) {
		_, _, _, bundle := runThreshold(t, "tie", 2, 0, [][2]BallotPosition{
			{BallotApprove, BallotAbstain},
			{BallotAbstain, BallotApprove},
		})
		if bundle.ThresholdTally.WinningOptionID != "" || bundle.ThresholdTally.DeadlockReason != DeadlockTie {
			t.Fatalf("threshold tie = (%q, %q), want (\"\", tie)", bundle.ThresholdTally.WinningOptionID, bundle.ThresholdTally.DeadlockReason)
		}
		verified, err := VerifyV3AccordBundle(NewV3ThresholdAccordExportBundle(bundle), bundle.Accord.Spec.AccordID, bundle.ThresholdTally.TallyDigest, TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("VerifyV3AccordBundle threshold tie: %v", err)
		}
		if verified.Phase != AccordPhaseDeadlocked || verified.Privacy != BallotPrivacyThresholdPaillier {
			t.Fatalf("unexpected verified threshold tie result: %+v", verified)
		}
	})

	// 2. Decided threshold Accord authorizes target disposition + refuses tampered tally.
	t.Run("threshold_decided_authorize_and_tamper_refusal", func(t *testing.T) {
		_, _, _, bundle := runThreshold(t, "win", 2, 2, [][2]BallotPosition{
			{BallotApprove, BallotDissent},
			{BallotApprove, BallotDissent},
		})
		if bundle.ThresholdTally.WinningOptionID != "opt-a" {
			t.Fatalf("threshold winner = %q, want opt-a", bundle.ThresholdTally.WinningOptionID)
		}
		exp := NewV3ThresholdAccordExportBundle(bundle)
		receipt, err := AuthorizeDispositionFromV3Accord(exp, bundle.Accord.Spec.AccordID, bundle.ThresholdTally.TallyDigest, TrustedSoDContextV3{}, DispositionContinue, Hash("s3a-win"), "")
		if err != nil {
			t.Fatalf("AuthorizeDispositionFromV3Accord: %v", err)
		}
		if receipt.Privacy != BallotPrivacyThresholdPaillier || receipt.WinningOptionID != "opt-a" {
			t.Fatalf("unexpected threshold auth receipt: %+v", receipt)
		}

		// Tampered tally digest MUST fail closed.
		tampered := bundle
		tt := *bundle.ThresholdTally
		tt.WinningOptionID = "opt-b"
		tampered.ThresholdTally = &tt
		if _, err := VerifyV3AccordBundle(NewV3ThresholdAccordExportBundle(tampered), bundle.Accord.Spec.AccordID, tt.TallyDigest, TrustedSoDContextV3{}); err == nil {
			t.Fatalf("expected tampered threshold tally to fail verification")
		}
	})
}

// TestGovernanceBehavior_S4_TaskEvidenceSuccessorsAndAuth covers S4:
// - All 27 VerifiedEvidenceFact fields across Accepted, Rejected, Incomplete, Dissent
// - CausalSoD policy reconstruction + refusals (missing context, weakened override)
// - All 12 GuardOp predicates in pure EvaluateGovernance
// - Forged GovernanceEvidenceFact + wrong gate/gen scope refusals
// - Typed authorization wrappers (ProtocolSpecV3, TaskSpec, Disposition, Successors)
// - Unproposed successor refusal & read-only store non-mutation on verify/export
func TestGovernanceBehavior_S4_TaskEvidenceSuccessorsAndAuth(t *testing.T) {
	t.Parallel()

	t.Run("verified_evidence_facts_27_fields_and_sod_refusals", func(t *testing.T) {
		// Accepted with CausalSoD and non-blocking witness dissent.
		accFx := govV3BuildNativeTaskFixture(t, "s4-acc-dissent", TaskAccepted, true, true)
		res, fact, err := VerifyTaskHandoffV3(accFx.handoffV3, TaskHandoffV3Pins{
			ExpectedTaskID:     accFx.taskSpec.ID(),
			ExpectedResultHash: Hash(accFx.handoffV3.Result),
			ExpectedGoalID:     accFx.goalID,
			ExpectedAuthority:  accFx.auth.pub.ID(),
			SoDContext:         accFx.sodCtx,
		})
		if err != nil {
			t.Fatalf("VerifyTaskHandoffV3 accepted: %v", err)
		}
		// Verify ALL projected VerifiedEvidenceFact fields are populated accurately.
		if fact.Kind != EvidenceTaskHandoffV3 ||
			fact.Assurance != EvidenceFactsVerified ||
			fact.ProofHash == "" ||
			fact.GoalID != accFx.goalID ||
			fact.TaskID != accFx.taskSpec.ID() ||
			fact.ProtocolID != accFx.specV3.ProtocolID ||
			fact.AuthorityID != accFx.auth.pub.ID() ||
			fact.WorkerID != accFx.worker.pub.ID() ||
			fact.Generation != 2 ||
			fact.ProtocolHead != accFx.terminalHead ||
			fact.ResultHash != Hash(res) ||
			fact.Outcome != TaskAccepted ||
			fact.ProtocolPhase != "complete" ||
			fact.WorkOutcome != WorkCompleted ||
			fact.ResolutionOutcome != "accept" ||
			fact.Disposition != DispositionContinue ||
			len(fact.Artifacts) != 1 || fact.Artifacts[0].Slot != "build_out" ||
			len(fact.ArtifactRefs) != 1 || fact.ArtifactRefs[0].Name != "build_out" ||
			len(fact.SuccessorSpecs) != 1 ||
			!fact.HasWitnessDissent ||
			len(fact.DissentingWitnesses) != 1 ||
			len(fact.ReviewingWitnesses) != 2 ||
			len(fact.MissingWitnesses) != 0 ||
			len(fact.Participants) != 4 {
			t.Fatalf("unexpected VerifiedEvidenceFact projection: %+v", fact)
		}

		// Rejected task projection.
		rejFx := govV3BuildNativeTaskFixture(t, "s4-rej", TaskRejected, true, false)
		_, rejFact, err := VerifyTaskHandoffV3(rejFx.handoffV3, TaskHandoffV3Pins{
			ExpectedTaskID:     rejFx.taskSpec.ID(),
			ExpectedResultHash: Hash(rejFx.handoffV3.Result),
		})
		if err != nil {
			t.Fatalf("VerifyTaskHandoffV3 rejected: %v", err)
		}
		if rejFact.Outcome != TaskRejected || rejFact.ResolutionOutcome != "reject" || !rejFact.HasWitnessDissent || len(rejFact.DissentingWitnesses) != 2 {
			t.Fatalf("unexpected rejected fact: %+v", rejFact)
		}

		// Incomplete task projection.
		incFx := govV3BuildNativeTaskFixture(t, "s4-inc", TaskIncomplete, false, false)
		_, incFact, err := VerifyTaskHandoffV3(incFx.handoffV3, TaskHandoffV3Pins{
			ExpectedTaskID:     incFx.taskSpec.ID(),
			ExpectedResultHash: Hash(incFx.handoffV3.Result),
		})
		if err != nil {
			t.Fatalf("VerifyTaskHandoffV3 incomplete: %v", err)
		}
		if incFact.Outcome != TaskIncomplete || incFact.ProtocolPhase != "incomplete" || len(incFact.Artifacts) != 1 || incFact.Artifacts[0].Slot != "partial_log" || len(incFact.MissingWitnesses) != 2 {
			t.Fatalf("unexpected incomplete fact: %+v", incFact)
		}

		// Refusal: missing CausalSoD proof when RequireCausalSoD is true.
		noProof := cloneTaskHandoffV3(accFx.handoffV3)
		noProof.SoDProof = nil
		if _, _, err := VerifyTaskHandoffV3(noProof, TaskHandoffV3Pins{
			ExpectedTaskID:     accFx.taskSpec.ID(),
			ExpectedResultHash: Hash(accFx.handoffV3.Result),
			SoDContext:         TrustedSoDContextV3{RequireCausalSoD: true},
		}); !errors.Is(err, ErrSoDContextMissingV3) {
			t.Fatalf("missing SoD proof got %v, want ErrSoDContextMissingV3", err)
		}

		// Refusal: weakened SoD policy in proof rejected against trusted PolicyOverride.
		weakProof := cloneTaskHandoffV3(accFx.handoffV3)
		weakProof.SoDProof.Policy.RequireCrossFamilyAllStages = false
		if _, _, err := VerifyTaskHandoffV3(weakProof, TaskHandoffV3Pins{
			ExpectedTaskID:     accFx.taskSpec.ID(),
			ExpectedResultHash: Hash(accFx.handoffV3.Result),
			SoDContext:         accFx.sodCtx,
		}); !errors.Is(err, ErrSoDPolicyMismatchV3) {
			t.Fatalf("weakened SoD policy got %v, want ErrSoDPolicyMismatchV3", err)
		}

		// Refusal: structurally valid transcript with mismatched terminal binding digest.
		badTerm := cloneTaskHandoffV3(accFx.handoffV3)
		badTerm.Transcript.Stages[0].Reviews = badTerm.Transcript.Stages[0].Reviews[:1]
		if _, _, err := VerifyTaskHandoffV3(badTerm, TaskHandoffV3Pins{
			ExpectedTaskID:     accFx.taskSpec.ID(),
			ExpectedResultHash: Hash(accFx.handoffV3.Result),
			SoDContext:         accFx.sodCtx,
		}); !errors.Is(err, ErrTerminalBindingMismatch) {
			t.Fatalf("transcript/terminal mismatch got %v, want ErrTerminalBindingMismatch", err)
		}
	})

	t.Run("all_12_guard_predicates_and_unforgeable_evidence_facts", func(t *testing.T) {
		fx := govV3BuildNativeTaskFixture(t, "s4-guards", TaskAccepted, false, true)
		fxDis := govV3BuildNativeTaskFixture(t, "s4-guards-dis", TaskAccepted, true, false)
		scope := GovernanceEvidenceScope{GateID: "gate-s4", AuthorityID: fx.auth.pub.ID(), Purpose: "guards", ProtocolGeneration: WireGenerationV3}
		slot := EvidenceSlot{ID: "ev-main", Kind: EvidenceTaskHandoffV3, GoalID: fx.goalID, TaskID: fx.taskSpec.ID(), ExpectedAuthority: fx.auth.pub.ID(), ExpectedResultHash: Hash(fx.handoffV3.Result), RequireCausalSoD: true}
		slotDis := EvidenceSlot{ID: "ev-dis", Kind: EvidenceTaskHandoffV3, GoalID: fxDis.goalID, TaskID: fxDis.taskSpec.ID(), ExpectedAuthority: fxDis.auth.pub.ID(), ExpectedResultHash: Hash(fxDis.handoffV3.Result)}

		govFact, _, err := VerifyEvidenceAttestationV3(slot, AttestPayload{EvidenceID: "ev-main", HandoffV3: &fx.handoffV3}, fx.auth.pub.ID(), 99, scope, fx.sodCtx)
		if err != nil {
			t.Fatalf("VerifyEvidenceAttestationV3: %v", err)
		}
		govFactDis, _, err := VerifyEvidenceAttestationV3(slotDis, AttestPayload{EvidenceID: "ev-dis", HandoffV3: &fxDis.handoffV3}, fxDis.auth.pub.ID(), 99, scope, TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("VerifyEvidenceAttestationV3 dissent: %v", err)
		}

		// Refusal: V2 payload nested inside V3 slot fails closed.
		if _, _, err := VerifyEvidenceAttestationV3(slot, AttestPayload{EvidenceID: "ev-main", Handoff: &TaskHandoff{}}, fx.auth.pub.ID(), 99, scope, fx.sodCtx); !errors.Is(err, ErrAccordEvidence) {
			t.Fatalf("V2 handoff in V3 slot got %v, want ErrAccordEvidence", err)
		}

		// Refusal: forged GovernanceEvidenceFact (direct struct literal & JSON unmarshal).
		forged := GovernanceEvidenceFact{EvidenceID: "ev-main", Outcome: TaskAccepted}
		if _, err := NewGovernanceEvidenceSet(scope, forged); !errors.Is(err, ErrGovernanceUnverifiedFact) {
			t.Fatalf("forged fact literal got %v, want ErrGovernanceUnverifiedFact", err)
		}
		var unmarshaled GovernanceEvidenceFact
		if err := json.Unmarshal([]byte(`{"evidence_id":"ev-main"}`), &unmarshaled); !errors.Is(err, ErrGovernanceUnverifiedFact) {
			t.Fatalf("json.Unmarshal GovernanceEvidenceFact got %v, want ErrGovernanceUnverifiedFact", err)
		}

		// Refusal: wrong gate/generation scope fails closed.
		wrongScope := GovernanceEvidenceScope{GateID: "other-gate", AuthorityID: fx.auth.pub.ID(), Purpose: "guards", ProtocolGeneration: WireGenerationV3}
		if _, err := NewGovernanceEvidenceSet(wrongScope, govFact); !errors.Is(err, ErrGovernanceScopeMismatch) {
			t.Fatalf("wrong scope got %v, want ErrGovernanceScopeMismatch", err)
		}

		// Verify all 12 GuardOp predicates pass on verified govFact & govFactDis.
		factSet, err := NewGovernanceEvidenceSet(scope, govFact, govFactDis)
		if err != nil {
			t.Fatalf("NewGovernanceEvidenceSet: %v", err)
		}
		all12 := []GovernancePredicate{
			{EvidenceID: "ev-main", Op: GuardAttested},
			{EvidenceID: "ev-absent", Op: GuardNotAttested},
			{EvidenceID: "ev-main", Op: GuardOutcomeIn, Outcomes: []TaskOutcome{TaskAccepted}},
			{EvidenceID: "ev-main", Op: GuardArtifactSlot, Outcomes: []TaskOutcome{TaskAccepted}, Slot: "build_out", Digest: fx.terminalV3.Artifacts[0].Digest},
			{EvidenceID: "ev-main", Op: GuardNoWitnessDissent},
			{EvidenceID: "ev-dis", Op: GuardHasWitnessDissent},
			{EvidenceID: "ev-main", Op: GuardWitnessReviewed, ActorID: fx.wit1.pub.ID()},
			{EvidenceID: "ev-main", Op: GuardWitnessApproved, ActorID: fx.wit1.pub.ID()},
			{EvidenceID: "ev-main", Op: GuardParticipantPresent, ActorID: fx.worker.pub.ID()},
			{EvidenceID: "ev-main", Op: GuardAuthorityMatch, ActorID: fx.auth.pub.ID()},
			{EvidenceID: "ev-main", Op: GuardDispositionIn, Dispositions: []string{DispositionContinue}},
			{EvidenceID: "ev-main", Op: GuardMinGeneration, MinGeneration: 2},
		}
		rules := GovernanceRules{
			BallotMode:        BallotSingleChoice,
			Privacy:           BallotPrivacyPublic,
			MinApprovalWeight: 1,
			Veto:              GovernanceVetoPolicy{Mode: VetoDisabled},
			TieBreak:          TieBreakDeadlock,
		}
		opts := []GovernanceOption{{
			ID:                "opt-guarded",
			Priority:          1,
			BindingKind:       BindingDisposition,
			BindingCommitment: Hash("commit"),
			Guard:             GovernanceGuard{AllOf: all12},
		}}
		ballots := GovernanceBallotState{
			PublicVotes: []GovernancePublicVote{{Actor: fx.wit1.pub.ID(), GrantID: "g1", OptionID: "opt-guarded", Position: BallotApprove, Weight: 2}},
		}
		dec, err := EvaluateGovernance(rules, opts, ballots, factSet, scope)
		if err != nil {
			t.Fatalf("EvaluateGovernance all 12 guards: %v", err)
		}
		if dec.Phase != AccordPhaseDecided || dec.WinningOptionID != "opt-guarded" {
			t.Fatalf("all-12-guard decision = %+v, want decided opt-guarded", dec)
		}

		// Verify guard blocks option when GuardMinGeneration exceeds actual generation.
		opts[0].Guard = GovernanceGuard{AllOf: []GovernancePredicate{{EvidenceID: "ev-main", Op: GuardMinGeneration, MinGeneration: 99}}}
		decBlocked, err := EvaluateGovernance(rules, opts, ballots, factSet, scope)
		if err != nil {
			t.Fatalf("EvaluateGovernance blocked guard: %v", err)
		}
		if decBlocked.Phase != AccordPhaseDeadlocked || decBlocked.DeadlockReason != DeadlockAllDisqualifiedByEvidence {
			t.Fatalf("blocked guard decision = (%q, %q), want (deadlocked, %q)", decBlocked.Phase, decBlocked.DeadlockReason, DeadlockAllDisqualifiedByEvidence)
		}
	})

	t.Run("typed_authorizations_and_unproposed_successor_refusal", func(t *testing.T) {
		fx := govV3BuildNativeTaskFixture(t, "s4-auth", TaskAccepted, false, true)
		r := govV3NewActor(t)
		v1 := govV3NewActor(t)

		unproposedSucc := ProtocolSpecV3{
			Version:      ProtocolVersionV3,
			ProtocolID:   "s4-rogue-successor",
			Purpose:      "Unproposed successor",
			Participants: []Public{fx.auth.pub, fx.worker.pub},
			Stages:       []StageSpec{{ID: "rogue", Entry: true, Terminal: true}},
		}
		succSetCommit, err := SuccessorV3SpecsCommitment([]ProtocolSpecV3{fx.successorV3})
		if err != nil {
			t.Fatalf("SuccessorV3SpecsCommitment: %v", err)
		}

		// Build public Accord with 3 winning-capable binding types: ProtocolSpecV3, TaskSpec, Disposition(successor set).
		taskTarget := TaskSpec{
			GoalID:            fx.goalID,
			Nonce:             "authorized-next-task-nonce",
			Purpose:           "Follow-up task",
			Scope:             "s4/next",
			SpecificationHash: Hash("next-spec"),
			AcceptanceHash:    Hash("next-accept"),
			FailurePolicyHash: Hash("next-fail"),
			Authority:         fx.auth.pub,
			Outputs:           []string{"next_out"},
		}
		buildDecidedPublic := func(id string, binding OptionBinding) (V3AccordExportBundle, string) {
			sp := PublicAccordV3Spec{
				WireGeneration:     WireGenerationV3,
				WireSchema:         WireSchemaV3,
				WireKind:           WireKindAccordPublicV3,
				AccordID:           id,
				Purpose:            "S4 auth test",
				Scope:              "s4",
				PolicyHash:         Hash("s4-p-" + id),
				Participants:       []Public{r.pub, v1.pub},
				ResolveAuthorities: []string{r.pub.ID()},
				Voters:             []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 2}},
				Evidence:           []EvidenceSlot{{ID: "ev-src", Kind: EvidenceProtocolV3, ProtocolID: fx.specV3.ProtocolID, ExpectedAuthority: fx.auth.pub.ID(), ExpectedHead: fx.terminalHead, RequireCausalSoD: true}},
				GenesisOptions:     []AccordOption{{ID: "win", Title: "Win", Priority: 1, Binding: binding}},
				MaxOptions:         1,
				BallotMode:         BallotSingleChoice,
			}
			a, err := NewPublicAccordV3(sp)
			if err != nil {
				t.Fatalf("NewPublicAccordV3(%s): %v", id, err)
			}
			a.SetTrustedSoDContext(fx.sodCtx)
			if _, err := a.AttestEvidence(r.id, AttestPayload{EvidenceID: "ev-src", ProtocolV3: &fx.protoBundle}, 10); err != nil {
				t.Fatalf("AttestEvidence(%s): %v", id, err)
			}
			b, _ := SignPublicAccordV3Ballot(v1.id, sp, a.ProposalStateDigest(), 1, map[string]BallotPosition{"win": BallotApprove}, Hash("ok"), 100)
			_ = a.CastBallot(b)
			out, err := a.Resolve(r.id, Hash("res"), 110)
			if err != nil {
				t.Fatalf("Resolve(%s): %v", id, err)
			}
			return NewV3PublicAccordExportBundle(a.Bundle()), out.Head
		}

		// 1. AuthorizeProtocolV3FromAccord
		bProto, hProto := buildDecidedPublic("s4-auth-proto", OptionBinding{Kind: BindingProtocolSpecV3, ProtocolSpecV3: &fx.successorV3})
		if _, err := AuthorizeProtocolV3FromAccord(bProto, "s4-auth-proto", hProto, fx.sodCtx, fx.successorV3); err != nil {
			t.Fatalf("AuthorizeProtocolV3FromAccord: %v", err)
		}
		if _, err := AuthorizeProtocolV3FromAccord(bProto, "s4-auth-proto", hProto, fx.sodCtx, unproposedSucc); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("wrong ProtocolSpecV3 got %v, want ErrAccordBinding", err)
		}

		// 2. AuthorizeTaskFromV3Accord
		bTask, hTask := buildDecidedPublic("s4-auth-task", OptionBinding{Kind: BindingTaskSpec, TaskSpec: &taskTarget})
		if _, err := AuthorizeTaskFromV3Accord(bTask, "s4-auth-task", hTask, fx.sodCtx, taskTarget); err != nil {
			t.Fatalf("AuthorizeTaskFromV3Accord: %v", err)
		}

		// 3. AuthorizeV3SuccessorsFromAccord via BindingDisposition (proposed vs unproposed).
		bSucc, hSucc := buildDecidedPublic("s4-auth-succ", OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: succSetCommit})
		if _, err := AuthorizeV3SuccessorsFromAccord(bSucc, "s4-auth-succ", hSucc, "ev-src", fx.sodCtx, []ProtocolSpecV3{fx.successorV3}); err != nil {
			t.Fatalf("AuthorizeV3SuccessorsFromAccord proposed: %v", err)
		}
		if _, err := AuthorizeV3SuccessorsFromAccord(bSucc, "s4-auth-succ", hSucc, "ev-src", fx.sodCtx, []ProtocolSpecV3{unproposedSucc}); !errors.Is(err, ErrAccordBinding) {
			t.Fatalf("unproposed successor got %v, want ErrAccordBinding", err)
		}
	})
}

// TestGovernanceBehavior_S5_DeterminismRecoveryAndStores verifies S5:
//   - Order-independent determinism across participant/voter/option/ballot order
//   - ProtocolV3Store & AccordV3Store: fresh namespace, exact signed public bytes,
//     derived index discard + RebuildIndex without re-signing, reopen recovery,
//     interruption on each side of commit visibility, idempotent retry,
//     ErrOperationConflict on conflicting overwrite, ErrStoreProfileMissing on
//     unmarked non-empty dir, and ErrStoreProfileMismatch on V2/V4/wrong-kind marker.
func TestGovernanceBehavior_S5_DeterminismRecoveryAndStores(t *testing.T) {
	t.Parallel()

	t.Run("order_independent_determinism", func(t *testing.T) {
		r := govV3NewActor(t)
		v1 := govV3NewActor(t)
		v2 := govV3NewActor(t)
		v3 := govV3NewActor(t)

		optA := AccordOption{ID: "opt-a", Title: "Alpha", Priority: 1, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionContinue, ActionHash: Hash("oa")}}
		optB := AccordOption{ID: "opt-b", Title: "Beta", Priority: 2, Binding: OptionBinding{Kind: BindingDisposition, Disposition: DispositionHold, ActionHash: Hash("ob")}}

		// Run 1: participants, voters, options, and ballot arrivals in forward order.
		spec1 := PublicAccordV3Spec{
			WireGeneration:     WireGenerationV3,
			WireSchema:         WireSchemaV3,
			WireKind:           WireKindAccordPublicV3,
			AccordID:           "s5-det-accord",
			Purpose:            "Order-independent determinism test",
			Scope:              "s5",
			PolicyHash:         Hash("s5-policy"),
			Participants:       []Public{r.pub, v1.pub, v2.pub, v3.pub},
			ResolveAuthorities: []string{r.pub.ID()},
			Voters:             []TwoPhaseVoter{{Actor: v1.pub.ID(), Weight: 3, DomainRoles: []string{"sec", "ops"}}, {Actor: v2.pub.ID(), Weight: 2, DomainRoles: []string{"sre"}}, {Actor: v3.pub.ID(), Weight: 1}},
			GenesisOptions:     []AccordOption{optA, optB},
			MaxOptions:         2,
			BallotMode:         BallotSingleChoice,
			MinApprovalWeight:  3,
		}
		// Run 2: deliberately reversed participants, voters, domain roles, options, and ballot arrival order!
		spec2 := PublicAccordV3Spec{
			WireGeneration:     WireGenerationV3,
			WireSchema:         WireSchemaV3,
			WireKind:           WireKindAccordPublicV3,
			AccordID:           "s5-det-accord",
			Purpose:            "Order-independent determinism test",
			Scope:              "s5",
			PolicyHash:         Hash("s5-policy"),
			Participants:       []Public{v3.pub, v2.pub, v1.pub, r.pub},
			ResolveAuthorities: []string{r.pub.ID()},
			Voters:             []TwoPhaseVoter{{Actor: v3.pub.ID(), Weight: 1}, {Actor: v2.pub.ID(), Weight: 2, DomainRoles: []string{"sre"}}, {Actor: v1.pub.ID(), Weight: 3, DomainRoles: []string{"ops", "sec"}}},
			GenesisOptions:     []AccordOption{optB, optA},
			MaxOptions:         2,
			BallotMode:         BallotSingleChoice,
			MinApprovalWeight:  3,
		}

		acc1, err := NewPublicAccordV3(spec1)
		if err != nil {
			t.Fatalf("NewPublicAccordV3 1: %v", err)
		}
		acc2, err := NewPublicAccordV3(spec2)
		if err != nil {
			t.Fatalf("NewPublicAccordV3 2: %v", err)
		}
		sd1, _ := spec1.SpecDigest()
		sd2, _ := spec2.SpecDigest()
		if sd1 != sd2 {
			t.Fatalf("SpecDigest differed under permutation: %s vs %s", sd1, sd2)
		}
		if acc1.ProposalStateDigest() != acc2.ProposalStateDigest() {
			t.Fatalf("ProposalStateDigest differed under permutation: %s vs %s", acc1.ProposalStateDigest(), acc2.ProposalStateDigest())
		}

		// Sign identical ballots once, then cast in opposite orders into acc1 and acc2.
		b1, _ := SignPublicAccordV3Ballot(v1.id, spec1, acc1.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("b1"), 100)
		b2, _ := SignPublicAccordV3Ballot(v2.id, spec1, acc1.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-a": BallotApprove}, Hash("b2"), 101)
		b3, _ := SignPublicAccordV3Ballot(v3.id, spec1, acc1.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-b": BallotApprove, "opt-a": BallotDissent}, Hash("b3"), 102)

		for _, b := range []PublicAccordV3Ballot{b1, b2, b3} {
			if err := acc1.CastBallot(b); err != nil {
				t.Fatalf("acc1.CastBallot: %v", err)
			}
		}
		for _, b := range []PublicAccordV3Ballot{b3, b2, b1} {
			if err := acc2.CastBallot(b); err != nil {
				t.Fatalf("acc2.CastBallot: %v", err)
			}
		}

		out1, err := acc1.Resolve(r.id, Hash("same-reason"), 200)
		if err != nil {
			t.Fatalf("acc1.Resolve: %v", err)
		}
		out2, err := acc2.Resolve(r.id, Hash("same-reason"), 200)
		if err != nil {
			t.Fatalf("acc2.Resolve: %v", err)
		}
		if out1.Head != out2.Head || out1.OutcomeHash != out2.OutcomeHash || out1.WinningOptionID != out2.WinningOptionID || out1.WinningCommitment != out2.WinningCommitment {
			t.Fatalf("permuted runs diverged:\nout1=%+v\nout2=%+v", out1, out2)
		}
		// Cold offline verification matches both live runs.
		v1Cold, err := VerifyPublicAccordV3(acc1.Bundle(), TrustedSoDContextV3{})
		if err != nil || v1Cold.Head != out1.Head {
			t.Fatalf("cold verify 1 failed: view=%+v err=%v", v1Cold, err)
		}
		v2Cold, err := VerifyPublicAccordV3(acc2.Bundle(), TrustedSoDContextV3{})
		if err != nil || v2Cold.Head != out2.Head {
			t.Fatalf("cold verify 2 failed: view=%+v err=%v", v2Cold, err)
		}
	})

	t.Run("protocol_v3_store_recovery_rebuild_and_cutover_guards", func(t *testing.T) {
		fx := govV3BuildNativeTaskFixture(t, "s5-proto-store", TaskAccepted, false, true)
		dir := filepath.Join(t.TempDir(), "proto-v3")
		key := govV3RandKey(t)

		store, err := OpenProtocolV3Store(dir, key)
		if err != nil {
			t.Fatalf("OpenProtocolV3Store fresh: %v", err)
		}

		// Simulate pre-visibility interruption: stray temp file in dir does not corrupt store.
		if err := os.WriteFile(filepath.Join(dir, "interrupted.tmp"), []byte("partial"), 0o600); err != nil {
			t.Fatalf("write stray tmp: %v", err)
		}
		// Commit spec -> transcript -> finalize.
		if _, err := store.Create(fx.specV3); err != nil {
			t.Fatalf("Create: %v", err)
		}
		if _, err := store.RecordTranscript(fx.specV3.ProtocolID, fx.transcript, fx.sodProof, fx.sodCtx); err != nil {
			t.Fatalf("RecordTranscript: %v", err)
		}
		idx1, err := store.Finalize(fx.specV3.ProtocolID, fx.auth.pub, fx.terminalV3, fx.sodProof, fx.sodCtx)
		if err != nil {
			t.Fatalf("Finalize: %v", err)
		}
		rawSpecBefore, rawTrBefore, rawTermBefore, rawSoDBefore, err := store.ExportSignedBytes(fx.specV3.ProtocolID)
		if err != nil {
			t.Fatalf("ExportSignedBytes: %v", err)
		}

		// Post-visibility exact idempotent retry succeeds without mutating signed bytes.
		idxRetry, err := store.Finalize(fx.specV3.ProtocolID, fx.auth.pub, fx.terminalV3, fx.sodProof, fx.sodCtx)
		if err != nil {
			t.Fatalf("idempotent Finalize retry: %v", err)
		}
		if idxRetry.TerminalHead != idx1.TerminalHead {
			t.Fatalf("idempotent retry head mismatch: %s vs %s", idxRetry.TerminalHead, idx1.TerminalHead)
		}

		// Conflicting terminal overwrite fails closed with ErrOperationConflict.
		conflictTB := cloneTaskTerminalBindingV3(fx.terminalV3)
		conflictTB.ReasonHash = Hash("conflicting-reason")
		conflictSigned, err := SignTaskTerminalBindingV3(fx.auth.id, conflictTB)
		if err != nil {
			t.Fatalf("SignTaskTerminalBindingV3 conflict: %v", err)
		}
		if _, err := store.Finalize(fx.specV3.ProtocolID, fx.auth.pub, conflictSigned, fx.sodProof, fx.sodCtx); !errors.Is(err, ErrOperationConflict) {
			t.Fatalf("conflicting finalize got %v, want ErrOperationConflict", err)
		}

		// Discard derived index, rebuild strictly from intact signed bytes without re-signing!
		rebuilt, err := store.RebuildIndex(fx.specV3.ProtocolID, fx.sodCtx)
		if err != nil {
			t.Fatalf("RebuildIndex: %v", err)
		}
		if rebuilt.TerminalHead != idx1.TerminalHead || rebuilt.Outcome != TaskAccepted || rebuilt.SpecDigest != idx1.SpecDigest {
			t.Fatalf("rebuilt index mismatch: got %+v, want %+v", rebuilt, idx1)
		}
		rawSpecAfter, rawTrAfter, rawTermAfter, rawSoDAfter, err := store.ExportSignedBytes(fx.specV3.ProtocolID)
		if err != nil {
			t.Fatalf("ExportSignedBytes after rebuild: %v", err)
		}
		if !bytes.Equal(rawSpecBefore, rawSpecAfter) || !bytes.Equal(rawTrBefore, rawTrAfter) || !bytes.Equal(rawTermBefore, rawTermAfter) || !bytes.Equal(rawSoDBefore, rawSoDAfter) {
			t.Fatalf("signed public bytes changed across RebuildIndex")
		}

		// Fresh-process reopen recovers identical view & exact signed bytes.
		reopened, err := OpenProtocolV3Store(dir, key)
		if err != nil {
			t.Fatalf("reopen OpenProtocolV3Store: %v", err)
		}
		view, err := reopened.View(fx.specV3.ProtocolID)
		if err != nil || view.TerminalHead != idx1.TerminalHead {
			t.Fatalf("reopened View mismatch: view=%+v err=%v", view, err)
		}
		rawSpecR, rawTrR, rawTermR, rawSoDR, err := reopened.ExportSignedBytes(fx.specV3.ProtocolID)
		if err != nil || !bytes.Equal(rawSpecBefore, rawSpecR) || !bytes.Equal(rawTrBefore, rawTrR) || !bytes.Equal(rawTermBefore, rawTermR) || !bytes.Equal(rawSoDBefore, rawSoDR) {
			t.Fatalf("reopened signed bytes mismatch: err=%v", err)
		}

		// Wrong-kind open: opening a protocol_v3 store as accord_v3 fails with ErrStoreProfileMismatch!
		if _, err := OpenAccordV3Store(dir, key); !errors.Is(err, ErrStoreProfileMismatch) {
			t.Fatalf("wrong store kind got %v, want ErrStoreProfileMismatch", err)
		}
	})

	t.Run("accord_v3_store_recovery_rebuild_and_cutover_guards", func(t *testing.T) {
		fx := buildWireV3GoldenFixtures(t)
		dir := filepath.Join(t.TempDir(), "accord-v3")
		key := govV3RandKey(t)

		store, err := OpenAccordV3Store(dir, key)
		if err != nil {
			t.Fatalf("OpenAccordV3Store fresh: %v", err)
		}
		wantRaw, err := EncodeV3AccordExportBundleCanonical(fx.exportBundle)
		if err != nil {
			t.Fatalf("EncodeV3AccordExportBundleCanonical: %v", err)
		}
		idx1, err := store.PutVerified(fx.exportBundle, TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("PutVerified: %v", err)
		}
		exportedRaw, err := store.ExportSignedBytes(fx.publicSpec.AccordID)
		if err != nil {
			t.Fatalf("ExportSignedBytes: %v", err)
		}
		if !bytes.Equal(wantRaw, exportedRaw) {
			t.Fatalf("stored signed bytes do not match exact canonical wire bytes")
		}

		// Exact idempotent retry succeeds.
		if _, err := store.PutVerified(fx.exportBundle, TrustedSoDContextV3{}); err != nil {
			t.Fatalf("idempotent PutVerified retry: %v", err)
		}

		// Conflicting terminal bundle for same AccordID fails closed with ErrOperationConflict.
		conflictSpec := clonePublicAccordV3Spec(fx.publicSpec)
		conflictSpec.Purpose = "Conflicting purpose for same AccordID"
		r, _ := wireV3DeterministicIdentity(t, "resolver-1")
		v1, _ := wireV3DeterministicIdentity(t, "voter-1")
		v2, _ := wireV3DeterministicIdentity(t, "voter-2")
		conflictAcc, err := NewPublicAccordV3(conflictSpec)
		if err != nil {
			t.Fatalf("NewPublicAccordV3 conflict: %v", err)
		}
		cb1, _ := SignPublicAccordV3Ballot(v1, conflictSpec, conflictAcc.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-beta": BallotApprove}, Hash("c1"), 1700000100)
		cb2, _ := SignPublicAccordV3Ballot(v2, conflictSpec, conflictAcc.ProposalStateDigest(), 1, map[string]BallotPosition{"opt-beta": BallotApprove}, Hash("c2"), 1700000101)
		_ = conflictAcc.CastBallot(cb1)
		_ = conflictAcc.CastBallot(cb2)
		_, _ = conflictAcc.Resolve(r, Hash("c-res"), 1700000200)
		if _, err := store.PutVerified(NewV3PublicAccordExportBundle(conflictAcc.Bundle()), TrustedSoDContextV3{}); !errors.Is(err, ErrOperationConflict) {
			t.Fatalf("conflicting PutVerified got %v, want ErrOperationConflict", err)
		}

		// RebuildIndex from intact signed bytes without re-signing + reopen verification.
		rebuilt, err := store.RebuildIndex(fx.publicSpec.AccordID, TrustedSoDContextV3{})
		if err != nil {
			t.Fatalf("AccordV3Store.RebuildIndex: %v", err)
		}
		if rebuilt.Head != idx1.Head || rebuilt.WinningOptionID != idx1.WinningOptionID || rebuilt.Phase != AccordPhaseDecided {
			t.Fatalf("rebuilt AccordV3DerivedIndex mismatch: got %+v, want %+v", rebuilt, idx1)
		}
		reopened, err := OpenAccordV3Store(dir, key)
		if err != nil {
			t.Fatalf("reopen OpenAccordV3Store: %v", err)
		}
		rawReopen, err := reopened.ExportSignedBytes(fx.publicSpec.AccordID)
		if err != nil || !bytes.Equal(wantRaw, rawReopen) {
			t.Fatalf("reopened signed bytes mismatch: err=%v", err)
		}

		// Fail-closed cutover guard 1: non-empty unmarked directory -> ErrStoreProfileMissing without mutation!
		unmarkedDir := filepath.Join(t.TempDir(), "legacy-unmarked")
		if err := os.MkdirAll(unmarkedDir, 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		sentinelFile := filepath.Join(unmarkedDir, "legacy-v2-checkpoint.bin")
		if err := os.WriteFile(sentinelFile, []byte("legacy-v2-state"), 0o600); err != nil {
			t.Fatalf("WriteFile legacy: %v", err)
		}
		if _, err := OpenAccordV3Store(unmarkedDir, key); !errors.Is(err, ErrStoreProfileMissing) {
			t.Fatalf("unmarked non-empty dir (accord) got %v, want ErrStoreProfileMissing", err)
		}
		if _, err := OpenProtocolV3Store(unmarkedDir, key); !errors.Is(err, ErrStoreProfileMissing) {
			t.Fatalf("unmarked non-empty dir (protocol) got %v, want ErrStoreProfileMissing", err)
		}
		entries, err := os.ReadDir(unmarkedDir)
		if err != nil || len(entries) != 1 || entries[0].Name() != "legacy-v2-checkpoint.bin" {
			t.Fatalf("unmarked directory was mutated on rejected open: %v (err=%v)", entries, err)
		}

		// Fail-closed cutover guard 2: prior-gen (V2) & future-gen (V4) marker -> ErrStoreProfileMismatch without mutation!
		for _, badGen := range []int{2, 4} {
			badDir := filepath.Join(t.TempDir(), "bad-gen-store")
			rawStore, err := OpenStore(badDir, key)
			if err != nil {
				t.Fatalf("OpenStore(%d): %v", badGen, err)
			}
			badMarker := StoreProfileMarker{
				WireGeneration:     badGen,
				WireSchema:         WireSchemaV3,
				WireKind:           WireKindStoreProfileMarker,
				StoreSchema:        StoreSchemaV3,
				ProtocolGeneration: badGen,
				WireProfile:        WireProfileV3,
				StoreKind:          WireStoreKindAccordV3,
			}
			if err := rawStore.withLocked(storeProfileMarkerID, func(tx checkpointTx) error {
				return rawStore.writeWith(tx, storeProfileMarkerID, badMarker)
			}); err != nil {
				t.Fatalf("seed bad marker(%d): %v", badGen, err)
			}
			if _, err := OpenAccordV3Store(badDir, key); !errors.Is(err, ErrStoreProfileMismatch) {
				t.Fatalf("bad marker gen=%d got %v, want ErrStoreProfileMismatch", badGen, err)
			}
		}

		// Interruption on EACH SIDE of the atomic rename visibility boundary:
		// 1) before-rename failure leaves record invisible; retry commits cleanly.
		// 2) after-rename failure (ErrCommitUncertain) leaves record visible; retry confirms idempotently.
		for _, stage := range []string{"before-rename", "after-rename"} {
			hookDir := filepath.Join(t.TempDir(), "hook-"+stage)
			hs, err := OpenAccordV3Store(hookDir, key)
			if err != nil {
				t.Fatalf("OpenAccordV3Store(%s): %v", stage, err)
			}
			injected := errors.New("simulated crash at " + stage)
			hs.store.commitHook = func(st string) error {
				if st == stage {
					return injected
				}
				return nil
			}
			_, putErr := hs.PutVerified(fx.exportBundle, TrustedSoDContextV3{})
			if putErr == nil {
				t.Fatalf("expected injected error at %s", stage)
			}
			if stage == "after-rename" && !errors.Is(putErr, ErrCommitUncertain) {
				t.Fatalf("after-rename error = %v, want ErrCommitUncertain", putErr)
			}

			// Reopen as fresh process (simulating crash recovery) and verify exact visibility invariant.
			recovered, err := OpenAccordV3Store(hookDir, key)
			if err != nil {
				t.Fatalf("reopen after %s crash: %v", stage, err)
			}
			if stage == "before-rename" {
				if _, err := recovered.View(fx.publicSpec.AccordID); !errors.Is(err, ErrNotFound) {
					t.Fatalf("before-rename record should be invisible, got err=%v", err)
				}
			} else {
				v, err := recovered.View(fx.publicSpec.AccordID)
				if err != nil || v.Head != idx1.Head {
					t.Fatalf("after-rename record should be visible & intact: view=%+v err=%v", v, err)
				}
			}
			// Retrying PutVerified on the recovered store converges to the exact same committed state!
			finalIdx, err := recovered.PutVerified(fx.exportBundle, TrustedSoDContextV3{})
			if err != nil || finalIdx.Head != idx1.Head {
				t.Fatalf("recovery retry after %s failed: idx=%+v err=%v", stage, finalIdx, err)
			}
			finalRaw, err := recovered.ExportSignedBytes(fx.publicSpec.AccordID)
			if err != nil || !bytes.Equal(wantRaw, finalRaw) {
				t.Fatalf("recovery signed bytes mismatch after %s: err=%v", stage, err)
			}
		}
	})
}
