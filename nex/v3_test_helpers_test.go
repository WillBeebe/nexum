package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

var (
	sharedAltSealedKeyOnce sync.Once
	sharedAltSealedKey     *SealedTallyKey
	sharedAltSealedKeyErr  error
)

func sharedTestSealedTallyKey(t testing.TB) *SealedTallyKey {
	t.Helper()
	return govV3SharedSealedKey(t)
}

func sharedTestSealedTallyKeyAlt(t testing.TB) *SealedTallyKey {
	t.Helper()
	sharedAltSealedKeyOnce.Do(func() {
		sharedAltSealedKey, sharedAltSealedKeyErr = NewSealedTallyKey(he.DefaultPaillierBits)
	})
	if sharedAltSealedKeyErr != nil {
		t.Fatalf("NewSealedTallyKey(alt): %v", sharedAltSealedKeyErr)
	}
	return sharedAltSealedKey
}

// testNexRSAModulusOfBits builds a deterministic synthetic odd modulus with
// exact bit-length `bits` (for negative tests verifying sub-3072 rejection).
func testNexRSAModulusOfBits(tb testing.TB, bits int) *big.Int {
	tb.Helper()
	if bits < 2 {
		tb.Fatalf("invalid bits %d", bits)
	}
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Or(n, big.NewInt(3))
	return n
}

func protocolPublic(id Identity) Public {
	pub, err := id.Public()
	if err != nil {
		panic(err)
	}
	return pub
}

func testArtifactRef(content string) ArtifactRef {
	sum := sha256.Sum256([]byte(content))
	return ArtifactRef{
		Digest:    hex.EncodeToString(sum[:]),
		Size:      uint64(len(content)),
		MediaType: "text/plain",
	}
}

type v3TestProtoWorld struct {
	owner, worker, witness          Identity
	ownerPub, workerPub, witnessPub Public
}

func newV3TestProtoWorld(tb testing.TB) v3TestProtoWorld {
	tb.Helper()
	owner, ownerPub := v31NewIdentity(tb)
	worker, workerPub := v31NewIdentity(tb)
	witness, witnessPub := v31NewIdentity(tb)
	return v3TestProtoWorld{
		owner: owner, worker: worker, witness: witness,
		ownerPub: ownerPub, workerPub: workerPub, witnessPub: witnessPub,
	}
}

func makeV3ProtocolSpec(protocolID, purpose string, owner, worker, witness Public) ProtocolSpecV3 {
	return ProtocolSpecV3{
		Version:      ProtocolVersionV3,
		ProtocolID:   protocolID,
		Purpose:      purpose,
		Participants: []Public{owner, worker, witness},
		Stages: []StageSpec{
			{
				ID:               "execute",
				Entry:            true,
				Terminal:         true,
				Kind:             StageKindWork,
				AllowedWorkers:   []string{worker.ID()},
				AllowedWitnesses: []string{witness.ID()},
				Quorum:           &WitnessQuorum{RequiredM: 1, TotalN: 1, RequiredFamilies: 1},
			},
		},
		ReviewPolicy: GradedReviewPolicy{BlockOnCritical: true, MaxAllowedMajor: 1, MinAverageScore: 0.50},
	}
}

type v3FinalizeOpts struct {
	GoalID              string
	TaskID              string
	Generation          uint64
	FinalizedAtHeight   uint64
	Outcome             TaskOutcome
	Dissent             bool
	MethodHash          string
	Inputs              []NamedArtifact
	Outputs             []NamedArtifact
	Artifacts           []TaskArtifact
	IncompleteArtifacts []NamedArtifact
	Disposition         string
	SuccessorDigests    []string
}

func finalizeV3ProtocolInStore(tb testing.TB, attempts *ProtocolV3Store, spec ProtocolSpecV3, w v3TestProtoWorld, opts v3FinalizeOpts) (ProtocolV3EvidenceBundle, string) {
	tb.Helper()
	specDigest, err := spec.Digest()
	if err != nil {
		tb.Fatalf("spec.Digest: %v", err)
	}
	if _, err := attempts.Create(spec); err != nil && err != ErrExists {
		tb.Fatalf("attempts.Create: %v", err)
	}
	outcome := opts.Outcome
	if outcome == "" {
		outcome = TaskAccepted
	}
	reportDigest := Hash(struct {
		ProtocolID string
		Gen        uint64
		Height     uint64
	}{spec.ProtocolID, opts.Generation, opts.FinalizedAtHeight})
	report, err := SignStageReport(w.worker, StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "execute",
		WorkerID:    w.workerPub.ID(),
		ModelFamily: "gemini",
		Digest:      reportDigest,
		Summary:     "v3 stage report",
		SubmittedAt: int64(max(uint64(1), opts.FinalizedAtHeight)),
	})
	if err != nil {
		tb.Fatalf("SignStageReport: %v", err)
	}
	challenge, err := ComputeReviewChallengeDigest(spec, "execute", report.Digest)
	if err != nil {
		tb.Fatalf("ComputeReviewChallengeDigest: %v", err)
	}
	stageStatus := QuorumAccepted
	var reviews []GradedReview
	if outcome != TaskIncomplete {
		approve := outcome == TaskAccepted && !opts.Dissent
		sev := SeverityAdvisory
		score := 0.92
		if !approve {
			if outcome == TaskRejected {
				sev = SeverityCritical
				score = 0.20
				stageStatus = QuorumRejected
			} else {
				sev = SeverityMajor
				score = 0.60
			}
		}
		rev, err := SignGradedReview(w.witness, GradedReview{
			ProtocolID:      spec.ProtocolID,
			StageID:         "execute",
			TargetDigest:    report.Digest,
			ReviewerID:      w.witnessPub.ID(),
			ModelFamily:     "anthropic",
			Severity:        sev,
			Approve:         approve,
			Score:           score,
			Assessment:      "v3 witness review",
			ChallengeDigest: challenge,
		})
		if err != nil {
			tb.Fatalf("SignGradedReview: %v", err)
		}
		reviews = []GradedReview{rev}
	} else {
		stageStatus = QuorumPending
	}
	transcript := ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []StageExecution{{
			StageID: "execute",
			Status:  stageStatus,
			Report:  &report,
			Reviews: reviews,
		}},
	}
	if _, err := attempts.RecordTranscript(spec.ProtocolID, transcript, nil, TrustedSoDContextV3{}); err != nil {
		tb.Fatalf("RecordTranscript: %v", err)
	}
	tDigest, err := ComputeProtocolV3TranscriptDigest(spec, transcript)
	if err != nil {
		tb.Fatalf("ComputeProtocolV3TranscriptDigest: %v", err)
	}
	methodHash := opts.MethodHash
	if methodHash == "" {
		methodHash = Hash("method:" + spec.ProtocolID)
	}
	outputs := opts.Outputs
	if len(outputs) == 0 && outcome != TaskIncomplete {
		slot := "answer"
		if outcome == TaskRejected {
			slot = "failure"
		}
		outputs = []NamedArtifact{{Name: slot, Ref: testArtifactRef("payload:" + spec.ProtocolID)}}
	}
	artifacts := opts.Artifacts
	if len(artifacts) == 0 {
		if outcome == TaskIncomplete {
			for _, a := range opts.IncompleteArtifacts {
				artifacts = append(artifacts, TaskArtifact{Slot: a.Name, Digest: a.Ref.Digest})
			}
		} else {
			for _, a := range outputs {
				artifacts = append(artifacts, TaskArtifact{Slot: a.Name, Digest: a.Ref.Digest})
			}
		}
	}
	tbBinding := TaskTerminalBindingV3{
		GoalID:               opts.GoalID,
		TaskID:               opts.TaskID,
		AuthorityID:          w.ownerPub.ID(),
		WorkerID:             w.workerPub.ID(),
		ProtocolID:           spec.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     tDigest,
		Generation:           opts.Generation,
		FinalizedAtHeight:    opts.FinalizedAtHeight,
		SelectedStageID:      "execute",
		SelectedReportDigest: report.Digest,
		Outcome:              outcome,
		ReasonHash:           Hash("reason:" + spec.ProtocolID),
		Artifacts:            artifacts,
		SuccessorSpecDigests: opts.SuccessorDigests,
	}
	switch outcome {
	case TaskAccepted:
		tbBinding.ProtocolPhase = "complete"
		tbBinding.ResolutionOutcome = "accept"
		tbBinding.WorkOutcome = WorkCompleted
		tbBinding.Disposition = opts.Disposition
		if tbBinding.Disposition == "" {
			tbBinding.Disposition = DispositionContinue
		}
		tbBinding.Manifest = &EvidenceManifest{
			MethodHash: methodHash,
			Inputs:     opts.Inputs,
			Outputs:    outputs,
		}
	case TaskRejected:
		tbBinding.ProtocolPhase = "complete"
		tbBinding.ResolutionOutcome = "reject"
		tbBinding.WorkOutcome = WorkRejected
		tbBinding.Disposition = opts.Disposition
		if tbBinding.Disposition == "" {
			tbBinding.Disposition = DispositionRetry
		}
		tbBinding.Manifest = &EvidenceManifest{
			MethodHash: methodHash,
			Inputs:     opts.Inputs,
			Outputs:    outputs,
		}
	case TaskIncomplete:
		tbBinding.ProtocolPhase = "incomplete"
		tbBinding.ResolutionOutcome = "incomplete"
		tbBinding.WorkOutcome = WorkAttempted
		tbBinding.IncompleteArtifacts = opts.IncompleteArtifacts
	}
	signedTerm, err := SignTaskTerminalBindingV3(w.owner, tbBinding)
	if err != nil {
		tb.Fatalf("SignTaskTerminalBindingV3: %v", err)
	}
	idx, err := attempts.Finalize(spec.ProtocolID, w.ownerPub, signedTerm, nil, TrustedSoDContextV3{})
	if err != nil {
		tb.Fatalf("attempts.Finalize: %v", err)
	}
	bundle, err := attempts.ExportBundle(spec.ProtocolID)
	if err != nil {
		tb.Fatalf("attempts.ExportBundle: %v", err)
	}
	return bundle, idx.TerminalHead
}

// buildV3ResolvedPublicAccord builds a finalized native V3 PublicAccordV3 export
// bundle where winnerOptionID wins cleanly.
func buildV3ResolvedPublicAccord(tb testing.TB, accordID, nonce, scope string, options []AccordOption, winnerOptionID string, resolveAt int64) (PublicAccordV3Bundle, V3AccordExportBundle, string) {
	tb.Helper()
	resolver, resolverPub := v31NewIdentity(tb)
	v1, v1Pub := v31NewIdentity(tb)
	v2, v2Pub := v31NewIdentity(tb)
	if resolveAt <= 0 {
		resolveAt = 20
	}
	spec := PublicAccordV3Spec{
		WireGeneration:     WireGenerationV3,
		WireSchema:         WireSchemaV3,
		WireKind:           WireKindAccordPublicV3,
		AccordID:           accordID,
		Nonce:              nonce,
		Purpose:            "V3 test public accord " + accordID,
		Scope:              scope,
		PolicyHash:         Hash("policy:" + accordID),
		Privacy:            BallotPrivacyPublic,
		Participants:       []Public{resolverPub, v1Pub, v2Pub},
		ResolveAuthorities: []string{resolverPub.ID()},
		Voters: []TwoPhaseVoter{
			{Actor: v1Pub.ID(), Weight: 1},
			{Actor: v2Pub.ID(), Weight: 1},
		},
		GenesisOptions:         options,
		MaxOptions:             len(options),
		BallotMode:             BallotSingleChoice,
		MinParticipationCount:  1,
		MinParticipationWeight: 1,
		MinApprovalCount:       1,
		MinApprovalWeight:      1,
		TieBreak:               TieBreakDeadlock,
		ResolveByAt:            resolveAt + 100,
	}
	acc, err := NewPublicAccordV3(spec)
	if err != nil {
		tb.Fatalf("NewPublicAccordV3: %v", err)
	}
	if winnerOptionID != "" {
		b1, err := SignPublicAccordV3Ballot(v1, spec, acc.ProposalStateDigest(), 1, map[string]BallotPosition{winnerOptionID: BallotApprove}, Hash("r1"), 1)
		if err != nil {
			tb.Fatalf("SignPublicAccordV3Ballot 1: %v", err)
		}
		if err := acc.CastBallot(b1); err != nil {
			tb.Fatalf("CastBallot 1: %v", err)
		}
		b2, err := SignPublicAccordV3Ballot(v2, spec, acc.ProposalStateDigest(), 1, map[string]BallotPosition{winnerOptionID: BallotApprove}, Hash("r2"), 2)
		if err != nil {
			tb.Fatalf("SignPublicAccordV3Ballot 2: %v", err)
		}
		if err := acc.CastBallot(b2); err != nil {
			tb.Fatalf("CastBallot 2: %v", err)
		}
	}
	out, err := acc.Resolve(resolver, Hash("resolve:"+accordID), resolveAt)
	if err != nil {
		tb.Fatalf("Resolve: %v", err)
	}
	pubBundle := acc.Bundle()
	return pubBundle, NewV3PublicAccordExportBundle(pubBundle), out.Head
}
