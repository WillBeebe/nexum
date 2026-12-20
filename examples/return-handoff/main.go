// A native V3 delegation that returns a useful failure artifact and preserved
// witness dissent, with no amount, token, reward, or resource allocation.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	purposeText = "Return a reproducible answer, or enough evidence for the next agent to continue safely"
	failureText = "The requested reproduction omitted its input dataset version. No reproducibility claim can be made."
)

type outputSummary struct {
	Purpose          string               `json:"purpose"`
	ProtocolID       string               `json:"protocol_id"`
	Phase            string               `json:"phase"`
	WorkOutcome      nex.WorkOutcome      `json:"work_outcome"`
	Resolution       string               `json:"resolution"`
	Outcome          nex.TaskOutcome      `json:"outcome"`
	Disposition      string               `json:"disposition"`
	DissentPreserved bool                 `json:"dissent_preserved"`
	Artifacts        []nex.NamedArtifact  `json:"artifacts"`
	SuccessorDigests []string             `json:"successor_spec_digests"`
	Verified         bool                 `json:"verified"`
	Head             string               `json:"head"`
}

type runArtifacts struct {
	summary outputSummary
	bundle  nex.ProtocolV3EvidenceBundle
	pins    nex.ProtocolV3EvidencePins
}

func main() {
	if err := runTo(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runTo(out io.Writer) error {
	res, err := execute()
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(res.summary)
}

func execute() (runArtifacts, error) {
	owner, err := nex.NewIdentity()
	if err != nil {
		return runArtifacts{}, err
	}
	worker, err := nex.NewIdentity()
	if err != nil {
		return runArtifacts{}, err
	}
	witness, err := nex.NewIdentity()
	if err != nil {
		return runArtifacts{}, err
	}
	ownerPub, err := owner.Public()
	if err != nil {
		return runArtifacts{}, err
	}
	workerPub, err := worker.Public()
	if err != nil {
		return runArtifacts{}, err
	}
	witnessPub, err := witness.Public()
	if err != nil {
		return runArtifacts{}, err
	}

	spec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   "return-handoff-example-v1",
		Nonce:        "return-handoff-example-v1",
		Purpose:      purposeText,
		Participants: []nex.Public{ownerPub, workerPub, witnessPub},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Name:             "reproduction prerequisites",
			Kind:             nex.StageKindWork,
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{workerPub.ID()},
			AllowedWitnesses: []string{witnessPub.ID()},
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
	specDigest, err := spec.Digest()
	if err != nil {
		return runArtifacts{}, err
	}

	failureSum := sha256.Sum256([]byte(failureText))
	failureArt := nex.NamedArtifact{
		Name: "failure-record",
		Ref: nex.ArtifactRef{
			Digest:    hex.EncodeToString(failureSum[:]),
			Size:      uint64(len(failureText)),
			MediaType: "text/plain",
		},
	}

	stageReport, err := nex.SignStageReport(worker, nex.StageReport{
		ProtocolID:  spec.ProtocolID,
		SpecDigest:  specDigest,
		StageID:     "execute",
		WorkerID:    workerPub.ID(),
		ModelFamily: "gemini",
		Digest:      failureArt.Ref.Digest,
		Summary:     failureText,
		SubmittedAt: 1,
	})
	if err != nil {
		return runArtifacts{}, err
	}

	challenge, err := nex.ComputeReviewChallengeDigestFromDigest(specDigest, "execute", stageReport.Digest)
	if err != nil {
		return runArtifacts{}, err
	}
	review, err := nex.SignGradedReview(witness, nex.GradedReview{
		ProtocolID:      spec.ProtocolID,
		StageID:         "execute",
		TargetDigest:    stageReport.Digest,
		ReviewerID:      witnessPub.ID(),
		ModelFamily:     "anthropic",
		Severity:        nex.SeverityCritical,
		Approve:         false,
		Score:           0.20,
		Assessment:      "Agree that reproduction is blocked; dissent from calling the specification itself defective before asking its author",
		ChallengeDigest: challenge,
	})
	if err != nil {
		return runArtifacts{}, err
	}

	transcript := nex.ProtocolV3Transcript{
		ProtocolID: spec.ProtocolID,
		Stages: []nex.StageExecution{{
			StageID: "execute",
			Status:  nex.QuorumRejected,
			Report:  &stageReport,
			Reviews: []nex.GradedReview{review},
		}},
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(spec, transcript)
	if err != nil {
		return runArtifacts{}, err
	}

	successorDigest := nex.Hash("A fresh agreement to obtain the dataset version")
	terminal, err := nex.SignTaskTerminalBindingV3(owner, nex.TaskTerminalBindingV3{
		AuthorityID:          ownerPub.ID(),
		WorkerID:             workerPub.ID(),
		ProtocolID:           spec.ProtocolID,
		SpecDigest:           specDigest,
		TranscriptDigest:     trDigest,
		FinalizedAtHeight:    2,
		SelectedStageID:      "execute",
		SelectedReportDigest: stageReport.Digest,
		WorkOutcome:          nex.WorkSpecDefect,
		ResolutionOutcome:    "reject",
		Outcome:              nex.TaskRejected,
		ProtocolPhase:        "complete",
		Disposition:          nex.DispositionRetry,
		Manifest: &nex.EvidenceManifest{
			Outputs:    []nex.NamedArtifact{failureArt},
			MethodHash: nex.Hash("Attempt reproduction; do not invent missing inputs"),
		},
		Artifacts:            []nex.TaskArtifact{{Slot: failureArt.Name, Digest: failureArt.Ref.Digest}},
		SuccessorSpecDigests: []string{successorDigest},
		ReasonHash:           nex.Hash("No verified answer; preserve the attempt and the witness interpretation"),
	})
	if err != nil {
		return runArtifacts{}, err
	}
	head, err := terminal.Digest()
	if err != nil {
		return runArtifacts{}, err
	}

	bundle, err := nex.BuildProtocolV3EvidenceBundle(ownerPub, spec, transcript, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return runArtifacts{}, err
	}
	pins := nex.ProtocolV3EvidencePins{
		ExpectedProtocolID: spec.ProtocolID,
		ExpectedAuthority:  ownerPub.ID(),
		ExpectedHead:       head,
	}
	fact, err := nex.VerifyProtocolV3EvidenceBundle(bundle, pins)
	if err != nil {
		return runArtifacts{}, err
	}

	summary := outputSummary{
		Purpose:          purposeText,
		ProtocolID:       spec.ProtocolID,
		Phase:            terminal.ProtocolPhase,
		WorkOutcome:      terminal.WorkOutcome,
		Resolution:       terminal.ResolutionOutcome,
		Outcome:          fact.Outcome,
		Disposition:      fact.Disposition,
		DissentPreserved: fact.HasWitnessDissent,
		Artifacts:        fact.ArtifactRefs,
		SuccessorDigests: terminal.SuccessorSpecDigests,
		Verified:         true,
		Head:             head,
	}
	return runArtifacts{summary: summary, bundle: bundle, pins: pins}, nil
}
