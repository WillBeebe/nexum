package nex

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"

	"github.com/WillBeebe/nexum/v3/nex/internal/sodcore"
)

// AccordRemediationProof carries an offline-verifiable V3AccordExportBundle and
// TaskSpec verified via AuthorizeTaskFromV3Accord for Accord-backed remediation grants.
type AccordRemediationProof struct {
	Bundle           V3AccordExportBundle `json:"bundle"`
	ExpectedAccordID string               `json:"expected_accord_id"`
	ExpectedHead     string               `json:"expected_head"`
	Task             TaskSpec             `json:"task"`
}

func cloneV3AccordExportBundle(b V3AccordExportBundle) V3AccordExportBundle {
	raw, err := json.Marshal(b)
	if err != nil {
		return b
	}
	var out V3AccordExportBundle
	if err := json.Unmarshal(raw, &out); err != nil {
		return b
	}
	return out
}

// NewAccordRemediationAuthorization verifies proof offline via
// AuthorizeTaskFromV3Accord and constructs a signed Kind="accord"
// RemediationAuthorization bound to the decided V3 Accord commit.
func NewAccordRemediationAuthorization(targetStageID, fromStageID, authorizedWorkerID, authorizerID string, priv ed25519.PrivateKey, proof AccordRemediationProof) (*RemediationAuthorization, error) {
	if !validAccordID(proof.ExpectedAccordID) || !protocolHash(proof.ExpectedHead) {
		return nil, newCausalErr(targetStageID, authorizedWorkerID, "", "invalid accord identifiers", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if _, err := AuthorizeTaskFromV3Accord(proof.Bundle, proof.ExpectedAccordID, proof.ExpectedHead, TrustedSoDContextV3{}, proof.Task); err != nil {
		return nil, newCausalErr(targetStageID, authorizedWorkerID, "", fmt.Sprintf("AuthorizeTaskFromV3Accord failed: %v", err), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	cp := AccordRemediationProof{
		Bundle:           cloneV3AccordExportBundle(proof.Bundle),
		ExpectedAccordID: proof.ExpectedAccordID,
		ExpectedHead:     proof.ExpectedHead,
		Task:             cloneTaskSpec(proof.Task),
	}
	auth := &RemediationAuthorization{
		TargetStageID:      targetStageID,
		FromStageID:        fromStageID,
		AuthorizedWorkerID: authorizedWorkerID,
		Kind:               "accord",
		AuthorizerID:       authorizerID,
		AccordCommitHash:   proof.ExpectedHead,
		AccordProof:        &cp,
	}
	if err := SignRemediationAuthorization(priv, auth); err != nil {
		return nil, err
	}
	return auth, nil
}

func verifyAccordVoterIndependence(
	auth RemediationAuthorization,
	verified V3AccordVerifiedResult,
	policy CausalSoDPolicy,
	actorPubs map[string]ed25519.PublicKey,
	taint remediationTaintContext,
) error {
	if auth.AccordProof == nil {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "accord remediation authorization requires non-nil AccordProof", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if taint.taintedMissingKey {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "cannot verify remediation Accord voter independence: tainted actor lacks a registered Ed25519 public key", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	bundle := auth.AccordProof.Bundle

	var participants []Public
	var isSealed bool
	var publicVoterApprove map[string]bool
	var sealedVoterIDs []string

	winningOptionID := verified.Decision.WinningOptionID
	var winningApproveCount uint64
	for _, ot := range verified.Decision.Tallies {
		if ot.OptionID == winningOptionID {
			winningApproveCount = ot.ApproveCount
			break
		}
	}

	switch bundle.WireKind {
	case WireKindAccordPublicV3:
		if bundle.Public == nil {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "missing public V3 accord body", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		participants = bundle.Public.Spec.Participants
		latest := make(map[string]PublicAccordV3Ballot, len(bundle.Public.Ballots))
		for _, b := range bundle.Public.Ballots {
			if prev, exists := latest[b.VoterID]; !exists || b.Revision >= prev.Revision {
				latest[b.VoterID] = b
			}
		}
		publicVoterApprove = make(map[string]bool, len(latest))
		for vid, b := range latest {
			approvedWinner := false
			for _, ch := range b.Choices {
				if ch.Position == BallotApprove && (winningOptionID == "" || ch.OptionID == winningOptionID) {
					approvedWinner = true
					break
				}
			}
			publicVoterApprove[vid] = approvedWinner
		}
	case WireKindAccordTwoPhaseSealedV3:
		if bundle.TwoPhaseSealed == nil {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "missing two_phase_sealed V3 accord body", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		isSealed = true
		participants = bundle.TwoPhaseSealed.Spec.Participants
		for _, b := range bundle.TwoPhaseSealed.Ballots {
			sealedVoterIDs = append(sealedVoterIDs, b.VoterID)
		}
	case WireKindAccordThresholdV3:
		if bundle.Threshold == nil {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "missing threshold V3 accord body", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		isSealed = true
		participants = bundle.Threshold.Accord.Spec.Participants
		for _, b := range bundle.Threshold.Accord.Ballots {
			sealedVoterIDs = append(sealedVoterIDs, b.VoterID)
		}
	default:
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "unsupported V3 accord bundle kind", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	partKey := make(map[string]ed25519.PublicKey, len(participants))
	for _, p := range participants {
		if len(p.Signing) != ed25519.PublicKeySize {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation Accord participant has invalid Ed25519 signing key", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		partKey[p.ID()] = ed25519.PublicKey(p.Signing)
	}

	var trustedByPub map[string]string
	if len(policy.TrustedAccordVoters) > 0 {
		trustedByPub = make(map[string]string, len(policy.TrustedAccordVoters))
		for id, pub := range policy.TrustedAccordVoters {
			if len(pub) != ed25519.PublicKeySize {
				return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("policy trusted Accord voter %q has invalid Ed25519 public key", id), ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
			trustedByPub[string(pub)] = id
		}
	}

	checkVoter := func(voterID string) error {
		pub, ok := partKey[voterID]
		hasValidPub := ok && len(pub) == ed25519.PublicKeySize
		pubKeyStr := string(pub)
		regPub, hasRegPub := actorPubs[voterID]
		regID, inRegistry := taint.registeredByPub[pubKeyStr]
		pinnedByID, okID := policy.TrustedAccordVoters[voterID]
		trustedID, okPub := trustedByPub[pubKeyStr]
		res, ferr := sodcore.TryCheckAccordVoter(sodcore.AccordVoterReq{
			HasValidPartPub:   hasValidPub,
			TaintedIdOrPub:    taint.taintedActorIDs[voterID] || (hasValidPub && taint.taintedPubs[pubKeyStr]),
			RegPubConflict:    hasValidPub && hasRegPub && (len(regPub) != ed25519.PublicKeySize || !bytes.Equal(regPub, pub)),
			RegIdTainted:      hasValidPub && inRegistry && taint.taintedActorIDs[regID],
			HasTrustedVoters:  len(policy.TrustedAccordVoters) > 0,
			PinnedById:        okID,
			PinnedByIdMatches: okID && hasValidPub && bytes.Equal(pinnedByID, pub),
			PinnedByPubClean:  hasValidPub && okPub && !taint.taintedActorIDs[trustedID],
			InRegistry:        hasValidPub && inRegistry,
		})
		return mapSoDCoreErr(res, ferr, auth.TargetStageID, auth.AuthorizedWorkerID, "", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	seenVoters := make(map[string]bool)
	approvingVoters := make(map[string]bool)
	if isSealed {
		for _, voterID := range sealedVoterIDs {
			if err := checkVoter(voterID); err != nil {
				return err
			}
			seenVoters[voterID] = true
			approvingVoters[voterID] = true
		}
	} else {
		for voterID, approved := range publicVoterApprove {
			if err := checkVoter(voterID); err != nil {
				return err
			}
			seenVoters[voterID] = true
			if approved {
				approvingVoters[voterID] = true
			}
		}
	}
	qres, ferr := sodcore.TryCheckAccordVoterQuorum(int64(len(seenVoters)), int64(len(approvingVoters)), isSealed, winningOptionID != "", winningApproveCount)
	return mapSoDCoreErr(qres, ferr, auth.TargetStageID, auth.AuthorizedWorkerID, "", ErrCausalSoDViolation, ErrDissentSeizeViolation)
}
