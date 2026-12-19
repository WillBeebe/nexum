package nex

import "fmt"

// VerifyEvidenceAttestationV3 is the single unified V3 evidence verifier used
// identically at live admission and pure offline replay across PublicAccordV3,
// TwoPhaseSealedAccord, and TwoPhaseThresholdAccord.
//
// It strictly enforces native V3 evidence kinds (EvidenceTaskHandoffV3 and
// EvidenceProtocolV3), rejects any V2 payload nested inside a current envelope,
// enforces all slot trust pins and reconstructed SoD policy context, and mints
// a scoped, unforgeable GovernanceEvidenceFact alongside VerifiedEvidenceFact.
func VerifyEvidenceAttestationV3(
	slot EvidenceSlot,
	payload AttestPayload,
	attester string,
	height uint64,
	scope GovernanceEvidenceScope,
	sodCtx TrustedSoDContextV3,
) (GovernanceEvidenceFact, VerifiedEvidenceFact, error) {
	if scope.ProtocolGeneration != WireGenerationV3 || scope.GateID == "" {
		return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: invalid V3 evidence scope", ErrAccordEvidence)
	}
	if payload.EvidenceID != slot.ID || height == 0 || !protocolHash(attester) {
		return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, ErrAccordEvidence
	}
	if slot.RequiredAttester != "" && attester != slot.RequiredAttester {
		return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, ErrAccordAuthority
	}
	// Hard-reject any V2 payload nested inside a V3 attestation.
	if payload.Handoff != nil || payload.Protocol != nil {
		return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: V2 evidence payload rejected on V3", ErrAccordEvidence)
	}

	effectiveSoD := sodCtx
	if slot.RequireCausalSoD {
		effectiveSoD.RequireCausalSoD = true
	}
	if slot.ExpectedSoDPolicyHash != "" {
		if effectiveSoD.ExpectedPolicyDigest != "" && effectiveSoD.ExpectedPolicyDigest != slot.ExpectedSoDPolicyHash {
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrAccordEvidence, ErrSoDPolicyMismatchV3)
		}
		effectiveSoD.ExpectedPolicyDigest = slot.ExpectedSoDPolicyHash
	}

	var fact VerifiedEvidenceFact
	switch slot.Kind {
	case EvidenceTaskHandoffV3:
		if payload.HandoffV3 == nil || payload.ProtocolV3 != nil {
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: expected task_handoff_v3 body", ErrAccordEvidence)
		}
		h := *payload.HandoffV3
		expectedResHash := slot.ExpectedResultHash
		if expectedResHash == "" {
			expectedResHash = Hash(h.Result)
		}
		_, verifiedFact, err := VerifyTaskHandoffV3(h, TaskHandoffV3Pins{
			ExpectedTaskID:     slot.TaskID,
			ExpectedResultHash: expectedResHash,
			ExpectedGoalID:     slot.GoalID,
			ExpectedAuthority:  slot.ExpectedAuthority,
			ExpectedSpecDigest: slot.ExpectedSpecDigest,
			MinGeneration:      slot.MinGeneration,
			SoDContext:         effectiveSoD,
		})
		if err != nil {
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrAccordEvidence, err)
		}
		fact = verifiedFact

	case EvidenceProtocolV3:
		if payload.ProtocolV3 == nil || payload.HandoffV3 != nil {
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: expected protocol_v3_bundle body", ErrAccordEvidence)
		}
		verifiedFact, err := VerifyProtocolV3EvidenceBundle(*payload.ProtocolV3, ProtocolV3EvidencePins{
			ExpectedProtocolID: slot.ProtocolID,
			ExpectedAuthority:  slot.ExpectedAuthority,
			ExpectedHead:       slot.ExpectedHead,
			ExpectedSpecDigest: slot.ExpectedSpecDigest,
			SoDContext:         effectiveSoD,
		})
		if err != nil {
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrAccordEvidence, err)
		}
		fact = verifiedFact

	default:
		// Rejects V2 EvidenceTaskHandoff / EvidenceProtocolBundle and unknown kinds.
		return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: unsupported or retired evidence kind %q", ErrAccordEvidence, slot.Kind)
	}

	fact.EvidenceID = slot.ID
	fact.AttestedBy = attester
	fact.AttestedAtHeight = height
	govFact := mintGovernanceEvidenceFact(scope, fact)
	return govFact, fact, nil
}

func validateEvidenceSlotV3Only(slot EvidenceSlot, attesterActors map[string]bool) error {
	switch slot.Kind {
	case EvidenceTaskHandoffV3, EvidenceProtocolV3:
		return validateEvidenceSlot(slot, attesterActors)
	default:
		return fmt.Errorf("%w: V3 accord requires native V3 evidence kind (got %q)", ErrAccordSpec, slot.Kind)
	}
}
