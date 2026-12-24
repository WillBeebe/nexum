package nex

import (
	"fmt"

	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
)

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
	slotKind := string(slot.Kind)
	if len(slotKind) > 64 {
		slotKind = "__oversize__"
	}
	plan, err := nexw5.TryPrepareV3EvidenceAttestation(nexw5.EvidenceAttestV3Req{
		ProtocolGeneration: int64(scope.ProtocolGeneration), GateIdNonempty: scope.GateID != "",
		EvidenceIdMatches: payload.EvidenceID == slot.ID, Height: height, AttesterHexOk: protocolHash(attester),
		RequiredAttesterEmpty: slot.RequiredAttester == "", RequiredAttesterMatches: attester == slot.RequiredAttester,
		SlotRequireCausalSod: slot.RequireCausalSoD, CtxRequireCausalSod: sodCtx.RequireCausalSoD,
		SlotSodPolicyEmpty: slot.ExpectedSoDPolicyHash == "", CtxSodPolicyEmpty: sodCtx.ExpectedPolicyDigest == "",
		SodPoliciesEqual: sodCtx.ExpectedPolicyDigest == slot.ExpectedSoDPolicyHash,
		SlotKind:         slotKind, HasHandoffV3: payload.HandoffV3 != nil, HasProtocolV3: payload.ProtocolV3 != nil,
	})
	if err != nil {
		return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: evidence attestation validation failed", ErrAccordEvidence)
	}
	if !plan.Ok {
		switch plan.Code {
		case 1:
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: invalid V3 evidence scope", ErrAccordEvidence)
		case 2:
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, ErrAccordEvidence
		case 3:
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, ErrAccordAuthority
		case 4:
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: %w", ErrAccordEvidence, ErrSoDPolicyMismatchV3)
		case 5:
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: expected task_handoff_v3 body", ErrAccordEvidence)
		case 6:
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: expected protocol_v3_bundle body", ErrAccordEvidence)
		default:
			return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: unsupported or retired evidence kind %q", ErrAccordEvidence, slot.Kind)
		}
	}

	effectiveSoD := sodCtx
	effectiveSoD.RequireCausalSoD = plan.EffectiveRequireCausalSod
	if plan.UseSlotSodPolicy {
		effectiveSoD.ExpectedPolicyDigest = slot.ExpectedSoDPolicyHash
	}

	var fact VerifiedEvidenceFact
	switch plan.DispatchKind {
	case 1:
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

	case 2:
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
		return GovernanceEvidenceFact{}, VerifiedEvidenceFact{}, fmt.Errorf("%w: unsupported or retired evidence kind %q", ErrAccordEvidence, slot.Kind)
	}

	fact.EvidenceID = slot.ID
	fact.AttestedBy = attester
	fact.AttestedAtHeight = height
	govFact := mintGovernanceEvidenceFact(scope, fact)
	return govFact, fact, nil
}

func validateEvidenceSlotV3Only(slot EvidenceSlot, attesterActors map[string]bool) error {
	k := string(slot.Kind)
	ok := false
	if len(k) <= 64 {
		v, err := nexw5.TryValidV3EvidenceKind(k)
		ok = err == nil && v
	}
	if ok {
		return validateEvidenceSlot(slot, attesterActors)
	}
	return fmt.Errorf("%w: %w: V3 accord requires native V3 evidence kind (got %q)", ErrAccordSpec, ErrAccordEvidence, slot.Kind)
}
