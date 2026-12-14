package nex

import (
	"fmt"
	"io"
	"slices"
)

// VerifyRequiredMethod checks a finalized, accepted task handoff against
// independently obtained task and result pins. Its acceptance hash must be
// Hash([4]string{"nex/required-method/v1", criteriaHash, methodHash, slot}).
// The signed work manifest must name methodHash and commit to the proof bytes
// returned in the required task output slot. A caller must separately verify
// the format and semantics of the proof for the named method.
func VerifyRequiredMethod(h TaskHandoff, taskID, resultHash, criteriaHash, methodHash, slot string, proof io.Reader) error {
	if !protocolHash(criteriaHash) || !protocolHash(methodHash) || !coordinationName(slot) || proof == nil {
		return fmt.Errorf("%w: invalid required method pins or proof reader", ErrProtocolEvidence)
	}
	result, err := VerifyTaskHandoff(h, taskID, resultHash)
	if err != nil {
		return err
	}
	if result.Outcome != TaskAccepted {
		return fmt.Errorf("%w: required method needs an accepted task", ErrProtocolEvidence)
	}
	expectedAcceptance := Hash([4]string{"nex/required-method/v1", criteriaHash, methodHash, slot})
	if h.Task.AcceptanceHash != expectedAcceptance || !slices.Contains(h.Task.Outputs, slot) {
		return fmt.Errorf("%w: task does not commit to the required method and output slot", ErrProtocolEvidence)
	}
	view, err := VerifyProtocolBundle(h.Protocol, h.Claim.ProtocolID, result.Head)
	if err != nil {
		return err
	}
	if view.Report == nil || view.Report.Manifest == nil || view.Report.Manifest.MethodHash != methodHash {
		return fmt.Errorf("%w: signed work report does not use the required method", ErrProtocolEvidence)
	}
	for _, output := range view.Report.Manifest.Outputs {
		if output.Name == slot && slices.Contains(result.Artifacts, TaskArtifact{Slot: slot, Digest: output.Ref.Digest}) {
			return output.Ref.Verify(proof)
		}
	}
	return fmt.Errorf("%w: required proof output is missing from the verified return", ErrProtocolEvidence)
}
