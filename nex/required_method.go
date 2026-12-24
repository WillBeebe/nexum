package nex

import (
	"fmt"
	"io"

	"github.com/WillBeebe/nexum/v3/nex/internal/nexw5"
)

// VerifyRequiredMethod checks a finalized, accepted native V3 task handoff
// against independently obtained task and result pins. Its acceptance hash must
// be Hash([4]string{"nex/required-method/v1", criteriaHash, methodHash, slot}).
// The signed terminal binding manifest must name methodHash and commit to the
// proof bytes returned in the required task output slot. A caller must
// separately verify the format and semantics of the proof for the named method.
func VerifyRequiredMethod(h TaskHandoffV3, pins TaskHandoffV3Pins, criteriaHash, methodHash, slot string, proof io.Reader) error {
	if pinsOK, err := nexw5.TryCheckRequiredMethodPins(protocolHash(criteriaHash), protocolHash(methodHash), coordinationName(slot), proof != nil); err != nil || !pinsOK {
		return fmt.Errorf("%w: invalid required method pins or proof reader", ErrProtocolEvidence)
	}
	result, _, err := VerifyTaskHandoffV3(h, pins)
	if err != nil {
		return err
	}
	var taskOuts []string
	var extraSlot bool
	for _, out := range h.Task.Outputs {
		if len(taskOuts) < 256 && len(out) <= 128 {
			taskOuts = append(taskOuts, out)
		} else if out == slot {
			extraSlot = true
		}
	}
	var manifestOuts, resArts []nexw5.NamedDigestPair
	hasManifest := h.Terminal.Manifest != nil
	if hasManifest && len(h.Terminal.Manifest.Outputs) <= 64 {
		manifestOuts = make([]nexw5.NamedDigestPair, len(h.Terminal.Manifest.Outputs))
		for i, o := range h.Terminal.Manifest.Outputs {
			manifestOuts[i] = nexw5.NamedDigestPair{Name: o.Name, Digest: o.Ref.Digest}
		}
	}
	if len(result.Artifacts) <= 256 {
		resArts = make([]nexw5.NamedDigestPair, len(result.Artifacts))
		for i, a := range result.Artifacts {
			resArts[i] = nexw5.NamedDigestPair{Name: a.Slot, Digest: a.Digest}
		}
	}
	checkRes, err := nexw5.TryVerifyRequiredMethodBinding(nexw5.RequiredMethodReq{
		Outcome: string(result.Outcome), AcceptanceMatches: h.Task.AcceptanceHash == Hash([4]string{"nex/required-method/v1", criteriaHash, methodHash, slot}),
		Slot: slot, TaskOutputs: taskOuts, TaskOutputsHasSlotExtra: extraSlot,
		HasManifest: hasManifest, ManifestMethodMatches: hasManifest && h.Terminal.Manifest.MethodHash == methodHash,
		ManifestOutputs: manifestOuts, ResultArtifacts: resArts,
	})
	if err != nil {
		return fmt.Errorf("%w: required method binding verification failed", ErrProtocolEvidence)
	}
	if !checkRes.Ok {
		return fmt.Errorf("%w: %s", ErrProtocolEvidence, checkRes.Reason)
	}
	return h.Terminal.Manifest.Outputs[checkRes.MatchedOutputIndex].Ref.Verify(proof)
}
