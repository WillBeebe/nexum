package session

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	retiredMagicV1 = "comlink-agreement-v1\n"
	retiredMagicV2 = "comlink-agreement-v2\n"
	magicV3        = "comlink-agreement-v3\n"
	versionV3      = 3
	ackSignDomain  = "comlink-agreement-ack/v1"
)

const (
	kindOpen                     = "open_v3"
	kindApply                    = "apply_v3"
	kindAck                      = "ack_v3"
	kindHandoff                  = "handoff_v3"
	kindPublicAccordOpen         = "public_accord_open"
	kindPublicAccordPropose      = "public_accord_propose"
	kindPublicAccordAttest       = "public_accord_attest"
	kindPublicAccordFreeze       = "public_accord_freeze"
	kindPublicAccordBallot       = "public_accord_ballot"
	kindPublicAccordVeto         = "public_accord_veto"
	kindAccordExport             = "accord_export_v3"
	kindTwoPhaseOpen             = "twophase_open"
	kindTwoPhasePropose          = "twophase_propose"
	kindTwoPhaseAttest           = "twophase_attest"
	kindTwoPhaseFreeze           = "twophase_freeze"
	kindTwoPhaseBallot           = "twophase_ballot"
	kindTwoPhaseTally            = "twophase_tally"
	kindTwoPhaseThresholdPartial = "twophase_threshold_partial"
	kindCausalSoD                = "causal_sod"
	kindStreamingReport          = "streaming_report"
)

// AckPayload is signed by the receiving endpoint after durably applying a V3
// protocol, handoff, public/sealed/threshold Accord, CausalSoD, or streaming
// report envelope to its local store. It contains zero speech.
type AckPayload struct {
	ProtocolID  string `json:"protocol_id"`
	CommandHash string `json:"command_hash"`
	ReceiptHead string `json:"receipt_head"`
	Phase       string `json:"phase"`
}

// Envelope is the native V3 object carried inside an encrypted agree packet
// under the comlink-agreement-v3 prefix. Retired V1/V2 wire prefixes and fields
// are rejected fail-closed. Speech never uses this prefix.
type Envelope struct {
	Version                 int                                     `json:"version"`
	Kind                    string                                  `json:"kind"`
	ProtocolID              string                                  `json:"protocol_id"`
	SpecV3                  *nex.ProtocolSpecV3                     `json:"spec_v3,omitempty"`
	Signed                  []byte                                  `json:"signed,omitempty"`
	Ack                     *AckPayload                             `json:"ack,omitempty"`
	AckSignature            []byte                                  `json:"ack_signature,omitempty"`
	HandoffV3               *nex.TaskHandoffV3                      `json:"handoff_v3,omitempty"`
	HandoffPins             *nex.TaskHandoffV3Pins                  `json:"handoff_pins,omitempty"`
	PublicAccordSpec        *nex.PublicAccordV3Spec                 `json:"public_accord_spec,omitempty"`
	PublicAccordProposal    *nex.PublicAccordV3Proposal             `json:"public_accord_proposal,omitempty"`
	PublicAccordAttest      *nex.PublicAccordV3Attest               `json:"public_accord_attest,omitempty"`
	PublicAccordFreeze      *nex.PublicAccordV3Freeze               `json:"public_accord_freeze,omitempty"`
	PublicAccordBallot      *nex.PublicAccordV3Ballot               `json:"public_accord_ballot,omitempty"`
	PublicAccordVeto        *nex.PublicAccordV3Veto                 `json:"public_accord_veto,omitempty"`
	AccordExport            *nex.V3AccordExportBundle               `json:"accord_export,omitempty"`
	TwoPhaseSpec            *nex.TwoPhaseSealedAccordSpec           `json:"two_phase_spec,omitempty"`
	TwoPhaseProposal        *nex.SignedOptionProposal               `json:"two_phase_proposal,omitempty"`
	TwoPhaseAttest          *nex.TwoPhaseSignedAttest               `json:"two_phase_attest,omitempty"`
	TwoPhaseFreeze          *nex.FreezeOptionsCommitment            `json:"two_phase_freeze,omitempty"`
	TwoPhaseBallot          *nex.TwoPhaseSealedBallot               `json:"two_phase_ballot,omitempty"`
	TwoPhaseBundle          *nex.TwoPhaseSealedAccordBundle         `json:"two_phase_bundle,omitempty"`
	TwoPhaseThresholdBundle *nex.TwoPhaseThresholdAccordBundle      `json:"two_phase_threshold_bundle,omitempty"`
	TwoPhaseSnap            *nex.TwoPhaseThresholdSnapshot          `json:"two_phase_snap,omitempty"`
	TwoPhasePartial         *nex.TwoPhaseThresholdPartialDecryption `json:"two_phase_partial,omitempty"`
	CausalSoD               *nex.CausalSoDProofBundle               `json:"causal_sod,omitempty"`
	StreamingReport         *nex.StreamingWorkReport                `json:"streaming_report,omitempty"`
	WorkerPub               *nex.Public                             `json:"worker_pub,omitempty"`
	Sender                  nex.Public                              `json:"sender"`
	CommandHash             string                                  `json:"command_hash"`
}

// IsEnvelope reports whether plain begins with the active V3 agreement wire prefix.
// Retired V1/V2 prefixes return false here and are rejected fail-closed by decode.
func IsEnvelope(plain []byte) bool {
	return bytes.HasPrefix(plain, []byte(magicV3))
}

func encode(env Envelope) ([]byte, error) {
	env.Version = versionV3
	body, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(magicV3)+len(body))
	out = append(out, magicV3...)
	out = append(out, body...)
	return out, nil
}

func (e Envelope) populatedPayloadCount() int {
	n := 0
	if e.SpecV3 != nil {
		n++
	}
	if len(e.Signed) != 0 {
		n++
	}
	if e.Ack != nil || len(e.AckSignature) != 0 {
		n++
	}
	if e.HandoffV3 != nil || e.HandoffPins != nil {
		n++
	}
	if e.PublicAccordSpec != nil {
		n++
	}
	if e.PublicAccordProposal != nil {
		n++
	}
	if e.PublicAccordAttest != nil {
		n++
	}
	if e.PublicAccordFreeze != nil {
		n++
	}
	if e.PublicAccordBallot != nil {
		n++
	}
	if e.PublicAccordVeto != nil {
		n++
	}
	if e.AccordExport != nil {
		n++
	}
	if e.TwoPhaseSpec != nil {
		n++
	}
	if e.TwoPhaseProposal != nil {
		n++
	}
	if e.TwoPhaseAttest != nil {
		n++
	}
	if e.TwoPhaseFreeze != nil {
		n++
	}
	if e.TwoPhaseBallot != nil {
		n++
	}
	if e.TwoPhaseBundle != nil {
		n++
	}
	if e.TwoPhaseThresholdBundle != nil {
		n++
	}
	if e.TwoPhaseSnap != nil || e.TwoPhasePartial != nil {
		n++
	}
	if e.CausalSoD != nil {
		n++
	}
	if e.StreamingReport != nil || e.WorkerPub != nil {
		n++
	}
	return n
}

func decode(plain []byte) (Envelope, error) {
	if bytes.HasPrefix(plain, []byte(retiredMagicV1)) || bytes.HasPrefix(plain, []byte(retiredMagicV2)) {
		return Envelope{}, adapter.ErrForeign
	}
	if !bytes.HasPrefix(plain, []byte(magicV3)) {
		return Envelope{}, errNotEnvelope
	}
	body := plain[len(magicV3):]
	var env Envelope
	if err := nex.DecodeStrictJSON(body, nex.MaxWireBundleBytes, &env); err != nil || env.Version != versionV3 {
		return Envelope{}, adapter.ErrForeign
	}
	if env.Sender.Validate() != nil || env.ProtocolID == "" || env.CommandHash == "" {
		return Envelope{}, adapter.ErrForeign
	}
	if env.populatedPayloadCount() != 1 {
		return Envelope{}, adapter.ErrForeign
	}
	switch env.Kind {
	case kindOpen:
		if env.SpecV3 == nil || env.SpecV3.ProtocolID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindApply:
		if len(env.Signed) == 0 {
			return Envelope{}, adapter.ErrForeign
		}
	case kindAck:
		if env.Ack == nil || len(env.AckSignature) == 0 ||
			env.Ack.ProtocolID != env.ProtocolID || env.Ack.CommandHash != env.CommandHash || env.Ack.ReceiptHead == "" {
			return Envelope{}, adapter.ErrForeign
		}
		if err := nex.Verify(env.Sender, ackSignDomain, *env.Ack, env.AckSignature); err != nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindHandoff:
		if env.HandoffV3 == nil || env.HandoffPins == nil ||
			env.HandoffPins.ExpectedTaskID == "" || env.HandoffPins.ExpectedResultHash == "" ||
			env.HandoffPins.ExpectedTaskID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindPublicAccordOpen:
		if env.PublicAccordSpec == nil || env.PublicAccordSpec.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindPublicAccordPropose:
		if env.PublicAccordProposal == nil || env.PublicAccordProposal.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindPublicAccordAttest:
		if env.PublicAccordAttest == nil || env.PublicAccordAttest.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindPublicAccordFreeze:
		if env.PublicAccordFreeze == nil || env.PublicAccordFreeze.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindPublicAccordBallot:
		if env.PublicAccordBallot == nil || env.PublicAccordBallot.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindPublicAccordVeto:
		if env.PublicAccordVeto == nil || env.PublicAccordVeto.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindAccordExport:
		if env.AccordExport == nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseOpen:
		if env.TwoPhaseSpec == nil || env.TwoPhaseSpec.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhasePropose:
		if env.TwoPhaseProposal == nil || env.TwoPhaseProposal.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseAttest:
		if env.TwoPhaseAttest == nil || env.TwoPhaseAttest.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseFreeze:
		if env.TwoPhaseFreeze == nil || env.TwoPhaseFreeze.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseBallot:
		if env.TwoPhaseBallot == nil || env.TwoPhaseBallot.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseTally:
		if (env.TwoPhaseBundle != nil) == (env.TwoPhaseThresholdBundle != nil) {
			return Envelope{}, adapter.ErrForeign
		}
		if env.TwoPhaseBundle != nil && env.TwoPhaseBundle.Spec.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
		if env.TwoPhaseThresholdBundle != nil && env.TwoPhaseThresholdBundle.Accord.Spec.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	case kindTwoPhaseThresholdPartial:
		if env.TwoPhaseSnap == nil || env.TwoPhaseSnap.AccordID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
		if env.TwoPhasePartial != nil && (env.TwoPhasePartial.AccordID != env.ProtocolID || env.TwoPhasePartial.AggregateDigest != env.TwoPhaseSnap.AggregateDigest) {
			return Envelope{}, adapter.ErrForeign
		}
	case kindCausalSoD:
		if env.CausalSoD == nil {
			return Envelope{}, adapter.ErrForeign
		}
	case kindStreamingReport:
		if env.StreamingReport == nil || env.WorkerPub == nil || env.StreamingReport.TaskID != env.ProtocolID {
			return Envelope{}, adapter.ErrForeign
		}
	default:
		return Envelope{}, adapter.ErrForeign
	}
	return env, nil
}

var errNotEnvelope = errors.New("agreement: not an agreement envelope")
