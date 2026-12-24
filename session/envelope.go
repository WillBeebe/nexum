package session

import (
	"encoding/json"
	"errors"

	"github.com/WillBeebe/nexum/v3/adapter"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/session/internal/sessioncore"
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

func classifyWirePrefix(plain []byte) string {
	pfx := plain
	if len(pfx) > 32 {
		pfx = pfx[:32]
	}
	cls, err := sessioncore.TryClassifyEnvelopePrefix(pfx)
	if err != nil {
		return "not_envelope"
	}
	return cls
}

// IsEnvelope reports whether plain begins with the active V3 agreement wire prefix.
// Retired V1/V2 prefixes return false here and are rejected fail-closed by decode.
func IsEnvelope(plain []byte) bool {
	return classifyWirePrefix(plain) == "v3"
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

func envelopePayloadIDMatch(e Envelope) bool {
	switch e.Kind {
	case kindOpen:
		return e.SpecV3 != nil && e.SpecV3.ProtocolID == e.ProtocolID
	case kindPublicAccordOpen:
		return e.PublicAccordSpec != nil && e.PublicAccordSpec.AccordID == e.ProtocolID
	case kindPublicAccordPropose:
		return e.PublicAccordProposal != nil && e.PublicAccordProposal.AccordID == e.ProtocolID
	case kindPublicAccordAttest:
		return e.PublicAccordAttest != nil && e.PublicAccordAttest.AccordID == e.ProtocolID
	case kindPublicAccordFreeze:
		return e.PublicAccordFreeze != nil && e.PublicAccordFreeze.AccordID == e.ProtocolID
	case kindPublicAccordBallot:
		return e.PublicAccordBallot != nil && e.PublicAccordBallot.AccordID == e.ProtocolID
	case kindPublicAccordVeto:
		return e.PublicAccordVeto != nil && e.PublicAccordVeto.AccordID == e.ProtocolID
	case kindTwoPhaseOpen:
		return e.TwoPhaseSpec != nil && e.TwoPhaseSpec.AccordID == e.ProtocolID
	case kindTwoPhasePropose:
		return e.TwoPhaseProposal != nil && e.TwoPhaseProposal.AccordID == e.ProtocolID
	case kindTwoPhaseAttest:
		return e.TwoPhaseAttest != nil && e.TwoPhaseAttest.AccordID == e.ProtocolID
	case kindTwoPhaseFreeze:
		return e.TwoPhaseFreeze != nil && e.TwoPhaseFreeze.AccordID == e.ProtocolID
	case kindTwoPhaseBallot:
		return e.TwoPhaseBallot != nil && e.TwoPhaseBallot.AccordID == e.ProtocolID
	case kindTwoPhaseTally:
		if e.TwoPhaseBundle != nil && e.TwoPhaseBundle.Spec.AccordID != e.ProtocolID {
			return false
		}
		if e.TwoPhaseThresholdBundle != nil && e.TwoPhaseThresholdBundle.Accord.Spec.AccordID != e.ProtocolID {
			return false
		}
		return true
	case kindTwoPhaseThresholdPartial:
		return e.TwoPhaseSnap != nil && e.TwoPhaseSnap.AccordID == e.ProtocolID
	case kindStreamingReport:
		return e.StreamingReport != nil && e.StreamingReport.TaskID == e.ProtocolID
	default:
		return true
	}
}

func decode(plain []byte) (Envelope, error) {
	switch classifyWirePrefix(plain) {
	case "retired":
		return Envelope{}, adapter.ErrForeign
	case "v3":
	default:
		return Envelope{}, errNotEnvelope
	}
	body := plain[len(magicV3):]
	var env Envelope
	if err := nex.DecodeStrictJSON(body, nex.MaxWireBundleBytes, &env); err != nil {
		return Envelope{}, adapter.ErrForeign
	}
	req := sessioncore.EnvelopeDecodeReq{
		Version:               int64(env.Version),
		Kind:                  env.Kind,
		SenderValid:           env.Sender.Validate() == nil,
		ProtocolIdNonempty:    env.ProtocolID != "",
		CommandHashNonempty:   env.CommandHash != "",
		HasSpecV3:             env.SpecV3 != nil,
		HasSigned:             len(env.Signed) != 0,
		HasAckPair:            env.Ack != nil || len(env.AckSignature) != 0,
		HasHandoffPair:        env.HandoffV3 != nil || env.HandoffPins != nil,
		HasPubSpec:            env.PublicAccordSpec != nil,
		HasPubProposal:        env.PublicAccordProposal != nil,
		HasPubAttest:          env.PublicAccordAttest != nil,
		HasPubFreeze:          env.PublicAccordFreeze != nil,
		HasPubBallot:          env.PublicAccordBallot != nil,
		HasPubVeto:            env.PublicAccordVeto != nil,
		HasAccordExport:       env.AccordExport != nil,
		HasTpSpec:             env.TwoPhaseSpec != nil,
		HasTpProposal:         env.TwoPhaseProposal != nil,
		HasTpAttest:           env.TwoPhaseAttest != nil,
		HasTpFreeze:           env.TwoPhaseFreeze != nil,
		HasTpBallot:           env.TwoPhaseBallot != nil,
		HasTpBundle:           env.TwoPhaseBundle != nil,
		HasTpThresholdBundle:  env.TwoPhaseThresholdBundle != nil,
		HasTpPartialPair:      env.TwoPhaseSnap != nil || env.TwoPhasePartial != nil,
		HasCausalSod:          env.CausalSoD != nil,
		HasStreamingPair:      env.StreamingReport != nil || env.WorkerPub != nil,
		PayloadIdMatchesProto: envelopePayloadIDMatch(env),
		AckComplete: env.Ack != nil && len(env.AckSignature) != 0 &&
			env.Ack.ProtocolID == env.ProtocolID && env.Ack.CommandHash == env.CommandHash && env.Ack.ReceiptHead != "",
		HandoffComplete: env.HandoffV3 != nil && env.HandoffPins != nil &&
			env.HandoffPins.ExpectedTaskID != "" && env.HandoffPins.ExpectedResultHash != "" &&
			env.HandoffPins.ExpectedTaskID == env.ProtocolID,
		TpSnapPresent:    env.TwoPhaseSnap != nil,
		TpPartialPresent: env.TwoPhasePartial != nil,
		TpPartialMatchesSnap: env.TwoPhasePartial != nil && env.TwoPhaseSnap != nil &&
			env.TwoPhasePartial.AccordID == env.ProtocolID &&
			env.TwoPhasePartial.AggregateDigest == env.TwoPhaseSnap.AggregateDigest,
		StreamingComplete: env.StreamingReport != nil && env.WorkerPub != nil,
	}
	res, ferr := sessioncore.TryValidateEnvelopeDecode(req)
	if ferr != nil || !res.Ok {
		return Envelope{}, adapter.ErrForeign
	}
	if env.Kind == kindAck {
		if err := nex.Verify(env.Sender, ackSignDomain, *env.Ack, env.AckSignature); err != nil {
			return Envelope{}, adapter.ErrForeign
		}
	}
	return env, nil
}

var errNotEnvelope = errors.New("agreement: not an agreement envelope")
