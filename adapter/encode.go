package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	DomainProtocolCommandV3 = "nexum/adapter/protocol/v3\x00"
	DomainAccordCommandV3   = "nexum/adapter/accord/v3\x00"
)

// ProtocolActionV3 identifies the native V3 store mutation performed by a
// ProtocolCommandV3 against nex.ProtocolV3Store.
type ProtocolActionV3 string

const (
	ProtocolActionCreateV3     ProtocolActionV3 = "create"
	ProtocolActionTranscriptV3 ProtocolActionV3 = "transcript"
	ProtocolActionFinalizeV3   ProtocolActionV3 = "finalize"
)

// ProtocolCommandV3 is an explicit native V3 protocol command submitted to
// nex.ProtocolV3Store.
type ProtocolCommandV3 struct {
	WireGeneration int                        `json:"wire_generation"`
	WireSchema     string                     `json:"wire_schema"`
	WireKind       nex.WireKind               `json:"wire_kind"`
	ProtocolID     string                     `json:"protocol_id"`
	RequestID      string                     `json:"request_id"`
	Action         ProtocolActionV3           `json:"action"`
	Spec           *nex.ProtocolSpecV3        `json:"spec,omitempty"`
	Transcript     *nex.ProtocolV3Transcript  `json:"transcript,omitempty"`
	Authority      *nex.Public                `json:"authority,omitempty"`
	Terminal       *nex.TaskTerminalBindingV3 `json:"terminal,omitempty"`
	SoDProof       *nex.CausalSoDProofBundle  `json:"sod_proof,omitempty"`
}

// AccordCommandV3 submits a native tagged V3AccordExportBundle (public,
// two_phase_sealed, or threshold_paillier) to nex.AccordV3Store.
type AccordCommandV3 struct {
	WireGeneration int                      `json:"wire_generation"`
	WireSchema     string                   `json:"wire_schema"`
	WireKind       nex.WireKind             `json:"wire_kind"`
	AccordID       string                   `json:"accord_id"`
	RequestID      string                   `json:"request_id"`
	Bundle         nex.V3AccordExportBundle `json:"bundle"`
}

// SignedPayload is the exact persisted object replayed on every retry.
type SignedPayload struct {
	Version   int                `json:"version"`
	Kind      Kind               `json:"kind"`
	Operation *nex.Operation     `json:"operation,omitempty"`
	Protocol  *ProtocolCommandV3 `json:"protocol,omitempty"`
	Accord    *AccordCommandV3   `json:"accord,omitempty"`
	Signature []byte             `json:"signature"`
	ApplyAt   time.Time          `json:"apply_at,omitempty"`
}

func boundOrSentinel(s string, maxLen int, sentinel string) string {
	if v, ok := boundUTF8(s, maxLen); ok {
		return v
	}
	return sentinel
}

func protocolHeaderStep(cmd ProtocolCommandV3, normalize bool) (ProtocolCommandV3, error) {
	act, ok := boundUTF8(string(cmd.Action), 32)
	if !ok {
		return ProtocolCommandV3{}, fmt.Errorf("%w: invalid protocol v3 action %q", nex.ErrWireKindMismatch, cmd.Action)
	}
	ws := boundOrSentinel(cmd.WireSchema, 64, "__invalid__")
	wk := boundOrSentinel(string(cmd.WireKind), 64, "__invalid__")
	hdrRes, fErr := adapterw5.TryEncodeProtocolHeaderStep(normalize, act, int64(cmd.WireGeneration), ws, wk)
	res, err := unwrapW5(hdrRes, fErr, nex.ErrWireKindMismatch)
	if err != nil {
		return ProtocolCommandV3{}, err
	}
	if normalize {
		cmd.WireGeneration = int(res.WireGeneration)
		cmd.WireSchema = res.WireSchema
		cmd.WireKind = nex.WireKind(res.WireKind)
	}
	return cmd, nil
}

func normalizeProtocolCommandV3(cmd ProtocolCommandV3) (ProtocolCommandV3, error) {
	norm, err := protocolHeaderStep(cmd, true)
	if err != nil {
		return ProtocolCommandV3{}, err
	}
	if err := validateProtocolCommandV3(norm); err != nil {
		return ProtocolCommandV3{}, err
	}
	return norm, nil
}

func validateProtocolCommandV3(cmd ProtocolCommandV3) error {
	if _, err := protocolHeaderStep(cmd, false); err != nil {
		return err
	}
	var bodyMatches bool
	switch cmd.Action {
	case ProtocolActionCreateV3:
		bodyMatches = cmd.Spec != nil && cmd.Spec.ProtocolID == cmd.ProtocolID
	case ProtocolActionTranscriptV3:
		bodyMatches = cmd.Transcript != nil && cmd.Transcript.ProtocolID == cmd.ProtocolID
	case ProtocolActionFinalizeV3:
		bodyMatches = cmd.Terminal != nil && cmd.Terminal.ProtocolID == cmd.ProtocolID
	}
	res, err := adaptercore.TryEncodeValidateProtocolBody(
		string(cmd.Action), cmd.RequestID != "", cmd.ProtocolID != "",
		cmd.Spec != nil, cmd.Transcript != nil, cmd.Authority != nil, cmd.Terminal != nil, cmd.SoDProof != nil, bodyMatches,
	)
	if err != nil {
		return ErrItem
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrItem)
	}
	if cmd.Action == ProtocolActionTranscriptV3 {
		for _, se := range cmd.Transcript.Stages {
			if se.Report != nil && se.Report.WorkOutcome != "" {
				if err := nex.ValidateWorkOutcome(se.Report.WorkOutcome); err != nil {
					return fmt.Errorf("%w: %w", nex.ErrProtocolV3Transcript, err)
				}
			}
		}
	} else if cmd.Action == ProtocolActionFinalizeV3 {
		if err := nex.ValidateTerminalOutcome(cmd.Terminal.Outcome, cmd.Terminal.WorkOutcome); err != nil {
			if !errors.Is(err, nex.ErrTerminalBindingMismatch) {
				return fmt.Errorf("%w: %w", nex.ErrTerminalBindingMismatch, err)
			}
			return err
		}
	}
	return nil
}

func accordCommandStep(cmd AccordCommandV3, normalize bool) (AccordCommandV3, error) {
	bwk := boundOrSentinel(string(cmd.Bundle.WireKind), 64, "__invalid__")
	bws := boundOrSentinel(cmd.Bundle.WireSchema, 64, "__invalid__")
	cws := boundOrSentinel(cmd.WireSchema, 64, "__invalid__")
	cwk := boundOrSentinel(string(cmd.WireKind), 64, "__invalid__")
	var activeID string
	switch cmd.Bundle.WireKind {
	case nex.WireKindAccordPublicV3:
		if cmd.Bundle.Public != nil {
			activeID = cmd.Bundle.Public.Spec.AccordID
		}
	case nex.WireKindAccordTwoPhaseSealedV3:
		if cmd.Bundle.TwoPhaseSealed != nil {
			activeID = cmd.Bundle.TwoPhaseSealed.Spec.AccordID
		}
	case nex.WireKindAccordThresholdV3:
		if cmd.Bundle.Threshold != nil {
			activeID = cmd.Bundle.Threshold.Accord.Spec.AccordID
		}
	}
	accRes, fErr := adapterw5.TryEncodeAccordStep(
		normalize, cmd.RequestID != "", cmd.AccordID != "",
		int64(cmd.Bundle.WireGeneration), bws, bwk,
		cmd.Bundle.Public != nil, cmd.Bundle.TwoPhaseSealed != nil, cmd.Bundle.Threshold != nil,
		int64(cmd.WireGeneration), cws, cwk, activeID == cmd.AccordID,
	)
	res, err := unwrapW5(accRes, fErr, ErrItem)
	if err != nil {
		return AccordCommandV3{}, err
	}
	if normalize {
		cmd.Bundle.WireGeneration = int(res.BundleWireGeneration)
		cmd.Bundle.WireSchema = res.BundleWireSchema
		cmd.WireGeneration = int(res.CmdWireGeneration)
		cmd.WireSchema = res.CmdWireSchema
		if res.CopyCmdKindFromBundle {
			cmd.WireKind = cmd.Bundle.WireKind
		}
	}
	return cmd, nil
}

func normalizeAccordCommandV3(cmd AccordCommandV3) (AccordCommandV3, error) {
	return accordCommandStep(cmd, true)
}

func validateAccordCommandV3(cmd AccordCommandV3) error {
	_, err := accordCommandStep(cmd, false)
	return err
}

// SignProtocolCommandV3 validates V3 protocol command envelope fields and signs
// the canonical command digest with i under DomainProtocolCommandV3.
func SignProtocolCommandV3(i nex.Identity, cmd ProtocolCommandV3) ([]byte, error) {
	if _, err := i.Public(); err != nil {
		return nil, err
	}
	norm, err := normalizeProtocolCommandV3(cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrItem, err)
	}
	if _, err := nex.EncodeCanonicalJSON(norm, maxProtocolActionSignedObjectBytes(&norm)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrItem, err)
	}
	return nex.Sign(i, DomainProtocolCommandV3, norm), nil
}

// SignAccordCommandV3 validates V3 accord command envelope fields and signs the
// canonical command digest with i under DomainAccordCommandV3.
func SignAccordCommandV3(i nex.Identity, cmd AccordCommandV3) ([]byte, error) {
	if _, err := i.Public(); err != nil {
		return nil, err
	}
	norm, err := normalizeAccordCommandV3(cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrItem, err)
	}
	if _, err := nex.EncodeCanonicalJSON(norm, maxAccordActionSignedObjectBytes(&norm)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrItem, err)
	}
	return nex.Sign(i, DomainAccordCommandV3, norm), nil
}

func EncodeOperation(op nex.Operation, signature []byte, applyAt time.Time) ([]byte, error) {
	return json.Marshal(SignedPayload{Version: Version, Kind: KindAgreement, Operation: &op, Signature: append([]byte(nil), signature...), ApplyAt: applyAt})
}

func EncodeProtocol(cmd ProtocolCommandV3, signature []byte) ([]byte, error) {
	norm, err := normalizeProtocolCommandV3(cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrItem, err)
	}
	p := SignedPayload{Version: Version, Kind: KindProtocol, Protocol: &norm, Signature: append([]byte(nil), signature...)}
	raw, err := nex.EncodeCanonicalJSON(p, maxProtocolActionSignedObjectBytes(&norm))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrItem, err)
	}
	return raw, nil
}

func EncodeAccord(cmd AccordCommandV3, signature []byte) ([]byte, error) {
	norm, err := normalizeAccordCommandV3(cmd)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrItem, err)
	}
	p := SignedPayload{Version: Version, Kind: KindAccord, Accord: &norm, Signature: append([]byte(nil), signature...)}
	raw, err := nex.EncodeCanonicalJSON(p, maxAccordActionSignedObjectBytes(&norm))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrItem, err)
	}
	return raw, nil
}

func DecodePayload(raw []byte) (SignedPayload, error) {
	var p SignedPayload
	if err := nex.DecodeStrictJSON(raw, maxSignedObjectBytes(KindAccord), &p); err != nil {
		return SignedPayload{}, fmt.Errorf("%w: %w", ErrItem, err)
	}
	kindStr, ok := boundUTF8(string(p.Kind), 32)
	if !ok {
		return SignedPayload{}, ErrItem
	}
	res, err := adaptercore.TryEncodeValidatePayloadShape(
		int64(p.Version), kindStr, p.Operation != nil, p.Operation != nil && p.Operation.ID != "",
		p.Protocol != nil, p.Accord != nil, len(p.Signature) > 0,
	)
	if err != nil || !res.Ok {
		return SignedPayload{}, ErrItem
	}
	if p.Kind == KindProtocol {
		if err := validateProtocolCommandV3(*p.Protocol); err != nil {
			return SignedPayload{}, fmt.Errorf("%w: %w", ErrItem, err)
		}
	} else if p.Kind == KindAccord {
		if err := validateAccordCommandV3(*p.Accord); err != nil {
			return SignedPayload{}, fmt.Errorf("%w: %w", ErrItem, err)
		}
	}
	return p, nil
}

func CommandHash(signedObject []byte) string { return nex.Hash(signedObject) }

func SignResponse(i nex.Identity, r AuthenticatedResponse) []byte {
	return nex.Sign(i, DomainResponse, r)
}

func VerifyResponse(p nex.Public, r AuthenticatedResponse, signature []byte) error {
	return nex.Verify(p, DomainResponse, r, signature)
}

func SignFence(i nex.Identity, f Fence) []byte { return nex.Sign(i, DomainFence, f) }

func VerifyFence(p nex.Public, f Fence, signature []byte) error {
	return nex.Verify(p, DomainFence, f, signature)
}
