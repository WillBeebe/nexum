package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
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

func expectedProtocolWireKindV3(action ProtocolActionV3) (nex.WireKind, bool) {
	act, ok := boundUTF8(string(action), 32)
	if !ok {
		return "", false
	}
	res, err := adaptercore.TryEncodeExpectedProtocolWireKind(act)
	if err != nil || !res.Ok {
		return "", false
	}
	return nex.WireKind(res.Val), true
}

func normalizeProtocolCommandV3(cmd ProtocolCommandV3) (ProtocolCommandV3, error) {
	wantKind, ok := expectedProtocolWireKindV3(cmd.Action)
	if !ok {
		return ProtocolCommandV3{}, fmt.Errorf("%w: invalid protocol v3 action %q", nex.ErrWireKindMismatch, cmd.Action)
	}
	if cmd.WireGeneration == 0 {
		cmd.WireGeneration = nex.WireGenerationV3
	}
	if cmd.WireSchema == "" {
		cmd.WireSchema = nex.WireSchemaV3
	}
	if cmd.WireKind == "" {
		cmd.WireKind = wantKind
	}
	if err := validateProtocolCommandV3(cmd); err != nil {
		return ProtocolCommandV3{}, err
	}
	return cmd, nil
}

func validateProtocolCommandV3(cmd ProtocolCommandV3) error {
	wantKind, ok := expectedProtocolWireKindV3(cmd.Action)
	if !ok {
		return fmt.Errorf("%w: invalid protocol v3 action %q", nex.ErrWireKindMismatch, cmd.Action)
	}
	if err := nex.ValidateWireHeaderV3(cmd.WireGeneration, cmd.WireSchema, cmd.WireKind, wantKind); err != nil {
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

func normalizeAccordCommandV3(cmd AccordCommandV3) (AccordCommandV3, error) {
	if cmd.Bundle.WireGeneration == 0 {
		cmd.Bundle.WireGeneration = nex.WireGenerationV3
	}
	if cmd.Bundle.WireSchema == "" {
		cmd.Bundle.WireSchema = nex.WireSchemaV3
	}
	if cmd.WireGeneration == 0 {
		cmd.WireGeneration = nex.WireGenerationV3
	}
	if cmd.WireSchema == "" {
		cmd.WireSchema = nex.WireSchemaV3
	}
	if cmd.WireKind == "" {
		cmd.WireKind = cmd.Bundle.WireKind
	}
	if err := validateAccordCommandV3(cmd); err != nil {
		return AccordCommandV3{}, err
	}
	return cmd, nil
}

func accordExportBundleID(b nex.V3AccordExportBundle) (string, bool) {
	bodies := 0
	if b.Public != nil {
		bodies++
	}
	if b.TwoPhaseSealed != nil {
		bodies++
	}
	if b.Threshold != nil {
		bodies++
	}
	if bodies != 1 {
		return "", false
	}
	switch b.WireKind {
	case nex.WireKindAccordPublicV3:
		if b.Public == nil {
			return "", false
		}
		return b.Public.Spec.AccordID, true
	case nex.WireKindAccordTwoPhaseSealedV3:
		if b.TwoPhaseSealed == nil {
			return "", false
		}
		return b.TwoPhaseSealed.Spec.AccordID, true
	case nex.WireKindAccordThresholdV3:
		if b.Threshold == nil {
			return "", false
		}
		return b.Threshold.Accord.Spec.AccordID, true
	default:
		return "", false
	}
}

func validateAccordCommandV3(cmd AccordCommandV3) error {
	if cmd.RequestID == "" || cmd.AccordID == "" {
		return ErrItem
	}
	if err := nex.ValidateWireHeaderV3(cmd.Bundle.WireGeneration, cmd.Bundle.WireSchema, cmd.Bundle.WireKind, cmd.Bundle.WireKind); err != nil {
		return err
	}
	bundleID, ok := accordExportBundleID(cmd.Bundle)
	if !ok {
		return fmt.Errorf("%w: invalid V3AccordExportBundle body", nex.ErrWireKindMismatch)
	}
	if err := nex.ValidateWireHeaderV3(cmd.WireGeneration, cmd.WireSchema, cmd.WireKind, cmd.Bundle.WireKind); err != nil {
		return err
	}
	if bundleID != cmd.AccordID {
		return fmt.Errorf("%w: bundle accord_id %q does not match command accord_id %q", nex.ErrAccordStale, bundleID, cmd.AccordID)
	}
	return nil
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
