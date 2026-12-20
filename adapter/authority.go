package adapter

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/WillBeebe/nexum/v3/internal/nexum"
	"github.com/WillBeebe/nexum/v3/nex"
)

var (
	_ Authority = (*StoreAuthority)(nil)
	_ Authority = (*ProtocolAuthority)(nil)
	_ Authority = (*AccordAuthority)(nil)
)

func baseResponse(item OutboundItem) AuthenticatedResponse {
	return AuthenticatedResponse{
		Version:     Version,
		Tenant:      item.Tenant,
		AgreementID: item.AgreementID,
		RequestID:   item.OperationID,
		CommandHash: CommandHash(item.SignedObject),
	}
}

func refusalResponse(base AuthenticatedResponse, err error, definitive bool) (AuthenticatedResponse, error) {
	base.Kind = ResultRefused
	base.Definitive = definitive
	base.Error = err.Error()
	return base, err
}

func prepareAuthorityApply(item OutboundItem, tenant string, wantKind Kind) (AuthenticatedResponse, SignedPayload, error) {
	base := baseResponse(item)
	if item.Tenant != tenant {
		resp, err := refusalResponse(base, ErrTenant, false)
		return resp, SignedPayload{}, err
	}
	if item.Kind != wantKind {
		resp, err := refusalResponse(base, ErrItem, true)
		return resp, SignedPayload{}, err
	}
	payload, err := DecodePayload(item.SignedObject)
	if err != nil || payload.Kind != wantKind {
		resp, rerr := refusalResponse(base, ErrItem, true)
		return resp, SignedPayload{}, rerr
	}
	return base, payload, nil
}

func classifyError(base AuthenticatedResponse, err error, isDefinitive func(error) bool) (AuthenticatedResponse, error) {
	if errors.Is(err, nex.ErrCommitUncertain) {
		base.Kind = ResultUncertain
		base.Error = err.Error()
		return base, err
	}
	if errors.Is(err, nex.ErrOperationConflict) {
		base.Kind = ResultConflict
		base.Error = err.Error()
		return base, err
	}
	base.Kind = ResultRefused
	base.Error = err.Error()
	if isDefinitive != nil {
		base.Definitive = isDefinitive(err)
	}
	return base, err
}

func classifyHead(base AuthenticatedResponse, head, phase, outcome string, err error, isDefinitive func(error) bool) (AuthenticatedResponse, error) {
	if err == nil {
		base.Kind = ResultAgreement
		base.ReceiptHead = head
		base.Phase = phase
		base.WorkOutcome = outcome
		return base, nil
	}
	return classifyError(base, err, isDefinitive)
}

// StoreAuthority submits exact signed operations to nex.Store.
type StoreAuthority struct {
	Tenant   string
	Store    *nex.Store
	Now      func() time.Time
	DropNext bool
}

func (a *StoreAuthority) clock() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now().UTC()
}

func (a *StoreAuthority) Apply(item OutboundItem) (AuthenticatedResponse, error) {
	base, payload, err := prepareAuthorityApply(item, a.Tenant, KindAgreement)
	if err != nil {
		return base, err
	}
	if payload.Operation == nil {
		return refusalResponse(base, ErrItem, true)
	}
	op := *payload.Operation
	if op.Command.Terms != item.AgreementID || op.ID != item.OperationID {
		return refusalResponse(base, ErrForeign, true)
	}
	// The receiver's clock is the service time. A caller-supplied ApplyAt
	// cannot backdate a first application. Exact committed retries still
	// return their historical result inside Store.Apply.
	result, err := a.Store.Apply(item.AgreementID, op, payload.Signature, a.clock())
	if a.DropNext {
		a.DropNext = false
		base.Kind = ResultUncertain
		return base, ErrLostResponse
	}
	return classifyStore(base, result, err)
}

func (a *StoreAuthority) View(tenant, agreementID string) (ViewSnapshot, error) {
	if tenant != a.Tenant {
		return ViewSnapshot{}, ErrTenant
	}
	v, err := a.Store.View(agreementID)
	if err != nil {
		return ViewSnapshot{}, err
	}
	return ViewSnapshot{AgreementID: agreementID, Head: v.Head, Status: v.Status}, nil
}

func classifyStore(base AuthenticatedResponse, result nex.Result, err error) (AuthenticatedResponse, error) {
	if err == nil {
		copy := result
		base.Kind = ResultAgreement
		base.Result = &copy
		base.ReceiptHead = result.Head
		return base, nil
	}
	return classifyError(base, err, definitiveRefusal)
}

func definitiveRefusal(err error) bool {
	if err == nil || errors.Is(err, nex.ErrCommitUncertain) {
		return false
	}
	if errors.Is(err, nexum.ErrTakeback) || errors.Is(err, nex.ErrProtocolStale) {
		return true
	}
	switch err.Error() {
	case "stale or foreign command", "nex: foreign operation", "invalid signature":
		return true
	default:
		return false
	}
}

// ProtocolAuthority submits exact signed V3 protocol commands to nex.ProtocolV3Store.
//
// When Submitters is non-empty, ProtocolActionCreateV3 must be signed by one of
// those configured trust-anchor keys. When Submitters is empty, initial creation
// is first-writer-wins authenticated against cmd.Spec.Participants (Store.Create
// rejects conflicting IDs with ErrExists). TranscriptV3 and FinalizeV3 always
// authenticate against the stored ProtocolSpecV3's Participants.
type ProtocolAuthority struct {
	Tenant     string
	Store      *nex.ProtocolV3Store
	SoDContext nex.TrustedSoDContextV3
	// Submitters optionally anchors ProtocolActionCreateV3 to a configured set
	// of trusted keys instead of first-writer-wins on cmd.Spec.Participants.
	Submitters []nex.Public
	DropNext   bool
	mu         sync.Mutex
}

func protocolDerivedHead(v nex.ProtocolV3DerivedIndex) string {
	if v.TerminalHead != "" {
		return v.TerminalHead
	}
	if v.TranscriptDigest != "" {
		return v.TranscriptDigest
	}
	return v.SpecDigest
}

func (a *ProtocolAuthority) Apply(item OutboundItem) (AuthenticatedResponse, error) {
	if a == nil {
		return refusalResponse(baseResponse(item), ErrItem, false)
	}
	base, payload, err := prepareAuthorityApply(item, a.Tenant, KindProtocol)
	if err != nil {
		return base, err
	}
	if payload.Protocol == nil {
		return refusalResponse(base, ErrItem, true)
	}
	cmd := *payload.Protocol
	if cmd.ProtocolID != item.AgreementID || cmd.RequestID != item.OperationID {
		return refusalResponse(base, ErrForeign, true)
	}
	if err := validateProtocolCommandV3(cmd); err != nil {
		return refusalResponse(base, err, true)
	}
	if a.Store == nil {
		return refusalResponse(base, fmt.Errorf("%w: protocol store is nil", ErrItem), false)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	var head, phase, outcome string
	var missingTranscriptOnFinalize bool
	switch cmd.Action {
	case ProtocolActionCreateV3:
		allowed := a.Submitters
		if len(allowed) == 0 {
			allowed = cmd.Spec.Participants
		}
		if !verifyAnyParticipant(allowed, DomainProtocolCommandV3, cmd, payload.Signature) {
			return refusalResponse(base, nex.ErrProtocolV3Signature, true)
		}
		_, err = a.Store.Create(*cmd.Spec)
		if errors.Is(err, nex.ErrExists) {
			rawSpec, _, _, _, expErr := a.Store.ExportSignedBytes(cmd.ProtocolID)
			wantSpec, encErr := nex.EncodeProtocolSpecV3Canonical(*cmd.Spec)
			if expErr == nil && encErr == nil && bytes.Equal(rawSpec, wantSpec) {
				idx, viewErr := a.Store.View(cmd.ProtocolID)
				if viewErr == nil {
					err = nil
					head = idx.SpecDigest
					phase = "open"
					outcome = ""
				} else {
					err = viewErr
				}
			} else if expErr == nil && encErr == nil {
				err = nex.ErrOperationConflict
			}
		} else if err == nil {
			idx, viewErr := a.Store.View(cmd.ProtocolID)
			if viewErr == nil {
				head = idx.SpecDigest
				phase = "open"
				outcome = ""
			} else {
				err = viewErr
			}
		}
	case ProtocolActionTranscriptV3:
		rawSpec, _, _, _, expErr := a.Store.ExportSignedBytes(cmd.ProtocolID)
		if expErr != nil {
			return classifyProtocol(base, "", "", "", expErr)
		}
		spec, decErr := nex.DecodeProtocolSpecV3Strict(rawSpec)
		if decErr != nil {
			return classifyProtocol(base, "", "", "", fmt.Errorf("%w: %w", nex.ErrCorruptStore, decErr))
		}
		if !verifyAnyParticipant(spec.Participants, DomainProtocolCommandV3, cmd, payload.Signature) {
			return refusalResponse(base, nex.ErrProtocolV3Signature, true)
		}
		var idx nex.ProtocolV3DerivedIndex
		idx, err = a.Store.RecordTranscript(cmd.ProtocolID, *cmd.Transcript, cmd.SoDProof, a.SoDContext)
		if errors.Is(err, nex.ErrProtocolV3Transition) {
			_, rawTr, _, rawSoD, expErr := a.Store.ExportSignedBytes(cmd.ProtocolID)
			wantTr, encErr := nex.EncodeProtocolV3TranscriptCanonical(*cmd.Transcript)
			var wantSoD []byte
			if cmd.SoDProof != nil && encErr == nil {
				wantSoD, encErr = nex.EncodeCanonicalJSON(cmd.SoDProof, nex.MaxWireBundleBytes)
			}
			if expErr == nil && encErr == nil && len(rawTr) > 0 && bytes.Equal(rawTr, wantTr) && bytes.Equal(rawSoD, wantSoD) {
				vIdx, viewErr := a.Store.View(cmd.ProtocolID)
				if viewErr == nil {
					err = nil
					head = vIdx.TranscriptDigest
					phase = "active"
					outcome = ""
				} else {
					err = viewErr
				}
			} else if expErr == nil && encErr == nil && len(rawTr) > 0 {
				err = nex.ErrOperationConflict
			}
		} else if err == nil {
			head = idx.TranscriptDigest
			phase = "active"
			outcome = ""
		}
	case ProtocolActionFinalizeV3:
		rawSpec, _, _, _, expErr := a.Store.ExportSignedBytes(cmd.ProtocolID)
		if expErr != nil {
			return classifyProtocol(base, "", "", "", expErr)
		}
		spec, decErr := nex.DecodeProtocolSpecV3Strict(rawSpec)
		if decErr != nil {
			return classifyProtocol(base, "", "", "", fmt.Errorf("%w: %w", nex.ErrCorruptStore, decErr))
		}
		if !verifyAnyParticipant(spec.Participants, DomainProtocolCommandV3, cmd, payload.Signature) {
			return refusalResponse(base, nex.ErrProtocolV3Signature, true)
		}
		var idx nex.ProtocolV3DerivedIndex
		idx, err = a.Store.Finalize(cmd.ProtocolID, *cmd.Authority, *cmd.Terminal, cmd.SoDProof, a.SoDContext)
		if err == nil {
			head = idx.TerminalHead
			phase = idx.ProtocolPhase
			outcome = string(idx.Outcome)
		} else if errors.Is(err, nex.ErrTerminalBindingMismatch) ||
			errors.Is(err, nex.ErrProtocolV3Evidence) ||
			errors.Is(err, nex.ErrProtocolV3Transcript) {
			if _, curTr, _, _, curErr := a.Store.ExportSignedBytes(cmd.ProtocolID); curErr == nil && len(curTr) == 0 {
				missingTranscriptOnFinalize = true
			}
		}
	default:
		return refusalResponse(base, ErrItem, true)
	}

	if a.DropNext {
		a.DropNext = false
		base.Kind = ResultUncertain
		return base, ErrLostResponse
	}
	if missingTranscriptOnFinalize {
		return refusalResponse(base, err, false)
	}
	return classifyProtocol(base, head, phase, outcome, err)
}

func verifyAnyParticipant(participants []nex.Public, domain string, cmd any, signature []byte) bool {
	for _, p := range participants {
		if nex.Verify(p, domain, cmd, signature) == nil {
			return true
		}
	}
	return false
}

func accordExportParticipants(b nex.V3AccordExportBundle) []nex.Public {
	switch b.WireKind {
	case nex.WireKindAccordPublicV3:
		if b.Public != nil {
			return b.Public.Spec.Participants
		}
	case nex.WireKindAccordTwoPhaseSealedV3:
		if b.TwoPhaseSealed != nil {
			return b.TwoPhaseSealed.Spec.Participants
		}
	case nex.WireKindAccordThresholdV3:
		if b.Threshold != nil {
			return b.Threshold.Accord.Spec.Participants
		}
	}
	return nil
}

func accordExportSpecDigest(b nex.V3AccordExportBundle) (nex.WireKind, string, error) {
	switch b.WireKind {
	case nex.WireKindAccordPublicV3:
		if b.Public == nil {
			return "", "", nex.ErrPublicAccordV3Spec
		}
		d, err := b.Public.Spec.SpecDigest()
		if err != nil {
			return "", "", err
		}
		return b.WireKind, d, nil
	case nex.WireKindAccordTwoPhaseSealedV3:
		if b.TwoPhaseSealed == nil {
			return "", "", nex.ErrTwoPhaseSpec
		}
		d, err := b.TwoPhaseSealed.Spec.SpecDigest()
		if err != nil {
			return "", "", err
		}
		return b.WireKind, hex.EncodeToString(d[:]), nil
	case nex.WireKindAccordThresholdV3:
		if b.Threshold == nil {
			return "", "", nex.ErrTwoPhaseSpec
		}
		d, err := b.Threshold.Accord.Spec.SpecDigest()
		if err != nil {
			return "", "", err
		}
		return b.WireKind, hex.EncodeToString(d[:]), nil
	default:
		return "", "", nex.ErrWireKindMismatch
	}
}

func (a *ProtocolAuthority) View(tenant, agreementID string) (ViewSnapshot, error) {
	if a == nil {
		return ViewSnapshot{}, ErrItem
	}
	if tenant != a.Tenant {
		return ViewSnapshot{}, ErrTenant
	}
	if a.Store == nil {
		return ViewSnapshot{}, fmt.Errorf("%w: protocol store is nil", ErrItem)
	}
	v, err := a.Store.View(agreementID)
	if err != nil {
		return ViewSnapshot{}, err
	}
	return ViewSnapshot{
		AgreementID: agreementID,
		Head:        protocolDerivedHead(v),
		Phase:       v.ProtocolPhase,
		WorkOutcome: string(v.Outcome),
	}, nil
}

func classifyProtocol(base AuthenticatedResponse, head, phase, outcome string, err error) (AuthenticatedResponse, error) {
	return classifyHead(base, head, phase, outcome, err, definitiveProtocolRefusal)
}

func definitiveProtocolRefusal(err error) bool {
	if err == nil || errors.Is(err, nex.ErrCommitUncertain) {
		return false
	}
	if errors.Is(err, nex.ErrNotFound) || errors.Is(err, nex.ErrSoDContextMissingV3) {
		return false
	}
	if errors.Is(err, nex.ErrProtocolStale) ||
		errors.Is(err, nex.ErrProtocolAuthority) ||
		errors.Is(err, nex.ErrProtocolSpec) ||
		errors.Is(err, nex.ErrProtocolEvidence) ||
		errors.Is(err, nex.ErrProtocolV3Spec) ||
		errors.Is(err, nex.ErrProtocolV3Cycle) ||
		errors.Is(err, nex.ErrProtocolV3Unreachable) ||
		errors.Is(err, nex.ErrProtocolV3SoD) ||
		errors.Is(err, nex.ErrProtocolV3Quorum) ||
		errors.Is(err, nex.ErrProtocolV3Review) ||
		errors.Is(err, nex.ErrProtocolV3Signature) ||
		errors.Is(err, nex.ErrProtocolV3Transition) ||
		errors.Is(err, nex.ErrProtocolV3Transcript) ||
		errors.Is(err, nex.ErrProtocolV3Evidence) ||
		errors.Is(err, nex.ErrTerminalBindingMismatch) ||
		errors.Is(err, nex.ErrTaskHandoffV3) ||
		errors.Is(err, nex.ErrSoDPolicyMismatchV3) ||
		errors.Is(err, nex.ErrCausalSoDViolation) ||
		errors.Is(err, nex.ErrForkTaintViolation) ||
		errors.Is(err, nex.ErrLatentTaintViolation) ||
		errors.Is(err, nex.ErrDissentSeizeViolation) ||
		errors.Is(err, nex.ErrWinnerAlreadyCommitted) ||
		errors.Is(err, nex.ErrAttemptAlreadyPruned) ||
		errors.Is(err, nex.ErrSpeculativeAttempt) ||
		isWireOrStoreRefusal(err) {
		return true
	}
	return definitiveRefusal(err)
}

func isWireOrStoreRefusal(err error) bool {
	return errors.Is(err, nex.ErrWireDecode) ||
		errors.Is(err, nex.ErrWirePayloadTooLarge) ||
		errors.Is(err, nex.ErrWireInvalidUTF8) ||
		errors.Is(err, nex.ErrWireDuplicateKey) ||
		errors.Is(err, nex.ErrWireUnknownField) ||
		errors.Is(err, nex.ErrWireTrailingData) ||
		errors.Is(err, nex.ErrWireUnsafeNumber) ||
		errors.Is(err, nex.ErrWireDepthExceeded) ||
		errors.Is(err, nex.ErrWireNullValue) ||
		errors.Is(err, nex.ErrWireUnsupportedGeneration) ||
		errors.Is(err, nex.ErrWireUnsupportedSchema) ||
		errors.Is(err, nex.ErrWireKindMismatch) ||
		errors.Is(err, nex.ErrStoreProfileMissing) ||
		errors.Is(err, nex.ErrStoreProfileMismatch) ||
		errors.Is(err, nex.ErrCorruptStore)
}

// AccordAuthority submits exact signed V3 Accord export bundles to nex.AccordV3Store.
//
// When Submitters is non-empty, initial writes for an unknown AccordID must be
// signed by one of those configured trust-anchor keys. When Submitters is empty,
// initial Accord creation is first-writer-wins authenticated against the incoming
// spec's Participants. Every subsequent write for an existing AccordID is pinned
// to the stored bundle's WireKind and canonical SpecDigest (refusing mismatches
// definitively with nex.ErrAccordBinding) and verified against the stored
// bundle's Participants (or configured Submitters) rather than the incoming spec.
type AccordAuthority struct {
	Tenant     string
	Store      *nex.AccordV3Store
	SoDContext nex.TrustedSoDContextV3
	// Submitters optionally anchors initial Accord creation (and exact retries
	// thereof) to an explicit set of trusted keys. Empty permits first-writer-wins
	// creation authenticated against the initial spec's Participants.
	Submitters []nex.Public
	DropNext   bool
	mu         sync.Mutex
}

func (a *AccordAuthority) Apply(item OutboundItem) (AuthenticatedResponse, error) {
	if a == nil {
		return refusalResponse(baseResponse(item), ErrItem, false)
	}
	base, payload, err := prepareAuthorityApply(item, a.Tenant, KindAccord)
	if err != nil {
		return base, err
	}
	if payload.Accord == nil {
		return refusalResponse(base, ErrItem, true)
	}
	cmd := *payload.Accord
	if cmd.AccordID != item.AgreementID || cmd.RequestID != item.OperationID {
		return refusalResponse(base, ErrForeign, true)
	}
	if err := validateAccordCommandV3(cmd); err != nil {
		return refusalResponse(base, err, true)
	}
	if a.Store == nil {
		return refusalResponse(base, fmt.Errorf("%w: accord store is nil", ErrItem), false)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	existing, expErr := a.Store.ExportBundle(cmd.AccordID)
	switch {
	case expErr == nil:
		existingKind, existingDigest, specErr := accordExportSpecDigest(existing)
		if specErr != nil {
			return classifyAccord(base, "", "", "", fmt.Errorf("%w: %w", nex.ErrCorruptStore, specErr))
		}
		incomingKind, incomingDigest, specErr := accordExportSpecDigest(cmd.Bundle)
		if specErr != nil {
			return classifyAccord(base, "", "", "", specErr)
		}
		if existingKind != incomingKind || existingDigest != incomingDigest {
			return refusalResponse(base, nex.ErrAccordBinding, true)
		}
		authed := verifyAnyParticipant(accordExportParticipants(existing), DomainAccordCommandV3, cmd, payload.Signature)
		if !authed && len(a.Submitters) > 0 {
			authed = verifyAnyParticipant(a.Submitters, DomainAccordCommandV3, cmd, payload.Signature)
		}
		if !authed {
			return refusalResponse(base, nex.ErrPublicAccordV3Signature, true)
		}
	case errors.Is(expErr, nex.ErrNotFound):
		allowed := a.Submitters
		if len(allowed) == 0 {
			allowed = accordExportParticipants(cmd.Bundle)
		}
		if !verifyAnyParticipant(allowed, DomainAccordCommandV3, cmd, payload.Signature) {
			return refusalResponse(base, nex.ErrPublicAccordV3Signature, true)
		}
	default:
		return classifyAccord(base, "", "", "", expErr)
	}

	var (
		head, phase, outcome string
		idx                  nex.AccordV3DerivedIndex
	)
	idx, err = a.Store.PutVerified(cmd.Bundle, a.SoDContext)
	if err == nil {
		head = idx.Head
		phase = string(idx.Phase)
		outcome = idx.WinningOptionID
	}
	if a.DropNext {
		a.DropNext = false
		base.Kind = ResultUncertain
		return base, ErrLostResponse
	}
	return classifyAccord(base, head, phase, outcome, err)
}

func (a *AccordAuthority) View(tenant, agreementID string) (ViewSnapshot, error) {
	if a == nil {
		return ViewSnapshot{}, ErrItem
	}
	if tenant != a.Tenant {
		return ViewSnapshot{}, ErrTenant
	}
	if a.Store == nil {
		return ViewSnapshot{}, fmt.Errorf("%w: accord store is nil", ErrItem)
	}
	v, err := a.Store.View(agreementID)
	if err != nil {
		return ViewSnapshot{}, err
	}
	return ViewSnapshot{
		AgreementID: agreementID,
		Head:        v.Head,
		Phase:       string(v.Phase),
		WorkOutcome: v.WinningOptionID,
	}, nil
}

func classifyAccord(base AuthenticatedResponse, head, phase, outcome string, err error) (AuthenticatedResponse, error) {
	return classifyHead(base, head, phase, outcome, err, definitiveAccordRefusal)
}

// definitiveAccordRefusal reports whether a V3 Accord error is permanent for
// the exact signed bundle bytes.
//
// Phase/transition gating, unattested/missing evidence slots, and missing local
// TrustedSoDContextV3 remain non-definitive so retryable outbox items are not
// falsely poisoned before prerequisite context/evidence arrives.
func definitiveAccordRefusal(err error) bool {
	if err == nil || errors.Is(err, nex.ErrCommitUncertain) {
		return false
	}
	if errors.Is(err, nex.ErrAccordPhase) ||
		errors.Is(err, nex.ErrPublicAccordV3Phase) ||
		errors.Is(err, nex.ErrTwoPhasePhase) ||
		errors.Is(err, nex.ErrAccordEvidence) ||
		errors.Is(err, nex.ErrSoDContextMissingV3) ||
		errors.Is(err, nex.ErrNotFound) {
		return false
	}
	if errors.Is(err, nex.ErrAccordStale) ||
		errors.Is(err, nex.ErrAccordEquivocation) ||
		errors.Is(err, nex.ErrAccordSpec) ||
		errors.Is(err, nex.ErrAccordAuthority) ||
		errors.Is(err, nex.ErrAccordBinding) ||
		errors.Is(err, nex.ErrPublicAccordV3Spec) ||
		errors.Is(err, nex.ErrPublicAccordV3Authority) ||
		errors.Is(err, nex.ErrPublicAccordV3Signature) ||
		errors.Is(err, nex.ErrPublicAccordV3Ballot) ||
		errors.Is(err, nex.ErrPublicAccordV3Veto) ||
		errors.Is(err, nex.ErrTwoPhaseSpec) ||
		errors.Is(err, nex.ErrTwoPhaseAuthority) ||
		errors.Is(err, nex.ErrTwoPhaseSignature) ||
		errors.Is(err, nex.ErrTwoPhaseProposalWindow) ||
		errors.Is(err, nex.ErrTwoPhaseOptionDuplicate) ||
		errors.Is(err, nex.ErrTwoPhaseFreezeMismatch) ||
		errors.Is(err, nex.ErrTwoPhaseBallot) ||
		errors.Is(err, nex.ErrTwoPhaseEquivocation) ||
		errors.Is(err, nex.ErrTwoPhaseTally) ||
		errors.Is(err, nex.ErrGovernanceRetiredPrivacy) ||
		errors.Is(err, nex.ErrGovernanceUnverifiedFact) ||
		errors.Is(err, nex.ErrProtocolV3Signature) ||
		errors.Is(err, nex.ErrProtocolV3Spec) ||
		errors.Is(err, nex.ErrProtocolV3SoD) ||
		errors.Is(err, nex.ErrSoDPolicyMismatchV3) ||
		isWireOrStoreRefusal(err) {
		return true
	}
	return definitiveRefusal(err)
}

func SignAuthorityResponse(i nex.Identity, r AuthenticatedResponse) []byte {
	return SignResponse(i, r)
}
