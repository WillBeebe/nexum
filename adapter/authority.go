package adapter

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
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

func prepareAuthority(selfNil bool, item OutboundItem, tenant string, wantKind Kind) (AuthenticatedResponse, SignedPayload, error) {
	base := baseResponse(item)
	ik := boundOrSentinel(string(item.Kind), 32, "__invalid__")
	wk := boundOrSentinel(string(wantKind), 32, "__invalid__")
	hdr, fErr := adapterw5.TryAuthorityPrepareHeader(selfNil, item.Tenant == tenant, ik, wk)
	if fErr != nil {
		resp, rerr := refusalResponse(base, ErrItem, true)
		return resp, SignedPayload{}, rerr
	}
	if !hdr.Ok {
		resp, rerr := refusalResponse(base, mapAdapterErr(hdr.ErrCode, ErrItem), hdr.Definitive)
		return resp, SignedPayload{}, rerr
	}
	payload, decErr := DecodePayload(item.SignedObject)
	var pk string
	var hasBody, bodyAgMatch, bodyReqMatch bool
	if decErr == nil {
		pk = boundOrSentinel(string(payload.Kind), 32, "__invalid__")
		switch wantKind {
		case KindAgreement:
			if payload.Operation != nil {
				hasBody = true
				bodyAgMatch = payload.Operation.Command.Terms == item.AgreementID
				bodyReqMatch = payload.Operation.ID == item.OperationID
			}
		case KindProtocol:
			if payload.Protocol != nil {
				hasBody = true
				bodyAgMatch = payload.Protocol.ProtocolID == item.AgreementID
				bodyReqMatch = payload.Protocol.RequestID == item.OperationID
			}
		case KindAccord:
			if payload.Accord != nil {
				hasBody = true
				bodyAgMatch = payload.Accord.AccordID == item.AgreementID
				bodyReqMatch = payload.Accord.RequestID == item.OperationID
			}
		}
	}
	bRes, bErr := adapterw5.TryAuthorityPrepareBody(decErr == nil, pk, wk, hasBody, bodyAgMatch, bodyReqMatch)
	if bErr != nil {
		resp, rerr := refusalResponse(base, ErrItem, true)
		return resp, SignedPayload{}, rerr
	}
	if !bRes.Ok {
		resp, rerr := refusalResponse(base, mapAdapterErr(bRes.ErrCode, ErrItem), bRes.Definitive)
		return resp, SignedPayload{}, rerr
	}
	return base, payload, nil
}

var (
	baseDefinitiveErrs     = []error{nexum.ErrTakeback, nex.ErrProtocolStale}
	wireOrStoreRefusalErrs = []error{
		nex.ErrWireDecode, nex.ErrWirePayloadTooLarge, nex.ErrWireInvalidUTF8,
		nex.ErrWireDuplicateKey, nex.ErrWireUnknownField, nex.ErrWireTrailingData,
		nex.ErrWireUnsafeNumber, nex.ErrWireDepthExceeded, nex.ErrWireNullValue,
		nex.ErrWireUnsupportedGeneration, nex.ErrWireUnsupportedSchema, nex.ErrWireKindMismatch,
		nex.ErrStoreProfileMissing, nex.ErrStoreProfileMismatch, nex.ErrCorruptStore,
	}
	protocolDefinitiveErrs = []error{
		nex.ErrProtocolStale, nex.ErrProtocolAuthority, nex.ErrProtocolSpec,
		nex.ErrProtocolEvidence, nex.ErrProtocolV3Spec, nex.ErrProtocolV3Cycle,
		nex.ErrProtocolV3Unreachable, nex.ErrProtocolV3SoD, nex.ErrProtocolV3Quorum,
		nex.ErrProtocolV3Review, nex.ErrProtocolV3Signature, nex.ErrProtocolV3Transition,
		nex.ErrProtocolV3Transcript, nex.ErrProtocolV3Evidence, nex.ErrTerminalBindingMismatch,
		nex.ErrTaskHandoffV3, nex.ErrSoDPolicyMismatchV3, nex.ErrCausalSoDViolation,
		nex.ErrForkTaintViolation, nex.ErrLatentTaintViolation, nex.ErrDissentSeizeViolation,
		nex.ErrWinnerAlreadyCommitted, nex.ErrAttemptAlreadyPruned, nex.ErrSpeculativeAttempt,
	}
	accordNonDefinitivePhaseErrs = []error{
		nex.ErrAccordPhase, nex.ErrPublicAccordV3Phase, nex.ErrTwoPhasePhase, nex.ErrAccordEvidence,
	}
	accordDefinitiveErrs = []error{
		nex.ErrAccordStale, nex.ErrAccordEquivocation, nex.ErrAccordSpec,
		nex.ErrAccordAuthority, nex.ErrAccordBinding, nex.ErrPublicAccordV3Spec,
		nex.ErrPublicAccordV3Authority, nex.ErrPublicAccordV3Signature, nex.ErrPublicAccordV3Ballot,
		nex.ErrPublicAccordV3Veto, nex.ErrTwoPhaseSpec, nex.ErrTwoPhaseAuthority,
		nex.ErrTwoPhaseSignature, nex.ErrTwoPhaseProposalWindow, nex.ErrTwoPhaseOptionDuplicate,
		nex.ErrTwoPhaseFreezeMismatch, nex.ErrTwoPhaseBallot, nex.ErrTwoPhaseEquivocation,
		nex.ErrTwoPhaseTally, nex.ErrGovernanceRetiredPrivacy, nex.ErrGovernanceUnverifiedFact,
		nex.ErrProtocolV3Signature, nex.ErrProtocolV3Spec, nex.ErrProtocolV3SoD,
		nex.ErrSoDPolicyMismatchV3,
	}
)

func errMatchesAny(err error, targets []error) bool {
	if err == nil {
		return false
	}
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func classifyAuthority(base AuthenticatedResponse, authKind, head, phase, outcome string, err error, dropNext, missingTranscript bool) (AuthenticatedResponse, error) {
	var errMsg string
	if err != nil {
		errMsg = boundOrSentinel(err.Error(), 128, "")
	}
	in := adapterw5.AuthorityClassifyIn{
		AuthorityKind:               authKind,
		DropNext:                    dropNext,
		MissingTranscriptOnFinalize: missingTranscript,
		HasErr:                      err != nil,
		IsCommitUncertain:           errors.Is(err, nex.ErrCommitUncertain),
		IsOperationConflict:         errors.Is(err, nex.ErrOperationConflict),
		IsNondefCommon:              errors.Is(err, nex.ErrNotFound) || errors.Is(err, nex.ErrSoDContextMissingV3),
		IsAccordNondefPhase:         authKind == "accord" && errMatchesAny(err, accordNonDefinitivePhaseErrs),
		IsWireOrStore:               errMatchesAny(err, wireOrStoreRefusalErrs),
		IsBaseDefinitive:            errMatchesAny(err, baseDefinitiveErrs),
		IsProtocolDefinitive:        authKind == "protocol" && errMatchesAny(err, protocolDefinitiveErrs),
		IsAccordDefinitive:          authKind == "accord" && errMatchesAny(err, accordDefinitiveErrs),
		ErrMsg:                      errMsg,
	}
	out, fErr := adapterw5.TryAuthorityClassifyResponse(in)
	if fErr != nil {
		return refusalResponse(base, ErrItem, false)
	}
	base.Kind = ResultKind(out.RespKind)
	base.Definitive = out.Definitive
	if out.ErrCode != "" {
		err = mapAdapterErr(out.ErrCode, ErrLostResponse)
	}
	if out.SetErrorText && err != nil {
		base.Error = err.Error()
	}
	if out.SetHeadFields {
		base.ReceiptHead = head
		base.Phase = phase
		base.WorkOutcome = outcome
	}
	return base, err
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
	var tenant string
	if a != nil {
		tenant = a.Tenant
	}
	base, payload, err := prepareAuthority(a == nil, item, tenant, KindAgreement)
	if err != nil {
		return base, err
	}
	if a.Store == nil {
		return refusalResponse(base, fmt.Errorf("%w: store is nil", ErrItem), false)
	}
	op := *payload.Operation
	// The receiver's clock is the service time. A caller-supplied ApplyAt
	// cannot backdate a first application. Exact committed retries still
	// return their historical result inside Store.Apply.
	result, err := a.Store.Apply(item.AgreementID, op, payload.Signature, a.clock())
	if a.DropNext {
		a.DropNext = false
		return classifyAuthority(base, "agreement", "", "", "", nil, true, false)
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
		cp := result
		base.Result = &cp
		return classifyAuthority(base, "agreement", result.Head, "", "", nil, false, false)
	}
	return classifyAuthority(base, "agreement", "", "", "", err, false, false)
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
	sel, err := adapterw5.TryAuthoritySelectProtocolHead(v.TerminalHead != "", v.TranscriptDigest != "")
	if err != nil {
		return v.SpecDigest
	}
	switch sel {
	case "terminal":
		return v.TerminalHead
	case "transcript":
		return v.TranscriptDigest
	default:
		return v.SpecDigest
	}
}

func (a *ProtocolAuthority) Apply(item OutboundItem) (AuthenticatedResponse, error) {
	var tenant string
	if a != nil {
		tenant = a.Tenant
	}
	base, payload, err := prepareAuthority(a == nil, item, tenant, KindProtocol)
	if err != nil {
		return base, err
	}
	cmd := *payload.Protocol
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
		var idx nex.ProtocolV3DerivedIndex
		var viewErr error
		var expAndEncOK, bytesEqual bool
		if err == nil {
			idx, viewErr = a.Store.View(cmd.ProtocolID)
		} else if errors.Is(err, nex.ErrExists) {
			rawSpec, _, _, _, expErr := a.Store.ExportSignedBytes(cmd.ProtocolID)
			wantSpec, encErr := nex.EncodeProtocolSpecV3Canonical(*cmd.Spec)
			expAndEncOK = expErr == nil && encErr == nil
			bytesEqual = expAndEncOK && bytes.Equal(rawSpec, wantSpec)
			if bytesEqual {
				idx, viewErr = a.Store.View(cmd.ProtocolID)
			}
		}
		step, fErr := adapterw5.TryAuthorityProtocolCreateStep(err == nil, errors.Is(err, nex.ErrExists), expAndEncOK, bytesEqual, viewErr == nil)
		if fErr != nil {
			return classifyProtocol(base, "", "", "", fErr)
		}
		if step.SetOpen {
			head, phase, outcome = idx.SpecDigest, "open", ""
		}
		switch step.OverrideErr {
		case "clear":
			err = nil
		case "conflict":
			err = nex.ErrOperationConflict
		case "view":
			err = viewErr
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
		var idx, vIdx nex.ProtocolV3DerivedIndex
		idx, err = a.Store.RecordTranscript(cmd.ProtocolID, *cmd.Transcript, cmd.SoDProof, a.SoDContext)
		var viewErr error
		var expAndEncOK, rawTrNonEmpty, trEqual, sodEqual bool
		if errors.Is(err, nex.ErrProtocolV3Transition) {
			_, rawTr, _, rawSoD, expErr := a.Store.ExportSignedBytes(cmd.ProtocolID)
			wantTr, encErr := nex.EncodeProtocolV3TranscriptCanonical(*cmd.Transcript)
			var wantSoD []byte
			if cmd.SoDProof != nil && encErr == nil {
				wantSoD, encErr = nex.EncodeCanonicalJSON(cmd.SoDProof, nex.MaxWireBundleBytes)
			}
			expAndEncOK = expErr == nil && encErr == nil
			rawTrNonEmpty = len(rawTr) > 0
			trEqual = bytes.Equal(rawTr, wantTr)
			sodEqual = bytes.Equal(rawSoD, wantSoD)
			if expAndEncOK && rawTrNonEmpty && trEqual && sodEqual {
				vIdx, viewErr = a.Store.View(cmd.ProtocolID)
			}
		}
		step, fErr := adapterw5.TryAuthorityProtocolTranscriptStep(err == nil, errors.Is(err, nex.ErrProtocolV3Transition), expAndEncOK, rawTrNonEmpty, trEqual, sodEqual, viewErr == nil)
		if fErr != nil {
			return classifyProtocol(base, "", "", "", fErr)
		}
		switch step.HeadMode {
		case "idx":
			head, phase, outcome = idx.TranscriptDigest, "active", ""
		case "view":
			head, phase, outcome = vIdx.TranscriptDigest, "active", ""
		}
		switch step.OverrideErr {
		case "clear":
			err = nil
		case "conflict":
			err = nex.ErrOperationConflict
		case "view":
			err = viewErr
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
		isMissingCand := errors.Is(err, nex.ErrTerminalBindingMismatch) || errors.Is(err, nex.ErrProtocolV3Evidence) || errors.Is(err, nex.ErrProtocolV3Transcript)
		curTrEmpty := false
		if err != nil && isMissingCand {
			if _, curTr, _, _, curErr := a.Store.ExportSignedBytes(cmd.ProtocolID); curErr == nil && len(curTr) == 0 {
				curTrEmpty = true
			}
		}
		fin, fErr := adapterw5.TryAuthorityProtocolFinalizeStep(err == nil, isMissingCand, curTrEmpty)
		if fErr != nil {
			return classifyProtocol(base, "", "", "", fErr)
		}
		if fin.F0 {
			head = idx.TerminalHead
			phase = idx.ProtocolPhase
			outcome = string(idx.Outcome)
		}
		missingTranscriptOnFinalize = fin.F1
	default:
		return refusalResponse(base, ErrItem, true)
	}

	drop := a.DropNext
	if drop {
		a.DropNext = false
	}
	return classifyAuthority(base, "protocol", head, phase, outcome, err, drop, missingTranscriptOnFinalize)
}

func verifyAnyParticipant(participants []nex.Public, domain string, cmd any, signature []byte) bool {
	for _, p := range participants {
		if nex.Verify(p, domain, cmd, signature) == nil {
			return true
		}
	}
	return false
}

func accordExportVariant(b nex.V3AccordExportBundle) (string, error) {
	wk := boundOrSentinel(string(b.WireKind), 64, "__invalid__")
	res, fErr := adapterw5.TryAuthorityAccordBundleVariant(wk, b.Public != nil, b.TwoPhaseSealed != nil, b.Threshold != nil)
	return unwrapW5(res, fErr, nex.ErrWireKindMismatch)
}

func accordExportParticipants(b nex.V3AccordExportBundle) []nex.Public {
	v, err := accordExportVariant(b)
	if err != nil {
		return nil
	}
	switch v {
	case "public":
		return b.Public.Spec.Participants
	case "sealed":
		return b.TwoPhaseSealed.Spec.Participants
	case "threshold":
		return b.Threshold.Accord.Spec.Participants
	default:
		return nil
	}
}

func accordExportSpecDigest(b nex.V3AccordExportBundle) (nex.WireKind, string, error) {
	v, err := accordExportVariant(b)
	if err != nil {
		return "", "", err
	}
	switch v {
	case "public":
		d, err := b.Public.Spec.SpecDigest()
		if err != nil {
			return "", "", err
		}
		return b.WireKind, d, nil
	case "sealed":
		d, err := b.TwoPhaseSealed.Spec.SpecDigest()
		if err != nil {
			return "", "", err
		}
		return b.WireKind, hex.EncodeToString(d[:]), nil
	case "threshold":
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
	return classifyAuthority(base, "protocol", head, phase, outcome, err, false, false)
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
	var tenant string
	if a != nil {
		tenant = a.Tenant
	}
	base, payload, err := prepareAuthority(a == nil, item, tenant, KindAccord)
	if err != nil {
		return base, err
	}
	cmd := *payload.Accord
	if err := validateAccordCommandV3(cmd); err != nil {
		return refusalResponse(base, err, true)
	}
	if a.Store == nil {
		return refusalResponse(base, fmt.Errorf("%w: accord store is nil", ErrItem), false)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	existing, expErr := a.Store.ExportBundle(cmd.AccordID)
	expFound := expErr == nil
	expNotFound := errors.Is(expErr, nex.ErrNotFound)
	var exSpecErr, inSpecErr error
	var kindMatches, digestMatches, partAuth, subAuth, notFoundAuth bool
	if expFound {
		existingKind, existingDigest, sErr := accordExportSpecDigest(existing)
		exSpecErr = sErr
		if exSpecErr == nil {
			incomingKind, incomingDigest, iErr := accordExportSpecDigest(cmd.Bundle)
			inSpecErr = iErr
			if inSpecErr == nil {
				kindMatches = existingKind == incomingKind
				digestMatches = existingDigest == incomingDigest
				if kindMatches && digestMatches {
					partAuth = verifyAnyParticipant(accordExportParticipants(existing), DomainAccordCommandV3, cmd, payload.Signature)
					subAuth = len(a.Submitters) > 0 && verifyAnyParticipant(a.Submitters, DomainAccordCommandV3, cmd, payload.Signature)
				}
			}
		}
	} else if expNotFound {
		allowed := a.Submitters
		if len(allowed) == 0 {
			allowed = accordExportParticipants(cmd.Bundle)
		}
		notFoundAuth = verifyAnyParticipant(allowed, DomainAccordCommandV3, cmd, payload.Signature)
	}
	gate, fErr := adapterw5.TryAuthorityAccordApplyGate(
		expFound, expNotFound, exSpecErr == nil, inSpecErr == nil,
		kindMatches, digestMatches, partAuth, len(a.Submitters) > 0, subAuth, notFoundAuth,
	)
	if fErr != nil {
		return classifyAccord(base, "", "", "", fErr)
	}
	if !gate.Proceed {
		switch gate.Action {
		case "classify_corrupt_ex":
			return classifyAccord(base, "", "", "", fmt.Errorf("%w: %w", nex.ErrCorruptStore, exSpecErr))
		case "classify_in":
			return classifyAccord(base, "", "", "", inSpecErr)
		case "classify_exp":
			return classifyAccord(base, "", "", "", expErr)
		default:
			return refusalResponse(base, mapAdapterErr(gate.ErrCode, nex.ErrPublicAccordV3Signature), true)
		}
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
	drop := a.DropNext
	if drop {
		a.DropNext = false
	}
	return classifyAuthority(base, "accord", head, phase, outcome, err, drop, false)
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
	return classifyAuthority(base, "accord", head, phase, outcome, err, false, false)
}

func SignAuthorityResponse(i nex.Identity, r AuthenticatedResponse) []byte {
	return SignResponse(i, r)
}
