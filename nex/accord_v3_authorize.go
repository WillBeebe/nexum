package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/WillBeebe/nexum/v3/nex/internal/accordcore"
)

// Domain separator for deterministic single-authority TwoPhaseSealedAccord terminal head.
const TwoPhaseSealedHeadDomain = "nexum/v3/accord-twophase-sealed/head/v3\x00"

// V3AccordExportBundle is the unified tagged V3 export container covering all
// three native V3 Accord modes: public, two_phase_sealed, and threshold_paillier.
// Exactly one body field matching WireKind MUST be populated; zero or >1 bodies,
// mismatched WireKind, or unsupported WireGeneration/WireSchema fail closed.
type V3AccordExportBundle struct {
	WireGeneration int                            `json:"wire_generation"`
	WireSchema     string                         `json:"wire_schema"`
	WireKind       WireKind                       `json:"wire_kind"`
	Public         *PublicAccordV3Bundle          `json:"public,omitempty"`
	TwoPhaseSealed *TwoPhaseSealedAccordBundle    `json:"two_phase_sealed,omitempty"`
	Threshold      *TwoPhaseThresholdAccordBundle `json:"threshold,omitempty"`
}

// NewV3PublicAccordExportBundle wraps a PublicAccordV3Bundle in a tagged V3 export container.
func NewV3PublicAccordExportBundle(b PublicAccordV3Bundle) V3AccordExportBundle {
	cp := b
	return V3AccordExportBundle{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindAccordPublicV3,
		Public:         &cp,
	}
}

// NewV3TwoPhaseSealedAccordExportBundle wraps a single-authority TwoPhaseSealedAccordBundle.
func NewV3TwoPhaseSealedAccordExportBundle(b TwoPhaseSealedAccordBundle) V3AccordExportBundle {
	cp := b
	return V3AccordExportBundle{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindAccordTwoPhaseSealedV3,
		TwoPhaseSealed: &cp,
	}
}

// NewV3ThresholdAccordExportBundle wraps a TwoPhaseThresholdAccordBundle.
func NewV3ThresholdAccordExportBundle(b TwoPhaseThresholdAccordBundle) V3AccordExportBundle {
	cp := b
	return V3AccordExportBundle{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		WireKind:       WireKindAccordThresholdV3,
		Threshold:      &cp,
	}
}

func validateV3AccordExportBundleEnvelope(b V3AccordExportBundle) error {
	res, err := accordcore.TryValidateV3ExportBundleEnvelope(
		int64(b.WireGeneration), b.WireSchema, string(b.WireKind),
		b.Public != nil, b.TwoPhaseSealed != nil, b.Threshold != nil,
	)
	if err != nil {
		return ErrWireKindMismatch
	}
	if !res.Ok {
		return mapAccordCoreErr(res.Code, false, false, nil)
	}
	return nil
}

// EncodeV3AccordExportBundleCanonical validates the single-body envelope and
// encodes b as canonical V3 JSON.
func EncodeV3AccordExportBundleCanonical(b V3AccordExportBundle) ([]byte, error) {
	if err := validateV3AccordExportBundleEnvelope(b); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(b, MaxWireBundleBytes)
}

// DecodeV3AccordExportBundleStrict strictly decodes a tagged V3AccordExportBundle
// enforcing generation, schema, kind, and single-body invariants.
func DecodeV3AccordExportBundleStrict(raw []byte) (V3AccordExportBundle, error) {
	var b V3AccordExportBundle
	if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &b); err != nil {
		return V3AccordExportBundle{}, err
	}
	if err := validateV3AccordExportBundleEnvelope(b); err != nil {
		return V3AccordExportBundle{}, err
	}
	return b, nil
}

// TwoPhaseSealedAccordHead computes the deterministic terminal head SHA-256 for
// a single-authority TwoPhaseSealedAccordBundle.
func TwoPhaseSealedAccordHead(bundle TwoPhaseSealedAccordBundle) (string, error) {
	if bundle.Freeze == nil || bundle.Tally == nil {
		return "", ErrTwoPhaseTally
	}
	raw, err := json.Marshal(struct {
		Domain string              `json:"domain"`
		Tally  TwoPhaseTallyResult `json:"tally"`
	}{
		Domain: TwoPhaseSealedHeadDomain,
		Tally:  *bundle.Tally,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// V3AccordVerifiedResult is the pure read-only result of offline-verifying any
// native V3 Accord bundle (public, two_phase_sealed, or threshold_paillier).
// Producing this result NEVER executes any downstream action.
type V3AccordVerifiedResult struct {
	AccordID          string
	SpecDigest        string
	Head              string
	Privacy           BallotPrivacy
	Phase             AccordPhase
	Decision          GovernanceDecision
	WinningOption     *AccordOption
	WinningBinding    *OptionBinding
	WinningCommitment string
	Evidence          []VerifiedEvidenceFact
	VerifiedFacts     *GovernanceEvidenceSet
}

// VerifyV3AccordBundle offline-verifies any native V3 Accord bundle across
// public, two_phase_sealed, and threshold_paillier modes. Public Accords verify
// with ZERO sealed/HE provider dependency.
//
// When expectedAccordID or expectedHead is non-empty, exact equality is enforced.
// Nested V2 evidence or V2 ProtocolSpec option bindings are rejected fail-closed.
func VerifyV3AccordBundle(
	bundle V3AccordExportBundle,
	expectedAccordID, expectedHead string,
	sodCtx TrustedSoDContextV3,
) (V3AccordVerifiedResult, error) {
	if err := validateV3AccordExportBundleEnvelope(bundle); err != nil {
		return V3AccordVerifiedResult{}, err
	}
	var res V3AccordVerifiedResult

	switch bundle.WireKind {
	case WireKindAccordPublicV3:
		view, err := VerifyPublicAccordV3(*bundle.Public, sodCtx)
		if err != nil {
			return V3AccordVerifiedResult{}, err
		}
		var winOpt *AccordOption
		var winBinding *OptionBinding
		if view.Phase == AccordPhaseDecided && view.Decision.WinningOptionID != "" {
			for _, opt := range view.Options {
				if opt.ID == view.Decision.WinningOptionID {
					co := cloneAccordOption(opt)
					cb := cloneOptionBinding(opt.Binding)
					winOpt = &co
					winBinding = &cb
					break
				}
			}
		}
		res = V3AccordVerifiedResult{
			AccordID:          view.AccordID,
			SpecDigest:        view.SpecDigest,
			Head:              view.Head,
			Privacy:           BallotPrivacyPublic,
			Phase:             view.Phase,
			Decision:          view.Decision,
			WinningOption:     winOpt,
			WinningBinding:    winBinding,
			WinningCommitment: view.Decision.WinningCommitment,
			Evidence:          view.Evidence,
			VerifiedFacts:     view.VerifiedFacts,
		}

	case WireKindAccordTwoPhaseSealedV3:
		b := *bundle.TwoPhaseSealed
		if err := enforceStrictV3EvidenceAndBindings(b); err != nil {
			return V3AccordVerifiedResult{}, err
		}
		facts, factSet, err := verifyTwoPhaseSealedAccordWithFacts(b, sodCtx)
		if err != nil {
			return V3AccordVerifiedResult{}, err
		}
		head, err := TwoPhaseSealedAccordHead(b)
		if err != nil {
			return V3AccordVerifiedResult{}, err
		}
		specDigestHex, err := b.Spec.specDigestHex()
		if err != nil {
			return V3AccordVerifiedResult{}, err
		}
		res = buildSealedVerifiedResult(b.Spec, specDigestHex, head, BallotPrivacyTwoPhaseSealed, b.Freeze.Options, b.Tally.ParticipatingCount, b.Tally.ParticipatingWeight, b.Tally.OptionTallies, b.Tally.WinningOptionID, b.Tally.DeadlockReason, facts, factSet)

	case WireKindAccordThresholdV3:
		tb := *bundle.Threshold
		if err := enforceStrictV3EvidenceAndBindings(tb.Accord); err != nil {
			return V3AccordVerifiedResult{}, err
		}
		facts, factSet, err := verifyTwoPhaseThresholdAccordWithFacts(tb, sodCtx)
		if err != nil {
			return V3AccordVerifiedResult{}, err
		}
		specDigestHex, err := tb.Accord.Spec.specDigestHex()
		if err != nil {
			return V3AccordVerifiedResult{}, err
		}
		tr := tb.ThresholdTally
		res = buildSealedVerifiedResult(tb.Accord.Spec, specDigestHex, tr.TallyDigest, BallotPrivacyThresholdPaillier, tb.Accord.Freeze.Options, tr.Snapshot.ParticipatingCount, tr.Snapshot.ParticipatingWeight, tr.OptionTallies, tr.WinningOptionID, tr.DeadlockReason, facts, factSet)
	}

	if expectedAccordID != "" && res.AccordID != expectedAccordID {
		return V3AccordVerifiedResult{}, fmt.Errorf("%w: accord_id %q != expected %q", ErrAccordStale, res.AccordID, expectedAccordID)
	}
	if expectedHead != "" && res.Head != expectedHead {
		return V3AccordVerifiedResult{}, fmt.Errorf("%w: head %q != expected %q", ErrAccordStale, res.Head, expectedHead)
	}
	return res, nil
}

func enforceStrictV3EvidenceAndBindings(b TwoPhaseSealedAccordBundle) error {
	for _, slot := range b.Spec.Evidence {
		if slot.Kind != EvidenceTaskHandoffV3 && slot.Kind != EvidenceProtocolV3 {
			return fmt.Errorf("%w: retired or unknown evidence slot kind %q rejected on V3", ErrAccordEvidence, slot.Kind)
		}
	}
	for _, opt := range b.Spec.GenesisOptions {
		if err := validateOptionBindingV3Only(opt.Binding); err != nil {
			return err
		}
	}
	for _, prop := range b.Proposals {
		if err := validateOptionBindingV3Only(prop.Option.Binding); err != nil {
			return err
		}
	}
	if b.Freeze != nil {
		for _, opt := range b.Freeze.Options {
			if err := validateOptionBindingV3Only(opt.Binding); err != nil {
				return err
			}
		}
	}
	return nil
}

func buildSealedVerifiedResult(
	spec TwoPhaseSealedAccordSpec,
	specDigestHex, head string,
	privacy BallotPrivacy,
	frozenOpts []AccordOption,
	partCount, partWeight uint64,
	tallies []OptionTally,
	winningOptionID string,
	deadlock DeadlockReason,
	facts []VerifiedEvidenceFact,
	factSet *GovernanceEvidenceSet,
) V3AccordVerifiedResult {
	briefs := make([]accordcore.TallyBrief, len(tallies))
	for i, t := range tallies {
		briefs[i] = accordcore.TallyBrief{OptionId: t.OptionID, Eligible: t.Eligible, ApproveWeight: t.ApproveWeight}
	}
	ev, err := accordcore.TryEvalSealedVerifiedOutcome(winningOptionID, string(deadlock), briefs)
	phase := AccordPhaseDeadlocked
	var tiedIDs []string
	if err == nil {
		phase = AccordPhase(ev.Phase)
		if len(ev.TiedOptionIds) > 0 {
			tiedIDs = ev.TiedOptionIds
		}
	}
	var winOpt *AccordOption
	var winBinding *OptionBinding
	var winCommitment string
	var winKind BindingKind
	var winDisp, winAction string
	if phase == AccordPhaseDecided {
		for _, opt := range frozenOpts {
			if opt.ID == winningOptionID {
				co, cb := cloneAccordOption(opt), cloneOptionBinding(opt.Binding)
				winOpt, winBinding, winKind, winCommitment, winDisp, winAction = &co, &cb, cb.Kind, cb.Commitment(), cb.Disposition, cb.ActionHash
				break
			}
		}
	}
	decision := GovernanceDecision{
		Phase:               phase,
		WinningOptionID:     winningOptionID,
		WinningBindingKind:  winKind,
		WinningCommitment:   winCommitment,
		WinningDisposition:  winDisp,
		WinningActionHash:   winAction,
		ParticipatingCount:  partCount,
		ParticipatingWeight: partWeight,
		Tallies:             tallies,
		DeadlockReason:      deadlock,
		TiedOptionIDs:       tiedIDs,
	}
	return V3AccordVerifiedResult{
		AccordID:          spec.AccordID,
		SpecDigest:        specDigestHex,
		Head:              head,
		Privacy:           privacy,
		Phase:             phase,
		Decision:          decision,
		WinningOption:     winOpt,
		WinningBinding:    winBinding,
		WinningCommitment: winCommitment,
		Evidence:          cloneEvidenceSummary(facts),
		VerifiedFacts:     factSet,
	}
}

// --- Unified V3 Authorization Result (Manual & Automatic Callers) ---

// V3AuthorizationRequest binds a live actuation check to an exact verified
// terminal Accord ID, terminal Head, binding kind, and intended target.
type V3AuthorizationRequest struct {
	ExpectedAccordID string
	ExpectedHead     string
	TargetKind       BindingKind
	ProtocolSpecV3   *ProtocolSpecV3
	TaskSpec         *TaskSpec
	Disposition      string
	ActionHash       string
	ParametersHash   string
	SoDContext       TrustedSoDContextV3
}

// V3AuthorizationReceipt is the non-executing authorization result returned by
// AuthorizeV3ActionFromAccord for manual and automatic fenced actuation callers.
type V3AuthorizationReceipt struct {
	AccordID               string
	Head                   string
	Privacy                BallotPrivacy
	WinningOptionID        string
	WinningCommitment      string
	TargetKind             BindingKind
	AuthorizedTargetDigest string
	Evidence               []VerifiedEvidenceFact
}

// AuthorizeV3ActionFromAccord offline-verifies bundle against ExpectedAccordID
// and ExpectedHead, confirms a terminal AccordPhaseDecided signed vote outcome
// (rejecting deadlocks, expiries, and non-tally fallbacks), and verifies the
// requested target matches WinningCommitment through EvaluateGovernanceAuthorization.
//
// Exporting, importing, or verifying a proof NEVER executes the action; callers
// must separately enforce one-time actuation fences using the returned receipt.
func AuthorizeV3ActionFromAccord(bundle V3AccordExportBundle, req V3AuthorizationRequest) (V3AuthorizationReceipt, error) {
	pre, err := accordcore.TryValidateV3AuthorizeRequest(accordcore.V3AuthorizeReq{
		ExpectedAccordIdOk: validAccordID(req.ExpectedAccordID), ExpectedHead: req.ExpectedHead, TargetKind: string(req.TargetKind),
	})
	if err != nil || !pre.Ok {
		return V3AuthorizationReceipt{}, ErrAccordBinding
	}
	verified, err := VerifyV3AccordBundle(bundle, req.ExpectedAccordID, req.ExpectedHead, req.SoDContext)
	if err != nil {
		return V3AuthorizationReceipt{}, err
	}
	post, err := accordcore.TryValidateV3AuthorizeRequest(accordcore.V3AuthorizeReq{
		ExpectedAccordIdOk: true, ExpectedHead: req.ExpectedHead, TargetKind: string(req.TargetKind),
		CheckPostVerify: true, VerifiedPhase: string(verified.Phase), HasWinningBinding: verified.WinningBinding != nil,
	})
	if err != nil || !post.Ok {
		return V3AuthorizationReceipt{}, ErrAccordBinding
	}

	var candidateCommitment string
	switch req.TargetKind {
	case BindingProtocolSpecV3:
		if req.ProtocolSpecV3 == nil || req.ProtocolSpecV3.Version != ProtocolVersionV3 || req.ProtocolSpecV3.Validate() != nil {
			return V3AuthorizationReceipt{}, fmt.Errorf("%w: invalid target ProtocolSpecV3", ErrAccordBinding)
		}
		d, err := req.ProtocolSpecV3.Digest()
		if err != nil {
			return V3AuthorizationReceipt{}, ErrAccordBinding
		}
		candidateCommitment = d
	case BindingTaskSpec:
		if req.TaskSpec == nil || !validTaskSpecStrings(*req.TaskSpec) || !protocolHash(req.TaskSpec.GoalID) || req.TaskSpec.validate(req.TaskSpec.GoalID) != nil {
			return V3AuthorizationReceipt{}, fmt.Errorf("%w: invalid target TaskSpec", ErrAccordBinding)
		}
		candidateCommitment = req.TaskSpec.ID()
	case BindingDisposition:
		cand := OptionBinding{Kind: BindingDisposition, Disposition: req.Disposition, ActionHash: req.ActionHash, ParametersHash: req.ParametersHash}
		if candidateCommitment = cand.Commitment(); candidateCommitment == "" {
			return V3AuthorizationReceipt{}, fmt.Errorf("%w: invalid target disposition binding", ErrAccordBinding)
		}
	}

	if err := EvaluateGovernanceAuthorization(verified.Decision, req.TargetKind, candidateCommitment, nil, nil, ""); err != nil {
		return V3AuthorizationReceipt{}, fmt.Errorf("%w: %w", ErrAccordBinding, err)
	}
	return V3AuthorizationReceipt{
		AccordID: verified.AccordID, Head: verified.Head, Privacy: verified.Privacy,
		WinningOptionID: verified.Decision.WinningOptionID, WinningCommitment: verified.WinningCommitment,
		TargetKind: req.TargetKind, AuthorizedTargetDigest: candidateCommitment, Evidence: verified.Evidence,
	}, nil
}

// AuthorizeProtocolV3FromAccord verifies bundle and confirms it decided on a
// BindingProtocolSpecV3 matching spec.
func AuthorizeProtocolV3FromAccord(bundle V3AccordExportBundle, expectedAccordID, expectedHead string, sodCtx TrustedSoDContextV3, spec ProtocolSpecV3) (V3AuthorizationReceipt, error) {
	return AuthorizeV3ActionFromAccord(bundle, V3AuthorizationRequest{
		ExpectedAccordID: expectedAccordID,
		ExpectedHead:     expectedHead,
		TargetKind:       BindingProtocolSpecV3,
		ProtocolSpecV3:   &spec,
		SoDContext:       sodCtx,
	})
}

// AuthorizeTaskFromV3Accord verifies bundle and confirms it decided on a
// BindingTaskSpec matching task.
func AuthorizeTaskFromV3Accord(bundle V3AccordExportBundle, expectedAccordID, expectedHead string, sodCtx TrustedSoDContextV3, task TaskSpec) (V3AuthorizationReceipt, error) {
	return AuthorizeV3ActionFromAccord(bundle, V3AuthorizationRequest{
		ExpectedAccordID: expectedAccordID,
		ExpectedHead:     expectedHead,
		TargetKind:       BindingTaskSpec,
		TaskSpec:         &task,
		SoDContext:       sodCtx,
	})
}

// AuthorizeDispositionFromV3Accord verifies bundle and confirms it decided on a
// BindingDisposition matching (disposition, actionHash, parametersHash).
func AuthorizeDispositionFromV3Accord(bundle V3AccordExportBundle, expectedAccordID, expectedHead string, sodCtx TrustedSoDContextV3, disposition, actionHash, parametersHash string) (V3AuthorizationReceipt, error) {
	return AuthorizeV3ActionFromAccord(bundle, V3AuthorizationRequest{
		ExpectedAccordID: expectedAccordID,
		ExpectedHead:     expectedHead,
		TargetKind:       BindingDisposition,
		Disposition:      disposition,
		ActionHash:       actionHash,
		ParametersHash:   parametersHash,
		SoDContext:       sodCtx,
	})
}

func collectV3AttestedSuccessorDigests(evidence []VerifiedEvidenceFact, evidenceID string) ([]string, error) {
	entries := make([]accordcore.SuccessorFactEntry, len(evidence))
	for i, fact := range evidence {
		entries[i] = accordcore.SuccessorFactEntry{EvidenceId: fact.EvidenceID, ProtocolPhase: fact.ProtocolPhase, SuccessorSpecs: fact.SuccessorSpecs}
	}
	res, err := accordcore.TryCollectV3AttestedSuccessors(entries, evidenceID, validAccordID(evidenceID))
	if err != nil || !res.Ok {
		return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
	}
	return res.Digests, nil
}
