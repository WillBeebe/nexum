package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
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
	if b.WireGeneration != WireGenerationV3 {
		return fmt.Errorf("%w: got %d, want %d", ErrWireUnsupportedGeneration, b.WireGeneration, WireGenerationV3)
	}
	if b.WireSchema != WireSchemaV3 {
		return fmt.Errorf("%w: got %q, want %q", ErrWireUnsupportedSchema, b.WireSchema, WireSchemaV3)
	}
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
		return fmt.Errorf("%w: V3AccordExportBundle must carry exactly one body (got %d)", ErrWireKindMismatch, bodies)
	}
	switch b.WireKind {
	case WireKindAccordPublicV3:
		if b.Public == nil {
			return fmt.Errorf("%w: wire_kind %q requires public body", ErrWireKindMismatch, b.WireKind)
		}
	case WireKindAccordTwoPhaseSealedV3:
		if b.TwoPhaseSealed == nil {
			return fmt.Errorf("%w: wire_kind %q requires two_phase_sealed body", ErrWireKindMismatch, b.WireKind)
		}
	case WireKindAccordThresholdV3:
		if b.Threshold == nil {
			return fmt.Errorf("%w: wire_kind %q requires threshold body", ErrWireKindMismatch, b.WireKind)
		}
	default:
		return fmt.Errorf("%w: unsupported accord export wire_kind %q", ErrWireKindMismatch, b.WireKind)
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
			return fmt.Errorf("%w: retired V2 evidence slot kind %q rejected on V3", ErrAccordEvidence, slot.Kind)
		}
	}
	for _, at := range b.Attests {
		if at.Payload.Handoff != nil || at.Payload.Protocol != nil {
			return fmt.Errorf("%w: retired V2 evidence payload rejected on V3", ErrAccordEvidence)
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
	phase := AccordPhaseDeadlocked
	var winOpt *AccordOption
	var winBinding *OptionBinding
	var winCommitment string
	var winKind BindingKind
	var winDisp, winAction string
	if winningOptionID != "" && deadlock == "" {
		phase = AccordPhaseDecided
		for _, opt := range frozenOpts {
			if opt.ID == winningOptionID {
				co := cloneAccordOption(opt)
				cb := cloneOptionBinding(opt.Binding)
				winOpt = &co
				winBinding = &cb
				winKind = cb.Kind
				winCommitment = cb.Commitment()
				winDisp = cb.Disposition
				winAction = cb.ActionHash
				break
			}
		}
	}
	var tiedIDs []string
	if deadlock == DeadlockTie {
		var maxW uint64
		for _, t := range tallies {
			if t.Eligible && t.ApproveWeight > maxW {
				maxW = t.ApproveWeight
			}
		}
		for _, t := range tallies {
			if t.Eligible && t.ApproveWeight == maxW {
				tiedIDs = append(tiedIDs, t.OptionID)
			}
		}
		slices.Sort(tiedIDs)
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
	if !validAccordID(req.ExpectedAccordID) || !protocolHash(req.ExpectedHead) {
		return V3AuthorizationReceipt{}, fmt.Errorf("%w: expected_accord_id and expected_head are required", ErrAccordBinding)
	}
	if req.TargetKind == BindingProtocolSpec {
		return V3AuthorizationReceipt{}, fmt.Errorf("%w: V2 protocol_spec authorization is retired on V3", ErrAccordBinding)
	}
	verified, err := VerifyV3AccordBundle(bundle, req.ExpectedAccordID, req.ExpectedHead, req.SoDContext)
	if err != nil {
		return V3AuthorizationReceipt{}, err
	}
	if verified.Phase != AccordPhaseDecided || verified.WinningBinding == nil {
		return V3AuthorizationReceipt{}, fmt.Errorf("%w: accord is not decided (phase=%q)", ErrAccordBinding, verified.Phase)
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
		cand := OptionBinding{
			Kind:           BindingDisposition,
			Disposition:    req.Disposition,
			ActionHash:     req.ActionHash,
			ParametersHash: req.ParametersHash,
		}
		candidateCommitment = cand.Commitment()
		if candidateCommitment == "" {
			return V3AuthorizationReceipt{}, fmt.Errorf("%w: invalid target disposition binding", ErrAccordBinding)
		}
	default:
		return V3AuthorizationReceipt{}, fmt.Errorf("%w: unsupported target kind %q", ErrAccordBinding, req.TargetKind)
	}

	if err := EvaluateGovernanceAuthorization(verified.Decision, req.TargetKind, candidateCommitment, nil, nil, ""); err != nil {
		return V3AuthorizationReceipt{}, fmt.Errorf("%w: %w", ErrAccordBinding, err)
	}
	return V3AuthorizationReceipt{
		AccordID:               verified.AccordID,
		Head:                   verified.Head,
		Privacy:                verified.Privacy,
		WinningOptionID:        verified.Decision.WinningOptionID,
		WinningCommitment:      verified.WinningCommitment,
		TargetKind:             req.TargetKind,
		AuthorizedTargetDigest: candidateCommitment,
		Evidence:               verified.Evidence,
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
	if evidenceID != "" {
		if !validAccordID(evidenceID) {
			return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
		}
		for _, fact := range evidence {
			if fact.EvidenceID != evidenceID {
				continue
			}
			if fact.ProtocolPhase != "complete" || len(fact.SuccessorSpecs) == 0 {
				return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
			}
			out := slices.Clone(fact.SuccessorSpecs)
			slices.Sort(out)
			return out, nil
		}
		return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
	}
	seen := make(map[string]bool)
	var out []string
	for _, fact := range evidence {
		if fact.ProtocolPhase != "complete" || len(fact.SuccessorSpecs) == 0 {
			continue
		}
		for _, h := range fact.SuccessorSpecs {
			if !protocolHash(h) {
				return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
			}
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
	}
	slices.SortFunc(out, strings.Compare)
	return out, nil
}
