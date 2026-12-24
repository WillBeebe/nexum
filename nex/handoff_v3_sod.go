package nex

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/WillBeebe/nexum/v3/nex/internal/sodcore"
)

// TrustedSoDContextV3 supplies independently trusted Separation-of-Duties
// policy context for offline verification (ProtocolSpecV3.SoDValidator is
// intentionally never serialized on the wire).
type TrustedSoDContextV3 struct {
	RequireCausalSoD     bool
	PolicyOverride       *CausalSoDPolicy
	ExpectedPolicyDigest string
	FallbackValidator    SoDValidator
}

// ComputeSoDPolicyDigest returns the canonical domain-separated SHA-256 digest
// of policy under SoDPolicyV3DigestDomain.
func ComputeSoDPolicyDigest(policy CausalSoDPolicy) (string, error) {
	raw, err := json.Marshal(struct {
		Domain string          `json:"domain"`
		Policy CausalSoDPolicy `json:"policy"`
	}{
		Domain: SoDPolicyV3DigestDomain,
		Policy: policy,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ReconstructSoDValidatorV3 reconstructs a verified CausalSoDValidator from
// proof and independently trusted policy context. Fails closed whenever causal
// SoD is required by spec/claim/terminal/slot/trusted context and proof or
// trusted policy context is missing or weakened.
func ReconstructSoDValidatorV3(
	proof *CausalSoDProofBundle,
	requireSoD bool,
	expectedPolicyDigest string,
	trusted TrustedSoDContextV3,
) (SoDValidator, *CausalSoDValidator, error) {
	cvFallback, fallbackIsCausal := trusted.FallbackValidator.(*CausalSoDValidator)
	plan, ferr := sodcore.TryPlanSodReconstruct(sodcore.SoDReconstructReq{
		RequireSod:          requireSoD,
		TrustedRequireSod:   trusted.RequireCausalSoD,
		HasExpectedDigest:   expectedPolicyDigest != "",
		ExpectedDigestValid: expectedPolicyDigest == "" || protocolHash(expectedPolicyDigest),
		HasTrustedDigest:    trusted.ExpectedPolicyDigest != "",
		TrustedDigestValid:  trusted.ExpectedPolicyDigest == "" || protocolHash(trusted.ExpectedPolicyDigest),
		DigestsConflict:     expectedPolicyDigest != "" && trusted.ExpectedPolicyDigest != "" && expectedPolicyDigest != trusted.ExpectedPolicyDigest,
		HasProof:            proof != nil,
		HasFallback:         trusted.FallbackValidator != nil,
		FallbackIsCausal:    fallbackIsCausal,
		FallbackGraphValid:  fallbackIsCausal && cvFallback.Graph() != nil,
		HasPolicyOverride:   trusted.PolicyOverride != nil,
	})
	if err := mapSoDCoreErr(plan.Res, ferr, "", "", "", ErrProtocolV3SoD); err != nil {
		return nil, nil, err
	}
	switch plan.Action {
	case 0:
		return nil, nil, nil
	case 1:
		return cvFallback, cvFallback, nil
	case 2:
		return trusted.FallbackValidator, nil, nil
	case 3:
		b, err := cvFallback.Graph().ExportProofBundle()
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
		if err := checkReconstructedSoDPolicy(b.Policy, expectedPolicyDigest, trusted); err != nil {
			return nil, nil, err
		}
		return cvFallback, cvFallback, nil
	}

	effectivePolicy := cloneCausalSoDPolicy(proof.Policy)
	if err := checkReconstructedSoDPolicy(effectivePolicy, expectedPolicyDigest, trusted); err != nil {
		return nil, nil, err
	}
	if trusted.PolicyOverride != nil {
		if len(trusted.PolicyOverride.TrustedAuthorizers) > 0 {
			effectivePolicy.TrustedAuthorizers = cloneEd25519KeyMap(trusted.PolicyOverride.TrustedAuthorizers)
		}
		if len(trusted.PolicyOverride.TrustedAccordVoters) > 0 {
			effectivePolicy.TrustedAccordVoters = cloneEd25519KeyMap(trusted.PolicyOverride.TrustedAccordVoters)
		}
	}
	graph := NewEmptyCausalSoDGraph(effectivePolicy)
	for _, a := range proof.Actors {
		if err := graph.RegisterActor(a); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}
	for _, st := range proof.Stages {
		if err := graph.AddStage(st); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}
	for _, edge := range proof.Edges {
		if err := graph.AddSubLeaseEdge(edge); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}
	rebuilt, err := graph.ExportProofBundle()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
	}
	if len(rebuilt.Stages) > 0 {
		if err := VerifyCausalSoDProof(rebuilt); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
		}
	}
	cv := NewCausalSoDValidator(graph)
	return cv, cv, nil
}

func keyMapSubsetMatch(got, allowed map[string]ed25519.PublicKey) bool {
	if len(allowed) == 0 {
		return true
	}
	for id, key := range got {
		if want, ok := allowed[id]; !ok || !bytes.Equal(key, want) {
			return false
		}
	}
	return true
}

func checkReconstructedSoDPolicy(got CausalSoDPolicy, expectedPolicyDigest string, trusted TrustedSoDContextV3) error {
	ov := trusted.PolicyOverride
	pin := expectedPolicyDigest
	if pin == "" {
		pin = trusted.ExpectedPolicyDigest
	}
	digestMatch := true
	if pin != "" {
		actualDigest, err := ComputeSoDPolicyDigest(got)
		digestMatch = err == nil && actualDigest == pin
	}
	res, ferr := sodcore.TryCheckReconstructedPolicy(sodcore.SoDPolicyCheckReq{
		HasOverride:            ov != nil,
		OvAllStages:            ov != nil && ov.RequireCrossFamilyAllStages,
		GotAllStages:           got.RequireCrossFamilyAllStages,
		OvRemediation:          ov != nil && ov.RequireCrossFamilyRemediation,
		GotRemediation:         got.RequireCrossFamilyRemediation,
		AnyUntrustedAuthorizer: ov != nil && !keyMapSubsetMatch(got.TrustedAuthorizers, ov.TrustedAuthorizers),
		AnyUntrustedVoter:      ov != nil && !keyMapSubsetMatch(got.TrustedAccordVoters, ov.TrustedAccordVoters),
		HasDigestPin:           pin != "",
		DigestMatches:          digestMatch,
	})
	return mapSoDCoreErr(res, ferr, "", "", "", ErrProtocolV3SoD, ErrSoDPolicyMismatchV3)
}

func cloneEd25519KeyMap(in map[string]ed25519.PublicKey) map[string]ed25519.PublicKey {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]ed25519.PublicKey, len(in))
	for k, v := range in {
		out[k] = append(ed25519.PublicKey(nil), v...)
	}
	return out
}

// --- Strict Per-Kind Canonical Wire Encoders/Decoders ---

func EncodeTaskClaimV3Canonical(c TaskClaimV3) ([]byte, error) {
	if err := validateTaskClaimV3Shape(c); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(c, MaxWireSpecBytes)
}

func DecodeTaskClaimV3Strict(raw []byte) (TaskClaimV3, error) {
	var c TaskClaimV3
	if err := DecodeStrictJSON(raw, MaxWireSpecBytes, &c); err != nil {
		return TaskClaimV3{}, err
	}
	if err := validateTaskClaimV3Shape(c); err != nil {
		return TaskClaimV3{}, err
	}
	return c, nil
}

func EncodeTaskTerminalBindingV3Canonical(b TaskTerminalBindingV3) ([]byte, error) {
	if err := validateTaskTerminalBindingV3Shape(b); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(b, MaxWireAttestBytes)
}

func DecodeTaskTerminalBindingV3Strict(raw []byte) (TaskTerminalBindingV3, error) {
	var b TaskTerminalBindingV3
	if err := DecodeStrictJSON(raw, MaxWireAttestBytes, &b); err != nil {
		return TaskTerminalBindingV3{}, err
	}
	if err := validateTaskTerminalBindingV3Shape(b); err != nil {
		return TaskTerminalBindingV3{}, err
	}
	return b, nil
}

func EncodeTaskHandoffV3Canonical(h TaskHandoffV3) ([]byte, error) {
	if err := ValidateWireHeaderV3(h.WireGeneration, h.WireSchema, h.WireKind, WireKindTaskHandoffV3); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(h, MaxWireBundleBytes)
}

func DecodeTaskHandoffV3Strict(raw []byte) (TaskHandoffV3, error) {
	var h TaskHandoffV3
	if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &h); err != nil {
		return TaskHandoffV3{}, err
	}
	if err := ValidateWireHeaderV3(h.WireGeneration, h.WireSchema, h.WireKind, WireKindTaskHandoffV3); err != nil {
		return TaskHandoffV3{}, err
	}
	return h, nil
}

func EncodeProtocolV3EvidenceBundleCanonical(b ProtocolV3EvidenceBundle) ([]byte, error) {
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindProtocolV3Bundle); err != nil {
		return nil, err
	}
	return EncodeCanonicalJSON(b, MaxWireBundleBytes)
}

func DecodeProtocolV3EvidenceBundleStrict(raw []byte) (ProtocolV3EvidenceBundle, error) {
	var b ProtocolV3EvidenceBundle
	if err := DecodeStrictJSON(raw, MaxWireBundleBytes, &b); err != nil {
		return ProtocolV3EvidenceBundle{}, err
	}
	if err := ValidateWireHeaderV3(b.WireGeneration, b.WireSchema, b.WireKind, WireKindProtocolV3Bundle); err != nil {
		return ProtocolV3EvidenceBundle{}, err
	}
	return b, nil
}

// --- Explicit Deep Cloners for V3 Task/Protocol Evidence Types ---

func cloneProtocolSpecV3(s ProtocolSpecV3) ProtocolSpecV3 {
	out := s
	if len(s.Participants) > 0 {
		out.Participants = make([]Public, len(s.Participants))
		for i, p := range s.Participants {
			out.Participants[i] = clonePublic(p)
		}
	} else {
		out.Participants = nil
	}
	if len(s.Stages) > 0 {
		out.Stages = make([]StageSpec, len(s.Stages))
		for i, st := range s.Stages {
			cst := st
			if st.Quorum != nil {
				q := *st.Quorum
				cst.Quorum = &q
			}
			if st.ReviewPolicy != nil {
				rp := *st.ReviewPolicy
				cst.ReviewPolicy = &rp
			}
			cst.AllowedWorkers = cloneNonEmptyStrings(st.AllowedWorkers)
			cst.AllowedWitnesses = cloneNonEmptyStrings(st.AllowedWitnesses)
			cst.AllowedDeciders = cloneNonEmptyStrings(st.AllowedDeciders)
			out.Stages[i] = cst
		}
	} else {
		out.Stages = nil
	}
	out.Transitions = slices.Clone(s.Transitions)
	return out
}

func cloneProtocolV3Transcript(tr ProtocolV3Transcript) ProtocolV3Transcript {
	out := ProtocolV3Transcript{ProtocolID: tr.ProtocolID}
	if len(tr.Stages) > 0 {
		out.Stages = make([]StageExecution, len(tr.Stages))
		for i, se := range tr.Stages {
			cse := StageExecution{StageID: se.StageID, Status: se.Status}
			if se.Report != nil {
				r := *se.Report
				r.Signature = slices.Clone(r.Signature)
				cse.Report = &r
			}
			if se.Speculative != nil {
				sp := SpeculativeAttemptSnapshot{
					ProtocolID:  se.Speculative.ProtocolID,
					SpecDigest:  se.Speculative.SpecDigest,
					StageID:     se.Speculative.StageID,
					MaxAttempts: se.Speculative.MaxAttempts,
				}
				if len(se.Speculative.Attempts) > 0 {
					sp.Attempts = make([]SpeculativeAttempt, len(se.Speculative.Attempts))
					for j, a := range se.Speculative.Attempts {
						sp.Attempts[j] = cloneSpeculativeAttempt(a)
					}
				}
				if se.Speculative.Winner != nil {
					w := cloneSpeculativeWinner(*se.Speculative.Winner)
					sp.Winner = &w
				}
				if len(se.Speculative.Pruned) > 0 {
					sp.Pruned = make([]SpeculativePruneReceipt, len(se.Speculative.Pruned))
					for j, pr := range se.Speculative.Pruned {
						sp.Pruned[j] = cloneSpeculativePrune(pr)
					}
				}
				cse.Speculative = &sp
			}
			if len(se.Reviews) > 0 {
				cse.Reviews = make([]GradedReview, len(se.Reviews))
				for j, rev := range se.Reviews {
					crev := rev
					crev.Signature = slices.Clone(rev.Signature)
					cse.Reviews[j] = crev
				}
			}
			out.Stages[i] = cse
		}
	}
	if len(tr.Transitions) > 0 {
		out.Transitions = make([]StageTransitionRecord, len(tr.Transitions))
		for i, t := range tr.Transitions {
			ct := t
			ct.Signature = slices.Clone(t.Signature)
			out.Transitions[i] = ct
		}
	}
	return out
}

func cloneTaskClaimV3(c TaskClaimV3) TaskClaimV3 {
	out := c
	out.ResolvedDependencies = slices.Clone(c.ResolvedDependencies)
	out.ParentLease = cloneParentLeaseRef(c.ParentLease)
	out.Envelope = cloneAttenuatedEnvelope(c.Envelope)
	out.Signature = slices.Clone(c.Signature)
	return out
}

func cloneTaskTerminalBindingV3(b TaskTerminalBindingV3) TaskTerminalBindingV3 {
	out := b
	if b.Manifest != nil {
		m := *b.Manifest
		m.Inputs = slices.Clone(b.Manifest.Inputs)
		m.Outputs = slices.Clone(b.Manifest.Outputs)
		m.Claims = slices.Clone(b.Manifest.Claims)
		out.Manifest = &m
	}
	out.IncompleteArtifacts = slices.Clone(b.IncompleteArtifacts)
	out.Artifacts = slices.Clone(b.Artifacts)
	out.SuccessorSpecDigests = slices.Clone(b.SuccessorSpecDigests)
	out.Signature = slices.Clone(b.Signature)
	return out
}

func cloneCausalSoDProofBundle(in *CausalSoDProofBundle) *CausalSoDProofBundle {
	if in == nil {
		return nil
	}
	out := &CausalSoDProofBundle{
		Edges:  slices.Clone(in.Edges),
		Policy: cloneCausalSoDPolicy(in.Policy),
	}
	if len(in.Actors) > 0 {
		out.Actors = make([]ActorIdentity, len(in.Actors))
		for i, a := range in.Actors {
			out.Actors[i] = cloneActorIdentity(a)
		}
	}
	if len(in.Stages) > 0 {
		out.Stages = make([]StageArtifactEvent, len(in.Stages))
		for i, st := range in.Stages {
			out.Stages[i] = cloneStageArtifactEvent(st)
		}
	}
	return out
}

func cloneTaskHandoffV3(h TaskHandoffV3) TaskHandoffV3 {
	out := h
	out.Task = cloneTaskSpec(h.Task)
	out.Claim = cloneTaskClaimV3(h.Claim)
	out.Spec = cloneProtocolSpecV3(h.Spec)
	out.Transcript = cloneProtocolV3Transcript(h.Transcript)
	out.Terminal = cloneTaskTerminalBindingV3(h.Terminal)
	out.SoDProof = cloneCausalSoDProofBundle(h.SoDProof)
	out.Result.Lease = cloneTaskLease(h.Result.Lease)
	out.Result.Artifacts = slices.Clone(h.Result.Artifacts)
	return out
}

func cloneProtocolV3EvidenceBundle(b ProtocolV3EvidenceBundle) ProtocolV3EvidenceBundle {
	return ProtocolV3EvidenceBundle{
		WireGeneration: b.WireGeneration,
		WireSchema:     b.WireSchema,
		WireKind:       b.WireKind,
		Authority:      clonePublic(b.Authority),
		Spec:           cloneProtocolSpecV3(b.Spec),
		Transcript:     cloneProtocolV3Transcript(b.Transcript),
		Terminal:       cloneTaskTerminalBindingV3(b.Terminal),
		SoDProof:       cloneCausalSoDProofBundle(b.SoDProof),
	}
}
