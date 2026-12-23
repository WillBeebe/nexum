package nex

import (
	"fmt"
	"slices"

	"github.com/WillBeebe/nexum/v3/nex/internal/govcore"
)

// AccordV3SuccessorSetDomain domain-separates the SHA-256 commitment over a
// canonically sorted set of 1..16 proposed native V3 ProtocolSpecV3 digests.
const AccordV3SuccessorSetDomain = "nexum/v3/accord-successors/v3\x00"

// SuccessorV3HashesCommitment returns the deterministic domain-separated
// SHA-256 commitment over a non-empty, duplicate-free set of 1..16 native V3
// ProtocolSpecV3 SHA-256 digests.
func SuccessorV3HashesCommitment(digests []string) (string, error) {
	if len(digests) == 0 || !uniqueStrings(digests, maxReturnSuccessorSpecs, protocolHash) {
		return "", ErrAccordBinding
	}
	sorted := slices.Clone(digests)
	slices.Sort(sorted)
	return Hash(struct {
		Domain     string   `json:"domain"`
		Successors []string `json:"successors"`
	}{AccordV3SuccessorSetDomain, sorted}), nil
}

// SuccessorV3SpecsCommitment validates 1..16 unique native ProtocolVersionV3
// specs and returns their canonical SuccessorV3HashesCommitment suitable for
// BindingDisposition.ActionHash.
func SuccessorV3SpecsCommitment(specs []ProtocolSpecV3) (string, error) {
	if len(specs) == 0 || len(specs) > maxReturnSuccessorSpecs {
		return "", ErrAccordBinding
	}
	digests := make([]string, 0, len(specs))
	seen := make(map[string]bool, len(specs))
	for _, s := range specs {
		if s.Version != ProtocolVersionV3 || s.Validate() != nil {
			return "", ErrAccordBinding
		}
		d, err := s.Digest()
		if err != nil || seen[d] {
			return "", ErrAccordBinding
		}
		seen[d] = true
		digests = append(digests, d)
	}
	return SuccessorV3HashesCommitment(digests)
}

// ValidateSuccessorV3Specs verifies fail-closed that specs contains 1..16
// unique, valid ProtocolVersionV3 specs whose canonical spec.Digest() values
// are all explicitly listed in proposedDigests (projected from verified V3
// TaskTerminalBindingV3.SuccessorSpecDigests).
func ValidateSuccessorV3Specs(proposedDigests []string, specs []ProtocolSpecV3) error {
	if len(specs) == 0 || len(specs) > maxReturnSuccessorSpecs {
		return ErrAccordBinding
	}
	if len(proposedDigests) == 0 || len(proposedDigests) > 256 {
		return ErrAccordBinding
	}
	for _, d := range proposedDigests {
		if len(d) > 64 {
			return ErrAccordBinding
		}
	}
	candDigests := make([]string, len(specs))
	for i, s := range specs {
		if s.Version != ProtocolVersionV3 || s.Validate() != nil {
			return ErrAccordBinding
		}
		d, err := s.Digest()
		if err != nil {
			return ErrAccordBinding
		}
		candDigests[i] = d
	}
	if !govcore.ValidateSuccessorDigests(proposedDigests, candDigests) {
		return ErrAccordBinding
	}
	return nil
}

// AuthorizeV3SuccessorsFromAccord offline-verifies a native V3 Accord bundle,
// confirms AccordPhaseDecided, verifies every candidate successor ProtocolSpecV3
// was proposed in verified upstream V3 terminal evidence (filtered to
// evidenceID when non-empty), evaluates EvaluateGovernanceAuthorization, and
// returns a V3AuthorizationReceipt without executing any store writes.
//
// Supported winning bindings:
//   - BindingProtocolSpecV3: authorizes a single proposed successor matching
//     WinningCommitment == successors[0].Digest().
//   - BindingDisposition (DispositionContinue or DispositionRetry): authorizes
//     1..16 proposed successors whose SuccessorV3SpecsCommitment equals ActionHash.
func AuthorizeV3SuccessorsFromAccord(
	bundle V3AccordExportBundle,
	expectedAccordID, expectedHead, evidenceID string,
	sodCtx TrustedSoDContextV3,
	successors []ProtocolSpecV3,
) (V3AuthorizationReceipt, error) {
	if !validAccordID(expectedAccordID) || !protocolHash(expectedHead) {
		return V3AuthorizationReceipt{}, ErrAccordBinding
	}
	verified, err := VerifyV3AccordBundle(bundle, expectedAccordID, expectedHead, sodCtx)
	if err != nil {
		return V3AuthorizationReceipt{}, err
	}
	if verified.Phase != AccordPhaseDecided || verified.WinningBinding == nil {
		return V3AuthorizationReceipt{}, ErrAccordBinding
	}
	proposedDigests, err := collectV3AttestedSuccessorDigests(verified.Evidence, evidenceID)
	if err != nil {
		return V3AuthorizationReceipt{}, err
	}
	if err := ValidateSuccessorV3Specs(proposedDigests, successors); err != nil {
		return V3AuthorizationReceipt{}, err
	}
	candDigests := make([]string, len(successors))
	for i, s := range successors {
		d, err := s.Digest()
		if err != nil {
			return V3AuthorizationReceipt{}, ErrAccordBinding
		}
		candDigests[i] = d
	}
	setCommitment, err := SuccessorV3HashesCommitment(candDigests)
	if err != nil {
		return V3AuthorizationReceipt{}, ErrAccordBinding
	}
	if err := EvaluateGovernanceAuthorization(
		verified.Decision,
		verified.WinningBinding.Kind,
		verified.WinningCommitment,
		proposedDigests,
		candDigests,
		setCommitment,
	); err != nil {
		return V3AuthorizationReceipt{}, fmt.Errorf("%w: %w", ErrAccordBinding, err)
	}
	return V3AuthorizationReceipt{
		AccordID:               verified.AccordID,
		Head:                   verified.Head,
		Privacy:                verified.Privacy,
		WinningOptionID:        verified.Decision.WinningOptionID,
		WinningCommitment:      verified.WinningCommitment,
		TargetKind:             verified.WinningBinding.Kind,
		AuthorizedTargetDigest: setCommitment,
		Evidence:               verified.Evidence,
	}, nil
}

// CreateV3SuccessorsFromAccord verifies authorization via
// AuthorizeV3SuccessorsFromAccord and persists each authorized ProtocolSpecV3
// inside store, propagating store errors such as ErrExists unchanged.
func CreateV3SuccessorsFromAccord(
	store *ProtocolV3Store,
	bundle V3AccordExportBundle,
	expectedAccordID, expectedHead, evidenceID string,
	sodCtx TrustedSoDContextV3,
	successors []ProtocolSpecV3,
) ([]string, V3AuthorizationReceipt, error) {
	if store == nil {
		return nil, V3AuthorizationReceipt{}, ErrAccordBinding
	}
	receipt, err := AuthorizeV3SuccessorsFromAccord(bundle, expectedAccordID, expectedHead, evidenceID, sodCtx, successors)
	if err != nil {
		return nil, V3AuthorizationReceipt{}, err
	}
	ids := make([]string, 0, len(successors))
	for _, s := range successors {
		id, err := store.Create(cloneProtocolSpecV3(s))
		if err != nil {
			return nil, V3AuthorizationReceipt{}, err
		}
		ids = append(ids, id)
	}
	return ids, receipt, nil
}
