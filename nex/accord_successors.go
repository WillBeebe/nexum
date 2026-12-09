package nex

import (
	"fmt"
	"slices"
)

// AccordSuccessorSetDomain domain-separates the SHA-256 commitment over a
// canonically sorted set of proposed successor ProtocolSpec IDs when an Accord
// authorizes one or more follow-on protocols via a BindingDisposition option.
const AccordSuccessorSetDomain = "accord-successors/v1"

const maxReturnSuccessorSpecs = 16

// SuccessorHashesCommitment returns the deterministic domain-separated SHA-256
// commitment over a non-empty, duplicate-free set of up to 16 successor
// ProtocolSpec SHA-256 hashes.
func SuccessorHashesCommitment(hashes []string) (string, error) {
	if len(hashes) == 0 || !uniqueStrings(hashes, maxReturnSuccessorSpecs, protocolHash) {
		return "", ErrAccordBinding
	}
	sorted := slices.Clone(hashes)
	slices.Sort(sorted)
	return Hash(struct {
		Domain     string   `json:"domain"`
		Successors []string `json:"successors"`
	}{AccordSuccessorSetDomain, sorted}), nil
}

// SuccessorSpecsCommitment validates 1..16 unique v2 ProtocolSpecs and returns
// their canonical SuccessorHashesCommitment suitable for BindingDisposition.ActionHash.
func SuccessorSpecsCommitment(specs []ProtocolSpec) (string, error) {
	if len(specs) == 0 || len(specs) > maxReturnSuccessorSpecs {
		return "", ErrAccordBinding
	}
	ids := make([]string, 0, len(specs))
	seen := make(map[string]bool, len(specs))
	for _, s := range specs {
		if !validProtocolSpecStrings(s) || s.Version != ProtocolVersionV2 || s.validate() != nil {
			return "", ErrAccordBinding
		}
		id := Hash(s)
		if seen[id] {
			return "", ErrAccordBinding
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return SuccessorHashesCommitment(ids)
}

// ValidateSuccessorSpecs verifies fail-closed that specs contains 1..16 unique,
// valid ProtocolVersionV2 specifications whose SHA-256 IDs are all explicitly
// listed in proposedHashes (as projected from upstream ReturnManifest.SuccessorSpecs).
func ValidateSuccessorSpecs(proposedHashes []string, specs []ProtocolSpec) error {
	if len(specs) == 0 || len(specs) > maxReturnSuccessorSpecs {
		return ErrAccordBinding
	}
	if len(proposedHashes) == 0 || !uniqueStrings(proposedHashes, maxAccordEvidence*maxReturnSuccessorSpecs, protocolHash) {
		return ErrAccordBinding
	}
	allowed := make(map[string]bool, len(proposedHashes))
	for _, h := range proposedHashes {
		allowed[h] = true
	}
	seen := make(map[string]bool, len(specs))
	for _, s := range specs {
		if !validProtocolSpecStrings(s) || s.Version != ProtocolVersionV2 || s.validate() != nil {
			return ErrAccordBinding
		}
		id := Hash(s)
		if seen[id] || !allowed[id] {
			return ErrAccordBinding
		}
		seen[id] = true
	}
	return nil
}

func collectAttestedSuccessorHashes(view AccordView, evidenceID string) ([]string, error) {
	if evidenceID != "" {
		if !validAccordID(evidenceID) {
			return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
		}
		for _, fact := range view.Evidence {
			if fact.EvidenceID != evidenceID {
				continue
			}
			if fact.ProtocolPhase != "complete" || len(fact.SuccessorSpecs) == 0 {
				return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
			}
			return slices.Clone(fact.SuccessorSpecs), nil
		}
		return nil, fmt.Errorf("%w: %w", ErrAccordBinding, ErrAccordEvidence)
	}

	seen := make(map[string]bool)
	var out []string
	for _, fact := range view.Evidence {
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
	slices.Sort(out)
	return out, nil
}

// AuthorizeSuccessorsFromAccord replays bundle offline, confirms it reached
// AccordPhaseDecided, verifies every candidate successor ProtocolSpec was
// proposed in attested upstream ReturnManifest.SuccessorSpecs (filtered to
// evidenceID when non-empty), enforces the decided WinningBinding against
// successors, and constructs the authorized v2 Protocols.
//
// Supported winning bindings:
//   - BindingProtocolSpec: authorizes a single proposed successor whose Hash(spec)
//     equals WinningCommitment.
//   - BindingDisposition (disposition "continue" or "retry"): authorizes 1..16
//     proposed successors whose SuccessorSpecsCommitment equals ActionHash.
func AuthorizeSuccessorsFromAccord(bundle AccordBundle, expectedAccordID, expectedHead, evidenceID string, successors []ProtocolSpec) ([]*Protocol, AccordView, error) {
	view, err := VerifyAccordBundle(bundle, expectedAccordID, expectedHead)
	if err != nil {
		return nil, AccordView{}, err
	}
	if view.Phase != AccordPhaseDecided || view.Outcome == nil || view.Outcome.WinningBinding == nil {
		return nil, AccordView{}, ErrAccordBinding
	}
	proposedHashes, err := collectAttestedSuccessorHashes(view, evidenceID)
	if err != nil {
		return nil, AccordView{}, err
	}
	if err := ValidateSuccessorSpecs(proposedHashes, successors); err != nil {
		return nil, AccordView{}, err
	}

	binding := view.Outcome.WinningBinding
	switch binding.Kind {
	case BindingProtocolSpec:
		if binding.ProtocolSpec == nil || len(successors) != 1 || Hash(successors[0]) != view.Outcome.WinningCommitment {
			return nil, AccordView{}, ErrAccordBinding
		}
	case BindingDisposition:
		if binding.Disposition != "continue" && binding.Disposition != "retry" {
			return nil, AccordView{}, ErrAccordBinding
		}
		wantActionHash, err := SuccessorSpecsCommitment(successors)
		if err != nil || binding.ActionHash != wantActionHash {
			return nil, AccordView{}, ErrAccordBinding
		}
	default:
		return nil, AccordView{}, ErrAccordBinding
	}

	protocols := make([]*Protocol, len(successors))
	for i, s := range successors {
		p, err := NewProtocol(s)
		if err != nil {
			return nil, AccordView{}, ErrAccordBinding
		}
		protocols[i] = p
	}
	return protocols, view, nil
}

// CreateSuccessorsFromAccord verifies bundle offline via AuthorizeSuccessorsFromAccord
// and creates each authorized v2 ProtocolSpec in store, propagating store errors
// such as ErrExists unchanged.
func CreateSuccessorsFromAccord(store *ProtocolStore, bundle AccordBundle, expectedAccordID, expectedHead, evidenceID string, successors []ProtocolSpec) ([]string, AccordView, error) {
	if store == nil {
		return nil, AccordView{}, ErrAccordBinding
	}
	_, view, err := AuthorizeSuccessorsFromAccord(bundle, expectedAccordID, expectedHead, evidenceID, successors)
	if err != nil {
		return nil, AccordView{}, err
	}
	ids := make([]string, 0, len(successors))
	for _, s := range successors {
		id, err := store.Create(cloneProtocolSpec(s))
		if err != nil {
			return nil, AccordView{}, err
		}
		ids = append(ids, id)
	}
	return ids, view, nil
}
