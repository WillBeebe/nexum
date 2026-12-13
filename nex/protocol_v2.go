package nex

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"mime"
	"slices"
	"strings"
	"unicode/utf8"
)

// ArtifactRef commits to a byte sequence using a lowercase hex SHA-256 digest.
// Artifact access and storage belong to the application.
type ArtifactRef struct {
	Digest    string
	Size      uint64
	MediaType string
}

func validateArtifactRefReason(a ArtifactRef) string {
	if !protocolHash(a.Digest) {
		return "ArtifactRef.Digest must be a 64-char lowercase hex SHA-256"
	}
	if a.Size >= math.MaxInt64 {
		return fmt.Sprintf("ArtifactRef.Size (%d) exceeds maximum", a.Size)
	}
	if len(a.MediaType) > 255 || !utf8.ValidString(a.MediaType) {
		return "ArtifactRef.MediaType must be <= 255 valid UTF-8 bytes"
	}
	mediaType, _, err := mime.ParseMediaType(a.MediaType)
	if err != nil || !strings.Contains(mediaType, "/") {
		return fmt.Sprintf("ArtifactRef.MediaType %s is not a valid MIME type", shortQuote(a.MediaType))
	}
	return ""
}

func (a ArtifactRef) Validate() error {
	if reason := validateArtifactRefReason(a); reason != "" {
		return fmt.Errorf("%w: %s", ErrProtocolEvidence, reason)
	}
	return nil
}

// Verify checks the size and digest of bytes from an artifact source. Any later
// use must read the same verified bytes or independently verify them again.
func (a ArtifactRef) Verify(r io.Reader) error {
	if err := a.Validate(); err != nil {
		return err
	}
	h := sha256.New()
	size, err := io.Copy(h, io.LimitReader(r, int64(a.Size)+1))
	if err != nil {
		return err
	}
	if uint64(size) != a.Size {
		if uint64(size) > a.Size {
			return fmt.Errorf("%w: ArtifactRef content exceeds declared Size (%d bytes)", ErrProtocolEvidence, a.Size)
		}
		return fmt.Errorf("%w: ArtifactRef size mismatch (got %d bytes, want %d)", ErrProtocolEvidence, size, a.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != a.Digest {
		return fmt.Errorf("%w: ArtifactRef digest mismatch (got %s, want %s)", ErrProtocolEvidence, got, a.Digest)
	}
	return nil
}

type NamedArtifact struct {
	Name string
	Ref  ArtifactRef
}

// EvidenceManifest names the artifacts and commitments examined during review.
// MethodHash and Claims refer to application-defined content. A manifest binds
// these assertions, while a witness establishes what it actually verified.
//
// In ProtocolVersionV2, WorkCompleted reports require a non-nil manifest whose
// Outputs include every slot in ProtocolSpec.Return.SuccessArtifacts. On an
// "accept" resolution, every ReturnManifest.Artifacts entry must match an
// Output (Name, Digest) recorded here. On a "reject" or "breach" resolution,
// ReturnManifest.Artifacts must instead cover ProtocolSpec.Return.FailureArtifacts
// without requiring those failure slots to have appeared in Outputs (non-completed
// reports may omit Manifest altogether, and a rejected WorkCompleted report
// committed SuccessArtifacts before review).
type EvidenceManifest struct {
	Inputs, Outputs []NamedArtifact
	MethodHash      string
	Claims          []string
}

func (m EvidenceManifest) Validate() error {
	if !protocolHash(m.MethodHash) {
		return fmt.Errorf("%w: EvidenceManifest.MethodHash must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence)
	}
	if !uniqueStrings(m.Claims, 64, protocolHash) {
		return fmt.Errorf("%w: EvidenceManifest.Claims must contain at most 64 unique SHA-256 hashes", ErrProtocolEvidence)
	}
	if err := validateNamedArtifacts("EvidenceManifest.Inputs", m.Inputs); err != nil {
		return err
	}
	if err := validateNamedArtifacts("EvidenceManifest.Outputs", m.Outputs); err != nil {
		return err
	}
	return nil
}

func validateNamedArtifacts(field string, artifacts []NamedArtifact) error {
	if len(artifacts) > 64 {
		return fmt.Errorf("%w: %s count (%d) exceeds maximum 64", ErrProtocolEvidence, field, len(artifacts))
	}
	names := map[string]bool{}
	for i, a := range artifacts {
		if len(a.Name) == 0 || len(a.Name) > 128 || !utf8.ValidString(a.Name) {
			return fmt.Errorf("%w: %s[%d].Name must be 1..128 valid UTF-8 bytes", ErrProtocolEvidence, field, i)
		}
		if names[a.Name] {
			return fmt.Errorf("%w: duplicate artifact name %q in %s", ErrProtocolEvidence, a.Name, field)
		}
		if reason := validateArtifactRefReason(a.Ref); reason != "" {
			return fmt.Errorf("%w: %s[%q]: %s", ErrProtocolEvidence, field, a.Name, reason)
		}
		names[a.Name] = true
	}
	return nil
}

func validV2SpecText(s ProtocolSpec) bool {
	return validProtocolSpecUTF8(s)
}

// validateReportManifest enforces ProtocolVersionV2 WorkReport.Manifest rules:
// WorkCompleted reports require a valid manifest covering all SuccessArtifacts;
// non-completed outcomes may omit Manifest or attach optional diagnostic outputs.
func validateReportManifest(r WorkReport, s ProtocolSpec) error {
	if r.Manifest == nil {
		if s.Version == ProtocolVersionV2 && r.Outcome == WorkCompleted {
			return fmt.Errorf("%w: v2 completed WorkReport requires EvidenceManifest", ErrProtocolEvidence)
		}
		return nil
	}
	if s.Version != ProtocolVersionV2 {
		return fmt.Errorf("%w: WorkReport.Manifest is only allowed in ProtocolVersionV2", ErrProtocolEvidence)
	}
	if err := r.Manifest.Validate(); err != nil {
		return err
	}
	if r.Outcome == WorkCompleted {
		for _, required := range s.Return.SuccessArtifacts {
			if !slices.ContainsFunc(r.Manifest.Outputs, func(a NamedArtifact) bool { return a.Name == required }) {
				return fmt.Errorf("%w: WorkReport.Manifest.Outputs missing required SuccessArtifacts slot %q", ErrProtocolEvidence, required)
			}
		}
	}
	return nil
}

// validateReturnedOutputs ensures that on a ProtocolVersionV2 "accept"
// resolution, every ReturnManifest.Artifacts entry matches an exact
// (Name, Digest) pair reviewed in WorkReport.Manifest.Outputs.
// It is intentionally not invoked on "reject" or "breach" resolutions, which
// require FailureArtifacts rather than reviewed SuccessArtifacts.
func validateReturnedOutputs(m ReturnManifest, reviewed *EvidenceManifest) error {
	if reviewed == nil {
		return fmt.Errorf("%w: v2 accepted return requires reviewed WorkReport.Manifest", ErrProtocolEvidence)
	}
	for _, a := range m.Artifacts {
		idx := slices.IndexFunc(reviewed.Outputs, func(output NamedArtifact) bool {
			return output.Name == a.ID
		})
		if idx < 0 {
			return fmt.Errorf("%w: ReturnManifest.Artifacts slot %s was not declared in reviewed WorkReport.Manifest.Outputs", ErrProtocolEvidence, shortQuote(a.ID))
		}
		if reviewed.Outputs[idx].Ref.Digest != a.Commitment {
			return fmt.Errorf("%w: ReturnManifest.Artifacts slot %s Commitment does not match reviewed output digest", ErrProtocolEvidence, shortQuote(a.ID))
		}
	}
	return nil
}

// IncompleteReturn supplies evidence for a deadline closeout. These artifacts
// are explicitly partial and may be supplied without a work report or review.
type IncompleteReturn struct {
	ReasonHash string
	Evidence   []string
	Artifacts  []NamedArtifact
}

func (r IncompleteReturn) validate() error {
	if !protocolHash(r.ReasonHash) {
		return fmt.Errorf("%w: IncompleteReturn.ReasonHash must be a 64-char lowercase hex SHA-256", ErrProtocolEvidence)
	}
	if !uniqueStrings(r.Evidence, 128, protocolHash) {
		return fmt.Errorf("%w: IncompleteReturn.Evidence must contain at most 128 unique SHA-256 hashes", ErrProtocolEvidence)
	}
	if err := validateNamedArtifacts("IncompleteReturn.Artifacts", r.Artifacts); err != nil {
		return err
	}
	return nil
}

// IncompleteState records missing protocol obligations derived from the signed
// transcript. Any existing report, reviews, and resolution remain in the view.
type IncompleteState struct {
	IncompleteReturn
	MissingAdmissions  []string
	MissingWitnesses   []string
	MissingObligations []string
}

func incompleteState(r IncompleteReturn, v ProtocolView, s ProtocolSpec) *IncompleteState {
	state := &IncompleteState{IncompleteReturn: r}
	for _, participant := range s.Participants {
		id := participant.ID()
		if !slices.Contains(v.Admitted, id) {
			state.MissingAdmissions = append(state.MissingAdmissions, id)
		}
	}
	for _, witness := range s.RequiredWitnesses {
		if !slices.ContainsFunc(v.Reviews, func(review RecordedReview) bool { return review.Actor == witness }) {
			state.MissingWitnesses = append(state.MissingWitnesses, witness)
		}
	}
	if v.Phase == "admission" {
		state.MissingObligations = append(state.MissingObligations, "commit")
	}
	if v.Report == nil {
		state.MissingObligations = append(state.MissingObligations, "report")
	}
	if v.Resolution == nil {
		state.MissingObligations = append(state.MissingObligations, "resolve")
	}
	state.MissingObligations = append(state.MissingObligations, "return")
	return state
}
