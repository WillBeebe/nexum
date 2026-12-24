package pactum

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"

	"github.com/WillBeebe/nexum/v3/pactum/internal/agreementcore"
)

const approvalSignDomain = "pactum.approval.v1"

// Typed verification errors for programmatic inspection.
var (
	ErrInvalidProposal   = errors.New("invalid proposal")
	ErrInvalidApproval   = errors.New("invalid approval")
	ErrInvalidAgreement  = errors.New("invalid agreement")
	ErrStaleAmendment    = errors.New("stale amendment")
	ErrUntrustedKey      = errors.New("untrusted or missing party public key")
	ErrSignatureMismatch = errors.New("approval signature verification failed")
)

// Keypair holds a party's Ed25519 signing key material.
type Keypair struct {
	Schema     string `json:"schema"`
	PartyID    string `json:"party_id"`
	PublicKey  string `json:"public_key"`
	PrivateKey string `json:"private_key"`
}

// PublicKeyDoc is a shareable public-key document for pinning a party's identity.
type PublicKeyDoc struct {
	Schema    string `json:"schema"`
	PartyID   string `json:"party_id"`
	PublicKey string `json:"public_key"`
}

// Keyring maps party IDs to base64-encoded Ed25519 public keys.
type Keyring struct {
	Schema string            `json:"schema"`
	Keys   map[string]string `json:"keys"`
}

// Approval is a party's Ed25519 signature binding them to an exact TermsDigest,
// Revision, PredecessorDigest, and ProposalDigest.
type Approval struct {
	Schema            string `json:"schema"`
	PartyID           string `json:"party_id"`
	Revision          int    `json:"revision"`
	TermsDigest       string `json:"terms_digest"`
	PredecessorDigest string `json:"predecessor_digest"`
	ProposalDigest    string `json:"proposal_digest"`
	ApprovedAt        string `json:"approved_at,omitempty"`
	PublicKey         string `json:"public_key"`
	Signature         string `json:"signature"`
}

// Agreement is a finalized, tamper-evident two-party policy agreement binding
// both parties' approvals to exact terms and optional predecessor digest.
type Agreement struct {
	Schema            string     `json:"schema"`
	Revision          int        `json:"revision"`
	PredecessorDigest string     `json:"predecessor_digest"`
	Terms             Terms      `json:"terms"`
	TermsDigest       string     `json:"terms_digest"`
	ProposalDigest    string     `json:"proposal_digest"`
	Approvals         []Approval `json:"approvals"`
	AgreementDigest   string     `json:"agreement_digest"`
}

// VerifyOptions configures optional predecessor/staleness checks during verification.
type VerifyOptions struct {
	ExpectedPredecessor *Agreement
}

func wrapAgreementOutcome(o agreementcore.AgreementOutcome) error {
	switch o.ErrKind {
	case "invalid_proposal":
		return fmt.Errorf("%w: %s", ErrInvalidProposal, o.Message)
	case "invalid_approval":
		return fmt.Errorf("%w: %s", ErrInvalidApproval, o.Message)
	case "stale_amendment":
		return fmt.Errorf("%w: %s", ErrStaleAmendment, o.Message)
	case "party_mismatch":
		return fmt.Errorf("%w: %s", ErrPartyMismatch, o.Message)
	case "untrusted_key":
		return fmt.Errorf("%w: %s", ErrUntrustedKey, o.Message)
	default:
		return fmt.Errorf("%w: %s", ErrInvalidAgreement, o.Message)
	}
}

func approvalToSummaryInput(a Approval) agreementcore.ApprovalSummaryInput {
	approvedAtOK := true
	if a.ApprovedAt != "" {
		if _, err := parseStrictRFC3339(a.ApprovedAt, "approved_at"); err != nil {
			approvedAtOK = false
		}
	}
	return agreementcore.ApprovalSummaryInput{
		Schema:            a.Schema,
		PartyId:           a.PartyID,
		Revision:          int64(a.Revision),
		PredecessorDigest: a.PredecessorDigest,
		TermsDigest:       a.TermsDigest,
		ProposalDigest:    a.ProposalDigest,
		ApprovedAt:        a.ApprovedAt,
		ApprovedAtOk:      approvedAtOK,
		PublicKey:         a.PublicKey,
		Signature:         a.Signature,
	}
}

func agreementToPredecessorInput(prev *Agreement) agreementcore.PredecessorInput {
	if prev == nil {
		return agreementcore.PredecessorInput{Present: false}
	}
	compAgDigest, err := computeAgreementDigest(*prev)
	if err != nil {
		compAgDigest = ""
	}
	return agreementcore.PredecessorInput{
		Present:                 true,
		Schema:                  prev.Schema,
		Revision:                int64(prev.Revision),
		PredecessorDigest:       prev.PredecessorDigest,
		Parties:                 nonNilSlice(prev.Terms.Parties),
		TermsDigest:             prev.TermsDigest,
		ProposalDigest:          prev.ProposalDigest,
		AgreementDigest:         prev.AgreementDigest,
		ComputedAgreementDigest: compAgDigest,
		ApprovalsLen:            int64(len(prev.Approvals)),
	}
}

// GenerateKeypair creates a new random Ed25519 keypair for partyID.
func GenerateKeypair(partyID string) (Keypair, error) {
	if err := validateIdentifier(partyID, "party_id"); err != nil {
		return Keypair{}, fmt.Errorf("invalid party_id: %w", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Keypair{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	return Keypair{
		Schema:     KeypairSchema,
		PartyID:    partyID,
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
		PrivateKey: base64.StdEncoding.EncodeToString(priv),
	}, nil
}

// KeypairFromSeed deterministically derives an Ed25519 keypair from a 32-byte
// seed. Intended for reproducible offline demos and unit tests.
func KeypairFromSeed(partyID string, seed [ed25519.SeedSize]byte) (Keypair, error) {
	if err := validateIdentifier(partyID, "party_id"); err != nil {
		return Keypair{}, fmt.Errorf("invalid party_id: %w", err)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return Keypair{
		Schema:     KeypairSchema,
		PartyID:    partyID,
		PublicKey:  base64.StdEncoding.EncodeToString(pub),
		PrivateKey: base64.StdEncoding.EncodeToString(priv),
	}, nil
}

// PublicDoc returns the public-only representation of a Keypair.
func (k Keypair) PublicDoc() PublicKeyDoc {
	return PublicKeyDoc{
		Schema:    PublicKeySchema,
		PartyID:   k.PartyID,
		PublicKey: k.PublicKey,
	}
}

func decodeEd25519PublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode public key base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length: got %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func decodeEd25519PrivateKey(k Keypair) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if k.Schema != KeypairSchema {
		return nil, nil, fmt.Errorf("invalid keypair schema %q, expected %q", k.Schema, KeypairSchema)
	}
	if err := validateIdentifier(k.PartyID, "party_id"); err != nil {
		return nil, nil, fmt.Errorf("invalid keypair party_id: %w", err)
	}
	rawPriv, err := base64.StdEncoding.DecodeString(k.PrivateKey)
	if err != nil {
		return nil, nil, fmt.Errorf("decode private key base64: %w", err)
	}
	if len(rawPriv) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("invalid ed25519 private key length: got %d, want %d", len(rawPriv), ed25519.PrivateKeySize)
	}
	priv := ed25519.PrivateKey(rawPriv)
	derivedPub := priv.Public().(ed25519.PublicKey)
	declaredPub, err := decodeEd25519PublicKey(k.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if !derivedPub.Equal(declaredPub) {
		return nil, nil, errors.New("keypair public_key does not match private_key")
	}
	return priv, derivedPub, nil
}

// ValidateProposal checks that a Proposal is structurally valid and that its
// TermsDigest and ProposalDigest match its contents.
func ValidateProposal(p Proposal) error {
	termsErrStr := ""
	if err := ValidateTerms(p.Terms); err != nil {
		termsErrStr = err.Error()
	}
	compTerms, err := computeTermsDigest(p.Terms)
	if err != nil {
		return fmt.Errorf("%w: compute terms digest: %v", ErrInvalidProposal, err)
	}
	compProp, err := computeProposalDigest(p.Revision, p.PredecessorDigest, p.Terms.Parties, compTerms)
	if err != nil {
		return fmt.Errorf("%w: compute proposal digest: %v", ErrInvalidProposal, err)
	}
	out, err := agreementcore.TryValidateProposalRules(agreementcore.ProposalValidationInput{
		Schema:                 p.Schema,
		Revision:               int64(p.Revision),
		PredecessorDigest:      p.PredecessorDigest,
		Parties:                nonNilSlice(p.Terms.Parties),
		TermsParties:           nonNilSlice(p.Terms.Parties),
		TermsOk:                termsErrStr == "",
		TermsErr:               termsErrStr,
		TermsDigest:            p.TermsDigest,
		ComputedTermsDigest:    compTerms,
		ProposalDigest:         p.ProposalDigest,
		ComputedProposalDigest: compProp,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	if !out.Ok {
		return wrapAgreementOutcome(out)
	}
	return nil
}

type approvalSignPayload struct {
	Domain            string `json:"domain"`
	PartyID           string `json:"party_id"`
	Revision          int    `json:"revision"`
	TermsDigest       string `json:"terms_digest"`
	PredecessorDigest string `json:"predecessor_digest"`
	ProposalDigest    string `json:"proposal_digest"`
	ApprovedAt        string `json:"approved_at,omitempty"`
	PublicKey         string `json:"public_key"`
}

func approvalSigningBytes(a Approval) ([]byte, error) {
	return CanonicalJSON(approvalSignPayload{
		Domain:            approvalSignDomain,
		PartyID:           a.PartyID,
		Revision:          a.Revision,
		TermsDigest:       a.TermsDigest,
		PredecessorDigest: a.PredecessorDigest,
		ProposalDigest:    a.ProposalDigest,
		ApprovedAt:        a.ApprovedAt,
		PublicKey:         a.PublicKey,
	})
}

// ApproveProposal signs a validated Proposal with key.
func ApproveProposal(proposal Proposal, key Keypair, approvedAt string) (Approval, error) {
	if err := ValidateProposal(proposal); err != nil {
		return Approval{}, err
	}
	priv, _, err := decodeEd25519PrivateKey(key)
	if err != nil {
		return Approval{}, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	if key.PartyID != proposal.Terms.Parties[0] && key.PartyID != proposal.Terms.Parties[1] {
		return Approval{}, fmt.Errorf("%w: key party_id %q is not a party to proposal %v",
			ErrInvalidApproval, key.PartyID, proposal.Terms.Parties)
	}
	normalizedAt := ""
	if approvedAt != "" {
		ts, err := parseStrictRFC3339(approvedAt, "approved_at")
		if err != nil {
			return Approval{}, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
		}
		normalizedAt = ts.CanonicalUtc
	}

	app := Approval{
		Schema:            ApprovalSchema,
		PartyID:           key.PartyID,
		Revision:          proposal.Revision,
		TermsDigest:       proposal.TermsDigest,
		PredecessorDigest: proposal.PredecessorDigest,
		ProposalDigest:    proposal.ProposalDigest,
		ApprovedAt:        normalizedAt,
		PublicKey:         key.PublicKey,
	}
	payload, err := approvalSigningBytes(app)
	if err != nil {
		return Approval{}, err
	}
	sig := ed25519.Sign(priv, payload)
	app.Signature = base64.StdEncoding.EncodeToString(sig)
	return app, nil
}

type agreementDigestPayload struct {
	Schema            string     `json:"schema"`
	Revision          int        `json:"revision"`
	PredecessorDigest string     `json:"predecessor_digest"`
	Terms             Terms      `json:"terms"`
	TermsDigest       string     `json:"terms_digest"`
	ProposalDigest    string     `json:"proposal_digest"`
	Approvals         []Approval `json:"approvals"`
}

func computeAgreementDigest(a Agreement) (string, error) {
	return CanonicalDigest(agreementDigestPayload{
		Schema:            a.Schema,
		Revision:          a.Revision,
		PredecessorDigest: a.PredecessorDigest,
		Terms:             a.Terms,
		TermsDigest:       a.TermsDigest,
		ProposalDigest:    a.ProposalDigest,
		Approvals:         a.Approvals,
	})
}

// BindApprovals binds both parties' signed approvals to a validated Proposal
// (and optional predecessor Agreement for amendments).
func BindApprovals(proposal Proposal, approvals []Approval, trustedKeys map[string]string, predecessor *Agreement) (Agreement, error) {
	if err := ValidateProposal(proposal); err != nil {
		return Agreement{}, err
	}
	if predecessor != nil {
		linkOut, err := agreementcore.TryCheckPredecessorLink(
			int64(proposal.Revision),
			proposal.PredecessorDigest,
			nonNilSlice(proposal.Terms.Parties),
			agreementToPredecessorInput(predecessor),
		)
		if err != nil {
			return Agreement{}, fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
		}
		if !linkOut.Ok {
			return Agreement{}, wrapAgreementOutcome(linkOut)
		}
	} else if proposal.Revision != 1 || proposal.PredecessorDigest != "" {
		return Agreement{}, fmt.Errorf("%w: revision %d proposal requires a verified predecessor agreement",
			ErrInvalidAgreement, proposal.Revision)
	}

	appInputs := make([]agreementcore.ApprovalSummaryInput, len(approvals))
	for i, a := range approvals {
		appInputs[i] = approvalToSummaryInput(a)
	}
	pairOut, err := agreementcore.TryValidateApprovalsPairCovering(appInputs, nonNilSlice(proposal.Terms.Parties))
	if err != nil {
		return Agreement{}, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	if !pairOut.Ok {
		return Agreement{}, wrapAgreementOutcome(pairOut)
	}

	sortedApps := make([]Approval, len(approvals))
	copy(sortedApps, approvals)
	sort.Slice(sortedApps, func(i, j int) bool {
		return sortedApps[i].PartyID < sortedApps[j].PartyID
	})

	ag := Agreement{
		Schema:            AgreementSchema,
		Revision:          proposal.Revision,
		PredecessorDigest: proposal.PredecessorDigest,
		Terms:             proposal.Terms,
		TermsDigest:       proposal.TermsDigest,
		ProposalDigest:    proposal.ProposalDigest,
		Approvals:         sortedApps,
	}
	agDigest, err := computeAgreementDigest(ag)
	if err != nil {
		return Agreement{}, err
	}
	ag.AgreementDigest = agDigest

	for _, app := range sortedApps {
		if err := verifyApprovalForAgreement(app, ag, trustedKeys); err != nil {
			return Agreement{}, err
		}
	}
	return ag, nil
}

// VerifyAgreement cryptographically verifies all digests, term invariants, pinned
// Ed25519 signatures, and optional predecessor linking on an Agreement.
func VerifyAgreement(agreement Agreement, trustedKeys map[string]string, opts VerifyOptions) error {
	if err := validateAgreementIntegrity(agreement); err != nil {
		return err
	}
	if opts.ExpectedPredecessor != nil {
		linkOut, err := agreementcore.TryCheckPredecessorLink(
			int64(agreement.Revision),
			agreement.PredecessorDigest,
			nonNilSlice(agreement.Terms.Parties),
			agreementToPredecessorInput(opts.ExpectedPredecessor),
		)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
		}
		if !linkOut.Ok {
			return wrapAgreementOutcome(linkOut)
		}
	}
	for _, app := range agreement.Approvals {
		if err := verifyApprovalForAgreement(app, agreement, trustedKeys); err != nil {
			return err
		}
	}
	return nil
}

// VerifyAmendmentAgainstCurrent validates candidate and verifies that it supersedes
// currentActive strictly (candidate.Revision > currentActive.Revision && matching predecessor digest).
func VerifyAmendmentAgainstCurrent(candidate, currentActive Agreement, trustedKeys map[string]string) error {
	if err := VerifyAgreement(candidate, trustedKeys, VerifyOptions{}); err != nil {
		return err
	}
	if err := validatePredecessorStructure(currentActive); err != nil {
		return err
	}
	out, err := agreementcore.TryVerifyAmendmentAgainstCurrentRules(
		int64(candidate.Revision),
		candidate.PredecessorDigest,
		nonNilSlice(candidate.Terms.Parties),
		int64(currentActive.Revision),
		currentActive.AgreementDigest,
		nonNilSlice(currentActive.Terms.Parties),
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if !out.Ok {
		return wrapAgreementOutcome(out)
	}
	return nil
}

// VerifyChain validates an ordered revision chain from revision 1 onward.
func VerifyChain(chain []Agreement, trustedKeys map[string]string) error {
	entries := make([]agreementcore.ChainEntryInput, len(chain))
	for i, ag := range chain {
		if err := VerifyAgreement(ag, trustedKeys, VerifyOptions{}); err != nil {
			return fmt.Errorf("chain[%d]: %w", i, err)
		}
		entries[i] = agreementcore.ChainEntryInput{
			Schema:            ag.Schema,
			Revision:          int64(ag.Revision),
			PredecessorDigest: ag.PredecessorDigest,
			Parties:           nonNilSlice(ag.Terms.Parties),
			TermsDigest:       ag.TermsDigest,
			ProposalDigest:    ag.ProposalDigest,
			AgreementDigest:   ag.AgreementDigest,
		}
	}
	out, err := agreementcore.TryVerifyChainStructure(entries)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if !out.Ok {
		return wrapAgreementOutcome(out)
	}
	return nil
}

func validatePredecessorStructure(prev Agreement) error {
	out, err := agreementcore.TryValidatePredecessorStructure(agreementToPredecessorInput(&prev))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if !out.Ok {
		return wrapAgreementOutcome(out)
	}
	return nil
}

func validateAgreementIntegrity(a Agreement) error {
	termsErrStr := ""
	if err := ValidateTerms(a.Terms); err != nil {
		termsErrStr = err.Error()
	}
	compTerms, err := computeTermsDigest(a.Terms)
	if err != nil {
		return fmt.Errorf("%w: compute terms digest: %v", ErrInvalidAgreement, err)
	}
	compProp, err := computeProposalDigest(a.Revision, a.PredecessorDigest, a.Terms.Parties, compTerms)
	if err != nil {
		return fmt.Errorf("%w: compute proposal digest: %v", ErrInvalidAgreement, err)
	}
	compAg, err := computeAgreementDigest(a)
	if err != nil {
		return fmt.Errorf("%w: compute agreement digest: %v", ErrInvalidAgreement, err)
	}
	apps := make([]agreementcore.ApprovalSummaryInput, len(a.Approvals))
	for i, app := range a.Approvals {
		apps[i] = approvalToSummaryInput(app)
	}
	out, err := agreementcore.TryValidateAgreementStructural(agreementcore.AgreementValidationInput{
		Schema:                  a.Schema,
		Revision:                int64(a.Revision),
		PredecessorDigest:       a.PredecessorDigest,
		Parties:                 nonNilSlice(a.Terms.Parties),
		TermsParties:            nonNilSlice(a.Terms.Parties),
		TermsOk:                 termsErrStr == "",
		TermsErr:                termsErrStr,
		TermsDigest:             a.TermsDigest,
		ComputedTermsDigest:     compTerms,
		ProposalDigest:          a.ProposalDigest,
		ComputedProposalDigest:  compProp,
		AgreementDigest:         a.AgreementDigest,
		ComputedAgreementDigest: compAg,
		Approvals:               apps,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if !out.Ok {
		return wrapAgreementOutcome(out)
	}
	return nil
}

func verifyApprovalForAgreement(app Approval, agreement Agreement, trustedKeys map[string]string) error {
	trustedPubB64, hasTrusted := trustedKeys[app.PartyID]
	out, err := agreementcore.TryValidateApprovalBinding(
		approvalToSummaryInput(app),
		int64(agreement.Revision),
		agreement.PredecessorDigest,
		nonNilSlice(agreement.Terms.Parties),
		agreement.TermsDigest,
		agreement.ProposalDigest,
		hasTrusted,
		trustedPubB64,
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	if !out.Ok {
		return wrapAgreementOutcome(out)
	}

	pubKey, err := decodeEd25519PublicKey(trustedPubB64)
	if err != nil {
		return fmt.Errorf("%w: party %q: %v", ErrUntrustedKey, app.PartyID, err)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(app.Signature)
	if err != nil {
		return fmt.Errorf("%w: decode signature for party %q: %v", ErrInvalidApproval, app.PartyID, err)
	}
	if len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid ed25519 signature length for party %q", ErrInvalidApproval, app.PartyID)
	}
	payload, err := approvalSigningBytes(app)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pubKey, payload, sigBytes) {
		return fmt.Errorf("%w: invalid Ed25519 signature for party %q", ErrSignatureMismatch, app.PartyID)
	}
	return nil
}

// ParseProposal strictly parses and validates a proposal JSON document.
func ParseProposal(data []byte) (Proposal, error) {
	var p Proposal
	if err := decodeStrictJSONRequired(data, "proposal", &p); err != nil {
		return Proposal{}, fmt.Errorf("%w: %v", ErrInvalidProposal, err)
	}
	if err := ValidateProposal(p); err != nil {
		return Proposal{}, err
	}
	return p, nil
}

// LoadProposalFile loads and validates a proposal JSON file.
func LoadProposalFile(path string) (Proposal, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Proposal{}, fmt.Errorf("read proposal %q: %w", path, err)
	}
	return ParseProposal(data)
}

// ParseApproval strictly parses and verifies basic structural fields on an approval JSON document.
func ParseApproval(data []byte) (Approval, error) {
	var a Approval
	if err := decodeStrictJSONRequired(data, "approval", &a); err != nil {
		return Approval{}, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	if a.Schema != ApprovalSchema {
		return Approval{}, fmt.Errorf("%w: unsupported schema %q", ErrInvalidApproval, a.Schema)
	}
	if err := validateIdentifier(a.PartyID, "party_id"); err != nil {
		return Approval{}, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
	}
	if a.ApprovedAt != "" {
		if _, err := parseStrictRFC3339(a.ApprovedAt, "approved_at"); err != nil {
			return Approval{}, fmt.Errorf("%w: %v", ErrInvalidApproval, err)
		}
	}
	return a, nil
}

// LoadApprovalFile loads and validates an approval JSON file.
func LoadApprovalFile(path string) (Approval, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Approval{}, fmt.Errorf("read approval %q: %w", path, err)
	}
	return ParseApproval(data)
}

// ParseAgreement strictly parses and structurally validates an agreement JSON document.
func ParseAgreement(data []byte) (Agreement, error) {
	var ag Agreement
	if err := decodeStrictJSONRequired(data, "agreement", &ag); err != nil {
		return Agreement{}, fmt.Errorf("%w: %v", ErrInvalidAgreement, err)
	}
	if err := validateAgreementIntegrity(ag); err != nil {
		return Agreement{}, err
	}
	return ag, nil
}

// LoadAgreementFile loads and validates an agreement JSON file.
func LoadAgreementFile(path string) (Agreement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Agreement{}, fmt.Errorf("read agreement %q: %w", path, err)
	}
	return ParseAgreement(data)
}

// LoadKeypairFile reads and validates a party's Ed25519 keypair JSON file.
func LoadKeypairFile(path string) (Keypair, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Keypair{}, fmt.Errorf("read keypair %q: %w", path, err)
	}
	var kp Keypair
	if err := decodeStrictJSONRequired(data, "keypair", &kp); err != nil {
		return Keypair{}, err
	}
	if _, _, err := decodeEd25519PrivateKey(kp); err != nil {
		return Keypair{}, err
	}
	return kp, nil
}

// LoadPublicKeyFile reads and validates a shareable public key JSON file.
func LoadPublicKeyFile(path string) (PublicKeyDoc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return PublicKeyDoc{}, fmt.Errorf("read public key %q: %w", path, err)
	}
	var doc PublicKeyDoc
	if err := decodeStrictJSONRequired(data, "public_key", &doc); err != nil {
		return PublicKeyDoc{}, err
	}
	if doc.Schema != PublicKeySchema {
		return PublicKeyDoc{}, fmt.Errorf("invalid public key schema %q, expected %q", doc.Schema, PublicKeySchema)
	}
	if err := validateIdentifier(doc.PartyID, "party_id"); err != nil {
		return PublicKeyDoc{}, fmt.Errorf("invalid public key party_id: %w", err)
	}
	if _, err := decodeEd25519PublicKey(doc.PublicKey); err != nil {
		return PublicKeyDoc{}, err
	}
	return doc, nil
}

// LoadKeyringFile reads a keyring JSON file mapping party IDs to public keys.
func LoadKeyringFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keyring %q: %w", path, err)
	}
	var kr Keyring
	if err := decodeStrictJSONRequired(data, "keyring", &kr); err != nil {
		return nil, err
	}
	if kr.Schema != KeyringSchema {
		return nil, fmt.Errorf("invalid keyring schema %q, expected %q", kr.Schema, KeyringSchema)
	}
	if len(kr.Keys) == 0 {
		return nil, errors.New("keyring must declare at least one pinned party key")
	}
	out := make(map[string]string, len(kr.Keys))
	for partyID, b64 := range kr.Keys {
		if err := validateIdentifier(partyID, "party_id"); err != nil {
			return nil, fmt.Errorf("invalid keyring party_id %q: %w", partyID, err)
		}
		if _, err := decodeEd25519PublicKey(b64); err != nil {
			return nil, fmt.Errorf("invalid keyring public key for %q: %w", partyID, err)
		}
		out[partyID] = b64
	}
	return out, nil
}
