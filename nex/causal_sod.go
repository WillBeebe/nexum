package nex

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"sync"
)

// RemediationAuthDomain is the domain separation prefix (including trailing NUL)
// bound into every Ed25519 signature over a RemediationAuthorization.
const RemediationAuthDomain = "nexum/causal-sod/remediation-auth/v3\x00"

// StageActionRole identifies the role an actor requests during stage admission.
type StageActionRole = string

const (
	StageRoleWorker            StageActionRole = "worker"
	StageRoleReviewer          StageActionRole = "reviewer"
	StageRoleBlockingDissenter StageActionRole = "blocking_dissenter"
	StageRoleDecider           StageActionRole = "decider"
	StageRoleDelegator         StageActionRole = "delegator"
)

const (
	maxCausalSoDActorIDLen = 256
	maxCausalSoDFieldLen   = 512
	maxActorLatentTaintIDs = 64
)

var (
	// ErrCausalSoDViolation reports a violation of the Blueprint §7.5
	// Hardened Causal Stage-Scoped Separation of Duties invariant:
	// CausalWriters(e) ∩ (Reviewers(e) ∪ Deciders(e)) = ∅.
	ErrCausalSoDViolation = errors.New("nex: causal separation of duties violation")

	// ErrForkTaintViolation reports a KV-prefix / ForkRootConvID / ForkSourceConvID
	// taint leakage violation where a writer-tainted or forked identity acts in an
	// independent oversight role.
	ErrForkTaintViolation = errors.New("nex: fork-root KV-prefix taint violation")

	// ErrLatentTaintViolation reports a latent-state (KV-cache / quantized hidden-state)
	// taint leakage violation where an actor sharing a LatentTaintID equivalence class
	// with CausalWriters acts in an independent oversight role or as a fresh remediation
	// reviewer. Violations also wrap ErrCausalSoDViolation and ErrForkTaintViolation so
	// existing fail-closed oversight guards reject latent-tainted actors.
	ErrLatentTaintViolation = errors.New("nex: latent-state taint violation")

	// ErrDissentSeizeViolation reports an Anti-Dissent-to-Seize-Remediation
	// violation where a dissenting witness unilaterally seizes remediation,
	// presents an invalid/forged/mismatched RemediationAuthorization, retains
	// reviewer/decider authority on the remediated stage, or uses stale/forked/
	// same-family witnesses on the remediated stage.
	ErrDissentSeizeViolation = errors.New("nex: unauthorized dissent-to-seize remediation violation")
)

// CausalSoDError provides structured context while preserving errors.Is
// matching against ErrCausalSoDViolation, ErrForkTaintViolation, and
// ErrDissentSeizeViolation.
type CausalSoDError struct {
	Kinds   []error
	StageID string
	ActorID string
	Role    string
	Detail  string
}

func (e *CausalSoDError) Error() string {
	var b strings.Builder
	for i, k := range e.Kinds {
		if i > 0 {
			b.WriteString(": ")
		}
		b.WriteString(k.Error())
	}
	if e.StageID != "" {
		fmt.Fprintf(&b, " [stage=%s", e.StageID)
		if e.ActorID != "" {
			fmt.Fprintf(&b, " actor=%s", e.ActorID)
		}
		if e.Role != "" {
			fmt.Fprintf(&b, " role=%s", e.Role)
		}
		b.WriteByte(']')
	}
	if e.Detail != "" {
		b.WriteString(": ")
		b.WriteString(e.Detail)
	}
	return b.String()
}

func (e *CausalSoDError) Unwrap() []error {
	return e.Kinds
}

func newCausalErr(stageID, actorID, role, detail string, kinds ...error) error {
	if len(kinds) == 0 {
		kinds = []error{ErrCausalSoDViolation}
	}
	return &CausalSoDError{
		Kinds:   kinds,
		StageID: stageID,
		ActorID: actorID,
		Role:    role,
		Detail:  detail,
	}
}

// ActorIdentity binds an execution/oversight participant to its cryptographic
// identity, model family, and immutable conversation fork lineage.
// Setting IsCoordinator (or using ID "@coordinator"/"coordinator") designates
// a coordinator authority whose pinned PubKey may sign Kind="coordinator"
// RemediationAuthorization entries when policy.TrustedAuthorizers is empty.
type ActorIdentity struct {
	ID               string            `json:"id"`
	PubKey           ed25519.PublicKey `json:"pub_key,omitempty"`
	ModelFamily      string            `json:"model_family,omitempty"`
	ConvID           string            `json:"conv_id,omitempty"`
	ForkSourceConvID string            `json:"fork_source_conv_id,omitempty"`
	ForkRootConvID   string            `json:"fork_root_conv_id,omitempty"`
	LatentTaintIDs   []string          `json:"latent_taint_ids,omitempty"`
	IsCoordinator    bool              `json:"is_coordinator,omitempty"`
}

// SubLeaseEdge records a delegation hop from DelegatorActorID to ChildActorID
// (either scoped to StageID or global when StageID is empty).
type SubLeaseEdge struct {
	ChildActorID     string `json:"child_actor_id"`
	DelegatorActorID string `json:"delegator_actor_id"`
	StageID          string `json:"stage_id,omitempty"`
}

// AccordRemediationProof carries an offline-verifiable AccordBundle and TaskSpec
// verified via AuthorizeTaskFromAccord for Accord-backed remediation grants.
type AccordRemediationProof struct {
	Bundle           AccordBundle `json:"bundle"`
	ExpectedAccordID string       `json:"expected_accord_id"`
	ExpectedHead     string       `json:"expected_head"`
	Task             TaskSpec     `json:"task"`
}

// RemediationAuthorization authorizes a cross-generation witness-to-remediator
// transition from FromStageID to TargetStageID for AuthorizedWorkerID.
type RemediationAuthorization struct {
	TargetStageID      string                  `json:"target_stage_id"`
	FromStageID        string                  `json:"from_stage_id"`
	AuthorizedWorkerID string                  `json:"authorized_worker_id"`
	Kind               string                  `json:"kind"` // "coordinator" | "accord"
	AuthorizerID       string                  `json:"authorizer_id"`
	AuthorizerPub      ed25519.PublicKey       `json:"authorizer_pub"`
	AccordCommitHash   string                  `json:"accord_commit_hash,omitempty"`
	Signature          []byte                  `json:"signature"`
	AccordProof        *AccordRemediationProof `json:"accord_proof,omitempty"`
}

// StageArtifactEvent records one attested stage execution node in a
// ProtocolSpec v3 stage DAG.
type StageArtifactEvent struct {
	StageID            string                    `json:"stage_id"`
	Generation         int                       `json:"generation"`
	WorkerID           string                    `json:"worker_id"`
	DelegatorChain     []string                  `json:"delegator_chain,omitempty"`
	ParentStageIDs     []string                  `json:"parent_stage_ids,omitempty"`
	Reviewers          []string                  `json:"reviewers,omitempty"`
	Deciders           []string                  `json:"deciders,omitempty"`
	BlockingDissenters []string                  `json:"blocking_dissenters,omitempty"`
	RemediationAuth    *RemediationAuthorization `json:"remediation_auth,omitempty"`
	TaintPropagating   bool                      `json:"taint_propagating,omitempty"`
	ArtifactLineageID  string                    `json:"artifact_lineage_id,omitempty"`
}

// CausalSoDPolicy configures optional cross-family checks, trusted authority
// public keys, and Accord proof enforcement.
//
// Note: key pinning and AccordProof verification (for Kind="accord") are
// ALWAYS enforced fail-closed even under the zero-value CausalSoDPolicy{}.
// RequireAccordProofForAccordKind is retained for schema compatibility.
type CausalSoDPolicy struct {
	RequireCrossFamilyRemediation   bool                         `json:"require_cross_family_remediation,omitempty"`
	RequireCrossFamilyAllStages     bool                         `json:"require_cross_family_all_stages,omitempty"`
	TrustedAuthorizers              map[string]ed25519.PublicKey `json:"trusted_authorizers,omitempty"`
	TrustedAccordVoters             map[string]ed25519.PublicKey `json:"trusted_accord_voters,omitempty"`
	RequireAccordProofForAccordKind bool                         `json:"require_accord_proof_for_accord_kind,omitempty"`
}

// CausalSoDProofBundle is a self-contained offline proof bundle verified in
// O(|E|*|P|) time by VerifyCausalSoDProof.
type CausalSoDProofBundle struct {
	Actors []ActorIdentity      `json:"actors"`
	Stages []StageArtifactEvent `json:"stages"`
	Edges  []SubLeaseEdge       `json:"edges,omitempty"`
	Policy CausalSoDPolicy      `json:"policy,omitempty"`
}

func validCausalID(s string) bool {
	return len(s) > 0 && len(s) <= maxCausalSoDActorIDLen && validUTF8NoControl(s) && strings.TrimSpace(s) == s
}

func validCausalOptField(s string) bool {
	return len(s) <= maxCausalSoDFieldLen && validUTF8NoControl(s)
}

func validateActorIdentity(a ActorIdentity) error {
	if !validCausalID(a.ID) {
		return newCausalErr("", a.ID, "", "invalid actor ID", ErrCausalSoDViolation)
	}
	if len(a.PubKey) != 0 && len(a.PubKey) != ed25519.PublicKeySize {
		return newCausalErr("", a.ID, "", "invalid Ed25519 public key length", ErrCausalSoDViolation)
	}
	if !validCausalOptField(a.ModelFamily) || !validCausalOptField(a.ConvID) ||
		!validCausalOptField(a.ForkSourceConvID) || !validCausalOptField(a.ForkRootConvID) {
		return newCausalErr("", a.ID, "", "invalid actor metadata field", ErrCausalSoDViolation)
	}
	if len(a.LatentTaintIDs) > maxActorLatentTaintIDs {
		return newCausalErr("", a.ID, "", fmt.Sprintf("too many latent taint IDs (%d > %d)", len(a.LatentTaintIDs), maxActorLatentTaintIDs), ErrCausalSoDViolation, ErrLatentTaintViolation)
	}
	for _, tid := range a.LatentTaintIDs {
		if !validCausalID(tid) {
			return newCausalErr("", a.ID, "", "invalid latent taint ID", ErrCausalSoDViolation, ErrLatentTaintViolation)
		}
	}
	return nil
}

func cloneActorIdentity(a ActorIdentity) ActorIdentity {
	out := a
	if len(a.PubKey) > 0 {
		out.PubKey = append(ed25519.PublicKey(nil), a.PubKey...)
	}
	if len(a.LatentTaintIDs) > 0 {
		out.LatentTaintIDs = slices.Clone(a.LatentTaintIDs)
	}
	return out
}

func cloneRemediationAuth(in *RemediationAuthorization) *RemediationAuthorization {
	if in == nil {
		return nil
	}
	out := *in
	if len(in.AuthorizerPub) > 0 {
		out.AuthorizerPub = append(ed25519.PublicKey(nil), in.AuthorizerPub...)
	}
	if len(in.Signature) > 0 {
		out.Signature = append([]byte(nil), in.Signature...)
	}
	if in.AccordProof != nil {
		cp := *in.AccordProof
		cp.Bundle = cloneAccordBundle(in.AccordProof.Bundle)
		cp.Task = cloneTaskSpec(in.AccordProof.Task)
		out.AccordProof = &cp
	}
	return &out
}

func cloneAccordBundle(b AccordBundle) AccordBundle {
	return AccordBundle{
		Spec:   cloneAccordSpec(b.Spec),
		Events: cloneAccordEvents(b.Events),
	}
}

func cloneStageArtifactEvent(in StageArtifactEvent) StageArtifactEvent {
	out := in
	out.DelegatorChain = slices.Clone(in.DelegatorChain)
	out.ParentStageIDs = slices.Clone(in.ParentStageIDs)
	out.Reviewers = slices.Clone(in.Reviewers)
	out.Deciders = slices.Clone(in.Deciders)
	out.BlockingDissenters = slices.Clone(in.BlockingDissenters)
	out.RemediationAuth = cloneRemediationAuth(in.RemediationAuth)
	return out
}

func cloneCausalSoDPolicy(in CausalSoDPolicy) CausalSoDPolicy {
	out := in
	if len(in.TrustedAuthorizers) > 0 {
		out.TrustedAuthorizers = make(map[string]ed25519.PublicKey, len(in.TrustedAuthorizers))
		for k, v := range in.TrustedAuthorizers {
			out.TrustedAuthorizers[k] = append(ed25519.PublicKey(nil), v...)
		}
	}
	if len(in.TrustedAccordVoters) > 0 {
		out.TrustedAccordVoters = make(map[string]ed25519.PublicKey, len(in.TrustedAccordVoters))
		for k, v := range in.TrustedAccordVoters {
			out.TrustedAccordVoters[k] = append(ed25519.PublicKey(nil), v...)
		}
	}
	return out
}

type remediationAuthCanonicalPayload struct {
	TargetStageID      string `json:"target_stage_id"`
	FromStageID        string `json:"from_stage_id"`
	AuthorizedWorkerID string `json:"authorized_worker_id"`
	Kind               string `json:"kind"`
	AuthorizerID       string `json:"authorizer_id"`
	AuthorizerPubHex   string `json:"authorizer_pub_hex"`
	AccordCommitHash   string `json:"accord_commit_hash"`
}

// RemediationAuthSigningBytes returns the deterministic domain-separated
// byte string signed by Ed25519 for a RemediationAuthorization.
func RemediationAuthSigningBytes(auth RemediationAuthorization) ([]byte, error) {
	if !validCausalID(auth.TargetStageID) || !validCausalID(auth.FromStageID) ||
		!validCausalID(auth.AuthorizedWorkerID) || !validCausalID(auth.AuthorizerID) ||
		!validCausalOptField(auth.AccordCommitHash) {
		return nil, newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "invalid remediation authorization identifiers", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if auth.TargetStageID == auth.FromStageID {
		return nil, newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation authorization cannot self-target the same stage", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if auth.Kind != "coordinator" && auth.Kind != "accord" {
		return nil, newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("unsupported remediation authorization kind %q", auth.Kind), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if auth.Kind == "accord" && auth.AccordCommitHash == "" {
		return nil, newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "accord remediation authorization requires non-empty accord_commit_hash", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if len(auth.AuthorizerPub) != ed25519.PublicKeySize {
		return nil, newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "invalid authorizer Ed25519 public key", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	payload := remediationAuthCanonicalPayload{
		TargetStageID:      auth.TargetStageID,
		FromStageID:        auth.FromStageID,
		AuthorizedWorkerID: auth.AuthorizedWorkerID,
		Kind:               auth.Kind,
		AuthorizerID:       auth.AuthorizerID,
		AuthorizerPubHex:   hex.EncodeToString(auth.AuthorizerPub),
		AccordCommitHash:   auth.AccordCommitHash,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("marshal remediation payload: %v", err), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	msg := make([]byte, len(RemediationAuthDomain)+len(raw))
	copy(msg, RemediationAuthDomain)
	copy(msg[len(RemediationAuthDomain):], raw)
	return msg, nil
}

// SignRemediationAuthorization populates AuthorizerPub (if empty) and
// Signature on auth using priv under RemediationAuthDomain.
func SignRemediationAuthorization(priv ed25519.PrivateKey, auth *RemediationAuthorization) error {
	if auth == nil {
		return newCausalErr("", "", "", "nil remediation authorization", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "invalid Ed25519 private key", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	pub := priv.Public().(ed25519.PublicKey)
	if len(auth.AuthorizerPub) == 0 {
		auth.AuthorizerPub = append(ed25519.PublicKey(nil), pub...)
	} else if !bytes.Equal(auth.AuthorizerPub, pub) {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "authorizer_pub does not match signing private key", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	msg, err := RemediationAuthSigningBytes(*auth)
	if err != nil {
		return err
	}
	auth.Signature = ed25519.Sign(priv, msg)
	return nil
}

// NewAccordRemediationAuthorization verifies proof offline via
// AuthorizeTaskFromAccord and constructs a signed Kind="accord"
// RemediationAuthorization bound to the decided Accord commit.
func NewAccordRemediationAuthorization(targetStageID, fromStageID, authorizedWorkerID, authorizerID string, priv ed25519.PrivateKey, proof AccordRemediationProof) (*RemediationAuthorization, error) {
	if !protocolHash(proof.ExpectedAccordID) || !protocolHash(proof.ExpectedHead) {
		return nil, newCausalErr(targetStageID, authorizedWorkerID, "", "invalid accord identifiers", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if _, err := AuthorizeTaskFromAccord(proof.Bundle, proof.ExpectedAccordID, proof.ExpectedHead, proof.Task); err != nil {
		return nil, newCausalErr(targetStageID, authorizedWorkerID, "", fmt.Sprintf("AuthorizeTaskFromAccord failed: %v", err), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	cp := AccordRemediationProof{
		Bundle:           cloneAccordBundle(proof.Bundle),
		ExpectedAccordID: proof.ExpectedAccordID,
		ExpectedHead:     proof.ExpectedHead,
		Task:             cloneTaskSpec(proof.Task),
	}
	auth := &RemediationAuthorization{
		TargetStageID:      targetStageID,
		FromStageID:        fromStageID,
		AuthorizedWorkerID: authorizedWorkerID,
		Kind:               "accord",
		AuthorizerID:       authorizerID,
		AccordCommitHash:   proof.ExpectedHead,
		AccordProof:        &cp,
	}
	if err := SignRemediationAuthorization(priv, auth); err != nil {
		return nil, err
	}
	return auth, nil
}

func isDesignatedCoordinatorID(id string) bool {
	return id == "@coordinator" || id == "coordinator"
}

func isDesignatedCoordinatorActor(a ActorIdentity) bool {
	return a.IsCoordinator || isDesignatedCoordinatorID(a.ID)
}

// VerifyRemediationAuthorization validates structure, fail-closed authority
// key pinning, domain-separated Ed25519 signature, and mandatory AccordProof
// verification for Kind="accord" (via AuthorizeTaskFromAccord).
//
// Fail-closed key pinning:
//   - When policy.TrustedAuthorizers is non-empty, auth.AuthorizerID MUST be
//     present in policy.TrustedAuthorizers with an exact 32-byte key match.
//   - When policy.TrustedAuthorizers is empty, auth.AuthorizerID MUST be pinned
//     in actorPubs with an exact 32-byte key match, and for Kind="coordinator"
//     MUST be a designated coordinator ID ("@coordinator"/"coordinator") unless
//     verified via compileCausalSoD with ActorIdentity.IsCoordinator=true.
//   - Self-supplied unpinned auth.AuthorizerPub is NEVER trusted.
type remediationTaintContext struct {
	taintedActorIDs   map[string]bool
	taintedPubs       map[string]bool
	taintedMissingKey bool
	registeredByPub   map[string]string
}

func VerifyRemediationAuthorization(auth RemediationAuthorization, policy CausalSoDPolicy, actorPubs map[string]ed25519.PublicKey) error {
	coordPubs := make(map[string]ed25519.PublicKey)
	regByPub := make(map[string]string, len(actorPubs))
	for id, pub := range actorPubs {
		if len(pub) == ed25519.PublicKeySize {
			regByPub[string(pub)] = id
			if isDesignatedCoordinatorID(id) {
				coordPubs[id] = pub
			}
		}
	}
	taint := remediationTaintContext{
		taintedActorIDs: map[string]bool{auth.AuthorizedWorkerID: true},
		taintedPubs:     make(map[string]bool),
		registeredByPub: regByPub,
	}
	if pub, ok := actorPubs[auth.AuthorizedWorkerID]; ok && len(pub) == ed25519.PublicKeySize {
		taint.taintedPubs[string(pub)] = true
	} else {
		taint.taintedMissingKey = true
	}
	return verifyRemediationAuthorizationInternal(auth, policy, coordPubs, actorPubs, taint)
}

func verifyRemediationAuthorizationInternal(
	auth RemediationAuthorization,
	policy CausalSoDPolicy,
	coordPubs map[string]ed25519.PublicKey,
	actorPubs map[string]ed25519.PublicKey,
	taint remediationTaintContext,
) error {
	if auth.AuthorizerID == auth.AuthorizedWorkerID {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "authorizer cannot self-authorize remediation", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	msg, err := RemediationAuthSigningBytes(auth)
	if err != nil {
		return err
	}
	if len(auth.Signature) != ed25519.SignatureSize {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "invalid remediation signature length", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if taint.taintedActorIDs[auth.AuthorizerID] || taint.taintedPubs[string(auth.AuthorizerPub)] {
		return newCausalErr(auth.TargetStageID, auth.AuthorizerID, "", "remediation authorizer identity or public key belongs to a tainted writer, reviewer, or dissenter", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	// Mandatory fail-closed key pinning (never accept an unpinned attacker-supplied pubkey).
	if len(policy.TrustedAuthorizers) > 0 {
		pinned, ok := policy.TrustedAuthorizers[auth.AuthorizerID]
		if !ok || len(pinned) != ed25519.PublicKeySize || !bytes.Equal(pinned, auth.AuthorizerPub) {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("untrusted authorizer %q", auth.AuthorizerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if regPub, ok := actorPubs[auth.AuthorizerID]; ok && len(regPub) > 0 && !bytes.Equal(regPub, auth.AuthorizerPub) {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("authorizer %q public key mismatch against actor registry", auth.AuthorizerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
	} else {
		switch auth.Kind {
		case "coordinator":
			pinned, ok := coordPubs[auth.AuthorizerID]
			if !ok || len(pinned) != ed25519.PublicKeySize || !bytes.Equal(pinned, auth.AuthorizerPub) {
				return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("unpinned or non-coordinator authorizer %q (register coordinator PubKey or set TrustedAuthorizers)", auth.AuthorizerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
		case "accord":
			// For Kind="accord" under empty TrustedAuthorizers, pin against a registered
			// coordinator OR a registered actor matching the verified Accord Task.Authority.
			coordPinned, okCoord := coordPubs[auth.AuthorizerID]
			regPinned, okReg := actorPubs[auth.AuthorizerID]
			if okCoord {
				if len(coordPinned) != ed25519.PublicKeySize || !bytes.Equal(coordPinned, auth.AuthorizerPub) {
					return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("accord authorizer %q public key mismatch", auth.AuthorizerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
				}
			} else if okReg && len(regPinned) == ed25519.PublicKeySize && bytes.Equal(regPinned, auth.AuthorizerPub) {
				if auth.AccordProof == nil || !bytes.Equal(auth.AccordProof.Task.Authority.Signing, auth.AuthorizerPub) {
					return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("accord authorizer %q does not match Accord Task.Authority", auth.AuthorizerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
				}
			} else {
				return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("unpinned accord authorizer %q (register coordinator/authority PubKey or set TrustedAuthorizers)", auth.AuthorizerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
		}
	}

	if !ed25519.Verify(auth.AuthorizerPub, msg, auth.Signature) {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "invalid Ed25519 signature on remediation authorization", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	// Kind="accord" ALWAYS requires an offline-verifiable AccordProof via AuthorizeTaskFromAccord.
	if auth.Kind == "accord" {
		if auth.AccordProof == nil {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "accord remediation authorization requires non-nil AccordProof verified by AuthorizeTaskFromAccord", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		view, err := AuthorizeTaskFromAccord(auth.AccordProof.Bundle, auth.AccordProof.ExpectedAccordID, auth.AccordProof.ExpectedHead, auth.AccordProof.Task)
		if err != nil {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("accord remediation proof failed: %v", err), ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		taskID := auth.AccordProof.Task.ID()
		if auth.AccordCommitHash != auth.AccordProof.ExpectedHead && auth.AccordCommitHash != taskID {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "accord_commit_hash does not match verified Accord commitment", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		// Reject puppet Accords controlled by tainted writers/dissenters or unpinned/rotated keys.
		if err := verifyAccordVoterIndependence(auth, view, policy, actorPubs, taint); err != nil {
			return err
		}
	}
	return nil
}

func verifyAccordVoterIndependence(
	auth RemediationAuthorization,
	view AccordView,
	policy CausalSoDPolicy,
	actorPubs map[string]ed25519.PublicKey,
	taint remediationTaintContext,
) error {
	if auth.AccordProof == nil {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "accord remediation authorization requires non-nil AccordProof", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if taint.taintedMissingKey {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "cannot verify remediation Accord voter independence: tainted actor lacks a registered Ed25519 public key", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	bundle := auth.AccordProof.Bundle
	partKey := make(map[string]ed25519.PublicKey, len(bundle.Spec.Participants))
	for _, p := range bundle.Spec.Participants {
		if len(p.Signing) != ed25519.PublicKeySize {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation Accord participant has invalid Ed25519 signing key", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		partKey[p.ID()] = ed25519.PublicKey(p.Signing)
	}

	var trustedByPub map[string]string
	if len(policy.TrustedAccordVoters) > 0 {
		trustedByPub = make(map[string]string, len(policy.TrustedAccordVoters))
		for id, pub := range policy.TrustedAccordVoters {
			if len(pub) != ed25519.PublicKeySize {
				return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("policy trusted Accord voter %q has invalid Ed25519 public key", id), ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
			trustedByPub[string(pub)] = id
		}
	}

	isSealed := bundle.Spec.Rules.BallotPrivacy == BallotPrivacySealedPaillier
	winningOptionID := ""
	var winningApproveCount uint64
	if view.Outcome != nil {
		winningOptionID = view.Outcome.WinningOptionID
		for _, ot := range view.Outcome.Tallies {
			if ot.OptionID == winningOptionID {
				winningApproveCount = ot.ApproveCount
				break
			}
		}
	}

	seenVoters := make(map[string]bool)
	approvingVoters := make(map[string]bool)
	for _, ev := range bundle.Events {
		if ev.Command.Action != "vote" {
			continue
		}
		voterID := ev.Command.Actor
		pub, ok := partKey[voterID]
		if !ok || len(pub) != ed25519.PublicKeySize {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation Accord voter missing valid participant signing key", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		pubKeyStr := string(pub)

		// 1. Fail closed on tainted actor ID or tainted public key.
		if taint.taintedActorIDs[voterID] || taint.taintedPubs[pubKeyStr] {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "tainted writer, reviewer, or dissenter cannot vote in remediation Accord", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if regPub, exists := actorPubs[voterID]; exists {
			if len(regPub) != ed25519.PublicKeySize || !bytes.Equal(regPub, pub) {
				return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation Accord voter signing key conflicts with registered actor PubKey", ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
		}
		regID, inRegistry := taint.registeredByPub[pubKeyStr]
		if inRegistry && taint.taintedActorIDs[regID] {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "tainted writer, reviewer, or dissenter cannot vote in remediation Accord", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}

		// 2. Pin Accord voters against policy.TrustedAccordVoters (if configured)
		//    or registered non-tainted actors in CausalSoDGraph, blocking key
		//    rotation and ephemeral puppet voters in Bundle.Spec.Participants.
		if len(policy.TrustedAccordVoters) > 0 {
			if pinnedByID, okID := policy.TrustedAccordVoters[voterID]; okID {
				if !bytes.Equal(pinnedByID, pub) {
					return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation Accord voter signing key mismatches policy.TrustedAccordVoters", ErrCausalSoDViolation, ErrDissentSeizeViolation)
				}
			} else if trustedID, okPub := trustedByPub[pubKeyStr]; !okPub || taint.taintedActorIDs[trustedID] {
				return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation Accord voter is not pinned in policy.TrustedAccordVoters", ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
		} else if !inRegistry {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation Accord voter is not pinned to any registered non-tainted actor", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}

		seenVoters[voterID] = true
		if isSealed {
			if ev.Command.Vote != nil && ev.Command.Vote.Sealed != nil {
				approvingVoters[voterID] = true
			}
		} else if ev.Command.Vote != nil &&
			ev.Command.Vote.Position == BallotApprove &&
			(winningOptionID == "" || ev.Command.Vote.OptionID == winningOptionID) {
			approvingVoters[voterID] = true
		}
	}

	if len(seenVoters) == 0 || len(approvingVoters) == 0 {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation Accord has no independent approving voters", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if isSealed {
		if winningOptionID == "" || winningApproveCount == 0 || uint64(len(approvingVoters)) < winningApproveCount {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "remediation sealed Accord lacks verified independent approving tally", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
	}
	return nil
}

// forkUnionFind builds O(|P| * alpha(|P|)) connected components linking
// actors through shared ConvID, ForkSourceConvID, and ForkRootConvID lineages.
type forkUnionFind struct {
	parent []int
	rank   []uint8
}

func newForkUnionFind(n int) *forkUnionFind {
	parent := make([]int, n)
	for i := range parent {
		parent[i] = i
	}
	return &forkUnionFind{
		parent: parent,
		rank:   make([]uint8, n),
	}
}

func (uf *forkUnionFind) find(x int) int {
	root := x
	for uf.parent[root] != root {
		root = uf.parent[root]
	}
	for x != root {
		next := uf.parent[x]
		uf.parent[x] = root
		x = next
	}
	return root
}

func (uf *forkUnionFind) union(a, b int) {
	ra, rb := uf.find(a), uf.find(b)
	if ra == rb {
		return
	}
	if uf.rank[ra] < uf.rank[rb] {
		ra, rb = rb, ra
	}
	uf.parent[rb] = ra
	if uf.rank[ra] == uf.rank[rb] {
		uf.rank[ra]++
	}
}

func isActorForked(a ActorIdentity) bool {
	if a.ForkSourceConvID != "" {
		return true
	}
	if a.ForkRootConvID != "" && a.ForkRootConvID != a.ConvID {
		return true
	}
	return false
}

func isActorLatentTainted(a ActorIdentity) bool {
	return len(a.LatentTaintIDs) > 0
}

// compiledCausalSoD is an immutable O(|E|*|P|) evaluation snapshot over a
// stage DAG, SubLease edges, and fork-taint equivalence classes.
type compiledCausalSoD struct {
	actors          []ActorIdentity
	actorIdx        map[string]int
	actorPubs       map[string]ed25519.PublicKey
	coordPubs       map[string]ed25519.PublicKey
	actorClass      []int
	forkOnlyClass   []int // nil unless at least one actor carries LatentTaintIDs
	latentOnlyClass []int // nil unless at least one actor carries LatentTaintIDs
	classMembers    [][]int
	stages          []StageArtifactEvent
	stageIdx        map[string]int
	children        [][]int
	topoOrder       []int
	wordsPerStage   int
	hasAnyRemOrDis  bool
	hasSubleases    bool
	baseVerified    bool
	baseWriters     []uint64 // flat [numStages * wordsPerStage] bitset (direct worker + delegator/sublease + propagating parent writers + remediation w)
	causalWriters   []uint64 // flat [numStages * wordsPerStage] bitset (baseWriters expanded over fork-taint equivalence classes)
	reviewersMask   []uint64 // flat [numStages * wordsPerStage] bitset
	dissentersMask  []uint64 // flat [numStages * wordsPerStage] bitset
	causalListCache [][]string
	policy          CausalSoDPolicy
}

func (c *compiledCausalSoD) row(mask []uint64, sIdx int) []uint64 {
	if c.wordsPerStage == 0 {
		return nil
	}
	off := sIdx * c.wordsPerStage
	return mask[off : off+c.wordsPerStage]
}

func bitsetGet(row []uint64, idx int) bool {
	return (row[idx>>6] & (uint64(1) << (uint(idx) & 63))) != 0
}

func bitsetSet(row []uint64, idx int) bool {
	w := idx >> 6
	bit := uint64(1) << (uint(idx) & 63)
	if row[w]&bit != 0 {
		return false
	}
	row[w] |= bit
	return true
}

func (c *compiledCausalSoD) isBaseWriter(sIdx, aIdx int) bool {
	return bitsetGet(c.row(c.baseWriters, sIdx), aIdx)
}

func (c *compiledCausalSoD) isCausalWriter(sIdx, aIdx int) bool {
	return bitsetGet(c.row(c.causalWriters, sIdx), aIdx)
}

func (c *compiledCausalSoD) isReviewer(sIdx, aIdx int) bool {
	return bitsetGet(c.row(c.reviewersMask, sIdx), aIdx)
}

func compileCausalSoD(actors []ActorIdentity, stages []StageArtifactEvent, edges []SubLeaseEdge, policy CausalSoDPolicy) (*compiledCausalSoD, error) {
	return compileCausalSoDInternal(actors, stages, edges, policy, true)
}

func compileCausalSoDInternal(actors []ActorIdentity, stages []StageArtifactEvent, edges []SubLeaseEdge, policy CausalSoDPolicy, cloneInputs bool) (*compiledCausalSoD, error) {
	numActors := len(actors)
	c := &compiledCausalSoD{
		actorIdx:     make(map[string]int, numActors),
		actorPubs:    make(map[string]ed25519.PublicKey, numActors),
		coordPubs:    make(map[string]ed25519.PublicKey),
		actorClass:   make([]int, numActors),
		stageIdx:     make(map[string]int, len(stages)),
		hasSubleases: len(edges) > 0,
	}
	if cloneInputs {
		c.actors = make([]ActorIdentity, numActors)
		c.stages = make([]StageArtifactEvent, len(stages))
		c.policy = cloneCausalSoDPolicy(policy)
	} else {
		c.actors = actors
		c.stages = stages
		c.policy = policy
	}

	anyLatent := false
	for _, a := range actors {
		if len(a.LatentTaintIDs) > 0 {
			anyLatent = true
			break
		}
	}

	seenKeys := make(map[string]string, numActors)
	convNodes := make(map[string]int, numActors*2)
	uf := newForkUnionFind(numActors * 4)
	var forkUF, latentUF *forkUnionFind
	var forkNodes, latentNodes map[string]int
	nextForkNode, nextLatentNode := numActors, numActors
	if anyLatent {
		forkUF = newForkUnionFind(numActors * 4)
		latentUF = newForkUnionFind(numActors * 2)
		forkNodes = make(map[string]int, numActors*2)
		latentNodes = make(map[string]int, numActors)
	}
	nextConvNode := numActors
	getNode := func(target *forkUnionFind, nodes map[string]int, next *int, key string) int {
		if idx, ok := nodes[key]; ok {
			return idx
		}
		idx := *next
		*next++
		if idx >= len(target.parent) {
			target.parent = append(target.parent, idx)
			target.rank = append(target.rank, 0)
		}
		nodes[key] = idx
		return idx
	}

	for i, a := range actors {
		if err := validateActorIdentity(a); err != nil {
			return nil, err
		}
		if _, dup := c.actorIdx[a.ID]; dup {
			return nil, newCausalErr("", a.ID, "", "duplicate actor ID", ErrCausalSoDViolation)
		}
		if len(a.PubKey) > 0 {
			k := string(a.PubKey)
			if prevID, dup := seenKeys[k]; dup {
				return nil, newCausalErr("", a.ID, "", fmt.Sprintf("duplicate Ed25519 public key shared with %q", prevID), ErrCausalSoDViolation)
			}
			seenKeys[k] = a.ID
			pubCopy := a.PubKey
			if cloneInputs {
				pubCopy = append(ed25519.PublicKey(nil), a.PubKey...)
			}
			c.actorPubs[a.ID] = pubCopy
			if isDesignatedCoordinatorActor(a) {
				c.coordPubs[a.ID] = pubCopy
			}
		}
		if cloneInputs {
			c.actors[i] = cloneActorIdentity(a)
		}
		c.actorIdx[a.ID] = i

		if a.ConvID != "" {
			uf.union(i, getNode(uf, convNodes, &nextConvNode, "c:"+a.ConvID))
			if anyLatent {
				forkUF.union(i, getNode(forkUF, forkNodes, &nextForkNode, a.ConvID))
			}
		}
		if a.ForkSourceConvID != "" {
			uf.union(i, getNode(uf, convNodes, &nextConvNode, "c:"+a.ForkSourceConvID))
			if anyLatent {
				forkUF.union(i, getNode(forkUF, forkNodes, &nextForkNode, a.ForkSourceConvID))
			}
		}
		if a.ForkRootConvID != "" {
			uf.union(i, getNode(uf, convNodes, &nextConvNode, "c:"+a.ForkRootConvID))
			if anyLatent {
				forkUF.union(i, getNode(forkUF, forkNodes, &nextForkNode, a.ForkRootConvID))
			}
		}
		for _, tid := range a.LatentTaintIDs {
			uf.union(i, getNode(uf, convNodes, &nextConvNode, "l:"+tid))
			latentUF.union(i, getNode(latentUF, latentNodes, &nextLatentNode, tid))
		}
	}

	rootToClass := make(map[int]int, numActors)
	if anyLatent {
		c.forkOnlyClass = make([]int, numActors)
		c.latentOnlyClass = make([]int, numActors)
	}
	for i := 0; i < numActors; i++ {
		r := uf.find(i)
		cls, ok := rootToClass[r]
		if !ok {
			cls = len(c.classMembers)
			rootToClass[r] = cls
			c.classMembers = append(c.classMembers, nil)
		}
		c.actorClass[i] = cls
		c.classMembers[cls] = append(c.classMembers[cls], i)
		if anyLatent {
			c.forkOnlyClass[i] = forkUF.find(i)
			c.latentOnlyClass[i] = latentUF.find(i)
		}
	}

	numStages := len(stages)
	for i, st := range stages {
		if !validCausalID(st.StageID) || st.Generation < 0 || !validCausalOptField(st.ArtifactLineageID) {
			return nil, newCausalErr(st.StageID, st.WorkerID, "", "invalid stage identifier, generation, or lineage ID", ErrCausalSoDViolation)
		}
		if _, dup := c.stageIdx[st.StageID]; dup {
			return nil, newCausalErr(st.StageID, "", "", "duplicate stage ID", ErrCausalSoDViolation)
		}
		if cloneInputs {
			c.stages[i] = cloneStageArtifactEvent(st)
		}
		if st.RemediationAuth != nil || len(st.BlockingDissenters) > 0 {
			c.hasAnyRemOrDis = true
		}
		c.stageIdx[st.StageID] = i
	}

	// Index SubLeaseEdges by stage (or global when StageID == "").
	var subleaseByStage []map[int][]int
	var globalSublease map[int][]int
	if c.hasSubleases {
		subleaseByStage = make([]map[int][]int, numStages)
		globalSublease = make(map[int][]int)
		for _, edge := range edges {
			childIdx, ok := c.actorIdx[edge.ChildActorID]
			if !ok {
				return nil, newCausalErr(edge.StageID, edge.ChildActorID, StageRoleDelegator, "unknown child actor in sublease edge", ErrCausalSoDViolation)
			}
			delIdx, ok := c.actorIdx[edge.DelegatorActorID]
			if !ok {
				return nil, newCausalErr(edge.StageID, edge.DelegatorActorID, StageRoleDelegator, "unknown delegator actor in sublease edge", ErrCausalSoDViolation)
			}
			if edge.StageID == "" {
				globalSublease[childIdx] = append(globalSublease[childIdx], delIdx)
				continue
			}
			sIdx, ok := c.stageIdx[edge.StageID]
			if !ok {
				return nil, newCausalErr(edge.StageID, edge.ChildActorID, StageRoleDelegator, "unknown stage in sublease edge", ErrCausalSoDViolation)
			}
			if subleaseByStage[sIdx] == nil {
				subleaseByStage[sIdx] = make(map[int][]int)
			}
			subleaseByStage[sIdx][childIdx] = append(subleaseByStage[sIdx][childIdx], delIdx)
		}
	}

	// Build parent/child adjacency and compute topological order via Kahn's algorithm.
	children := make([][]int, numStages)
	inDeg := make([]int, numStages)
	var seenParentStamp []int
	for sIdx, st := range c.stages {
		stamp := sIdx + 1
		if len(st.ParentStageIDs) > 1 && seenParentStamp == nil {
			seenParentStamp = make([]int, numStages)
		}
		for _, pid := range st.ParentStageIDs {
			pIdx, ok := c.stageIdx[pid]
			if !ok {
				return nil, newCausalErr(st.StageID, "", "", fmt.Sprintf("unknown parent stage %q", pid), ErrCausalSoDViolation)
			}
			if pIdx == sIdx {
				return nil, newCausalErr(st.StageID, "", "", "stage parent cycle (self-loop)", ErrCausalSoDViolation)
			}
			if len(st.ParentStageIDs) == 1 || seenParentStamp[pIdx] != stamp {
				if seenParentStamp != nil {
					seenParentStamp[pIdx] = stamp
				}
				children[pIdx] = append(children[pIdx], sIdx)
				inDeg[sIdx]++
			}
		}
		if st.RemediationAuth != nil {
			if st.RemediationAuth.FromStageID != "" {
				if _, ok := c.stageIdx[st.RemediationAuth.FromStageID]; !ok {
					return nil, newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, fmt.Sprintf("remediation auth references unknown from_stage_id %q", st.RemediationAuth.FromStageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
				}
			}
		}
	}
	c.children = children

	topo := make([]int, 0, numStages)
	queue := make([]int, 0, numStages)
	for i := 0; i < numStages; i++ {
		if inDeg[i] == 0 {
			queue = append(queue, i)
		}
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		topo = append(topo, u)
		for _, v := range children[u] {
			inDeg[v]--
			if inDeg[v] == 0 {
				queue = append(queue, v)
			}
		}
	}
	if len(topo) != numStages {
		return nil, newCausalErr("", "", "", "cycle detected in stage ParentStageIDs DAG", ErrCausalSoDViolation)
	}
	c.topoOrder = topo

	wordsPerStage := (numActors + 63) >> 6
	c.wordsPerStage = wordsPerStage
	stride := numStages * wordsPerStage
	if stride > 0 {
		slab := make([]uint64, 4*stride)
		c.baseWriters = slab[:stride]
		c.causalWriters = slab[stride : 2*stride]
		c.reviewersMask = slab[2*stride : 3*stride]
		c.dissentersMask = slab[3*stride : 4*stride]
	}
	c.causalListCache = make([][]string, numStages)

	bfsQueue := make([]int, 0, 16)
	var mergedParentStamp []int
	if c.hasSubleases && numStages > 0 {
		mergedParentStamp = make([]int, numStages)
	}
	var classStamp []int
	if len(c.classMembers) > 0 {
		classStamp = make([]int, len(c.classMembers))
	}

	for _, sIdx := range topo {
		st := c.stages[sIdx]
		base := c.row(c.baseWriters, sIdx)
		causal := c.row(c.causalWriters, sIdx)
		revMask := c.row(c.reviewersMask, sIdx)
		disMask := c.row(c.dissentersMask, sIdx)
		bfsQueue = bfsQueue[:0]
		stamp := sIdx + 1

		enqueueActor := func(actorID, role string, mask []uint64) error {
			aIdx, ok := c.actorIdx[actorID]
			if !ok {
				return newCausalErr(st.StageID, actorID, role, "unregistered actor", ErrCausalSoDViolation)
			}
			if bitsetSet(mask, aIdx) {
				bfsQueue = append(bfsQueue, aIdx)
			}
			return nil
		}

		if st.WorkerID != "" {
			if err := enqueueActor(st.WorkerID, StageRoleWorker, base); err != nil {
				return nil, err
			}
		}
		for _, dID := range st.DelegatorChain {
			if err := enqueueActor(dID, StageRoleDelegator, base); err != nil {
				return nil, err
			}
		}
		if st.RemediationAuth != nil && st.RemediationAuth.AuthorizedWorkerID != "" {
			if err := enqueueActor(st.RemediationAuth.AuthorizedWorkerID, StageRoleWorker, base); err != nil {
				return nil, err
			}
		}

		// Propagate upstream causal writers when parent is taint-propagating
		// or shares the exact same non-empty ArtifactLineageID.
		for _, pid := range st.ParentStageIDs {
			pIdx := c.stageIdx[pid]
			pst := c.stages[pIdx]
			if pst.TaintPropagating || st.TaintPropagating || (st.ArtifactLineageID != "" && st.ArtifactLineageID == pst.ArtifactLineageID) {
				pBase := c.row(c.baseWriters, pIdx)
				for wIdx, pw := range pBase {
					diff := pw &^ base[wIdx]
					if diff == 0 {
						continue
					}
					base[wIdx] |= diff
					for diff != 0 {
						tz := bits.TrailingZeros64(diff)
						bfsQueue = append(bfsQueue, (wIdx<<6)+tz)
						diff &= diff - 1
					}
				}
			}
		}

		// Cycle-safe transitive BFS over stage-scoped, parent-scoped, and global SubLeaseEdges.
		// Track which parent stages already had their sublease chain merged so each
		// parent stage edge is traversed at most once -> O(|E|*|P|).
		if c.hasSubleases {
			for head := 0; head < len(bfsQueue); head++ {
				u := bfsQueue[head]
				if subleaseByStage[sIdx] != nil {
					for _, delIdx := range subleaseByStage[sIdx][u] {
						if bitsetSet(base, delIdx) {
							bfsQueue = append(bfsQueue, delIdx)
						}
					}
				}
				for _, delIdx := range globalSublease[u] {
					if bitsetSet(base, delIdx) {
						bfsQueue = append(bfsQueue, delIdx)
					}
				}
				for _, pid := range st.ParentStageIDs {
					pIdx := c.stageIdx[pid]
					if subleaseByStage[pIdx] != nil {
						for _, delIdx := range subleaseByStage[pIdx][u] {
							if bitsetSet(base, delIdx) {
								bfsQueue = append(bfsQueue, delIdx)
							}
						}
					}
					// If a sublease delegator u on this stage was itself the worker/base writer
					// of parent stage pIdx, pull in pIdx's own sublease delegation closure.
					if mergedParentStamp[pIdx] != stamp && c.isBaseWriter(pIdx, u) &&
						(len(c.stages[pIdx].DelegatorChain) > 0 || subleaseByStage[pIdx] != nil) {
						mergedParentStamp[pIdx] = stamp
						pBase := c.row(c.baseWriters, pIdx)
						for wIdx, pw := range pBase {
							diff := pw &^ base[wIdx]
							if diff == 0 {
								continue
							}
							base[wIdx] |= diff
							for diff != 0 {
								tz := bits.TrailingZeros64(diff)
								bfsQueue = append(bfsQueue, (wIdx<<6)+tz)
								diff &= diff - 1
							}
						}
					}
				}
			}
		}

		// Expand baseWriters through KV-prefix / ForkRootConvID / ForkSourceConvID equivalence classes.
		if len(bfsQueue) == 1 {
			cls := c.actorClass[bfsQueue[0]]
			for _, memberIdx := range c.classMembers[cls] {
				bitsetSet(causal, memberIdx)
			}
		} else {
			for _, aIdx := range bfsQueue {
				cls := c.actorClass[aIdx]
				if classStamp[cls] == stamp {
					continue
				}
				classStamp[cls] = stamp
				for _, memberIdx := range c.classMembers[cls] {
					bitsetSet(causal, memberIdx)
				}
			}
		}

		for _, rID := range st.Reviewers {
			aIdx, ok := c.actorIdx[rID]
			if !ok {
				return nil, newCausalErr(st.StageID, rID, StageRoleReviewer, "unregistered reviewer actor", ErrCausalSoDViolation)
			}
			bitsetSet(revMask, aIdx)
		}
		for _, dID := range st.Deciders {
			if _, ok := c.actorIdx[dID]; !ok {
				return nil, newCausalErr(st.StageID, dID, StageRoleDecider, "unregistered decider actor", ErrCausalSoDViolation)
			}
			// Deciders are checked separately below; validate actor registration here.
		}
		for _, disID := range st.BlockingDissenters {
			aIdx, ok := c.actorIdx[disID]
			if !ok {
				return nil, newCausalErr(st.StageID, disID, StageRoleReviewer, "unregistered blocking dissenter actor", ErrCausalSoDViolation)
			}
			bitsetSet(disMask, aIdx)
		}
	}

	return c, nil
}

func (c *compiledCausalSoD) causalWriterIDs(sIdx int) []string {
	if cached := c.causalListCache[sIdx]; cached != nil {
		return slices.Clone(cached)
	}
	mask := c.row(c.causalWriters, sIdx)
	out := make([]string, 0, 8)
	for wIdx, w := range mask {
		for w != 0 {
			tz := bits.TrailingZeros64(w)
			out = append(out, c.actors[(wIdx<<6)+tz].ID)
			w &= w - 1
		}
	}
	slices.Sort(out)
	c.causalListCache[sIdx] = out
	return slices.Clone(out)
}

const multiDissentSentinel = -2

type remediatedKey struct {
	actorIdx     int
	fromStageIdx int
}

func sharesParentStage(a, b StageArtifactEvent) bool {
	if len(a.ParentStageIDs) == 0 || len(b.ParentStageIDs) == 0 {
		return false
	}
	for _, pa := range a.ParentStageIDs {
		if slices.Contains(b.ParentStageIDs, pa) {
			return true
		}
	}
	return false
}

func (c *compiledCausalSoD) taintClassErr(stageID, actorID, role, label string, sIdx, aIdx int) error {
	if len(c.forkOnlyClass) > 0 {
		fCls := c.forkOnlyClass[aIdx]
		base := c.row(c.baseWriters, sIdx)
		forkLinked := false
		for _, mIdx := range c.classMembers[c.actorClass[aIdx]] {
			if bitsetGet(base, mIdx) && c.forkOnlyClass[mIdx] == fCls {
				forkLinked = true
				break
			}
		}
		if !forkLinked {
			return newCausalErr(stageID, actorID, role, label+" shares latent-state taint lineage with CausalWriters(stage)", ErrCausalSoDViolation, ErrForkTaintViolation, ErrLatentTaintViolation)
		}
	}
	return newCausalErr(stageID, actorID, role, label+" shares ForkRootConvID / fork lineage with CausalWriters(stage)", ErrCausalSoDViolation, ErrForkTaintViolation)
}

func (c *compiledCausalSoD) verifyAll(requireRemediationReviewers bool) error {
	if !c.hasAnyRemOrDis {
		for _, sIdx := range c.topoOrder {
			st := c.stages[sIdx]
			base := c.row(c.baseWriters, sIdx)
			causal := c.row(c.causalWriters, sIdx)

			for _, rID := range st.Reviewers {
				aIdx := c.actorIdx[rID]
				if bitsetGet(causal, aIdx) {
					if bitsetGet(base, aIdx) {
						return newCausalErr(st.StageID, rID, StageRoleReviewer, "reviewer is in CausalWriters(stage)", ErrCausalSoDViolation)
					}
					return c.taintClassErr(st.StageID, rID, StageRoleReviewer, "reviewer", sIdx, aIdx)
				}
			}
			for _, dID := range st.Deciders {
				aIdx := c.actorIdx[dID]
				if bitsetGet(causal, aIdx) {
					if bitsetGet(base, aIdx) {
						return newCausalErr(st.StageID, dID, StageRoleDecider, "decider is in CausalWriters(stage)", ErrCausalSoDViolation)
					}
					return c.taintClassErr(st.StageID, dID, StageRoleDecider, "decider", sIdx, aIdx)
				}
			}
			if c.policy.RequireCrossFamilyAllStages {
				if err := c.checkCrossFamily(sIdx, st.Reviewers, false); err != nil {
					return err
				}
			}
		}
		c.baseVerified = true
		return nil
	}

	numActors := len(c.actors)
	numStages := len(c.stages)

	// Precompute blocking dissent stage indices per actor BEFORE topological
	// traversal so slice ordering of stages can never bypass dissent checks.
	dissentStagesByActor := make([][]int, numActors)
	for sIdx, st := range c.stages {
		for _, disID := range st.BlockingDissenters {
			aIdx := c.actorIdx[disID]
			dissentStagesByActor[aIdx] = append(dissentStagesByActor[aIdx], sIdx)
		}
	}

	// ancestorDissentSource[sIdx][aIdx] records the unresolved ancestor stage
	// index where actor aIdx cast a blocking dissent (-1 = none, -2 = multiple
	// distinct unresolved dissenting ancestor stages). Allocated lazily only
	// for stages that inherit at least one dissenting ancestor.
	ancestorDissentSource := make([][]int32, numStages)
	ancDisMask := make([]uint64, numStages*c.wordsPerStage)
	// ancestorRemediated[sIdx] tracks (actorIdx, fromStageIdx) pairs validly
	// remediated along an ancestor of sIdx so downstream follow-up work after an
	// authorized remediation is permitted while unrelated branches remain blocked.
	ancestorRemediated := make([]map[remediatedKey]bool, numStages)

	newAncDis := func() []int32 {
		buf := make([]int32, numActors)
		for i := range buf {
			buf[i] = -1
		}
		return buf
	}

	for _, sIdx := range c.topoOrder {
		st := c.stages[sIdx]
		base := c.row(c.baseWriters, sIdx)
		causal := c.row(c.causalWriters, sIdx)
		sAncMask := c.row(ancDisMask, sIdx)

		var ancDis []int32
		var ancRem map[remediatedKey]bool

		recordAnc := func(aIdx int, src int32) {
			if ancDis == nil {
				ancDis = newAncDis()
			}
			cur := ancDis[aIdx]
			if cur == -1 {
				ancDis[aIdx] = src
				bitsetSet(sAncMask, aIdx)
			} else if cur != src {
				ancDis[aIdx] = multiDissentSentinel
			}
		}

		for _, pid := range st.ParentStageIDs {
			pIdx := c.stageIdx[pid]
			if len(c.stages[pIdx].BlockingDissenters) > 0 {
				pDis := c.row(c.dissentersMask, pIdx)
				for wIdx, w := range pDis {
					for w != 0 {
						tz := bits.TrailingZeros64(w)
						recordAnc((wIdx<<6)+tz, int32(pIdx))
						w &= w - 1
					}
				}
			}
			if pAnc := ancestorDissentSource[pIdx]; pAnc != nil {
				pAncMask := c.row(ancDisMask, pIdx)
				for wIdx, w := range pAncMask {
					for w != 0 {
						tz := bits.TrailingZeros64(w)
						aIdx := (wIdx << 6) + tz
						if len(c.stages[pIdx].BlockingDissenters) == 0 || !bitsetGet(c.row(c.dissentersMask, pIdx), aIdx) {
							recordAnc(aIdx, pAnc[aIdx])
						}
						w &= w - 1
					}
				}
			}
			if pRem := ancestorRemediated[pIdx]; len(pRem) > 0 {
				if ancRem == nil {
					ancRem = make(map[remediatedKey]bool, len(pRem))
				}
				for k := range pRem {
					ancRem[k] = true
				}
			}
		}

		// 1. Anti-Dissent-to-Seize-Remediation Invariant (Blueprint §7.5) runs
		// before generic SoD overlap so remediation-specific violations always
		// surface typed ErrDissentSeizeViolation alongside ErrCausalSoDViolation.
		if err := c.verifyStageRemediation(sIdx, ancDis, ancRem, dissentStagesByActor, requireRemediationReviewers); err != nil {
			return err
		}

		// 2. Kernel SoD Invariant: CausalWriters(e) ∩ (Reviewers(e) ∪ Deciders(e)) = ∅
		for _, rID := range st.Reviewers {
			aIdx := c.actorIdx[rID]
			if bitsetGet(causal, aIdx) {
				if bitsetGet(base, aIdx) {
					return newCausalErr(st.StageID, rID, StageRoleReviewer, "reviewer is in CausalWriters(stage)", ErrCausalSoDViolation)
				}
				return c.taintClassErr(st.StageID, rID, StageRoleReviewer, "reviewer", sIdx, aIdx)
			}
		}
		for _, dID := range st.Deciders {
			aIdx := c.actorIdx[dID]
			if bitsetGet(causal, aIdx) {
				if bitsetGet(base, aIdx) {
					return newCausalErr(st.StageID, dID, StageRoleDecider, "decider is in CausalWriters(stage)", ErrCausalSoDViolation)
				}
				return c.taintClassErr(st.StageID, dID, StageRoleDecider, "decider", sIdx, aIdx)
			}
		}
		for _, disID := range st.BlockingDissenters {
			aIdx := c.actorIdx[disID]
			if bitsetGet(causal, aIdx) {
				if bitsetGet(base, aIdx) {
					return newCausalErr(st.StageID, disID, StageRoleReviewer, "blocking dissenter cannot be in CausalWriters(stage)", ErrCausalSoDViolation)
				}
				return c.taintClassErr(st.StageID, disID, StageRoleReviewer, "blocking dissenter", sIdx, aIdx)
			}
		}

		// Optional cross-family check across all stages.
		if c.policy.RequireCrossFamilyAllStages {
			if err := c.checkCrossFamily(sIdx, st.Reviewers, false); err != nil {
				return err
			}
		}

		// If this stage validly remediated FromStageID for AuthorizedWorkerID,
		// record that exact (worker, fromStage) pair as remediated along this
		// lineage and clear ancDis[wIdx] for downstream follow-up stages.
		if st.RemediationAuth != nil {
			if wIdx, ok := c.actorIdx[st.RemediationAuth.AuthorizedWorkerID]; ok {
				if fromIdx, okFrom := c.stageIdx[st.RemediationAuth.FromStageID]; okFrom {
					if ancDis != nil && ancDis[wIdx] == int32(fromIdx) {
						ancDis[wIdx] = -1
						sAncMask[wIdx>>6] &^= uint64(1) << (uint(wIdx) & 63)
						anySet := false
						for _, w := range sAncMask {
							if w != 0 {
								anySet = true
								break
							}
						}
						if !anySet {
							ancDis = nil
						}
					}
					if ancRem == nil {
						ancRem = make(map[remediatedKey]bool, 1)
					}
					ancRem[remediatedKey{actorIdx: wIdx, fromStageIdx: fromIdx}] = true
				}
			}
		}
		ancestorDissentSource[sIdx] = ancDis
		ancestorRemediated[sIdx] = ancRem
	}
	c.baseVerified = true
	return nil
}

func (c *compiledCausalSoD) isAncestorStage(stageIdx, targetAncestorIdx int) bool {
	if stageIdx == targetAncestorIdx {
		return true
	}
	visited := make(map[int]bool)
	queue := []int{stageIdx}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for _, pid := range c.stages[cur].ParentStageIDs {
			pIdx := c.stageIdx[pid]
			if pIdx == targetAncestorIdx {
				return true
			}
			if !visited[pIdx] {
				visited[pIdx] = true
				queue = append(queue, pIdx)
			}
		}
	}
	return false
}

func (c *compiledCausalSoD) stageGenerationBlocksSeize(stageIdx, dissentStageIdx int) bool {
	// A strict causal ancestor of the dissenting stage happened BEFORE the
	// dissent and cannot be a post-dissent seizure.
	if c.isAncestorStage(dissentStageIdx, stageIdx) {
		return false
	}
	stGen := c.stages[stageIdx].Generation
	srcGen := c.stages[dissentStageIdx].Generation
	// Block same-or-higher generation claims as well as self-asserted Gen 0 spoofing.
	return stGen >= srcGen || stGen == 0
}

func (c *compiledCausalSoD) verifyStageRemediation(
	sIdx int,
	ancDis []int32,
	ancRem map[remediatedKey]bool,
	dissentStagesByActor [][]int,
	requireReviewers bool,
) error {
	st := c.stages[sIdx]
	causal := c.row(c.causalWriters, sIdx)

	// Unconditional scan over ALL CausalWriters(sIdx) for any unresolved
	// blocking dissent — whether RemediationAuth is nil or non-nil!
	// This closes D2 (second unauthorized dissenter joining via DelegatorChain,
	// SubLeaseEdge, AdmitStageAction, or fork taint) and D3 (dummy-parent
	// bypass via unrelated ParentStageIDs).
	if st.RemediationAuth == nil {
		for wIdx, w := range causal {
			for w != 0 {
				tz := bits.TrailingZeros64(w)
				aIdx := (wIdx << 6) + tz
				w &= w - 1
				if ancDis != nil {
					if srcIdx := int(ancDis[aIdx]); srcIdx != -1 {
						if srcIdx == multiDissentSentinel {
							return newCausalErr(st.StageID, c.actors[aIdx].ID, StageRoleWorker, "unilateral dissent-to-seize across multiple dissenting ancestor stages without signed RemediationAuthorization", ErrCausalSoDViolation, ErrDissentSeizeViolation)
						}
						return newCausalErr(st.StageID, c.actors[aIdx].ID, StageRoleWorker, fmt.Sprintf("unilateral dissent-to-seize remediation from stage %q without signed RemediationAuthorization", c.stages[srcIdx].StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
					}
				}
				for _, srcIdx := range dissentStagesByActor[aIdx] {
					if srcIdx == sIdx {
						continue
					}
					if ancRem[remediatedKey{actorIdx: aIdx, fromStageIdx: srcIdx}] {
						continue
					}
					if c.stageGenerationBlocksSeize(sIdx, srcIdx) {
						return newCausalErr(st.StageID, c.actors[aIdx].ID, StageRoleWorker, fmt.Sprintf("unilateral dissent-to-seize remediation from stage %q without signed RemediationAuthorization", c.stages[srcIdx].StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
					}
				}
			}
		}
		return nil
	}

	auth := *st.RemediationAuth
	fromIdx, ok := c.stageIdx[auth.FromStageID]
	if !ok {
		return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, fmt.Sprintf("remediation authorization references unknown from_stage_id %q", auth.FromStageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	srcStage := c.stages[fromIdx]
	srcCausal := c.row(c.causalWriters, fromIdx)
	srcRev := c.row(c.reviewersMask, fromIdx)
	srcDis := c.row(c.dissentersMask, fromIdx)

	// Condition (a): Signed authorization targeting this exact stage & worker,
	// advancing generation, bound to a stage where AuthorizedWorkerID actually
	// cast a blocking dissent.
	if auth.TargetStageID != st.StageID {
		return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, fmt.Sprintf("remediation auth target_stage_id %q != stage %q", auth.TargetStageID, st.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if auth.FromStageID != srcStage.StageID {
		return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, fmt.Sprintf("remediation auth from_stage_id %q != source stage %q", auth.FromStageID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if len(st.ParentStageIDs) > 0 && !c.isAncestorStage(sIdx, fromIdx) && !sharesParentStage(st, srcStage) {
		return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, fmt.Sprintf("remediation stage lineage does not descend from or retry from_stage_id %q", auth.FromStageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if st.Generation <= srcStage.Generation {
		return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, fmt.Sprintf("remediation stage generation %d must exceed source stage generation %d", st.Generation, srcStage.Generation), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if auth.AuthorizedWorkerID != st.WorkerID {
		return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, fmt.Sprintf("remediation worker %q != authorized_worker_id %q", st.WorkerID, auth.AuthorizedWorkerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	wIdx, ok := c.actorIdx[auth.AuthorizedWorkerID]
	if !ok || !bitsetGet(causal, wIdx) {
		return newCausalErr(st.StageID, auth.AuthorizedWorkerID, StageRoleWorker, "authorized remediator missing from CausalWriters(stage)", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if !bitsetGet(srcDis, wIdx) {
		return newCausalErr(st.StageID, auth.AuthorizedWorkerID, StageRoleWorker, fmt.Sprintf("authorized_worker_id %q did not cast a blocking dissent on from_stage_id %q", auth.AuthorizedWorkerID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	ancDisW := int32(-1)
	if ancDis != nil {
		ancDisW = ancDis[wIdx]
	}
	if ancDisW == multiDissentSentinel || (ancDisW != -1 && int(ancDisW) != fromIdx) {
		return newCausalErr(st.StageID, auth.AuthorizedWorkerID, StageRoleWorker, fmt.Sprintf("authorized_worker_id %q has unresolved blocking dissent on a stage other than %q", auth.AuthorizedWorkerID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	// D2 enforcement: check EVERY actor in CausalWriters(sIdx) so no second
	// unauthorized dissenter can co-write, delegate, sublease, or fork-taint
	// into the remediation stage, and w cannot piggyback another unremediated dissent.
	for wordIdx, w := range causal {
		for w != 0 {
			tz := bits.TrailingZeros64(w)
			aIdx := (wordIdx << 6) + tz
			w &= w - 1
			if aIdx != wIdx {
				if bitsetGet(srcDis, aIdx) {
					return newCausalErr(st.StageID, c.actors[aIdx].ID, StageRoleDelegator, fmt.Sprintf("unauthorized second blocking dissenter %q from stage %q cannot join remediation CausalWriters", c.actors[aIdx].ID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
				}
				if ancDis != nil && ancDis[aIdx] != -1 {
					return newCausalErr(st.StageID, c.actors[aIdx].ID, StageRoleDelegator, fmt.Sprintf("unauthorized ancestor blocking dissenter %q cannot join remediation CausalWriters", c.actors[aIdx].ID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
				}
				for _, otherSrc := range dissentStagesByActor[aIdx] {
					if otherSrc == sIdx || ancRem[remediatedKey{actorIdx: aIdx, fromStageIdx: otherSrc}] {
						continue
					}
					if c.stageGenerationBlocksSeize(sIdx, otherSrc) {
						return newCausalErr(st.StageID, c.actors[aIdx].ID, StageRoleDelegator, fmt.Sprintf("unauthorized blocking dissenter %q from stage %q cannot join remediation CausalWriters", c.actors[aIdx].ID, c.stages[otherSrc].StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
					}
				}
			} else {
				for _, otherSrc := range dissentStagesByActor[wIdx] {
					if otherSrc == fromIdx || otherSrc == sIdx || ancRem[remediatedKey{actorIdx: wIdx, fromStageIdx: otherSrc}] {
						continue
					}
					if c.stageGenerationBlocksSeize(sIdx, otherSrc) {
						return newCausalErr(st.StageID, auth.AuthorizedWorkerID, StageRoleWorker, fmt.Sprintf("remediator %q has another unremediated blocking dissent on stage %q", auth.AuthorizedWorkerID, c.stages[otherSrc].StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
					}
				}
			}
		}
	}

	// Build fork-taint classes, tainted actor IDs, and tainted pubkeys for e1
	// writers/reviewers/dissenters and e2 writers (including w) in O(|P|).
	wClass := c.actorClass[wIdx]
	bannedClasses := make(map[int]bool, len(srcStage.Reviewers)+len(srcStage.BlockingDissenters)+2)
	bannedClasses[wClass] = true
	taint := remediationTaintContext{
		taintedActorIDs: make(map[string]bool),
		taintedPubs:     make(map[string]bool),
		registeredByPub: make(map[string]string, len(c.actorPubs)),
	}
	for id, pub := range c.actorPubs {
		if len(pub) == ed25519.PublicKeySize {
			taint.registeredByPub[string(pub)] = id
		}
	}
	recordTainted := func(aIdx int) {
		a := c.actors[aIdx]
		taint.taintedActorIDs[a.ID] = true
		if len(a.PubKey) == ed25519.PublicKeySize {
			taint.taintedPubs[string(a.PubKey)] = true
		} else {
			taint.taintedMissingKey = true
		}
	}
	for wordIdx := 0; wordIdx < c.wordsPerStage; wordIdx++ {
		comb := srcCausal[wordIdx] | causal[wordIdx] | srcRev[wordIdx] | srcDis[wordIdx]
		for comb != 0 {
			tz := bits.TrailingZeros64(comb)
			aIdx := (wordIdx << 6) + tz
			bannedClasses[c.actorClass[aIdx]] = true
			recordTainted(aIdx)
			comb &= comb - 1
		}
	}
	// Also include identities and pubkeys of any actor sharing a banned fork class.
	for cls := range bannedClasses {
		for _, aIdx := range c.classMembers[cls] {
			recordTainted(aIdx)
		}
	}

	if authActorIdx, ok := c.actorIdx[auth.AuthorizerID]; ok {
		if bitsetGet(srcCausal, authActorIdx) || bitsetGet(causal, authActorIdx) || bitsetGet(srcRev, authActorIdx) || bitsetGet(srcDis, authActorIdx) || bannedClasses[c.actorClass[authActorIdx]] {
			return newCausalErr(st.StageID, auth.AuthorizerID, "", "remediation authorizer cannot be a causal writer, reviewer, dissenter, or fork-tainted relative", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
	}
	if err := verifyRemediationAuthorizationInternal(auth, c.policy, c.coordPubs, c.actorPubs, taint); err != nil {
		return err
	}

	// Condition (b): w (and CausalWriters(e2), CausalWriters(e1), BlockingDissenters(e1)
	// and their fork-taint classes) permanently excluded from Reviewers(e2) ∪ Deciders(e2).
	for _, rID := range st.Reviewers {
		if rID == auth.AuthorizedWorkerID {
			return newCausalErr(st.StageID, rID, StageRoleReviewer, "authorized remediator cannot review remediation stage", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
	}
	for _, dID := range st.Deciders {
		dIdx := c.actorIdx[dID]
		if dID == auth.AuthorizedWorkerID {
			return newCausalErr(st.StageID, dID, StageRoleDecider, "authorized remediator cannot decide remediation stage", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if bitsetGet(causal, dIdx) {
			if c.isBaseWriter(sIdx, dIdx) {
				return newCausalErr(st.StageID, dID, StageRoleDecider, "remediation decider belongs to CausalWriters(stage)", ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
			return newCausalErr(st.StageID, dID, StageRoleDecider, "remediation decider shares fork taint with CausalWriters(stage)", ErrCausalSoDViolation, ErrDissentSeizeViolation, ErrForkTaintViolation)
		}
		if bitsetGet(srcCausal, dIdx) || bitsetGet(srcDis, dIdx) {
			return newCausalErr(st.StageID, dID, StageRoleDecider, fmt.Sprintf("remediation decider %q belongs to prior stage %s writers or dissenters", dID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if bannedClasses[c.actorClass[dIdx]] {
			return newCausalErr(st.StageID, dID, StageRoleDecider, fmt.Sprintf("remediation decider %q shares fork taint with remediator or prior stage %s participants", dID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation, ErrForkTaintViolation)
		}
	}

	// Condition (c): Remediation stage e2 MUST be reviewed ONLY by fresh,
	// unforked witnesses disjoint from BOTH CausalWriters(e1) ∪ {w} AND
	// original Reviewers(e1) (including their fork-taint closures), plus
	// cross-family when configured. A remediation stage also cannot admit a
	// decider before at least one fresh witness has reviewed it.
	if (requireReviewers || len(st.Deciders) > 0) && len(st.Reviewers) == 0 {
		return newCausalErr(st.StageID, "", StageRoleReviewer, "remediation stage requires at least one fresh unforked reviewer", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	for _, rID := range st.Reviewers {
		rIdx := c.actorIdx[rID]
		rActor := c.actors[rIdx]
		if bitsetGet(srcCausal, rIdx) {
			return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("remediation reviewer %q belongs to CausalWriters(%s)", rID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if bitsetGet(srcRev, rIdx) || bitsetGet(srcDis, rIdx) {
			return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("remediation reviewer %q participated in prior stage %s review/dissent", rID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if bannedClasses[c.actorClass[rIdx]] {
			if isActorLatentTainted(rActor) {
				return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("remediation reviewer %q shares latent/fork taint with remediator or prior stage %s reviewers", rID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation, ErrForkTaintViolation, ErrLatentTaintViolation)
			}
			return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("remediation reviewer %q shares fork taint with remediator or prior stage %s reviewers", rID, srcStage.StageID), ErrCausalSoDViolation, ErrDissentSeizeViolation, ErrForkTaintViolation)
		}
		if isActorForked(rActor) {
			return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("remediation reviewer %q is not an unforked identity", rID), ErrCausalSoDViolation, ErrDissentSeizeViolation, ErrForkTaintViolation)
		}
		if isActorLatentTainted(rActor) {
			return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("remediation reviewer %q carries latent-state taint and is not a fresh identity", rID), ErrCausalSoDViolation, ErrDissentSeizeViolation, ErrForkTaintViolation, ErrLatentTaintViolation)
		}
	}

	if c.policy.RequireCrossFamilyRemediation {
		if err := c.checkCrossFamily(sIdx, st.Reviewers, true); err != nil {
			return err
		}
	}
	return nil
}

func (c *compiledCausalSoD) checkCrossFamilyActor(sIdx int, rID string, remediation bool) error {
	st := c.stages[sIdx]
	causal := c.row(c.causalWriters, sIdx)
	if st.WorkerID != "" {
		wIdx := c.actorIdx[st.WorkerID]
		if strings.TrimSpace(c.actors[wIdx].ModelFamily) == "" {
			if remediation {
				return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, "remediation worker missing ModelFamily under cross-family policy", ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
			return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, "worker missing ModelFamily under cross-family policy", ErrCausalSoDViolation)
		}
	}
	rIdx := c.actorIdx[rID]
	rFam := strings.TrimSpace(c.actors[rIdx].ModelFamily)
	if rFam == "" {
		if remediation {
			return newCausalErr(st.StageID, rID, StageRoleReviewer, "remediation reviewer missing ModelFamily under cross-family policy", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		return newCausalErr(st.StageID, rID, StageRoleReviewer, "reviewer missing ModelFamily under cross-family policy", ErrCausalSoDViolation)
	}
	for wordIdx, w := range causal {
		for w != 0 {
			tz := bits.TrailingZeros64(w)
			aIdx := (wordIdx << 6) + tz
			w &= w - 1
			aFam := strings.TrimSpace(c.actors[aIdx].ModelFamily)
			if aFam != "" && strings.EqualFold(aFam, rFam) {
				if remediation {
					return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("remediation reviewer model family %q collides with CausalWriters", c.actors[rIdx].ModelFamily), ErrCausalSoDViolation, ErrDissentSeizeViolation)
				}
				return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("reviewer model family %q collides with CausalWriters", c.actors[rIdx].ModelFamily), ErrCausalSoDViolation)
			}
		}
	}
	return nil
}

func (c *compiledCausalSoD) checkCrossFamily(sIdx int, reviewers []string, remediation bool) error {
	if len(reviewers) == 1 {
		return c.checkCrossFamilyActor(sIdx, reviewers[0], remediation)
	}
	st := c.stages[sIdx]
	causal := c.row(c.causalWriters, sIdx)
	if st.WorkerID != "" {
		wIdx := c.actorIdx[st.WorkerID]
		if strings.TrimSpace(c.actors[wIdx].ModelFamily) == "" {
			if remediation {
				return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, "remediation worker missing ModelFamily under cross-family policy", ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
			return newCausalErr(st.StageID, st.WorkerID, StageRoleWorker, "worker missing ModelFamily under cross-family policy", ErrCausalSoDViolation)
		}
	}
	if len(reviewers) == 0 {
		return nil
	}
	writerFamilies := make(map[string]bool, 4)
	for wordIdx, w := range causal {
		for w != 0 {
			tz := bits.TrailingZeros64(w)
			aIdx := (wordIdx << 6) + tz
			w &= w - 1
			fam := strings.ToLower(strings.TrimSpace(c.actors[aIdx].ModelFamily))
			if fam != "" {
				writerFamilies[fam] = true
			}
		}
	}
	for _, rID := range reviewers {
		rIdx := c.actorIdx[rID]
		rFam := strings.ToLower(strings.TrimSpace(c.actors[rIdx].ModelFamily))
		if rFam == "" {
			if remediation {
				return newCausalErr(st.StageID, rID, StageRoleReviewer, "remediation reviewer missing ModelFamily under cross-family policy", ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
			return newCausalErr(st.StageID, rID, StageRoleReviewer, "reviewer missing ModelFamily under cross-family policy", ErrCausalSoDViolation)
		}
		if writerFamilies[rFam] {
			if remediation {
				return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("remediation reviewer model family %q collides with CausalWriters", c.actors[rIdx].ModelFamily), ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
			return newCausalErr(st.StageID, rID, StageRoleReviewer, fmt.Sprintf("reviewer model family %q collides with CausalWriters", c.actors[rIdx].ModelFamily), ErrCausalSoDViolation)
		}
	}
	return nil
}

// ValidateStaticPlan verifies the Blueprint §7.5 Causal Stage-Scoped SoD and
// Anti-Dissent-to-Seize invariants statically before execution.
func ValidateStaticPlan(actors []ActorIdentity, stages []StageArtifactEvent) error {
	return ValidateStaticPlanWithEdges(actors, stages, nil, CausalSoDPolicy{})
}

// ValidateStaticPlanWithEdges verifies static SoD invariants including explicit
// SubLeaseEdge entries and a CausalSoDPolicy.
func ValidateStaticPlanWithEdges(actors []ActorIdentity, stages []StageArtifactEvent, edges []SubLeaseEdge, policy CausalSoDPolicy) error {
	c, err := compileCausalSoD(actors, stages, edges, policy)
	if err != nil {
		return err
	}
	return c.verifyAll(true)
}

// VerifyCausalSoDProof performs pure offline O(|E|*|P|) verification of a
// CausalSoDProofBundle without host or store state.
func VerifyCausalSoDProof(bundle CausalSoDProofBundle) error {
	c, err := compileCausalSoD(bundle.Actors, bundle.Stages, bundle.Edges, bundle.Policy)
	if err != nil {
		return err
	}
	return c.verifyAll(true)
}

// CausalSoDGraph enforces Hardened Causal Stage-Scoped Separation of Duties
// dynamically across stage admission, sublease delegation, and remediation.
// All exported methods are safe for concurrent use.
type CausalSoDGraph struct {
	mu       sync.RWMutex
	actors   map[string]ActorIdentity
	actorOrd []string
	stages   map[string]StageArtifactEvent
	stageOrd []string
	edges    []SubLeaseEdge
	policy   CausalSoDPolicy
	compiled *compiledCausalSoD
	dirty    bool
}

// NewEmptyCausalSoDGraph initializes an empty concurrency-safe CausalSoDGraph.
func NewEmptyCausalSoDGraph(policies ...CausalSoDPolicy) *CausalSoDGraph {
	var pol CausalSoDPolicy
	if len(policies) > 0 {
		pol = cloneCausalSoDPolicy(policies[0])
	}
	return &CausalSoDGraph{
		actors: make(map[string]ActorIdentity),
		stages: make(map[string]StageArtifactEvent),
		policy: pol,
		dirty:  true,
	}
}

// NewCausalSoDGraph constructs a CausalSoDGraph from initial actors, stages,
// and SubLease edges and validates the initial plan fail-closed.
func NewCausalSoDGraph(actors []ActorIdentity, stages []StageArtifactEvent, edges []SubLeaseEdge, policies ...CausalSoDPolicy) (*CausalSoDGraph, error) {
	g := NewEmptyCausalSoDGraph(policies...)
	for _, a := range actors {
		if err := g.RegisterActor(a); err != nil {
			return nil, err
		}
	}
	for _, st := range stages {
		if err := g.AddStage(st); err != nil {
			return nil, err
		}
	}
	for _, edge := range edges {
		if err := g.AddSubLeaseEdge(edge); err != nil {
			return nil, err
		}
	}
	if err := g.Validate(); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *CausalSoDGraph) initLocked() {
	if g.actors == nil {
		g.actors = make(map[string]ActorIdentity)
	}
	if g.stages == nil {
		g.stages = make(map[string]StageArtifactEvent)
	}
}

func (g *CausalSoDGraph) snapshotInputsLocked() ([]ActorIdentity, []StageArtifactEvent, []SubLeaseEdge) {
	actors := make([]ActorIdentity, 0, len(g.actorOrd))
	for _, id := range g.actorOrd {
		actors = append(actors, cloneActorIdentity(g.actors[id]))
	}
	stages := make([]StageArtifactEvent, 0, len(g.stageOrd))
	for _, sid := range g.stageOrd {
		stages = append(stages, cloneStageArtifactEvent(g.stages[sid]))
	}
	edges := slices.Clone(g.edges)
	return actors, stages, edges
}

func (g *CausalSoDGraph) ensureCompiledLocked() (*compiledCausalSoD, error) {
	g.initLocked()
	if !g.dirty && g.compiled != nil {
		return g.compiled, nil
	}
	actors, stages, edges := g.snapshotInputsLocked()
	c, err := compileCausalSoDInternal(actors, stages, edges, cloneCausalSoDPolicy(g.policy), false)
	if err != nil {
		return nil, err
	}
	g.compiled = c
	g.dirty = false
	return c, nil
}

// SetPolicy updates the graph's enforcement policy and forces recompilation.
func (g *CausalSoDGraph) SetPolicy(policy CausalSoDPolicy) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	g.policy = cloneCausalSoDPolicy(policy)
	g.dirty = true
}

// RegisterActor adds an ActorIdentity to the graph.
func (g *CausalSoDGraph) RegisterActor(actor ActorIdentity) error {
	if err := validateActorIdentity(actor); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	if _, dup := g.actors[actor.ID]; dup {
		return newCausalErr("", actor.ID, "", "actor already registered", ErrCausalSoDViolation)
	}
	if len(actor.PubKey) > 0 {
		for _, existing := range g.actors {
			if bytes.Equal(existing.PubKey, actor.PubKey) {
				return newCausalErr("", actor.ID, "", fmt.Sprintf("duplicate Ed25519 public key shared with %q", existing.ID), ErrCausalSoDViolation)
			}
		}
	}
	g.actors[actor.ID] = cloneActorIdentity(actor)
	g.actorOrd = append(g.actorOrd, actor.ID)
	g.dirty = true
	return nil
}

// AddSubLeaseEdge records a SubLease delegation edge in the graph.
func (g *CausalSoDGraph) AddSubLeaseEdge(edge SubLeaseEdge) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	if _, ok := g.actors[edge.ChildActorID]; !ok {
		return newCausalErr(edge.StageID, edge.ChildActorID, StageRoleDelegator, "unknown child actor in sublease edge", ErrCausalSoDViolation)
	}
	if _, ok := g.actors[edge.DelegatorActorID]; !ok {
		return newCausalErr(edge.StageID, edge.DelegatorActorID, StageRoleDelegator, "unknown delegator actor in sublease edge", ErrCausalSoDViolation)
	}
	if edge.StageID != "" {
		if _, ok := g.stages[edge.StageID]; !ok {
			return newCausalErr(edge.StageID, edge.ChildActorID, StageRoleDelegator, "unknown stage in sublease edge", ErrCausalSoDViolation)
		}
	}
	g.edges = append(g.edges, edge)
	g.dirty = true
	return nil
}

// AddStage registers a StageArtifactEvent in the graph without checking
// downstream invariants prematurely (use Validate or AdmitStageAction to enforce).
func (g *CausalSoDGraph) AddStage(stage StageArtifactEvent) error {
	if !validCausalID(stage.StageID) || stage.Generation < 0 || !validCausalOptField(stage.ArtifactLineageID) {
		return newCausalErr(stage.StageID, stage.WorkerID, "", "invalid stage fields", ErrCausalSoDViolation)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	if _, dup := g.stages[stage.StageID]; dup {
		return newCausalErr(stage.StageID, "", "", "stage already exists", ErrCausalSoDViolation)
	}
	g.stages[stage.StageID] = cloneStageArtifactEvent(stage)
	g.stageOrd = append(g.stageOrd, stage.StageID)
	g.dirty = true
	return nil
}

// CausalWriters computes and returns the sorted transitive closure of
// CausalWriters(stageID): direct WorkerID (+ propagating lineage), all ancestor
// SubLease delegators, and full ForkRootConvID / ForkSourceConvID taint closure.
func (g *CausalSoDGraph) CausalWriters(stageID string) ([]string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	c, err := g.ensureCompiledLocked()
	if err != nil {
		return nil, err
	}
	sIdx, ok := c.stageIdx[stageID]
	if !ok {
		return nil, newCausalErr(stageID, "", "", "unknown stage", ErrCausalSoDViolation)
	}
	return c.causalWriterIDs(sIdx), nil
}

// AreForkTainted reports whether actorA and actorB belong to the same
// ForkRootConvID / ForkSourceConvID / LatentTaintID equivalence class.
func (g *CausalSoDGraph) AreForkTainted(actorA, actorB string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	c, err := g.ensureCompiledLocked()
	if err != nil {
		return false
	}
	idxA, okA := c.actorIdx[actorA]
	idxB, okB := c.actorIdx[actorB]
	if !okA || !okB {
		return false
	}
	return c.actorClass[idxA] == c.actorClass[idxB]
}

// RecordLatentTaint attaches taintID to both registered actors (idempotently),
// placing them in the same latent-state taint equivalence class without checking
// downstream invariants prematurely (use Validate or AdmitStageAction to enforce).
func (g *CausalSoDGraph) RecordLatentTaint(actorA, actorB, taintID string) error {
	if !validCausalID(taintID) {
		return newCausalErr("", actorA, "", "invalid latent taint ID", ErrCausalSoDViolation, ErrLatentTaintViolation)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	a, okA := g.actors[actorA]
	if !okA {
		return newCausalErr("", actorA, "", "unregistered actor in latent taint record", ErrCausalSoDViolation, ErrLatentTaintViolation)
	}
	b, okB := g.actors[actorB]
	if !okB {
		return newCausalErr("", actorB, "", "unregistered actor in latent taint record", ErrCausalSoDViolation, ErrLatentTaintViolation)
	}
	addA := !slices.Contains(a.LatentTaintIDs, taintID)
	addB := actorA != actorB && !slices.Contains(b.LatentTaintIDs, taintID)
	if addA && len(a.LatentTaintIDs) >= maxActorLatentTaintIDs {
		return newCausalErr("", actorA, "", fmt.Sprintf("latent taint ID limit reached (%d)", maxActorLatentTaintIDs), ErrCausalSoDViolation, ErrLatentTaintViolation)
	}
	if addB && len(b.LatentTaintIDs) >= maxActorLatentTaintIDs {
		return newCausalErr("", actorB, "", fmt.Sprintf("latent taint ID limit reached (%d)", maxActorLatentTaintIDs), ErrCausalSoDViolation, ErrLatentTaintViolation)
	}
	if addA {
		a.LatentTaintIDs = append(slices.Clone(a.LatentTaintIDs), taintID)
		g.actors[actorA] = a
		g.dirty = true
	}
	if addB {
		b.LatentTaintIDs = append(slices.Clone(b.LatentTaintIDs), taintID)
		g.actors[actorB] = b
		g.dirty = true
	}
	return nil
}

// AreLatentTainted reports whether actorA and actorB are linked directly or
// transitively via shared LatentTaintIDs (excluding plain conversation forks).
func (g *CausalSoDGraph) AreLatentTainted(actorA, actorB string) bool {
	if actorA == actorB {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	c, err := g.ensureCompiledLocked()
	if err != nil || len(c.latentOnlyClass) == 0 {
		return false
	}
	idxA, okA := c.actorIdx[actorA]
	idxB, okB := c.actorIdx[actorB]
	if !okA || !okB {
		return false
	}
	return c.latentOnlyClass[idxA] == c.latentOnlyClass[idxB]
}

// AuthorizeRemediationTransition verifies auth against fromStageID, attaches
// auth to target, sets target.WorkerID to auth.AuthorizedWorkerID, permanently
// strips auth.AuthorizedWorkerID (and any CausalWriters(target)) from
// target.Reviewers ∪ target.Deciders, adds target to the graph if absent (or
// updates it if present), and validates the fresh-witness & SoD invariants.
func (g *CausalSoDGraph) AuthorizeRemediationTransition(fromStageID string, target *StageArtifactEvent, auth RemediationAuthorization) error {
	if target == nil {
		return newCausalErr("", auth.AuthorizedWorkerID, StageRoleWorker, "nil target stage", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()

	if _, ok := g.stages[fromStageID]; !ok {
		return newCausalErr(target.StageID, auth.AuthorizedWorkerID, StageRoleWorker, fmt.Sprintf("unknown source stage %q", fromStageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if auth.FromStageID != fromStageID {
		return newCausalErr(target.StageID, auth.AuthorizedWorkerID, StageRoleWorker, fmt.Sprintf("auth from_stage_id %q != %q", auth.FromStageID, fromStageID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if target.WorkerID != "" && target.WorkerID != auth.AuthorizedWorkerID {
		return newCausalErr(target.StageID, target.WorkerID, StageRoleWorker, fmt.Sprintf("target worker %q conflicts with authorized_worker_id %q", target.WorkerID, auth.AuthorizedWorkerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	cand := cloneStageArtifactEvent(*target)
	cand.WorkerID = auth.AuthorizedWorkerID
	if len(cand.ParentStageIDs) == 0 {
		cand.ParentStageIDs = []string{fromStageID}
	}
	authCopy := cloneRemediationAuth(&auth)
	cand.RemediationAuth = authCopy

	// Permanently strip w from Reviewers(e2) ∪ Deciders(e2).
	hadReviewers := len(cand.Reviewers) > 0
	w := auth.AuthorizedWorkerID
	cand.Reviewers = slices.DeleteFunc(cand.Reviewers, func(id string) bool { return id == w })
	cand.Deciders = slices.DeleteFunc(cand.Deciders, func(id string) bool { return id == w })
	if hadReviewers && len(cand.Reviewers) == 0 {
		return newCausalErr(cand.StageID, w, StageRoleReviewer, "stripping authorized remediator left zero fresh reviewers", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}

	// Stage candidate non-destructively, compile, and verify before committing.
	actors, stages, edges := g.snapshotInputsLocked()
	replaced := false
	for i := range stages {
		if stages[i].StageID == cand.StageID {
			stages[i] = cloneStageArtifactEvent(cand)
			replaced = true
			break
		}
	}
	if !replaced {
		stages = append(stages, cloneStageArtifactEvent(cand))
	}
	c, err := compileCausalSoDInternal(actors, stages, edges, cloneCausalSoDPolicy(g.policy), false)
	if err != nil {
		return err
	}
	if err := c.verifyAll(false); err != nil {
		return err
	}

	// Commit verified state.
	if !replaced {
		g.stageOrd = append(g.stageOrd, cand.StageID)
	}
	g.stages[cand.StageID] = cloneStageArtifactEvent(cand)
	g.compiled = c
	g.dirty = false
	*target = cloneStageArtifactEvent(cand)
	return nil
}

// Validate checks the full graph against Blueprint §7.5 in O(|E|*|P|) time.
func (g *CausalSoDGraph) Validate() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	c, err := g.ensureCompiledLocked()
	if err != nil {
		return err
	}
	return c.verifyAll(true)
}

// ExportProofBundle exports an immutable CausalSoDProofBundle snapshot of the
// graph for offline verification.
func (g *CausalSoDGraph) ExportProofBundle() (CausalSoDProofBundle, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	actors, stages, edges := g.snapshotInputsLocked()
	return CausalSoDProofBundle{
		Actors: actors,
		Stages: stages,
		Edges:  edges,
		Policy: cloneCausalSoDPolicy(g.policy),
	}, nil
}

func normalizeStageActionRole(role string) (StageActionRole, bool) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "worker", "work", "remediator":
		return StageRoleWorker, true
	case "reviewer", "review", "witness":
		return StageRoleReviewer, true
	case "blocking_dissenter", "blocking_dissent", "dissenter", "dissent":
		return StageRoleBlockingDissenter, true
	case "decider", "decide":
		return StageRoleDecider, true
	case "delegator", "delegate":
		return StageRoleDelegator, true
	default:
		return "", false
	}
}

// RecordBlockingDissent atomically records actorID as a blocking dissenting
// reviewer on stageID and validates the full DAG fail-closed without mutating
// state on rejection. If actorID is not yet in stage.Reviewers, it is added
// alongside BlockingDissenters so Blueprint §7.5 Causal Stage-Scoped SoD and
// Anti-Dissent-to-Seize-Remediation invariants apply immediately.
func (g *CausalSoDGraph) RecordBlockingDissent(stageID, actorID string) error {
	return g.AdmitStageAction(stageID, actorID, StageRoleBlockingDissenter)
}

// AdmitStageAction performs dynamic admission enforcement for actorID acting in
// role ("worker", "reviewer", "blocking_dissenter", "decider", "delegator") on
// stageID. It returns typed ErrCausalSoDViolation, ErrForkTaintViolation, or
// ErrDissentSeizeViolation errors fail-closed without mutating state on rejection.
func (g *CausalSoDGraph) AdmitStageAction(stageID, actorID, role string) error {
	normRole, ok := normalizeStageActionRole(role)
	if !ok {
		return newCausalErr(stageID, actorID, role, fmt.Sprintf("unknown stage action role %q", role), ErrCausalSoDViolation)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()

	if _, ok := g.actors[actorID]; !ok {
		return newCausalErr(stageID, actorID, string(normRole), "unregistered actor", ErrCausalSoDViolation)
	}
	orig, ok := g.stages[stageID]
	if !ok {
		return newCausalErr(stageID, actorID, string(normRole), "unknown stage", ErrCausalSoDViolation)
	}

	if g.compiled != nil && !g.dirty && g.compiled.baseVerified && !g.compiled.hasAnyRemOrDis {
		if err, handled := g.admitIncrementalLocked(stageID, actorID, normRole, orig); handled {
			return err
		}
	}

	cand := cloneStageArtifactEvent(orig)
	switch normRole {
	case StageRoleWorker:
		if cand.WorkerID == "" {
			cand.WorkerID = actorID
		} else if cand.WorkerID != actorID {
			if cand.RemediationAuth != nil && cand.RemediationAuth.AuthorizedWorkerID != actorID {
				return newCausalErr(stageID, actorID, string(normRole), fmt.Sprintf("worker %q conflicts with authorized_worker_id %q", actorID, cand.RemediationAuth.AuthorizedWorkerID), ErrCausalSoDViolation, ErrDissentSeizeViolation)
			}
			// Additional co-worker / sub-actor must still satisfy SoD & dissent checks.
			if !slices.Contains(cand.DelegatorChain, actorID) {
				cand.DelegatorChain = append(cand.DelegatorChain, actorID)
			}
		}
	case StageRoleDelegator:
		if !slices.Contains(cand.DelegatorChain, actorID) {
			cand.DelegatorChain = append(cand.DelegatorChain, actorID)
		}
	case StageRoleReviewer:
		if cand.RemediationAuth != nil && cand.RemediationAuth.AuthorizedWorkerID == actorID {
			return newCausalErr(stageID, actorID, string(normRole), "authorized remediator is permanently stripped from Reviewers", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if !slices.Contains(cand.Reviewers, actorID) {
			cand.Reviewers = append(cand.Reviewers, actorID)
		}
	case StageRoleBlockingDissenter:
		if cand.RemediationAuth != nil && cand.RemediationAuth.AuthorizedWorkerID == actorID {
			return newCausalErr(stageID, actorID, string(normRole), "authorized remediator is permanently stripped from Reviewers", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if !slices.Contains(cand.Reviewers, actorID) {
			cand.Reviewers = append(cand.Reviewers, actorID)
		}
		if !slices.Contains(cand.BlockingDissenters, actorID) {
			cand.BlockingDissenters = append(cand.BlockingDissenters, actorID)
		}
	case StageRoleDecider:
		if cand.RemediationAuth != nil && cand.RemediationAuth.AuthorizedWorkerID == actorID {
			return newCausalErr(stageID, actorID, string(normRole), "authorized remediator is permanently stripped from Deciders", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if !slices.Contains(cand.Deciders, actorID) {
			cand.Deciders = append(cand.Deciders, actorID)
		}
	}

	// Validate candidate stage transition across full compiled DAG.
	actors, stages, edges := g.snapshotInputsLocked()
	for i := range stages {
		if stages[i].StageID == stageID {
			stages[i] = cloneStageArtifactEvent(cand)
			break
		}
	}
	c, err := compileCausalSoDInternal(actors, stages, edges, cloneCausalSoDPolicy(g.policy), false)
	if err != nil {
		return err
	}
	if err := c.verifyAll(false); err != nil {
		return err
	}

	g.stages[stageID] = cand
	g.compiled = c
	g.dirty = false
	return nil
}

func (g *CausalSoDGraph) admitIncrementalLocked(stageID, actorID string, normRole StageActionRole, orig StageArtifactEvent) (error, bool) {
	c := g.compiled
	aIdx, okA := c.actorIdx[actorID]
	sIdx, okS := c.stageIdx[stageID]
	if !okA || !okS {
		return nil, false
	}

	switch normRole {
	case StageRoleReviewer:
		if c.isCausalWriter(sIdx, aIdx) {
			if c.isBaseWriter(sIdx, aIdx) {
				return newCausalErr(stageID, actorID, StageRoleReviewer, "reviewer is in CausalWriters(stage)", ErrCausalSoDViolation), true
			}
			return c.taintClassErr(stageID, actorID, StageRoleReviewer, "reviewer", sIdx, aIdx), true
		}
		if c.policy.RequireCrossFamilyAllStages {
			if err := c.checkCrossFamilyActor(sIdx, actorID, false); err != nil {
				return err, true
			}
		}
		if !slices.Contains(orig.Reviewers, actorID) {
			updated := cloneStageArtifactEvent(orig)
			updated.Reviewers = append(updated.Reviewers, actorID)
			g.stages[stageID] = updated
			c.stages[sIdx].Reviewers = slices.Clone(updated.Reviewers)
			bitsetSet(c.row(c.reviewersMask, sIdx), aIdx)
		}
		return nil, true

	case StageRoleDecider:
		if c.isCausalWriter(sIdx, aIdx) {
			if c.isBaseWriter(sIdx, aIdx) {
				return newCausalErr(stageID, actorID, StageRoleDecider, "decider is in CausalWriters(stage)", ErrCausalSoDViolation), true
			}
			return c.taintClassErr(stageID, actorID, StageRoleDecider, "decider", sIdx, aIdx), true
		}
		if !slices.Contains(orig.Deciders, actorID) {
			updated := cloneStageArtifactEvent(orig)
			updated.Deciders = append(updated.Deciders, actorID)
			g.stages[stageID] = updated
			c.stages[sIdx].Deciders = slices.Clone(updated.Deciders)
		}
		return nil, true

	case StageRoleWorker, StageRoleDelegator:
		if c.hasSubleases {
			return nil, false
		}
		settingWorker := normRole == StageRoleWorker && orig.WorkerID == ""
		if settingWorker && c.policy.RequireCrossFamilyAllStages && strings.TrimSpace(c.actors[aIdx].ModelFamily) == "" {
			return newCausalErr(stageID, actorID, StageRoleWorker, "worker missing ModelFamily under cross-family policy", ErrCausalSoDViolation), true
		}

		// Collect sIdx and all downstream stages reachable along taint-propagating / shared-lineage edges.
		affected := make([]int, 1, 4)
		affected[0] = sIdx
		if !c.isBaseWriter(sIdx, aIdx) {
			visited := map[int]bool{sIdx: true}
			for head := 0; head < len(affected); head++ {
				pIdx := affected[head]
				pst := c.stages[pIdx]
				for _, chIdx := range c.children[pIdx] {
					if visited[chIdx] {
						continue
					}
					cst := c.stages[chIdx]
					if pst.TaintPropagating || cst.TaintPropagating || (cst.ArtifactLineageID != "" && cst.ArtifactLineageID == pst.ArtifactLineageID) {
						visited[chIdx] = true
						affected = append(affected, chIdx)
					}
				}
			}
			members := c.classMembers[c.actorClass[aIdx]]
			for _, tIdx := range affected {
				tst := c.stages[tIdx]
				for _, mIdx := range members {
					if c.isReviewer(tIdx, mIdx) {
						if mIdx == aIdx {
							return newCausalErr(tst.StageID, c.actors[mIdx].ID, StageRoleReviewer, "reviewer is in CausalWriters(stage)", ErrCausalSoDViolation), true
						}
						if len(c.forkOnlyClass) > 0 && c.forkOnlyClass[mIdx] != c.forkOnlyClass[aIdx] {
							return newCausalErr(tst.StageID, c.actors[mIdx].ID, StageRoleReviewer, "reviewer shares latent-state taint lineage with CausalWriters(stage)", ErrCausalSoDViolation, ErrForkTaintViolation, ErrLatentTaintViolation), true
						}
						return newCausalErr(tst.StageID, c.actors[mIdx].ID, StageRoleReviewer, "reviewer shares ForkRootConvID / fork lineage with CausalWriters(stage)", ErrCausalSoDViolation, ErrForkTaintViolation), true
					}
					for _, dID := range tst.Deciders {
						if c.actorIdx[dID] == mIdx {
							if mIdx == aIdx {
								return newCausalErr(tst.StageID, dID, StageRoleDecider, "decider is in CausalWriters(stage)", ErrCausalSoDViolation), true
							}
							if len(c.forkOnlyClass) > 0 && c.forkOnlyClass[mIdx] != c.forkOnlyClass[aIdx] {
								return newCausalErr(tst.StageID, dID, StageRoleDecider, "decider shares latent-state taint lineage with CausalWriters(stage)", ErrCausalSoDViolation, ErrForkTaintViolation, ErrLatentTaintViolation), true
							}
							return newCausalErr(tst.StageID, dID, StageRoleDecider, "decider shares ForkRootConvID / fork lineage with CausalWriters(stage)", ErrCausalSoDViolation, ErrForkTaintViolation), true
						}
					}
				}
				if c.policy.RequireCrossFamilyAllStages && len(tst.Reviewers) > 0 {
					for _, mIdx := range members {
						mFam := strings.TrimSpace(c.actors[mIdx].ModelFamily)
						if mFam == "" {
							continue
						}
						for _, rID := range tst.Reviewers {
							rIdx := c.actorIdx[rID]
							rFam := strings.TrimSpace(c.actors[rIdx].ModelFamily)
							if rFam != "" && strings.EqualFold(mFam, rFam) {
								return newCausalErr(tst.StageID, rID, StageRoleReviewer, fmt.Sprintf("reviewer model family %q collides with CausalWriters", c.actors[rIdx].ModelFamily), ErrCausalSoDViolation), true
							}
						}
					}
				}
			}
			for _, tIdx := range affected {
				bitsetSet(c.row(c.baseWriters, tIdx), aIdx)
				for _, mIdx := range members {
					bitsetSet(c.row(c.causalWriters, tIdx), mIdx)
				}
				c.causalListCache[tIdx] = nil
			}
		}

		updated := cloneStageArtifactEvent(orig)
		changed := false
		if normRole == StageRoleWorker {
			if updated.WorkerID == "" {
				updated.WorkerID = actorID
				changed = true
			} else if updated.WorkerID != actorID && !slices.Contains(updated.DelegatorChain, actorID) {
				updated.DelegatorChain = append(updated.DelegatorChain, actorID)
				changed = true
			}
		} else if !slices.Contains(updated.DelegatorChain, actorID) {
			updated.DelegatorChain = append(updated.DelegatorChain, actorID)
			changed = true
		}
		if changed {
			g.stages[stageID] = updated
			c.stages[sIdx].WorkerID = updated.WorkerID
			c.stages[sIdx].DelegatorChain = slices.Clone(updated.DelegatorChain)
		}
		return nil, true
	}

	return nil, false
}
