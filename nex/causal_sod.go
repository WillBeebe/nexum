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

	"github.com/WillBeebe/nexum/v3/nex/internal/sodcore"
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
	ok, err := sodcore.TryValidCausalId(s)
	return err == nil && ok
}

func validCausalOptField(s string) bool {
	ok, err := sodcore.TryValidCausalOptField(s)
	return err == nil && ok
}

func mapSoDCoreErr(res sodcore.SoDResult, ferr error, stageID, actorID, role string, fallback ...error) error {
	if ferr != nil {
		return newCausalErr(stageID, actorID, role, ferr.Error(), fallback...)
	}
	if res.Ok {
		return nil
	}
	m := res.KindMask
	if m&16 != 0 {
		if m&32 != 0 {
			return fmt.Errorf("%w: %w (code %d)", ErrProtocolV3SoD, ErrSoDPolicyMismatchV3, res.DetailCode)
		}
		if m&64 != 0 {
			return fmt.Errorf("%w: %w", ErrProtocolV3SoD, ErrSoDContextMissingV3)
		}
	}
	switch m {
	case 128:
		return ErrProtocolV3Review
	case 256:
		return ErrProtocolV3Stage
	case 512:
		return ErrProtocolV3Signature
	case 1024:
		return ErrProtocolV3Transcript
	case 2048:
		return ErrProtocolV3Transition
	}
	var kinds []error
	if m&1 != 0 {
		kinds = append(kinds, ErrCausalSoDViolation)
	}
	if m&8 != 0 {
		kinds = append(kinds, ErrDissentSeizeViolation)
	}
	if m&2 != 0 {
		kinds = append(kinds, ErrForkTaintViolation)
	}
	if m&4 != 0 {
		kinds = append(kinds, ErrLatentTaintViolation)
	}
	if len(kinds) == 0 {
		kinds = fallback
	}
	return newCausalErr(stageID, actorID, role, fmt.Sprintf("causal SoD check failed (code %d)", res.DetailCode), kinds...)
}

func validateActorIdentity(a ActorIdentity) error {
	allLatentValid := true
	for _, tid := range a.LatentTaintIDs {
		if !validCausalID(tid) {
			allLatentValid = false
			break
		}
	}
	res, ferr := sodcore.TryValidateActorIdentity(sodcore.ActorIdentityReq{
		IdValid:           validCausalID(a.ID),
		PubKeyLen:         int64(len(a.PubKey)),
		ModelFamilyValid:  validCausalOptField(a.ModelFamily),
		ConvIdValid:       validCausalOptField(a.ConvID),
		ForkSourceValid:   validCausalOptField(a.ForkSourceConvID),
		ForkRootValid:     validCausalOptField(a.ForkRootConvID),
		LatentTaintCount:  int64(len(a.LatentTaintIDs)),
		AllLatentIdsValid: allLatentValid,
	})
	return mapSoDCoreErr(res, ferr, "", a.ID, "", ErrCausalSoDViolation)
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
		cp.Bundle = cloneV3AccordExportBundle(in.AccordProof.Bundle)
		cp.Task = cloneTaskSpec(in.AccordProof.Task)
		out.AccordProof = &cp
	}
	return &out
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
	kindStr, kindTooLong := streamClipUTF8(auth.Kind, 32)
	res, ferr := sodcore.TryValidateRemediationAuthShape(sodcore.RemAuthShapeReq{
		TargetValid:     validCausalID(auth.TargetStageID),
		FromValid:       validCausalID(auth.FromStageID),
		WorkerValid:     validCausalID(auth.AuthorizedWorkerID),
		AuthorizerValid: validCausalID(auth.AuthorizerID),
		CommitHashValid: validCausalOptField(auth.AccordCommitHash),
		TargetEqFrom:    auth.TargetStageID == auth.FromStageID,
		Kind:            kindStr,
		KindTooLong:     kindTooLong,
		CommitHashEmpty: auth.AccordCommitHash == "",
		PubKeyLen:       int64(len(auth.AuthorizerPub)),
	})
	if err := mapSoDCoreErr(res, ferr, auth.TargetStageID, auth.AuthorizedWorkerID, "", ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(remediationAuthCanonicalPayload{
		TargetStageID: auth.TargetStageID, FromStageID: auth.FromStageID,
		AuthorizedWorkerID: auth.AuthorizedWorkerID, Kind: auth.Kind,
		AuthorizerID: auth.AuthorizerID, AuthorizerPubHex: hex.EncodeToString(auth.AuthorizerPub),
		AccordCommitHash: auth.AccordCommitHash,
	})
	if err != nil {
		return nil, newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", err.Error(), ErrCausalSoDViolation, ErrDissentSeizeViolation)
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

func isDesignatedCoordinatorID(id string) bool {
	ok, err := sodcore.TryIsDesignatedCoordinator(id, false)
	return err == nil && ok
}

func isDesignatedCoordinatorActor(a ActorIdentity) bool {
	ok, err := sodcore.TryIsDesignatedCoordinator(a.ID, a.IsCoordinator)
	return err == nil && ok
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
	trustedPinned, okTrusted := policy.TrustedAuthorizers[auth.AuthorizerID]
	regPub, okReg := actorPubs[auth.AuthorizerID]
	coordPinned, okCoord := coordPubs[auth.AuthorizerID]
	res, ferr := sodcore.TryCheckRemediationAuthVerify(sodcore.RemAuthVerifyReq{
		Mode:                  0,
		SelfAuth:              auth.AuthorizerID == auth.AuthorizedWorkerID,
		SigLen:                int64(len(auth.Signature)),
		AuthorizerTainted:     taint.taintedActorIDs[auth.AuthorizerID] || taint.taintedPubs[string(auth.AuthorizerPub)],
		HasTrustedAuthorizers: len(policy.TrustedAuthorizers) > 0,
		TrustedMatch:          okTrusted && len(trustedPinned) == ed25519.PublicKeySize && bytes.Equal(trustedPinned, auth.AuthorizerPub),
		RegPubConflict:        okReg && len(regPub) > 0 && !bytes.Equal(regPub, auth.AuthorizerPub),
		IsAccordKind:          auth.Kind == "accord",
		CoordMatch:            okCoord && len(coordPinned) == ed25519.PublicKeySize && bytes.Equal(coordPinned, auth.AuthorizerPub),
		RegMatch:              !okCoord && okReg && len(regPub) == ed25519.PublicKeySize && bytes.Equal(regPub, auth.AuthorizerPub),
		AccordAuthorityMatch:  auth.AccordProof != nil && bytes.Equal(auth.AccordProof.Task.Authority.Signing, auth.AuthorizerPub),
	})
	if err := mapSoDCoreErr(res, ferr, auth.TargetStageID, auth.AuthorizedWorkerID, "", ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
		return err
	}
	if !ed25519.Verify(auth.AuthorizerPub, msg, auth.Signature) {
		return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", "invalid Ed25519 signature on remediation authorization", ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	if auth.Kind == "accord" {
		if auth.AccordProof == nil {
			res2, ferr2 := sodcore.TryCheckRemediationAuthVerify(sodcore.RemAuthVerifyReq{Mode: 1, HasAccordProof: false})
			return mapSoDCoreErr(res2, ferr2, auth.TargetStageID, auth.AuthorizedWorkerID, "", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		if _, err := AuthorizeTaskFromV3Accord(auth.AccordProof.Bundle, auth.AccordProof.ExpectedAccordID, auth.AccordProof.ExpectedHead, TrustedSoDContextV3{}, auth.AccordProof.Task); err != nil {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("accord remediation proof failed: %v", err), ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		verified, err := VerifyV3AccordBundle(auth.AccordProof.Bundle, auth.AccordProof.ExpectedAccordID, auth.AccordProof.ExpectedHead, TrustedSoDContextV3{})
		if err != nil {
			return newCausalErr(auth.TargetStageID, auth.AuthorizedWorkerID, "", fmt.Sprintf("accord remediation verify failed: %v", err), ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
		commitMatch := auth.AccordCommitHash == auth.AccordProof.ExpectedHead || auth.AccordCommitHash == auth.AccordProof.Task.ID()
		res2, ferr2 := sodcore.TryCheckRemediationAuthVerify(sodcore.RemAuthVerifyReq{
			Mode: 1, HasAccordProof: true, AccordCommitMatch: commitMatch,
		})
		if err := mapSoDCoreErr(res2, ferr2, auth.TargetStageID, auth.AuthorizedWorkerID, "", ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
			return err
		}
		if err := verifyAccordVoterIndependence(auth, verified, policy, actorPubs, taint); err != nil {
			return err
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
	ok, err := sodcore.TryIsActorForked(a.ConvID, a.ForkSourceConvID, a.ForkRootConvID)
	if err != nil {
		return a.ForkSourceConvID != "" || (a.ForkRootConvID != "" && a.ForkRootConvID != a.ConvID)
	}
	return ok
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

func (c *compiledCausalSoD) checkActorOverlap(stageID, actorID, role string, sIdx, aIdx int) error {
	causal := c.row(c.causalWriters, sIdx)
	if !bitsetGet(causal, aIdx) {
		return nil
	}
	inBase := bitsetGet(c.row(c.baseWriters, sIdx), aIdx)
	forkLinked := true
	if !inBase && len(c.forkOnlyClass) > 0 {
		fCls := c.forkOnlyClass[aIdx]
		base := c.row(c.baseWriters, sIdx)
		forkLinked = false
		for _, mIdx := range c.classMembers[c.actorClass[aIdx]] {
			if bitsetGet(base, mIdx) && c.forkOnlyClass[mIdx] == fCls {
				forkLinked = true
				break
			}
		}
	}
	res, ferr := sodcore.TryClassifyRoleOverlap(true, inBase, len(c.forkOnlyClass) > 0, forkLinked)
	return mapSoDCoreErr(res, ferr, stageID, actorID, role, ErrCausalSoDViolation)
}

func (c *compiledCausalSoD) verifyStageRoleDisjoint(sIdx int, checkDissenters bool) error {
	st := c.stages[sIdx]
	for _, rID := range st.Reviewers {
		if err := c.checkActorOverlap(st.StageID, rID, StageRoleReviewer, sIdx, c.actorIdx[rID]); err != nil {
			return err
		}
	}
	for _, dID := range st.Deciders {
		if err := c.checkActorOverlap(st.StageID, dID, StageRoleDecider, sIdx, c.actorIdx[dID]); err != nil {
			return err
		}
	}
	if checkDissenters {
		for _, disID := range st.BlockingDissenters {
			if err := c.checkActorOverlap(st.StageID, disID, StageRoleReviewer, sIdx, c.actorIdx[disID]); err != nil {
				return err
			}
		}
	}
	if c.policy.RequireCrossFamilyAllStages {
		return c.checkCrossFamily(sIdx, st.Reviewers, false)
	}
	return nil
}

func (c *compiledCausalSoD) verifyAll(requireRemediationReviewers bool) error {
	if !c.hasAnyRemOrDis {
		for _, sIdx := range c.topoOrder {
			if err := c.verifyStageRoleDisjoint(sIdx, false); err != nil {
				return err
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
		if err := c.verifyStageRoleDisjoint(sIdx, true); err != nil {
			return err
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
	ok, err := sodcore.TryStageGenBlocksSeize(
		c.isAncestorStage(dissentStageIdx, stageIdx),
		int64(c.stages[stageIdx].Generation),
		int64(c.stages[dissentStageIdx].Generation),
	)
	return err != nil || ok
}

func (c *compiledCausalSoD) hasBlockingOtherDissent(sIdx, aIdx, skipSrc int, ancRem map[remediatedKey]bool, dissentStagesByActor [][]int) bool {
	for _, srcIdx := range dissentStagesByActor[aIdx] {
		if srcIdx == sIdx || srcIdx == skipSrc || ancRem[remediatedKey{actorIdx: aIdx, fromStageIdx: srcIdx}] {
			continue
		}
		if c.stageGenerationBlocksSeize(sIdx, srcIdx) {
			return true
		}
	}
	return false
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

	if st.RemediationAuth == nil {
		for wIdx, w := range causal {
			for w != 0 {
				aIdx := (wIdx << 6) + bits.TrailingZeros64(w)
				w &= w - 1
				srcIdx := -1
				if ancDis != nil {
					srcIdx = int(ancDis[aIdx])
				}
				res, ferr := sodcore.TryCheckRemediationD2Actor(sodcore.RemD2ActorReq{
					HasAuth:             false,
					AncDisSet:           srcIdx != -1,
					AncDisMulti:         srcIdx == multiDissentSentinel,
					HasBlockingOtherSrc: c.hasBlockingOtherDissent(sIdx, aIdx, -1, ancRem, dissentStagesByActor),
				})
				if err := mapSoDCoreErr(res, ferr, st.StageID, c.actors[aIdx].ID, StageRoleWorker, ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
					return err
				}
			}
		}
		return nil
	}

	auth := *st.RemediationAuth
	fromIdx, okFrom := c.stageIdx[auth.FromStageID]
	var srcStage StageArtifactEvent
	var srcCausal, srcRev, srcDis []uint64
	if okFrom {
		srcStage = c.stages[fromIdx]
		srcCausal = c.row(c.causalWriters, fromIdx)
		srcRev = c.row(c.reviewersMask, fromIdx)
		srcDis = c.row(c.dissentersMask, fromIdx)
	}
	wIdx, okW := c.actorIdx[auth.AuthorizedWorkerID]
	ancDisW := int32(-1)
	if okW && ancDis != nil {
		ancDisW = ancDis[wIdx]
	}
	condARes, ferr := sodcore.TryCheckRemediationCondA(sodcore.RemCondAReq{
		FromExists:     okFrom,
		TargetMatches:  auth.TargetStageID == st.StageID,
		FromMatches:    okFrom && auth.FromStageID == srcStage.StageID,
		HasParents:     len(st.ParentStageIDs) > 0,
		IsAncestor:     okFrom && c.isAncestorStage(sIdx, fromIdx),
		SharesParent:   okFrom && sharesParentStage(st, srcStage),
		StageGen:       int64(st.Generation),
		SrcGen:         int64(srcStage.Generation),
		WorkerMatches:  auth.AuthorizedWorkerID == st.WorkerID,
		WorkerInCausal: okW && bitsetGet(causal, wIdx),
		WorkerInSrcDis: okFrom && okW && bitsetGet(srcDis, wIdx),
		AncDisConflict: ancDisW == multiDissentSentinel || (ancDisW != -1 && int(ancDisW) != fromIdx),
	})
	if err := mapSoDCoreErr(condARes, ferr, st.StageID, st.WorkerID, StageRoleWorker, ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
		return err
	}

	for wordIdx, w := range causal {
		for w != 0 {
			aIdx := (wordIdx << 6) + bits.TrailingZeros64(w)
			w &= w - 1
			isAuthW := aIdx == wIdx
			skipSrc := -1
			role := StageRoleDelegator
			if isAuthW {
				skipSrc = fromIdx
				role = StageRoleWorker
			}
			d2Res, ferr := sodcore.TryCheckRemediationD2Actor(sodcore.RemD2ActorReq{
				HasAuth:             true,
				IsAuthWorker:        isAuthW,
				InSrcDis:            bitsetGet(srcDis, aIdx),
				AncDisSet:           ancDis != nil && ancDis[aIdx] != -1,
				HasBlockingOtherSrc: c.hasBlockingOtherDissent(sIdx, aIdx, skipSrc, ancRem, dissentStagesByActor),
			})
			if err := mapSoDCoreErr(d2Res, ferr, st.StageID, c.actors[aIdx].ID, role, ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
				return err
			}
		}
	}

	bannedClasses := make(map[int]bool, len(srcStage.Reviewers)+len(srcStage.BlockingDissenters)+2)
	bannedClasses[c.actorClass[wIdx]] = true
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
			aIdx := (wordIdx << 6) + bits.TrailingZeros64(comb)
			bannedClasses[c.actorClass[aIdx]] = true
			recordTainted(aIdx)
			comb &= comb - 1
		}
	}
	for cls := range bannedClasses {
		for _, aIdx := range c.classMembers[cls] {
			recordTainted(aIdx)
		}
	}

	if authActorIdx, ok := c.actorIdx[auth.AuthorizerID]; ok {
		if bitsetGet(srcCausal, authActorIdx) || bitsetGet(causal, authActorIdx) || bitsetGet(srcRev, authActorIdx) || bitsetGet(srcDis, authActorIdx) || bannedClasses[c.actorClass[authActorIdx]] {
			return newCausalErr(st.StageID, auth.AuthorizerID, "", "remediation authorizer cannot be tainted", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
	}
	if err := verifyRemediationAuthorizationInternal(auth, c.policy, c.coordPubs, c.actorPubs, taint); err != nil {
		return err
	}

	for _, rID := range st.Reviewers {
		if rID == auth.AuthorizedWorkerID {
			return newCausalErr(st.StageID, rID, StageRoleReviewer, "authorized remediator cannot review remediation stage", ErrCausalSoDViolation, ErrDissentSeizeViolation)
		}
	}
	for _, dID := range st.Deciders {
		dIdx := c.actorIdx[dID]
		res, ferr := sodcore.TryCheckRemediationOversight(sodcore.RemOversightReq{
			Mode: 1, IsAuthWorker: dID == auth.AuthorizedWorkerID,
			InCausal: bitsetGet(causal, dIdx), InBase: c.isBaseWriter(sIdx, dIdx),
			InSrcCausal: bitsetGet(srcCausal, dIdx), InSrcDis: bitsetGet(srcDis, dIdx),
			InBannedClass: bannedClasses[c.actorClass[dIdx]],
		})
		if err := mapSoDCoreErr(res, ferr, st.StageID, dID, StageRoleDecider, ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
			return err
		}
	}
	if res, ferr := sodcore.TryCheckRemediationOversight(sodcore.RemOversightReq{
		Mode: 0, RequireReviewers: requireReviewers,
		DeciderCount: int64(len(st.Deciders)), ReviewerCount: int64(len(st.Reviewers)),
	}); mapSoDCoreErr(res, ferr, st.StageID, "", StageRoleReviewer, ErrCausalSoDViolation, ErrDissentSeizeViolation) != nil {
		return mapSoDCoreErr(res, ferr, st.StageID, "", StageRoleReviewer, ErrCausalSoDViolation, ErrDissentSeizeViolation)
	}
	for _, rID := range st.Reviewers {
		rIdx := c.actorIdx[rID]
		rActor := c.actors[rIdx]
		res, ferr := sodcore.TryCheckRemediationOversight(sodcore.RemOversightReq{
			Mode: 2, IsAuthWorker: rID == auth.AuthorizedWorkerID,
			InSrcCausal: bitsetGet(srcCausal, rIdx), InSrcRev: bitsetGet(srcRev, rIdx),
			InSrcDis: bitsetGet(srcDis, rIdx), InBannedClass: bannedClasses[c.actorClass[rIdx]],
			IsForked: isActorForked(rActor), IsLatentTainted: isActorLatentTainted(rActor),
		})
		if err := mapSoDCoreErr(res, ferr, st.StageID, rID, StageRoleReviewer, ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
			return err
		}
	}
	if c.policy.RequireCrossFamilyRemediation {
		return c.checkCrossFamily(sIdx, st.Reviewers, true)
	}
	return nil
}

func (c *compiledCausalSoD) checkCrossFamilyActor(sIdx int, rID string, remediation bool) error {
	return c.checkCrossFamily(sIdx, []string{rID}, remediation)
}

func (c *compiledCausalSoD) checkCrossFamily(sIdx int, reviewers []string, remediation bool) error {
	st := c.stages[sIdx]
	hasWorker := st.WorkerID != ""
	workerFamEmpty := hasWorker && strings.TrimSpace(c.actors[c.actorIdx[st.WorkerID]].ModelFamily) == ""
	if len(reviewers) == 0 {
		res, ferr := sodcore.TryCheckCrossFamily(hasWorker, workerFamEmpty, false, false, remediation)
		return mapSoDCoreErr(res, ferr, st.StageID, st.WorkerID, StageRoleWorker, ErrCausalSoDViolation)
	}
	writerFamilies := make(map[string]bool, 4)
	for wordIdx, w := range c.row(c.causalWriters, sIdx) {
		for w != 0 {
			aIdx := (wordIdx << 6) + bits.TrailingZeros64(w)
			w &= w - 1
			if fam := strings.ToLower(strings.TrimSpace(c.actors[aIdx].ModelFamily)); fam != "" {
				writerFamilies[fam] = true
			}
		}
	}
	for _, rID := range reviewers {
		rFam := strings.ToLower(strings.TrimSpace(c.actors[c.actorIdx[rID]].ModelFamily))
		res, ferr := sodcore.TryCheckCrossFamily(hasWorker, workerFamEmpty, rFam == "", rFam != "" && writerFamilies[rFam], remediation)
		if !res.Ok || ferr != nil {
			actor, role := rID, StageRoleReviewer
			if res.DetailCode == 70 {
				actor, role = st.WorkerID, StageRoleWorker
			}
			return mapSoDCoreErr(res, ferr, st.StageID, actor, role, ErrCausalSoDViolation)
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
	g.mu.Lock()
	defer g.mu.Unlock()
	g.initLocked()
	a, okA := g.actors[actorA]
	b, okB := g.actors[actorB]
	plan, ferr := sodcore.TryPlanLatentTaint(sodcore.LatentTaintReq{
		TaintIdValid: validCausalID(taintID),
		HasActorA:    okA, HasActorB: okB, SameActor: actorA == actorB,
		AHasTaint:    okA && slices.Contains(a.LatentTaintIDs, taintID),
		BHasTaint:    okB && slices.Contains(b.LatentTaintIDs, taintID),
		ATaintCount:  int64(len(a.LatentTaintIDs)),
		BTaintCount:  int64(len(b.LatentTaintIDs)),
	})
	if err := mapSoDCoreErr(plan.Res, ferr, "", actorA, "", ErrCausalSoDViolation, ErrLatentTaintViolation); err != nil {
		return err
	}
	if plan.AddA {
		a.LatentTaintIDs = append(slices.Clone(a.LatentTaintIDs), taintID)
		g.actors[actorA] = a
		g.dirty = true
	}
	if plan.AddB {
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

	_, fromExists := g.stages[fromStageID]
	cand := cloneStageArtifactEvent(*target)
	w := auth.AuthorizedWorkerID
	hadReviewers := len(cand.Reviewers) > 0
	cand.Reviewers = slices.DeleteFunc(cand.Reviewers, func(id string) bool { return id == w })
	cand.Deciders = slices.DeleteFunc(cand.Deciders, func(id string) bool { return id == w })
	res, ferr := sodcore.TryCheckRemediationTransitionPre(sodcore.RemTransPreReq{
		FromExists:         fromExists,
		AuthFromMatches:    auth.FromStageID == fromStageID,
		WorkerEmpty:        target.WorkerID == "",
		WorkerMatches:      target.WorkerID == auth.AuthorizedWorkerID,
		HadReviewers:       hadReviewers,
		RemainingReviewers: int64(len(cand.Reviewers)),
	})
	if err := mapSoDCoreErr(res, ferr, target.StageID, w, StageRoleWorker, ErrCausalSoDViolation, ErrDissentSeizeViolation); err != nil {
		return err
	}
	cand.WorkerID = w
	if len(cand.ParentStageIDs) == 0 {
		cand.ParentStageIDs = []string{fromStageID}
	}
	cand.RemediationAuth = cloneRemediationAuth(&auth)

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

var stageRoleByCode = [...]StageActionRole{
	1: StageRoleWorker,
	2: StageRoleReviewer,
	3: StageRoleBlockingDissenter,
	4: StageRoleDecider,
	5: StageRoleDelegator,
}

func stageRoleCode(normRole StageActionRole) int64 {
	switch normRole {
	case StageRoleWorker:
		return 1
	case StageRoleReviewer:
		return 2
	case StageRoleBlockingDissenter:
		return 3
	case StageRoleDecider:
		return 4
	case StageRoleDelegator:
		return 5
	default:
		return 0
	}
}

func normalizeStageActionRole(role string) (StageActionRole, bool) {
	if len(role) > 64 {
		role = strings.TrimSpace(role)
	}
	rn, err := sodcore.TryNormalizeStageActionRole(role)
	if err != nil || !rn.Ok || rn.RoleCode < 1 || int(rn.RoleCode) >= len(stageRoleByCode) {
		return "", false
	}
	return stageRoleByCode[rn.RoleCode], true
}

func applyStageAction(cand *StageArtifactEvent, stageID, actorID string, normRole StageActionRole) error {
	plan, ferr := sodcore.TryPlanStageActionMutation(sodcore.StageActionMutReq{
		RoleCode:             stageRoleCode(normRole),
		WorkerEmpty:          cand.WorkerID == "",
		WorkerIsActor:        cand.WorkerID == actorID,
		HasRemAuth:           cand.RemediationAuth != nil,
		RemAuthWorkerIsActor: cand.RemediationAuth != nil && cand.RemediationAuth.AuthorizedWorkerID == actorID,
		InDelegators:         slices.Contains(cand.DelegatorChain, actorID),
		InReviewers:          slices.Contains(cand.Reviewers, actorID),
		InDissenters:         slices.Contains(cand.BlockingDissenters, actorID),
		InDeciders:           slices.Contains(cand.Deciders, actorID),
	})
	if err := mapSoDCoreErr(plan.Res, ferr, stageID, actorID, string(normRole), ErrCausalSoDViolation); err != nil {
		return err
	}
	if plan.SetWorker {
		cand.WorkerID = actorID
	}
	if plan.AddDelegator {
		cand.DelegatorChain = append(cand.DelegatorChain, actorID)
	}
	if plan.AddReviewer {
		cand.Reviewers = append(cand.Reviewers, actorID)
	}
	if plan.AddDissenter {
		cand.BlockingDissenters = append(cand.BlockingDissenters, actorID)
	}
	if plan.AddDecider {
		cand.Deciders = append(cand.Deciders, actorID)
	}
	return nil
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
	if err := applyStageAction(&cand, stageID, actorID, normRole); err != nil {
		return err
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
		if err := c.checkActorOverlap(stageID, actorID, StageRoleReviewer, sIdx, aIdx); err != nil {
			return err, true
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
		if err := c.checkActorOverlap(stageID, actorID, StageRoleDecider, sIdx, aIdx); err != nil {
			return err, true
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
					forkLinked := len(c.forkOnlyClass) == 0 || c.forkOnlyClass[mIdx] == c.forkOnlyClass[aIdx]
					if c.isReviewer(tIdx, mIdx) {
						res, ferr := sodcore.TryClassifyRoleOverlap(true, mIdx == aIdx, len(c.forkOnlyClass) > 0, forkLinked)
						return mapSoDCoreErr(res, ferr, tst.StageID, c.actors[mIdx].ID, StageRoleReviewer, ErrCausalSoDViolation), true
					}
					for _, dID := range tst.Deciders {
						if c.actorIdx[dID] == mIdx {
							res, ferr := sodcore.TryClassifyRoleOverlap(true, mIdx == aIdx, len(c.forkOnlyClass) > 0, forkLinked)
							return mapSoDCoreErr(res, ferr, tst.StageID, dID, StageRoleDecider, ErrCausalSoDViolation), true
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
							rFam := strings.TrimSpace(c.actors[c.actorIdx[rID]].ModelFamily)
							if rFam != "" && strings.EqualFold(mFam, rFam) {
								return newCausalErr(tst.StageID, rID, StageRoleReviewer, "reviewer model family collides with CausalWriters", ErrCausalSoDViolation), true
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
		if err := applyStageAction(&updated, stageID, actorID, normRole); err != nil {
			return err, true
		}
		g.stages[stageID] = updated
		c.stages[sIdx].WorkerID = updated.WorkerID
		c.stages[sIdx].DelegatorChain = slices.Clone(updated.DelegatorChain)
		return nil, true
	}

	return nil, false
}
