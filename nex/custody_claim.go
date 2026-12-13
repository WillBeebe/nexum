package nex

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	// BoundaryClaimVersionV1 identifies the v1 offline-verifiable custody claim schema.
	BoundaryClaimVersionV1 = 1

	// BoundaryClaimDigestDomain domain-separates canonical BoundaryProofClaim digests.
	BoundaryClaimDigestDomain = "nexum/boundary-claim/v1\x00"

	// CustodyReviewBindDomain domain-separates witness GradedReview.ChallengeDigest
	// bindings so approvals cannot be replayed across swarms, namespaces, streams,
	// payloads, or execution receipts.
	CustodyReviewBindDomain = "nexum/custody-review-bind/v1\x00"

	// Standard external effect namespaces guarded by Blind Effect Custody.
	CustodyNamespaceRelease = "release"
	CustodyNamespaceGitPush = "git_push"
	CustodyNamespaceCI      = "ci"
	CustodyNamespaceWebhook = "webhook"

	// Structural bounds for custody policies and claims.
	MaxCustodyWitnesses        = 64
	MaxCustodyActionReplyBytes = 10240
	DefaultCustodyClaimAge     = time.Hour
	MaxCustodyClaimAge         = 24 * time.Hour
)

var (
	ErrCustodyClaim              = errors.New("nex: invalid boundary custody claim")
	ErrCustodyPolicy             = errors.New("nex: invalid custody policy")
	ErrCustodyUnpinnedWitness    = errors.New("nex: unpinned custody witness")
	ErrCustodySoDViolation       = errors.New("nex: custody separation of duties violation")
	ErrCustodyDisallowedKind     = errors.New("nex: packet kind disallowed for custody disclosure")
	ErrCustodyExpired            = errors.New("nex: boundary custody claim outside validity window")
	ErrCustodyActionCardRequired = errors.New("nex: action card approval required for namespace")
	ErrCustodyPayloadMismatch    = errors.New("nex: custody payload digest mismatch")
)

// IsDarkPacketKind reports whether k carries private internal execution trace
// payloads that must never cross a witness or custody disclosure boundary.
func IsDarkPacketKind(k PacketKind) bool {
	return k == PacketKindTranscript || k == PacketKindREPLLog
}

// ComputeCustodyReviewBinding computes the canonical domain-separated SHA-256
// digest bound into GradedReview.ChallengeDigest to prevent cross-swarm,
// cross-namespace, cross-stream, and cross-receipt approval replay.
func ComputeCustodyReviewBinding(swarmID, namespace, streamID, payloadSHA256, executionReceiptDigest string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(CustodyReviewBindDomain))
	for _, part := range []string{swarmID, namespace, streamID, payloadSHA256, executionReceiptDigest} {
		_, _ = fmt.Fprintf(h, "%d:%s|", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ValidCustodyNamespace reports whether ns is a supported custody namespace.
func ValidCustodyNamespace(ns string) bool {
	switch ns {
	case CustodyNamespaceRelease,
		CustodyNamespaceGitPush,
		CustodyNamespaceCI,
		CustodyNamespaceWebhook:
		return true
	default:
		return false
	}
}

// DefaultCustodyAllowedKinds returns the default non-dark PacketKinds permitted
// inside selective-disclosure custody claims.
func DefaultCustodyAllowedKinds() []PacketKind {
	return []PacketKind{
		PacketKindBundle,
		PacketKindRelease,
		PacketKindArtifact,
		PacketKindReview,
		PacketKindAudit,
	}
}

// PinnedWitness identifies an explicitly trusted external witness public key
// tagged with an operator identifier for distinct-operator enforcement.
type PinnedWitness struct {
	Public     Public `json:"public"`
	OperatorID string `json:"operator_id"`
}

// CustodyPolicy defines the fail-closed verification rules enforced by an
// external custody gate for a single effect namespace.
type CustodyPolicy struct {
	Namespace                string                   `json:"namespace"`
	PinnedWitnesses          map[string]PinnedWitness `json:"pinned_witnesses"`
	MinWitnesses             int                      `json:"min_witnesses"`
	RequireDistinctOperators bool                     `json:"require_distinct_operators"`
	AllowedKinds             []PacketKind             `json:"allowed_kinds"`
	RequireCompleteStream    bool                     `json:"require_complete_stream,omitempty"`
	RequireActionCard        bool                     `json:"require_action_card"`
	MaxClaimAge              time.Duration            `json:"max_claim_age"`
}

// DefaultCustodyPolicy builds a strict CustodyPolicy for namespace. Human
// ActionCard approval is required only for CustodyNamespaceRelease; other
// namespaces (git_push, ci, webhook) run autonomously on pinned witnesses.
func DefaultCustodyPolicy(namespace string, witnesses map[string]PinnedWitness, minWitnesses int) CustodyPolicy {
	pinned := make(map[string]PinnedWitness, len(witnesses))
	for k, v := range witnesses {
		pinned[k] = v
	}
	return CustodyPolicy{
		Namespace:                namespace,
		PinnedWitnesses:          pinned,
		MinWitnesses:             minWitnesses,
		RequireDistinctOperators: true,
		AllowedKinds:             DefaultCustodyAllowedKinds(),
		RequireActionCard:        namespace == CustodyNamespaceRelease,
		MaxClaimAge:              DefaultCustodyClaimAge,
	}
}

// Validate checks all structural and fail-closed security invariants of p.
func (p CustodyPolicy) Validate() error {
	if !ValidCustodyNamespace(p.Namespace) {
		return newValidationError(
			ErrCustodyPolicy,
			"namespace",
			fmt.Sprintf("unsupported custody namespace %q", p.Namespace),
			"use one of: release, git_push, ci, webhook",
		)
	}
	if p.MinWitnesses < 1 || p.MinWitnesses > MaxCustodyWitnesses {
		return newBoundValidationError(
			ErrCustodyPolicy,
			"min_witnesses",
			int64(p.MinWitnesses),
			MaxCustodyWitnesses,
			fmt.Sprintf("must be in [1, %d]", MaxCustodyWitnesses),
			"set min_witnesses to at least 1",
		)
	}
	if len(p.PinnedWitnesses) < p.MinWitnesses || len(p.PinnedWitnesses) > MaxCustodyWitnesses {
		return newBoundValidationError(
			ErrCustodyPolicy,
			"pinned_witnesses",
			int64(len(p.PinnedWitnesses)),
			MaxCustodyWitnesses,
			fmt.Sprintf("must contain between %d and %d entries", p.MinWitnesses, MaxCustodyWitnesses),
			"pin at least min_witnesses external witness keys",
		)
	}
	operators := make(map[string]struct{}, len(p.PinnedWitnesses))
	for key, pw := range p.PinnedWitnesses {
		if err := pw.Public.Validate(); err != nil {
			return newValidationError(ErrCustodyPolicy, "pinned_witnesses", err.Error(), "pin valid Ed25519 Public keys")
		}
		if key != pw.Public.ID() {
			return newValidationError(
				ErrCustodyPolicy,
				"pinned_witnesses",
				fmt.Sprintf("map key %q does not match public key ID %q", key, pw.Public.ID()),
				"index pinned_witnesses strictly by Public.ID()",
			)
		}
		if p.RequireDistinctOperators || pw.OperatorID != "" {
			if err := validateAccordIDField(ErrCustodyPolicy, "operator_id", pw.OperatorID, "provide a non-empty operator_id without whitespace or control characters"); err != nil {
				return err
			}
			operators[pw.OperatorID] = struct{}{}
		}
	}
	if p.RequireDistinctOperators && len(operators) < p.MinWitnesses {
		return newValidationError(
			ErrCustodyPolicy,
			"pinned_witnesses",
			fmt.Sprintf("only %d distinct operators pinned for min_witnesses=%d", len(operators), p.MinWitnesses),
			"pin witnesses belonging to at least min_witnesses distinct operators",
		)
	}
	if len(p.AllowedKinds) == 0 {
		return newValidationError(ErrCustodyPolicy, "allowed_kinds", "must not be empty", "use DefaultCustodyAllowedKinds()")
	}
	for _, k := range p.AllowedKinds {
		if err := validatePacketKindField(ErrCustodyPolicy, k); err != nil {
			return err
		}
		if IsDarkPacketKind(k) {
			return newValidationError(
				ErrCustodyDisallowedKind,
				"allowed_kinds",
				fmt.Sprintf("dark packet kind %q cannot be permitted in custody policy", k),
				"remove transcript and repl_log from allowed_kinds",
			)
		}
	}
	if p.MaxClaimAge <= 0 || p.MaxClaimAge > MaxCustodyClaimAge {
		return newValidationError(
			ErrCustodyPolicy,
			"max_claim_age",
			fmt.Sprintf("must be in (0, %s], got %s", MaxCustodyClaimAge, p.MaxClaimAge),
			"set a bounded positive max_claim_age (e.g. 1h)",
		)
	}
	return nil
}

// BoundaryProofClaim binds a selectively disclosed subset of a signed Nexum
// v3.2 packet stream, its Merkle inclusion proofs, an execution receipt digest,
// pinned witness GradedReviews, and a CausalSoDProofBundle for offline
// verification at an external custody gate.
type BoundaryProofClaim struct {
	Version                int                  `json:"version"`
	ClaimID                string               `json:"claim_id"`
	SwarmID                string               `json:"swarm_id"`
	Namespace              string               `json:"namespace"`
	IdempotencyKey         string               `json:"idempotency_key"`
	PayloadKind            PacketKind           `json:"payload_kind"`
	PayloadSHA256          string               `json:"payload_sha256"`
	BrokerID               string               `json:"broker_id,omitempty"`
	AuthorPub              Public               `json:"author_pub"`
	Manifest               PacketManifest       `json:"manifest"`
	Seal                   PacketStreamSeal     `json:"seal"`
	SelectedPackets        []SignedPacket       `json:"selected_packets"`
	Proofs                 []PacketMerkleProof  `json:"proofs"`
	ExecutionReceiptDigest string               `json:"execution_receipt_digest"`
	Reviews                []GradedReview       `json:"reviews"`
	SoDBundle              CausalSoDProofBundle `json:"sod_bundle"`
	ActionReply            []byte               `json:"action_reply,omitempty"`
	CreatedAtUTC           string               `json:"created_at_utc"`
	ExpiresAtUTC           string               `json:"expires_at_utc"`
}

// Validate checks structural fields, bounds, dark-kind rejection, and timestamp
// ordering without verifying cryptographic signatures or policy pinning.
func (c BoundaryProofClaim) Validate() error {
	if c.Version != BoundaryClaimVersionV1 {
		return newValidationError(
			ErrCustodyClaim,
			"version",
			fmt.Sprintf("unsupported version %d", c.Version),
			fmt.Sprintf("set version=%d", BoundaryClaimVersionV1),
		)
	}
	if err := validateAccordIDField(ErrCustodyClaim, "claim_id", c.ClaimID, "provide a valid claim_id"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrCustodyClaim, "swarm_id", c.SwarmID, "provide a valid swarm_id"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrCustodyClaim, "idempotency_key", c.IdempotencyKey, "provide a valid idempotency_key"); err != nil {
		return err
	}
	if !ValidCustodyNamespace(c.Namespace) {
		return newValidationError(
			ErrCustodyClaim,
			"namespace",
			fmt.Sprintf("unsupported custody namespace %q", c.Namespace),
			"use one of: release, git_push, ci, webhook",
		)
	}
	if err := validatePacketKindField(ErrCustodyClaim, c.PayloadKind); err != nil {
		return err
	}
	if IsDarkPacketKind(c.PayloadKind) {
		return newValidationError(
			ErrCustodyDisallowedKind,
			"payload_kind",
			fmt.Sprintf("dark packet kind %q is forbidden in boundary custody claims", c.PayloadKind),
			"disclose only non-dark kinds (bundle, release, artifact, review, audit)",
		)
	}
	if _, err := decodeProtocolHash32(ErrCustodyPayloadMismatch, "payload_sha256", c.PayloadSHA256, "provide a 64-char lowercase hex SHA-256 digest"); err != nil {
		return err
	}
	if _, err := decodeProtocolHash32(ErrCustodyClaim, "execution_receipt_digest", c.ExecutionReceiptDigest, "provide a 64-char lowercase hex SHA-256 digest"); err != nil {
		return err
	}
	if c.BrokerID != "" {
		if err := validateAccordIDField(ErrCustodyClaim, "broker_id", c.BrokerID, "provide a valid broker_id"); err != nil {
			return err
		}
	}
	if err := c.AuthorPub.Validate(); err != nil {
		return newValidationError(ErrCustodyClaim, "author_pub", err.Error(), "provide a valid Ed25519 Public key")
	}
	if len(c.SelectedPackets) == 0 || uint64(len(c.SelectedPackets)) > MaxPacketStreamPackets {
		return newBoundValidationError(
			ErrCustodyClaim,
			"selected_packets",
			int64(len(c.SelectedPackets)),
			MaxPacketStreamPackets,
			"must include at least 1 selected packet",
			"attach the Merkle-disclosed packets covering payload_sha256",
		)
	}
	if len(c.Proofs) != len(c.SelectedPackets) {
		return newValidationError(
			ErrCustodyClaim,
			"proofs",
			fmt.Sprintf("proof count %d does not match selected_packets count %d", len(c.Proofs), len(c.SelectedPackets)),
			"provide exactly one PacketMerkleProof per selected packet",
		)
	}
	if len(c.Reviews) == 0 || len(c.Reviews) > MaxCustodyWitnesses {
		return newBoundValidationError(
			ErrCustodyClaim,
			"reviews",
			int64(len(c.Reviews)),
			MaxCustodyWitnesses,
			fmt.Sprintf("must include between 1 and %d reviews", MaxCustodyWitnesses),
			"attach pinned witness GradedReviews",
		)
	}
	if len(c.SoDBundle.Actors) == 0 || len(c.SoDBundle.Stages) == 0 {
		return newValidationError(
			ErrCustodySoDViolation,
			"sod_bundle",
			"sod_bundle must include non-empty actors and stages",
			"attach the swarm CausalSoDProofBundle covering the author stage",
		)
	}
	if len(c.ActionReply) > MaxCustodyActionReplyBytes {
		return newBoundValidationError(
			ErrCustodyClaim,
			"action_reply",
			int64(len(c.ActionReply)),
			MaxCustodyActionReplyBytes,
			"exceeds max action_reply size",
			fmt.Sprintf("keep action_reply <= %d bytes", MaxCustodyActionReplyBytes),
		)
	}
	created, err := parsePacketTimestampUTC(c.CreatedAtUTC)
	if err != nil {
		return fmt.Errorf("%w: created_at_utc: %v", ErrCustodyClaim, err)
	}
	expires, err := parsePacketTimestampUTC(c.ExpiresAtUTC)
	if err != nil {
		return fmt.Errorf("%w: expires_at_utc: %v", ErrCustodyClaim, err)
	}
	if !expires.After(created) {
		return newValidationError(
			ErrCustodyExpired,
			"expires_at_utc",
			"expires_at_utc must be strictly after created_at_utc",
			"set a positive validity window",
		)
	}
	return nil
}

// VerifySelectedPayloadDigest verifies that packets are ordered by strictly
// ascending Seq and that the SHA-256 digest of their concatenated PayloadBytes
// matches expectedSHA256 in constant time.
func VerifySelectedPayloadDigest(packets []SignedPacket, expectedSHA256 string) error {
	if _, err := decodeProtocolHash32(ErrCustodyPayloadMismatch, "payload_sha256", expectedSHA256, "provide a 64-char lowercase hex SHA-256 digest"); err != nil {
		return err
	}
	if len(packets) == 0 {
		return newValidationError(ErrCustodyPayloadMismatch, "selected_packets", "must not be empty", "provide at least one packet")
	}
	h := sha256.New()
	for i, pkt := range packets {
		if i > 0 && pkt.Seq <= packets[i-1].Seq {
			return newValidationError(
				ErrCustodyClaim,
				"selected_packets",
				fmt.Sprintf("packet sequence %d is not strictly ascending after %d", pkt.Seq, packets[i-1].Seq),
				"sort unique selected packets by ascending seq",
			)
		}
		_, _ = h.Write(pkt.PayloadBytes)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(expectedSHA256)) != 1 {
		return newValidationError(
			ErrCustodyPayloadMismatch,
			"payload_sha256",
			fmt.Sprintf("computed digest %s does not match expected %s", got, expectedSHA256),
			"ensure selected_packets match the exact committed payload bytes",
		)
	}
	return nil
}

// VerifyBoundaryProofClaim performs fail-closed offline verification of claim
// against policy at nowUTC. Caller-side layers additionally verify the external
// execution receipt signature and, when policy.RequireActionCard is true, the
// cryptographic ActionCard reply signature.
func VerifyBoundaryProofClaim(claim BoundaryProofClaim, policy CustodyPolicy, nowUTC time.Time) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	if err := claim.Validate(); err != nil {
		return err
	}
	if claim.Namespace != policy.Namespace {
		return newValidationError(
			ErrCustodyClaim,
			"namespace",
			fmt.Sprintf("claim namespace %q does not match policy namespace %q", claim.Namespace, policy.Namespace),
			"route the claim to the matching custody policy",
		)
	}
	if !slices.Contains(policy.AllowedKinds, claim.PayloadKind) {
		return newValidationError(
			ErrCustodyDisallowedKind,
			"payload_kind",
			fmt.Sprintf("packet kind %q is not in policy allowed_kinds", claim.PayloadKind),
			"restrict disclosure to policy-approved packet kinds",
		)
	}

	created, err := parsePacketTimestampUTC(claim.CreatedAtUTC)
	if err != nil {
		return fmt.Errorf("%w: created_at_utc: %v", ErrCustodyClaim, err)
	}
	expires, err := parsePacketTimestampUTC(claim.ExpiresAtUTC)
	if err != nil {
		return fmt.Errorf("%w: expires_at_utc: %v", ErrCustodyClaim, err)
	}
	if expires.Sub(created) > policy.MaxClaimAge {
		return newValidationError(
			ErrCustodyExpired,
			"expires_at_utc",
			fmt.Sprintf("claim lifetime %s exceeds policy max_claim_age %s", expires.Sub(created), policy.MaxClaimAge),
			"shorten the claim expiration window",
		)
	}
	now := nowUTC.UTC()
	if now.Before(created) || now.After(expires) {
		return newValidationError(
			ErrCustodyExpired,
			"now_utc",
			fmt.Sprintf("verification time %s is outside [%s, %s]", now.Format(time.RFC3339Nano), claim.CreatedAtUTC, claim.ExpiresAtUTC),
			"issue a fresh boundary custody claim",
		)
	}

	if err := VerifyPacketManifest(claim.AuthorPub, claim.Manifest); err != nil {
		return fmt.Errorf("%w: manifest: %v", ErrCustodyClaim, err)
	}
	if err := VerifyPacketStreamSeal(claim.AuthorPub, claim.Seal); err != nil {
		return fmt.Errorf("%w: seal: %v", ErrCustodyClaim, err)
	}

	authorID := claim.AuthorPub.ID()
	if claim.Manifest.AuthorID != authorID ||
		claim.Seal.AuthorID != authorID ||
		claim.Manifest.StreamID != claim.Seal.StreamID ||
		claim.Manifest.Kind != claim.PayloadKind ||
		claim.Seal.Kind != claim.PayloadKind ||
		claim.Manifest.TotalPackets != claim.Seal.TotalPackets ||
		claim.Manifest.TotalBytes != claim.Seal.TotalBytes ||
		subtle.ConstantTimeCompare([]byte(claim.Manifest.MerkleRoot), []byte(claim.Seal.MerkleRoot)) != 1 {
		return newValidationError(
			ErrCustodyClaim,
			"manifest",
			"manifest, seal, author_pub, and payload_kind metadata mismatch",
			"ensure manifest and seal commit the exact same packet stream and author",
		)
	}
	if policy.RequireCompleteStream && uint64(len(claim.SelectedPackets)) != claim.Manifest.TotalPackets {
		return newValidationError(
			ErrCustodyClaim,
			"selected_packets",
			fmt.Sprintf("incomplete stream: got %d of %d packets", len(claim.SelectedPackets), claim.Manifest.TotalPackets),
			"include all stream packets when require_complete_stream is set",
		)
	}

	for i, pkt := range claim.SelectedPackets {
		if i > 0 && pkt.Seq <= claim.SelectedPackets[i-1].Seq {
			return newValidationError(
				ErrCustodyClaim,
				"selected_packets",
				fmt.Sprintf("packet seq %d is not strictly ascending after %d", pkt.Seq, claim.SelectedPackets[i-1].Seq),
				"order unique selected packets by ascending seq",
			)
		}
		if err := VerifyPacket(claim.AuthorPub, pkt); err != nil {
			return fmt.Errorf("%w: packet[%d]: %v", ErrCustodyClaim, i, err)
		}
		if pkt.StreamID != claim.Manifest.StreamID ||
			pkt.Kind != claim.Manifest.Kind ||
			pkt.TotalPackets != claim.Manifest.TotalPackets ||
			pkt.AuthorID != authorID ||
			pkt.Seq >= claim.Manifest.TotalPackets {
			return newValidationError(
				ErrCustodyClaim,
				"selected_packets",
				fmt.Sprintf("packet[%d] does not belong to committed stream %q", i, claim.Manifest.StreamID),
				"include only packets matching manifest stream_id, kind, total_packets, and author",
			)
		}
		leafHash, err := pkt.TryPacketHash()
		if err != nil {
			return fmt.Errorf("%w: packet[%d] hash: %v", ErrCustodyClaim, i, err)
		}
		proof := claim.Proofs[i]
		if subtle.ConstantTimeCompare([]byte(proof.Root), []byte(claim.Manifest.MerkleRoot)) != 1 ||
			proof.Total != claim.Manifest.TotalPackets ||
			proof.Index != pkt.Seq ||
			subtle.ConstantTimeCompare([]byte(proof.LeafHash), []byte(leafHash)) != 1 {
			return newValidationError(
				ErrCustodyClaim,
				"proofs",
				fmt.Sprintf("proof[%d] does not match packet seq %d or manifest root", i, pkt.Seq),
				"align each PacketMerkleProof with its packet index, hash, total, and manifest merkle_root",
			)
		}
		if err := proof.Verify(); err != nil {
			return fmt.Errorf("%w: proof[%d]: %v", ErrCustodyClaim, i, err)
		}
	}

	if err := VerifySelectedPayloadDigest(claim.SelectedPackets, claim.PayloadSHA256); err != nil {
		return err
	}

	if claim.BrokerID != "" && claim.BrokerID == authorID {
		return newValidationError(
			ErrCustodySoDViolation,
			"broker_id",
			"broker_id matches claim author",
			"execute verification on a broker identity disjoint from the worker author",
		)
	}
	if len(claim.Reviews) < policy.MinWitnesses {
		return newBoundValidationError(
			ErrCustodyUnpinnedWitness,
			"reviews",
			int64(len(claim.Reviews)),
			int64(policy.MinWitnesses),
			fmt.Sprintf("need at least %d pinned witness reviews, got %d", policy.MinWitnesses, len(claim.Reviews)),
			"collect additional approving reviews from pinned witnesses",
		)
	}

	expectedReviewBind := ComputeCustodyReviewBinding(
		claim.SwarmID,
		claim.Namespace,
		claim.Manifest.StreamID,
		claim.PayloadSHA256,
		claim.ExecutionReceiptDigest,
	)
	seenReviewers := make(map[string]struct{}, len(claim.Reviews))
	seenOperators := make(map[string]struct{}, len(claim.Reviews))
	for i, rev := range claim.Reviews {
		pw, ok := policy.PinnedWitnesses[rev.ReviewerID]
		if !ok {
			return newValidationError(
				ErrCustodyUnpinnedWitness,
				"reviews",
				fmt.Sprintf("review[%d] signer %q is not in pinned_witnesses", i, rev.ReviewerID),
				"obtain approval from an explicitly pinned external witness",
			)
		}
		if rev.ReviewerID == authorID {
			return newValidationError(
				ErrCustodySoDViolation,
				"reviews",
				fmt.Sprintf("review[%d] signer %q matches claim author", i, rev.ReviewerID),
				"witnesses must be disjoint from the payload author",
			)
		}
		if claim.BrokerID != "" && rev.ReviewerID == claim.BrokerID {
			return newValidationError(
				ErrCustodySoDViolation,
				"reviews",
				fmt.Sprintf("review[%d] signer %q matches broker_id", i, rev.ReviewerID),
				"witnesses must be disjoint from the verification broker",
			)
		}
		if _, dup := seenReviewers[rev.ReviewerID]; dup {
			return newValidationError(
				ErrCustodyClaim,
				"reviews",
				fmt.Sprintf("duplicate review from witness %q", rev.ReviewerID),
				"include at most one review per pinned witness",
			)
		}
		if policy.RequireDistinctOperators {
			if _, dupOp := seenOperators[pw.OperatorID]; dupOp {
				return newValidationError(
					ErrCustodySoDViolation,
					"reviews",
					fmt.Sprintf("multiple reviews share operator_id %q", pw.OperatorID),
					"collect approvals from witnesses operated by distinct operators",
				)
			}
		}
		if err := VerifyGradedReview(pw.Public, rev); err != nil {
			return fmt.Errorf("%w: review[%d]: %v", ErrCustodyClaim, i, err)
		}
		if !rev.Approve {
			return newValidationError(
				ErrCustodyClaim,
				"reviews",
				fmt.Sprintf("review[%d] from %q is not an approval", i, rev.ReviewerID),
				"all custody reviews must have approve=true",
			)
		}
		if rev.ProtocolID != claim.SwarmID || rev.StageID != claim.Namespace {
			return newValidationError(
				ErrCustodyClaim,
				"reviews",
				fmt.Sprintf("review[%d] scope (%q, %q) does not match claim (%q, %q)", i, rev.ProtocolID, rev.StageID, claim.SwarmID, claim.Namespace),
				"bind GradedReview protocol_id to swarm_id and stage_id to namespace",
			)
		}
		if subtle.ConstantTimeCompare([]byte(rev.TargetDigest), []byte(claim.PayloadSHA256)) != 1 {
			return newValidationError(
				ErrCustodyPayloadMismatch,
				"reviews",
				fmt.Sprintf("review[%d] target_digest does not match payload_sha256", i),
				"bind every witness GradedReview target_digest to payload_sha256",
			)
		}
		if subtle.ConstantTimeCompare([]byte(rev.ChallengeDigest), []byte(expectedReviewBind)) != 1 {
			return newValidationError(
				ErrCustodyClaim,
				"reviews",
				fmt.Sprintf("review[%d] challenge_digest does not match ComputeCustodyReviewBinding", i),
				"bind GradedReview challenge_digest via ComputeCustodyReviewBinding",
			)
		}
		seenReviewers[rev.ReviewerID] = struct{}{}
		if policy.RequireDistinctOperators {
			seenOperators[pw.OperatorID] = struct{}{}
		}
	}

	if err := VerifyCausalSoDProof(claim.SoDBundle); err != nil {
		return fmt.Errorf("%w: %v", ErrCustodySoDViolation, err)
	}
	if err := verifyCustodySoDBinding(claim.SoDBundle, claim.AuthorPub, claim.BrokerID, policy.PinnedWitnesses, seenReviewers, claim.PayloadSHA256); err != nil {
		return err
	}

	if policy.RequireActionCard && len(strings.TrimSpace(string(claim.ActionReply))) == 0 {
		return newValidationError(
			ErrCustodyActionCardRequired,
			"action_reply",
			fmt.Sprintf("namespace %q requires a signed ActionCard reply", policy.Namespace),
			"attach the verified owner ActionCard reply before actuation",
		)
	}
	return nil
}

func verifyCustodySoDBinding(
	bundle CausalSoDProofBundle,
	authorPub Public,
	brokerID string,
	pinned map[string]PinnedWitness,
	reviewers map[string]struct{},
	payloadSHA256 string,
) error {
	authorID := authorPub.ID()
	actorsByID := make(map[string]ActorIdentity, len(bundle.Actors))
	for _, a := range bundle.Actors {
		actorsByID[a.ID] = a
	}
	authorActor, ok := actorsByID[authorID]
	if !ok || len(authorActor.PubKey) == 0 || subtle.ConstantTimeCompare(authorActor.PubKey, authorPub.Signing) != 1 {
		return newValidationError(
			ErrCustodySoDViolation,
			"sod_bundle",
			fmt.Sprintf("author %q missing from sod_bundle actors or pub_key mismatch", authorID),
			"include author ActorIdentity with matching signing pub_key in sod_bundle",
		)
	}
	for revID := range reviewers {
		ra, ok := actorsByID[revID]
		if !ok || len(ra.PubKey) == 0 || subtle.ConstantTimeCompare(ra.PubKey, pinned[revID].Public.Signing) != 1 {
			return newValidationError(
				ErrCustodySoDViolation,
				"sod_bundle",
				fmt.Sprintf("witness %q missing from sod_bundle actors or pub_key mismatch", revID),
				"include every pinned witness ActorIdentity with matching signing pub_key in sod_bundle",
			)
		}
	}

	boundStageFound := false
	for _, st := range bundle.Stages {
		if st.WorkerID == authorID && subtle.ConstantTimeCompare([]byte(st.ArtifactLineageID), []byte(payloadSHA256)) == 1 {
			allPresent := true
			for revID := range reviewers {
				if !slices.Contains(st.Reviewers, revID) {
					allPresent = false
					break
				}
			}
			if allPresent {
				boundStageFound = true
			}
		}
		if _, isRev := reviewers[st.WorkerID]; isRev {
			return newValidationError(
				ErrCustodySoDViolation,
				"sod_bundle",
				fmt.Sprintf("witness %q appears as worker in stage %q", st.WorkerID, st.StageID),
				"witnesses cannot author any stage in the custody lineage",
			)
		}
		if brokerID != "" && st.WorkerID == brokerID {
			return newValidationError(
				ErrCustodySoDViolation,
				"sod_bundle",
				fmt.Sprintf("broker %q appears as worker in stage %q", brokerID, st.StageID),
				"broker cannot author any stage in the custody lineage",
			)
		}
		for _, delID := range st.DelegatorChain {
			if _, isRev := reviewers[delID]; isRev {
				return newValidationError(
					ErrCustodySoDViolation,
					"sod_bundle",
					fmt.Sprintf("witness %q appears in delegator_chain of stage %q", delID, st.StageID),
					"witnesses cannot delegate stages in the custody lineage",
				)
			}
			if brokerID != "" && delID == brokerID {
				return newValidationError(
					ErrCustodySoDViolation,
					"sod_bundle",
					fmt.Sprintf("broker %q appears in delegator_chain of stage %q", brokerID, st.StageID),
					"broker cannot delegate stages in the custody lineage",
				)
			}
		}
	}
	if !boundStageFound {
		return newValidationError(
			ErrCustodySoDViolation,
			"sod_bundle",
			fmt.Sprintf("no stage in sod_bundle binds author %q, artifact_lineage_id %s, and all witnesses", authorID, payloadSHA256),
			"include the payload author stage with artifact_lineage_id=payload_sha256 and all reviewers in sod_bundle",
		)
	}
	return nil
}

// ComputeBoundaryClaimDigest computes a canonical domain-separated SHA-256
// digest over claim after structural validation.
func ComputeBoundaryClaimDigest(claim BoundaryProofClaim) (string, error) {
	if err := claim.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(claim)
	if err != nil {
		return "", fmt.Errorf("%w: marshal canonical claim: %v", ErrCustodyClaim, err)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(BoundaryClaimDigestDomain))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}
