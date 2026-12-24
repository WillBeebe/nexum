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

	"github.com/WillBeebe/nexum/v3/nex/internal/streamcore"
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
	ok, err := streamcore.TryIsDarkPacketKind(string(k))
	return err == nil && ok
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
	ok, err := streamcore.TryValidCustodyNamespace(ns)
	return err == nil && ok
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
	nsStr, nsTooLong := streamClipUTF8(p.Namespace, 64)
	var witnesses []streamcore.PinnedWitnessEntry
	if len(p.PinnedWitnesses) <= MaxCustodyWitnesses {
		witnesses = make([]streamcore.PinnedWitnessEntry, 0, len(p.PinnedWitnesses))
		for key, pw := range p.PinnedWitnesses {
			pubOK := pw.Public.Validate() == nil
			opSt, opLen := streamIDStatus(pw.OperatorID)
			opID := ""
			if opSt == 0 {
				opID = pw.OperatorID
			}
			witnesses = append(witnesses, streamcore.PinnedWitnessEntry{
				PubValid: pubOK, KeyMatchesId: pubOK && key == pw.Public.ID(),
				OperatorId: opID, OperatorIdStatus: opSt, OperatorIdLen: opLen,
			})
		}
	}
	anyInvalidKind, anyDarkKind := false, false
	for _, k := range p.AllowedKinds {
		if !k.Valid() {
			anyInvalidKind = true
			break
		}
		if IsDarkPacketKind(k) {
			anyDarkKind = true
			break
		}
	}
	res, ferr := streamcore.TryValidateCustodyPolicy(streamcore.CustodyPolicyReq{
		Namespace: nsStr, NamespaceTooLong: nsTooLong, MinWitnesses: int64(p.MinWitnesses),
		PinnedCount: int64(len(p.PinnedWitnesses)), RequireDistinctOperators: p.RequireDistinctOperators,
		Witnesses: witnesses, AllowedKindsCount: int64(len(p.AllowedKinds)),
		AnyInvalidKind: anyInvalidKind, AnyDarkKind: anyDarkKind, MaxClaimAgeNs: int64(p.MaxClaimAge),
	})
	return mapStreamCoreErr(res, ferr, ErrCustodyPolicy)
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
	cidSt, cidLen := streamIDStatus(c.ClaimID)
	sidSt, sidLen := streamIDStatus(c.SwarmID)
	ikSt, ikLen := streamIDStatus(c.IdempotencyKey)
	bkSt, bkLen := streamIDStatus(c.BrokerID)
	nsStr, nsTooLong := streamClipUTF8(c.Namespace, 64)
	kindStr, kindTooLong := streamClipUTF8(string(c.PayloadKind), 64)
	created, cErr := parsePacketTimestampUTC(c.CreatedAtUTC)
	expires, eErr := parsePacketTimestampUTC(c.ExpiresAtUTC)
	res, ferr := streamcore.TryValidateBoundaryClaim(streamcore.BoundaryClaimReq{
		Version: int64(c.Version), ClaimIdStatus: cidSt, ClaimIdLen: cidLen,
		SwarmIdStatus: sidSt, SwarmIdLen: sidLen, IdemKeyStatus: ikSt, IdemKeyLen: ikLen,
		Namespace: nsStr, NamespaceTooLong: nsTooLong, PayloadKind: kindStr, PayloadKindTooLong: kindTooLong,
		PayloadShaValid: protocolHash(c.PayloadSHA256), ReceiptDigestValid: protocolHash(c.ExecutionReceiptDigest),
		HasBrokerId: c.BrokerID != "", BrokerIdStatus: bkSt, BrokerIdLen: bkLen,
		AuthorPubValid: c.AuthorPub.Validate() == nil, SelectedPacketsLen: int64(len(c.SelectedPackets)),
		ProofsLen: int64(len(c.Proofs)), ReviewsLen: int64(len(c.Reviews)),
		SodActorsLen: int64(len(c.SoDBundle.Actors)), SodStagesLen: int64(len(c.SoDBundle.Stages)),
		ActionReplyLen: int64(len(c.ActionReply)), CreatedOk: cErr == nil, ExpiresOk: eErr == nil,
		ExpiresAfterCreated: cErr == nil && eErr == nil && expires.After(created),
	})
	return mapStreamCoreErr(res, ferr, ErrCustodyClaim)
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
	created, err := parsePacketTimestampUTC(claim.CreatedAtUTC)
	if err != nil {
		return fmt.Errorf("%w: created_at_utc: %v", ErrCustodyClaim, err)
	}
	expires, err := parsePacketTimestampUTC(claim.ExpiresAtUTC)
	if err != nil {
		return fmt.Errorf("%w: expires_at_utc: %v", ErrCustodyClaim, err)
	}
	now := nowUTC.UTC()
	authorID := claim.AuthorPub.ID()
	hdr := streamcore.BoundaryVerifyHeaderReq{
		NamespaceMatch:        claim.Namespace == policy.Namespace,
		KindAllowed:           slices.Contains(policy.AllowedKinds, claim.PayloadKind),
		LifetimeNs:            int64(expires.Sub(created)),
		MaxClaimAgeNs:         int64(policy.MaxClaimAge),
		NowInWindow:           !now.Before(created) && !now.After(expires),
		RequireCompleteStream: policy.RequireCompleteStream,
		SelectedPacketsLen:    uint64(len(claim.SelectedPackets)),
		ManifestTotalPackets:  claim.Manifest.TotalPackets,
		HasBrokerId:           claim.BrokerID != "",
		BrokerMatchesAuthor:   claim.BrokerID == authorID,
		ReviewsLen:            int64(len(claim.Reviews)),
		MinWitnesses:          int64(policy.MinWitnesses),
		RequireActionCard:     policy.RequireActionCard,
		ActionReplyNonempty:   len(strings.TrimSpace(string(claim.ActionReply))) > 0,
	}
	if res, ferr := streamcore.TryVerifyBoundaryClaimHeader(hdr, 0); mapStreamCoreErr(res, ferr, ErrCustodyClaim) != nil {
		return mapStreamCoreErr(res, ferr, ErrCustodyClaim)
	}
	if err := VerifyPacketManifest(claim.AuthorPub, claim.Manifest); err != nil {
		return fmt.Errorf("%w: manifest: %v", ErrCustodyClaim, err)
	}
	if err := VerifyPacketStreamSeal(claim.AuthorPub, claim.Seal); err != nil {
		return fmt.Errorf("%w: seal: %v", ErrCustodyClaim, err)
	}
	hdr.ManifestSealMatch = claim.Manifest.AuthorID == authorID &&
		claim.Seal.AuthorID == authorID &&
		claim.Manifest.StreamID == claim.Seal.StreamID &&
		claim.Manifest.Kind == claim.PayloadKind &&
		claim.Seal.Kind == claim.PayloadKind &&
		claim.Manifest.TotalPackets == claim.Seal.TotalPackets &&
		claim.Manifest.TotalBytes == claim.Seal.TotalBytes &&
		subtle.ConstantTimeCompare([]byte(claim.Manifest.MerkleRoot), []byte(claim.Seal.MerkleRoot)) == 1
	if res, ferr := streamcore.TryVerifyBoundaryClaimHeader(hdr, 1); mapStreamCoreErr(res, ferr, ErrCustodyClaim) != nil {
		return mapStreamCoreErr(res, ferr, ErrCustodyClaim)
	}

	for i, pkt := range claim.SelectedPackets {
		if i > 0 && pkt.Seq <= claim.SelectedPackets[i-1].Seq {
			return newValidationError(ErrCustodyClaim, "selected_packets", "packet seq not strictly ascending", "sort selected packets")
		}
		if err := VerifyPacket(claim.AuthorPub, pkt); err != nil {
			return fmt.Errorf("%w: packet[%d]: %v", ErrCustodyClaim, i, err)
		}
		if pkt.StreamID != claim.Manifest.StreamID || pkt.Kind != claim.Manifest.Kind ||
			pkt.TotalPackets != claim.Manifest.TotalPackets || pkt.AuthorID != authorID || pkt.Seq >= claim.Manifest.TotalPackets {
			return newValidationError(ErrCustodyClaim, "selected_packets", "packet does not belong to committed stream", "align packets with manifest")
		}
		leafHash, err := pkt.TryPacketHash()
		if err != nil {
			return fmt.Errorf("%w: packet[%d] hash: %v", ErrCustodyClaim, i, err)
		}
		proof := claim.Proofs[i]
		if subtle.ConstantTimeCompare([]byte(proof.Root), []byte(claim.Manifest.MerkleRoot)) != 1 ||
			proof.Total != claim.Manifest.TotalPackets || proof.Index != pkt.Seq ||
			subtle.ConstantTimeCompare([]byte(proof.LeafHash), []byte(leafHash)) != 1 {
			return newValidationError(ErrCustodyClaim, "proofs", "proof does not match packet or manifest root", "align proofs")
		}
		if err := proof.Verify(); err != nil {
			return fmt.Errorf("%w: proof[%d]: %v", ErrCustodyClaim, i, err)
		}
	}
	if err := VerifySelectedPayloadDigest(claim.SelectedPackets, claim.PayloadSHA256); err != nil {
		return err
	}
	if res, ferr := streamcore.TryVerifyBoundaryClaimHeader(hdr, 2); mapStreamCoreErr(res, ferr, ErrCustodyClaim) != nil {
		return mapStreamCoreErr(res, ferr, ErrCustodyClaim)
	}

	expectedReviewBind := ComputeCustodyReviewBinding(claim.SwarmID, claim.Namespace, claim.Manifest.StreamID, claim.PayloadSHA256, claim.ExecutionReceiptDigest)
	revEntries := make([]streamcore.CustodyReviewEntry, len(claim.Reviews))
	seenReviewers := make(map[string]struct{}, len(claim.Reviews))
	for i, rev := range claim.Reviews {
		pw, pinned := policy.PinnedWitnesses[rev.ReviewerID]
		entry := streamcore.CustodyReviewEntry{
			Pinned:               pinned,
			MatchesAuthor:        rev.ReviewerID == authorID,
			MatchesBroker:        claim.BrokerID != "" && rev.ReviewerID == claim.BrokerID,
			Approve:              rev.Approve,
			ScopeMatch:           rev.ProtocolID == claim.SwarmID && rev.StageID == claim.Namespace,
			TargetDigestMatch:    subtle.ConstantTimeCompare([]byte(rev.TargetDigest), []byte(claim.PayloadSHA256)) == 1,
			ChallengeDigestMatch: subtle.ConstantTimeCompare([]byte(rev.ChallengeDigest), []byte(expectedReviewBind)) == 1,
		}
		if pinned {
			entry.ReviewerId = rev.ReviewerID
			entry.OperatorId = pw.OperatorID
			entry.SigValid = VerifyGradedReview(pw.Public, rev) == nil
			seenReviewers[rev.ReviewerID] = struct{}{}
		}
		revEntries[i] = entry
	}
	if res, ferr := streamcore.TryCheckCustodyReviews(streamcore.CustodyReviewsReq{
		RequireDistinctOperators: policy.RequireDistinctOperators, Reviews: revEntries,
	}); mapStreamCoreErr(res, ferr, ErrCustodyClaim) != nil {
		return mapStreamCoreErr(res, ferr, ErrCustodyClaim)
	}
	if err := VerifyCausalSoDProof(claim.SoDBundle); err != nil {
		return fmt.Errorf("%w: %v", ErrCustodySoDViolation, err)
	}
	if err := verifyCustodySoDBinding(claim.SoDBundle, claim.AuthorPub, claim.BrokerID, policy.PinnedWitnesses, seenReviewers, claim.PayloadSHA256); err != nil {
		return err
	}
	res, ferr := streamcore.TryVerifyBoundaryClaimHeader(hdr, 3)
	return mapStreamCoreErr(res, ferr, ErrCustodyActionCardRequired)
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
	if a, ok := actorsByID[authorID]; !ok || len(a.PubKey) == 0 || subtle.ConstantTimeCompare(a.PubKey, authorPub.Signing) != 1 {
		return newValidationError(ErrCustodySoDViolation, "sod_bundle", "author missing or pub_key mismatch", "include author ActorIdentity")
	}
	for revID := range reviewers {
		if ra, ok := actorsByID[revID]; !ok || len(ra.PubKey) == 0 || subtle.ConstantTimeCompare(ra.PubKey, pinned[revID].Public.Signing) != 1 {
			return newValidationError(ErrCustodySoDViolation, "sod_bundle", "witness missing or pub_key mismatch", "include witness ActorIdentity")
		}
	}
	boundStageFound := false
	for _, st := range bundle.Stages {
		allPresent := true
		for revID := range reviewers {
			if !slices.Contains(st.Reviewers, revID) {
				allPresent = false
				break
			}
		}
		_, workerIsRev := reviewers[st.WorkerID]
		anyDelRev, anyDelBroker := false, false
		for _, delID := range st.DelegatorChain {
			if _, ok := reviewers[delID]; ok {
				anyDelRev = true
			}
			if brokerID != "" && delID == brokerID {
				anyDelBroker = true
			}
		}
		sres, ferr := streamcore.TryCheckCustodySodStage(streamcore.CustodySoDStageReq{
			WorkerIsReviewer:       workerIsRev,
			WorkerIsBroker:         brokerID != "" && st.WorkerID == brokerID,
			AnyDelegatorIsReviewer: anyDelRev,
			AnyDelegatorIsBroker:   anyDelBroker,
			WorkerIsAuthor:         st.WorkerID == authorID,
			LineageMatchesPayload:  subtle.ConstantTimeCompare([]byte(st.ArtifactLineageID), []byte(payloadSHA256)) == 1,
			AllReviewersPresent:    allPresent,
		})
		if err := mapStreamCoreErr(sres.Res, ferr, ErrCustodySoDViolation); err != nil {
			return err
		}
		if sres.BindsClaim {
			boundStageFound = true
		}
	}
	if !boundStageFound {
		return newValidationError(ErrCustodySoDViolation, "sod_bundle", "no stage binds author, payload, and all witnesses", "include binding stage")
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
