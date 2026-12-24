package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/nexum/v3/nex/internal/protov3"
	"github.com/WillBeebe/nexum/v3/nex/internal/speccore"
)

// ProtocolVersionV3 identifies the declarative multi-stage DAG protocol engine
// with M-of-N witness quorums, graded reviews, and speculative hedging attempts.
const ProtocolVersionV3 = 3

// Domain separation prefixes for ProtocolSpecV3 canonical hashing and Ed25519 signing.
const (
	ProtocolV3SpecHashDomain              = "nexum/protocol-v3/spec/v3\x00"
	ProtocolV3ReviewSignDomain            = "nexum/protocol-v3/review/v3\x00"
	ProtocolV3StageReportSignDomain       = "nexum/protocol-v3/stage-report/v3\x00"
	ProtocolV3TransitionSignDomain        = "nexum/protocol-v3/transition/v3\x00"
	ProtocolV3SpeculativeRegisterDomain   = "nexum/protocol-v3/speculative-register/v3\x00"
	ProtocolV3SpeculativeReportSignDomain = "nexum/protocol-v3/speculative-report/v3\x00"
	ProtocolV3SpeculativeCommitSignDomain = "nexum/protocol-v3/speculative-commit/v3\x00"
	ProtocolV3SpeculativePruneSignDomain  = "nexum/protocol-v3/speculative-prune/v3\x00"

	maxProtocolV3Stages      = 256
	maxProtocolV3Transitions = 1024
	maxProtocolV3Attempts    = 64
	maxProtocolV3TextBytes   = 4096
)

var (
	ErrProtocolV3Spec         = errors.New("nex: invalid protocol v3 specification")
	ErrProtocolV3Cycle        = errors.New("nex: protocol v3 stage graph contains a cycle")
	ErrProtocolV3Unreachable  = errors.New("nex: protocol v3 stage graph contains unreachable stage")
	ErrProtocolV3SoD          = errors.New("nex: protocol v3 separation of duties violation")
	ErrProtocolV3Quorum       = errors.New("nex: invalid witness quorum configuration")
	ErrProtocolV3Review       = errors.New("nex: invalid or unauthorized graded review")
	ErrProtocolV3Signature    = errors.New("nex: invalid protocol v3 signature")
	ErrProtocolV3Transition   = errors.New("nex: illegal protocol v3 stage transition")
	ErrProtocolV3Stage        = errors.New("nex: unknown or inactive protocol v3 stage")
	ErrSpeculativeAttempt     = errors.New("nex: invalid speculative attempt operation")
	ErrWinnerAlreadyCommitted = errors.New("nex: speculative winner already committed")
	ErrAttemptAlreadyPruned   = errors.New("nex: speculative attempt already pruned")
	ErrProtocolV3Transcript   = errors.New("nex: protocol v3 transcript verification failed")
)

// SoDAction describes an actor role assignment evaluated by an optional
// external Separation-of-Duties validator (such as Layer 2 CausalSoDGraph).
type SoDAction struct {
	ProtocolID  string `json:"protocol_id"`
	StageID     string `json:"stage_id"`
	ActorID     string `json:"actor_id"`
	Role        string `json:"role"`
	ModelFamily string `json:"model_family,omitempty"`
}

// SoDValidator is an external Layer 2 Separation-of-Duties hook interface
// (e.g., CausalSoDGraph) invoked during ProtocolSpecV3.Validate(), execution,
// and offline transcript verification.
type SoDValidator interface {
	ValidateSoD(spec ProtocolSpecV3, action SoDAction) error
}

type preparedSoDValidator interface {
	SoDValidator
	PrepareSoD(spec ProtocolSpecV3) SoDValidator
}

// ReviewSeverity classifies witness findings in a GradedReview.
type ReviewSeverity string

const (
	SeverityAdvisory ReviewSeverity = "advisory"
	SeverityMinor    ReviewSeverity = "minor"
	SeverityMajor    ReviewSeverity = "major"
	SeverityCritical ReviewSeverity = "critical"
	SeverityBlocking ReviewSeverity = "blocking"
)

func protoErrToError(e protov3.ProtoErr) error {
	sentinel := ErrProtocolV3Spec
	switch e.Sentinel {
	case "ErrProtocolV3Cycle":
		sentinel = ErrProtocolV3Cycle
	case "ErrProtocolV3Unreachable":
		sentinel = ErrProtocolV3Unreachable
	case "ErrProtocolV3SoD":
		sentinel = ErrProtocolV3SoD
	case "ErrProtocolV3Quorum":
		sentinel = ErrProtocolV3Quorum
	case "ErrProtocolV3Review":
		sentinel = ErrProtocolV3Review
	}
	if e.HasBounds {
		return newBoundValidationError(sentinel, e.Field, e.Actual, e.Limit, e.Reason, e.Hint)
	}
	return newValidationError(sentinel, e.Field, e.Reason, e.Hint)
}

// Valid reports whether s is a recognized ReviewSeverity enum value.
func (s ReviewSeverity) Valid() bool {
	return len(s) <= 32 && protov3.ReviewSeverityValid(string(s))
}

// Rank returns a monotonic severity rank (1=advisory .. 5=blocking), or 0 if invalid.
func (s ReviewSeverity) Rank() int {
	if len(s) > 32 {
		return 0
	}
	return int(protov3.ReviewSeverityRank(string(s)))
}

// IsBlocking reports whether severity s is treated as blocking under policy.
func (s ReviewSeverity) IsBlocking(policy GradedReviewPolicy) bool {
	return len(s) <= 32 && protov3.ReviewSeverityIsBlocking(string(s), policy.BlockOnCritical)
}

// GradedReviewPolicy sets stage-level thresholds over graded witness reviews.
type GradedReviewPolicy struct {
	MaxAllowedMajor int     `json:"max_allowed_major,omitempty"`
	BlockOnCritical bool    `json:"block_on_critical,omitempty"`
	MinAverageScore float64 `json:"min_average_score,omitempty"`
}

// Validate checks bounds and floating-point finiteness on p.
func (p GradedReviewPolicy) Validate() error {
	res, err := protov3.TryValidateGradedReviewPolicy(int64(p.MaxAllowedMajor), normalizeScore(p.MinAverageScore))
	if err != nil {
		return newValidationError(ErrProtocolV3Spec, "min_average_score", err.Error(), "set finite min_average_score in [0.0, 1.0]")
	}
	if !res.Ok {
		return protoErrToError(res.Err)
	}
	return nil
}

// GradedReview is an Ed25519-signed witness evaluation bound to
// ProtocolV3ReviewSignDomain ("nexum/protocol-v3/review/v3\x00").
type GradedReview struct {
	ProtocolID         string         `json:"protocol_id"`
	StageID            string         `json:"stage_id"`
	TargetDigest       string         `json:"target_digest,omitempty"`
	ReviewerID         string         `json:"reviewer_id"`
	ModelFamily        string         `json:"model_family"`
	Severity           ReviewSeverity `json:"severity"`
	Approve            bool           `json:"approve"`
	Score              float64        `json:"score"`
	Assessment         string         `json:"assessment"`
	AssessmentDigest   string         `json:"assessment_digest,omitempty"`
	AssessmentStreamID string         `json:"assessment_stream_id,omitempty"`
	ChallengeDigest    string         `json:"challenge_digest"`
	Signature          []byte         `json:"signature"`
}

type gradedReviewSignPayload struct {
	ProtocolID         string         `json:"protocol_id"`
	StageID            string         `json:"stage_id"`
	TargetDigest       string         `json:"target_digest,omitempty"`
	ReviewerID         string         `json:"reviewer_id"`
	ModelFamily        string         `json:"model_family"`
	Severity           ReviewSeverity `json:"severity"`
	Approve            bool           `json:"approve"`
	Score              float64        `json:"score"`
	Assessment         string         `json:"assessment"`
	AssessmentDigest   string         `json:"assessment_digest,omitempty"`
	AssessmentStreamID string         `json:"assessment_stream_id,omitempty"`
	ChallengeDigest    string         `json:"challenge_digest"`
}

func normalizeScore(v float64) float64 {
	if v == 0 {
		return 0 // Canonicalize -0.0 to +0.0 before JSON marshaling.
	}
	return v
}

func toProtoGradedReview(rev GradedReview) protov3.GradedReviewSpec {
	return protov3.GradedReviewSpec{
		ProtocolId:         rev.ProtocolID,
		StageId:            rev.StageID,
		TargetDigest:       rev.TargetDigest,
		ReviewerId:         rev.ReviewerID,
		ModelFamily:        rev.ModelFamily,
		Severity:           string(rev.Severity),
		Approve:            rev.Approve,
		Score:              normalizeScore(rev.Score),
		AssessmentValid:    validateUTF8TextField(ErrProtocolV3Review, "assessment", rev.Assessment, false, maxProtocolV3TextBytes, "non-empty", "len") == nil,
		AssessmentDigest:   rev.AssessmentDigest,
		AssessmentStreamId: rev.AssessmentStreamID,
		ChallengeDigest:    rev.ChallengeDigest,
	}
}

func validateGradedReviewShape(rev GradedReview) error {
	if err := validateAccordIDField(ErrProtocolV3Review, "protocol_id", rev.ProtocolID, "provide a valid protocol_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrProtocolV3Review, "stage_id", rev.StageID, "provide a valid stage_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return err
	}
	if err := validateProtocolHashField(ErrProtocolV3Review, "reviewer_id", rev.ReviewerID, "set reviewer_id to Public.ID() (64-char SHA-256 hex)"); err != nil {
		return err
	}
	if rev.TargetDigest != "" {
		if err := validateProtocolHashField(ErrProtocolV3Review, "target_digest", rev.TargetDigest, "set target_digest to a 64-char lowercase hex SHA-256 digest"); err != nil {
			return err
		}
	}
	if err := validateModelFamilyField(ErrProtocolV3Review, "model_family", rev.ModelFamily); err != nil {
		return err
	}
	if err := validateScoreField(ErrProtocolV3Review, "score", rev.Score); err != nil {
		return err
	}
	if err := validateUTF8TextField(ErrProtocolV3Review, "assessment", rev.Assessment, false, maxProtocolV3TextBytes, "assessment must be non-empty valid UTF-8 without NUL or control chars", "keep assessment <= 4096 bytes"); err != nil {
		return err
	}
	if rev.AssessmentDigest != "" {
		if err := validateProtocolHashField(ErrProtocolV3Review, "assessment_digest", rev.AssessmentDigest, "set assessment_digest to a 64-char lowercase hex SHA-256 digest"); err != nil {
			return err
		}
	}
	if rev.AssessmentStreamID != "" {
		if err := validateAccordIDField(ErrProtocolV3Review, "assessment_stream_id", rev.AssessmentStreamID, "provide a valid assessment_stream_id (1..128 bytes)"); err != nil {
			return err
		}
	}
	if err := validateProtocolHashField(ErrProtocolV3Review, "challenge_digest", rev.ChallengeDigest, "compute challenge_digest via ComputeReviewChallengeDigest"); err != nil {
		return err
	}
	if len(rev.Severity) > 32 || !validUTF8NoControl(string(rev.Severity)) {
		return newValidationError(ErrProtocolV3Review, "severity", fmt.Sprintf("invalid review severity %q", rev.Severity), "use advisory, minor, major, critical, or blocking")
	}
	res, err := protov3.TryValidateGradedReviewShape(toProtoGradedReview(rev))
	if err != nil {
		return newValidationError(ErrProtocolV3Review, "review", err.Error(), "fix invalid graded review field")
	}
	if !res.Ok {
		return protoErrToError(res.Err)
	}
	return nil
}

func appendProtocolV3LenField(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(s)))
	return append(dst, s...)
}

func computeReviewChallengeDigestBytes(specDigest, stageID, targetDigest string) [sha256.Size]byte {
	var stackBuf [512]byte
	buf := append(stackBuf[:0], ProtocolV3ReviewSignDomain...)
	buf = appendProtocolV3LenField(buf, specDigest)
	buf = appendProtocolV3LenField(buf, stageID)
	buf = appendProtocolV3LenField(buf, targetDigest)
	return sha256.Sum256(buf)
}

func computeReviewChallengeDigestFromSpecDigest(specDigest, stageID, targetDigest string) string {
	sum := computeReviewChallengeDigestBytes(specDigest, stageID, targetDigest)
	return hex.EncodeToString(sum[:])
}

// ComputeReviewChallengeDigestFromDigest derives the canonical SHA-256
// ChallengeDigest from a precomputed specDigest (returned by ProtocolSpecV3.Digest),
// avoiding repeated full-spec JSON marshaling when verifying or signing multiple
// reviews against the same specification.
func ComputeReviewChallengeDigestFromDigest(specDigest, stageID, targetDigest string) (string, error) {
	if err := validateProtocolHashField(ErrProtocolV3Spec, "spec_digest", specDigest, "compute spec_digest via spec.Digest()"); err != nil {
		return "", err
	}
	if err := validateAccordIDField(ErrProtocolV3Review, "stage_id", stageID, "provide a valid stage_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return "", err
	}
	if err := validateProtocolHashField(ErrProtocolV3Review, "target_digest", targetDigest, "set target_digest to a 64-char lowercase hex SHA-256 digest"); err != nil {
		return "", err
	}
	return computeReviewChallengeDigestFromSpecDigest(specDigest, stageID, targetDigest), nil
}

// ComputeReviewChallengeDigest derives the canonical SHA-256 ChallengeDigest
// cryptographically pinning a GradedReview to a specific ProtocolSpecV3
// instance (via spec.Digest(), including Nonce, Participants, Stages,
// Transitions, and ReviewPolicy), StageID, and TargetDigest.
func ComputeReviewChallengeDigest(spec ProtocolSpecV3, stageID, targetDigest string) (string, error) {
	if err := validateAccordIDField(ErrProtocolV3Review, "stage_id", stageID, "provide a valid stage_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return "", err
	}
	if err := validateProtocolHashField(ErrProtocolV3Review, "target_digest", targetDigest, "set target_digest to a 64-char lowercase hex SHA-256 digest"); err != nil {
		return "", err
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return "", err
	}
	return computeReviewChallengeDigestFromSpecDigest(specDigest, stageID, targetDigest), nil
}

func protocolV3SignMessageInto(dst []byte, domain string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	dst = append(dst, domain...)
	dst = append(dst, sum[:]...)
	return dst, nil
}

func protocolV3Sign(id Identity, domain string, payload any) ([]byte, error) {
	if _, err := id.Public(); err != nil {
		return nil, newValidationError(ErrProtocolV3Signature, "identity", err.Error(), "provide a valid Ed25519 signing Identity")
	}
	var msgBuf [128]byte
	msg, err := protocolV3SignMessageInto(msgBuf[:0], domain, payload)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(id.Signing, msg), nil
}

func protocolV3VerifyValidatedPub(pub Public, domain string, payload any, sig []byte) error {
	if len(sig) != ed25519.SignatureSize {
		return newBoundValidationError(
			ErrProtocolV3Signature,
			"signature",
			int64(len(sig)),
			ed25519.SignatureSize,
			"invalid Ed25519 signature byte length",
			"provide a 64-byte Ed25519 signature",
		)
	}
	var msgBuf [128]byte
	msg, err := protocolV3SignMessageInto(msgBuf[:0], domain, payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub.Signing, msg, sig) {
		return newValidationError(ErrProtocolV3Signature, "signature", "Ed25519 signature verification failed", "ensure payload matches signed digest and signer public key")
	}
	return nil
}

func protocolV3Verify(pub Public, domain string, payload any, sig []byte) error {
	if err := pub.Validate(); err != nil {
		return newValidationError(ErrProtocolV3Signature, "public_key", err.Error(), "provide a valid Ed25519 Public key")
	}
	return protocolV3VerifyValidatedPub(pub, domain, payload, sig)
}

func gradedReviewPayload(rev GradedReview) gradedReviewSignPayload {
	return gradedReviewSignPayload{
		ProtocolID:         rev.ProtocolID,
		StageID:            rev.StageID,
		TargetDigest:       rev.TargetDigest,
		ReviewerID:         rev.ReviewerID,
		ModelFamily:        rev.ModelFamily,
		Severity:           rev.Severity,
		Approve:            rev.Approve,
		Score:              normalizeScore(rev.Score),
		Assessment:         rev.Assessment,
		AssessmentDigest:   rev.AssessmentDigest,
		AssessmentStreamID: rev.AssessmentStreamID,
		ChallengeDigest:    rev.ChallengeDigest,
	}
}

// SignGradedReview validates rev, binds ReviewerID to id, and signs it with
// Ed25519 under ProtocolV3ReviewSignDomain ("nexum/protocol-v3/review/v3\x00").
func SignGradedReview(id Identity, rev GradedReview) (GradedReview, error) {
	pub, err := id.Public()
	if err != nil {
		return GradedReview{}, newValidationError(ErrProtocolV3Signature, "identity", err.Error(), "provide a valid Ed25519 signing Identity")
	}
	out := rev
	out.Score = normalizeScore(out.Score)
	if out.ReviewerID == "" {
		out.ReviewerID = pub.ID()
	} else if out.ReviewerID != pub.ID() {
		return GradedReview{}, newValidationError(
			ErrProtocolV3Review,
			"reviewer_id",
			"reviewer_id does not match signing identity ID",
			"leave reviewer_id empty or set it to signer's Public.ID()",
		)
	}
	if err := validateGradedReviewShape(out); err != nil {
		return GradedReview{}, err
	}
	sig, err := protocolV3Sign(id, ProtocolV3ReviewSignDomain, gradedReviewPayload(out))
	if err != nil {
		return GradedReview{}, err
	}
	out.Signature = sig
	return out, nil
}

// VerifyGradedReview verifies structural invariants and the Ed25519 signature
// of rev against pub under ProtocolV3ReviewSignDomain.
func VerifyGradedReview(pub Public, rev GradedReview) error {
	if err := pub.Validate(); err != nil {
		return newValidationError(ErrProtocolV3Signature, "public_key", err.Error(), "provide a valid Ed25519 Public key")
	}
	if rev.ReviewerID != pub.ID() {
		return newValidationError(
			ErrProtocolV3Review,
			"reviewer_id",
			"reviewer_id does not match signer public key ID",
			"verify with the Public key matching rev.ReviewerID",
		)
	}
	return verifyGradedReviewKnownSigner(pub, rev)
}

func verifyGradedReviewKnownSigner(pub Public, rev GradedReview) error {
	if err := validateGradedReviewShape(rev); err != nil {
		return err
	}
	return protocolV3VerifyValidatedPub(pub, ProtocolV3ReviewSignDomain, gradedReviewPayload(rev), rev.Signature)
}

// QuorumStatus represents the settlement state of an M-of-N witness quorum.
type QuorumStatus string

const (
	QuorumPending  QuorumStatus = "pending"
	QuorumAccepted QuorumStatus = "accepted"
	QuorumRejected QuorumStatus = "rejected"
)

// WitnessQuorum configures an M-of-N witness quorum with optional model-family
// diversity constraints. Enforces 1 <= RequiredM <= TotalN.
type WitnessQuorum struct {
	RequiredM                int  `json:"required_m"`
	TotalN                   int  `json:"total_n"`
	RequiredFamilies         int  `json:"required_families,omitempty"`
	RequireStrictCrossFamily bool `json:"require_strict_cross_family,omitempty"`
}

func toProtoQuorum(q WitnessQuorum) protov3.QuorumSpec {
	return protov3.QuorumSpec{
		RequiredM:                int64(q.RequiredM),
		TotalN:                   int64(q.TotalN),
		RequiredFamilies:         int64(q.RequiredFamilies),
		RequireStrictCrossFamily: q.RequireStrictCrossFamily,
	}
}

// Validate checks 1 <= RequiredM <= TotalN and family diversity bounds.
func (q WitnessQuorum) Validate() error {
	res, err := protov3.TryValidateWitnessQuorum(toProtoQuorum(q))
	if err != nil {
		return newValidationError(ErrProtocolV3Quorum, "quorum", err.Error(), "ensure valid quorum bounds")
	}
	if !res.Ok {
		return protoErrToError(res.Err)
	}
	return nil
}

// QuorumEvaluation captures the deterministic settlement evaluation of reviews.
type QuorumEvaluation struct {
	Status                QuorumStatus `json:"status"`
	Reason                string       `json:"reason,omitempty"`
	ApprovalCount         int          `json:"approval_count"`
	BlockingCount         int          `json:"blocking_count"`
	MajorCount            int          `json:"major_count"`
	DistinctFamilies      []string     `json:"distinct_families,omitempty"`
	AverageScore          float64      `json:"average_score"`
	ApprovingAverageScore float64      `json:"approving_average_score"`
	RemainingCapacity     int          `json:"remaining_capacity"`
}

// EvaluateQuorum evaluates reviews against q using default severity rules
// (SeverityBlocking and Approve=false count as blocking failures; early-settles
// Accepted at M approvals meeting family diversity, and early-rejects Rejected
// as soon as blocking failures exceed N-M).
func (q WitnessQuorum) EvaluateQuorum(reviews []GradedReview) (QuorumEvaluation, error) {
	// Default policy for bare EvaluateQuorum: do not block on SeverityMajor or
	// SeverityCritical unless caller uses EvaluateQuorumWithPolicy.
	defaultPolicy := GradedReviewPolicy{
		MaxAllowedMajor: q.TotalN,
		BlockOnCritical: false,
		MinAverageScore: 0.0,
	}
	return q.EvaluateQuorumWithContext(reviews, defaultPolicy, "")
}

// EvaluateQuorumWithPolicy evaluates reviews against q and policy.
func (q WitnessQuorum) EvaluateQuorumWithPolicy(reviews []GradedReview, policy GradedReviewPolicy) (QuorumEvaluation, error) {
	return q.EvaluateQuorumWithContext(reviews, policy, "")
}

// EvaluateQuorumWithContext evaluates reviews against q, policy, and an
// optional workerModelFamily (used when RequireStrictCrossFamily is enabled to
// ensure approving witnesses come from distinct families that do not match the
// worker's own model family).
func (q WitnessQuorum) EvaluateQuorumWithContext(reviews []GradedReview, policy GradedReviewPolicy, workerModelFamily string) (QuorumEvaluation, error) {
	if err := q.Validate(); err != nil {
		return QuorumEvaluation{}, err
	}
	if err := policy.Validate(); err != nil {
		return QuorumEvaluation{}, err
	}
	if len(reviews) > q.TotalN {
		return QuorumEvaluation{}, newBoundValidationError(
			ErrProtocolV3Quorum,
			"reviews",
			int64(len(reviews)),
			int64(q.TotalN),
			"review count exceeds total_n",
			"submit at most total_n reviews",
		)
	}
	for i, rev := range reviews {
		if !protocolHash(rev.ReviewerID) {
			return QuorumEvaluation{}, validateProtocolHashField(ErrProtocolV3Review, fmt.Sprintf("reviews[%d].reviewer_id", i), rev.ReviewerID, "use a valid Public.ID() for reviewer_id")
		}
		if len(rev.ModelFamily) > MaxProtocolV3ModelFamilyBytes || !validUTF8NoControl(rev.ModelFamily) {
			return QuorumEvaluation{}, validateModelFamilyField(ErrProtocolV3Review, fmt.Sprintf("reviews[%d].model_family", i), rev.ModelFamily)
		}
		if err := validateScoreField(ErrProtocolV3Review, fmt.Sprintf("reviews[%d].score", i), rev.Score); err != nil {
			return QuorumEvaluation{}, err
		}
	}
	pRevs := make([]protov3.GradedReviewSpec, len(reviews))
	for i, rev := range reviews {
		pRevs[i] = protov3.GradedReviewSpec{
			ReviewerId:      rev.ReviewerID,
			ModelFamily:     rev.ModelFamily,
			Severity:        string(rev.Severity),
			Approve:         rev.Approve,
			Score:           normalizeScore(rev.Score),
			AssessmentValid: true,
		}
	}
	res, err := protov3.TryEvaluateQuorumWithContext(
		toProtoQuorum(q),
		int64(policy.MaxAllowedMajor),
		policy.BlockOnCritical,
		normalizeScore(policy.MinAverageScore),
		pRevs,
		workerModelFamily,
	)
	if err != nil {
		return QuorumEvaluation{}, newValidationError(ErrProtocolV3Review, "reviews", err.Error(), "fix invalid review input")
	}
	if !res.Ok {
		e := res.Err
		if e.Field == "reviewer_id" {
			seen := make(map[string]bool, len(reviews))
			for idx, rev := range reviews {
				if seen[rev.ReviewerID] {
					e.Field = fmt.Sprintf("reviews[%d].reviewer_id", idx)
					break
				}
				seen[rev.ReviewerID] = true
			}
		}
		return QuorumEvaluation{}, protoErrToError(e)
	}
	fams := res.Val.DistinctFamilies
	if fams == nil {
		fams = []string{}
	}
	return QuorumEvaluation{
		Status:                QuorumStatus(res.Val.Status),
		Reason:                res.Val.Reason,
		ApprovalCount:         int(res.Val.ApprovalCount),
		BlockingCount:         int(res.Val.BlockingCount),
		MajorCount:            int(res.Val.MajorCount),
		DistinctFamilies:      fams,
		AverageScore:          res.Val.AverageScore,
		ApprovingAverageScore: res.Val.ApprovingAverageScore,
		RemainingCapacity:     int(res.Val.RemainingCapacity),
	}, nil
}

// StageKind categorizes a stage in a ProtocolSpecV3 DAG.
type StageKind string

const (
	StageKindWork        StageKind = "work"
	StageKindReview      StageKind = "review"
	StageKindSpeculative StageKind = "speculative"
	StageKindAccord      StageKind = "accord"
	StageKindTerminal    StageKind = "terminal"
)

// StageSpec declares one stage node inside a ProtocolSpecV3 DAG.
type StageSpec struct {
	ID                     string              `json:"id"`
	Name                   string              `json:"name,omitempty"`
	Kind                   StageKind           `json:"kind,omitempty"`
	Entry                  bool                `json:"entry,omitempty"`
	Terminal               bool                `json:"terminal,omitempty"`
	Quorum                 *WitnessQuorum      `json:"quorum,omitempty"`
	ReviewPolicy           *GradedReviewPolicy `json:"review_policy,omitempty"`
	MaxSpeculativeAttempts int                 `json:"max_speculative_attempts,omitempty"`
	AllowedWorkers         []string            `json:"allowed_workers,omitempty"`
	AllowedWitnesses       []string            `json:"allowed_witnesses,omitempty"`
	AllowedDeciders        []string            `json:"allowed_deciders,omitempty"`
}

// TransitionCondition gates a directed edge between stages in ProtocolSpecV3.
type TransitionCondition string

const (
	TransitionAlways         TransitionCondition = "always"
	TransitionOnAccepted     TransitionCondition = "on_accepted"
	TransitionOnRejected     TransitionCondition = "on_rejected"
	TransitionOnWinnerCommit TransitionCondition = "on_winner_commit"
)

func (c TransitionCondition) normalized() TransitionCondition {
	if c == "" {
		return TransitionOnAccepted
	}
	return c
}

func (c TransitionCondition) valid() bool {
	switch c {
	case "", TransitionAlways, TransitionOnAccepted, TransitionOnRejected, TransitionOnWinnerCommit:
		return true
	default:
		return false
	}
}

// TransitionRule declares one directed edge from From -> To in ProtocolSpecV3.
type TransitionRule struct {
	From      string              `json:"from"`
	To        string              `json:"to"`
	Condition TransitionCondition `json:"condition,omitempty"`
	Label     string              `json:"label,omitempty"`
}

// ProtocolSpecV3 is a declarative multi-stage DAG state machine specification
// supporting M-of-N witness quorums, graded review policies, speculative
// hedging stages, and pluggable Layer-2 Separation of Duties validation.
type ProtocolSpecV3 struct {
	Version      int                `json:"version,omitempty"`
	ProtocolID   string             `json:"protocol_id"`
	Nonce        string             `json:"nonce,omitempty"`
	Purpose      string             `json:"purpose,omitempty"`
	Participants []Public           `json:"participants,omitempty"`
	Stages       []StageSpec        `json:"stages"`
	Transitions  []TransitionRule   `json:"transitions,omitempty"`
	ReviewPolicy GradedReviewPolicy `json:"review_policy"`
	SoDValidator SoDValidator       `json:"-"`
}

// Digest returns a domain-separated canonical SHA-256 digest of the spec.
func (s ProtocolSpecV3) Digest() (string, error) {
	raw, err := json.Marshal(struct {
		Domain string         `json:"domain"`
		Spec   ProtocolSpecV3 `json:"spec"`
	}{
		Domain: ProtocolV3SpecHashDomain,
		Spec:   s,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

type validatedSpecV3 struct {
	pubByID         map[string]Public
	stageSpecByID   map[string]StageSpec
	explicitEntries []string
}

func (s ProtocolSpecV3) validateInternal() (validatedSpecV3, error) {
	val, _, err := s.validateAndTopo()
	return val, err
}

func (s ProtocolSpecV3) validateAndTopo() (validatedSpecV3, []string, error) {
	if s.Version != 0 && s.Version != ProtocolVersionV3 {
		return validatedSpecV3{}, nil, newBoundValidationError(ErrProtocolV3Spec, "version", int64(s.Version), ProtocolVersionV3, fmt.Sprintf("unsupported protocol version %d (must be 0 or %d)", s.Version, ProtocolVersionV3), "set version to ProtocolVersionV3 (3) or omit")
	}
	if err := s.ReviewPolicy.Validate(); err != nil {
		return validatedSpecV3{}, nil, err
	}
	if err := validateAccordIDField(ErrProtocolV3Spec, "protocol_id", s.ProtocolID, "provide a valid protocol_id (1..128 bytes)"); err != nil {
		return validatedSpecV3{}, nil, err
	}
	if s.Nonce != "" {
		if err := validateAccordIDField(ErrProtocolV3Spec, "nonce", s.Nonce, "leave nonce empty or provide valid nonce ID"); err != nil {
			return validatedSpecV3{}, nil, err
		}
	}
	if s.Purpose != "" {
		if err := validateUTF8TextField(ErrProtocolV3Spec, "purpose", s.Purpose, true, maxProtocolV3TextBytes, "purpose must be valid UTF-8 without NUL or control chars", "keep purpose <= 4096 bytes"); err != nil {
			return validatedSpecV3{}, nil, err
		}
	}
	if len(s.Stages) > maxProtocolV3Stages {
		return validatedSpecV3{}, nil, newBoundValidationError(ErrProtocolV3Spec, "stages", int64(len(s.Stages)), maxProtocolV3Stages, "exceeds max stage count", "keep stages <= 256")
	}
	if len(s.Transitions) > maxProtocolV3Transitions {
		return validatedSpecV3{}, nil, newBoundValidationError(ErrProtocolV3Spec, "transitions", int64(len(s.Transitions)), maxProtocolV3Transitions, "exceeds max transition count", "keep transitions <= 1024")
	}
	participants := make(map[string]Public, len(s.Participants))
	signingKeys := make(map[string]bool, len(s.Participants))
	partIDs := make([]string, 0, len(s.Participants))
	for i, p := range s.Participants {
		if err := p.Validate(); err != nil {
			return validatedSpecV3{}, nil, newValidationError(ErrProtocolV3Spec, fmt.Sprintf("participants[%d]", i), err.Error(), "provide a valid Ed25519 Public identity")
		}
		pid := p.ID()
		if _, dup := participants[pid]; dup {
			return validatedSpecV3{}, nil, newValidationError(ErrProtocolV3Spec, fmt.Sprintf("participants[%d]", i), fmt.Sprintf("duplicate participant id %s", pid), "ensure each participant appears once in spec.participants")
		}
		if signingKeys[string(p.Signing)] {
			return validatedSpecV3{}, nil, newValidationError(ErrProtocolV3Spec, fmt.Sprintf("participants[%d].signing", i), "duplicate participant signing key", "ensure each participant has a unique Ed25519 signing key")
		}
		participants[pid] = p
		signingKeys[string(p.Signing)] = true
		partIDs = append(partIDs, pid)
	}
	stageByID := make(map[string]StageSpec, len(s.Stages))
	var explicitEntries []string
	stagesF5 := make([]protov3.StageSpecF5, len(s.Stages))
	for i, st := range s.Stages {
		if err := validateAccordIDField(ErrProtocolV3Spec, fmt.Sprintf("stages[%d].id", i), st.ID, "provide valid stage id"); err != nil {
			return validatedSpecV3{}, nil, err
		}
		if st.Name != "" {
			if err := validateUTF8TextField(ErrProtocolV3Spec, fmt.Sprintf("stages[%d].name", i), st.Name, true, maxProtocolV3TextBytes, "stage name must be valid UTF-8 without NUL or control chars", "keep stage name <= 4096 bytes"); err != nil {
				return validatedSpecV3{}, nil, err
			}
		}
		if st.Quorum != nil {
			if err := st.Quorum.Validate(); err != nil {
				return validatedSpecV3{}, nil, err
			}
		}
		if st.ReviewPolicy != nil {
			if err := st.ReviewPolicy.Validate(); err != nil {
				return validatedSpecV3{}, nil, err
			}
		}
		if len(st.Kind) > 32 || !validUTF8NoControl(string(st.Kind)) {
			return validatedSpecV3{}, nil, newValidationError(ErrProtocolV3Spec, fmt.Sprintf("stages[%d].kind", i), fmt.Sprintf("invalid stage kind %q", st.Kind), "use work, review, speculative, accord, terminal, or empty")
		}
		if len(st.AllowedWorkers) > 256 || len(st.AllowedWitnesses) > 256 || len(st.AllowedDeciders) > 256 {
			return validatedSpecV3{}, nil, newBoundValidationError(ErrProtocolV3Spec, fmt.Sprintf("stages[%d]", i), 257, 256, "stage actor slice exceeds 256", "keep stage actor lists <= 256")
		}
		for j, id := range st.AllowedWorkers {
			if err := validateProtocolHashField(ErrProtocolV3Spec, fmt.Sprintf("stages[%d].allowed_workers[%d]", i, j), id, "use valid 64-char actor ID"); err != nil {
				return validatedSpecV3{}, nil, err
			}
		}
		for j, id := range st.AllowedWitnesses {
			if err := validateProtocolHashField(ErrProtocolV3Spec, fmt.Sprintf("stages[%d].allowed_witnesses[%d]", i, j), id, "use valid 64-char actor ID"); err != nil {
				return validatedSpecV3{}, nil, err
			}
		}
		for j, id := range st.AllowedDeciders {
			if err := validateProtocolHashField(ErrProtocolV3Spec, fmt.Sprintf("stages[%d].allowed_deciders[%d]", i, j), id, "use valid 64-char actor ID"); err != nil {
				return validatedSpecV3{}, nil, err
			}
		}
		sf := protov3.StageSpecF5{
			Id:                     st.ID,
			NameEmpty:              st.Name == "",
			NameValid:              true,
			Kind:                   string(st.Kind),
			Entry:                  st.Entry,
			Terminal:               st.Terminal,
			MaxSpeculativeAttempts: int64(st.MaxSpeculativeAttempts),
			AllowedWorkers:         st.AllowedWorkers,
			AllowedWitnesses:       st.AllowedWitnesses,
			AllowedDeciders:        st.AllowedDeciders,
		}
		if st.Quorum != nil {
			sf.HasQuorum = true
			sf.Quorum = toProtoQuorum(*st.Quorum)
		}
		if st.ReviewPolicy != nil {
			sf.HasReviewPolicy = true
			sf.MaxAllowedMajor = int64(st.ReviewPolicy.MaxAllowedMajor)
			sf.BlockOnCritical = st.ReviewPolicy.BlockOnCritical
			sf.MinAverageScore = normalizeScore(st.ReviewPolicy.MinAverageScore)
		}
		stagesF5[i] = sf
		if _, dup := stageByID[st.ID]; !dup {
			stageByID[st.ID] = st
		}
		if st.Entry {
			explicitEntries = append(explicitEntries, st.ID)
		}
	}
	transF5 := make([]protov3.TransitionSpecF5, len(s.Transitions))
	for i, tr := range s.Transitions {
		if err := validateAccordIDField(ErrProtocolV3Spec, fmt.Sprintf("transitions[%d].from", i), tr.From, "reference valid stage id"); err != nil {
			return validatedSpecV3{}, nil, err
		}
		if err := validateAccordIDField(ErrProtocolV3Spec, fmt.Sprintf("transitions[%d].to", i), tr.To, "reference valid stage id"); err != nil {
			return validatedSpecV3{}, nil, err
		}
		if len(tr.Condition) > 32 || !validUTF8NoControl(string(tr.Condition)) {
			return validatedSpecV3{}, nil, newValidationError(ErrProtocolV3Spec, fmt.Sprintf("transitions[%d].condition", i), "invalid transition condition", "use always, on_accepted, on_rejected, on_winner_commit, or empty")
		}
		if tr.Label != "" && !validUTF8NoControl(tr.Label) {
			return validatedSpecV3{}, nil, newValidationError(ErrProtocolV3Spec, fmt.Sprintf("transitions[%d].label", i), "must be valid UTF-8 without NUL or control chars", "remove control characters from label")
		}
		transF5[i] = protov3.TransitionSpecF5{
			FromStage:  tr.From,
			ToStage:    tr.To,
			Condition:  string(tr.Condition),
			LabelEmpty: tr.Label == "",
			LabelValid: true,
		}
	}
	res, err := protov3.TryValidateProtocolSpecV3(
		int64(s.Version), s.ProtocolID, s.Nonce, s.Purpose == "", true,
		int64(s.ReviewPolicy.MaxAllowedMajor), s.ReviewPolicy.BlockOnCritical, normalizeScore(s.ReviewPolicy.MinAverageScore),
		partIDs, stagesF5, transF5,
	)
	if err != nil {
		return validatedSpecV3{}, nil, newValidationError(ErrProtocolV3Spec, "spec", err.Error(), "fix invalid protocol spec fields")
	}
	if !res.Ok {
		return validatedSpecV3{}, nil, protoErrToError(enrichSpecProtoErr(s, res.Err))
	}
	if s.SoDValidator != nil {
		validator := s.SoDValidator
		if prep, ok := validator.(preparedSoDValidator); ok {
			validator = prep.PrepareSoD(s)
		}
		for i, st := range s.Stages {
			roles := []struct {
				role string
				ids  []string
			}{
				{"worker", st.AllowedWorkers},
				{"witness", st.AllowedWitnesses},
				{"decider", st.AllowedDeciders},
			}
			for _, r := range roles {
				for j, id := range r.ids {
					if err := validator.ValidateSoD(s, SoDAction{ProtocolID: s.ProtocolID, StageID: st.ID, ActorID: id, Role: r.role}); err != nil {
						return validatedSpecV3{}, nil, fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].allowed_%ss[%d]", i, r.role, j), fmt.Sprintf("actor %s rejected for role %s on stage %q", id, r.role, st.ID), "resolve separation-of-duties conflict for actor"), err)
					}
				}
			}
		}
	}
	return validatedSpecV3{pubByID: participants, stageSpecByID: stageByID, explicitEntries: explicitEntries}, res.Val, nil
}

// Validate checks structural, typing, quorum, DAG, reachability, and
// separation-of-duties invariants for s.
func (s ProtocolSpecV3) Validate() error {
	_, err := s.validateInternal()
	return err
}

func enrichSpecProtoErr(s ProtocolSpecV3, e protov3.ProtoErr) protov3.ProtoErr {
	switch e.Field {
	case "stages.id":
		seen := make(map[string]bool, len(s.Stages))
		for i, st := range s.Stages {
			if seen[st.ID] {
				e.Field = fmt.Sprintf("stages[%d].id", i)
				return e
			}
			seen[st.ID] = true
		}
	case "stages.kind":
		for i, st := range s.Stages {
			switch st.Kind {
			case "", StageKindWork, StageKindReview, StageKindSpeculative, StageKindAccord, StageKindTerminal:
			default:
				e.Field = fmt.Sprintf("stages[%d].kind", i)
				return e
			}
		}
	case "stages.max_speculative_attempts":
		for i, st := range s.Stages {
			if st.MaxSpeculativeAttempts < 0 || st.MaxSpeculativeAttempts > maxProtocolV3Attempts {
				e.Field = fmt.Sprintf("stages[%d].max_speculative_attempts", i)
				return e
			}
		}
	case "stages.allowed_witnesses":
		if e.Sentinel == "ErrProtocolV3Quorum" {
			for i, st := range s.Stages {
				if st.Quorum != nil && len(st.AllowedWitnesses) > 0 && len(st.AllowedWitnesses) < st.Quorum.TotalN {
					e.Field = fmt.Sprintf("stages[%d].allowed_witnesses", i)
					return e
				}
			}
		}
		if e.Sentinel == "ErrProtocolV3SoD" {
			for i, st := range s.Stages {
				for j, wit := range st.AllowedWitnesses {
					if slices.Contains(st.AllowedWorkers, wit) {
						e.Field = fmt.Sprintf("stages[%d].allowed_witnesses[%d]", i, j)
						return e
					}
				}
			}
		}
	case "transitions":
		if e.Sentinel == "ErrProtocolV3Cycle" {
			for i, tr := range s.Transitions {
				if tr.From == tr.To {
					e.Field = fmt.Sprintf("transitions[%d]", i)
					return e
				}
			}
		}
	}
	return e
}

func (s ProtocolSpecV3) entryStageIDs(explicit []string) []string {
	if len(explicit) > 0 {
		return explicit
	}
	hasIncoming := make(map[string]bool, len(s.Stages))
	for _, tr := range s.Transitions {
		hasIncoming[tr.To] = true
	}
	for _, st := range s.Stages {
		if !hasIncoming[st.ID] {
			return []string{st.ID}
		}
	}
	return nil
}

// TopologicalOrder returns a deterministic topological ordering of s.Stages
// after verifying s.Validate().
func (s ProtocolSpecV3) TopologicalOrder() ([]string, error) {
	_, order, err := s.validateAndTopo()
	if err != nil {
		return nil, err
	}
	return order, nil
}

// --- SpeculativeAttemptSet (Parallel Hedging with At-Most-One Winner) ---

// SpeculativeAttemptStatus tracks the lifecycle state of a speculative hedging attempt.
type SpeculativeAttemptStatus string

const (
	AttemptRegistered SpeculativeAttemptStatus = "registered"
	AttemptReported   SpeculativeAttemptStatus = "reported"
	AttemptCommitted  SpeculativeAttemptStatus = "committed"
	AttemptPruned     SpeculativeAttemptStatus = "pruned"
)

// SpeculativeAttempt records one parallel hedging attempt on (ProtocolID, StageID).
type SpeculativeAttempt struct {
	ProtocolID        string                   `json:"protocol_id"`
	SpecDigest        string                   `json:"spec_digest,omitempty"`
	StageID           string                   `json:"stage_id"`
	AttemptID         string                   `json:"attempt_id"`
	WorkerID          string                   `json:"worker_id"`
	ModelFamily       string                   `json:"model_family,omitempty"`
	Status            SpeculativeAttemptStatus `json:"status"`
	RegisterSignature []byte                   `json:"register_signature"`
	ReportDigest      string                   `json:"report_digest,omitempty"`
	ReportSummary     string                   `json:"report_summary,omitempty"`
	ReportSignature   []byte                   `json:"report_signature,omitempty"`
}

// SpeculativeWinnerCommitment is the Ed25519-signed commitment selecting the
// single winning speculative attempt for (ProtocolID, StageID).
type SpeculativeWinnerCommitment struct {
	ProtocolID   string `json:"protocol_id"`
	SpecDigest   string `json:"spec_digest,omitempty"`
	StageID      string `json:"stage_id"`
	AttemptID    string `json:"attempt_id"`
	WorkerID     string `json:"worker_id"`
	ReportDigest string `json:"report_digest"`
	DeciderID    string `json:"decider_id"`
	Reason       string `json:"reason,omitempty"`
	CommittedAt  int64  `json:"committed_at"`
	Signature    []byte `json:"signature"`
}

// SpeculativePruneReceipt is an Ed25519-signed receipt permanently pruning a
// losing or falsified speculative attempt so it can never later be committed.
type SpeculativePruneReceipt struct {
	ProtocolID     string `json:"protocol_id"`
	SpecDigest     string `json:"spec_digest,omitempty"`
	StageID        string `json:"stage_id"`
	AttemptID      string `json:"attempt_id"`
	WinningAttempt string `json:"winning_attempt,omitempty"`
	DeciderID      string `json:"decider_id"`
	Reason         string `json:"reason"`
	PrunedAt       int64  `json:"pruned_at"`
	Signature      []byte `json:"signature"`
}

// SpeculativeAttemptSnapshot is a detached, portable offline-verifiable view
// of a SpeculativeAttemptSet.
type SpeculativeAttemptSnapshot struct {
	ProtocolID  string                       `json:"protocol_id"`
	SpecDigest  string                       `json:"spec_digest,omitempty"`
	StageID     string                       `json:"stage_id"`
	MaxAttempts int                          `json:"max_attempts"`
	Attempts    []SpeculativeAttempt         `json:"attempts"`
	Winner      *SpeculativeWinnerCommitment `json:"winner,omitempty"`
	Pruned      []SpeculativePruneReceipt    `json:"pruned,omitempty"`
}

type speculativeRegisterSignPayload struct {
	ProtocolID  string `json:"protocol_id"`
	SpecDigest  string `json:"spec_digest,omitempty"`
	StageID     string `json:"stage_id"`
	AttemptID   string `json:"attempt_id"`
	WorkerID    string `json:"worker_id"`
	ModelFamily string `json:"model_family,omitempty"`
}

type speculativeReportSignPayload struct {
	ProtocolID    string `json:"protocol_id"`
	SpecDigest    string `json:"spec_digest,omitempty"`
	StageID       string `json:"stage_id"`
	AttemptID     string `json:"attempt_id"`
	WorkerID      string `json:"worker_id"`
	ReportDigest  string `json:"report_digest"`
	ReportSummary string `json:"report_summary,omitempty"`
}

type speculativeCommitSignPayload struct {
	ProtocolID   string `json:"protocol_id"`
	SpecDigest   string `json:"spec_digest,omitempty"`
	StageID      string `json:"stage_id"`
	AttemptID    string `json:"attempt_id"`
	WorkerID     string `json:"worker_id"`
	ReportDigest string `json:"report_digest"`
	DeciderID    string `json:"decider_id"`
	Reason       string `json:"reason,omitempty"`
	CommittedAt  int64  `json:"committed_at"`
}

type speculativePruneSignPayload struct {
	ProtocolID     string `json:"protocol_id"`
	SpecDigest     string `json:"spec_digest,omitempty"`
	StageID        string `json:"stage_id"`
	AttemptID      string `json:"attempt_id"`
	WinningAttempt string `json:"winning_attempt,omitempty"`
	DeciderID      string `json:"decider_id"`
	Reason         string `json:"reason"`
	PrunedAt       int64  `json:"pruned_at"`
}

// SpeculativeAttemptSet manages K parallel speculative hedging attempts on a
// single (ProtocolID, StageID) with cryptographic at-most-one winner commitment
// and irreversible loser pruning.
type SpeculativeAttemptSet struct {
	mu              sync.Mutex
	protocolID      string
	specDigest      string
	stageID         string
	maxAttempts     int
	participants    map[string]Public
	spec            *ProtocolSpecV3
	allowedWorkers  map[string]bool
	allowedDeciders map[string]bool
	workers         map[string]bool
	deciders        map[string]bool
	attempts        map[string]*SpeculativeAttempt
	winner          *SpeculativeWinnerCommitment
	pruned          map[string]SpeculativePruneReceipt
}

// NewSpeculativeAttemptSet initializes a standalone speculative hedging set
// bounded by maxAttempts for (protocolID, stageID). If participants is
// non-empty, only registered identities may register attempts, submit reports,
// commit, or prune. For ProtocolSpecV3 transcript verification (which requires
// SpecDigest, AllowedDeciders, and SoDValidator enforcement), construct the set
// via NewSpeculativeAttemptSetForSpec.
var specCoreSentinels = [...]error{
	1: ErrProtocolV3Spec, 2: ErrProtocolV3SoD, 3: ErrProtocolV3Review,
	4: ErrProtocolV3Signature, 5: ErrProtocolV3Transition, 6: ErrProtocolV3Stage,
	7: ErrSpeculativeAttempt, 8: ErrWinnerAlreadyCommitted, 9: ErrAttemptAlreadyPruned,
	10: ErrProtocolV3Transcript, 12: ErrTaskHandoffV3, 15: ErrTerminalBindingMismatch,
	16: ErrProtocolV3Evidence, 17: ErrAccordSpec, 18: ErrHEKeyWiped,
	19: ErrHEDealerUnbound, 20: ErrHEDealerAlreadyBound, 21: ErrTwoPhaseAuthority,
	22: ErrTwoPhaseTally, 23: ErrTwoPhaseSignature,
}

var specCoreFields = [...]string{
	1: "protocol_id", 2: "stage_id", 3: "max_attempts", 4: "max_speculative_attempts",
	5: "winner", 6: "attempt_id", 7: "model_family", 8: "attempts", 9: "worker",
	10: "worker_id", 11: "status", 12: "report_digest", 13: "report_summary",
	14: "committed_at", 15: "reason", 16: "decider", 17: "decider_id", 18: "pruned_at",
	19: "spec_digest", 20: "winning_attempt", 21: "digest", 22: "summary",
	23: "work_outcome", 24: "submitted_at", 25: "from_stage", 26: "to_stage",
	27: "condition", 28: "timestamp", 29: "target_digest", 30: "challenge_digest",
	31: "reviewer_id", 32: "report", 33: "reviews", 34: "stages",
}

func mapSpecCoreErr(res speccore.SpecResult, ferr error, prefix string, fallback error) error {
	if ferr != nil {
		return newValidationError(fallback, strings.TrimSuffix(prefix, "."), ferr.Error(), "fix speccore input invariants")
	}
	if res.Ok {
		return nil
	}
	switch res.Sentinel {
	case 12:
		return fmt.Errorf("%w: validation failed (code %d)", ErrTaskHandoffV3, res.ReasonCode)
	case 13:
		return fmt.Errorf("%w: %w", ErrTaskHandoffV3, ErrWireUnsafeNumber)
	case 14:
		return fmt.Errorf("%w: %w", ErrTaskHandoffV3, ErrSoDPolicyMismatchV3)
	case 15:
		return fmt.Errorf("%w: validation failed (code %d)", ErrTerminalBindingMismatch, res.ReasonCode)
	case 16:
		return fmt.Errorf("%w: validation failed (code %d)", ErrProtocolV3Evidence, res.ReasonCode)
	case 17, 18, 19, 20, 21, 22, 23:
		return specCoreSentinels[res.Sentinel]
	}
	sent := fallback
	if res.Sentinel == 11 {
		sent = ErrWinnerAlreadyCommitted
	} else if res.Sentinel >= 1 && int(res.Sentinel) < len(specCoreSentinels) && specCoreSentinels[res.Sentinel] != nil {
		sent = specCoreSentinels[res.Sentinel]
	}
	baseField := ""
	if res.FieldCode >= 1 && int(res.FieldCode) < len(specCoreFields) {
		baseField = specCoreFields[res.FieldCode]
	}
	field := strings.TrimSuffix(prefix, ".")
	if baseField != "" {
		if prefix == "" || baseField == field {
			field = baseField
		} else {
			field = prefix + baseField
		}
	} else if field == "" {
		if res.ReasonCode == 29 {
			field = "participant"
		} else {
			field = "spec"
		}
	}
	reason := fmt.Sprintf("validation failed (code %d)", res.ReasonCode)
	hint := "check protocol v3 invariants"
	var ve error
	if res.HasBound {
		ve = newBoundValidationError(sent, field, res.Actual, res.Limit, reason, hint)
	} else {
		ve = newValidationError(sent, field, reason, hint)
	}
	if res.Sentinel == 11 {
		return fmt.Errorf("%w: %w", ve, ErrAttemptAlreadyPruned)
	}
	return ve
}

func attemptStatusCode(st SpeculativeAttemptStatus) int64 {
	switch st {
	case AttemptRegistered:
		return 1
	case AttemptReported:
		return 2
	case AttemptCommitted:
		return 3
	case AttemptPruned:
		return 4
	default:
		return 0
	}
}

func transitionCondCode(c TransitionCondition) int64 {
	switch c {
	case TransitionAlways:
		return 1
	case TransitionOnAccepted:
		return 2
	case TransitionOnRejected:
		return 3
	case TransitionOnWinnerCommit:
		return 4
	default:
		return 0
	}
}

func NewSpeculativeAttemptSet(protocolID, stageID string, maxAttempts int, participants []Public) (*SpeculativeAttemptSet, error) {
	pidSt, pidLen := streamIDStatus(protocolID)
	sidSt, sidLen := streamIDStatus(stageID)
	res, ferr := speccore.TryCheckSpeculativeInit(speccore.SpeculativeInitReq{
		ProtocolIdStatus: pidSt, ProtocolIdLen: pidLen, StageIdStatus: sidSt, StageIdLen: sidLen, MaxAttempts: int64(maxAttempts),
	})
	if err := mapSpecCoreErr(res, ferr, "", ErrSpeculativeAttempt); err != nil {
		return nil, err
	}
	pubs := make(map[string]Public, len(participants))
	for i, p := range participants {
		if err := p.Validate(); err != nil {
			return nil, newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("participants[%d]", i), err.Error(), "provide valid Public")
		}
		if _, dup := pubs[p.ID()]; dup {
			return nil, newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("participants[%d]", i), "duplicate participant", "deduplicate participants")
		}
		pubs[p.ID()] = clonePublic(p)
	}
	return &SpeculativeAttemptSet{
		protocolID: protocolID, stageID: stageID, maxAttempts: maxAttempts, participants: pubs,
		workers: make(map[string]bool), deciders: make(map[string]bool),
		attempts: make(map[string]*SpeculativeAttempt, maxAttempts), pruned: make(map[string]SpeculativePruneReceipt),
	}, nil
}

// NewSpeculativeAttemptSetForSpec initializes a SpeculativeAttemptSet bound to
// spec.Digest(), enforcing stSpec.AllowedWorkers, stSpec.AllowedDeciders,
// non-worker decider separation, and spec.SoDValidator across RegisterAttempt,
// CommitSpeculativeWinner, and PruneSpeculativeLoser.
func NewSpeculativeAttemptSetForSpec(spec ProtocolSpecV3, stageID string) (*SpeculativeAttemptSet, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	var stSpec *StageSpec
	for i := range spec.Stages {
		if spec.Stages[i].ID == stageID {
			stSpec = &spec.Stages[i]
			break
		}
	}
	maxAttempts := 0
	if stSpec != nil {
		maxAttempts = stSpec.MaxSpeculativeAttempts
	}
	if res, ferr := speccore.TryCheckSpeculativeInit(speccore.SpeculativeInitReq{
		ForSpec: true, StageFound: stSpec != nil, MaxAttempts: int64(maxAttempts),
	}); mapSpecCoreErr(res, ferr, "", ErrSpeculativeAttempt) != nil {
		return nil, mapSpecCoreErr(res, ferr, "", ErrSpeculativeAttempt)
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return nil, newValidationError(ErrProtocolV3Spec, "spec", err.Error(), "fix invalid spec fields")
	}
	set, err := NewSpeculativeAttemptSet(spec.ProtocolID, stageID, maxAttempts, spec.Participants)
	if err != nil {
		return nil, err
	}
	specCopy := spec
	set.specDigest = specDigest
	set.spec = &specCopy
	if len(stSpec.AllowedWorkers) > 0 {
		set.allowedWorkers = make(map[string]bool, len(stSpec.AllowedWorkers))
		for _, id := range stSpec.AllowedWorkers {
			set.allowedWorkers[id] = true
		}
	}
	if len(stSpec.AllowedDeciders) > 0 {
		set.allowedDeciders = make(map[string]bool, len(stSpec.AllowedDeciders))
		for _, id := range stSpec.AllowedDeciders {
			set.allowedDeciders[id] = true
		}
	}
	return set, nil
}

func (s *SpeculativeAttemptSet) isRegisteredParticipant(pub Public) bool {
	if len(s.participants) == 0 {
		return true
	}
	registered, ok := s.participants[pub.ID()]
	return ok && slices.Equal(registered.Signing, pub.Signing)
}

func (s *SpeculativeAttemptSet) checkSpecSoD(field, actorID, role, modelFamily string) error {
	if s.spec == nil || s.spec.SoDValidator == nil {
		return nil
	}
	if err := s.spec.SoDValidator.ValidateSoD(*s.spec, SoDAction{
		ProtocolID: s.protocolID, StageID: s.stageID, ActorID: actorID, Role: role, ModelFamily: modelFamily,
	}); err != nil {
		return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, field, "actor rejected by SoDValidator", "resolve SoD conflict"), err)
	}
	return nil
}

// RegisterAttempt registers a new Ed25519-signed speculative hedging attempt.
func (s *SpeculativeAttemptSet) RegisterAttempt(worker Identity, attemptID, modelFamily string) (SpeculativeAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	aidSt, aidLen := streamIDStatus(attemptID)
	pub, pubErr := worker.Public()
	pubOK := pubErr == nil
	_, dup := s.attempts[attemptID]
	res, ferr := speccore.TryCheckSpeculativeRegister(speccore.SpeculativeRegisterReq{
		HasWinner:         s.winner != nil,
		AttemptIdStatus:   aidSt,
		AttemptIdLen:      aidLen,
		ModelFamilyUtf8Ok: validUTF8NoControl(modelFamily),
		ModelFamilyLen:    int64(len(modelFamily)),
		AttemptCount:      int64(len(s.attempts)),
		MaxAttempts:       int64(s.maxAttempts),
		DupAttempt:        dup,
		WorkerPubOk:       pubOK,
		ParticipantOk:     pubOK && s.isRegisteredParticipant(pub),
		WorkerAllowed:     !pubOK || len(s.allowedWorkers) == 0 || s.allowedWorkers[pub.ID()],
		IsDecider:         pubOK && s.deciders[pub.ID()],
	})
	if err := mapSpecCoreErr(res, ferr, "", ErrSpeculativeAttempt); err != nil {
		return SpeculativeAttempt{}, err
	}
	if err := s.checkSpecSoD("worker_id", pub.ID(), "worker", modelFamily); err != nil {
		return SpeculativeAttempt{}, err
	}
	sig, err := protocolV3Sign(worker, ProtocolV3SpeculativeRegisterDomain, speculativeRegisterSignPayload{
		ProtocolID: s.protocolID, SpecDigest: s.specDigest, StageID: s.stageID,
		AttemptID: attemptID, WorkerID: pub.ID(), ModelFamily: modelFamily,
	})
	if err != nil {
		return SpeculativeAttempt{}, err
	}
	att := &SpeculativeAttempt{
		ProtocolID: s.protocolID, SpecDigest: s.specDigest, StageID: s.stageID,
		AttemptID: attemptID, WorkerID: pub.ID(), ModelFamily: modelFamily,
		Status: AttemptRegistered, RegisterSignature: sig,
	}
	s.attempts[attemptID] = att
	s.workers[pub.ID()] = true
	return cloneSpeculativeAttempt(*att), nil
}

// SubmitAttemptReport records a worker's signed report digest for attemptID.
func (s *SpeculativeAttemptSet) SubmitAttemptReport(worker Identity, attemptID, reportDigest, summary string) (SpeculativeAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	att, exists := s.attempts[attemptID]
	pub, pubErr := worker.Public()
	pubOK := pubErr == nil
	var stCode int64
	if exists {
		stCode = attemptStatusCode(att.Status)
	}
	res, ferr := speccore.TryCheckSpeculativeReport(speccore.SpeculativeReportReq{
		AttemptExists: exists,
		StatusCode:    stCode,
		DigestValid:   protocolHash(reportDigest),
		SummaryUtf8Ok: validUTF8NoNUL(summary),
		SummaryLen:    int64(len(summary)),
		WorkerPubOk:   pubOK,
		ParticipantOk: pubOK && s.isRegisteredParticipant(pub),
		OwnerMatches:  exists && pubOK && pub.ID() == att.WorkerID,
	})
	if err := mapSpecCoreErr(res, ferr, "", ErrSpeculativeAttempt); err != nil {
		return SpeculativeAttempt{}, err
	}
	sig, err := protocolV3Sign(worker, ProtocolV3SpeculativeReportSignDomain, speculativeReportSignPayload{
		ProtocolID: s.protocolID, SpecDigest: s.specDigest, StageID: s.stageID,
		AttemptID: attemptID, WorkerID: att.WorkerID, ReportDigest: reportDigest, ReportSummary: summary,
	})
	if err != nil {
		return SpeculativeAttempt{}, err
	}
	att.Status = AttemptReported
	att.ReportDigest = reportDigest
	att.ReportSummary = summary
	att.ReportSignature = sig
	return cloneSpeculativeAttempt(*att), nil
}

func (s *SpeculativeAttemptSet) checkDeciderLocked(isPrune bool, decider Identity, attemptID, reason string, ts int64) (*SpeculativeAttempt, Public, error) {
	att, exists := s.attempts[attemptID]
	pub, pubErr := decider.Public()
	pubOK := pubErr == nil
	var stCode int64
	var repOK, isWorker bool
	if exists {
		stCode = attemptStatusCode(att.Status)
		repOK = protocolHash(att.ReportDigest)
		isWorker = pubOK && (pub.ID() == att.WorkerID || s.workers[pub.ID()] || (len(s.allowedWorkers) > 0 && s.allowedWorkers[pub.ID()]))
	}
	res, ferr := speccore.TryCheckSpeculativeDecide(speccore.SpeculativeDecideReq{
		IsPrune: isPrune, HasWinner: s.winner != nil, AttemptExists: exists, StatusCode: stCode,
		ReportDigestValid: repOK, Timestamp: ts, ReasonUtf8Ok: validUTF8NoNUL(reason), ReasonLen: int64(len(reason)),
		DeciderPubOk: pubOK, ParticipantOk: pubOK && s.isRegisteredParticipant(pub),
		DeciderAllowed: !pubOK || len(s.allowedDeciders) == 0 || s.allowedDeciders[pub.ID()],
		IsStageWorker:  isWorker,
	})
	if err := mapSpecCoreErr(res, ferr, "", ErrSpeculativeAttempt); err != nil {
		return nil, Public{}, err
	}
	if err := s.checkSpecSoD("decider_id", pub.ID(), "decider", ""); err != nil {
		return nil, Public{}, err
	}
	return att, pub, nil
}

// CommitSpeculativeWinner emits the deterministic Ed25519-signed winner commitment.
func (s *SpeculativeAttemptSet) CommitSpeculativeWinner(decider Identity, attemptID, reason string, committedAt int64) (SpeculativeWinnerCommitment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	att, pub, err := s.checkDeciderLocked(false, decider, attemptID, reason, committedAt)
	if err != nil {
		return SpeculativeWinnerCommitment{}, err
	}
	sig, err := protocolV3Sign(decider, ProtocolV3SpeculativeCommitSignDomain, speculativeCommitSignPayload{
		ProtocolID: s.protocolID, SpecDigest: s.specDigest, StageID: s.stageID,
		AttemptID: att.AttemptID, WorkerID: att.WorkerID, ReportDigest: att.ReportDigest,
		DeciderID: pub.ID(), Reason: reason, CommittedAt: committedAt,
	})
	if err != nil {
		return SpeculativeWinnerCommitment{}, err
	}
	commitment := SpeculativeWinnerCommitment{
		ProtocolID: s.protocolID, SpecDigest: s.specDigest, StageID: s.stageID,
		AttemptID: att.AttemptID, WorkerID: att.WorkerID, ReportDigest: att.ReportDigest,
		DeciderID: pub.ID(), Reason: reason, CommittedAt: committedAt, Signature: sig,
	}
	att.Status = AttemptCommitted
	s.winner = &commitment
	s.deciders[pub.ID()] = true
	return cloneSpeculativeWinner(commitment), nil
}

// PruneSpeculativeLoser emits an Ed25519-signed prune receipt preventing attemptID from being committed.
func (s *SpeculativeAttemptSet) PruneSpeculativeLoser(decider Identity, attemptID, reason string, prunedAt int64) (SpeculativePruneReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	att, pub, err := s.checkDeciderLocked(true, decider, attemptID, reason, prunedAt)
	if err != nil {
		return SpeculativePruneReceipt{}, err
	}
	winningAttempt := ""
	if s.winner != nil {
		winningAttempt = s.winner.AttemptID
	}
	sig, err := protocolV3Sign(decider, ProtocolV3SpeculativePruneSignDomain, speculativePruneSignPayload{
		ProtocolID:     s.protocolID,
		SpecDigest:     s.specDigest,
		StageID:        s.stageID,
		AttemptID:      att.AttemptID,
		WinningAttempt: winningAttempt,
		DeciderID:      pub.ID(),
		Reason:         reason,
		PrunedAt:       prunedAt,
	})
	if err != nil {
		return SpeculativePruneReceipt{}, err
	}
	receipt := SpeculativePruneReceipt{
		ProtocolID:     s.protocolID,
		SpecDigest:     s.specDigest,
		StageID:        s.stageID,
		AttemptID:      att.AttemptID,
		WinningAttempt: winningAttempt,
		DeciderID:      pub.ID(),
		Reason:         reason,
		PrunedAt:       prunedAt,
		Signature:      sig,
	}
	att.Status = AttemptPruned
	s.pruned[attemptID] = receipt
	s.deciders[pub.ID()] = true
	return cloneSpeculativePrune(receipt), nil
}

// Snapshot returns a canonically sorted detached snapshot of s.
func (s *SpeculativeAttemptSet) Snapshot() SpeculativeAttemptSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	attempts := make([]SpeculativeAttempt, 0, len(s.attempts))
	for _, a := range s.attempts {
		attempts = append(attempts, cloneSpeculativeAttempt(*a))
	}
	slices.SortFunc(attempts, func(a, b SpeculativeAttempt) int {
		return strings.Compare(a.AttemptID, b.AttemptID)
	})
	var pruned []SpeculativePruneReceipt
	if len(s.pruned) > 0 {
		pruned = make([]SpeculativePruneReceipt, 0, len(s.pruned))
		for _, r := range s.pruned {
			pruned = append(pruned, cloneSpeculativePrune(r))
		}
		slices.SortFunc(pruned, func(a, b SpeculativePruneReceipt) int {
			return strings.Compare(a.AttemptID, b.AttemptID)
		})
	}
	var winner *SpeculativeWinnerCommitment
	if s.winner != nil {
		w := cloneSpeculativeWinner(*s.winner)
		winner = &w
	}
	return SpeculativeAttemptSnapshot{
		ProtocolID:  s.protocolID,
		SpecDigest:  s.specDigest,
		StageID:     s.stageID,
		MaxAttempts: s.maxAttempts,
		Attempts:    attempts,
		Winner:      winner,
		Pruned:      pruned,
	}
}

// VerifySpeculativeAttemptSnapshot offline-verifies all registration, report,
// winner-commitment, and loser-prune signatures, enforces at-most-one winner,
// checks SpecDigest consistency, and forbids any stage worker from acting as
// a winner/prune decider.
func VerifySpeculativeAttemptSnapshot(snap SpeculativeAttemptSnapshot, participants map[string]Public) error {
	pidSt, pidLen := streamIDStatus(snap.ProtocolID)
	sidSt, sidLen := streamIDStatus(snap.StageID)
	if res, ferr := speccore.TryCheckSpeculativeInit(speccore.SpeculativeInitReq{
		ProtocolIdStatus: pidSt, ProtocolIdLen: pidLen, StageIdStatus: sidSt, StageIdLen: sidLen, MaxAttempts: int64(snap.MaxAttempts),
	}); mapSpecCoreErr(res, ferr, "", ErrSpeculativeAttempt) != nil {
		return mapSpecCoreErr(res, ferr, "", ErrSpeculativeAttempt)
	}
	if snap.SpecDigest != "" && !protocolHash(snap.SpecDigest) {
		return validateProtocolHashField(ErrSpeculativeAttempt, "spec_digest", snap.SpecDigest, "64-char hex")
	}
	if len(snap.Attempts) > snap.MaxAttempts {
		return newBoundValidationError(ErrSpeculativeAttempt, "attempts", int64(len(snap.Attempts)), int64(snap.MaxAttempts), "attempt count exceeds max_attempts", "keep attempts <= max_attempts")
	}

	attemptByID := make(map[string]SpeculativeAttempt, len(snap.Attempts))
	stageWorkers := make(map[string]bool, len(snap.Attempts))
	committedCount := 0
	var committedID string
	for i, att := range snap.Attempts {
		pfx := fmt.Sprintf("attempts[%d].", i)
		aidSt, aidLen := streamIDStatus(att.AttemptID)
		workerPub, okPub := participants[att.WorkerID]
		_, dup := attemptByID[att.AttemptID]
		areq := speccore.SpeculativeSnapAttemptReq{
			ProtoMatch: att.ProtocolID == snap.ProtocolID, SpecDigestMatch: att.SpecDigest == snap.SpecDigest, StageMatch: att.StageID == snap.StageID,
			AttemptIdStatus: aidSt, AttemptIdLen: aidLen, WorkerIdValid: protocolHash(att.WorkerID),
			ModelFamilyUtf8Ok: validUTF8NoControl(att.ModelFamily), ModelFamilyLen: int64(len(att.ModelFamily)),
			DupAttempt: dup, WorkerPubFound: okPub, StatusCode: attemptStatusCode(att.Status),
			HasReportDigest: att.ReportDigest != "", ReportDigestValid: protocolHash(att.ReportDigest),
			HasReportSig: len(att.ReportSignature) != 0, SummaryNonempty: att.ReportSummary != "",
			SummaryUtf8Ok: validUTF8NoNUL(att.ReportSummary), SummaryLen: int64(len(att.ReportSummary)),
		}
		if res, ferr := speccore.TryCheckSpeculativeSnapAttempt(areq, 0); mapSpecCoreErr(res, ferr, pfx, ErrSpeculativeAttempt) != nil {
			return mapSpecCoreErr(res, ferr, pfx, ErrSpeculativeAttempt)
		}
		if err := protocolV3Verify(workerPub, ProtocolV3SpeculativeRegisterDomain, speculativeRegisterSignPayload{
			ProtocolID: att.ProtocolID, SpecDigest: att.SpecDigest, StageID: att.StageID,
			AttemptID: att.AttemptID, WorkerID: att.WorkerID, ModelFamily: att.ModelFamily,
		}, att.RegisterSignature); err != nil {
			return err
		}
		if res, ferr := speccore.TryCheckSpeculativeSnapAttempt(areq, 1); mapSpecCoreErr(res, ferr, pfx, ErrSpeculativeAttempt) != nil {
			return mapSpecCoreErr(res, ferr, pfx, ErrSpeculativeAttempt)
		}
		if att.Status == AttemptReported || att.Status == AttemptCommitted || (att.Status == AttemptPruned && att.ReportDigest != "") {
			if err := protocolV3Verify(workerPub, ProtocolV3SpeculativeReportSignDomain, speculativeReportSignPayload{
				ProtocolID: att.ProtocolID, SpecDigest: att.SpecDigest, StageID: att.StageID,
				AttemptID: att.AttemptID, WorkerID: att.WorkerID, ReportDigest: att.ReportDigest, ReportSummary: att.ReportSummary,
			}, att.ReportSignature); err != nil {
				return err
			}
			if att.Status == AttemptCommitted {
				committedCount++
				committedID = att.AttemptID
			}
		}
		attemptByID[att.AttemptID] = att
		stageWorkers[att.WorkerID] = true
	}
	if committedCount > 1 {
		return newBoundValidationError(ErrWinnerAlreadyCommitted, "attempts", int64(committedCount), 1, "multiple attempts marked committed", "commit at most one winning attempt")
	}

	prunedIDs := make(map[string]bool, len(snap.Pruned))
	for i, r := range snap.Pruned {
		pfx := fmt.Sprintf("pruned[%d].", i)
		aidSt, aidLen := streamIDStatus(r.AttemptID)
		att, okAtt := attemptByID[r.AttemptID]
		deciderPub, okPub := participants[r.DeciderID]
		res, ferr := speccore.TryCheckSpeculativeSnapPrune(speccore.SpeculativeSnapPruneReq{
			MetaMatch:           r.ProtocolID == snap.ProtocolID && r.SpecDigest == snap.SpecDigest && r.StageID == snap.StageID,
			AttemptIdStatus:     aidSt, AttemptIdLen: aidLen, DeciderIdValid: protocolHash(r.DeciderID),
			PrunedAt:            r.PrunedAt, ReasonUtf8Ok: validUTF8NoNUL(r.Reason), ReasonLen: int64(len(r.Reason)),
			DupPruned:           prunedIDs[r.AttemptID], IsStageWorker: stageWorkers[r.DeciderID],
			AttemptIsPruned:     okAtt && att.Status == AttemptPruned,
			WinningAttemptValid: r.WinningAttempt == "" || (snap.Winner != nil && r.WinningAttempt == snap.Winner.AttemptID),
			DeciderPubFound:     okPub,
		})
		if err := mapSpecCoreErr(res, ferr, pfx, ErrSpeculativeAttempt); err != nil {
			return err
		}
		if err := protocolV3Verify(deciderPub, ProtocolV3SpeculativePruneSignDomain, speculativePruneSignPayload{
			ProtocolID: r.ProtocolID, SpecDigest: r.SpecDigest, StageID: r.StageID, AttemptID: r.AttemptID,
			WinningAttempt: r.WinningAttempt, DeciderID: r.DeciderID, Reason: r.Reason, PrunedAt: r.PrunedAt,
		}, r.Signature); err != nil {
			return err
		}
		prunedIDs[r.AttemptID] = true
	}
	for i, att := range snap.Attempts {
		if att.Status == AttemptPruned && !prunedIDs[att.AttemptID] {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d]", i), "pruned attempt missing signed prune receipt", "include SpeculativePruneReceipt")
		}
	}

	wReq := speccore.SpeculativeSnapWinnerReq{HasWinner: snap.Winner != nil, CommittedCount: int64(committedCount)}
	var deciderPub Public
	if snap.Winner != nil {
		w := *snap.Winner
		att := attemptByID[w.AttemptID]
		var okPub bool
		deciderPub, okPub = participants[w.DeciderID]
		wReq.CommittedIdMatches = committedID == w.AttemptID
		wReq.WinnerIsPruned = prunedIDs[w.AttemptID]
		wReq.IsStageWorker = stageWorkers[w.DeciderID]
		wReq.MetaMatches = w.ProtocolID == snap.ProtocolID && w.SpecDigest == snap.SpecDigest && w.StageID == snap.StageID &&
			w.WorkerID == att.WorkerID && w.ReportDigest == att.ReportDigest && w.DeciderID != w.WorkerID
		wReq.CommittedAt = w.CommittedAt
		wReq.ReasonUtf8Ok = validUTF8NoNUL(w.Reason)
		wReq.ReasonLen = int64(len(w.Reason))
		wReq.DeciderPubFound = okPub
	}
	if res, ferr := speccore.TryCheckSpeculativeSnapWinner(wReq); mapSpecCoreErr(res, ferr, "winner.", ErrSpeculativeAttempt) != nil {
		return mapSpecCoreErr(res, ferr, "winner.", ErrSpeculativeAttempt)
	}
	if snap.Winner != nil {
		w := *snap.Winner
		return protocolV3Verify(deciderPub, ProtocolV3SpeculativeCommitSignDomain, speculativeCommitSignPayload{
			ProtocolID: w.ProtocolID, SpecDigest: w.SpecDigest, StageID: w.StageID, AttemptID: w.AttemptID,
			WorkerID: w.WorkerID, ReportDigest: w.ReportDigest, DeciderID: w.DeciderID, Reason: w.Reason, CommittedAt: w.CommittedAt,
		}, w.Signature)
	}
	return nil
}

// --- Stage Reports, Transitions, Execution & Pure Offline Transcript Verifier ---

// StageReport is an Ed25519-signed worker deliverable report for one stage.
type StageReport struct {
	ProtocolID  string `json:"protocol_id"`
	SpecDigest  string `json:"spec_digest,omitempty"`
	StageID     string `json:"stage_id"`
	WorkerID    string `json:"worker_id"`
	ModelFamily string `json:"model_family,omitempty"`
	Digest      string `json:"digest"`
	Summary     string `json:"summary,omitempty"`
	// WorkOutcome is an optional signed canonical worker outcome; leave empty in
	// mixed-version deployments because strict v3.7.0 readers reject this field.
	WorkOutcome WorkOutcome `json:"work_outcome,omitempty"`
	SubmittedAt int64       `json:"submitted_at"`
	Signature   []byte      `json:"signature"`
}

type stageReportSignPayload struct {
	ProtocolID  string      `json:"protocol_id"`
	SpecDigest  string      `json:"spec_digest,omitempty"`
	StageID     string      `json:"stage_id"`
	WorkerID    string      `json:"worker_id"`
	ModelFamily string      `json:"model_family,omitempty"`
	Digest      string      `json:"digest"`
	Summary     string      `json:"summary,omitempty"`
	WorkOutcome WorkOutcome `json:"work_outcome,omitempty"`
	SubmittedAt int64       `json:"submitted_at"`
}

func validateStageReportFields(report StageReport) error {
	pidSt, pidLen := streamIDStatus(report.ProtocolID)
	sidSt, sidLen := streamIDStatus(report.StageID)
	res, ferr := speccore.TryValidateStageReportFields(speccore.StageReportFieldsReq{
		ProtocolIdStatus: pidSt, ProtocolIdLen: pidLen, StageIdStatus: sidSt, StageIdLen: sidLen,
		DigestValid: protocolHash(report.Digest), HasSpecDigest: report.SpecDigest != "", SpecDigestValid: protocolHash(report.SpecDigest),
		ModelFamilyUtf8Ok: validUTF8NoControl(report.ModelFamily), ModelFamilyLen: int64(len(report.ModelFamily)),
		SummaryUtf8Ok: validUTF8NoNUL(report.Summary), SummaryLen: int64(len(report.Summary)),
		HasWorkOutcome: report.WorkOutcome != "", WorkOutcomeValid: ValidWorkOutcome(report.WorkOutcome),
		SubmittedAt: report.SubmittedAt,
	})
	return mapSpecCoreErr(res, ferr, "", ErrProtocolV3Transcript)
}

// SignStageReport binds WorkerID to worker and signs report under ProtocolV3StageReportSignDomain.
func SignStageReport(worker Identity, report StageReport) (StageReport, error) {
	pub, err := worker.Public()
	if err != nil {
		return StageReport{}, newValidationError(ErrProtocolV3Signature, "worker", err.Error(), "provide a valid worker Identity")
	}
	out := report
	if out.WorkerID == "" {
		out.WorkerID = pub.ID()
	} else if out.WorkerID != pub.ID() {
		return StageReport{}, newValidationError(ErrProtocolV3Signature, "worker_id", "worker_id does not match signing identity ID", "leave worker_id empty or set to worker's Public.ID()")
	}
	if err := validateStageReportFields(out); err != nil {
		return StageReport{}, err
	}
	sig, err := protocolV3Sign(worker, ProtocolV3StageReportSignDomain, stageReportSignPayload{
		ProtocolID:  out.ProtocolID,
		SpecDigest:  out.SpecDigest,
		StageID:     out.StageID,
		WorkerID:    out.WorkerID,
		ModelFamily: out.ModelFamily,
		Digest:      out.Digest,
		Summary:     out.Summary,
		WorkOutcome: out.WorkOutcome,
		SubmittedAt: out.SubmittedAt,
	})
	if err != nil {
		return StageReport{}, err
	}
	out.Signature = sig
	return out, nil
}

// VerifyStageReport verifies report's fields and Ed25519 signature against pub.
func VerifyStageReport(pub Public, report StageReport) error {
	if err := pub.Validate(); err != nil {
		return newValidationError(ErrProtocolV3Signature, "public_key", err.Error(), "provide a valid Public key")
	}
	if report.WorkerID != pub.ID() {
		return newValidationError(ErrProtocolV3Transcript, "worker_id", "worker_id does not match signer public key ID", "verify with the Public key matching report.WorkerID")
	}
	return verifyStageReportKnownSigner(pub, report)
}

func verifyStageReportKnownSigner(pub Public, report StageReport) error {
	if err := validateStageReportFields(report); err != nil {
		return err
	}
	return protocolV3VerifyValidatedPub(pub, ProtocolV3StageReportSignDomain, stageReportSignPayload{
		ProtocolID:  report.ProtocolID,
		SpecDigest:  report.SpecDigest,
		StageID:     report.StageID,
		WorkerID:    report.WorkerID,
		ModelFamily: report.ModelFamily,
		Digest:      report.Digest,
		Summary:     report.Summary,
		WorkOutcome: report.WorkOutcome,
		SubmittedAt: report.SubmittedAt,
	}, report.Signature)
}

// StageTransitionRecord is an Ed25519-signed transition advancing execution
// along a declared TransitionRule in ProtocolSpecV3.
type StageTransitionRecord struct {
	ProtocolID string              `json:"protocol_id"`
	SpecDigest string              `json:"spec_digest,omitempty"`
	FromStage  string              `json:"from_stage"`
	ToStage    string              `json:"to_stage"`
	Condition  TransitionCondition `json:"condition"`
	DeciderID  string              `json:"decider_id"`
	Timestamp  int64               `json:"timestamp"`
	Signature  []byte              `json:"signature"`
}

type stageTransitionSignPayload struct {
	ProtocolID string              `json:"protocol_id"`
	SpecDigest string              `json:"spec_digest,omitempty"`
	FromStage  string              `json:"from_stage"`
	ToStage    string              `json:"to_stage"`
	Condition  TransitionCondition `json:"condition"`
	DeciderID  string              `json:"decider_id"`
	Timestamp  int64               `json:"timestamp"`
}

func validateStageTransitionFields(tr StageTransitionRecord, cond TransitionCondition) error {
	pidSt, pidLen := streamIDStatus(tr.ProtocolID)
	fsSt, fsLen := streamIDStatus(tr.FromStage)
	tsSt, tsLen := streamIDStatus(tr.ToStage)
	res, ferr := speccore.TryValidateStageTransitionFields(speccore.StageTransitionFieldsReq{
		ProtocolIdStatus: pidSt, ProtocolIdLen: pidLen, FromStageStatus: fsSt, FromStageLen: fsLen,
		ToStageStatus: tsSt, ToStageLen: tsLen, HasSpecDigest: tr.SpecDigest != "", SpecDigestValid: protocolHash(tr.SpecDigest),
		CondValid: cond.valid(), Timestamp: tr.Timestamp,
	})
	return mapSpecCoreErr(res, ferr, "", ErrProtocolV3Transition)
}

// SignStageTransition signs tr under ProtocolV3TransitionSignDomain.
func SignStageTransition(decider Identity, tr StageTransitionRecord) (StageTransitionRecord, error) {
	pub, err := decider.Public()
	if err != nil {
		return StageTransitionRecord{}, newValidationError(ErrProtocolV3Signature, "decider", err.Error(), "provide a valid decider Identity")
	}
	out := tr
	out.Condition = out.Condition.normalized()
	if out.DeciderID == "" {
		out.DeciderID = pub.ID()
	} else if out.DeciderID != pub.ID() {
		return StageTransitionRecord{}, newValidationError(ErrProtocolV3Signature, "decider_id", "decider_id does not match signing identity ID", "leave decider_id empty or set to decider's Public.ID()")
	}
	if err := validateStageTransitionFields(out, out.Condition); err != nil {
		return StageTransitionRecord{}, err
	}
	sig, err := protocolV3Sign(decider, ProtocolV3TransitionSignDomain, stageTransitionSignPayload{
		ProtocolID: out.ProtocolID,
		SpecDigest: out.SpecDigest,
		FromStage:  out.FromStage,
		ToStage:    out.ToStage,
		Condition:  out.Condition,
		DeciderID:  out.DeciderID,
		Timestamp:  out.Timestamp,
	})
	if err != nil {
		return StageTransitionRecord{}, err
	}
	out.Signature = sig
	return out, nil
}

// VerifyStageTransition verifies tr's fields and Ed25519 signature against pub.
func VerifyStageTransition(pub Public, tr StageTransitionRecord) error {
	if err := pub.Validate(); err != nil {
		return newValidationError(ErrProtocolV3Signature, "public_key", err.Error(), "provide a valid Public key")
	}
	if tr.DeciderID != pub.ID() {
		return newValidationError(ErrProtocolV3Transition, "decider_id", "decider_id does not match signer public key ID", "verify with the Public key matching tr.DeciderID")
	}
	return verifyStageTransitionKnownSigner(pub, tr)
}

func verifyStageTransitionKnownSigner(pub Public, tr StageTransitionRecord) error {
	cond := tr.Condition.normalized()
	if err := validateStageTransitionFields(tr, cond); err != nil {
		return err
	}
	return protocolV3VerifyValidatedPub(pub, ProtocolV3TransitionSignDomain, stageTransitionSignPayload{
		ProtocolID: tr.ProtocolID,
		SpecDigest: tr.SpecDigest,
		FromStage:  tr.FromStage,
		ToStage:    tr.ToStage,
		Condition:  cond,
		DeciderID:  tr.DeciderID,
		Timestamp:  tr.Timestamp,
	}, tr.Signature)
}

// StageExecution captures the signed artifacts recorded during one stage.
type StageExecution struct {
	StageID     string                      `json:"stage_id"`
	Report      *StageReport                `json:"report,omitempty"`
	Speculative *SpeculativeAttemptSnapshot `json:"speculative,omitempty"`
	Reviews     []GradedReview              `json:"reviews,omitempty"`
	Status      QuorumStatus                `json:"status,omitempty"`
}

// ProtocolV3Transcript is the self-contained offline-verifiable execution log
// of a ProtocolSpecV3 instance.
type ProtocolV3Transcript struct {
	ProtocolID  string                  `json:"protocol_id"`
	Stages      []StageExecution        `json:"stages"`
	Transitions []StageTransitionRecord `json:"transitions,omitempty"`
}

// VerifyProtocolV3Transcript is a pure offline verifier that replays and checks
// spec validation, every stage report, every speculative hedging snapshot,
// every Ed25519-signed GradedReview, M-of-N WitnessQuorum + GradedReviewPolicy
// outcomes, SoD invariants (self-review + optional SoDValidator hook), and
// causal DAG transitions without mutating inputs or holding private keys.
func VerifyProtocolV3Transcript(spec ProtocolSpecV3, exec ProtocolV3Transcript) error {
	if prep, ok := spec.SoDValidator.(preparedSoDValidator); ok {
		spec.SoDValidator = prep.PrepareSoD(spec)
	}
	validated, err := spec.validateInternal()
	if err != nil {
		return err
	}
	if exec.ProtocolID != spec.ProtocolID {
		return newValidationError(
			ErrProtocolV3Transcript,
			"protocol_id",
			fmt.Sprintf("transcript protocol_id %q does not match spec %q", exec.ProtocolID, spec.ProtocolID),
			"pass transcript matching spec.protocol_id",
		)
	}
	if len(spec.Participants) == 0 {
		return newValidationError(
			ErrProtocolV3Spec,
			"participants",
			"must declare participants for transcript verification",
			"populate spec.participants with participant Public keys",
		)
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return newValidationError(ErrProtocolV3Spec, "spec", err.Error(), "fix invalid spec fields")
	}
	pubByID := validated.pubByID
	stageSpecByID := validated.stageSpecByID
	explicitEntries := validated.explicitEntries

	type verifiedStageState struct {
		hasReport         bool
		hasWinner         bool
		quorumStatus      QuorumStatus
		workerID          string
		workerFamily      string
		targetDigest      string
		reportWorkOutcome WorkOutcome
	}
	verifiedStages := make(map[string]verifiedStageState, len(exec.Stages))

	for i, se := range exec.Stages {
		stSpec, ok := stageSpecByID[se.StageID]
		if !ok {
			return newValidationError(
				ErrProtocolV3Stage,
				fmt.Sprintf("stages[%d].stage_id", i),
				fmt.Sprintf("unknown stage %q", se.StageID),
				"reference a stage declared in spec.stages",
			)
		}
		if _, dup := verifiedStages[se.StageID]; dup {
			return newValidationError(
				ErrProtocolV3Transcript,
				fmt.Sprintf("stages[%d].stage_id", i),
				fmt.Sprintf("duplicate stage execution %q", se.StageID),
				"include each stage at most once in transcript.stages",
			)
		}

		var st verifiedStageState
		var stageWorkers map[string]bool

		if se.Report != nil {
			rep := *se.Report
			if rep.ProtocolID != spec.ProtocolID {
				return newValidationError(ErrProtocolV3Transcript, fmt.Sprintf("stages[%d].report.protocol_id", i), fmt.Sprintf("report protocol_id %q does not match spec %q", rep.ProtocolID, spec.ProtocolID), "bind report.protocol_id to spec.protocol_id")
			}
			if rep.StageID != se.StageID {
				return newValidationError(ErrProtocolV3Transcript, fmt.Sprintf("stages[%d].report.stage_id", i), fmt.Sprintf("report stage_id %q does not match execution stage %q", rep.StageID, se.StageID), "bind report.stage_id to stage_id")
			}
			if rep.SpecDigest != specDigest {
				return newValidationError(ErrProtocolV3Transcript, fmt.Sprintf("stages[%d].report.spec_digest", i), "report spec_digest does not match spec.Digest()", "bind report.spec_digest to spec.Digest()")
			}
			wPub, ok := pubByID[rep.WorkerID]
			if !ok {
				return newValidationError(ErrProtocolV3Signature, fmt.Sprintf("stages[%d].report.worker_id", i), fmt.Sprintf("unknown worker %s", rep.WorkerID), "register worker in spec.participants")
			}
			if len(stSpec.AllowedWorkers) > 0 && !slices.Contains(stSpec.AllowedWorkers, rep.WorkerID) {
				return newValidationError(ErrProtocolV3Transcript, fmt.Sprintf("stages[%d].report.worker_id", i), fmt.Sprintf("worker %s is not in stage allowed_workers", rep.WorkerID), "submit report from an allowed worker")
			}
			if err := verifyStageReportKnownSigner(wPub, rep); err != nil {
				return err
			}
			if spec.SoDValidator != nil {
				if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
					ProtocolID:  spec.ProtocolID,
					StageID:     se.StageID,
					ActorID:     rep.WorkerID,
					Role:        "worker",
					ModelFamily: rep.ModelFamily,
				}); err != nil {
					return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].report.worker_id", i), fmt.Sprintf("actor %s rejected for worker role on stage %q", rep.WorkerID, se.StageID), "resolve separation-of-duties conflict for worker"), err)
				}
			}
			st.hasReport = true
			st.workerID = rep.WorkerID
			st.workerFamily = rep.ModelFamily
			st.targetDigest = rep.Digest
			st.reportWorkOutcome = rep.WorkOutcome
		}

		if se.Speculative != nil {
			snap := *se.Speculative
			if snap.ProtocolID != spec.ProtocolID || snap.StageID != se.StageID || snap.SpecDigest != specDigest {
				return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("stages[%d].speculative", i), "speculative snapshot protocol_id, stage_id, or spec_digest mismatch", "construct snapshot via NewSpeculativeAttemptSetForSpec")
			}
			if stSpec.MaxSpeculativeAttempts > 0 && snap.MaxAttempts > stSpec.MaxSpeculativeAttempts {
				return newBoundValidationError(ErrSpeculativeAttempt, fmt.Sprintf("stages[%d].speculative.max_attempts", i), int64(snap.MaxAttempts), int64(stSpec.MaxSpeculativeAttempts), "exceeds stage max_speculative_attempts", "keep snapshot max_attempts <= stage.max_speculative_attempts")
			}
			if err := VerifySpeculativeAttemptSnapshot(snap, pubByID); err != nil {
				return err
			}
			stageWorkers = make(map[string]bool, len(snap.Attempts)+1)
			if st.workerID != "" {
				stageWorkers[st.workerID] = true
			}
			for j, att := range snap.Attempts {
				if len(stSpec.AllowedWorkers) > 0 && !slices.Contains(stSpec.AllowedWorkers, att.WorkerID) {
					return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("stages[%d].speculative.attempts[%d].worker_id", i, j), fmt.Sprintf("worker %s is not in stage allowed_workers", att.WorkerID), "register attempts using allowed workers only")
				}
				stageWorkers[att.WorkerID] = true
				if spec.SoDValidator != nil {
					if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
						ProtocolID:  spec.ProtocolID,
						StageID:     se.StageID,
						ActorID:     att.WorkerID,
						Role:        "worker",
						ModelFamily: att.ModelFamily,
					}); err != nil {
						return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].speculative.attempts[%d].worker_id", i, j), fmt.Sprintf("actor %s rejected for speculative worker role on stage %q", att.WorkerID, se.StageID), "resolve separation-of-duties conflict for worker"), err)
					}
				}
			}
			for j, r := range snap.Pruned {
				if stageWorkers[r.DeciderID] {
					return newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].speculative.pruned[%d].decider_id", i, j), fmt.Sprintf("stage worker %s cannot sign prune receipt", r.DeciderID), "assign pruning to an independent decider")
				}
				if len(stSpec.AllowedDeciders) > 0 && !slices.Contains(stSpec.AllowedDeciders, r.DeciderID) {
					return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("stages[%d].speculative.pruned[%d].decider_id", i, j), fmt.Sprintf("decider %s is not in stage allowed_deciders", r.DeciderID), "prune loser using an allowed decider")
				}
				if spec.SoDValidator != nil {
					if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
						ProtocolID: spec.ProtocolID,
						StageID:    se.StageID,
						ActorID:    r.DeciderID,
						Role:       "decider",
					}); err != nil {
						return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].speculative.pruned[%d].decider_id", i, j), fmt.Sprintf("actor %s rejected for decider role on stage %q", r.DeciderID, se.StageID), "resolve separation-of-duties conflict for decider"), err)
					}
				}
			}
			if snap.Winner != nil {
				if stageWorkers[snap.Winner.DeciderID] {
					return newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].speculative.winner.decider_id", i), fmt.Sprintf("stage worker %s cannot commit speculative winner", snap.Winner.DeciderID), "assign winner commitment to an independent decider")
				}
				if len(stSpec.AllowedDeciders) > 0 && !slices.Contains(stSpec.AllowedDeciders, snap.Winner.DeciderID) {
					return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("stages[%d].speculative.winner.decider_id", i), fmt.Sprintf("decider %s is not in stage allowed_deciders", snap.Winner.DeciderID), "commit winner using an allowed decider")
				}
				if spec.SoDValidator != nil {
					if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
						ProtocolID: spec.ProtocolID,
						StageID:    se.StageID,
						ActorID:    snap.Winner.DeciderID,
						Role:       "decider",
					}); err != nil {
						return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].speculative.winner.decider_id", i), fmt.Sprintf("actor %s rejected for decider role on stage %q", snap.Winner.DeciderID, se.StageID), "resolve separation-of-duties conflict for decider"), err)
					}
				}
				st.hasWinner = true
				var winnerFamily string
				for _, att := range snap.Attempts {
					if att.AttemptID == snap.Winner.AttemptID {
						winnerFamily = att.ModelFamily
						break
					}
				}
				if st.hasReport && (st.workerID != snap.Winner.WorkerID || st.targetDigest != snap.Winner.ReportDigest) {
					return newValidationError(ErrProtocolV3Transcript, fmt.Sprintf("stages[%d].report", i), "stage report worker_id or digest does not match speculative winner", "align stage report with committed speculative winner")
				}
				st.workerID = snap.Winner.WorkerID
				st.workerFamily = winnerFamily
				st.targetDigest = snap.Winner.ReportDigest
			}
		}

		// Verify all graded witness reviews on this stage.
		// Every review MUST cryptographically bind both TargetDigest (no empty-target
		// blank checks) and ChallengeDigest == ComputeReviewChallengeDigest(spec, stageID, targetDigest)
		// (binding spec.Digest(), Nonce, StageID, and TargetDigest against cross-run replay).
		if se.Speculative != nil && se.Speculative.Winner == nil && len(se.Reviews) > 0 {
			return newValidationError(ErrProtocolV3Review, fmt.Sprintf("stages[%d].reviews", i), "cannot attach graded reviews before speculative winner is committed", "commit a speculative winner before witness reviews")
		}
		reviewTarget := st.targetDigest
		var seenReviewers map[string]bool
		if len(se.Reviews) > 8 {
			seenReviewers = make(map[string]bool, len(se.Reviews))
		}
		var (
			challengeComputed bool
			expectedChallenge [64]byte
		)
		for j, rev := range se.Reviews {
			dupRev := false
			if seenReviewers != nil {
				dupRev = seenReviewers[rev.ReviewerID]
				seenReviewers[rev.ReviewerID] = true
			} else {
				for k := 0; k < j; k++ {
					if se.Reviews[k].ReviewerID == rev.ReviewerID {
						dupRev = true
						break
					}
				}
			}
			targetValid := protocolHash(rev.TargetDigest)
			targetMatches := true
			if targetValid {
				if reviewTarget == "" {
					reviewTarget = rev.TargetDigest
				} else {
					targetMatches = rev.TargetDigest == reviewTarget
				}
				if targetMatches && !challengeComputed {
					sum := computeReviewChallengeDigestBytes(specDigest, se.StageID, reviewTarget)
					hex.Encode(expectedChallenge[:], sum[:])
					challengeComputed = true
				}
			}
			rPub, okPub := pubByID[rev.ReviewerID]
			pfx := fmt.Sprintf("stages[%d].reviews[%d].", i, j)
			res, ferr := speccore.TryCheckTranscriptReview(speccore.TranscriptReviewCheckReq{
				ProtoMatch:       rev.ProtocolID == spec.ProtocolID,
				StageMatch:       rev.StageID == se.StageID,
				DupReviewer:      dupRev,
				TargetValid:      targetValid,
				TargetMatches:    targetMatches,
				ChallengeMatches: challengeComputed && len(rev.ChallengeDigest) == 64 && string(expectedChallenge[:]) == rev.ChallengeDigest,
				IsStageWorker:    (st.workerID != "" && rev.ReviewerID == st.workerID) || stageWorkers[rev.ReviewerID],
				WitnessAllowed:   len(stSpec.AllowedWitnesses) == 0 || slices.Contains(stSpec.AllowedWitnesses, rev.ReviewerID),
				PubFound:         okPub,
			})
			if err := mapSpecCoreErr(res, ferr, pfx, ErrProtocolV3Review); err != nil {
				return err
			}
			if err := verifyGradedReviewKnownSigner(rPub, rev); err != nil {
				return err
			}
			if spec.SoDValidator != nil {
				if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
					ProtocolID: spec.ProtocolID, StageID: se.StageID, ActorID: rev.ReviewerID, Role: "witness", ModelFamily: rev.ModelFamily,
				}); err != nil {
					return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, pfx+"reviewer_id", "actor rejected for witness role", "resolve SoD conflict"), err)
				}
			}
		}

		policy := spec.ReviewPolicy
		if stSpec.ReviewPolicy != nil {
			policy = *stSpec.ReviewPolicy
		}
		if stSpec.Quorum != nil {
			eval, err := stSpec.Quorum.EvaluateQuorumWithContext(se.Reviews, policy, st.workerFamily)
			if err != nil {
				return err
			}
			st.quorumStatus = eval.Status
			if se.Status != "" && se.Status != eval.Status {
				return newValidationError(ErrProtocolV3Transcript, fmt.Sprintf("stages[%d].status", i), fmt.Sprintf("recorded quorum status %q does not match evaluated status %q", se.Status, eval.Status), "set stage status to match evaluated quorum outcome")
			}
		} else if len(se.Reviews) > 0 {
			// Stage has reviews without explicit quorum: still check policy bounds.
			q := WitnessQuorum{RequiredM: len(se.Reviews), TotalN: len(se.Reviews)}
			eval, err := q.EvaluateQuorumWithContext(se.Reviews, policy, st.workerFamily)
			if err != nil {
				return err
			}
			st.quorumStatus = eval.Status
			if se.Status != "" && se.Status != eval.Status {
				return newValidationError(ErrProtocolV3Transcript, fmt.Sprintf("stages[%d].status", i), fmt.Sprintf("recorded status %q does not match evaluated status %q", se.Status, eval.Status), "set stage status to match evaluated quorum outcome")
			}
		}

		verifiedStages[se.StageID] = st
	}

	// Build transition lookup table and verify causal execution path from entries.
	type ruleKey struct {
		from string
		to   string
		cond TransitionCondition
	}
	declaredRules := make(map[ruleKey]bool, len(spec.Transitions))
	for _, tr := range spec.Transitions {
		declaredRules[ruleKey{from: tr.From, to: tr.To, cond: tr.Condition.normalized()}] = true
	}

	entries := spec.entryStageIDs(explicitEntries)
	reached := make(map[string]bool, len(spec.Stages))
	for _, id := range entries {
		reached[id] = true
	}

	seenTransitions := make(map[ruleKey]bool, len(exec.Transitions))
	for i, tr := range exec.Transitions {
		cond := tr.Condition.normalized()
		rk := ruleKey{from: tr.FromStage, to: tr.ToStage, cond: cond}
		fromSpec := stageSpecByID[tr.FromStage]
		dPub, okPub := pubByID[tr.DeciderID]
		fromState, executed := verifiedStages[tr.FromStage]
		pfx := fmt.Sprintf("transitions[%d].", i)
		treq := speccore.TranscriptTransitionCheckReq{
			MetaMatch:         tr.ProtocolID == spec.ProtocolID && tr.SpecDigest == specDigest,
			Declared:          declaredRules[rk],
			DupTransition:     seenTransitions[rk],
			FromReached:       reached[tr.FromStage],
			DeciderAllowed:    len(fromSpec.AllowedDeciders) == 0 || slices.Contains(fromSpec.AllowedDeciders, tr.DeciderID),
			PubFound:          okPub,
			CondCode:          transitionCondCode(cond),
			FromExecuted:      executed,
			WorkOutcomeOk:     acceptedReportWorkOutcomeOK(fromState.reportWorkOutcome),
			HasQuorum:         fromSpec.Quorum != nil,
			QuorumAccepted:    fromState.quorumStatus == QuorumAccepted,
			QuorumRejected:    fromState.quorumStatus == QuorumRejected,
			HasReportOrWinner: fromState.hasReport || fromState.hasWinner,
			HasWinner:         fromState.hasWinner,
		}
		if res, ferr := speccore.TryCheckTranscriptTransition(treq, 0); mapSpecCoreErr(res, ferr, pfx, ErrProtocolV3Transition) != nil {
			return mapSpecCoreErr(res, ferr, pfx, ErrProtocolV3Transition)
		}
		if err := verifyStageTransitionKnownSigner(dPub, tr); err != nil {
			return err
		}
		if spec.SoDValidator != nil {
			if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
				ProtocolID: spec.ProtocolID, StageID: tr.FromStage, ActorID: tr.DeciderID, Role: "decider",
			}); err != nil {
				return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, pfx+"decider_id", "actor rejected for decider role", "resolve SoD conflict"), err)
			}
		}
		if res, ferr := speccore.TryCheckTranscriptTransition(treq, 1); mapSpecCoreErr(res, ferr, pfx, ErrProtocolV3Transition) != nil {
			return mapSpecCoreErr(res, ferr, pfx, ErrProtocolV3Transition)
		}
		seenTransitions[rk] = true
		reached[tr.ToStage] = true
	}

	// Ensure no executed non-entry stage was entered without a verified transition.
	for stageID := range verifiedStages {
		if !reached[stageID] {
			return newValidationError(ErrProtocolV3Transition, "stages", fmt.Sprintf("executed stage %q was reached without a verified transition", stageID), "record a verified transition path from an entry stage")
		}
	}

	return nil
}

func cloneSpeculativeAttempt(a SpeculativeAttempt) SpeculativeAttempt {
	out := a
	out.RegisterSignature = slices.Clone(a.RegisterSignature)
	out.ReportSignature = slices.Clone(a.ReportSignature)
	return out
}

func cloneSpeculativeWinner(w SpeculativeWinnerCommitment) SpeculativeWinnerCommitment {
	out := w
	out.Signature = slices.Clone(w.Signature)
	return out
}

func cloneSpeculativePrune(p SpeculativePruneReceipt) SpeculativePruneReceipt {
	out := p
	out.Signature = slices.Clone(p.Signature)
	return out
}
