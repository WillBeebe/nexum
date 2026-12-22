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

// Valid reports whether s is a recognized ReviewSeverity enum value.
func (s ReviewSeverity) Valid() bool {
	switch s {
	case SeverityAdvisory, SeverityMinor, SeverityMajor, SeverityCritical, SeverityBlocking:
		return true
	default:
		return false
	}
}

// Rank returns a monotonic severity rank (1=advisory .. 5=blocking), or 0 if invalid.
func (s ReviewSeverity) Rank() int {
	switch s {
	case SeverityAdvisory:
		return 1
	case SeverityMinor:
		return 2
	case SeverityMajor:
		return 3
	case SeverityCritical:
		return 4
	case SeverityBlocking:
		return 5
	default:
		return 0
	}
}

// IsBlocking reports whether severity s is treated as blocking under policy.
func (s ReviewSeverity) IsBlocking(policy GradedReviewPolicy) bool {
	if s == SeverityBlocking {
		return true
	}
	return s == SeverityCritical && policy.BlockOnCritical
}

// GradedReviewPolicy sets stage-level thresholds over graded witness reviews.
type GradedReviewPolicy struct {
	MaxAllowedMajor int     `json:"max_allowed_major,omitempty"`
	BlockOnCritical bool    `json:"block_on_critical,omitempty"`
	MinAverageScore float64 `json:"min_average_score,omitempty"`
}

// Validate checks bounds and floating-point finiteness on p.
func (p GradedReviewPolicy) Validate() error {
	if p.MaxAllowedMajor < 0 {
		return newBoundValidationError(
			ErrProtocolV3Spec,
			"max_allowed_major",
			int64(p.MaxAllowedMajor),
			0,
			fmt.Sprintf("must be >= 0, got %d", p.MaxAllowedMajor),
			"set max_allowed_major to a non-negative integer",
		)
	}
	return validateScoreField(ErrProtocolV3Spec, "min_average_score", p.MinAverageScore)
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

func validateGradedReviewShape(rev GradedReview) error {
	if err := validateAccordIDField(ErrProtocolV3Review, "protocol_id", rev.ProtocolID, "provide a valid protocol_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrProtocolV3Review, "stage_id", rev.StageID, "provide a valid stage_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return err
	}
	if err := validateProtocolHashField(ErrProtocolV3Review, "reviewer_id", rev.ReviewerID, "set reviewer_id to the reviewer's Public.ID()"); err != nil {
		return err
	}
	if rev.TargetDigest != "" {
		if err := validateProtocolHashField(ErrProtocolV3Review, "target_digest", rev.TargetDigest, "set target_digest to a 64-char lowercase hex SHA-256 digest or leave empty"); err != nil {
			return err
		}
	}
	if err := validateModelFamilyField(ErrProtocolV3Review, "model_family", rev.ModelFamily); err != nil {
		return err
	}
	if !rev.Severity.Valid() {
		return newValidationError(
			ErrProtocolV3Review,
			"severity",
			fmt.Sprintf("invalid review severity %q", rev.Severity),
			"use one of: advisory, minor, major, critical, blocking",
		)
	}
	if rev.Severity == SeverityBlocking && rev.Approve {
		return newValidationError(
			ErrProtocolV3Review,
			"approve",
			"blocking severity cannot set approve=true",
			"set approve=false for blocking severity or use a non-blocking severity",
		)
	}
	if err := validateScoreField(ErrProtocolV3Review, "score", rev.Score); err != nil {
		return err
	}
	if err := validateUTF8TextField(
		ErrProtocolV3Review,
		"assessment",
		rev.Assessment,
		false,
		maxProtocolV3TextBytes,
		"provide a non-empty assessment <= 4096 bytes",
		"keep assessment <= 4096 bytes",
	); err != nil {
		return err
	}
	if rev.AssessmentDigest != "" {
		if err := validateProtocolHashField(ErrProtocolV3Review, "assessment_digest", rev.AssessmentDigest, "set assessment_digest to a 64-char lowercase hex SHA-256 digest or leave empty"); err != nil {
			return err
		}
	}
	if rev.AssessmentStreamID != "" {
		if err := validateAccordIDField(ErrProtocolV3Review, "assessment_stream_id", rev.AssessmentStreamID, "set assessment_stream_id to a valid stream ID (1..128 bytes, no spaces or control characters) or leave empty"); err != nil {
			return err
		}
	}
	if err := validateProtocolHashField(ErrProtocolV3Review, "challenge_digest", rev.ChallengeDigest, "compute challenge_digest via ComputeReviewChallengeDigest"); err != nil {
		return err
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

// Validate checks 1 <= RequiredM <= TotalN and family diversity bounds.
func (q WitnessQuorum) Validate() error {
	if q.RequiredM < 1 {
		return newBoundValidationError(
			ErrProtocolV3Quorum,
			"required_m",
			int64(q.RequiredM),
			1,
			fmt.Sprintf("must be >= 1, got %d", q.RequiredM),
			"set required_m >= 1 and <= total_n",
		)
	}
	if q.TotalN < 1 {
		return newBoundValidationError(
			ErrProtocolV3Quorum,
			"total_n",
			int64(q.TotalN),
			1,
			fmt.Sprintf("must be >= 1, got %d", q.TotalN),
			"set total_n >= 1",
		)
	}
	if q.RequiredM > q.TotalN {
		return newBoundValidationError(
			ErrProtocolV3Quorum,
			"required_m",
			int64(q.RequiredM),
			int64(q.TotalN),
			"exceeds total_n",
			"ensure 1 <= required_m <= total_n",
		)
	}
	if q.RequiredFamilies < 0 {
		return newBoundValidationError(
			ErrProtocolV3Quorum,
			"required_families",
			int64(q.RequiredFamilies),
			0,
			fmt.Sprintf("must be >= 0, got %d", q.RequiredFamilies),
			"set required_families >= 0",
		)
	}
	if q.RequiredFamilies > q.TotalN {
		return newBoundValidationError(
			ErrProtocolV3Quorum,
			"required_families",
			int64(q.RequiredFamilies),
			int64(q.TotalN),
			"exceeds total_n",
			"keep required_families <= required_m <= total_n",
		)
	}
	if q.RequiredFamilies > q.RequiredM {
		return newBoundValidationError(
			ErrProtocolV3Quorum,
			"required_families",
			int64(q.RequiredFamilies),
			int64(q.RequiredM),
			"exceeds required_m",
			"keep required_families <= required_m",
		)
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

	effectiveFamilies := q.RequiredFamilies
	if q.RequireStrictCrossFamily {
		if q.RequiredM >= 2 && effectiveFamilies < 2 {
			effectiveFamilies = 2
		} else if q.RequiredM == 1 && effectiveFamilies < 1 {
			effectiveFamilies = 1
		}
	}

	var seenReviewers map[string]bool
	if len(reviews) > 8 {
		seenReviewers = make(map[string]bool, len(reviews))
	}
	var approvingFamiliesMap map[string]bool
	var families []string
	var (
		approvals      int
		blocking       int
		majors         int
		totalScore     float64
		approvingScore float64
	)

	for i, rev := range reviews {
		if !protocolHash(rev.ReviewerID) {
			return QuorumEvaluation{}, validateProtocolHashField(ErrProtocolV3Review, fmt.Sprintf("reviews[%d].reviewer_id", i), rev.ReviewerID, "use a valid Public.ID() for reviewer_id")
		}
		dupReviewer := false
		if seenReviewers != nil {
			dupReviewer = seenReviewers[rev.ReviewerID]
		} else {
			for k := 0; k < i; k++ {
				if reviews[k].ReviewerID == rev.ReviewerID {
					dupReviewer = true
					break
				}
			}
		}
		if dupReviewer {
			return QuorumEvaluation{}, newValidationError(
				ErrProtocolV3Review,
				fmt.Sprintf("reviews[%d].reviewer_id", i),
				fmt.Sprintf("duplicate reviewer_id %s in quorum", rev.ReviewerID),
				"each witness may submit at most one review per stage",
			)
		}
		if len(rev.ModelFamily) > MaxProtocolV3ModelFamilyBytes || !validUTF8NoControl(rev.ModelFamily) {
			return QuorumEvaluation{}, validateModelFamilyField(ErrProtocolV3Review, fmt.Sprintf("reviews[%d].model_family", i), rev.ModelFamily)
		}
		if !rev.Severity.Valid() {
			return QuorumEvaluation{}, newValidationError(
				ErrProtocolV3Review,
				fmt.Sprintf("reviews[%d].severity", i),
				fmt.Sprintf("invalid review severity %q", rev.Severity),
				"use one of: advisory, minor, major, critical, blocking",
			)
		}
		if rev.Severity == SeverityBlocking && rev.Approve {
			return QuorumEvaluation{}, newValidationError(
				ErrProtocolV3Review,
				fmt.Sprintf("reviews[%d].approve", i),
				"blocking severity cannot set approve=true",
				"set approve=false for blocking severity or use a non-blocking severity",
			)
		}
		if !(rev.Score >= 0.0 && rev.Score <= 1.0) {
			return QuorumEvaluation{}, validateScoreField(ErrProtocolV3Review, fmt.Sprintf("reviews[%d].score", i), rev.Score)
		}
		if seenReviewers != nil {
			seenReviewers[rev.ReviewerID] = true
		}
		totalScore += rev.Score

		isBlocked := !rev.Approve || rev.Severity.IsBlocking(policy)
		if !isBlocked && q.RequireStrictCrossFamily {
			if rev.ModelFamily == "" || (workerModelFamily != "" && rev.ModelFamily == workerModelFamily) {
				isBlocked = true
			}
		}

		if isBlocked {
			blocking++
			continue
		}

		approvals++
		approvingScore += rev.Score
		if rev.Severity == SeverityMajor {
			majors++
		}
		if rev.ModelFamily != "" {
			if len(reviews) <= 8 {
				if !slices.Contains(families, rev.ModelFamily) {
					families = append(families, rev.ModelFamily)
				}
			} else {
				if approvingFamiliesMap == nil {
					approvingFamiliesMap = make(map[string]bool, len(reviews))
				}
				approvingFamiliesMap[rev.ModelFamily] = true
			}
		}
	}

	if approvingFamiliesMap != nil {
		families = make([]string, 0, len(approvingFamiliesMap))
		for fam := range approvingFamiliesMap {
			families = append(families, fam)
		}
	}
	if len(families) > 1 {
		slices.Sort(families)
	}
	if families == nil {
		families = []string{}
	}

	remaining := q.TotalN - len(reviews)
	eval := QuorumEvaluation{
		Status:            QuorumPending,
		ApprovalCount:     approvals,
		BlockingCount:     blocking,
		MajorCount:        majors,
		DistinctFamilies:  families,
		RemainingCapacity: remaining,
	}
	if len(reviews) > 0 {
		eval.AverageScore = totalScore / float64(len(reviews))
	}
	if approvals > 0 {
		eval.ApprovingAverageScore = approvingScore / float64(approvals)
	}

	// 1. Policy hard cap on Major severity reviews among approving reviews.
	if majors > policy.MaxAllowedMajor {
		eval.Status = QuorumRejected
		eval.Reason = "major_severity_limit_exceeded"
		return eval, nil
	}

	// 2. Early rejection: blocking failures exceed N - M, making M unreachable.
	if blocking > q.TotalN-q.RequiredM {
		eval.Status = QuorumRejected
		eval.Reason = "quorum_unreachable"
		return eval, nil
	}

	// 3. Early rejection: required distinct families mathematically unreachable.
	if effectiveFamilies > 0 && len(families)+remaining < effectiveFamilies {
		eval.Status = QuorumRejected
		eval.Reason = "family_diversity_unreachable"
		return eval, nil
	}

	// 4. Early rejection: MinAverageScore mathematically unreachable even if all
	// remaining witnesses approve with perfect 1.0 score.
	if policy.MinAverageScore > 0 && approvals+remaining >= q.RequiredM {
		maxPossibleApprovals := approvals + remaining
		if maxPossibleApprovals > 0 {
			maxPossibleAvg := (approvingScore + float64(remaining)) / float64(maxPossibleApprovals)
			if maxPossibleAvg+1e-12 < policy.MinAverageScore {
				eval.Status = QuorumRejected
				eval.Reason = "min_average_score_unreachable"
				return eval, nil
			}
		}
	}

	// 5. Early settlement: M approvals + family diversity + score policy met.
	if approvals >= q.RequiredM && len(families) >= effectiveFamilies {
		if eval.ApprovingAverageScore+1e-12 >= policy.MinAverageScore {
			eval.Status = QuorumAccepted
			eval.Reason = "quorum_met"
			return eval, nil
		}
		if remaining == 0 {
			eval.Status = QuorumRejected
			eval.Reason = "min_average_score_unmet"
			return eval, nil
		}
	}

	eval.Status = QuorumPending
	eval.Reason = "awaiting_quorum"
	return eval, nil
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

func validateUniqueStageActorSlice(sentinel error, stageIdx int, roleField string, ss []string, max int) error {
	if len(ss) > max {
		return validateUniqueHashSlice(sentinel, fmt.Sprintf("stages[%d].%s", stageIdx, roleField), ss, max)
	}
	if len(ss) <= 8 {
		for j, s := range ss {
			if !protocolHash(s) {
				return validateUniqueHashSlice(sentinel, fmt.Sprintf("stages[%d].%s", stageIdx, roleField), ss, max)
			}
			for k := 0; k < j; k++ {
				if ss[k] == s {
					return validateUniqueHashSlice(sentinel, fmt.Sprintf("stages[%d].%s", stageIdx, roleField), ss, max)
				}
			}
		}
		return nil
	}
	seen := make(map[string]bool, len(ss))
	for _, s := range ss {
		if !protocolHash(s) || seen[s] {
			return validateUniqueHashSlice(sentinel, fmt.Sprintf("stages[%d].%s", stageIdx, roleField), ss, max)
		}
		seen[s] = true
	}
	return nil
}

// Validate verifies all structural, acyclicity (Kahn's algorithm), reachability
// from entry stage(s), quorum, policy, and Separation-of-Duties invariants.
func (s ProtocolSpecV3) Validate() error {
	_, err := s.validateInternal()
	return err
}

func (s ProtocolSpecV3) validateInternal() (validatedSpecV3, error) {
	if s.Version != 0 && s.Version != ProtocolVersionV3 {
		return validatedSpecV3{}, newBoundValidationError(
			ErrProtocolV3Spec,
			"version",
			int64(s.Version),
			ProtocolVersionV3,
			fmt.Sprintf("unsupported protocol version %d (must be 0 or %d)", s.Version, ProtocolVersionV3),
			"set version to ProtocolVersionV3 (3) or omit",
		)
	}
	if err := validateAccordIDField(ErrProtocolV3Spec, "protocol_id", s.ProtocolID, "provide a valid protocol_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return validatedSpecV3{}, err
	}
	if s.Nonce != "" {
		if err := validateAccordIDField(ErrProtocolV3Spec, "nonce", s.Nonce, "leave nonce empty or provide 1..128 bytes without spaces or control characters"); err != nil {
			return validatedSpecV3{}, err
		}
	}
	if s.Purpose != "" {
		if err := validateAccordTextField(ErrProtocolV3Spec, "purpose", s.Purpose, "keep purpose <= 4096 bytes, trimmed, valid UTF-8 without control chars"); err != nil {
			return validatedSpecV3{}, err
		}
	}
	if err := s.ReviewPolicy.Validate(); err != nil {
		return validatedSpecV3{}, err
	}
	if len(s.Stages) == 0 {
		return validatedSpecV3{}, newBoundValidationError(
			ErrProtocolV3Spec,
			"stages",
			0,
			1,
			"must declare at least one stage",
			"add one or more StageSpec entries to stages",
		)
	}
	if len(s.Stages) > maxProtocolV3Stages {
		return validatedSpecV3{}, newBoundValidationError(
			ErrProtocolV3Spec,
			"stages",
			int64(len(s.Stages)),
			maxProtocolV3Stages,
			"exceeds max stage count",
			"keep stages <= 256",
		)
	}
	if len(s.Transitions) > maxProtocolV3Transitions {
		return validatedSpecV3{}, newBoundValidationError(
			ErrProtocolV3Spec,
			"transitions",
			int64(len(s.Transitions)),
			maxProtocolV3Transitions,
			"exceeds max transition count",
			"keep transitions <= 1024",
		)
	}

	participants := make(map[string]Public, len(s.Participants))
	signingKeys := make(map[string]bool, len(s.Participants))
	for i, p := range s.Participants {
		if err := p.Validate(); err != nil {
			return validatedSpecV3{}, newValidationError(ErrProtocolV3Spec, fmt.Sprintf("participants[%d]", i), err.Error(), "provide a valid Ed25519 Public identity")
		}
		pid := p.ID()
		if _, dup := participants[pid]; dup {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("participants[%d]", i),
				fmt.Sprintf("duplicate participant id %s", pid),
				"ensure each participant appears once in spec.participants",
			)
		}
		if signingKeys[string(p.Signing)] {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("participants[%d].signing", i),
				"duplicate participant signing key",
				"ensure each participant has a unique Ed25519 signing key",
			)
		}
		participants[pid] = p
		signingKeys[string(p.Signing)] = true
	}

	stageByID := make(map[string]StageSpec, len(s.Stages))
	explicitEntries := make([]string, 0, len(s.Stages))
	for i, st := range s.Stages {
		if !validAccordID(st.ID) {
			return validatedSpecV3{}, validateAccordIDField(ErrProtocolV3Spec, fmt.Sprintf("stages[%d].id", i), st.ID, "provide a valid stage id (1..128 bytes, no spaces or control characters)")
		}
		if st.Name != "" && !validAccordText(st.Name) {
			return validatedSpecV3{}, validateAccordTextField(ErrProtocolV3Spec, fmt.Sprintf("stages[%d].name", i), st.Name, "keep stage name <= 4096 bytes, trimmed, valid UTF-8 without control chars")
		}
		if _, dup := stageByID[st.ID]; dup {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("stages[%d].id", i),
				fmt.Sprintf("duplicate stage id %q", st.ID),
				"ensure all stage IDs in spec.stages are unique",
			)
		}
		if st.Kind != "" {
			switch st.Kind {
			case StageKindWork, StageKindReview, StageKindSpeculative, StageKindAccord, StageKindTerminal:
			default:
				return validatedSpecV3{}, newValidationError(
					ErrProtocolV3Spec,
					fmt.Sprintf("stages[%d].kind", i),
					fmt.Sprintf("invalid stage kind %q", st.Kind),
					"use work, review, speculative, accord, terminal, or empty",
				)
			}
		}
		if st.Quorum != nil {
			if err := st.Quorum.Validate(); err != nil {
				return validatedSpecV3{}, err
			}
		}
		if st.ReviewPolicy != nil {
			if err := st.ReviewPolicy.Validate(); err != nil {
				return validatedSpecV3{}, err
			}
		}
		if st.MaxSpeculativeAttempts < 0 {
			return validatedSpecV3{}, newBoundValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("stages[%d].max_speculative_attempts", i),
				int64(st.MaxSpeculativeAttempts),
				0,
				fmt.Sprintf("must be >= 0, got %d", st.MaxSpeculativeAttempts),
				"set max_speculative_attempts in [0, 64]",
			)
		}
		if st.MaxSpeculativeAttempts > maxProtocolV3Attempts {
			return validatedSpecV3{}, newBoundValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("stages[%d].max_speculative_attempts", i),
				int64(st.MaxSpeculativeAttempts),
				maxProtocolV3Attempts,
				"exceeds max speculative attempts",
				"keep max_speculative_attempts <= 64",
			)
		}
		if err := validateUniqueStageActorSlice(ErrProtocolV3Spec, i, "allowed_workers", st.AllowedWorkers, 64); err != nil {
			return validatedSpecV3{}, err
		}
		if err := validateUniqueStageActorSlice(ErrProtocolV3Spec, i, "allowed_witnesses", st.AllowedWitnesses, 64); err != nil {
			return validatedSpecV3{}, err
		}
		if err := validateUniqueStageActorSlice(ErrProtocolV3Spec, i, "allowed_deciders", st.AllowedDeciders, 64); err != nil {
			return validatedSpecV3{}, err
		}
		if len(participants) > 0 {
			for j, id := range st.AllowedWorkers {
				if _, ok := participants[id]; !ok {
					return validatedSpecV3{}, newValidationError(
						ErrProtocolV3Spec,
						fmt.Sprintf("stages[%d].allowed_workers[%d]", i, j),
						fmt.Sprintf("actor %s is not in spec.participants", id),
						"register actor in spec.participants or remove from allowed_workers",
					)
				}
			}
			for j, id := range st.AllowedWitnesses {
				if _, ok := participants[id]; !ok {
					return validatedSpecV3{}, newValidationError(
						ErrProtocolV3Spec,
						fmt.Sprintf("stages[%d].allowed_witnesses[%d]", i, j),
						fmt.Sprintf("actor %s is not in spec.participants", id),
						"register actor in spec.participants or remove from allowed_witnesses",
					)
				}
			}
			for j, id := range st.AllowedDeciders {
				if _, ok := participants[id]; !ok {
					return validatedSpecV3{}, newValidationError(
						ErrProtocolV3Spec,
						fmt.Sprintf("stages[%d].allowed_deciders[%d]", i, j),
						fmt.Sprintf("actor %s is not in spec.participants", id),
						"register actor in spec.participants or remove from allowed_deciders",
					)
				}
			}
		}
		if st.Quorum != nil && len(st.AllowedWitnesses) > 0 && len(st.AllowedWitnesses) < st.Quorum.TotalN {
			return validatedSpecV3{}, newBoundValidationError(
				ErrProtocolV3Quorum,
				fmt.Sprintf("stages[%d].allowed_witnesses", i),
				int64(len(st.AllowedWitnesses)),
				int64(st.Quorum.TotalN),
				"fewer allowed_witnesses than quorum.total_n",
				"add at least quorum.total_n distinct witnesses to allowed_witnesses",
			)
		}
		// Built-in static SoD: no actor may be both allowed worker and allowed witness on the same stage.
		if len(st.AllowedWorkers) > 0 && len(st.AllowedWitnesses) > 0 {
			if len(st.AllowedWorkers) <= 8 {
				for j, wit := range st.AllowedWitnesses {
					if slices.Contains(st.AllowedWorkers, wit) {
						return validatedSpecV3{}, newValidationError(
							ErrProtocolV3SoD,
							fmt.Sprintf("stages[%d].allowed_witnesses[%d]", i, j),
							fmt.Sprintf("actor %s cannot be both allowed_worker and allowed_witness on stage %q", wit, st.ID),
							"assign distinct identities to worker and witness roles",
						)
					}
				}
			} else {
				workerSet := make(map[string]bool, len(st.AllowedWorkers))
				for _, w := range st.AllowedWorkers {
					workerSet[w] = true
				}
				for j, wit := range st.AllowedWitnesses {
					if workerSet[wit] {
						return validatedSpecV3{}, newValidationError(
							ErrProtocolV3SoD,
							fmt.Sprintf("stages[%d].allowed_witnesses[%d]", i, j),
							fmt.Sprintf("actor %s cannot be both allowed_worker and allowed_witness on stage %q", wit, st.ID),
							"assign distinct identities to worker and witness roles",
						)
					}
				}
			}
		}

		stageByID[st.ID] = st
		if st.Entry {
			explicitEntries = append(explicitEntries, st.ID)
		}
	}

	adj := make(map[string][]string, len(s.Stages))
	inDegree := make(map[string]int, len(s.Stages))
	for _, st := range s.Stages {
		inDegree[st.ID] = 0
	}

	type edgeKey struct {
		from string
		to   string
		cond TransitionCondition
	}
	seenEdges := make(map[edgeKey]bool, len(s.Transitions))

	for i, tr := range s.Transitions {
		if !validAccordID(tr.From) {
			return validatedSpecV3{}, validateAccordIDField(ErrProtocolV3Spec, fmt.Sprintf("transitions[%d].from", i), tr.From, "reference a valid stage id declared in spec.stages")
		}
		if !validAccordID(tr.To) {
			return validatedSpecV3{}, validateAccordIDField(ErrProtocolV3Spec, fmt.Sprintf("transitions[%d].to", i), tr.To, "reference a valid stage id declared in spec.stages")
		}
		if !tr.Condition.valid() {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("transitions[%d].condition", i),
				fmt.Sprintf("invalid transition condition %q", tr.Condition),
				"use always, on_accepted, on_rejected, on_winner_commit, or empty",
			)
		}
		if tr.Label != "" && !validUTF8NoControl(tr.Label) {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("transitions[%d].label", i),
				"must be valid UTF-8 without NUL or control characters",
				"remove invalid UTF-8, NUL, or control characters from label",
			)
		}
		fromStage, okFrom := stageByID[tr.From]
		if !okFrom {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("transitions[%d].from", i),
				fmt.Sprintf("unknown source stage %q", tr.From),
				"reference a stage declared in spec.stages",
			)
		}
		if _, okTo := stageByID[tr.To]; !okTo {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("transitions[%d].to", i),
				fmt.Sprintf("unknown target stage %q", tr.To),
				"reference a stage declared in spec.stages",
			)
		}
		if fromStage.Terminal {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("transitions[%d].from", i),
				fmt.Sprintf("terminal stage %q cannot have outgoing transitions", tr.From),
				"remove outgoing transitions from terminal stages",
			)
		}
		if tr.From == tr.To {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Cycle,
				fmt.Sprintf("transitions[%d]", i),
				fmt.Sprintf("self-loop transition on stage %q", tr.From),
				"target a distinct downstream stage",
			)
		}
		ek := edgeKey{from: tr.From, to: tr.To, cond: tr.Condition.normalized()}
		if seenEdges[ek] {
			return validatedSpecV3{}, newValidationError(
				ErrProtocolV3Spec,
				fmt.Sprintf("transitions[%d]", i),
				fmt.Sprintf("duplicate transition (%s -> %s, condition=%s)", tr.From, tr.To, ek.cond),
				"remove duplicate transition rules",
			)
		}
		seenEdges[ek] = true
		adj[tr.From] = append(adj[tr.From], tr.To)
		inDegree[tr.To]++
	}

	// Kahn's topological sort to guarantee DAG acyclicity.
	queue := make([]string, 0, len(s.Stages))
	for _, st := range s.Stages {
		if inDegree[st.ID] == 0 {
			queue = append(queue, st.ID)
		}
	}
	visitedTopo := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		visitedTopo++
		for _, nxt := range adj[cur] {
			inDegree[nxt]--
			if inDegree[nxt] == 0 {
				queue = append(queue, nxt)
			}
		}
	}
	if visitedTopo != len(s.Stages) {
		return validatedSpecV3{}, newBoundValidationError(
			ErrProtocolV3Cycle,
			"transitions",
			int64(visitedTopo),
			int64(len(s.Stages)),
			fmt.Sprintf("stage graph contains a cycle (%d of %d stages topologically ordered)", visitedTopo, len(s.Stages)),
			"break cycles so stages form a DAG",
		)
	}

	// Determine entry stage(s) and check forward reachability of every stage.
	entries := s.entryStageIDs(explicitEntries)
	if len(entries) == 0 {
		return validatedSpecV3{}, newValidationError(
			ErrProtocolV3Unreachable,
			"stages",
			"no entry stage found",
			"mark at least one stage Entry=true or ensure an entry stage has in-degree 0",
		)
	}
	reachable := make(map[string]bool, len(s.Stages))
	bfs := append([]string(nil), entries...)
	for _, id := range entries {
		reachable[id] = true
	}
	for len(bfs) > 0 {
		cur := bfs[0]
		bfs = bfs[1:]
		for _, nxt := range adj[cur] {
			if !reachable[nxt] {
				reachable[nxt] = true
				bfs = append(bfs, nxt)
			}
		}
	}
	if len(reachable) != len(s.Stages) {
		return validatedSpecV3{}, newBoundValidationError(
			ErrProtocolV3Unreachable,
			"stages",
			int64(len(reachable)),
			int64(len(s.Stages)),
			"not all stages are reachable from entry stage(s)",
			"connect unreachable stages via transitions or mark independent roots Entry=true",
		)
	}

	// External Layer-2 SoDValidator hook check over declared stage role assignments.
	if s.SoDValidator != nil {
		validator := s.SoDValidator
		if prep, ok := validator.(preparedSoDValidator); ok {
			validator = prep.PrepareSoD(s)
		}
		for i, st := range s.Stages {
			for j, w := range st.AllowedWorkers {
				if err := validator.ValidateSoD(s, SoDAction{
					ProtocolID: s.ProtocolID, StageID: st.ID, ActorID: w, Role: "worker",
				}); err != nil {
					return validatedSpecV3{}, fmt.Errorf("%w: %w", newValidationError(
						ErrProtocolV3SoD,
						fmt.Sprintf("stages[%d].allowed_workers[%d]", i, j),
						fmt.Sprintf("actor %s rejected for role worker on stage %q", w, st.ID),
						"resolve separation-of-duties conflict for actor",
					), err)
				}
			}
			for j, wit := range st.AllowedWitnesses {
				if err := validator.ValidateSoD(s, SoDAction{
					ProtocolID: s.ProtocolID, StageID: st.ID, ActorID: wit, Role: "witness",
				}); err != nil {
					return validatedSpecV3{}, fmt.Errorf("%w: %w", newValidationError(
						ErrProtocolV3SoD,
						fmt.Sprintf("stages[%d].allowed_witnesses[%d]", i, j),
						fmt.Sprintf("actor %s rejected for role witness on stage %q", wit, st.ID),
						"resolve separation-of-duties conflict for actor",
					), err)
				}
			}
			for j, dec := range st.AllowedDeciders {
				if err := validator.ValidateSoD(s, SoDAction{
					ProtocolID: s.ProtocolID, StageID: st.ID, ActorID: dec, Role: "decider",
				}); err != nil {
					return validatedSpecV3{}, fmt.Errorf("%w: %w", newValidationError(
						ErrProtocolV3SoD,
						fmt.Sprintf("stages[%d].allowed_deciders[%d]", i, j),
						fmt.Sprintf("actor %s rejected for role decider on stage %q", dec, st.ID),
						"resolve separation-of-duties conflict for actor",
					), err)
				}
			}
		}
	}

	return validatedSpecV3{
		pubByID:         participants,
		stageSpecByID:   stageByID,
		explicitEntries: explicitEntries,
	}, nil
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
	if err := s.Validate(); err != nil {
		return nil, err
	}
	adj := make(map[string][]string, len(s.Stages))
	inDegree := make(map[string]int, len(s.Stages))
	for _, st := range s.Stages {
		inDegree[st.ID] = 0
	}
	for _, tr := range s.Transitions {
		adj[tr.From] = append(adj[tr.From], tr.To)
		inDegree[tr.To]++
	}
	for k := range adj {
		slices.Sort(adj[k])
	}
	ready := make([]string, 0, len(s.Stages))
	for _, st := range s.Stages {
		if inDegree[st.ID] == 0 {
			ready = append(ready, st.ID)
		}
	}
	slices.Sort(ready)
	order := make([]string, 0, len(s.Stages))
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		order = append(order, cur)
		for _, nxt := range adj[cur] {
			inDegree[nxt]--
			if inDegree[nxt] == 0 {
				ready = append(ready, nxt)
				slices.Sort(ready)
			}
		}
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
func NewSpeculativeAttemptSet(protocolID, stageID string, maxAttempts int, participants []Public) (*SpeculativeAttemptSet, error) {
	if err := validateAccordIDField(ErrSpeculativeAttempt, "protocol_id", protocolID, "provide a valid protocol_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return nil, err
	}
	if err := validateAccordIDField(ErrSpeculativeAttempt, "stage_id", stageID, "provide a valid stage_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return nil, err
	}
	if maxAttempts < 1 {
		return nil, newBoundValidationError(
			ErrSpeculativeAttempt,
			"max_attempts",
			int64(maxAttempts),
			1,
			fmt.Sprintf("must be >= 1, got %d", maxAttempts),
			"set max_attempts in [1, 64]",
		)
	}
	if maxAttempts > maxProtocolV3Attempts {
		return nil, newBoundValidationError(
			ErrSpeculativeAttempt,
			"max_attempts",
			int64(maxAttempts),
			maxProtocolV3Attempts,
			"exceeds max speculative attempts",
			"keep max_attempts <= 64",
		)
	}
	pubs := make(map[string]Public, len(participants))
	for i, p := range participants {
		if err := p.Validate(); err != nil {
			return nil, newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("participants[%d]", i), err.Error(), "provide a valid Public identity")
		}
		if _, dup := pubs[p.ID()]; dup {
			return nil, newValidationError(
				ErrSpeculativeAttempt,
				fmt.Sprintf("participants[%d]", i),
				fmt.Sprintf("duplicate participant id %s", p.ID()),
				"deduplicate participants",
			)
		}
		pubs[p.ID()] = clonePublic(p)
	}
	return &SpeculativeAttemptSet{
		protocolID:   protocolID,
		stageID:      stageID,
		maxAttempts:  maxAttempts,
		participants: pubs,
		workers:      make(map[string]bool),
		deciders:     make(map[string]bool),
		attempts:     make(map[string]*SpeculativeAttempt, maxAttempts),
		pruned:       make(map[string]SpeculativePruneReceipt),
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
	if stSpec == nil {
		return nil, newValidationError(ErrProtocolV3Stage, "stage_id", fmt.Sprintf("stage %q not found in spec", stageID), "pass a stage_id declared in spec.stages")
	}
	maxAttempts := stSpec.MaxSpeculativeAttempts
	if maxAttempts < 1 {
		return nil, newBoundValidationError(
			ErrSpeculativeAttempt,
			"max_speculative_attempts",
			int64(maxAttempts),
			1,
			fmt.Sprintf("must be >= 1, got %d", maxAttempts),
			"set stage.max_speculative_attempts in [1, 64]",
		)
	}
	if maxAttempts > maxProtocolV3Attempts {
		return nil, newBoundValidationError(
			ErrSpeculativeAttempt,
			"max_speculative_attempts",
			int64(maxAttempts),
			maxProtocolV3Attempts,
			"exceeds max speculative attempts",
			"keep stage.max_speculative_attempts <= 64",
		)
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

func (s *SpeculativeAttemptSet) checkParticipant(pub Public) error {
	if len(s.participants) == 0 {
		return nil
	}
	registered, ok := s.participants[pub.ID()]
	if !ok || !slices.Equal(registered.Signing, pub.Signing) {
		return newValidationError(
			ErrProtocolV3Signature,
			"participant",
			fmt.Sprintf("identity %s is not a registered participant with matching key", pub.ID()),
			"use an identity registered in participants",
		)
	}
	return nil
}

// RegisterAttempt registers a new Ed25519-signed speculative hedging attempt.
// Fails closed if a winner is already committed, the cap is reached, or
// attemptID already exists.
func (s *SpeculativeAttemptSet) RegisterAttempt(worker Identity, attemptID, modelFamily string) (SpeculativeAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.winner != nil {
		return SpeculativeAttempt{}, newValidationError(
			ErrWinnerAlreadyCommitted,
			"winner",
			fmt.Sprintf("winner %q already committed", s.winner.AttemptID),
			"cannot register new speculative attempts after winner commitment",
		)
	}
	if err := validateAccordIDField(ErrSpeculativeAttempt, "attempt_id", attemptID, "provide a valid attempt_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return SpeculativeAttempt{}, err
	}
	if err := validateModelFamilyField(ErrSpeculativeAttempt, "model_family", modelFamily); err != nil {
		return SpeculativeAttempt{}, err
	}
	if len(s.attempts) >= s.maxAttempts {
		return SpeculativeAttempt{}, newBoundValidationError(
			ErrSpeculativeAttempt,
			"attempts",
			int64(len(s.attempts)),
			int64(s.maxAttempts),
			"speculative attempt cap reached",
			"increase max_attempts or stop registering attempts",
		)
	}
	if _, dup := s.attempts[attemptID]; dup {
		return SpeculativeAttempt{}, newValidationError(
			ErrSpeculativeAttempt,
			"attempt_id",
			fmt.Sprintf("duplicate attempt_id %q", attemptID),
			"use a unique attempt_id",
		)
	}
	pub, err := worker.Public()
	if err != nil {
		return SpeculativeAttempt{}, newValidationError(ErrProtocolV3Signature, "worker", err.Error(), "provide a valid worker Identity")
	}
	if err := s.checkParticipant(pub); err != nil {
		return SpeculativeAttempt{}, err
	}
	if len(s.allowedWorkers) > 0 && !s.allowedWorkers[pub.ID()] {
		return SpeculativeAttempt{}, newValidationError(
			ErrSpeculativeAttempt,
			"worker_id",
			fmt.Sprintf("worker %s is not in stage allowed_workers", pub.ID()),
			"register attempt with an allowed worker identity",
		)
	}
	if s.deciders[pub.ID()] {
		return SpeculativeAttempt{}, newValidationError(
			ErrProtocolV3SoD,
			"worker_id",
			fmt.Sprintf("decider %s cannot register worker attempt", pub.ID()),
			"separate worker and decider roles",
		)
	}
	if s.spec != nil && s.spec.SoDValidator != nil {
		if err := s.spec.SoDValidator.ValidateSoD(*s.spec, SoDAction{
			ProtocolID:  s.protocolID,
			StageID:     s.stageID,
			ActorID:     pub.ID(),
			Role:        "worker",
			ModelFamily: modelFamily,
		}); err != nil {
			return SpeculativeAttempt{}, fmt.Errorf("%w: %w", newValidationError(
				ErrProtocolV3SoD,
				"worker_id",
				fmt.Sprintf("actor %s rejected for speculative worker role", pub.ID()),
				"resolve separation-of-duties conflict for actor",
			), err)
		}
	}
	sig, err := protocolV3Sign(worker, ProtocolV3SpeculativeRegisterDomain, speculativeRegisterSignPayload{
		ProtocolID:  s.protocolID,
		SpecDigest:  s.specDigest,
		StageID:     s.stageID,
		AttemptID:   attemptID,
		WorkerID:    pub.ID(),
		ModelFamily: modelFamily,
	})
	if err != nil {
		return SpeculativeAttempt{}, err
	}
	att := &SpeculativeAttempt{
		ProtocolID:        s.protocolID,
		SpecDigest:        s.specDigest,
		StageID:           s.stageID,
		AttemptID:         attemptID,
		WorkerID:          pub.ID(),
		ModelFamily:       modelFamily,
		Status:            AttemptRegistered,
		RegisterSignature: sig,
	}
	s.attempts[attemptID] = att
	s.workers[pub.ID()] = true
	return cloneSpeculativeAttempt(*att), nil
}

// SubmitAttemptReport records a worker's signed report digest for attemptID.
// Fails closed if attemptID is pruned, already committed, already reported, or
// signed by a non-owner worker.
func (s *SpeculativeAttemptSet) SubmitAttemptReport(worker Identity, attemptID, reportDigest, summary string) (SpeculativeAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	att, ok := s.attempts[attemptID]
	if !ok {
		return SpeculativeAttempt{}, newValidationError(
			ErrSpeculativeAttempt,
			"attempt_id",
			fmt.Sprintf("unknown attempt_id %q", attemptID),
			"register attempt before submitting a report",
		)
	}
	switch att.Status {
	case AttemptPruned:
		return SpeculativeAttempt{}, newValidationError(ErrAttemptAlreadyPruned, "status", fmt.Sprintf("attempt %q was already pruned", attemptID), "cannot submit report to a pruned attempt")
	case AttemptCommitted:
		return SpeculativeAttempt{}, newValidationError(ErrWinnerAlreadyCommitted, "status", fmt.Sprintf("attempt %q was already committed", attemptID), "cannot overwrite report of committed winner")
	case AttemptReported:
		return SpeculativeAttempt{}, newValidationError(ErrSpeculativeAttempt, "status", fmt.Sprintf("attempt %q already reported", attemptID), "each attempt may submit at most one report")
	}
	if err := validateProtocolHashField(ErrSpeculativeAttempt, "report_digest", reportDigest, "compute report_digest via Hash(...)"); err != nil {
		return SpeculativeAttempt{}, err
	}
	if err := validateUTF8TextField(ErrSpeculativeAttempt, "report_summary", summary, true, maxProtocolV3TextBytes, "", "keep report_summary <= 4096 bytes"); err != nil {
		return SpeculativeAttempt{}, err
	}
	pub, err := worker.Public()
	if err != nil {
		return SpeculativeAttempt{}, newValidationError(ErrProtocolV3Signature, "worker", err.Error(), "provide a valid worker Identity")
	}
	if err := s.checkParticipant(pub); err != nil {
		return SpeculativeAttempt{}, err
	}
	if pub.ID() != att.WorkerID {
		return SpeculativeAttempt{}, newValidationError(
			ErrProtocolV3Signature,
			"worker_id",
			"report signer does not match attempt owner worker_id",
			"sign report with the worker identity that registered the attempt",
		)
	}
	sig, err := protocolV3Sign(worker, ProtocolV3SpeculativeReportSignDomain, speculativeReportSignPayload{
		ProtocolID:    s.protocolID,
		SpecDigest:    s.specDigest,
		StageID:       s.stageID,
		AttemptID:     attemptID,
		WorkerID:      att.WorkerID,
		ReportDigest:  reportDigest,
		ReportSummary: summary,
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

// CommitSpeculativeWinner emits the deterministic Ed25519-signed winner
// commitment. Enforces at-most-one winner: double-commit and committing a
// pruned attempt both fail closed with ErrWinnerAlreadyCommitted.
func (s *SpeculativeAttemptSet) CommitSpeculativeWinner(decider Identity, attemptID, reason string, committedAt int64) (SpeculativeWinnerCommitment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.winner != nil {
		return SpeculativeWinnerCommitment{}, newValidationError(
			ErrWinnerAlreadyCommitted,
			"winner",
			fmt.Sprintf("winner %q already committed", s.winner.AttemptID),
			"at most one speculative winner may be committed",
		)
	}
	att, ok := s.attempts[attemptID]
	if !ok {
		return SpeculativeWinnerCommitment{}, newValidationError(
			ErrSpeculativeAttempt,
			"attempt_id",
			fmt.Sprintf("unknown attempt_id %q", attemptID),
			"register and report attempt before committing winner",
		)
	}
	if att.Status == AttemptPruned {
		return SpeculativeWinnerCommitment{}, fmt.Errorf("%w: %w", newValidationError(
			ErrWinnerAlreadyCommitted,
			"status",
			fmt.Sprintf("attempt %q was pruned and cannot be committed", attemptID),
			"select a non-pruned reported attempt",
		), ErrAttemptAlreadyPruned)
	}
	if att.Status != AttemptReported || !protocolHash(att.ReportDigest) {
		return SpeculativeWinnerCommitment{}, newValidationError(
			ErrSpeculativeAttempt,
			"status",
			fmt.Sprintf("attempt %q must be reported with valid report_digest before commit", attemptID),
			"call SubmitAttemptReport before CommitSpeculativeWinner",
		)
	}
	if err := validatePositiveTimestamp(ErrSpeculativeAttempt, "committed_at", committedAt); err != nil {
		return SpeculativeWinnerCommitment{}, err
	}
	if err := validateUTF8TextField(ErrSpeculativeAttempt, "reason", reason, true, maxProtocolV3TextBytes, "", "keep reason <= 4096 bytes"); err != nil {
		return SpeculativeWinnerCommitment{}, err
	}
	pub, err := decider.Public()
	if err != nil {
		return SpeculativeWinnerCommitment{}, newValidationError(ErrProtocolV3Signature, "decider", err.Error(), "provide a valid decider Identity")
	}
	if err := s.checkParticipant(pub); err != nil {
		return SpeculativeWinnerCommitment{}, err
	}
	if len(s.allowedDeciders) > 0 && !s.allowedDeciders[pub.ID()] {
		return SpeculativeWinnerCommitment{}, newValidationError(
			ErrSpeculativeAttempt,
			"decider_id",
			fmt.Sprintf("decider %s is not in stage allowed_deciders", pub.ID()),
			"commit winner using an allowed decider identity",
		)
	}
	if pub.ID() == att.WorkerID || s.workers[pub.ID()] || (len(s.allowedWorkers) > 0 && s.allowedWorkers[pub.ID()]) {
		return SpeculativeWinnerCommitment{}, newValidationError(
			ErrProtocolV3SoD,
			"decider_id",
			fmt.Sprintf("stage worker %s cannot commit speculative winner", pub.ID()),
			"assign winner commitment to an independent decider",
		)
	}
	if s.spec != nil && s.spec.SoDValidator != nil {
		if err := s.spec.SoDValidator.ValidateSoD(*s.spec, SoDAction{
			ProtocolID: s.protocolID,
			StageID:    s.stageID,
			ActorID:    pub.ID(),
			Role:       "decider",
		}); err != nil {
			return SpeculativeWinnerCommitment{}, fmt.Errorf("%w: %w", newValidationError(
				ErrProtocolV3SoD,
				"decider_id",
				fmt.Sprintf("actor %s rejected for decider role", pub.ID()),
				"resolve separation-of-duties conflict for decider",
			), err)
		}
	}
	sig, err := protocolV3Sign(decider, ProtocolV3SpeculativeCommitSignDomain, speculativeCommitSignPayload{
		ProtocolID:   s.protocolID,
		SpecDigest:   s.specDigest,
		StageID:      s.stageID,
		AttemptID:    att.AttemptID,
		WorkerID:     att.WorkerID,
		ReportDigest: att.ReportDigest,
		DeciderID:    pub.ID(),
		Reason:       reason,
		CommittedAt:  committedAt,
	})
	if err != nil {
		return SpeculativeWinnerCommitment{}, err
	}
	commitment := SpeculativeWinnerCommitment{
		ProtocolID:   s.protocolID,
		SpecDigest:   s.specDigest,
		StageID:      s.stageID,
		AttemptID:    att.AttemptID,
		WorkerID:     att.WorkerID,
		ReportDigest: att.ReportDigest,
		DeciderID:    pub.ID(),
		Reason:       reason,
		CommittedAt:  committedAt,
		Signature:    sig,
	}
	att.Status = AttemptCommitted
	s.winner = &commitment
	s.deciders[pub.ID()] = true
	return cloneSpeculativeWinner(commitment), nil
}

// PruneSpeculativeLoser emits an Ed25519-signed prune receipt preventing
// attemptID from ever being committed. Fails closed if attemptID is already
// committed or already pruned, if decider is outside AllowedDeciders, if
// decider is a stage worker (including rival hedgers), or if SoDValidator
// rejects decider.
func (s *SpeculativeAttemptSet) PruneSpeculativeLoser(decider Identity, attemptID, reason string, prunedAt int64) (SpeculativePruneReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	att, ok := s.attempts[attemptID]
	if !ok {
		return SpeculativePruneReceipt{}, newValidationError(
			ErrSpeculativeAttempt,
			"attempt_id",
			fmt.Sprintf("unknown attempt_id %q", attemptID),
			"register attempt before pruning",
		)
	}
	if att.Status == AttemptCommitted {
		return SpeculativePruneReceipt{}, newValidationError(
			ErrWinnerAlreadyCommitted,
			"status",
			fmt.Sprintf("cannot prune committed winning attempt %q", attemptID),
			"only non-winning attempts may be pruned",
		)
	}
	if att.Status == AttemptPruned {
		return SpeculativePruneReceipt{}, newValidationError(
			ErrAttemptAlreadyPruned,
			"status",
			fmt.Sprintf("attempt %q was already pruned", attemptID),
			"prune each losing attempt at most once",
		)
	}
	if err := validatePositiveTimestamp(ErrSpeculativeAttempt, "pruned_at", prunedAt); err != nil {
		return SpeculativePruneReceipt{}, err
	}
	if err := validateUTF8TextField(
		ErrSpeculativeAttempt,
		"reason",
		reason,
		false,
		maxProtocolV3TextBytes,
		"provide a non-empty prune reason <= 4096 bytes",
		"keep reason <= 4096 bytes",
	); err != nil {
		return SpeculativePruneReceipt{}, err
	}
	pub, err := decider.Public()
	if err != nil {
		return SpeculativePruneReceipt{}, newValidationError(ErrProtocolV3Signature, "decider", err.Error(), "provide a valid decider Identity")
	}
	if err := s.checkParticipant(pub); err != nil {
		return SpeculativePruneReceipt{}, err
	}
	if len(s.allowedDeciders) > 0 && !s.allowedDeciders[pub.ID()] {
		return SpeculativePruneReceipt{}, newValidationError(
			ErrSpeculativeAttempt,
			"decider_id",
			fmt.Sprintf("decider %s is not in stage allowed_deciders", pub.ID()),
			"prune loser using an allowed decider identity",
		)
	}
	if pub.ID() == att.WorkerID || s.workers[pub.ID()] || (len(s.allowedWorkers) > 0 && s.allowedWorkers[pub.ID()]) {
		return SpeculativePruneReceipt{}, newValidationError(
			ErrProtocolV3SoD,
			"decider_id",
			fmt.Sprintf("stage worker %s cannot prune speculative attempt", pub.ID()),
			"assign pruning to an independent decider",
		)
	}
	if s.spec != nil && s.spec.SoDValidator != nil {
		if err := s.spec.SoDValidator.ValidateSoD(*s.spec, SoDAction{
			ProtocolID: s.protocolID,
			StageID:    s.stageID,
			ActorID:    pub.ID(),
			Role:       "decider",
		}); err != nil {
			return SpeculativePruneReceipt{}, fmt.Errorf("%w: %w", newValidationError(
				ErrProtocolV3SoD,
				"decider_id",
				fmt.Sprintf("actor %s rejected for decider role", pub.ID()),
				"resolve separation-of-duties conflict for decider",
			), err)
		}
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
	if err := validateAccordIDField(ErrSpeculativeAttempt, "protocol_id", snap.ProtocolID, "provide a valid protocol_id"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrSpeculativeAttempt, "stage_id", snap.StageID, "provide a valid stage_id"); err != nil {
		return err
	}
	if snap.SpecDigest != "" {
		if err := validateProtocolHashField(ErrSpeculativeAttempt, "spec_digest", snap.SpecDigest, "set spec_digest to a 64-char lowercase hex SHA-256 digest or leave empty"); err != nil {
			return err
		}
	}
	if snap.MaxAttempts < 1 {
		return newBoundValidationError(ErrSpeculativeAttempt, "max_attempts", int64(snap.MaxAttempts), 1, fmt.Sprintf("must be >= 1, got %d", snap.MaxAttempts), "set max_attempts in [1, 64]")
	}
	if snap.MaxAttempts > maxProtocolV3Attempts {
		return newBoundValidationError(ErrSpeculativeAttempt, "max_attempts", int64(snap.MaxAttempts), maxProtocolV3Attempts, "exceeds max speculative attempts", "keep max_attempts <= 64")
	}
	if len(snap.Attempts) > snap.MaxAttempts {
		return newBoundValidationError(ErrSpeculativeAttempt, "attempts", int64(len(snap.Attempts)), int64(snap.MaxAttempts), "attempt count exceeds max_attempts", "ensure attempts <= max_attempts")
	}

	attemptByID := make(map[string]SpeculativeAttempt, len(snap.Attempts))
	stageWorkers := make(map[string]bool, len(snap.Attempts))
	committedCount := 0
	var committedID string
	for i, att := range snap.Attempts {
		if att.ProtocolID != snap.ProtocolID {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].protocol_id", i), "attempt protocol_id does not match snapshot protocol_id", "bind all attempts to snapshot protocol_id")
		}
		if att.SpecDigest != snap.SpecDigest {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].spec_digest", i), "attempt spec_digest does not match snapshot spec_digest", "bind all attempts to snapshot spec_digest")
		}
		if att.StageID != snap.StageID {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].stage_id", i), "attempt stage_id does not match snapshot stage_id", "bind all attempts to snapshot stage_id")
		}
		if !validAccordID(att.AttemptID) {
			return validateAccordIDField(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].attempt_id", i), att.AttemptID, "provide a valid attempt_id")
		}
		if !protocolHash(att.WorkerID) {
			return validateProtocolHashField(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].worker_id", i), att.WorkerID, "use a valid Public.ID() for worker_id")
		}
		if len(att.ModelFamily) > MaxProtocolV3ModelFamilyBytes || !validUTF8NoControl(att.ModelFamily) {
			return validateModelFamilyField(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].model_family", i), att.ModelFamily)
		}
		if _, dup := attemptByID[att.AttemptID]; dup {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].attempt_id", i), fmt.Sprintf("duplicate attempt_id %q", att.AttemptID), "ensure attempt IDs are unique")
		}
		workerPub, ok := participants[att.WorkerID]
		if !ok {
			return newValidationError(ErrProtocolV3Signature, fmt.Sprintf("attempts[%d].worker_id", i), fmt.Sprintf("unknown worker %s", att.WorkerID), "register worker in participants")
		}
		if err := protocolV3Verify(workerPub, ProtocolV3SpeculativeRegisterDomain, speculativeRegisterSignPayload{
			ProtocolID:  att.ProtocolID,
			SpecDigest:  att.SpecDigest,
			StageID:     att.StageID,
			AttemptID:   att.AttemptID,
			WorkerID:    att.WorkerID,
			ModelFamily: att.ModelFamily,
		}, att.RegisterSignature); err != nil {
			return err
		}

		switch att.Status {
		case AttemptRegistered:
			if att.ReportDigest != "" || len(att.ReportSignature) != 0 {
				return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d]", i), "registered attempt must not carry report_digest or report_signature", "clear report fields for registered attempts")
			}
		case AttemptReported, AttemptCommitted:
			if !protocolHash(att.ReportDigest) {
				return validateProtocolHashField(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].report_digest", i), att.ReportDigest, "compute report_digest via Hash(...)")
			}
			if len(att.ReportSummary) > maxProtocolV3TextBytes || !validUTF8NoNUL(att.ReportSummary) {
				return validateUTF8TextField(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].report_summary", i), att.ReportSummary, true, maxProtocolV3TextBytes, "", "keep report_summary <= 4096 bytes")
			}
			if err := protocolV3Verify(workerPub, ProtocolV3SpeculativeReportSignDomain, speculativeReportSignPayload{
				ProtocolID:    att.ProtocolID,
				SpecDigest:    att.SpecDigest,
				StageID:       att.StageID,
				AttemptID:     att.AttemptID,
				WorkerID:      att.WorkerID,
				ReportDigest:  att.ReportDigest,
				ReportSummary: att.ReportSummary,
			}, att.ReportSignature); err != nil {
				return err
			}
			if att.Status == AttemptCommitted {
				committedCount++
				committedID = att.AttemptID
			}
		case AttemptPruned:
			if att.ReportDigest != "" {
				if !protocolHash(att.ReportDigest) {
					return validateProtocolHashField(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].report_digest", i), att.ReportDigest, "compute report_digest via Hash(...)")
				}
				if len(att.ReportSummary) > maxProtocolV3TextBytes || !validUTF8NoNUL(att.ReportSummary) {
					return validateUTF8TextField(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].report_summary", i), att.ReportSummary, true, maxProtocolV3TextBytes, "", "keep report_summary <= 4096 bytes")
				}
				if err := protocolV3Verify(workerPub, ProtocolV3SpeculativeReportSignDomain, speculativeReportSignPayload{
					ProtocolID:    att.ProtocolID,
					SpecDigest:    att.SpecDigest,
					StageID:       att.StageID,
					AttemptID:     att.AttemptID,
					WorkerID:      att.WorkerID,
					ReportDigest:  att.ReportDigest,
					ReportSummary: att.ReportSummary,
				}, att.ReportSignature); err != nil {
					return err
				}
			} else if len(att.ReportSignature) != 0 || att.ReportSummary != "" {
				return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d]", i), "pruned attempt without report_digest must not carry report_summary or report_signature", "clear unanchored report fields")
			}
		default:
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d].status", i), fmt.Sprintf("invalid attempt status %q", att.Status), "use registered, reported, committed, or pruned")
		}
		attemptByID[att.AttemptID] = att
		stageWorkers[att.WorkerID] = true
	}

	if committedCount > 1 {
		return newBoundValidationError(ErrWinnerAlreadyCommitted, "attempts", int64(committedCount), 1, "multiple attempts marked committed", "commit at most one winning attempt")
	}

	prunedIDs := make(map[string]bool, len(snap.Pruned))
	for i, r := range snap.Pruned {
		if r.ProtocolID != snap.ProtocolID || r.SpecDigest != snap.SpecDigest || r.StageID != snap.StageID {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("pruned[%d]", i), "prune receipt protocol_id/spec_digest/stage_id mismatch", "bind prune receipt to snapshot")
		}
		if !validAccordID(r.AttemptID) {
			return validateAccordIDField(ErrSpeculativeAttempt, fmt.Sprintf("pruned[%d].attempt_id", i), r.AttemptID, "provide a valid attempt_id")
		}
		if !protocolHash(r.DeciderID) {
			return validateProtocolHashField(ErrSpeculativeAttempt, fmt.Sprintf("pruned[%d].decider_id", i), r.DeciderID, "use a valid Public.ID() for decider_id")
		}
		if r.PrunedAt <= 0 {
			return validatePositiveTimestamp(ErrSpeculativeAttempt, fmt.Sprintf("pruned[%d].pruned_at", i), r.PrunedAt)
		}
		if len(r.Reason) == 0 || len(r.Reason) > maxProtocolV3TextBytes || !validUTF8NoNUL(r.Reason) {
			return validateUTF8TextField(ErrSpeculativeAttempt, fmt.Sprintf("pruned[%d].reason", i), r.Reason, false, maxProtocolV3TextBytes, "provide a non-empty prune reason <= 4096 bytes", "keep reason <= 4096 bytes")
		}
		if prunedIDs[r.AttemptID] {
			return newValidationError(ErrAttemptAlreadyPruned, fmt.Sprintf("pruned[%d].attempt_id", i), fmt.Sprintf("duplicate prune receipt for attempt %q", r.AttemptID), "record at most one prune receipt per attempt")
		}
		if stageWorkers[r.DeciderID] {
			return newValidationError(ErrProtocolV3SoD, fmt.Sprintf("pruned[%d].decider_id", i), fmt.Sprintf("stage worker %s cannot sign prune receipt", r.DeciderID), "assign pruning to an independent decider")
		}
		att, ok := attemptByID[r.AttemptID]
		if !ok || att.Status != AttemptPruned {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("pruned[%d].attempt_id", i), fmt.Sprintf("prune receipt references non-pruned or unknown attempt %q", r.AttemptID), "ensure pruned receipt matches AttemptPruned attempt")
		}
		if r.WinningAttempt != "" && (snap.Winner == nil || r.WinningAttempt != snap.Winner.AttemptID) {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("pruned[%d].winning_attempt", i), fmt.Sprintf("winning_attempt %q does not match committed winner", r.WinningAttempt), "ensure winning_attempt matches snapshot.winner.attempt_id")
		}
		deciderPub, ok := participants[r.DeciderID]
		if !ok {
			return newValidationError(ErrProtocolV3Signature, fmt.Sprintf("pruned[%d].decider_id", i), fmt.Sprintf("unknown decider %s", r.DeciderID), "register decider in participants")
		}
		if err := protocolV3Verify(deciderPub, ProtocolV3SpeculativePruneSignDomain, speculativePruneSignPayload{
			ProtocolID:     r.ProtocolID,
			SpecDigest:     r.SpecDigest,
			StageID:        r.StageID,
			AttemptID:      r.AttemptID,
			WinningAttempt: r.WinningAttempt,
			DeciderID:      r.DeciderID,
			Reason:         r.Reason,
			PrunedAt:       r.PrunedAt,
		}, r.Signature); err != nil {
			return err
		}
		prunedIDs[r.AttemptID] = true
	}

	// Ensure every attempt marked AttemptPruned carries a verified prune receipt.
	for i, att := range snap.Attempts {
		if att.Status == AttemptPruned && !prunedIDs[att.AttemptID] {
			return newValidationError(ErrSpeculativeAttempt, fmt.Sprintf("attempts[%d]", i), fmt.Sprintf("pruned attempt %q missing signed prune receipt", att.AttemptID), "include signed SpeculativePruneReceipt in snapshot.pruned")
		}
	}

	if snap.Winner != nil {
		w := *snap.Winner
		if committedCount != 1 || committedID != w.AttemptID {
			return newValidationError(ErrWinnerAlreadyCommitted, "winner", "winner commitment inconsistent with committed attempt status", "ensure exactly one AttemptCommitted matches snapshot.winner")
		}
		if prunedIDs[w.AttemptID] {
			return fmt.Errorf("%w: %w", newValidationError(ErrWinnerAlreadyCommitted, "winner.attempt_id", fmt.Sprintf("winning attempt %q is also pruned", w.AttemptID), "a pruned attempt cannot be committed"), ErrAttemptAlreadyPruned)
		}
		if stageWorkers[w.DeciderID] {
			return newValidationError(ErrProtocolV3SoD, "winner.decider_id", fmt.Sprintf("stage worker %s cannot commit speculative winner", w.DeciderID), "assign winner commitment to an independent decider")
		}
		att := attemptByID[w.AttemptID]
		if w.ProtocolID != snap.ProtocolID || w.SpecDigest != snap.SpecDigest || w.StageID != snap.StageID ||
			w.WorkerID != att.WorkerID || w.ReportDigest != att.ReportDigest || w.DeciderID == w.WorkerID {
			return newValidationError(ErrSpeculativeAttempt, "winner", "winner metadata does not match winning attempt or snapshot", "bind winner commitment to snapshot and winning attempt")
		}
		if err := validatePositiveTimestamp(ErrSpeculativeAttempt, "winner.committed_at", w.CommittedAt); err != nil {
			return err
		}
		if err := validateUTF8TextField(ErrSpeculativeAttempt, "winner.reason", w.Reason, true, maxProtocolV3TextBytes, "", "keep winner reason <= 4096 bytes"); err != nil {
			return err
		}
		deciderPub, ok := participants[w.DeciderID]
		if !ok {
			return newValidationError(ErrProtocolV3Signature, "winner.decider_id", fmt.Sprintf("unknown decider %s", w.DeciderID), "register decider in participants")
		}
		if err := protocolV3Verify(deciderPub, ProtocolV3SpeculativeCommitSignDomain, speculativeCommitSignPayload{
			ProtocolID:   w.ProtocolID,
			SpecDigest:   w.SpecDigest,
			StageID:      w.StageID,
			AttemptID:    w.AttemptID,
			WorkerID:     w.WorkerID,
			ReportDigest: w.ReportDigest,
			DeciderID:    w.DeciderID,
			Reason:       w.Reason,
			CommittedAt:  w.CommittedAt,
		}, w.Signature); err != nil {
			return err
		}
	} else if committedCount != 0 {
		return newValidationError(ErrWinnerAlreadyCommitted, "winner", "committed attempt present without winner commitment", "include signed SpeculativeWinnerCommitment")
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
	if err := validateAccordIDField(ErrProtocolV3Transcript, "protocol_id", report.ProtocolID, "provide a valid protocol_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrProtocolV3Transcript, "stage_id", report.StageID, "provide a valid stage_id (1..128 bytes, no spaces or control characters)"); err != nil {
		return err
	}
	if err := validateProtocolHashField(ErrProtocolV3Transcript, "digest", report.Digest, "compute stage report digest via Hash(...)"); err != nil {
		return err
	}
	if report.SpecDigest != "" {
		if err := validateProtocolHashField(ErrProtocolV3Transcript, "spec_digest", report.SpecDigest, "set spec_digest from spec.Digest() or leave empty"); err != nil {
			return err
		}
	}
	if err := validateModelFamilyField(ErrProtocolV3Transcript, "model_family", report.ModelFamily); err != nil {
		return err
	}
	if err := validateUTF8TextField(ErrProtocolV3Transcript, "summary", report.Summary, true, maxProtocolV3TextBytes, "", "keep summary <= 4096 bytes"); err != nil {
		return err
	}
	if report.WorkOutcome != "" && !ValidWorkOutcome(report.WorkOutcome) {
		return newValidationError(
			ErrProtocolV3Transcript,
			"work_outcome",
			fmt.Sprintf("invalid work_outcome %q", report.WorkOutcome),
			"omit work_outcome or use completed, attempted, rejected, failed_safely, violation_reported, specification_defect_reported, or unreported_at_deadline",
		)
	}
	if err := validatePositiveTimestamp(ErrProtocolV3Transcript, "submitted_at", report.SubmittedAt); err != nil {
		return err
	}
	return nil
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
	if err := validateAccordIDField(ErrProtocolV3Transition, "protocol_id", tr.ProtocolID, "provide a valid protocol_id"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrProtocolV3Transition, "from_stage", tr.FromStage, "provide a valid from_stage id"); err != nil {
		return err
	}
	if err := validateAccordIDField(ErrProtocolV3Transition, "to_stage", tr.ToStage, "provide a valid to_stage id"); err != nil {
		return err
	}
	if tr.SpecDigest != "" {
		if err := validateProtocolHashField(ErrProtocolV3Transition, "spec_digest", tr.SpecDigest, "set spec_digest from spec.Digest() or leave empty"); err != nil {
			return err
		}
	}
	if !cond.valid() {
		return newValidationError(ErrProtocolV3Transition, "condition", fmt.Sprintf("invalid transition condition %q", cond), "use always, on_accepted, on_rejected, or on_winner_commit")
	}
	return validatePositiveTimestamp(ErrProtocolV3Transition, "timestamp", tr.Timestamp)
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
			if rev.ProtocolID != spec.ProtocolID {
				return newValidationError(ErrProtocolV3Review, fmt.Sprintf("stages[%d].reviews[%d].protocol_id", i, j), fmt.Sprintf("review protocol_id %q does not match spec %q", rev.ProtocolID, spec.ProtocolID), "bind review.protocol_id to spec.protocol_id")
			}
			if rev.StageID != se.StageID {
				return newValidationError(ErrProtocolV3Review, fmt.Sprintf("stages[%d].reviews[%d].stage_id", i, j), fmt.Sprintf("review stage_id %q does not match stage %q", rev.StageID, se.StageID), "bind review.stage_id to stage_id")
			}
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
			if dupRev {
				return newValidationError(ErrProtocolV3Review, fmt.Sprintf("stages[%d].reviews[%d].reviewer_id", i, j), fmt.Sprintf("duplicate review from %s on stage %q", rev.ReviewerID, se.StageID), "each witness may submit at most one review per stage")
			}
			if !protocolHash(rev.TargetDigest) {
				return validateProtocolHashField(ErrProtocolV3Review, fmt.Sprintf("stages[%d].reviews[%d].target_digest", i, j), rev.TargetDigest, "bind target_digest to a valid 64-char SHA-256 digest")
			}
			if reviewTarget == "" {
				reviewTarget = rev.TargetDigest
			} else if rev.TargetDigest != reviewTarget {
				return newValidationError(ErrProtocolV3Review, fmt.Sprintf("stages[%d].reviews[%d].target_digest", i, j), "review target_digest does not match stage target digest", "sign review against the stage deliverable's target_digest")
			}
			if !challengeComputed {
				sum := computeReviewChallengeDigestBytes(specDigest, se.StageID, reviewTarget)
				hex.Encode(expectedChallenge[:], sum[:])
				challengeComputed = true
			}
			if len(rev.ChallengeDigest) != 64 || string(expectedChallenge[:]) != rev.ChallengeDigest {
				return newValidationError(ErrProtocolV3Review, fmt.Sprintf("stages[%d].reviews[%d].challenge_digest", i, j), "review challenge_digest does not match spec/stage/target_digest", "compute challenge_digest via ComputeReviewChallengeDigest")
			}
			if (st.workerID != "" && rev.ReviewerID == st.workerID) || stageWorkers[rev.ReviewerID] {
				return newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].reviews[%d].reviewer_id", i, j), fmt.Sprintf("stage worker %s cannot review own stage %q", rev.ReviewerID, se.StageID), "assign review to an independent witness")
			}
			if len(stSpec.AllowedWitnesses) > 0 && !slices.Contains(stSpec.AllowedWitnesses, rev.ReviewerID) {
				return newValidationError(ErrProtocolV3Review, fmt.Sprintf("stages[%d].reviews[%d].reviewer_id", i, j), fmt.Sprintf("reviewer %s is not in stage allowed_witnesses", rev.ReviewerID), "submit review from an allowed witness")
			}
			rPub, ok := pubByID[rev.ReviewerID]
			if !ok {
				return newValidationError(ErrProtocolV3Signature, fmt.Sprintf("stages[%d].reviews[%d].reviewer_id", i, j), fmt.Sprintf("unknown reviewer %s", rev.ReviewerID), "register reviewer in spec.participants")
			}
			if err := verifyGradedReviewKnownSigner(rPub, rev); err != nil {
				return err
			}
			if spec.SoDValidator != nil {
				if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
					ProtocolID:  spec.ProtocolID,
					StageID:     se.StageID,
					ActorID:     rev.ReviewerID,
					Role:        "witness",
					ModelFamily: rev.ModelFamily,
				}); err != nil {
					return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, fmt.Sprintf("stages[%d].reviews[%d].reviewer_id", i, j), fmt.Sprintf("actor %s rejected for witness role on stage %q", rev.ReviewerID, se.StageID), "resolve separation-of-duties conflict for witness"), err)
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
		if tr.ProtocolID != spec.ProtocolID || tr.SpecDigest != specDigest {
			return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d]", i), "transition protocol_id or spec_digest does not match spec", "bind transition to spec.protocol_id and spec.Digest()")
		}
		cond := tr.Condition.normalized()
		rk := ruleKey{from: tr.FromStage, to: tr.ToStage, cond: cond}
		if !declaredRules[rk] {
			return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d]", i), fmt.Sprintf("undeclared transition (%s -> %s, condition=%s)", tr.FromStage, tr.ToStage, cond), "only execute transitions declared in spec.transitions")
		}
		if seenTransitions[rk] {
			return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d]", i), fmt.Sprintf("duplicate executed transition (%s -> %s, condition=%s)", tr.FromStage, tr.ToStage, cond), "record each transition once")
		}
		if !reached[tr.FromStage] {
			return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].from_stage", i), fmt.Sprintf("source stage %q has not been reached", tr.FromStage), "execute causal upstream transitions first")
		}
		fromSpec := stageSpecByID[tr.FromStage]
		if len(fromSpec.AllowedDeciders) > 0 && !slices.Contains(fromSpec.AllowedDeciders, tr.DeciderID) {
			return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].decider_id", i), fmt.Sprintf("decider %s is not in stage allowed_deciders", tr.DeciderID), "sign transition using an allowed decider")
		}
		dPub, ok := pubByID[tr.DeciderID]
		if !ok {
			return newValidationError(ErrProtocolV3Signature, fmt.Sprintf("transitions[%d].decider_id", i), fmt.Sprintf("unknown decider %s", tr.DeciderID), "register decider in spec.participants")
		}
		if err := verifyStageTransitionKnownSigner(dPub, tr); err != nil {
			return err
		}
		if spec.SoDValidator != nil {
			if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
				ProtocolID: spec.ProtocolID,
				StageID:    tr.FromStage,
				ActorID:    tr.DeciderID,
				Role:       "decider",
			}); err != nil {
				return fmt.Errorf("%w: %w", newValidationError(ErrProtocolV3SoD, fmt.Sprintf("transitions[%d].decider_id", i), fmt.Sprintf("actor %s rejected for decider role on stage %q", tr.DeciderID, tr.FromStage), "resolve separation-of-duties conflict for decider"), err)
			}
		}

		fromState, executed := verifiedStages[tr.FromStage]
		switch cond {
		case TransitionAlways:
			// Allowed once FromStage is reached.
		case TransitionOnAccepted:
			if !executed {
				return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].condition", i), fmt.Sprintf("stage %q was not executed before on_accepted transition", tr.FromStage), "execute source stage before transitioning on_accepted")
			}
			if !acceptedReportWorkOutcomeOK(fromState.reportWorkOutcome) {
				return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].condition", i), fmt.Sprintf("stage %q report work_outcome is %q, cannot transition on_accepted", tr.FromStage, fromState.reportWorkOutcome), "do not transition on_accepted from a non-completed stage report")
			}
			if fromSpec.Quorum != nil {
				if fromState.quorumStatus != QuorumAccepted {
					return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].condition", i), fmt.Sprintf("stage %q quorum status is %q, require %q", tr.FromStage, fromState.quorumStatus, QuorumAccepted), "reach QuorumAccepted before transitioning on_accepted")
				}
			} else if !fromState.hasReport && !fromState.hasWinner {
				return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].condition", i), fmt.Sprintf("stage %q has neither stage report nor committed winner", tr.FromStage), "record report or winner commitment before transitioning on_accepted")
			}
		case TransitionOnRejected:
			if !executed || fromState.quorumStatus != QuorumRejected {
				return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].condition", i), fmt.Sprintf("stage %q quorum status is %q, require %q", tr.FromStage, fromState.quorumStatus, QuorumRejected), "transition on_rejected only when quorum rejects")
			}
		case TransitionOnWinnerCommit:
			if !executed || !fromState.hasWinner {
				return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].condition", i), fmt.Sprintf("stage %q has no committed speculative winner", tr.FromStage), "commit a speculative winner before transitioning on_winner_commit")
			}
		default:
			return newValidationError(ErrProtocolV3Transition, fmt.Sprintf("transitions[%d].condition", i), fmt.Sprintf("invalid transition condition %q", cond), "use always, on_accepted, on_rejected, or on_winner_commit")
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
