package nex

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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
		return ErrProtocolV3Spec
	}
	if math.IsNaN(p.MinAverageScore) || math.IsInf(p.MinAverageScore, 0) ||
		p.MinAverageScore < 0.0 || p.MinAverageScore > 1.0 {
		return ErrProtocolV3Spec
	}
	return nil
}

// GradedReview is an Ed25519-signed witness evaluation bound to
// ProtocolV3ReviewSignDomain ("nexum/protocol-v3/review/v3\x00").
type GradedReview struct {
	ProtocolID      string         `json:"protocol_id"`
	StageID         string         `json:"stage_id"`
	TargetDigest    string         `json:"target_digest,omitempty"`
	ReviewerID      string         `json:"reviewer_id"`
	ModelFamily     string         `json:"model_family"`
	Severity        ReviewSeverity `json:"severity"`
	Approve         bool           `json:"approve"`
	Score           float64        `json:"score"`
	Assessment      string         `json:"assessment"`
	ChallengeDigest string         `json:"challenge_digest"`
	Signature       []byte         `json:"signature"`
}

type gradedReviewSignPayload struct {
	ProtocolID      string         `json:"protocol_id"`
	StageID         string         `json:"stage_id"`
	TargetDigest    string         `json:"target_digest,omitempty"`
	ReviewerID      string         `json:"reviewer_id"`
	ModelFamily     string         `json:"model_family"`
	Severity        ReviewSeverity `json:"severity"`
	Approve         bool           `json:"approve"`
	Score           float64        `json:"score"`
	Assessment      string         `json:"assessment"`
	ChallengeDigest string         `json:"challenge_digest"`
}

func normalizeScore(v float64) float64 {
	if v == 0 {
		return 0 // Canonicalize -0.0 to +0.0 before JSON marshaling.
	}
	return v
}

func validateGradedReviewShape(rev GradedReview) error {
	if !validAccordID(rev.ProtocolID) || !validAccordID(rev.StageID) || !protocolHash(rev.ReviewerID) {
		return ErrProtocolV3Review
	}
	if rev.TargetDigest != "" && !protocolHash(rev.TargetDigest) {
		return ErrProtocolV3Review
	}
	if !validUTF8NoControl(rev.ModelFamily) || len(rev.ModelFamily) > 128 {
		return ErrProtocolV3Review
	}
	if !rev.Severity.Valid() {
		return ErrProtocolV3Review
	}
	if rev.Severity == SeverityBlocking && rev.Approve {
		return ErrProtocolV3Review
	}
	if math.IsNaN(rev.Score) || math.IsInf(rev.Score, 0) || rev.Score < 0.0 || rev.Score > 1.0 {
		return ErrProtocolV3Review
	}
	if !validUTF8NoNUL(rev.Assessment) || len(rev.Assessment) == 0 || len(rev.Assessment) > maxProtocolV3TextBytes {
		return ErrProtocolV3Review
	}
	if !protocolHash(rev.ChallengeDigest) {
		return ErrProtocolV3Review
	}
	return nil
}

func protocolV3WriteLenField(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

// ComputeReviewChallengeDigest derives the canonical SHA-256 ChallengeDigest
// cryptographically pinning a GradedReview to a specific ProtocolSpecV3
// instance (via spec.Digest(), including Nonce, Participants, Stages,
// Transitions, and ReviewPolicy), StageID, and TargetDigest.
func ComputeReviewChallengeDigest(spec ProtocolSpecV3, stageID, targetDigest string) (string, error) {
	if !validAccordID(stageID) || !protocolHash(targetDigest) {
		return "", ErrProtocolV3Review
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(ProtocolV3ReviewSignDomain))
	protocolV3WriteLenField(h, specDigest)
	protocolV3WriteLenField(h, stageID)
	protocolV3WriteLenField(h, targetDigest)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func protocolV3SignMessage(domain string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	msg := make([]byte, 0, len(domain)+len(sum))
	msg = append(msg, domain...)
	msg = append(msg, sum[:]...)
	return msg, nil
}

func protocolV3Sign(id Identity, domain string, payload any) ([]byte, error) {
	if _, err := id.Public(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	msg, err := protocolV3SignMessage(domain, payload)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(id.Signing, msg), nil
}

func protocolV3Verify(pub Public, domain string, payload any, sig []byte) error {
	if err := pub.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if len(sig) != ed25519.SignatureSize {
		return ErrProtocolV3Signature
	}
	msg, err := protocolV3SignMessage(domain, payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub.Signing, msg, sig) {
		return ErrProtocolV3Signature
	}
	return nil
}

// SignGradedReview validates rev, binds ReviewerID to id, and signs it with
// Ed25519 under ProtocolV3ReviewSignDomain ("nexum/protocol-v3/review/v3\x00").
func SignGradedReview(id Identity, rev GradedReview) (GradedReview, error) {
	pub, err := id.Public()
	if err != nil {
		return GradedReview{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	out := rev
	out.Score = normalizeScore(out.Score)
	if out.ReviewerID == "" {
		out.ReviewerID = pub.ID()
	} else if out.ReviewerID != pub.ID() {
		return GradedReview{}, ErrProtocolV3Review
	}
	if err := validateGradedReviewShape(out); err != nil {
		return GradedReview{}, err
	}
	sig, err := protocolV3Sign(id, ProtocolV3ReviewSignDomain, gradedReviewSignPayload{
		ProtocolID:      out.ProtocolID,
		StageID:         out.StageID,
		TargetDigest:    out.TargetDigest,
		ReviewerID:      out.ReviewerID,
		ModelFamily:     out.ModelFamily,
		Severity:        out.Severity,
		Approve:         out.Approve,
		Score:           out.Score,
		Assessment:      out.Assessment,
		ChallengeDigest: out.ChallengeDigest,
	})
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
		return fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if rev.ReviewerID != pub.ID() {
		return ErrProtocolV3Review
	}
	if err := validateGradedReviewShape(rev); err != nil {
		return err
	}
	return protocolV3Verify(pub, ProtocolV3ReviewSignDomain, gradedReviewSignPayload{
		ProtocolID:      rev.ProtocolID,
		StageID:         rev.StageID,
		TargetDigest:    rev.TargetDigest,
		ReviewerID:      rev.ReviewerID,
		ModelFamily:     rev.ModelFamily,
		Severity:        rev.Severity,
		Approve:         rev.Approve,
		Score:           normalizeScore(rev.Score),
		Assessment:      rev.Assessment,
		ChallengeDigest: rev.ChallengeDigest,
	}, rev.Signature)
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
	if q.RequiredM < 1 || q.TotalN < 1 || q.RequiredM > q.TotalN {
		return ErrProtocolV3Quorum
	}
	if q.RequiredFamilies < 0 || q.RequiredFamilies > q.TotalN {
		return ErrProtocolV3Quorum
	}
	if q.RequiredFamilies > q.RequiredM {
		return ErrProtocolV3Quorum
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
		return QuorumEvaluation{}, ErrProtocolV3Quorum
	}

	effectiveFamilies := q.RequiredFamilies
	if q.RequireStrictCrossFamily {
		if q.RequiredM >= 2 && effectiveFamilies < 2 {
			effectiveFamilies = 2
		} else if q.RequiredM == 1 && effectiveFamilies < 1 {
			effectiveFamilies = 1
		}
	}

	seenReviewers := make(map[string]bool, len(reviews))
	approvingFamilies := make(map[string]bool)
	var (
		approvals      int
		blocking       int
		majors         int
		totalScore     float64
		approvingScore float64
	)

	for _, rev := range reviews {
		if !protocolHash(rev.ReviewerID) || seenReviewers[rev.ReviewerID] {
			return QuorumEvaluation{}, ErrProtocolV3Review
		}
		if !validUTF8NoControl(rev.ModelFamily) || len(rev.ModelFamily) > 128 {
			return QuorumEvaluation{}, ErrProtocolV3Review
		}
		if !rev.Severity.Valid() || (rev.Severity == SeverityBlocking && rev.Approve) {
			return QuorumEvaluation{}, ErrProtocolV3Review
		}
		if math.IsNaN(rev.Score) || math.IsInf(rev.Score, 0) || rev.Score < 0.0 || rev.Score > 1.0 {
			return QuorumEvaluation{}, ErrProtocolV3Review
		}
		seenReviewers[rev.ReviewerID] = true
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
			approvingFamilies[rev.ModelFamily] = true
		}
	}

	families := make([]string, 0, len(approvingFamilies))
	for fam := range approvingFamilies {
		families = append(families, fam)
	}
	slices.Sort(families)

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

// Validate verifies all structural, acyclicity (Kahn's algorithm), reachability
// from entry stage(s), quorum, policy, and Separation-of-Duties invariants.
func (s ProtocolSpecV3) Validate() error {
	if s.Version != 0 && s.Version != ProtocolVersionV3 {
		return ErrProtocolV3Spec
	}
	if !validAccordID(s.ProtocolID) {
		return ErrProtocolV3Spec
	}
	if s.Nonce != "" && !validAccordID(s.Nonce) {
		return ErrProtocolV3Spec
	}
	if s.Purpose != "" && !validAccordText(s.Purpose) {
		return ErrProtocolV3Spec
	}
	if err := s.ReviewPolicy.Validate(); err != nil {
		return err
	}
	if len(s.Stages) == 0 || len(s.Stages) > maxProtocolV3Stages || len(s.Transitions) > maxProtocolV3Transitions {
		return ErrProtocolV3Spec
	}

	participants := make(map[string]Public, len(s.Participants))
	signingKeys := make(map[string]bool, len(s.Participants))
	for _, p := range s.Participants {
		if err := p.Validate(); err != nil {
			return ErrProtocolV3Spec
		}
		pid := p.ID()
		if _, dup := participants[pid]; dup || signingKeys[string(p.Signing)] {
			return ErrProtocolV3Spec
		}
		participants[pid] = p
		signingKeys[string(p.Signing)] = true
	}

	stageByID := make(map[string]StageSpec, len(s.Stages))
	explicitEntries := make([]string, 0, len(s.Stages))
	for _, st := range s.Stages {
		if !validAccordID(st.ID) {
			return ErrProtocolV3Spec
		}
		if st.Name != "" && !validAccordText(st.Name) {
			return ErrProtocolV3Spec
		}
		if _, dup := stageByID[st.ID]; dup {
			return ErrProtocolV3Spec
		}
		if st.Kind != "" {
			switch st.Kind {
			case StageKindWork, StageKindReview, StageKindSpeculative, StageKindAccord, StageKindTerminal:
			default:
				return ErrProtocolV3Spec
			}
		}
		if st.Quorum != nil {
			if err := st.Quorum.Validate(); err != nil {
				return err
			}
		}
		if st.ReviewPolicy != nil {
			if err := st.ReviewPolicy.Validate(); err != nil {
				return err
			}
		}
		if st.MaxSpeculativeAttempts < 0 || st.MaxSpeculativeAttempts > maxProtocolV3Attempts {
			return ErrProtocolV3Spec
		}
		if !uniqueStrings(st.AllowedWorkers, 64, protocolHash) ||
			!uniqueStrings(st.AllowedWitnesses, 64, protocolHash) ||
			!uniqueStrings(st.AllowedDeciders, 64, protocolHash) {
			return ErrProtocolV3Spec
		}
		if len(participants) > 0 {
			for _, id := range st.AllowedWorkers {
				if _, ok := participants[id]; !ok {
					return ErrProtocolV3Spec
				}
			}
			for _, id := range st.AllowedWitnesses {
				if _, ok := participants[id]; !ok {
					return ErrProtocolV3Spec
				}
			}
			for _, id := range st.AllowedDeciders {
				if _, ok := participants[id]; !ok {
					return ErrProtocolV3Spec
				}
			}
		}
		if st.Quorum != nil && len(st.AllowedWitnesses) > 0 && len(st.AllowedWitnesses) < st.Quorum.TotalN {
			return ErrProtocolV3Quorum
		}
		// Built-in static SoD: no actor may be both allowed worker and allowed witness on the same stage.
		workerSet := make(map[string]bool, len(st.AllowedWorkers))
		for _, w := range st.AllowedWorkers {
			workerSet[w] = true
		}
		for _, wit := range st.AllowedWitnesses {
			if workerSet[wit] {
				return ErrProtocolV3SoD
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

	for _, tr := range s.Transitions {
		if !validAccordID(tr.From) || !validAccordID(tr.To) || !tr.Condition.valid() {
			return ErrProtocolV3Spec
		}
		if tr.Label != "" && !validUTF8NoControl(tr.Label) {
			return ErrProtocolV3Spec
		}
		fromStage, okFrom := stageByID[tr.From]
		if !okFrom {
			return ErrProtocolV3Spec
		}
		if _, okTo := stageByID[tr.To]; !okTo {
			return ErrProtocolV3Spec
		}
		if fromStage.Terminal {
			return ErrProtocolV3Spec
		}
		if tr.From == tr.To {
			return ErrProtocolV3Cycle
		}
		ek := edgeKey{from: tr.From, to: tr.To, cond: tr.Condition.normalized()}
		if seenEdges[ek] {
			return ErrProtocolV3Spec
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
		return ErrProtocolV3Cycle
	}

	// Determine entry stage(s) and check forward reachability of every stage.
	entries := s.entryStageIDs(explicitEntries)
	if len(entries) == 0 {
		return ErrProtocolV3Unreachable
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
		return ErrProtocolV3Unreachable
	}

	// External Layer-2 SoDValidator hook check over declared stage role assignments.
	if s.SoDValidator != nil {
		validator := s.SoDValidator
		if prep, ok := validator.(preparedSoDValidator); ok {
			validator = prep.PrepareSoD(s)
		}
		for _, st := range s.Stages {
			for _, w := range st.AllowedWorkers {
				if err := validator.ValidateSoD(s, SoDAction{
					ProtocolID: s.ProtocolID, StageID: st.ID, ActorID: w, Role: "worker",
				}); err != nil {
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
			for _, wit := range st.AllowedWitnesses {
				if err := validator.ValidateSoD(s, SoDAction{
					ProtocolID: s.ProtocolID, StageID: st.ID, ActorID: wit, Role: "witness",
				}); err != nil {
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
			for _, dec := range st.AllowedDeciders {
				if err := validator.ValidateSoD(s, SoDAction{
					ProtocolID: s.ProtocolID, StageID: st.ID, ActorID: dec, Role: "decider",
				}); err != nil {
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
		}
	}

	return nil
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
	if !validAccordID(protocolID) || !validAccordID(stageID) ||
		maxAttempts < 1 || maxAttempts > maxProtocolV3Attempts {
		return nil, ErrSpeculativeAttempt
	}
	pubs := make(map[string]Public, len(participants))
	for _, p := range participants {
		if err := p.Validate(); err != nil {
			return nil, ErrSpeculativeAttempt
		}
		if _, dup := pubs[p.ID()]; dup {
			return nil, ErrSpeculativeAttempt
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
		return nil, ErrProtocolV3Stage
	}
	maxAttempts := stSpec.MaxSpeculativeAttempts
	if maxAttempts < 1 || maxAttempts > maxProtocolV3Attempts {
		return nil, ErrSpeculativeAttempt
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return nil, ErrProtocolV3Spec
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
		return ErrProtocolV3Signature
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
		return SpeculativeAttempt{}, ErrWinnerAlreadyCommitted
	}
	if !validAccordID(attemptID) || !validUTF8NoControl(modelFamily) || len(modelFamily) > 128 {
		return SpeculativeAttempt{}, ErrSpeculativeAttempt
	}
	if len(s.attempts) >= s.maxAttempts {
		return SpeculativeAttempt{}, ErrSpeculativeAttempt
	}
	if _, dup := s.attempts[attemptID]; dup {
		return SpeculativeAttempt{}, ErrSpeculativeAttempt
	}
	pub, err := worker.Public()
	if err != nil {
		return SpeculativeAttempt{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if err := s.checkParticipant(pub); err != nil {
		return SpeculativeAttempt{}, err
	}
	if len(s.allowedWorkers) > 0 && !s.allowedWorkers[pub.ID()] {
		return SpeculativeAttempt{}, ErrSpeculativeAttempt
	}
	if s.deciders[pub.ID()] {
		return SpeculativeAttempt{}, ErrProtocolV3SoD
	}
	if s.spec != nil && s.spec.SoDValidator != nil {
		if err := s.spec.SoDValidator.ValidateSoD(*s.spec, SoDAction{
			ProtocolID:  s.protocolID,
			StageID:     s.stageID,
			ActorID:     pub.ID(),
			Role:        "worker",
			ModelFamily: modelFamily,
		}); err != nil {
			return SpeculativeAttempt{}, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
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
		return SpeculativeAttempt{}, ErrSpeculativeAttempt
	}
	switch att.Status {
	case AttemptPruned:
		return SpeculativeAttempt{}, ErrAttemptAlreadyPruned
	case AttemptCommitted:
		return SpeculativeAttempt{}, ErrWinnerAlreadyCommitted
	case AttemptReported:
		return SpeculativeAttempt{}, ErrSpeculativeAttempt
	}
	if !protocolHash(reportDigest) || !validUTF8NoNUL(summary) || len(summary) > maxProtocolV3TextBytes {
		return SpeculativeAttempt{}, ErrSpeculativeAttempt
	}
	pub, err := worker.Public()
	if err != nil {
		return SpeculativeAttempt{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if err := s.checkParticipant(pub); err != nil {
		return SpeculativeAttempt{}, err
	}
	if pub.ID() != att.WorkerID {
		return SpeculativeAttempt{}, ErrProtocolV3Signature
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
		return SpeculativeWinnerCommitment{}, ErrWinnerAlreadyCommitted
	}
	att, ok := s.attempts[attemptID]
	if !ok {
		return SpeculativeWinnerCommitment{}, ErrSpeculativeAttempt
	}
	if att.Status == AttemptPruned {
		return SpeculativeWinnerCommitment{}, fmt.Errorf("%w: %w", ErrWinnerAlreadyCommitted, ErrAttemptAlreadyPruned)
	}
	if att.Status != AttemptReported || !protocolHash(att.ReportDigest) {
		return SpeculativeWinnerCommitment{}, ErrSpeculativeAttempt
	}
	if committedAt <= 0 || !validUTF8NoNUL(reason) || len(reason) > maxProtocolV3TextBytes {
		return SpeculativeWinnerCommitment{}, ErrSpeculativeAttempt
	}
	pub, err := decider.Public()
	if err != nil {
		return SpeculativeWinnerCommitment{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if err := s.checkParticipant(pub); err != nil {
		return SpeculativeWinnerCommitment{}, err
	}
	if len(s.allowedDeciders) > 0 && !s.allowedDeciders[pub.ID()] {
		return SpeculativeWinnerCommitment{}, ErrSpeculativeAttempt
	}
	if pub.ID() == att.WorkerID || s.workers[pub.ID()] || (len(s.allowedWorkers) > 0 && s.allowedWorkers[pub.ID()]) {
		return SpeculativeWinnerCommitment{}, ErrProtocolV3SoD
	}
	if s.spec != nil && s.spec.SoDValidator != nil {
		if err := s.spec.SoDValidator.ValidateSoD(*s.spec, SoDAction{
			ProtocolID: s.protocolID,
			StageID:    s.stageID,
			ActorID:    pub.ID(),
			Role:       "decider",
		}); err != nil {
			return SpeculativeWinnerCommitment{}, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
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
		return SpeculativePruneReceipt{}, ErrSpeculativeAttempt
	}
	if att.Status == AttemptCommitted {
		return SpeculativePruneReceipt{}, ErrWinnerAlreadyCommitted
	}
	if att.Status == AttemptPruned {
		return SpeculativePruneReceipt{}, ErrAttemptAlreadyPruned
	}
	if prunedAt <= 0 || len(reason) == 0 || !validUTF8NoNUL(reason) || len(reason) > maxProtocolV3TextBytes {
		return SpeculativePruneReceipt{}, ErrSpeculativeAttempt
	}
	pub, err := decider.Public()
	if err != nil {
		return SpeculativePruneReceipt{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if err := s.checkParticipant(pub); err != nil {
		return SpeculativePruneReceipt{}, err
	}
	if len(s.allowedDeciders) > 0 && !s.allowedDeciders[pub.ID()] {
		return SpeculativePruneReceipt{}, ErrSpeculativeAttempt
	}
	if pub.ID() == att.WorkerID || s.workers[pub.ID()] || (len(s.allowedWorkers) > 0 && s.allowedWorkers[pub.ID()]) {
		return SpeculativePruneReceipt{}, ErrProtocolV3SoD
	}
	if s.spec != nil && s.spec.SoDValidator != nil {
		if err := s.spec.SoDValidator.ValidateSoD(*s.spec, SoDAction{
			ProtocolID: s.protocolID,
			StageID:    s.stageID,
			ActorID:    pub.ID(),
			Role:       "decider",
		}); err != nil {
			return SpeculativePruneReceipt{}, fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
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
	if !validAccordID(snap.ProtocolID) || !validAccordID(snap.StageID) ||
		(snap.SpecDigest != "" && !protocolHash(snap.SpecDigest)) ||
		snap.MaxAttempts < 1 || snap.MaxAttempts > maxProtocolV3Attempts ||
		len(snap.Attempts) > snap.MaxAttempts {
		return ErrSpeculativeAttempt
	}

	attemptByID := make(map[string]SpeculativeAttempt, len(snap.Attempts))
	stageWorkers := make(map[string]bool, len(snap.Attempts))
	committedCount := 0
	var committedID string
	for _, att := range snap.Attempts {
		if att.ProtocolID != snap.ProtocolID || att.SpecDigest != snap.SpecDigest || att.StageID != snap.StageID ||
			!validAccordID(att.AttemptID) || !protocolHash(att.WorkerID) ||
			!validUTF8NoControl(att.ModelFamily) || len(att.ModelFamily) > 128 {
			return ErrSpeculativeAttempt
		}
		if _, dup := attemptByID[att.AttemptID]; dup {
			return ErrSpeculativeAttempt
		}
		workerPub, ok := participants[att.WorkerID]
		if !ok {
			return ErrProtocolV3Signature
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
				return ErrSpeculativeAttempt
			}
		case AttemptReported, AttemptCommitted:
			if !protocolHash(att.ReportDigest) || !validUTF8NoNUL(att.ReportSummary) || len(att.ReportSummary) > maxProtocolV3TextBytes {
				return ErrSpeculativeAttempt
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
				if !protocolHash(att.ReportDigest) || !validUTF8NoNUL(att.ReportSummary) || len(att.ReportSummary) > maxProtocolV3TextBytes {
					return ErrSpeculativeAttempt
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
				return ErrSpeculativeAttempt
			}
		default:
			return ErrSpeculativeAttempt
		}
		attemptByID[att.AttemptID] = att
		stageWorkers[att.WorkerID] = true
	}

	if committedCount > 1 {
		return ErrWinnerAlreadyCommitted
	}

	prunedIDs := make(map[string]bool, len(snap.Pruned))
	for _, r := range snap.Pruned {
		if r.ProtocolID != snap.ProtocolID || r.SpecDigest != snap.SpecDigest || r.StageID != snap.StageID ||
			!validAccordID(r.AttemptID) || !protocolHash(r.DeciderID) ||
			r.PrunedAt <= 0 || len(r.Reason) == 0 || !validUTF8NoNUL(r.Reason) || len(r.Reason) > maxProtocolV3TextBytes {
			return ErrSpeculativeAttempt
		}
		if prunedIDs[r.AttemptID] {
			return ErrAttemptAlreadyPruned
		}
		if stageWorkers[r.DeciderID] {
			return ErrProtocolV3SoD
		}
		att, ok := attemptByID[r.AttemptID]
		if !ok || att.Status != AttemptPruned {
			return ErrSpeculativeAttempt
		}
		if r.WinningAttempt != "" && (snap.Winner == nil || r.WinningAttempt != snap.Winner.AttemptID) {
			return ErrSpeculativeAttempt
		}
		deciderPub, ok := participants[r.DeciderID]
		if !ok {
			return ErrProtocolV3Signature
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
	for _, att := range snap.Attempts {
		if att.Status == AttemptPruned && !prunedIDs[att.AttemptID] {
			return ErrSpeculativeAttempt
		}
	}

	if snap.Winner != nil {
		w := *snap.Winner
		if committedCount != 1 || committedID != w.AttemptID {
			return ErrWinnerAlreadyCommitted
		}
		if prunedIDs[w.AttemptID] {
			return fmt.Errorf("%w: %w", ErrWinnerAlreadyCommitted, ErrAttemptAlreadyPruned)
		}
		if stageWorkers[w.DeciderID] {
			return ErrProtocolV3SoD
		}
		att := attemptByID[w.AttemptID]
		if w.ProtocolID != snap.ProtocolID || w.SpecDigest != snap.SpecDigest || w.StageID != snap.StageID ||
			w.WorkerID != att.WorkerID || w.ReportDigest != att.ReportDigest ||
			w.DeciderID == w.WorkerID || w.CommittedAt <= 0 ||
			!validUTF8NoNUL(w.Reason) || len(w.Reason) > maxProtocolV3TextBytes {
			return ErrSpeculativeAttempt
		}
		deciderPub, ok := participants[w.DeciderID]
		if !ok {
			return ErrProtocolV3Signature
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
		return ErrWinnerAlreadyCommitted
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
	SubmittedAt int64  `json:"submitted_at"`
	Signature   []byte `json:"signature"`
}

type stageReportSignPayload struct {
	ProtocolID  string `json:"protocol_id"`
	SpecDigest  string `json:"spec_digest,omitempty"`
	StageID     string `json:"stage_id"`
	WorkerID    string `json:"worker_id"`
	ModelFamily string `json:"model_family,omitempty"`
	Digest      string `json:"digest"`
	Summary     string `json:"summary,omitempty"`
	SubmittedAt int64  `json:"submitted_at"`
}

// SignStageReport binds WorkerID to worker and signs report under ProtocolV3StageReportSignDomain.
func SignStageReport(worker Identity, report StageReport) (StageReport, error) {
	pub, err := worker.Public()
	if err != nil {
		return StageReport{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	out := report
	if out.WorkerID == "" {
		out.WorkerID = pub.ID()
	} else if out.WorkerID != pub.ID() {
		return StageReport{}, ErrProtocolV3Signature
	}
	if !validAccordID(out.ProtocolID) || !validAccordID(out.StageID) || !protocolHash(out.Digest) ||
		(out.SpecDigest != "" && !protocolHash(out.SpecDigest)) ||
		!validUTF8NoControl(out.ModelFamily) || len(out.ModelFamily) > 128 ||
		!validUTF8NoNUL(out.Summary) || len(out.Summary) > maxProtocolV3TextBytes || out.SubmittedAt <= 0 {
		return StageReport{}, ErrProtocolV3Transcript
	}
	sig, err := protocolV3Sign(worker, ProtocolV3StageReportSignDomain, stageReportSignPayload{
		ProtocolID:  out.ProtocolID,
		SpecDigest:  out.SpecDigest,
		StageID:     out.StageID,
		WorkerID:    out.WorkerID,
		ModelFamily: out.ModelFamily,
		Digest:      out.Digest,
		Summary:     out.Summary,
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
		return fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	if report.WorkerID != pub.ID() || !validAccordID(report.ProtocolID) || !validAccordID(report.StageID) ||
		!protocolHash(report.Digest) || (report.SpecDigest != "" && !protocolHash(report.SpecDigest)) ||
		!validUTF8NoControl(report.ModelFamily) || len(report.ModelFamily) > 128 ||
		!validUTF8NoNUL(report.Summary) || len(report.Summary) > maxProtocolV3TextBytes || report.SubmittedAt <= 0 {
		return ErrProtocolV3Transcript
	}
	return protocolV3Verify(pub, ProtocolV3StageReportSignDomain, stageReportSignPayload{
		ProtocolID:  report.ProtocolID,
		SpecDigest:  report.SpecDigest,
		StageID:     report.StageID,
		WorkerID:    report.WorkerID,
		ModelFamily: report.ModelFamily,
		Digest:      report.Digest,
		Summary:     report.Summary,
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

// SignStageTransition signs tr under ProtocolV3TransitionSignDomain.
func SignStageTransition(decider Identity, tr StageTransitionRecord) (StageTransitionRecord, error) {
	pub, err := decider.Public()
	if err != nil {
		return StageTransitionRecord{}, fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	out := tr
	out.Condition = out.Condition.normalized()
	if out.DeciderID == "" {
		out.DeciderID = pub.ID()
	} else if out.DeciderID != pub.ID() {
		return StageTransitionRecord{}, ErrProtocolV3Signature
	}
	if !validAccordID(out.ProtocolID) || !validAccordID(out.FromStage) || !validAccordID(out.ToStage) ||
		(out.SpecDigest != "" && !protocolHash(out.SpecDigest)) ||
		!out.Condition.valid() || out.Timestamp <= 0 {
		return StageTransitionRecord{}, ErrProtocolV3Transition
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
		return fmt.Errorf("%w: %v", ErrProtocolV3Signature, err)
	}
	cond := tr.Condition.normalized()
	if tr.DeciderID != pub.ID() || !validAccordID(tr.ProtocolID) || !validAccordID(tr.FromStage) ||
		!validAccordID(tr.ToStage) || (tr.SpecDigest != "" && !protocolHash(tr.SpecDigest)) ||
		!cond.valid() || tr.Timestamp <= 0 {
		return ErrProtocolV3Transition
	}
	return protocolV3Verify(pub, ProtocolV3TransitionSignDomain, stageTransitionSignPayload{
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
	if err := spec.Validate(); err != nil {
		return err
	}
	if exec.ProtocolID != spec.ProtocolID {
		return ErrProtocolV3Transcript
	}
	if len(spec.Participants) == 0 {
		return ErrProtocolV3Spec
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return ErrProtocolV3Spec
	}
	pubByID := make(map[string]Public, len(spec.Participants))
	for _, p := range spec.Participants {
		pubByID[p.ID()] = p
	}
	stageSpecByID := make(map[string]StageSpec, len(spec.Stages))
	explicitEntries := make([]string, 0, len(spec.Stages))
	for _, st := range spec.Stages {
		stageSpecByID[st.ID] = st
		if st.Entry {
			explicitEntries = append(explicitEntries, st.ID)
		}
	}

	type verifiedStageState struct {
		hasReport    bool
		hasWinner    bool
		quorumStatus QuorumStatus
		workerID     string
		workerFamily string
		targetDigest string
	}
	verifiedStages := make(map[string]verifiedStageState, len(exec.Stages))

	for _, se := range exec.Stages {
		stSpec, ok := stageSpecByID[se.StageID]
		if !ok {
			return ErrProtocolV3Stage
		}
		if _, dup := verifiedStages[se.StageID]; dup {
			return ErrProtocolV3Transcript
		}

		var st verifiedStageState
		stageWorkers := make(map[string]bool)

		if se.Report != nil {
			rep := *se.Report
			if rep.ProtocolID != spec.ProtocolID || rep.StageID != se.StageID {
				return ErrProtocolV3Transcript
			}
			if rep.SpecDigest != specDigest {
				return ErrProtocolV3Transcript
			}
			wPub, ok := pubByID[rep.WorkerID]
			if !ok {
				return ErrProtocolV3Signature
			}
			if len(stSpec.AllowedWorkers) > 0 && !slices.Contains(stSpec.AllowedWorkers, rep.WorkerID) {
				return ErrProtocolV3Transcript
			}
			if err := VerifyStageReport(wPub, rep); err != nil {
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
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
				}
			}
			st.hasReport = true
			st.workerID = rep.WorkerID
			st.workerFamily = rep.ModelFamily
			st.targetDigest = rep.Digest
			stageWorkers[rep.WorkerID] = true
		}

		if se.Speculative != nil {
			snap := *se.Speculative
			if snap.ProtocolID != spec.ProtocolID || snap.StageID != se.StageID || snap.SpecDigest != specDigest {
				return ErrSpeculativeAttempt
			}
			if stSpec.MaxSpeculativeAttempts > 0 && snap.MaxAttempts > stSpec.MaxSpeculativeAttempts {
				return ErrSpeculativeAttempt
			}
			if err := VerifySpeculativeAttemptSnapshot(snap, pubByID); err != nil {
				return err
			}
			for _, att := range snap.Attempts {
				if len(stSpec.AllowedWorkers) > 0 && !slices.Contains(stSpec.AllowedWorkers, att.WorkerID) {
					return ErrSpeculativeAttempt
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
						return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
					}
				}
			}
			for _, r := range snap.Pruned {
				if stageWorkers[r.DeciderID] {
					return ErrProtocolV3SoD
				}
				if len(stSpec.AllowedDeciders) > 0 && !slices.Contains(stSpec.AllowedDeciders, r.DeciderID) {
					return ErrSpeculativeAttempt
				}
				if spec.SoDValidator != nil {
					if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
						ProtocolID: spec.ProtocolID,
						StageID:    se.StageID,
						ActorID:    r.DeciderID,
						Role:       "decider",
					}); err != nil {
						return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
					}
				}
			}
			if snap.Winner != nil {
				if stageWorkers[snap.Winner.DeciderID] {
					return ErrProtocolV3SoD
				}
				if len(stSpec.AllowedDeciders) > 0 && !slices.Contains(stSpec.AllowedDeciders, snap.Winner.DeciderID) {
					return ErrSpeculativeAttempt
				}
				if spec.SoDValidator != nil {
					if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
						ProtocolID: spec.ProtocolID,
						StageID:    se.StageID,
						ActorID:    snap.Winner.DeciderID,
						Role:       "decider",
					}); err != nil {
						return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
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
					return ErrProtocolV3Transcript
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
			return ErrProtocolV3Review
		}
		reviewTarget := st.targetDigest
		seenReviewers := make(map[string]bool, len(se.Reviews))
		for _, rev := range se.Reviews {
			if rev.ProtocolID != spec.ProtocolID || rev.StageID != se.StageID {
				return ErrProtocolV3Review
			}
			if seenReviewers[rev.ReviewerID] {
				return ErrProtocolV3Review
			}
			seenReviewers[rev.ReviewerID] = true
			if !protocolHash(rev.TargetDigest) {
				return ErrProtocolV3Review
			}
			if reviewTarget == "" {
				reviewTarget = rev.TargetDigest
			} else if rev.TargetDigest != reviewTarget {
				return ErrProtocolV3Review
			}
			expectedChallenge, err := ComputeReviewChallengeDigest(spec, se.StageID, rev.TargetDigest)
			if err != nil || rev.ChallengeDigest != expectedChallenge {
				return ErrProtocolV3Review
			}
			if stageWorkers[rev.ReviewerID] {
				return ErrProtocolV3SoD
			}
			if len(stSpec.AllowedWitnesses) > 0 && !slices.Contains(stSpec.AllowedWitnesses, rev.ReviewerID) {
				return ErrProtocolV3Review
			}
			rPub, ok := pubByID[rev.ReviewerID]
			if !ok {
				return ErrProtocolV3Signature
			}
			if err := VerifyGradedReview(rPub, rev); err != nil {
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
					return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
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
				return ErrProtocolV3Transcript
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
				return ErrProtocolV3Transcript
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
	for _, tr := range exec.Transitions {
		if tr.ProtocolID != spec.ProtocolID || tr.SpecDigest != specDigest {
			return ErrProtocolV3Transition
		}
		cond := tr.Condition.normalized()
		rk := ruleKey{from: tr.FromStage, to: tr.ToStage, cond: cond}
		if !declaredRules[rk] || seenTransitions[rk] {
			return ErrProtocolV3Transition
		}
		if !reached[tr.FromStage] {
			return ErrProtocolV3Transition
		}
		fromSpec := stageSpecByID[tr.FromStage]
		if len(fromSpec.AllowedDeciders) > 0 && !slices.Contains(fromSpec.AllowedDeciders, tr.DeciderID) {
			return ErrProtocolV3Transition
		}
		dPub, ok := pubByID[tr.DeciderID]
		if !ok {
			return ErrProtocolV3Signature
		}
		if err := VerifyStageTransition(dPub, tr); err != nil {
			return err
		}
		if spec.SoDValidator != nil {
			if err := spec.SoDValidator.ValidateSoD(spec, SoDAction{
				ProtocolID: spec.ProtocolID,
				StageID:    tr.FromStage,
				ActorID:    tr.DeciderID,
				Role:       "decider",
			}); err != nil {
				return fmt.Errorf("%w: %w", ErrProtocolV3SoD, err)
			}
		}

		fromState, executed := verifiedStages[tr.FromStage]
		switch cond {
		case TransitionAlways:
			// Allowed once FromStage is reached.
		case TransitionOnAccepted:
			if !executed {
				return ErrProtocolV3Transition
			}
			if fromSpec.Quorum != nil {
				if fromState.quorumStatus != QuorumAccepted {
					return ErrProtocolV3Transition
				}
			} else if !fromState.hasReport && !fromState.hasWinner {
				return ErrProtocolV3Transition
			}
		case TransitionOnRejected:
			if !executed || fromState.quorumStatus != QuorumRejected {
				return ErrProtocolV3Transition
			}
		case TransitionOnWinnerCommit:
			if !executed || !fromState.hasWinner {
				return ErrProtocolV3Transition
			}
		default:
			return ErrProtocolV3Transition
		}

		seenTransitions[rk] = true
		reached[tr.ToStage] = true
	}

	// Ensure no executed non-entry stage was entered without a verified transition.
	for stageID := range verifiedStages {
		if !reached[stageID] {
			return ErrProtocolV3Transition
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
