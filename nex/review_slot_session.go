package nex

import (
	"bytes"
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/nexum/v3/nex/internal/reviewcore"
)

// --- Stateful ReviewSlotSession ---

type recordedSlotVerdict struct {
	verdict  ReviewSlotVerdict
	rawBytes []byte
	receipt  ReviewSlotVerdictReceipt
}

type lateSlotEpochKey struct {
	slotID string
	epoch  uint64
}

// ReviewSlotSession tracks the ordered assignment transition history, current
// slot assignments, counted verdicts, and late audit verdicts for one immutable
// ReviewSubject in a concurrency-safe, race-free manner.
type ReviewSlotSession struct {
	mu                     sync.Mutex
	authorityPub           Public
	subject                ReviewSubject
	subjectDigest          string
	eligibleByID           map[string]ReviewEligiblePrincipal
	slotSpecs              map[string]ReviewSlotSpec
	transitions            []AssignmentTransition
	slotHistory            map[string][]AssignmentTransition
	slotCurrent            map[string]AssignmentTransition
	slotCurrentDigest      map[string]string
	verdictsBySlot         map[string]recordedSlotVerdict
	verdictSlotByPrincipal map[string]string
	disqualified           map[string]bool
	lateAudit              map[lateSlotEpochKey]recordedSlotVerdict
	hasLateBlockingConcern bool
}

// NewReviewSlotSession initializes a ReviewSlotSession pinned to authorityPub
// and an immutable verified ReviewSubject.
func NewReviewSlotSession(authorityPub Public, subject ReviewSubject) (*ReviewSlotSession, error) {
	if err := VerifyReviewSubject(authorityPub, subject); err != nil {
		return nil, err
	}
	subjectDigest, err := subject.Digest()
	if err != nil {
		return nil, err
	}
	eligByID := make(map[string]ReviewEligiblePrincipal, len(subject.EligiblePrincipals))
	for _, ep := range subject.EligiblePrincipals {
		eligByID[ep.Principal.ID()] = ReviewEligiblePrincipal{
			Principal:   clonePublic(ep.Principal),
			ModelFamily: ep.ModelFamily,
		}
	}
	slotSpecs := make(map[string]ReviewSlotSpec, len(subject.Slots))
	for _, sl := range subject.Slots {
		slotSpecs[sl.SlotID] = sl
	}
	return &ReviewSlotSession{
		authorityPub:           clonePublic(authorityPub),
		subject:                cloneReviewSubject(subject),
		subjectDigest:          subjectDigest,
		eligibleByID:           eligByID,
		slotSpecs:              slotSpecs,
		slotHistory:            make(map[string][]AssignmentTransition, len(subject.Slots)),
		slotCurrent:            make(map[string]AssignmentTransition, len(subject.Slots)),
		slotCurrentDigest:      make(map[string]string, len(subject.Slots)),
		verdictsBySlot:         make(map[string]recordedSlotVerdict, len(subject.Slots)),
		verdictSlotByPrincipal: make(map[string]string, len(subject.Slots)),
		disqualified:           make(map[string]bool),
		lateAudit:              make(map[lateSlotEpochKey]recordedSlotVerdict),
	}, nil
}

// SubjectDigest returns the immutable SHA-256 digest of the session's ReviewSubject.
func (s *ReviewSlotSession) SubjectDigest() string {
	return s.subjectDigest
}

// ApplyTransition validates and commits an AssignmentTransition (initial or
// replacement) into the session's ordered history. Exact idempotent retries
// of the latest transition on that slot are no-ops. Transitions after a
// counted verdict, forks, skipped epochs, stale epochs, duplicate active
// principals, or unauthorized eligibility expansions all fail closed.
func (s *ReviewSlotSession) ApplyTransition(tr AssignmentTransition) error {
	rawTr, err := EncodeAssignmentTransitionCanonical(tr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := verifyAssignmentTransitionWithSubjectDigest(s.authorityPub, s.subject, s.subjectDigest, tr); err != nil {
		return err
	}
	_, voted := s.verdictsBySlot[tr.SlotID]
	existing, hasCur := s.slotCurrent[tr.SlotID]
	curRawEqual := false
	if hasCur && tr.NextEpoch == existing.NextEpoch {
		if existingRaw, rerr := EncodeAssignmentTransitionCanonical(existing); rerr == nil && bytes.Equal(existingRaw, rawTr) {
			curRawEqual = true
		}
	}
	otherSlot, votedOther := s.verdictSlotByPrincipal[tr.PrincipalID]
	activeOther := false
	for os, cur := range s.slotCurrent {
		if os != tr.SlotID && cur.PrincipalID == tr.PrincipalID {
			activeOther = true
			break
		}
	}
	res, ferr := reviewcore.TrySessionCheckApplyTransition(reviewcore.SessionApplyTransitionInput{
		SlotVoted: voted, HasCur: hasCur, CurNextEpoch: existing.NextEpoch, CurRawEqual: curRawEqual,
		CurDigest: s.slotCurrentDigest[tr.SlotID], CurPrincipalId: existing.PrincipalID,
		TrNextEpoch: tr.NextEpoch, TrPriorEpoch: tr.PriorEpoch, TrPriorDigest: tr.PriorAssignmentDigest,
		TrPriorPrincipalId: tr.PriorPrincipalID, TrPrincipalId: tr.PrincipalID, TrReasonCode: string(tr.ReasonCode),
		PrincipalDisqualified:   s.disqualified[tr.PrincipalID],
		PrincipalVotedOtherSlot: votedOther && otherSlot != tr.SlotID, PrincipalActiveOtherSlot: activeOther,
	})
	if ferr != nil {
		return ErrReviewSlotTransition
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotTransition)
	}
	if res.Val.Idempotent {
		return nil
	}
	nextDigest, err := tr.Digest()
	if err != nil {
		return err
	}
	cloned := cloneAssignmentTransition(tr)
	if res.Val.DisqualifyPrior {
		s.disqualified[existing.PrincipalID] = true
	}
	s.transitions = append(s.transitions, cloned)
	s.slotHistory[tr.SlotID] = append(s.slotHistory[tr.SlotID], cloned)
	s.slotCurrent[tr.SlotID] = cloned
	s.slotCurrentDigest[tr.SlotID] = nextDigest
	return nil
}

func (s *ReviewSlotSession) ValidateReplacementAvailable(slotID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, voted := s.verdictsBySlot[slotID]
	cur, hasCur := s.slotCurrent[slotID]
	disq := make([]string, 0, len(s.disqualified))
	for pid := range s.disqualified {
		disq = append(disq, pid)
	}
	otherActive := make([]string, 0, len(s.slotCurrent))
	for os, c := range s.slotCurrent {
		if os != slotID {
			otherActive = append(otherActive, c.PrincipalID)
		}
	}
	otherVoted := make([]string, 0, len(s.verdictSlotByPrincipal))
	for pid, os := range s.verdictSlotByPrincipal {
		if os != slotID {
			otherVoted = append(otherVoted, pid)
		}
	}
	res, ferr := reviewcore.TrySessionCheckReplacementAvailable(
		slotID, toReviewSubjectMeta(s.subject, s.subjectDigest),
		voted, hasCur, cur.NextEpoch, cur.PrincipalID, disq, otherActive, otherVoted,
	)
	if ferr != nil {
		return ErrReviewSlotTransition
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotTransition)
	}
	return nil
}

func (s *ReviewSlotSession) SubmitVerdict(verdict ReviewSlotVerdict) (ReviewSlotVerdictReceipt, error) {
	rawV, err := EncodeReviewSlotVerdictCanonical(verdict)
	if err != nil {
		return ReviewSlotVerdictReceipt{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, slotDecl := s.slotSpecs[verdict.SlotID]
	cur, hasCur := s.slotCurrent[verdict.SlotID]
	existing, hasVerdict := s.verdictsBySlot[verdict.SlotID]
	ep, eligOK := s.eligibleByID[verdict.ReviewerID]
	otherSlot, votedOther := s.verdictSlotByPrincipal[verdict.ReviewerID]
	res, ferr := reviewcore.TrySessionCheckSubmitVerdict(
		verdict.SubjectDigest == s.subjectDigest, slotDecl, hasCur,
		hasVerdict, hasVerdict && bytes.Equal(existing.rawBytes, rawV), existing.verdict.AssignmentEpoch, verdict.AssignmentEpoch,
		eligOK, votedOther && otherSlot != verdict.SlotID,
	)
	if ferr != nil {
		return ReviewSlotVerdictReceipt{}, ErrReviewSlotVerdict
	}
	if !res.Ok {
		return ReviewSlotVerdictReceipt{}, mapReviewErr(res.Err, ErrReviewSlotVerdict)
	}
	if res.Val {
		return existing.receipt, nil
	}
	if err := verifyReviewSlotVerdictPrecomputed(ep.Principal, s.subject, s.subjectDigest, cur, s.slotCurrentDigest[verdict.SlotID], verdict); err != nil {
		return ReviewSlotVerdictReceipt{}, err
	}
	receipt := computeReviewSlotVerdictReceipt(s.subjectDigest, verdict, rawV, true)
	s.verdictsBySlot[verdict.SlotID] = recordedSlotVerdict{verdict: cloneReviewSlotVerdict(verdict), rawBytes: rawV, receipt: receipt}
	s.verdictSlotByPrincipal[verdict.ReviewerID] = verdict.SlotID
	return receipt, nil
}

func (s *ReviewSlotSession) RecordLateAuditVerdict(verdict ReviewSlotVerdict) error {
	rawV, err := EncodeReviewSlotVerdictCanonical(verdict)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, hasCur := s.slotCurrent[verdict.SlotID]
	key := lateSlotEpochKey{slotID: verdict.SlotID, epoch: verdict.AssignmentEpoch}
	existing, exists := s.lateAudit[key]
	hist := s.slotHistory[verdict.SlotID]
	idx := slices.IndexFunc(hist, func(t AssignmentTransition) bool { return t.NextEpoch == verdict.AssignmentEpoch })
	ep, eligOK := s.eligibleByID[verdict.ReviewerID]
	res, ferr := reviewcore.TrySessionCheckLateAuditVerdict(
		verdict.SubjectDigest == s.subjectDigest, hasCur, cur.NextEpoch, verdict.AssignmentEpoch,
		exists, exists && bytes.Equal(existing.rawBytes, rawV), idx >= 0, eligOK,
		verdict.Approve, string(verdict.Severity), s.subject.ReviewPolicy.BlockOnCritical,
	)
	if ferr != nil {
		return ErrReviewSlotVerdict
	}
	if !res.Ok {
		return mapReviewErr(res.Err, ErrReviewSlotVerdict)
	}
	if res.Val.Idempotent {
		return nil
	}
	histTr := hist[idx]
	histDigest, err := histTr.Digest()
	if err != nil {
		return err
	}
	if err := verifyReviewSlotVerdictPrecomputed(ep.Principal, s.subject, s.subjectDigest, histTr, histDigest, verdict); err != nil {
		return err
	}
	s.lateAudit[key] = recordedSlotVerdict{
		verdict:  cloneReviewSlotVerdict(verdict),
		rawBytes: rawV,
		receipt:  computeReviewSlotVerdictReceipt(s.subjectDigest, verdict, rawV, false),
	}
	if res.Val.BlockingConcern {
		s.hasLateBlockingConcern = true
	}
	return nil
}

// VerdictBytes returns a copy of the exact canonical JSON bytes recorded for slotID.
func (s *ReviewSlotSession) VerdictBytes(slotID string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.verdictsBySlot[slotID]
	if !ok {
		return nil, false
	}
	return slices.Clone(rec.rawBytes), true
}

// Verdict returns a copy of the counted verdict recorded for slotID.
func (s *ReviewSlotSession) Verdict(slotID string) (ReviewSlotVerdict, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.verdictsBySlot[slotID]
	if !ok {
		return ReviewSlotVerdict{}, false
	}
	return cloneReviewSlotVerdict(rec.verdict), true
}

// CurrentAssignment returns a copy of the latest AssignmentTransition for slotID.
func (s *ReviewSlotSession) CurrentAssignment(slotID string) (AssignmentTransition, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.slotCurrent[slotID]
	if !ok {
		return AssignmentTransition{}, false
	}
	return cloneAssignmentTransition(cur), true
}

// Transitions returns a copy of the ordered assignment transition history.
func (s *ReviewSlotSession) Transitions() []AssignmentTransition {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.transitionsLocked()
}

func (s *ReviewSlotSession) transitionsLocked() []AssignmentTransition {
	out := make([]AssignmentTransition, len(s.transitions))
	for i, tr := range s.transitions {
		out[i] = cloneAssignmentTransition(tr)
	}
	return out
}

// SelectedAssignments returns the canonically sorted latest assignments per slot.
func (s *ReviewSlotSession) SelectedAssignments() []AssignmentTransition {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.selectedAssignmentsLocked()
}

func (s *ReviewSlotSession) selectedAssignmentsLocked() []AssignmentTransition {
	out := make([]AssignmentTransition, 0, len(s.slotCurrent))
	for _, sl := range s.subject.Slots {
		if cur, ok := s.slotCurrent[sl.SlotID]; ok {
			out = append(out, cloneAssignmentTransition(cur))
		}
	}
	return out
}

// Verdicts returns the canonically sorted counted slot verdicts.
func (s *ReviewSlotSession) Verdicts() []ReviewSlotVerdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verdictsLocked()
}

func (s *ReviewSlotSession) verdictsLocked() []ReviewSlotVerdict {
	out := make([]ReviewSlotVerdict, 0, len(s.verdictsBySlot))
	for _, sl := range s.subject.Slots {
		if rec, ok := s.verdictsBySlot[sl.SlotID]; ok {
			out = append(out, cloneReviewSlotVerdict(rec.verdict))
		}
	}
	return out
}

// LateAuditVerdicts returns canonically sorted late audit-only verdicts.
func (s *ReviewSlotSession) LateAuditVerdicts() []ReviewSlotVerdict {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lateAuditVerdictsLocked()
}

func (s *ReviewSlotSession) lateAuditVerdictsLocked() []ReviewSlotVerdict {
	if len(s.lateAudit) == 0 {
		return nil
	}
	keys := make([]lateSlotEpochKey, 0, len(s.lateAudit))
	for k := range s.lateAudit {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b lateSlotEpochKey) int {
		if c := strings.Compare(a.slotID, b.slotID); c != 0 {
			return c
		}
		if a.epoch < b.epoch {
			return -1
		}
		if a.epoch > b.epoch {
			return 1
		}
		return 0
	})
	out := make([]ReviewSlotVerdict, len(keys))
	for i, k := range keys {
		out[i] = cloneReviewSlotVerdict(s.lateAudit[k].verdict)
	}
	return out
}

// HasLateBlockingConcern reports whether any verified fenced late verdict dissented.
func (s *ReviewSlotSession) HasLateBlockingConcern() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hasLateBlockingConcern
}

// Evaluate deterministically evaluates current counted verdicts against
// Subject.Quorum, Subject.ReviewPolicy, and Subject.WorkerModelFamily.
func (s *ReviewSlotSession) Evaluate() (QuorumEvaluation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.evaluateLocked()
}

func (s *ReviewSlotSession) evaluateLocked() (QuorumEvaluation, error) {
	verdicts := s.verdictsLocked()
	reviews := make([]GradedReview, len(verdicts))
	for i, v := range verdicts {
		reviews[i] = v.toGradedReview()
	}
	eval, err := s.subject.Quorum.EvaluateQuorumWithContext(reviews, s.subject.ReviewPolicy, s.subject.WorkerModelFamily)
	if err != nil {
		return QuorumEvaluation{}, err
	}
	eval.AverageScore = normalizeScore(eval.AverageScore)
	eval.ApprovingAverageScore = normalizeScore(eval.ApprovingAverageScore)
	return eval, nil
}
