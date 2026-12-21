package nex

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync"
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
	if _, voted := s.verdictsBySlot[tr.SlotID]; voted {
		return newValidationError(ErrReviewSlotTransitionAfterVerdict, "slot_id", fmt.Sprintf("slot %q already has a counted verdict; assignment transition forbidden", tr.SlotID), "cannot replace or reassign a slot after its counted verdict")
	}
	if existing, hasCur := s.slotCurrent[tr.SlotID]; hasCur {
		if tr.NextEpoch == existing.NextEpoch {
			existingRaw, err := EncodeAssignmentTransitionCanonical(existing)
			if err == nil && bytes.Equal(existingRaw, rawTr) {
				return nil // Idempotent exact retry of current assignment transition.
			}
			return newValidationError(ErrReviewSlotFork, "next_epoch", fmt.Sprintf("forked transition at slot %q epoch %d", tr.SlotID, tr.NextEpoch), "only one transition may exist per (slot_id, next_epoch)")
		}
		if tr.NextEpoch < existing.NextEpoch {
			return newValidationError(ErrReviewSlotStaleEpoch, "next_epoch", fmt.Sprintf("stale epoch %d (current %d) on slot %q", tr.NextEpoch, existing.NextEpoch, tr.SlotID), "advance monotonically from current epoch")
		}
		if tr.NextEpoch != existing.NextEpoch+1 {
			return newValidationError(ErrReviewSlotSkippedEpoch, "next_epoch", fmt.Sprintf("skipped epoch on slot %q: got %d, want %d", tr.SlotID, tr.NextEpoch, existing.NextEpoch+1), "do not skip assignment epochs")
		}
		curDigest := s.slotCurrentDigest[tr.SlotID]
		if tr.PriorAssignmentDigest != curDigest || tr.PriorEpoch != existing.NextEpoch || tr.PriorPrincipalID != existing.PrincipalID {
			return newValidationError(ErrReviewSlotFork, "prior_assignment_digest", fmt.Sprintf("transition on slot %q epoch %d forks from current head", tr.SlotID, tr.NextEpoch), "chain from current slot assignment digest")
		}
	} else if tr.NextEpoch != 1 {
		return newValidationError(ErrReviewSlotSkippedEpoch, "next_epoch", fmt.Sprintf("initial transition on slot %q must have epoch 1, got %d", tr.SlotID, tr.NextEpoch), "record initial assignment at epoch 1 first")
	}

	if s.disqualified[tr.PrincipalID] {
		return newValidationError(ErrReviewSlotDuplicatePrincipal, "principal_id", fmt.Sprintf("principal %s was previously lost or revoked", tr.PrincipalID), "assign a remaining eligible alternate")
	}
	if otherSlot, used := s.verdictSlotByPrincipal[tr.PrincipalID]; used && otherSlot != tr.SlotID {
		return newValidationError(ErrReviewSlotDuplicatePrincipal, "principal_id", fmt.Sprintf("principal %s already submitted a verdict on slot %q", tr.PrincipalID, otherSlot), "assign distinct principals per slot")
	}
	for otherSlot, cur := range s.slotCurrent {
		if otherSlot != tr.SlotID && cur.PrincipalID == tr.PrincipalID {
			return newValidationError(ErrReviewSlotDuplicatePrincipal, "principal_id", fmt.Sprintf("principal %s is currently assigned to slot %q", tr.PrincipalID, otherSlot), "assign distinct principals across logical slots")
		}
	}

	nextDigest, err := tr.Digest()
	if err != nil {
		return err
	}
	cloned := cloneAssignmentTransition(tr)
	if existing, hasCur := s.slotCurrent[tr.SlotID]; hasCur {
		if tr.ReasonCode == TransitionReasonConfirmedTerminalLoss || tr.ReasonCode == TransitionReasonAuthorizedRevocation {
			s.disqualified[existing.PrincipalID] = true
		}
	}
	s.transitions = append(s.transitions, cloned)
	s.slotHistory[tr.SlotID] = append(s.slotHistory[tr.SlotID], cloned)
	s.slotCurrent[tr.SlotID] = cloned
	s.slotCurrentDigest[tr.SlotID] = nextDigest
	return nil
}

// ValidateReplacementAvailable checks whether slotID can currently accept a
// replacement transition (neither voted, guided-pinned, epoch-capped, nor
// exhausted of eligible alternates).
func (s *ReviewSlotSession) ValidateReplacementAvailable(slotID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	slotSpec, ok := s.slotSpecs[slotID]
	if !ok {
		return newValidationError(ErrReviewSlotTransition, "slot_id", fmt.Sprintf("unknown slot %q", slotID), "use a slot declared in subject")
	}
	if _, voted := s.verdictsBySlot[slotID]; voted {
		return newValidationError(ErrReviewSlotTransitionAfterVerdict, "slot_id", fmt.Sprintf("slot %q already has a counted verdict", slotID), "cannot replace slot after counted verdict")
	}
	if slotSpec.PinnedPrincipalID != "" {
		return newValidationError(ErrReviewSlotGuidedPin, "slot_id", fmt.Sprintf("slot %q is guided-pinned to %s", slotID, slotSpec.PinnedPrincipalID), "cannot substitute a guided pin")
	}
	cur, hasCur := s.slotCurrent[slotID]
	if !hasCur {
		return newValidationError(ErrReviewSlotTransition, "slot_id", fmt.Sprintf("slot %q has no initial assignment", slotID), "record initial assignment first")
	}
	if int(cur.NextEpoch) >= effectiveMaxSlotEpoch(s.subject) {
		return newBoundValidationError(ErrReviewSlotTransition, "next_epoch", int64(cur.NextEpoch), int64(effectiveMaxSlotEpoch(s.subject)), "slot epoch budget exhausted", "block slot after reaching max_slot_epoch")
	}

	activeOther := make(map[string]bool, len(s.slotCurrent))
	for otherSlot, c := range s.slotCurrent {
		if otherSlot != slotID {
			activeOther[c.PrincipalID] = true
		}
	}
	for _, ep := range s.subject.EligiblePrincipals {
		pid := ep.Principal.ID()
		if pid == cur.PrincipalID || s.disqualified[pid] || activeOther[pid] {
			continue
		}
		if otherSlot, voted := s.verdictSlotByPrincipal[pid]; voted && otherSlot != slotID {
			continue
		}
		if slotSpec.RequiredModelFamily != "" && ep.ModelFamily != slotSpec.RequiredModelFamily {
			continue
		}
		return nil
	}
	return newValidationError(ErrReviewSlotEligibilityExhausted, "eligible_principals", fmt.Sprintf("no eligible alternate principals remain for slot %q", slotID), "block slot without expanding preauthorized eligibility")
}

// SubmitVerdict verifies and records an active-assignment ReviewSlotVerdict.
// Exact byte-for-byte retries return the exact recorded ReviewSlotVerdictReceipt;
// conflicting verdicts, stale epochs, skipped epochs, forks, and duplicate
// cross-slot principals are rejected fail-closed.
func (s *ReviewSlotSession) SubmitVerdict(verdict ReviewSlotVerdict) (ReviewSlotVerdictReceipt, error) {
	rawV, err := EncodeReviewSlotVerdictCanonical(verdict)
	if err != nil {
		return ReviewSlotVerdictReceipt{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if verdict.SubjectDigest != s.subjectDigest {
		return ReviewSlotVerdictReceipt{}, newValidationError(ErrReviewSlotSubjectMismatch, "subject_digest", "verdict subject_digest does not match session subject", "bind verdict to session subject")
	}
	if _, ok := s.slotSpecs[verdict.SlotID]; !ok {
		return ReviewSlotVerdictReceipt{}, newValidationError(ErrReviewSlotVerdict, "slot_id", fmt.Sprintf("unknown slot %q", verdict.SlotID), "target a declared subject slot")
	}
	cur, hasCur := s.slotCurrent[verdict.SlotID]
	if !hasCur {
		return ReviewSlotVerdictReceipt{}, newValidationError(ErrReviewSlotTransition, "slot_id", fmt.Sprintf("slot %q has no active assignment", verdict.SlotID), "record initial assignment transition before verdict")
	}

	if existing, hasVerdict := s.verdictsBySlot[verdict.SlotID]; hasVerdict {
		if bytes.Equal(existing.rawBytes, rawV) {
			return existing.receipt, nil
		}
		if verdict.AssignmentEpoch < existing.verdict.AssignmentEpoch {
			return ReviewSlotVerdictReceipt{}, newValidationError(ErrReviewSlotStaleEpoch, "assignment_epoch", fmt.Sprintf("stale verdict epoch %d after recorded epoch %d", verdict.AssignmentEpoch, existing.verdict.AssignmentEpoch), "do not replay stale-epoch verdicts")
		}
		return ReviewSlotVerdictReceipt{}, newValidationError(ErrReviewSlotVerdictConflict, "slot_id", fmt.Sprintf("conflicting verdict already recorded for slot %q", verdict.SlotID), "each slot assignment accepts one immutable verdict")
	}

	curDigest := s.slotCurrentDigest[verdict.SlotID]
	ep, ok := s.eligibleByID[verdict.ReviewerID]
	if !ok {
		return ReviewSlotVerdictReceipt{}, newValidationError(ErrReviewSlotUnauthorizedEligibility, "reviewer_id", fmt.Sprintf("reviewer %s is not in subject.eligible_principals", verdict.ReviewerID), "use an authorized eligible principal")
	}
	if err := verifyReviewSlotVerdictPrecomputed(ep.Principal, s.subject, s.subjectDigest, cur, curDigest, verdict); err != nil {
		return ReviewSlotVerdictReceipt{}, err
	}
	if otherSlot, used := s.verdictSlotByPrincipal[verdict.ReviewerID]; used && otherSlot != verdict.SlotID {
		return ReviewSlotVerdictReceipt{}, newValidationError(ErrReviewSlotDuplicatePrincipal, "reviewer_id", fmt.Sprintf("principal %s already voted on slot %q", verdict.ReviewerID, otherSlot), "reject duplicate principals across slots")
	}

	receipt := computeReviewSlotVerdictReceipt(s.subjectDigest, verdict, rawV, true)
	s.verdictsBySlot[verdict.SlotID] = recordedSlotVerdict{
		verdict:  cloneReviewSlotVerdict(verdict),
		rawBytes: rawV,
		receipt:  receipt,
	}
	s.verdictSlotByPrincipal[verdict.ReviewerID] = verdict.SlotID
	return receipt, nil
}

// RecordLateAuditVerdict verifies and records an authenticated verdict bound to
// a fenced historical assignment (< current slot epoch) for audit visibility
// without counting it toward quorum.
func (s *ReviewSlotSession) RecordLateAuditVerdict(verdict ReviewSlotVerdict) error {
	rawV, err := EncodeReviewSlotVerdictCanonical(verdict)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if verdict.SubjectDigest != s.subjectDigest {
		return newValidationError(ErrReviewSlotSubjectMismatch, "subject_digest", "late verdict subject_digest mismatch", "bind verdict to session subject")
	}
	cur, hasCur := s.slotCurrent[verdict.SlotID]
	if !hasCur {
		return newValidationError(ErrReviewSlotTransition, "slot_id", fmt.Sprintf("slot %q has no assignments", verdict.SlotID), "cannot attach late verdict without assignment history")
	}
	if verdict.AssignmentEpoch >= cur.NextEpoch {
		return newValidationError(ErrReviewSlotStaleEpoch, "assignment_epoch", fmt.Sprintf("late audit verdict epoch %d must be strictly less than active epoch %d", verdict.AssignmentEpoch, cur.NextEpoch), "use SubmitVerdict for active assignment epochs")
	}
	key := lateSlotEpochKey{slotID: verdict.SlotID, epoch: verdict.AssignmentEpoch}
	if existing, exists := s.lateAudit[key]; exists {
		if bytes.Equal(existing.rawBytes, rawV) {
			return nil
		}
		return newValidationError(ErrReviewSlotVerdictConflict, "slot_id", fmt.Sprintf("conflicting late audit verdict for slot %q epoch %d", verdict.SlotID, verdict.AssignmentEpoch), "reject conflicting late verdicts")
	}

	hist := s.slotHistory[verdict.SlotID]
	idx := slices.IndexFunc(hist, func(t AssignmentTransition) bool { return t.NextEpoch == verdict.AssignmentEpoch })
	if idx < 0 {
		return newValidationError(ErrReviewSlotTransition, "assignment_epoch", fmt.Sprintf("no historical assignment at slot %q epoch %d", verdict.SlotID, verdict.AssignmentEpoch), "bind late verdict to recorded transition")
	}
	histTr := hist[idx]
	histDigest, err := histTr.Digest()
	if err != nil {
		return err
	}
	ep, ok := s.eligibleByID[verdict.ReviewerID]
	if !ok {
		return newValidationError(ErrReviewSlotUnauthorizedEligibility, "reviewer_id", fmt.Sprintf("reviewer %s not eligible", verdict.ReviewerID), "use preauthorized principal")
	}
	if err := verifyReviewSlotVerdictPrecomputed(ep.Principal, s.subject, s.subjectDigest, histTr, histDigest, verdict); err != nil {
		return err
	}
	receipt := computeReviewSlotVerdictReceipt(s.subjectDigest, verdict, rawV, false)
	s.lateAudit[key] = recordedSlotVerdict{
		verdict:  cloneReviewSlotVerdict(verdict),
		rawBytes: rawV,
		receipt:  receipt,
	}
	if !verdict.Approve || verdict.Severity.IsBlocking(s.subject.ReviewPolicy) {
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
