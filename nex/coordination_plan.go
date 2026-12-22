package nex

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"unicode/utf8"
)

const PlanSignatureDomain = "coordination-plan/v1"

const (
	goalRecordVersion = 1
	maxPlanPlanners   = 256
	maxPlanTasks      = 2048
	maxPlanRevision   = 8 << 20
	maxCachedGoals    = 512
)

var (
	ErrGoalSpec = errors.New("nex: invalid goal specification")
	ErrTaskSpec = errors.New("nex: invalid task specification or dependency")
	ErrPlan     = errors.New("nex: invalid plan revision")
	ErrPlanHead = errors.New("nex: plan head has advanced")
)

// GoalSpec fixes the shared purpose and which signing identities can extend the
// plan. Distribute and pin its ID through a trusted channel before accepting
// revisions. An application's admission policy establishes who owns each key.
type GoalSpec struct {
	Nonce, Purpose, ConstraintsHash, CompletionPolicyHash string
	Planners                                              []Public
}

func (s GoalSpec) ID() string {
	return Hash(struct {
		Domain string
		Spec   GoalSpec
	}{"coordination-goal/v1", s})
}

func (s GoalSpec) validate() error {
	if !coordinationText(s.Nonce) || !coordinationText(s.Purpose) ||
		!protocolHash(s.ConstraintsHash) || !protocolHash(s.CompletionPolicyHash) ||
		len(s.Planners) == 0 || len(s.Planners) > maxPlanPlanners {
		return ErrGoalSpec
	}
	signers := make(map[string]bool, len(s.Planners))
	for _, planner := range s.Planners {
		if planner.Validate() != nil || signers[string(planner.Signing)] {
			return ErrGoalSpec
		}
		signers[string(planner.Signing)] = true
	}
	return nil
}

type TaskOutcome string

const (
	TaskAccepted   TaskOutcome = "accepted"
	TaskRejected   TaskOutcome = "rejected"
	TaskIncomplete TaskOutcome = "incomplete"
)

// ValidTaskOutcome reports whether o is one of the canonical TaskOutcome values.
func ValidTaskOutcome(o TaskOutcome) bool {
	switch o {
	case TaskAccepted, TaskRejected, TaskIncomplete:
		return true
	default:
		return false
	}
}

// ValidateTaskOutcome verifies that o is a canonical TaskOutcome, failing closed
// on empty or malformed strings before signing or submission.
func ValidateTaskOutcome(o TaskOutcome) error {
	if ValidTaskOutcome(o) {
		return nil
	}
	return newValidationError(
		ErrTaskResult,
		"outcome",
		fmt.Sprintf("invalid task_outcome %q", o),
		"use accepted, rejected, or incomplete",
	)
}

// Validate checks that o is a valid canonical TaskOutcome.
func (o TaskOutcome) Validate() error {
	return ValidateTaskOutcome(o)
}

// TaskDependency binds one named input to an exact returned artifact. Outcome
// is mandatory, including when consuming a rejected or incomplete attempt.
type TaskDependency struct {
	Input, TaskID, ProtocolID, Head, Slot, Digest string
	Outcome                                       TaskOutcome
}

// PlannedDependency declares an upfront DAG dependency on an upstream task in
// the same GoalPlan before that upstream task has executed. Exact ProtocolID,
// Head, and Digest pins are bound by ClaimRequest.ResolvedDependencies at
// Claim time and verified during Finalize and offline VerifyTaskHandoff.
type PlannedDependency struct {
	Input   string      `json:"input"`
	TaskID  string      `json:"task_id"`
	Slot    string      `json:"slot"`
	Outcome TaskOutcome `json:"outcome"`
}

// TaskSpec is an immutable contribution to a goal. Its policy hashes commit to
// application-defined terms. Outputs and FailureOutputs name the artifact
// slots that downstream tasks can reference for the corresponding outcome.
type TaskSpec struct {
	GoalID, Nonce, Purpose, Scope                        string
	SpecificationHash, AcceptanceHash, FailurePolicyHash string
	Authority                                            Public
	Outputs, FailureOutputs                              []string
	Dependencies                                         []TaskDependency
	PlannedDependencies                                  []PlannedDependency  `json:"planned_dependencies,omitempty"`
	GateDependencies                                     []TaskGateDependency `json:"gate_dependencies,omitempty"`
}

func (s TaskSpec) ID() string {
	return Hash(struct {
		Domain string
		Spec   TaskSpec
	}{"coordination-task/v1", s})
}

func (s TaskSpec) validate(goalID string) error {
	if s.GoalID != goalID || !coordinationText(s.Nonce) || !coordinationText(s.Purpose) ||
		!coordinationText(s.Scope) || !protocolHash(s.SpecificationHash) ||
		!protocolHash(s.AcceptanceHash) || !protocolHash(s.FailurePolicyHash) ||
		s.Authority.Validate() != nil || !uniqueStrings(s.Outputs, 32, coordinationName) ||
		!uniqueStrings(s.FailureOutputs, 32, coordinationName) ||
		len(s.Dependencies)+len(s.PlannedDependencies) > 64 {
		return ErrTaskSpec
	}
	inputs := make(map[string]bool, len(s.Dependencies)+len(s.PlannedDependencies))
	for _, dep := range s.Dependencies {
		if !coordinationName(dep.Input) || inputs[dep.Input] || !coordinationName(dep.Slot) ||
			!protocolHash(dep.TaskID) || !validAccordID(dep.ProtocolID) ||
			!protocolHash(dep.Head) || !protocolHash(dep.Digest) ||
			(dep.Outcome != TaskAccepted && dep.Outcome != TaskRejected && dep.Outcome != TaskIncomplete) {
			return ErrTaskSpec
		}
		inputs[dep.Input] = true
	}
	for _, dep := range s.PlannedDependencies {
		if !coordinationName(dep.Input) || inputs[dep.Input] || !coordinationName(dep.Slot) ||
			!protocolHash(dep.TaskID) ||
			(dep.Outcome != TaskAccepted && dep.Outcome != TaskRejected && dep.Outcome != TaskIncomplete) {
			return ErrTaskSpec
		}
		inputs[dep.Input] = true
	}
	return validateTaskGateDependencies(s.GateDependencies)
}

func coordinationText(s string) bool { return small(s) && utf8.ValidString(s) }

func coordinationName(s string) bool { return validateOperationID(s) == nil }

// PlanRevision adds immutable tasks. A dependency can reference a task in a
// prior revision or earlier in this revision. The initial head is the goal ID.
type PlanRevision struct {
	GoalID, Head, Planner, RequestID string
	Tasks                            []TaskSpec
	Gates                            []AccordGate `json:"gates,omitempty"`
}

type SignedPlanRevision struct {
	Revision  PlanRevision
	Signature []byte
}

func (r SignedPlanRevision) Head() string { return Hash(r) }

// GoalPlan is the complete signed history of task definitions for one goal.
type GoalPlan struct {
	Spec      GoalSpec
	Head      string
	Revisions []SignedPlanRevision
}

// ReadyTasks returns detached copies of all tasks in plan that are not yet in
// completed and whose declared task dependencies are all satisfied by the exact
// TaskOutcome recorded in completed. Tasks are returned in deterministic
// revision and declaration order so coordinators can schedule fine-grained DAG
// work without coarse wave barriers.
//
// ReadyTasks evaluates task-to-task Dependencies only; use ReadyTasksWithGates
// when the plan includes AccordGate dependencies.
func (p GoalPlan) ReadyTasks(completed map[string]TaskOutcome) []TaskSpec {
	var ready []TaskSpec
	seenTasks := make(map[string]bool)
	for _, signed := range p.Revisions {
		for _, task := range signed.Revision.Tasks {
			id := task.ID()
			if seenTasks[id] {
				continue
			}
			seenTasks[id] = true
			if _, done := completed[id]; done {
				continue
			}
			satisfied := true
			for _, dep := range task.Dependencies {
				if out, ok := completed[dep.TaskID]; !ok || out != dep.Outcome {
					satisfied = false
					break
				}
			}
			if satisfied {
				for _, dep := range task.PlannedDependencies {
					if out, ok := completed[dep.TaskID]; !ok || out != dep.Outcome {
						satisfied = false
						break
					}
				}
			}
			if !satisfied {
				continue
			}
			ready = append(ready, cloneTaskSpec(task))
		}
	}
	return ready
}

// ReadyTasksWithGates returns detached copies of all uncompleted tasks in plan
// whose declared task Dependencies are satisfied by completed and whose declared
// GateDependencies are satisfied by the terminal GateResolution entries in gates
// (keyed by GateID). Tasks with unresolved, mismatched, undeclared, or
// out-of-policy gates remain blocked. Tasks are returned in deterministic
// revision and declaration order.
func (p GoalPlan) ReadyTasksWithGates(completed map[string]TaskOutcome, gates map[string]GateResolution) []TaskSpec {
	var ready []TaskSpec
	declaredGates := make(map[string]AccordGate)
	seenTasks := make(map[string]bool)
	for _, signed := range p.Revisions {
		for _, g := range signed.Revision.Gates {
			if _, dup := declaredGates[g.ID]; dup {
				return nil
			}
			if !validAccordGateStrings(g) || !coordinationName(g.ID) || !protocolHash(g.GoalID) ||
				!validAccordID(g.AccordID) || !coordinationText(g.Purpose) ||
				!uniqueStrings(g.AllowedOptions, maxAccordOptions, validAccordID) {
				return nil
			}
			declaredGates[g.ID] = g
		}
		for _, task := range signed.Revision.Tasks {
			id := task.ID()
			if seenTasks[id] {
				continue
			}
			seenTasks[id] = true
			if _, done := completed[id]; done {
				continue
			}
			satisfied := true
			for _, dep := range task.Dependencies {
				if out, ok := completed[dep.TaskID]; !ok || out != dep.Outcome {
					satisfied = false
					break
				}
			}
			if satisfied {
				for _, dep := range task.PlannedDependencies {
					if out, ok := completed[dep.TaskID]; !ok || out != dep.Outcome {
						satisfied = false
						break
					}
				}
			}
			if !satisfied {
				continue
			}
			if len(task.GateDependencies) > 0 {
				if validateTaskGateDependencies(task.GateDependencies) != nil {
					continue
				}
				for _, gd := range task.GateDependencies {
					gate, declared := declaredGates[gd.GateID]
					if !declared || gate.GoalID != task.GoalID {
						satisfied = false
						break
					}
					if gd.RequiredPhase == AccordPhaseDecided && len(gate.AllowedOptions) > 0 &&
						!slices.Contains(gate.AllowedOptions, gd.OptionID) {
						satisfied = false
						break
					}
					res, resolved := gates[gd.GateID]
					if !resolved || !validGateResolutionForPlan(res, task.GoalID, gate) || !gateSatisfiesDependency(res, gd) {
						satisfied = false
						break
					}
				}
				if !satisfied {
					continue
				}
			}
			ready = append(ready, cloneTaskSpec(task))
		}
	}
	return ready
}

func validGateResolutionForPlan(res GateResolution, goalID string, gate AccordGate) bool {
	if !validUTF8NoControl(res.GoalID) || !validUTF8NoControl(res.GateID) ||
		!validUTF8NoControl(res.AccordID) || !validUTF8NoControl(res.Head) ||
		!validUTF8NoControl(string(res.Phase)) || !validUTF8NoControl(res.WinningOptionID) ||
		!validUTF8NoControl(res.WinningCommitment) || !validUTF8NoControl(string(res.DeadlockReason)) ||
		!validUTF8NoControl(res.OutcomeHash) {
		return false
	}
	if res.GoalID != "" && res.GoalID != goalID {
		return false
	}
	if res.GateID != "" && res.GateID != gate.ID {
		return false
	}
	if res.AccordID != "" && res.AccordID != gate.AccordID {
		return false
	}
	if res.Head != "" && !protocolHash(res.Head) {
		return false
	}
	if res.OutcomeHash != "" && !protocolHash(res.OutcomeHash) {
		return false
	}
	switch res.Phase {
	case AccordPhaseDecided:
		if !validAccordID(res.WinningOptionID) || res.DeadlockReason != "" {
			return false
		}
		if res.WinningCommitment != "" && !protocolHash(res.WinningCommitment) {
			return false
		}
		if len(gate.AllowedOptions) > 0 && !slices.Contains(gate.AllowedOptions, res.WinningOptionID) {
			return false
		}
		return true
	case AccordPhaseDeadlocked:
		if res.WinningOptionID != "" || res.WinningCommitment != "" {
			return false
		}
		if res.DeadlockReason != "" && !validDeadlockReason(res.DeadlockReason) {
			return false
		}
		return true
	case AccordPhaseExpired:
		return res.WinningOptionID == "" && res.WinningCommitment == "" && res.DeadlockReason == ""
	default:
		return false
	}
}

type goalTaskLocation struct {
	Revision, Task int
}

type goalRecord struct {
	Version  int
	Plan     GoalPlan
	Tasks    map[string]goalTaskLocation
	Gates    map[string]goalGateLocation `json:",omitempty"`
	Requests map[string]int

	// taskIDs memoizes TaskSpec.ID() aligned with Plan.Revisions[r].Revision.Tasks[i].
	// Unexported so persisted JSON checkpoints and digests are unchanged.
	taskIDs [][]string
}

func newGoalRecord(spec GoalSpec) goalRecord {
	return goalRecord{
		Version:  goalRecordVersion,
		Plan:     GoalPlan{Spec: spec, Head: spec.ID()},
		Tasks:    make(map[string]goalTaskLocation),
		Gates:    make(map[string]goalGateLocation),
		Requests: make(map[string]int),
	}
}

func (r goalRecord) task(id string) (TaskSpec, bool) {
	t, _, ok := r.taskWithID(id)
	return t, ok
}

func (r goalRecord) taskWithID(id string) (TaskSpec, string, bool) {
	location, ok := r.Tasks[id]
	if !ok || location.Revision < 0 || location.Revision >= len(r.Plan.Revisions) {
		return TaskSpec{}, "", false
	}
	tasks := r.Plan.Revisions[location.Revision].Revision.Tasks
	if location.Task < 0 || location.Task >= len(tasks) {
		return TaskSpec{}, "", false
	}
	var memoID string
	if location.Revision < len(r.taskIDs) && location.Task < len(r.taskIDs[location.Revision]) {
		memoID = r.taskIDs[location.Revision][location.Task]
	}
	return tasks[location.Task], memoID, true
}

func (r goalRecord) gate(id string) (AccordGate, bool) {
	location, ok := r.Gates[id]
	if !ok || location.Revision < 0 || location.Revision >= len(r.Plan.Revisions) {
		return AccordGate{}, false
	}
	gates := r.Plan.Revisions[location.Revision].Revision.Gates
	if location.Gate < 0 || location.Gate >= len(gates) {
		return AccordGate{}, false
	}
	return gates[location.Gate], true
}

func (r *goalRecord) apply(goalID string, signed SignedPlanRevision) (head string, advanced bool, err error) {
	rev := signed.Revision
	if rev.GoalID != goalID || !protocolHash(rev.Head) || validateOperationID(rev.RequestID) != nil ||
		(len(rev.Tasks) == 0 && len(rev.Gates) == 0) ||
		len(rev.Tasks) > maxPlanTasks || len(rev.Gates) > maxPlanGates {
		return "", false, ErrPlan
	}
	for _, g := range rev.Gates {
		if !validAccordGateStrings(g) {
			return "", false, ErrPlan
		}
	}
	for _, t := range rev.Tasks {
		if !validTaskGateDependenciesStrings(t.GateDependencies) {
			return "", false, ErrTaskSpec
		}
	}
	raw, err := json.Marshal(signed)
	if err != nil || len(raw) > maxPlanRevision {
		return "", false, ErrPlan
	}
	var authorized bool
	for _, planner := range r.Plan.Spec.Planners {
		if planner.ID() == rev.Planner {
			if err := Verify(planner, PlanSignatureDomain, rev, signed.Signature); err != nil {
				return "", false, err
			}
			authorized = true
			break
		}
	}
	if !authorized {
		return "", false, ErrProtocolAuthority
	}
	request := rev.Planner + "/" + rev.RequestID
	if index, found := r.Requests[request]; found {
		if index < 0 || index >= len(r.Plan.Revisions) {
			return "", false, ErrCorruptStore
		}
		old := r.Plan.Revisions[index]
		if !samePlanRevision(old.Revision, rev) || !bytes.Equal(old.Signature, signed.Signature) {
			return "", false, ErrOperationConflict
		}
		return old.Head(), false, nil
	}
	if rev.Head != r.Plan.Head {
		return "", false, ErrPlanHead
	}

	addedGates := make(map[string]int, len(rev.Gates))
	for i, g := range rev.Gates {
		if err := g.validate(goalID); err != nil {
			return "", false, err
		}
		if _, exists := r.Gates[g.ID]; exists {
			return "", false, ErrPlan
		}
		if _, exists := addedGates[g.ID]; exists {
			return "", false, ErrPlan
		}
		addedGates[g.ID] = i
	}

	added := make(map[string]int, len(rev.Tasks))
	var revTaskIDs []string
	if len(rev.Tasks) > 0 {
		revTaskIDs = make([]string, len(rev.Tasks))
	}
	for i, task := range rev.Tasks {
		if err := task.validate(goalID); err != nil {
			return "", false, err
		}
		id := task.ID()
		if _, exists := r.Tasks[id]; exists {
			return "", false, ErrTaskSpec
		}
		if _, exists := added[id]; exists {
			return "", false, ErrTaskSpec
		}
		for _, dep := range task.Dependencies {
			upstream, ok := r.task(dep.TaskID)
			if index, exists := added[dep.TaskID]; exists {
				upstream, ok = rev.Tasks[index], true
			}
			if !ok || !upstream.hasOutput(dep.Slot, dep.Outcome) {
				return "", false, ErrTaskSpec
			}
		}
		for _, dep := range task.PlannedDependencies {
			upstream, ok := r.task(dep.TaskID)
			if index, exists := added[dep.TaskID]; exists {
				upstream, ok = rev.Tasks[index], true
			}
			if !ok || !upstream.hasOutput(dep.Slot, dep.Outcome) {
				return "", false, ErrTaskSpec
			}
		}
		for _, gd := range task.GateDependencies {
			gate, ok := r.gate(gd.GateID)
			if index, exists := addedGates[gd.GateID]; exists {
				gate, ok = rev.Gates[index], true
			}
			if !ok {
				return "", false, ErrTaskSpec
			}
			if gd.RequiredPhase == AccordPhaseDecided && len(gate.AllowedOptions) > 0 &&
				!slices.Contains(gate.AllowedOptions, gd.OptionID) {
				return "", false, ErrTaskSpec
			}
		}
		added[id] = i
		revTaskIDs[i] = id
	}
	index := len(r.Plan.Revisions)
	for id, i := range added {
		r.Tasks[id] = goalTaskLocation{Revision: index, Task: i}
	}
	if len(addedGates) > 0 {
		if r.Gates == nil {
			r.Gates = make(map[string]goalGateLocation, len(addedGates))
		}
		for id, i := range addedGates {
			r.Gates[id] = goalGateLocation{Revision: index, Gate: i}
		}
	}
	head = signed.Head()
	r.Requests[request] = index
	r.Plan.Head = head
	r.Plan.Revisions = append(r.Plan.Revisions, signed)
	if len(r.taskIDs) == index {
		r.taskIDs = append(r.taskIDs, revTaskIDs)
	} else {
		r.populateTaskIDs()
	}
	return head, true, nil
}

func (s TaskSpec) hasOutput(slot string, outcome TaskOutcome) bool {
	switch outcome {
	case TaskAccepted:
		return slices.Contains(s.Outputs, slot)
	case TaskRejected:
		return slices.Contains(s.FailureOutputs, slot)
	case TaskIncomplete:
		return slices.Contains(s.Outputs, slot) || slices.Contains(s.FailureOutputs, slot)
	default:
		return false
	}
}

// VerifyGoalPlan checks the signed revision chain against independently pinned
// goal and head IDs. An older valid prefix is not proof of the current head.
func VerifyGoalPlan(plan GoalPlan, expectedGoalID, expectedHead string) error {
	if err := plan.Spec.validate(); err != nil {
		return err
	}
	record := newGoalRecord(plan.Spec)
	if record.Plan.Head != expectedGoalID || plan.Head != expectedHead {
		return ErrPlanHead
	}
	for _, signed := range plan.Revisions {
		_, advanced, err := record.apply(expectedGoalID, signed)
		if err != nil {
			return err
		}
		if !advanced {
			return ErrPlan
		}
	}
	if record.Plan.Head != expectedHead {
		return ErrPlanHead
	}
	return nil
}

// GoalStore holds encrypted, atomically replaced plan checkpoints. The local
// goal owner authenticates revisions before adding them. Lookups reuse a
// bounded authenticated cache (512 entries by default, configurable via
// SetCacheLimits) validated against the current checkpoint metadata and
// plaintext digest on every read.
// Open a new handle when restoring a backup.
type GoalStore struct {
	store *Store
	mu    sync.Mutex
	cache boundedCache[cachedGoal]
}

type cachedGoal struct {
	meta        checkpointMeta
	plainDigest [32]byte
	record      goalRecord
}

func OpenGoalStore(dir string, key []byte) (*GoalStore, error) {
	store, err := OpenStore(dir, key)
	if err != nil {
		return nil, err
	}
	return &GoalStore{store: store}, nil
}

// SetCacheLimits configures the goal cache's entry and approximate-byte bounds.
func (s *GoalStore) SetCacheLimits(maxEntries int, maxBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cache.setLimits(maxEntries, maxBytes, maxCachedGoals)
	s.mu.Unlock()
}

func (s *GoalStore) Stats() StoreStats {
	if s == nil || s.store == nil {
		return StoreStats{}
	}
	st := s.store.Stats()
	s.mu.Lock()
	cs := s.cache.stats()
	s.mu.Unlock()
	st.CacheEntries = cs.entries
	st.CacheBytes = cs.bytes
	st.CacheEvictions = cs.evictions
	return st
}

func (s *GoalStore) putCacheLocked(id string, entry cachedGoal, plainLen int) {
	s.mu.Lock()
	s.cache.put(id, entry, entry.meta, cacheEntryBytes(plainLen), maxCachedGoals)
	s.mu.Unlock()
}

func (s *GoalStore) invalidateCacheLocked(id string) {
	s.mu.Lock()
	s.cache.delete(id)
	s.mu.Unlock()
}

func cloneGoalPlan(plan GoalPlan) GoalPlan {
	out := GoalPlan{
		Spec: plan.Spec,
		Head: plan.Head,
	}
	if plan.Spec.Planners != nil {
		out.Spec.Planners = make([]Public, len(plan.Spec.Planners))
		for i, p := range plan.Spec.Planners {
			out.Spec.Planners[i] = clonePublic(p)
		}
	}
	if plan.Revisions != nil {
		out.Revisions = make([]SignedPlanRevision, len(plan.Revisions))
		for i, signed := range plan.Revisions {
			out.Revisions[i] = SignedPlanRevision{
				Revision:  clonePlanRevision(signed.Revision),
				Signature: slices.Clone(signed.Signature),
			}
		}
	}
	return out
}

func (r *goalRecord) populateTaskIDs() {
	if len(r.Plan.Revisions) == 0 {
		r.taskIDs = nil
		return
	}
	out := make([][]string, len(r.Plan.Revisions))
	for ri, signed := range r.Plan.Revisions {
		if len(signed.Revision.Tasks) == 0 {
			continue
		}
		ids := make([]string, len(signed.Revision.Tasks))
		for ti, task := range signed.Revision.Tasks {
			ids[ti] = task.ID()
		}
		out[ri] = ids
	}
	r.taskIDs = out
}

func cloneGoalRecord(r goalRecord) goalRecord {
	out := goalRecord{
		Version: r.Version,
		Plan:    cloneGoalPlan(r.Plan),
	}
	if r.Tasks != nil {
		out.Tasks = make(map[string]goalTaskLocation, len(r.Tasks))
		for k, v := range r.Tasks {
			out.Tasks[k] = v
		}
	}
	if r.Gates != nil {
		out.Gates = make(map[string]goalGateLocation, len(r.Gates))
		for k, v := range r.Gates {
			out.Gates[k] = v
		}
	}
	if r.Requests != nil {
		out.Requests = make(map[string]int, len(r.Requests))
		for k, v := range r.Requests {
			out.Requests[k] = v
		}
	}
	if len(r.taskIDs) > 0 {
		out.taskIDs = make([][]string, len(r.taskIDs))
		for i, ids := range r.taskIDs {
			out.taskIDs[i] = slices.Clone(ids)
		}
	}
	return out
}

func parseGoalRecord(raw []byte, id string) (goalRecord, error) {
	var record goalRecord
	if json.Unmarshal(raw, &record) != nil || record.Version != goalRecordVersion ||
		record.Plan.Spec.validate() != nil || record.Plan.Spec.ID() != id || !protocolHash(record.Plan.Head) ||
		record.Tasks == nil || record.Requests == nil || len(record.Requests) != len(record.Plan.Revisions) {
		return goalRecord{}, ErrCorruptStore
	}
	expectedHead := id
	if n := len(record.Plan.Revisions); n > 0 {
		expectedHead = record.Plan.Revisions[n-1].Head()
	}
	if record.Plan.Head != expectedHead {
		return goalRecord{}, ErrCorruptStore
	}
	if record.Gates == nil {
		record.Gates = make(map[string]goalGateLocation)
	}
	record.populateTaskIDs()
	return record, nil
}

func (s *GoalStore) loadWith(tx checkpointTx, id string) (goalRecord, error) {
	var record goalRecord
	err := s.store.withDecryptedCheckpoint(tx, id, func(raw []byte, _ checkpointMeta) error {
		s.store.replayValidationOps.Add(1)
		parsed, perr := parseGoalRecord(raw, id)
		if perr != nil {
			return perr
		}
		record = parsed
		return nil
	})
	return record, err
}

func (s *GoalStore) loadAuthenticatedCached(tx checkpointTx, id string) (goalRecord, bool, error) {
	var (
		record    goalRecord
		fromCache bool
	)
	err := s.store.withDecryptedCheckpoint(tx, id, func(plainJSON []byte, meta checkpointMeta) error {
		plainDigest := sha256.Sum256(plainJSON)
		s.mu.Lock()
		entry, hit := s.cache.get(id)
		s.mu.Unlock()
		if hit && entry.meta.same(meta) && entry.plainDigest == plainDigest {
			s.store.cacheHits.Add(1)
			record = entry.record
			fromCache = true
			return nil
		}
		s.store.cacheMisses.Add(1)
		s.store.replayValidationOps.Add(1)
		parsed, perr := parseGoalRecord(plainJSON, id)
		if perr != nil {
			return perr
		}
		s.putCacheLocked(id, cachedGoal{
			meta:        meta,
			plainDigest: plainDigest,
			record:      parsed,
		}, len(plainJSON))
		record = parsed
		return nil
	})
	if err != nil {
		return goalRecord{}, false, err
	}
	return record, fromCache, nil
}

func (s *GoalStore) Create(spec GoalSpec) (string, error) {
	if err := spec.validate(); err != nil {
		return "", err
	}
	specCopy := spec
	if spec.Planners != nil {
		specCopy.Planners = make([]Public, len(spec.Planners))
		for i, p := range spec.Planners {
			specCopy.Planners[i] = clonePublic(p)
		}
	}
	record := newGoalRecord(specCopy)
	id := record.Plan.Head
	err := s.store.withLocked(id, func(tx checkpointTx) error {
		exists, err := tx.exists(id)
		if err != nil {
			return err
		}
		if exists {
			if _, err := s.loadWith(tx, id); err != nil {
				return err
			}
			return s.confirmPlan()
		}
		s.invalidateCacheLocked(id)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, id, record)
		if err != nil {
			return err
		}
		entry := cachedGoal{
			meta:        meta,
			plainDigest: plainDigest,
			record:      cloneGoalRecord(record),
		}
		tx.onCommit(func() {
			s.putCacheLocked(id, entry, plainLen)
		})
		return nil
	})
	return id, err
}

func (s *GoalStore) confirmPlan() error {
	if err := s.store.syncDir(); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
	}
	return nil
}

func (s *GoalStore) confirmPlanRead(fromCache bool) error {
	if err := s.store.syncDirForRead(fromCache); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
	}
	return nil
}

func clonePlanRevision(rev PlanRevision) PlanRevision {
	out := rev
	if rev.Tasks != nil {
		out.Tasks = make([]TaskSpec, len(rev.Tasks))
		totalBytes := 0
		totalStrs := 0
		for _, task := range rev.Tasks {
			totalBytes += len(task.Authority.Signing) + len(task.Authority.Encryption)
			totalStrs += len(task.Outputs) + len(task.FailureOutputs)
		}
		var byteSlab []byte
		if totalBytes > 0 {
			byteSlab = make([]byte, totalBytes)
		}
		var strSlab []string
		if totalStrs > 0 {
			strSlab = make([]string, totalStrs)
		}
		bOff, sOff := 0, 0
		for i, task := range rev.Tasks {
			t := task
			if n := len(task.Authority.Signing); n > 0 {
				dst := byteSlab[bOff : bOff+n : bOff+n]
				copy(dst, task.Authority.Signing)
				t.Authority.Signing = dst
				bOff += n
			} else if task.Authority.Signing != nil {
				t.Authority.Signing = []byte{}
			}
			if n := len(task.Authority.Encryption); n > 0 {
				dst := byteSlab[bOff : bOff+n : bOff+n]
				copy(dst, task.Authority.Encryption)
				t.Authority.Encryption = dst
				bOff += n
			} else if task.Authority.Encryption != nil {
				t.Authority.Encryption = []byte{}
			}
			if n := len(task.Outputs); n > 0 {
				dst := strSlab[sOff : sOff+n : sOff+n]
				copy(dst, task.Outputs)
				t.Outputs = dst
				sOff += n
			} else if task.Outputs != nil {
				t.Outputs = []string{}
			}
			if n := len(task.FailureOutputs); n > 0 {
				dst := strSlab[sOff : sOff+n : sOff+n]
				copy(dst, task.FailureOutputs)
				t.FailureOutputs = dst
				sOff += n
			} else if task.FailureOutputs != nil {
				t.FailureOutputs = []string{}
			}
			t.Dependencies = slices.Clone(task.Dependencies)
			t.PlannedDependencies = slices.Clone(task.PlannedDependencies)
			t.GateDependencies = slices.Clone(task.GateDependencies)
			out.Tasks[i] = t
		}
	}
	if rev.Gates != nil {
		out.Gates = make([]AccordGate, len(rev.Gates))
		for i, gate := range rev.Gates {
			g := gate
			g.AllowedOptions = slices.Clone(gate.AllowedOptions)
			out.Gates[i] = g
		}
	}
	return out
}

// Apply commits a planner-signed revision using head compare-and-swap. Exact
// resends return their original revision head even after later revisions.
func (s *GoalStore) Apply(rev PlanRevision, signature []byte) (string, error) {
	rev = clonePlanRevision(rev)
	sig := slices.Clone(signature)
	var head string
	err := s.store.withLocked(rev.GoalID, func(tx checkpointTx) error {
		loaded, _, err := s.loadAuthenticatedCached(tx, rev.GoalID)
		if err != nil {
			return err
		}
		record := cloneGoalRecord(loaded)
		var advanced bool
		head, advanced, err = record.apply(rev.GoalID, SignedPlanRevision{rev, sig})
		if err != nil {
			return err
		}
		if !advanced {
			return s.confirmPlan()
		}
		s.invalidateCacheLocked(rev.GoalID)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, rev.GoalID, record)
		if err != nil {
			return err
		}
		entry := cachedGoal{
			meta:        meta,
			plainDigest: plainDigest,
			record:      record,
		}
		tx.onCommit(func() {
			s.putCacheLocked(rev.GoalID, entry, plainLen)
		})
		return nil
	})
	return head, err
}

func (s *GoalStore) Task(goalID, taskID string) (TaskSpec, error) {
	var (
		task   TaskSpec
		memoID string
	)
	err := s.store.withReadOnly(goalID, func(tx checkpointTx) error {
		record, fromCache, err := s.loadAuthenticatedCached(tx, goalID)
		if err != nil {
			return err
		}
		var ok bool
		task, memoID, ok = record.taskWithID(taskID)
		if !ok {
			return ErrNotFound
		}
		return s.confirmPlanRead(fromCache)
	})
	if err != nil {
		return TaskSpec{}, err
	}
	return detachedTaskWithID(task, memoID, goalID, taskID)
}

func detachedTask(task TaskSpec, goalID, taskID string) (TaskSpec, error) {
	return detachedTaskWithID(task, "", goalID, taskID)
}

func detachedTaskWithID(task TaskSpec, memoID, goalID, taskID string) (TaskSpec, error) {
	if memoID == "" {
		memoID = task.ID()
	}
	if memoID != taskID || task.GoalID != goalID {
		return TaskSpec{}, ErrCorruptStore
	}
	if ns, ne := len(task.Authority.Signing), len(task.Authority.Encryption); ns > 0 && ne > 0 {
		buf := make([]byte, ns+ne)
		copy(buf[:ns], task.Authority.Signing)
		copy(buf[ns:], task.Authority.Encryption)
		task.Authority.Signing = buf[:ns:ns]
		task.Authority.Encryption = buf[ns : ns+ne : ns+ne]
	} else {
		task.Authority.Signing = slices.Clone(task.Authority.Signing)
		task.Authority.Encryption = slices.Clone(task.Authority.Encryption)
	}
	task.Outputs = slices.Clone(task.Outputs)
	task.FailureOutputs = slices.Clone(task.FailureOutputs)
	task.Dependencies = slices.Clone(task.Dependencies)
	task.PlannedDependencies = slices.Clone(task.PlannedDependencies)
	task.GateDependencies = slices.Clone(task.GateDependencies)
	return task, nil
}

// discoverPlanSnapshot returns detached revisions and memoized per-task IDs
// for CoordinationStore.DiscoverGoal without cloning Spec.Planners or revision
// signatures or recomputing TaskSpec.ID() on cache hits.
func (s *GoalStore) discoverPlanSnapshot(goalID string) ([]PlanRevision, [][]string, error) {
	var (
		revs    []PlanRevision
		taskIDs [][]string
	)
	err := s.store.withReadOnly(goalID, func(tx checkpointTx) error {
		record, fromCache, err := s.loadAuthenticatedCached(tx, goalID)
		if err != nil {
			return err
		}
		if len(record.Plan.Revisions) > 0 {
			revs = make([]PlanRevision, len(record.Plan.Revisions))
			for i, signed := range record.Plan.Revisions {
				revs[i] = clonePlanRevision(signed.Revision)
			}
		}
		if len(record.taskIDs) > 0 {
			taskIDs = make([][]string, len(record.taskIDs))
			for i, ids := range record.taskIDs {
				taskIDs[i] = slices.Clone(ids)
			}
		}
		return s.confirmPlanRead(fromCache)
	})
	return revs, taskIDs, err
}

func (s *GoalStore) View(goalID string) (GoalPlan, error) {
	var plan GoalPlan
	err := s.store.withReadOnly(goalID, func(tx checkpointTx) error {
		record, fromCache, err := s.loadAuthenticatedCached(tx, goalID)
		if err != nil {
			return err
		}
		plan = cloneGoalPlan(record.Plan)
		return s.confirmPlanRead(fromCache)
	})
	return plan, err
}
