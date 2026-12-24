package nex

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/WillBeebe/nexum/v3/nex/internal/coordcore"
)

const ClaimSignatureDomain = "coordination-claim/v1"

const taskCheckpointVersion = 1

var (
	ErrTaskBusy       = errors.New("nex: task has an active claim")
	ErrTaskClosed     = errors.New("nex: task already has an accepted result")
	ErrTaskStale      = errors.New("nex: stale task generation, lease, or head")
	ErrTaskDependency = errors.New("nex: task dependency is unavailable or differs from its pin")
	ErrTaskResult     = errors.New("nex: attempt does not satisfy the task")
)

// ClaimRequest authorizes a single worker and exact protocol specification.
// The task authority signs this request. The receiving host supplies the height.
// When the TaskSpec declares PlannedDependencies, ResolvedDependencies binds
// the exact finalized upstream ProtocolID, Head, and Digest pins for this claim.
type ClaimRequest struct {
	GoalID, TaskID, WorkerID, RequestID, ProtocolID string
	ExpectedGeneration, LeaseUntilHeight            uint64
	ResolvedDependencies                            []TaskDependency    `json:"resolved_dependencies,omitempty"`
	ParentLease                                     *ParentLeaseRef     `json:"parent_lease,omitempty"`
	Envelope                                        *AttenuatedEnvelope `json:"attenuated_envelope,omitempty"`
}

// TaskLease identifies one generation. A destination that accepts work during
// a lease must enforce its generation atomically with the external mutation.
type TaskLease struct {
	GoalID, TaskID, ProtocolID, WorkerID, RequestID string
	Generation, LeaseUntilHeight                    uint64
	ParentLease                                     *ParentLeaseRef     `json:"parent_lease,omitempty"`
	Envelope                                        *AttenuatedEnvelope `json:"attenuated_envelope,omitempty"`
}

type TaskArtifact struct{ Slot, Digest string }

// TaskResult is an immutable handoff. Only TaskAccepted authorizes a
// success dependency. Other outcomes can be pinned explicitly.
type TaskResult struct {
	Lease     TaskLease
	Head      string
	Outcome   TaskOutcome
	Artifacts []TaskArtifact
}

func toCoordTaskDeps(deps []TaskDependency) []coordcore.TaskDepSpec {
	out := make([]coordcore.TaskDepSpec, len(deps))
	for i, d := range deps {
		out[i] = coordcore.TaskDepSpec{Input: d.Input, TaskId: d.TaskID, ProtocolId: d.ProtocolID, Head: d.Head, Slot: d.Slot, Digest: d.Digest, Outcome: string(d.Outcome)}
	}
	return out
}

func toCoordPlannedDeps(deps []PlannedDependency) []coordcore.PlannedDepSpec {
	out := make([]coordcore.PlannedDepSpec, len(deps))
	for i, p := range deps {
		out[i] = coordcore.PlannedDepSpec{Input: p.Input, TaskId: p.TaskID, Slot: p.Slot, Outcome: string(p.Outcome)}
	}
	return out
}

// ValidateTaskResult checks structural and domain invariants on r before
// persistence, handoff construction, or signing.
func ValidateTaskResult(r TaskResult) error {
	if len(r.Artifacts) > 64 {
		return newBoundValidationError(ErrTaskResult, "artifacts", int64(len(r.Artifacts)), 64, "artifacts count exceeds 64", "keep artifacts <= 64")
	}
	arts := make([]coordcore.TaskArtifactSpec, len(r.Artifacts))
	for i, a := range r.Artifacts {
		arts[i] = coordcore.TaskArtifactSpec{Slot: a.Slot, Digest: a.Digest}
	}
	res, err := coordcore.TryValidateTaskResult(coordcore.TaskResultSpec{
		Lease: toCoordTaskLease(r.Lease), Head: r.Head, Outcome: string(r.Outcome), Artifacts: arts,
	})
	if err != nil || !res.Ok {
		if err == nil && res.Err == 5 {
			return ValidateTaskOutcome(r.Outcome)
		}
		return newValidationError(ErrTaskResult, "task_result", "invalid TaskResult fields", "provide valid lease, head, outcome, and unique artifacts")
	}
	return nil
}

// Validate checks structural and domain invariants on r.
func (r TaskResult) Validate() error {
	return ValidateTaskResult(r)
}

type taskCheckpoint struct {
	Version      int
	Lease        TaskLease
	ClaimHash    string
	Results      map[string]TaskResult       // keyed by attempt protocol ID, including past generations
	ResolvedDeps map[string][]TaskDependency `json:"resolved_deps,omitempty"` // keyed by attempt protocol ID
}

type cachedTaskCheckpoint struct {
	meta        checkpointMeta
	plainDigest [32]byte // SHA-256 of AES-256-GCM-authenticated taskCheckpoint JSON read under s.store.withLocked(taskID)
	state       taskCheckpoint
}

func cloneTaskCheckpoint(in taskCheckpoint) taskCheckpoint {
	out := in
	out.Lease = cloneTaskLease(in.Lease)
	if in.Results != nil {
		out.Results = make(map[string]TaskResult, len(in.Results))
		for k, v := range in.Results {
			v.Lease = cloneTaskLease(v.Lease)
			v.Artifacts = slices.Clone(v.Artifacts)
			out.Results[k] = v
		}
	}
	if in.ResolvedDeps != nil {
		out.ResolvedDeps = make(map[string][]TaskDependency, len(in.ResolvedDeps))
		for k, v := range in.ResolvedDeps {
			out.ResolvedDeps[k] = slices.Clone(v)
		}
	}
	return out
}

// TaskDiscovery is one task's admission snapshot for a trusted height.
type TaskDiscovery struct {
	Task                 TaskSpec
	TaskID               string
	Status               string // "unclaimed", "active", "reclaimable", "accepted"
	Generation           uint64
	LeaseUntilHeight     uint64
	DependenciesReady    bool
	DependenciesMismatch bool
	GatesReady           bool
	GatesMismatch        bool
}

// CoordinationStore coordinates tasks on a single authoritative host. It uses
// per-task locks and checkpoints, independently of the goal's plan and other
// attempts. Use separate private directories for these stores and a trusted
// monotone height source. Checkpoints are not distributed consensus.
const maxCachedTasks = 1024

type CoordinationStore struct {
	store     *Store
	goals     *GoalStore
	attempts  *ProtocolV3Store
	mu        sync.Mutex
	cache     boundedCache[cachedTaskCheckpoint]
	gateCache boundedCache[cachedGateCheckpoint]
}

func OpenCoordinationStore(dir string, key []byte, goals *GoalStore, attempts *ProtocolV3Store) (*CoordinationStore, error) {
	if goals == nil || attempts == nil {
		return nil, ErrTaskResult
	}
	store, err := OpenStore(dir, key)
	if err != nil {
		return nil, err
	}
	return &CoordinationStore{
		store:    store,
		goals:    goals,
		attempts: attempts,
	}, nil
}

// SetCacheLimits configures the task checkpoint cache's entry and approximate-byte bounds.
func (s *CoordinationStore) SetCacheLimits(maxEntries int, maxBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cache.setLimits(maxEntries, maxBytes, maxCachedTasks)
	s.mu.Unlock()
}

// SetGateCacheLimits configures the gate resolution cache's entry and approximate-byte bounds.
func (s *CoordinationStore) SetGateCacheLimits(maxEntries int, maxBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.gateCache.setLimits(maxEntries, maxBytes, maxCachedGates)
	s.mu.Unlock()
}

func (s *CoordinationStore) Stats() StoreStats {
	if s == nil || s.store == nil {
		return StoreStats{}
	}
	st := s.store.Stats()
	s.mu.Lock()
	ts := s.cache.stats()
	gs := s.gateCache.stats()
	s.mu.Unlock()
	st.CacheEntries = ts.entries + gs.entries
	st.CacheBytes = ts.bytes + gs.bytes
	st.CacheEvictions = ts.evictions + gs.evictions
	return st
}

func deriveTaskStatus(state taskCheckpoint, height uint64) string {
	hasAccepted := false
	for _, result := range state.Results {
		if result.Outcome == TaskAccepted {
			hasAccepted = true
			break
		}
	}
	_, finalized := state.Results[state.Lease.ProtocolID]
	status, err := coordcore.TryDeriveTaskStatus(hasAccepted, state.Lease.Generation, state.Lease.LeaseUntilHeight, finalized, height)
	if err != nil {
		return "reclaimable"
	}
	return status
}

func (s *CoordinationStore) parseAuthenticatedTaskCheckpointOpts(goalID, taskID string, plainJSON []byte, meta checkpointMeta, readOnly bool) (state taskCheckpoint, fromCache bool, err error) {
	plainDigest := sha256.Sum256(plainJSON)
	s.mu.Lock()
	entry, hit := s.cache.get(taskID)
	s.mu.Unlock()
	if hit && entry.state.Lease.GoalID == goalID && entry.meta.same(meta) && entry.plainDigest == plainDigest {
		s.store.cacheHits.Add(1)
		if readOnly {
			return entry.state, true, nil
		}
		return cloneTaskCheckpoint(entry.state), true, nil
	}
	s.store.cacheMisses.Add(1)
	s.store.replayValidationOps.Add(1)
	if json.Unmarshal(plainJSON, &state) != nil || validateTaskCheckpoint(state, goalID, taskID) != nil {
		return taskCheckpoint{}, false, ErrCorruptStore
	}
	cached := state
	if !readOnly {
		cached = cloneTaskCheckpoint(state)
	}
	s.putTaskCacheLocked(taskID, cachedTaskCheckpoint{
		meta:        meta,
		plainDigest: plainDigest,
		state:       cached,
	}, len(plainJSON))
	return state, false, nil
}

func (s *CoordinationStore) parseAuthenticatedTaskCheckpoint(goalID, taskID string, plainJSON []byte, meta checkpointMeta) (state taskCheckpoint, fromCache bool, err error) {
	return s.parseAuthenticatedTaskCheckpointOpts(goalID, taskID, plainJSON, meta, false)
}

// loadAuthenticatedCached authenticates current stored ciphertext bytes under
// s.store.withLocked(taskID) or s.store.withReadOnly(taskID) before consulting
// s.cache. Cached deserialization/validation is reused ONLY when both
// checkpoint identity (file metadata or SQL version) and
// AES-256-GCM-authenticated plaintext SHA-256 match.
func (s *CoordinationStore) loadAuthenticatedCached(tx checkpointTx, goalID, taskID string) (state taskCheckpoint, fromCache bool, err error) {
	err = s.store.withDecryptedCheckpoint(tx, taskID, func(plainJSON []byte, meta checkpointMeta) error {
		var perr error
		state, fromCache, perr = s.parseAuthenticatedTaskCheckpointOpts(goalID, taskID, plainJSON, meta, false)
		return perr
	})
	return state, fromCache, err
}

func (s *CoordinationStore) loadAuthenticatedCachedReadOnly(tx checkpointTx, goalID, taskID string) (state taskCheckpoint, fromCache bool, err error) {
	err = s.store.withDecryptedCheckpoint(tx, taskID, func(plainJSON []byte, meta checkpointMeta) error {
		var perr error
		state, fromCache, perr = s.parseAuthenticatedTaskCheckpointOpts(goalID, taskID, plainJSON, meta, true)
		return perr
	})
	return state, fromCache, err
}

func (s *CoordinationStore) loadAuthenticatedCachedRaw(goalID, taskID string, raw rawCheckpoint) (state taskCheckpoint, fromCache bool, err error) {
	err = s.store.withDecryptedRawCheckpoint(taskID, raw, func(plainJSON []byte, meta checkpointMeta) error {
		var perr error
		state, fromCache, perr = s.parseAuthenticatedTaskCheckpointOpts(goalID, taskID, plainJSON, meta, false)
		return perr
	})
	return state, fromCache, err
}

func (s *CoordinationStore) loadAuthenticatedCachedRawReadOnly(goalID, taskID string, raw rawCheckpoint) (state taskCheckpoint, fromCache bool, err error) {
	err = s.store.withDecryptedRawCheckpoint(taskID, raw, func(plainJSON []byte, meta checkpointMeta) error {
		var perr error
		state, fromCache, perr = s.parseAuthenticatedTaskCheckpointOpts(goalID, taskID, plainJSON, meta, true)
		return perr
	})
	return state, fromCache, err
}

func (s *CoordinationStore) putTaskCacheLocked(taskID string, entry cachedTaskCheckpoint, plainLen int) {
	s.mu.Lock()
	s.cache.put(taskID, entry, entry.meta, cacheEntryBytes(plainLen), maxCachedTasks)
	s.mu.Unlock()
}

func (s *CoordinationStore) invalidateTaskCacheLocked(taskID string) {
	s.mu.Lock()
	s.cache.delete(taskID)
	s.mu.Unlock()
}

func validateTaskCheckpoint(state taskCheckpoint, goalID, taskID string) error {
	ok, err := coordcore.TryValidateTaskCheckpointHeader(int64(state.Version), state.Lease.GoalID, state.Lease.TaskID, state.Lease.Generation, state.Results != nil, state.ClaimHash != "", goalID, taskID)
	if err != nil || !ok || validateSubLeaseCheckpoint(state.Lease) != nil {
		return ErrCorruptStore
	}
	var accepted int64
	for id, result := range state.Results {
		step, serr := coordcore.TryValidateTaskCheckpointResultStep(accepted, id, result.Lease.ProtocolID, result.Lease.GoalID, result.Lease.TaskID, result.Lease.Generation, result.Head != "", string(result.Outcome), goalID, taskID)
		if serr != nil || !step.Ok || validateSubLeaseCheckpoint(result.Lease) != nil {
			return ErrCorruptStore
		}
		accepted = step.Val
	}
	return nil
}

func (s *CoordinationStore) confirm() error {
	if err := s.store.syncDir(); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
	}
	return nil
}

func (s *CoordinationStore) confirmRead(fromCache bool) error {
	if err := s.store.syncDirForRead(fromCache); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
	}
	return nil
}

// Current returns the latest lease record, which may have expired or finished.
// Claim uses its generation for comparison. A missing record starts at zero.
func (s *CoordinationStore) Current(goalID, taskID string) (TaskLease, error) {
	var lease TaskLease
	err := s.store.withReadOnly(taskID, func(tx checkpointTx) error {
		state, fromCache, err := s.loadAuthenticatedCached(tx, goalID, taskID)
		if err != nil {
			return err
		}
		lease = cloneTaskLease(state.Lease)
		return s.confirmRead(fromCache)
	})
	if err != nil {
		return TaskLease{}, err
	}
	return lease, nil
}

// StatusAt derives active, reclaimable, or accepted from a trusted height.
// It does not persist expiry. Current remains the latest lease record.
func (s *CoordinationStore) StatusAt(goalID, taskID string, height uint64) (string, error) {
	if height == 0 {
		return "", ErrTaskStale
	}
	var status string
	err := s.store.withReadOnly(taskID, func(tx checkpointTx) error {
		state, fromCache, err := s.loadAuthenticatedCached(tx, goalID, taskID)
		if err != nil {
			return err
		}
		status = deriveTaskStatus(state, height)
		return s.confirmRead(fromCache)
	})
	return status, err
}

// DiscoverGoal snapshots task statuses and dependency readiness for goalID at height.
// Each existing task checkpoint is locked and AEAD-authenticated on every call; the second
// return value counts cache-miss checkpoint deserializations/validations (not OS lock acquisitions;
// inspect Stats() for LockAcquisitions, CheckpointReads, AuthDecryptOps, and DirSyncOps).
func (s *CoordinationStore) DiscoverGoal(goalID string, height uint64) ([]TaskDiscovery, int, error) {
	if height == 0 {
		return nil, 0, ErrTaskStale
	}
	revs, revTaskIDs, err := s.goals.discoverPlanSnapshot(goalID)
	if err != nil {
		return nil, 0, err
	}
	totalTasks := 0
	totalGates := 0
	for _, rev := range revs {
		totalTasks += len(rev.Tasks)
		totalGates += len(rev.Gates)
	}
	var states map[string]taskCheckpoint
	var gateStates map[string]GateResolution
	cacheMissValidations := 0
	sawCheckpoint := false
	seen := make(map[string]bool, totalTasks)
	var seenGates map[string]AccordGate
	if totalGates > 0 {
		seenGates = make(map[string]AccordGate, totalGates)
	}
	tasks := make([]TaskSpec, 0, totalTasks)
	taskIDs := make([]string, 0, totalTasks)
	var gates []AccordGate
	if totalGates > 0 {
		gates = make([]AccordGate, 0, totalGates)
	}
	for ri, rev := range revs {
		for _, g := range rev.Gates {
			if _, dup := seenGates[g.ID]; dup {
				return nil, 0, ErrCorruptStore
			}
			if g.validate(goalID) != nil {
				return nil, 0, ErrCorruptStore
			}
			seenGates[g.ID] = g
			gates = append(gates, g)
		}
		var memoIDs []string
		if ri < len(revTaskIDs) {
			memoIDs = revTaskIDs[ri]
		}
		for ti, t := range rev.Tasks {
			if validateTaskGateDependencies(t.GateDependencies) != nil {
				return nil, 0, ErrCorruptStore
			}
			for _, gd := range t.GateDependencies {
				g, ok := seenGates[gd.GateID]
				if !ok {
					return nil, 0, ErrCorruptStore
				}
				if gd.RequiredPhase == AccordPhaseDecided && len(g.AllowedOptions) > 0 &&
					!slices.Contains(g.AllowedOptions, gd.OptionID) {
					return nil, 0, ErrCorruptStore
				}
			}
			var tid string
			if ti < len(memoIDs) {
				tid = memoIDs[ti]
			}
			if tid == "" {
				tid = t.ID()
			}
			if seen[tid] {
				continue
			}
			seen[tid] = true
			tasks = append(tasks, t)
			taskIDs = append(taskIDs, tid)
		}
	}
	allIDs := make([]string, 0, len(taskIDs)+len(gates))
	allIDs = append(allIDs, taskIDs...)
	var gateKeys []string
	if len(gates) > 0 {
		gateKeys = make([]string, len(gates))
		for i, g := range gates {
			gk := gateRecordKey(goalID, g.ID)
			gateKeys[i] = gk
			allIDs = append(allIDs, gk)
		}
	}
	var out []TaskDiscovery
	handled, err := s.store.withReadOnlySnapshot(allIDs, func(rows map[string]rawCheckpoint) error {
		states = make(map[string]taskCheckpoint, len(rows))
		if len(gates) > 0 {
			gateStates = make(map[string]GateResolution, len(gates))
		}
		cacheMissValidations = 0
		sawCheckpoint = false
		out = make([]TaskDiscovery, len(tasks))
		for i, t := range tasks {
			tid := taskIDs[i]
			d := TaskDiscovery{Task: t, TaskID: tid, Status: "unclaimed"}
			if raw, ok := rows[tid]; ok {
				loaded, fromCache, err := s.loadAuthenticatedCachedRawReadOnly(goalID, tid, raw)
				if err != nil {
					return err
				}
				sawCheckpoint = true
				if !fromCache {
					cacheMissValidations++
				}
				states[tid] = loaded
				d.Status = deriveTaskStatus(loaded, height)
				d.Generation = loaded.Lease.Generation
				d.LeaseUntilHeight = loaded.Lease.LeaseUntilHeight
			}
			out[i] = d
		}
		for i, g := range gates {
			gateKey := gateKeys[i]
			if raw, ok := rows[gateKey]; ok {
				loaded, fromCache, err := s.loadGateAuthenticatedCachedRaw(goalID, g.ID, g.AccordID, g.AllowedOptions, raw)
				if err != nil {
					return err
				}
				sawCheckpoint = true
				if !fromCache {
					cacheMissValidations++
				}
				gateStates[g.ID] = loaded
			}
		}
		return nil
	})
	if err != nil {
		return nil, cacheMissValidations, err
	}
	if !handled {
		states = make(map[string]taskCheckpoint, len(tasks))
		if len(gates) > 0 {
			gateStates = make(map[string]GateResolution, len(gates))
		}
		out = make([]TaskDiscovery, len(tasks))
		for i, t := range tasks {
			tid := taskIDs[i]
			d := TaskDiscovery{Task: t, TaskID: tid, Status: "unclaimed"}
			err := s.store.withReadOnly(tid, func(tx checkpointTx) error {
				loaded, fromCache, err := s.loadAuthenticatedCachedReadOnly(tx, goalID, tid)
				if errors.Is(err, ErrNotFound) {
					return nil
				}
				if err != nil {
					return err
				}
				sawCheckpoint = true
				if !fromCache {
					cacheMissValidations++
				}
				states[tid] = loaded
				d.Status = deriveTaskStatus(loaded, height)
				d.Generation = loaded.Lease.Generation
				d.LeaseUntilHeight = loaded.Lease.LeaseUntilHeight
				return nil
			})
			if err != nil {
				return nil, cacheMissValidations, err
			}
			out[i] = d
		}
		for i, g := range gates {
			gateKey := gateKeys[i]
			err := s.store.withReadOnly(gateKey, func(tx checkpointTx) error {
				loaded, fromCache, err := s.loadGateAuthenticatedCached(tx, goalID, g.ID, g.AccordID, g.AllowedOptions)
				if errors.Is(err, ErrNotFound) {
					return nil
				}
				if err != nil {
					return err
				}
				sawCheckpoint = true
				if !fromCache {
					cacheMissValidations++
				}
				gateStates[g.ID] = loaded
				return nil
			})
			if err != nil {
				return nil, cacheMissValidations, err
			}
		}
	}
	if sawCheckpoint {
		if err := s.confirmRead(cacheMissValidations == 0); err != nil {
			return nil, cacheMissValidations, err
		}
	}
	for i := range out {
		t := out[i].Task
		depIn := make([]coordcore.DiscoveryDepInput, len(t.Dependencies))
		for j, dep := range t.Dependencies {
			depState, ok := states[dep.TaskID]
			res, found := depState.Results[dep.ProtocolID]
			depIn[j] = coordcore.DiscoveryDepInput{
				StateFound: ok, TaskSeen: seen[dep.TaskID], ResultFound: ok && found,
				Matched: ok && found && res.Head == dep.Head && res.Outcome == dep.Outcome && slices.Contains(res.Artifacts, TaskArtifact{Slot: dep.Slot, Digest: dep.Digest}),
			}
		}
		planIn := make([]coordcore.DiscoveryPlannedInput, len(t.PlannedDependencies))
		for j, dep := range t.PlannedDependencies {
			depState, ok := states[dep.TaskID]
			matched, accObs, accMiss := false, false, false
			for _, res := range depState.Results {
				if res.Outcome == TaskAccepted {
					accObs = true
				}
				if res.Outcome == dep.Outcome {
					if slices.ContainsFunc(res.Artifacts, func(a TaskArtifact) bool { return a.Slot == dep.Slot }) {
						matched = true
						break
					}
					if res.Outcome == TaskAccepted {
						accMiss = true
					}
				}
			}
			planIn[j] = coordcore.DiscoveryPlannedInput{StateFound: ok, TaskSeen: seen[dep.TaskID], Matched: matched, AcceptedObserved: accObs, AcceptedMissingSlot: accMiss, WantAccepted: dep.Outcome == TaskAccepted}
		}
		gateIn := make([]coordcore.DiscoveryGateInput, len(t.GateDependencies))
		for j, dep := range t.GateDependencies {
			gateState, ok := gateStates[dep.GateID]
			_, declared := seenGates[dep.GateID]
			gateIn[j] = coordcore.DiscoveryGateInput{GateFound: ok, GateDeclared: declared, Satisfied: ok && gateSatisfiesDependency(gateState, dep)}
		}
		evalRes, evalErr := coordcore.TryEvalDiscoveryTask(depIn, planIn, gateIn)
		if evalErr != nil || !evalRes.Ok {
			return nil, cacheMissValidations, ErrCorruptStore
		}
		out[i].GatesReady, out[i].GatesMismatch = evalRes.Val.GatesReady, evalRes.Val.GatesMismatch
		out[i].DependenciesReady, out[i].DependenciesMismatch = evalRes.Val.DepsReady, evalRes.Val.DepsMismatch
	}
	return out, cacheMissValidations, nil
}

// ReadyTasks returns detached copies of all unclaimed or reclaimable tasks in
// goalID whose declared task Dependencies and AccordGate GateDependencies are
// satisfied without mismatch at height, in deterministic plan order.
func (s *CoordinationStore) ReadyTasks(goalID string, height uint64) ([]TaskSpec, error) {
	if s == nil {
		return nil, ErrTaskResult
	}
	discovered, _, err := s.DiscoverGoal(goalID, height)
	if err != nil {
		return nil, err
	}
	var ready []TaskSpec
	for _, d := range discovered {
		if (d.Status == "unclaimed" || d.Status == "reclaimable") &&
			d.DependenciesReady && !d.DependenciesMismatch {
			ready = append(ready, cloneTaskSpec(d.Task))
		}
	}
	return ready, nil
}

// Result loads a committed handoff by its attempt ID. It remains available
// after another generation has claimed the task.
func (s *CoordinationStore) Result(goalID, taskID, protocolID string) (TaskResult, error) {
	var result TaskResult
	err := s.store.withReadOnly(taskID, func(tx checkpointTx) error {
		state, fromCache, err := s.loadAuthenticatedCached(tx, goalID, taskID)
		if err != nil {
			return err
		}
		var found bool
		result, found = state.Results[protocolID]
		if !found {
			return ErrNotFound
		}
		result.Lease = cloneTaskLease(result.Lease)
		result.Artifacts = slices.Clone(result.Artifacts)
		return s.confirmRead(fromCache)
	})
	if err != nil {
		return TaskResult{}, err
	}
	return result, nil
}

func matchPlannedDependencies(planned []PlannedDependency, resolved []TaskDependency) error {
	res, err := coordcore.TryMatchPlannedDependencies(toCoordPlannedDeps(planned), toCoordTaskDeps(resolved))
	if err != nil || !res.Ok {
		return ErrTaskDependency
	}
	return nil
}

func (s *CoordinationStore) checkDependencies(task TaskSpec, resolved []TaskDependency) error {
	if err := matchPlannedDependencies(task.PlannedDependencies, resolved); err != nil {
		return err
	}
	for _, dep := range task.Dependencies {
		result, err := s.Result(task.GoalID, dep.TaskID, dep.ProtocolID)
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: %s", ErrTaskDependency, dep.Input)
		}
		if err != nil {
			return err
		}
		if result.Head != dep.Head || result.Outcome != dep.Outcome ||
			!slices.Contains(result.Artifacts, TaskArtifact{Slot: dep.Slot, Digest: dep.Digest}) {
			return fmt.Errorf("%w: %s", ErrTaskDependency, dep.Input)
		}
	}
	for _, dep := range resolved {
		result, err := s.Result(task.GoalID, dep.TaskID, dep.ProtocolID)
		if errors.Is(err, ErrNotFound) {
			return fmt.Errorf("%w: %s", ErrTaskDependency, dep.Input)
		}
		if err != nil {
			return err
		}
		if result.Head != dep.Head || result.Outcome != dep.Outcome ||
			!slices.Contains(result.Artifacts, TaskArtifact{Slot: dep.Slot, Digest: dep.Digest}) {
			return fmt.Errorf("%w: %s", ErrTaskDependency, dep.Input)
		}
	}
	return s.checkGateDependencies(task)
}

func checkAttempt(task TaskSpec, request ClaimRequest, spec ProtocolSpecV3) error {
	if spec.Version != ProtocolVersionV3 || spec.ProtocolID != request.ProtocolID ||
		request.LeaseUntilHeight < 2 || !protocolHash(request.WorkerID) {
		return ErrTaskResult
	}
	if err := spec.Validate(); err != nil {
		return ErrTaskResult
	}
	hasAuthority := false
	hasWorker := false
	for _, p := range spec.Participants {
		if p.ID() == task.Authority.ID() && slices.Equal(p.Signing, task.Authority.Signing) {
			hasAuthority = true
		}
		if p.ID() == request.WorkerID {
			hasWorker = true
		}
	}
	if !hasAuthority || !hasWorker {
		return ErrTaskResult
	}
	workerInStage := false
	for _, st := range spec.Stages {
		for _, w := range st.AllowedWorkers {
			if w != request.WorkerID {
				return ErrTaskResult
			}
			workerInStage = true
		}
	}
	if !workerInStage {
		return ErrTaskResult
	}
	if err := checkSubLeaseAttempt(request, spec); err != nil {
		return err
	}
	return nil
}

// Claim installs a lease with compare-and-swap on ExpectedGeneration. A task
// may be reclaimed when its current lease expires or ends without acceptance.
// An exact resend can recover a still-active claim.
func (s *CoordinationStore) Claim(request ClaimRequest, signature []byte, spec ProtocolSpecV3, height uint64) (TaskLease, error) {
	var lease TaskLease
	if height == 0 || request.ExpectedGeneration == ^uint64(0) || validateOperationID(request.RequestID) != nil {
		return lease, ErrTaskResult
	}
	task, err := s.goals.Task(request.GoalID, request.TaskID)
	if err != nil {
		return lease, err
	}
	if err := Verify(task.Authority, ClaimSignatureDomain, request, signature); err != nil {
		return lease, err
	}
	if err := checkAttempt(task, request, spec); err != nil {
		return lease, err
	}
	specDigest, err := spec.Digest()
	if err != nil {
		return lease, err
	}
	if err := s.checkDependencies(task, request.ResolvedDependencies); err != nil {
		return lease, err
	}
	claimHash := Hash(request)
	err = s.store.withLocked(request.TaskID, func(tx checkpointTx) error {
		state, _, err := s.loadAuthenticatedCached(tx, request.GoalID, request.TaskID)
		if errors.Is(err, ErrNotFound) {
			state = taskCheckpoint{Version: taskCheckpointVersion, Results: make(map[string]TaskResult)}
		} else if err != nil {
			return err
		}

		result, finalized := state.Results[state.Lease.ProtocolID]
		hasAnyAccepted := false
		for _, prior := range state.Results {
			if prior.Outcome == TaskAccepted {
				hasAnyAccepted = true
				break
			}
		}
		dec, derr := coordcore.TryEvalClaimTransition(
			state.Lease.Generation, state.Lease.LeaseUntilHeight, height, finalized,
			state.ClaimHash == claimHash, hasAnyAccepted, result.Outcome == TaskAccepted,
			request.ExpectedGeneration, request.LeaseUntilHeight,
		)
		if derr != nil {
			return ErrTaskResult
		}
		switch dec {
		case 1:
			lease = cloneTaskLease(state.Lease)
			return s.confirm()
		case 2:
			return ErrTaskClosed
		case 3:
			return ErrTaskStale
		case 4:
			return ErrTaskBusy
		}

		// Create the native V3 protocol record first. If the task write is
		// interrupted, a retry can reuse that exact protocol (pinned by SpecDigest).
		if _, err := s.attempts.createWithParent(tx, spec); err != nil && !errors.Is(err, ErrExists) {
			return err
		}
		idx, err := s.attempts.viewWithParent(tx, request.ProtocolID)
		if err != nil {
			return err
		}
		if idx.SpecDigest != specDigest {
			return ErrTaskResult
		}
		lease = TaskLease{
			GoalID: request.GoalID, TaskID: request.TaskID, ProtocolID: request.ProtocolID,
			WorkerID: request.WorkerID, RequestID: request.RequestID,
			Generation: request.ExpectedGeneration + 1, LeaseUntilHeight: request.LeaseUntilHeight,
			ParentLease: cloneParentLeaseRef(request.ParentLease),
			Envelope:    cloneAttenuatedEnvelope(request.Envelope),
		}
		state.Lease = cloneTaskLease(lease)
		state.ClaimHash = claimHash
		if len(request.ResolvedDependencies) > 0 {
			if state.ResolvedDeps == nil {
				state.ResolvedDeps = make(map[string][]TaskDependency)
			}
			state.ResolvedDeps[lease.ProtocolID] = slices.Clone(request.ResolvedDependencies)
		}
		s.invalidateTaskCacheLocked(request.TaskID)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, request.TaskID, state)
		if err != nil {
			return err
		}
		entry := cachedTaskCheckpoint{
			meta:        meta,
			plainDigest: plainDigest,
			state:       cloneTaskCheckpoint(state),
		}
		tx.onCommit(func() {
			s.putTaskCacheLocked(request.TaskID, entry, plainLen)
		})
		return nil
	})
	if err != nil {
		return TaskLease{}, err
	}
	return lease, nil
}

// Finalize reads the authoritative finalized native V3 protocol bundle and
// requires an explicit terminal outcome and matching terminal head.
func (s *CoordinationStore) Finalize(lease TaskLease, expectedHead string, height uint64) (TaskResult, error) {
	var result TaskResult
	if height == 0 || !protocolHash(expectedHead) {
		return result, ErrTaskStale
	}
	task, err := s.goals.Task(lease.GoalID, lease.TaskID)
	if err != nil {
		return result, err
	}
	err = s.store.withLocked(lease.TaskID, func(tx checkpointTx) error {
		state, _, err := s.loadAuthenticatedCached(tx, lease.GoalID, lease.TaskID)
		if err != nil {
			return err
		}
		if prior, found := state.Results[lease.ProtocolID]; found {
			if !TaskLeasesEqual(prior.Lease, lease) || prior.Head != expectedHead {
				return ErrTaskStale
			}
			result = prior
			result.Lease = cloneTaskLease(prior.Lease)
			result.Artifacts = slices.Clone(prior.Artifacts)
			return s.confirm()
		}
		if !TaskLeasesEqual(state.Lease, lease) || height >= lease.LeaseUntilHeight {
			return ErrTaskStale
		}
		idx, err := s.attempts.viewWithParent(tx, lease.ProtocolID)
		if err != nil {
			return err
		}
		if idx.TerminalHead == "" {
			return ErrTaskResult
		}
		if idx.TerminalHead != expectedHead {
			return ErrTaskStale
		}
		bundle, err := s.attempts.exportBundleWithParent(tx, lease.ProtocolID)
		if err != nil {
			return ErrTaskResult
		}
		result, err = taskResultV3(task, lease, bundle, expectedHead, height, state.ResolvedDeps[lease.ProtocolID])
		if err != nil {
			return err
		}
		if result.Outcome == TaskAccepted {
			for id, prior := range state.Results {
				if id != lease.ProtocolID && prior.Outcome == TaskAccepted {
					return ErrTaskClosed
				}
			}
		}
		state.Results[lease.ProtocolID] = result
		s.invalidateTaskCacheLocked(lease.TaskID)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, lease.TaskID, state)
		if err != nil {
			return err
		}
		entry := cachedTaskCheckpoint{
			meta:        meta,
			plainDigest: plainDigest,
			state:       cloneTaskCheckpoint(state),
		}
		tx.onCommit(func() {
			s.putTaskCacheLocked(lease.TaskID, entry, plainLen)
		})
		return nil
	})
	if err != nil {
		return TaskResult{}, err
	}
	return result, nil
}

func taskResultV3(task TaskSpec, lease TaskLease, bundle ProtocolV3EvidenceBundle, head string, height uint64, resolvedDeps []TaskDependency) (TaskResult, error) {
	term := bundle.Terminal
	if err := ValidateTerminalOutcome(term.Outcome, term.WorkOutcome); err != nil {
		if errors.Is(err, ErrTaskResult) {
			return TaskResult{}, err
		}
		return TaskResult{}, fmt.Errorf("%w: %w", ErrTaskResult, err)
	}
	var manifestInputs []coordcore.TaskArtifactSpec
	if term.Manifest != nil {
		manifestInputs = make([]coordcore.TaskArtifactSpec, len(term.Manifest.Inputs))
		for i, in := range term.Manifest.Inputs {
			manifestInputs[i] = coordcore.TaskArtifactSpec{Slot: in.Name, Digest: in.Ref.Digest}
		}
	}
	slots := make([]string, len(term.Artifacts))
	for i, a := range term.Artifacts {
		slots[i] = a.Slot
	}
	res, err := coordcore.TryValidateFinalizeTerminal(
		coordcore.FinalizeTerminalSpec{
			FinalizedAtHeight: term.FinalizedAtHeight, Height: height, BundleAuthority: bundle.Authority.ID(),
			TermGoalId: term.GoalID, TermTaskId: term.TaskID, TermWorkerId: term.WorkerID, TermGeneration: term.Generation,
			Outcome: string(term.Outcome), ProtocolPhase: term.ProtocolPhase, ResolutionOutcome: term.ResolutionOutcome,
			WorkOutcome: string(term.WorkOutcome), HasManifest: term.Manifest != nil, ManifestInputs: manifestInputs, ArtifactSlots: slots,
		},
		toCoordTaskLease(lease), task.Authority.ID(), task.Outputs, task.FailureOutputs,
		toCoordTaskDeps(task.Dependencies), toCoordPlannedDeps(task.PlannedDependencies), toCoordTaskDeps(resolvedDeps),
	)
	if err != nil || !res.Ok {
		if err == nil && res.Err == 2 {
			return TaskResult{}, ErrTaskDependency
		}
		if err == nil && res.Err == 3 {
			return TaskResult{}, ErrTaskStale
		}
		return TaskResult{}, ErrTaskResult
	}
	return TaskResult{Lease: cloneTaskLease(lease), Head: head, Outcome: term.Outcome, Artifacts: slices.Clone(term.Artifacts)}, nil
}

// ExportHandoffV3 exports and self-verifies a native V3 TaskHandoffV3 for a
// finalized task attempt backed by s's GoalStore and ProtocolV3Store.
func (s *CoordinationStore) ExportHandoffV3(claim TaskClaimV3, expectedHead string, sodCtx TrustedSoDContextV3) (TaskHandoffV3, error) {
	if s == nil || s.goals == nil || s.attempts == nil {
		return TaskHandoffV3{}, ErrTaskHandoffV3
	}
	task, err := s.goals.Task(claim.GoalID, claim.TaskID)
	if err != nil {
		return TaskHandoffV3{}, err
	}
	res, err := s.Result(claim.GoalID, claim.TaskID, claim.ProtocolID)
	if err != nil {
		return TaskHandoffV3{}, err
	}
	if expectedHead != "" && res.Head != expectedHead {
		return TaskHandoffV3{}, ErrTaskStale
	}
	bundle, err := s.attempts.ExportBundle(claim.ProtocolID)
	if err != nil {
		return TaskHandoffV3{}, err
	}
	return BuildTaskHandoffV3(task, claim, bundle.Spec, bundle.Transcript, bundle.Terminal, bundle.SoDProof, sodCtx)
}
