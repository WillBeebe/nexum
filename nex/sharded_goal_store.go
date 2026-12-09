package nex

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultShardCount    = 64
	MinShardCount        = 1
	MaxShardCount        = 1024
	DefaultMaxShardBytes = 8 << 20              // 8 MiB per shard (well below maxCheckpoint 16 MiB)
	MaxAllowedShardBytes = maxCheckpoint - 1024 // strictly < 16 MiB single-blob ceiling with AEAD overhead headroom
	MinAllowedShardBytes = 512                  // lower bound for bounded-size testing
	shardedMetaHeader    = "NEXSHARDM1"         // 10 bytes
	shardedSnapHeader    = "NEXSHARDS1"         // 10 bytes
	shardedLogHeader     = "NEXSHARDL1"         // 10 bytes
	shardedDomainPrefix  = "NEXSHARD1"          // AEAD AAD prefix
	shardedMaxFrameCount = 1 << 20              // safety limit on uncompacted frames per shard load
	shardedFrameHeaderSz = 4 + 8                // [uint32 payloadLen][uint64 seq]
	shardedFrameOpPut    = "put"
	shardedFrameOpDeq    = "deq"
	shardedFrameOpDone   = "done"
	shardedBinFrameMagic = "NXBF"
	shardedBinSnapMagic  = "NXBS"
)

var (
	ErrInvalidShardConfig = errors.New("nex: invalid sharded goal store configuration")
	ErrInvalidShardIndex  = errors.New("nex: shard index out of range")
	ErrShardTooLarge      = errors.New("nex: shard payload exceeds bounded limit")
)

// ShardedTaskState represents the execution lifecycle state of a task inside ShardedGoalStore.
type ShardedTaskState string

const (
	ShardedTaskPending   ShardedTaskState = "pending"
	ShardedTaskReady     ShardedTaskState = "ready"
	ShardedTaskDequeued  ShardedTaskState = "dequeued"
	ShardedTaskCompleted ShardedTaskState = "completed"
)

// ShardedTaskDep declares an upstream dependency on another task ID and required completion outcome.
type ShardedTaskDep struct {
	TaskID  string      `json:"t"`
	Outcome TaskOutcome `json:"o,omitempty"` // defaults to TaskAccepted when empty
}

// ShardedTask is a compact, shard-partitioned task record stored in ShardedGoalStore.
type ShardedTask struct {
	ID           string           `json:"id"`
	GoalID       string           `json:"g,omitempty"`
	Purpose      string           `json:"p,omitempty"`
	Scope        string           `json:"sc,omitempty"`
	Dependencies []string         `json:"d,omitempty"`
	PlannedDeps  []ShardedTaskDep `json:"pd,omitempty"`
	Spec         *TaskSpec        `json:"sp,omitempty"`
	State        ShardedTaskState `json:"st"`
	Outcome      TaskOutcome      `json:"out,omitempty"`
	ResultDigest string           `json:"rd,omitempty"`
	CreatedSeq   uint64           `json:"cs,omitempty"`
}

// ShardedTaskFromSpec adapts a full Nexum TaskSpec into a ShardedTask while preserving
// its declared Dependencies and PlannedDependencies.
func ShardedTaskFromSpec(spec TaskSpec) ShardedTask {
	cp := cloneTaskSpec(spec)
	var planned []ShardedTaskDep
	seen := make(map[string]bool, len(cp.Dependencies)+len(cp.PlannedDependencies))
	for _, dep := range cp.Dependencies {
		out := dep.Outcome
		if out == "" {
			out = TaskAccepted
		}
		key := dep.TaskID + "\x00" + string(out)
		if !seen[key] {
			seen[key] = true
			planned = append(planned, ShardedTaskDep{TaskID: dep.TaskID, Outcome: out})
		}
	}
	for _, dep := range cp.PlannedDependencies {
		out := dep.Outcome
		if out == "" {
			out = TaskAccepted
		}
		key := dep.TaskID + "\x00" + string(out)
		if !seen[key] {
			seen[key] = true
			planned = append(planned, ShardedTaskDep{TaskID: dep.TaskID, Outcome: out})
		}
	}
	return ShardedTask{
		ID:          cp.ID(),
		GoalID:      cp.GoalID,
		Purpose:     cp.Purpose,
		Scope:       cp.Scope,
		PlannedDeps: planned,
		Spec:        &cp,
		State:       ShardedTaskPending,
	}
}

// ShardedTaskCompletion specifies the terminal completion record for CompleteTasksBatch.
type ShardedTaskCompletion struct {
	TaskID       string      `json:"id"`
	Outcome      TaskOutcome `json:"out"`
	ResultDigest string      `json:"rd,omitempty"`
}

// ShardedGoalStoreConfig configures shard count and per-shard bounded payload size.
type ShardedGoalStoreConfig struct {
	// ShardCount sets the number of hash-partitioned shards (0 uses DefaultShardCount=64; valid 1..1024).
	ShardCount int
	// MaxShardBytes bounds serialized per-shard payload size (0 uses DefaultMaxShardBytes=8 MiB; valid 512..16MiB-1).
	MaxShardBytes int
	// DisableSync disables per-write directory/file fsync on local filesystem backends when true.
	DisableSync bool
}

func (c ShardedGoalStoreConfig) normalized(existingShardCount int) (ShardedGoalStoreConfig, error) {
	out := c
	if out.ShardCount == 0 {
		if existingShardCount > 0 {
			out.ShardCount = existingShardCount
		} else {
			out.ShardCount = DefaultShardCount
		}
	}
	if out.ShardCount < MinShardCount || out.ShardCount > MaxShardCount {
		return ShardedGoalStoreConfig{}, fmt.Errorf("%w: shard count %d outside [%d,%d]", ErrInvalidShardConfig, out.ShardCount, MinShardCount, MaxShardCount)
	}
	if existingShardCount > 0 && out.ShardCount != existingShardCount {
		return ShardedGoalStoreConfig{}, fmt.Errorf("%w: existing shard count %d != requested %d", ErrInvalidShardConfig, existingShardCount, out.ShardCount)
	}
	if out.MaxShardBytes == 0 {
		out.MaxShardBytes = DefaultMaxShardBytes
	}
	if out.MaxShardBytes < MinAllowedShardBytes || out.MaxShardBytes > MaxAllowedShardBytes {
		return ShardedGoalStoreConfig{}, fmt.Errorf("%w: max shard bytes %d outside [%d,%d]", ErrInvalidShardConfig, out.MaxShardBytes, MinAllowedShardBytes, MaxAllowedShardBytes)
	}
	return out, nil
}

// ShardedGoalStoreStats reports task counts, ready queue depth, per-shard sizes, and backend I/O counters.
type ShardedGoalStoreStats struct {
	ShardCount      int
	TotalTasks      int
	PendingTasks    int
	ReadyTasks      int
	DequeuedTasks   int
	CompletedTasks  int
	MaxShardBytes   int64
	TotalShardBytes int64
	AvgShardBytes   int64
	PerShardTasks   []int
	PerShardBytes   []int64
	LogAppends      int64
	Compactions     int64
	ReadOps         int64
	WriteOps        int64
}

type shardLogFrame struct {
	Version     int                     `json:"v"`
	Shard       int                     `json:"s"`
	Seq         uint64                  `json:"q"`
	Kind        string                  `json:"k"`
	Tasks       []ShardedTask           `json:"t,omitempty"`
	TaskIDs     []string                `json:"i,omitempty"`
	Completions []ShardedTaskCompletion `json:"c,omitempty"`
}

type shardSnapshot struct {
	Version      int           `json:"v"`
	Shard        int           `json:"s"`
	CompactedSeq uint64        `json:"q"`
	Tasks        []ShardedTask `json:"t,omitempty"`
}

// ShardBackend abstracts durable append-only shard log + compacted snapshot persistence
// across in-memory, AEAD-encrypted local filesystem, and SQL (SQLite/Postgres + readDB) backends.
type ShardBackend interface {
	Init(shardCount int) (actualShardCount int, err error)
	LoadShard(shard int) (snap *shardSnapshot, deltas []shardLogFrame, byteSize int64, err error)
	AppendShard(shard int, frame shardLogFrame) (newByteSize int64, err error)
	AppendBatch(frames []shardLogFrame) (newByteSizes []int64, err error)
	CompactShard(shard int, snap shardSnapshot) (newByteSize int64, err error)
	ShardByteSize(shard int) (int64, error)
	Reopen() (ShardBackend, error)
	Close() error
}

// shardForTask maps taskID deterministically to a shard in [0, shardCount) using SHA-256.
func shardForTask(taskID string, shardCount int) int {
	if shardCount <= 1 {
		return 0
	}
	sum := sha256.Sum256([]byte(taskID))
	v := binary.BigEndian.Uint64(sum[:8])
	return int(v % uint64(shardCount))
}

type readyRingQueue struct {
	buf   []string
	head  int
	count int
}

func (q *readyRingQueue) push(id string) {
	if q.count == len(q.buf) {
		newCap := 64
		if len(q.buf) > 0 {
			newCap = len(q.buf) * 2
		}
		next := make([]string, newCap)
		if q.count > 0 {
			first := len(q.buf) - q.head
			if first > q.count {
				first = q.count
			}
			copy(next, q.buf[q.head:q.head+first])
			if first < q.count {
				copy(next[first:], q.buf[:q.count-first])
			}
		}
		q.buf = next
		q.head = 0
	}
	tail := (q.head + q.count) % len(q.buf)
	q.buf[tail] = id
	q.count++
}

func (q *readyRingQueue) peekReady(n int, isReady func(string) bool) (picked []string, consumed int) {
	if n <= 0 || q.count == 0 {
		return nil, 0
	}
	capHint := n
	if capHint > q.count {
		capHint = q.count
	}
	picked = make([]string, 0, capHint)
	for i := 0; i < q.count && len(picked) < n; i++ {
		idx := (q.head + i) % len(q.buf)
		id := q.buf[idx]
		consumed++
		if isReady(id) {
			picked = append(picked, id)
		}
	}
	return picked, consumed
}

func (q *readyRingQueue) discard(consumed int) {
	if consumed <= 0 {
		return
	}
	if consumed > q.count {
		consumed = q.count
	}
	for i := 0; i < consumed; i++ {
		idx := (q.head + i) % len(q.buf)
		q.buf[idx] = ""
	}
	if len(q.buf) > 0 {
		q.head = (q.head + consumed) % len(q.buf)
	}
	q.count -= consumed
	if q.count == 0 {
		q.head = 0
	}
}

type dependentEdge struct {
	dependentID     string
	requiredOutcome TaskOutcome
}

// ShardedGoalStore distributes tasks across N hash-partitioned append-only shards
// (breaking the 16 MiB single-blob checkpoint limit) and maintains O(1) indexed
// ready queues driven by explicit in-degree and dependent adjacency lists.
type ShardedGoalStore struct {
	cfg     ShardedGoalStoreConfig
	backend ShardBackend

	writeMu sync.Mutex   // serializes mutating batches & compactions while allowing parallel shard I/O within a batch
	failed  error        // sticky error set on uncertain commit / failed rollback; cleared only via Reopen
	mu      sync.RWMutex // protects in-memory indexes & O(1) ready ring (held only for microseconds)

	tasks          map[string]*ShardedTask
	inDegree       map[string]int
	dependents     map[string][]dependentEdge
	ring           readyRingQueue
	readyCount     int
	shardIndex     []map[string]struct{}
	shardLastSeq   []uint64
	shardByteSizes []int64
	nextCreatedSeq uint64

	logAppends  atomic.Int64
	compactions atomic.Int64
	readOps     atomic.Int64
	writeOps    atomic.Int64
}

// OpenMemoryShardedGoalStore creates an in-memory ShardedGoalStore with configurable shard count and bounds.
func OpenMemoryShardedGoalStore(cfg ShardedGoalStoreConfig) (*ShardedGoalStore, error) {
	norm, err := cfg.normalized(0)
	if err != nil {
		return nil, err
	}
	backend := newMemoryShardBackend(norm.ShardCount, norm.MaxShardBytes)
	return OpenShardedGoalStore(backend, norm)
}

// OpenLocalShardedGoalStore opens or cold-reloads a per-shard AEAD-encrypted append-only
// filesystem ShardedGoalStore in dir using the 32-byte AES-256-GCM key.
func OpenLocalShardedGoalStore(dir string, key []byte, cfg ShardedGoalStoreConfig) (*ShardedGoalStore, error) {
	backend, norm, err := newLocalShardBackend(dir, key, cfg)
	if err != nil {
		return nil, err
	}
	return OpenShardedGoalStore(backend, norm)
}

// OpenSQLShardedGoalStore opens or cold-reloads a SQL-backed ShardedGoalStore
// compatible with SQLDialectSQLite and SQLDialectPostgres.
func OpenSQLShardedGoalStore(ctx context.Context, db *sql.DB, dialect SQLDialect, namespace string, key []byte, cfg ShardedGoalStoreConfig) (*ShardedGoalStore, error) {
	return OpenSQLShardedGoalStoreWithReadDB(ctx, db, nil, dialect, namespace, key, cfg)
}

// OpenSQLShardedGoalStoreWithReadDB opens or cold-reloads a SQL-backed ShardedGoalStore
// using primary write pool db and optional lock-free read-only pool readDB.
func OpenSQLShardedGoalStoreWithReadDB(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, namespace string, key []byte, cfg ShardedGoalStoreConfig) (*ShardedGoalStore, error) {
	backend, norm, err := newSQLShardBackend(ctx, db, readDB, dialect, namespace, key, cfg)
	if err != nil {
		return nil, err
	}
	return OpenShardedGoalStore(backend, norm)
}

// SetReadDB configures an optional lock-free read-only SQL pool on a SQL-backed
// ShardedGoalStore. Passing nil disables readDB and routes reads to db. Safe no-op on non-SQL stores.
func (s *ShardedGoalStore) SetReadDB(readDB *sql.DB) {
	if s == nil || s.backend == nil {
		return
	}
	if sb, ok := s.backend.(*sqlShardBackend); ok {
		sb.store.SetReadDB(readDB)
	}
}

// OpenShardedGoalStore initializes a ShardedGoalStore over any ShardBackend and cold-loads
// existing snapshots and append-only shard logs into the indexed ready queue.
func OpenShardedGoalStore(backend ShardBackend, cfg ShardedGoalStoreConfig) (*ShardedGoalStore, error) {
	if backend == nil {
		return nil, ErrInvalidShardConfig
	}
	norm, err := cfg.normalized(0)
	if err != nil {
		return nil, err
	}
	actualCount, err := backend.Init(norm.ShardCount)
	if err != nil {
		return nil, err
	}
	norm, err = cfg.normalized(actualCount)
	if err != nil {
		return nil, err
	}
	s := &ShardedGoalStore{
		cfg:            norm,
		backend:        backend,
		tasks:          make(map[string]*ShardedTask),
		inDegree:       make(map[string]int),
		dependents:     make(map[string][]dependentEdge),
		shardIndex:     make([]map[string]struct{}, norm.ShardCount),
		shardLastSeq:   make([]uint64, norm.ShardCount),
		shardByteSizes: make([]int64, norm.ShardCount),
	}
	for i := 0; i < norm.ShardCount; i++ {
		s.shardIndex[i] = make(map[string]struct{})
	}
	if err := s.coldLoadAll(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *ShardedGoalStore) coldLoadAll() error {
	n := s.cfg.ShardCount
	type shardLoadResult struct {
		tasks   map[string]*ShardedTask
		lastSeq uint64
		bytes   int64
	}
	loaded := make([]shardLoadResult, n)
	err := runParallelOrdered(n, 0, func(shard int) error {
		snap, deltas, byteSize, err := s.backend.LoadShard(shard)
		if err != nil {
			return err
		}
		shardTasks, lastSeq, err := replayShardData(shard, n, snap, deltas)
		if err != nil {
			return err
		}
		loaded[shard] = shardLoadResult{
			tasks:   shardTasks,
			lastSeq: lastSeq,
			bytes:   byteSize,
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.readOps.Add(int64(n))

	totalTasks := 0
	for i := 0; i < n; i++ {
		totalTasks += len(loaded[i].tasks)
	}
	s.tasks = make(map[string]*ShardedTask, totalTasks)
	var maxCreatedSeq uint64
	for shard := 0; shard < n; shard++ {
		res := loaded[shard]
		s.shardLastSeq[shard] = res.lastSeq
		s.shardByteSizes[shard] = res.bytes
		s.shardIndex[shard] = make(map[string]struct{}, len(res.tasks))
		for id, task := range res.tasks {
			if _, dup := s.tasks[id]; dup {
				return ErrCorruptStore
			}
			s.tasks[id] = task
			s.shardIndex[shard][id] = struct{}{}
			if task.CreatedSeq > maxCreatedSeq {
				maxCreatedSeq = task.CreatedSeq
			}
		}
	}
	s.nextCreatedSeq = maxCreatedSeq
	s.rebuildDAGIndexLocked()
	return nil
}

func replayShardData(shard, shardCount int, snap *shardSnapshot, deltas []shardLogFrame) (map[string]*ShardedTask, uint64, error) {
	tasks := make(map[string]*ShardedTask)
	var lastSeq uint64
	if snap != nil {
		if snap.Version != 1 || snap.Shard != shard {
			return nil, 0, ErrCorruptStore
		}
		lastSeq = snap.CompactedSeq
		tasks = make(map[string]*ShardedTask, len(snap.Tasks))
		for i := range snap.Tasks {
			t := snap.Tasks[i]
			if shardForTask(t.ID, shardCount) != shard {
				return nil, 0, ErrCorruptStore
			}
			if _, dup := tasks[t.ID]; dup {
				return nil, 0, ErrCorruptStore
			}
			tasks[t.ID] = &t
		}
	}
	for _, f := range deltas {
		if f.Version != 1 || f.Shard != shard {
			return nil, 0, ErrCorruptStore
		}
		if snap != nil && f.Seq <= snap.CompactedSeq {
			continue
		}
		if f.Seq != lastSeq+1 {
			return nil, 0, ErrCorruptStore
		}
		lastSeq = f.Seq
		switch f.Kind {
		case shardedFrameOpPut:
			for i := range f.Tasks {
				t := f.Tasks[i]
				if shardForTask(t.ID, shardCount) != shard {
					return nil, 0, ErrCorruptStore
				}
				if _, dup := tasks[t.ID]; dup {
					return nil, 0, ErrCorruptStore
				}
				tasks[t.ID] = &t
			}
		case shardedFrameOpDeq:
			for _, id := range f.TaskIDs {
				t, ok := tasks[id]
				if !ok || t.State == ShardedTaskCompleted {
					return nil, 0, ErrCorruptStore
				}
				t.State = ShardedTaskDequeued
			}
		case shardedFrameOpDone:
			for _, c := range f.Completions {
				t, ok := tasks[c.TaskID]
				if !ok || t.State == ShardedTaskCompleted {
					return nil, 0, ErrCorruptStore
				}
				t.State = ShardedTaskCompleted
				t.Outcome = c.Outcome
				t.ResultDigest = c.ResultDigest
			}
		default:
			return nil, 0, ErrCorruptStore
		}
	}
	return tasks, lastSeq, nil
}

func (s *ShardedGoalStore) rebuildDAGIndexLocked() {
	s.inDegree = make(map[string]int, len(s.tasks))
	s.dependents = make(map[string][]dependentEdge)
	s.ring = readyRingQueue{}
	s.readyCount = 0

	readyTasks := make([]*ShardedTask, 0)
	for id, t := range s.tasks {
		if t.State == ShardedTaskCompleted {
			continue
		}
		unsatisfied := 0
		if len(t.PlannedDeps) == 0 && len(t.Dependencies) == 1 {
			depID := t.Dependencies[0]
			up, ok := s.tasks[depID]
			if ok && up.State == ShardedTaskCompleted {
				if up.Outcome != TaskAccepted {
					unsatisfied = 1
				}
			} else {
				unsatisfied = 1
				s.dependents[depID] = append(s.dependents[depID], dependentEdge{
					dependentID:     id,
					requiredOutcome: TaskAccepted,
				})
			}
		} else if len(t.PlannedDeps) > 0 || len(t.Dependencies) > 1 {
			deps := normalizedTaskDeps(*t)
			for _, dep := range deps {
				up, ok := s.tasks[dep.TaskID]
				if ok && up.State == ShardedTaskCompleted {
					if up.Outcome == dep.Outcome {
						continue
					}
					unsatisfied++
					continue
				}
				unsatisfied++
				s.dependents[dep.TaskID] = append(s.dependents[dep.TaskID], dependentEdge{
					dependentID:     id,
					requiredOutcome: dep.Outcome,
				})
			}
		}
		s.inDegree[id] = unsatisfied
		if t.State == ShardedTaskDequeued {
			continue
		}
		if unsatisfied == 0 {
			t.State = ShardedTaskReady
			readyTasks = append(readyTasks, t)
		} else {
			t.State = ShardedTaskPending
		}
	}

	sort.Slice(readyTasks, func(i, j int) bool {
		if readyTasks[i].CreatedSeq != readyTasks[j].CreatedSeq {
			return readyTasks[i].CreatedSeq < readyTasks[j].CreatedSeq
		}
		return readyTasks[i].ID < readyTasks[j].ID
	})
	for _, t := range readyTasks {
		s.ring.push(t.ID)
		s.readyCount++
	}
}

// ShardCount returns the configured number of shards.
func (s *ShardedGoalStore) ShardCount() int {
	if s == nil {
		return 0
	}
	return s.cfg.ShardCount
}

// ShardForTask returns the deterministic SHA-256 shard index for taskID.
func (s *ShardedGoalStore) ShardForTask(taskID string) int {
	if s == nil {
		return 0
	}
	return shardForTask(taskID, s.cfg.ShardCount)
}

// ReadyCount returns the exact count of currently ready (zero-in-degree, un-dequeued) tasks in O(1).
func (s *ShardedGoalStore) ReadyCount() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readyCount
}

// TaskCount returns the total number of stored tasks in O(1).
func (s *ShardedGoalStore) TaskCount() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.tasks)
}

// InDegree returns the current unsatisfied dependency count for taskID in O(1).
func (s *ShardedGoalStore) InDegree(taskID string) (int, bool) {
	if s == nil {
		return 0, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[taskID]
	if !ok {
		return 0, false
	}
	if t.State == ShardedTaskCompleted {
		return 0, true
	}
	return s.inDegree[taskID], true
}

// GetTask returns a detached copy of taskID from the store index in O(1).
func (s *ShardedGoalStore) GetTask(taskID string) (ShardedTask, error) {
	if s == nil {
		return ShardedTask{}, ErrInvalidShardConfig
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tasks[taskID]
	if !ok {
		return ShardedTask{}, ErrNotFound
	}
	return cloneShardedTask(*t), nil
}

type readOnlyShardLoader interface {
	loadShardReadOnly(shard int) (*shardSnapshot, []shardLogFrame, int64, error)
}

// ReadShard cold-reads all tasks stored in shard directly from the ShardBackend
// (executing lock-free on readDB when configured on SQL backends without mutating
// writer byte-size accounting).
func (s *ShardedGoalStore) ReadShard(shard int) ([]ShardedTask, error) {
	if s == nil || shard < 0 || shard >= s.cfg.ShardCount {
		return nil, ErrInvalidShardIndex
	}
	var (
		snap   *shardSnapshot
		deltas []shardLogFrame
		err    error
	)
	if ro, ok := s.backend.(readOnlyShardLoader); ok {
		snap, deltas, _, err = ro.loadShardReadOnly(shard)
	} else {
		snap, deltas, _, err = s.backend.LoadShard(shard)
	}
	if err != nil {
		return nil, err
	}
	s.readOps.Add(1)
	tasks, _, err := replayShardData(shard, s.cfg.ShardCount, snap, deltas)
	if err != nil {
		return nil, err
	}
	out := make([]ShardedTask, 0, len(tasks))
	for _, t := range tasks {
		out = append(out, cloneShardedTask(*t))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedSeq != out[j].CreatedSeq {
			return out[i].CreatedSeq < out[j].CreatedSeq
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// PutTask inserts a single task into its deterministic shard and updates dependency indices.
func (s *ShardedGoalStore) PutTask(task ShardedTask) error {
	return s.PutTasksBatch([]ShardedTask{task})
}

// PutTasksBatch validates and ingests a batch of tasks across their SHA-256 shards in parallel,
// maintaining explicit inDegree/dependents adjacency lists and pushing zero-in-degree tasks to
// the O(1) ready queue without scanning existing tasks.
func (s *ShardedGoalStore) PutTasksBatch(tasks []ShardedTask) error {
	if s == nil {
		return ErrInvalidShardConfig
	}
	if len(tasks) == 0 {
		return nil
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.failed != nil {
		return s.failed
	}

	s.mu.RLock()
	batchMap := make(map[string]*ShardedTask, len(tasks))
	batchIdx := make(map[string]int, len(tasks))
	cloned := make([]ShardedTask, len(tasks))
	seqCursor := s.nextCreatedSeq
	for i, raw := range tasks {
		if err := validateShardedTaskInput(raw); err != nil {
			s.mu.RUnlock()
			return err
		}
		if _, exists := s.tasks[raw.ID]; exists {
			s.mu.RUnlock()
			return ErrExists
		}
		if _, dup := batchMap[raw.ID]; dup {
			s.mu.RUnlock()
			return ErrExists
		}
		cp := cloneShardedTask(raw)
		seqCursor++
		cp.CreatedSeq = seqCursor
		cp.Outcome = ""
		cp.ResultDigest = ""
		cp.State = ShardedTaskPending
		cloned[i] = cp
		batchMap[cp.ID] = &cloned[i]
		batchIdx[cp.ID] = i
	}

	// Reject in-batch dependency cycles in O(batch + batch_edges) without scanning s.tasks.
	if hasInBatchCycle(cloned, batchIdx) {
		s.mu.RUnlock()
		return ErrTaskSpec
	}

	inDegrees := make(map[string]int, len(cloned))
	newEdges := make(map[string][]dependentEdge)
	byShard := make(map[int][]ShardedTask)
	for i := range cloned {
		t := &cloned[i]
		unsatisfied := 0
		if len(t.PlannedDeps) == 0 && len(t.Dependencies) == 1 {
			depID := t.Dependencies[0]
			up, ok := s.tasks[depID]
			if !ok {
				up = batchMap[depID]
			}
			if up != nil && up.State == ShardedTaskCompleted {
				if up.Outcome != TaskAccepted {
					unsatisfied = 1
				}
			} else {
				unsatisfied = 1
				newEdges[depID] = append(newEdges[depID], dependentEdge{
					dependentID:     t.ID,
					requiredOutcome: TaskAccepted,
				})
			}
		} else if len(t.PlannedDeps) > 0 || len(t.Dependencies) > 1 {
			deps := normalizedTaskDeps(*t)
			for _, dep := range deps {
				up, ok := s.tasks[dep.TaskID]
				if !ok {
					up = batchMap[dep.TaskID]
				}
				if up != nil && up.State == ShardedTaskCompleted {
					if up.Outcome == dep.Outcome {
						continue
					}
					unsatisfied++
					continue
				}
				unsatisfied++
				newEdges[dep.TaskID] = append(newEdges[dep.TaskID], dependentEdge{
					dependentID:     t.ID,
					requiredOutcome: dep.Outcome,
				})
			}
		}
		inDegrees[t.ID] = unsatisfied
		if unsatisfied == 0 {
			t.State = ShardedTaskReady
		} else {
			t.State = ShardedTaskPending
		}
		shard := shardForTask(t.ID, s.cfg.ShardCount)
		byShard[shard] = append(byShard[shard], *t)
	}

	frames := make([]shardLogFrame, 0, len(byShard))
	for shard, shardTasks := range byShard {
		frames = append(frames, shardLogFrame{
			Version: 1,
			Shard:   shard,
			Seq:     s.shardLastSeq[shard] + 1,
			Kind:    shardedFrameOpPut,
			Tasks:   shardTasks,
		})
	}
	s.mu.RUnlock()

	if err := s.appendBatchAtomic(frames); err != nil {
		return err
	}

	s.mu.Lock()
	for i := range cloned {
		cp := cloned[i]
		s.tasks[cp.ID] = &cp
		shard := shardForTask(cp.ID, s.cfg.ShardCount)
		s.shardIndex[shard][cp.ID] = struct{}{}
		deg := inDegrees[cp.ID]
		s.inDegree[cp.ID] = deg
		if deg == 0 {
			s.ring.push(cp.ID)
			s.readyCount++
		}
	}
	for upID, edges := range newEdges {
		s.dependents[upID] = append(s.dependents[upID], edges...)
	}
	s.nextCreatedSeq = seqCursor
	s.mu.Unlock()
	return nil
}

// ReadyDequeue pops one ready task in O(1) amortized time and persists its dequeued state.
func (s *ShardedGoalStore) ReadyDequeue() (ShardedTask, bool, error) {
	batch, err := s.ReadyBatch(1)
	if err != nil {
		return ShardedTask{}, false, err
	}
	if len(batch) == 0 {
		return ShardedTask{}, false, nil
	}
	return batch[0], true, nil
}

// ReadyBatch pops up to n ready tasks in O(1) amortized time per task without scanning
// non-ready tasks, persists dequeued markers across touched shards, and returns detached copies.
func (s *ShardedGoalStore) ReadyBatch(n int) ([]ShardedTask, error) {
	if s == nil {
		return nil, ErrInvalidShardConfig
	}
	if n <= 0 {
		return nil, nil
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.failed != nil {
		return nil, s.failed
	}

	s.mu.RLock()
	pickedIDs, consumed := s.ring.peekReady(n, func(id string) bool {
		t, ok := s.tasks[id]
		return ok && t.State == ShardedTaskReady
	})
	if len(pickedIDs) == 0 {
		s.mu.RUnlock()
		if consumed > 0 {
			s.mu.Lock()
			s.ring.discard(consumed)
			s.mu.Unlock()
		}
		return nil, nil
	}

	byShard := make(map[int][]string)
	out := make([]ShardedTask, len(pickedIDs))
	for i, id := range pickedIDs {
		t := s.tasks[id]
		cp := cloneShardedTask(*t)
		cp.State = ShardedTaskDequeued
		out[i] = cp
		shard := shardForTask(id, s.cfg.ShardCount)
		byShard[shard] = append(byShard[shard], id)
	}

	frames := make([]shardLogFrame, 0, len(byShard))
	for shard, ids := range byShard {
		frames = append(frames, shardLogFrame{
			Version: 1,
			Shard:   shard,
			Seq:     s.shardLastSeq[shard] + 1,
			Kind:    shardedFrameOpDeq,
			TaskIDs: ids,
		})
	}
	s.mu.RUnlock()

	if err := s.appendBatchAtomic(frames); err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.ring.discard(consumed)
	for _, id := range pickedIDs {
		if t, ok := s.tasks[id]; ok && t.State == ShardedTaskReady {
			t.State = ShardedTaskDequeued
			s.readyCount--
		}
	}
	s.mu.Unlock()
	return out, nil
}

// CompleteTask marks taskID completed with outcome and optional resultDigest, persists to
// its owning shard, and decrements dependent in-degrees in O(out-degree), pushing newly
// satisfied dependents onto the O(1) ready queue.
func (s *ShardedGoalStore) CompleteTask(taskID string, outcome TaskOutcome, resultDigest string) ([]string, error) {
	return s.CompleteTasksBatch([]ShardedTaskCompletion{{
		TaskID:       taskID,
		Outcome:      outcome,
		ResultDigest: resultDigest,
	}})
}

// CompleteTasksBatch validates and completes a batch of tasks across touched shards,
// propagating dependency decrements in O(sum(out-degree)) and returning newly ready task IDs.
func (s *ShardedGoalStore) CompleteTasksBatch(completions []ShardedTaskCompletion) ([]string, error) {
	if s == nil {
		return nil, ErrInvalidShardConfig
	}
	if len(completions) == 0 {
		return nil, nil
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.failed != nil {
		return nil, s.failed
	}

	s.mu.RLock()
	seen := make(map[string]bool, len(completions))
	byShard := make(map[int][]ShardedTaskCompletion)
	for _, c := range completions {
		if !validTaskOutcome(c.Outcome) || len(c.ResultDigest) > 4096 || !validUTF8NoControl(c.ResultDigest) {
			s.mu.RUnlock()
			return nil, ErrTaskSpec
		}
		if seen[c.TaskID] {
			s.mu.RUnlock()
			return nil, ErrTaskClosed
		}
		seen[c.TaskID] = true
		t, ok := s.tasks[c.TaskID]
		if !ok {
			s.mu.RUnlock()
			return nil, ErrNotFound
		}
		if t.State == ShardedTaskCompleted {
			s.mu.RUnlock()
			return nil, ErrTaskClosed
		}
		if s.inDegree[c.TaskID] > 0 {
			s.mu.RUnlock()
			return nil, ErrTaskDependency
		}
		shard := shardForTask(c.TaskID, s.cfg.ShardCount)
		byShard[shard] = append(byShard[shard], c)
	}

	frames := make([]shardLogFrame, 0, len(byShard))
	for shard, items := range byShard {
		frames = append(frames, shardLogFrame{
			Version:     1,
			Shard:       shard,
			Seq:         s.shardLastSeq[shard] + 1,
			Kind:        shardedFrameOpDone,
			Completions: items,
		})
	}
	s.mu.RUnlock()

	if err := s.appendBatchAtomic(frames); err != nil {
		return nil, err
	}

	s.mu.Lock()
	var newlyReady []string
	for _, c := range completions {
		t := s.tasks[c.TaskID]
		if t.State == ShardedTaskReady {
			s.readyCount--
		}
		t.State = ShardedTaskCompleted
		t.Outcome = c.Outcome
		t.ResultDigest = c.ResultDigest
		delete(s.inDegree, c.TaskID)

		edges := s.dependents[c.TaskID]
		delete(s.dependents, c.TaskID)
		for _, edge := range edges {
			if edge.requiredOutcome != c.Outcome {
				continue
			}
			depTask, ok := s.tasks[edge.dependentID]
			if !ok || depTask.State == ShardedTaskCompleted {
				continue
			}
			deg := s.inDegree[edge.dependentID]
			if deg > 0 {
				deg--
				s.inDegree[edge.dependentID] = deg
			}
			if deg == 0 && depTask.State == ShardedTaskPending {
				depTask.State = ShardedTaskReady
				s.ring.push(edge.dependentID)
				s.readyCount++
				newlyReady = append(newlyReady, edge.dependentID)
			}
		}
	}
	s.mu.Unlock()
	return newlyReady, nil
}

func (s *ShardedGoalStore) appendBatchAtomic(frames []shardLogFrame) error {
	if len(frames) == 0 {
		return nil
	}
	sort.Slice(frames, func(i, j int) bool {
		return frames[i].Shard < frames[j].Shard
	})
	newSizes, err := s.backend.AppendBatch(frames)
	if err != nil {
		if errors.Is(err, ErrCommitUncertain) {
			s.failed = err
		}
		return err
	}
	if len(newSizes) != len(frames) {
		return ErrCorruptStore
	}
	s.logAppends.Add(int64(len(frames)))
	s.writeOps.Add(int64(len(frames)))

	s.mu.Lock()
	for i, f := range frames {
		s.shardLastSeq[f.Shard] = f.Seq
		s.shardByteSizes[f.Shard] = newSizes[i]
	}
	s.mu.Unlock()
	return nil
}

// CompactShard compacts a single shard's append-only log into a bounded snapshot
// in O(tasks_in_shard) without scanning other shards.
func (s *ShardedGoalStore) CompactShard(shard int) error {
	if s == nil {
		return ErrInvalidShardConfig
	}
	if shard < 0 || shard >= s.cfg.ShardCount {
		return ErrInvalidShardIndex
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.failed != nil {
		return s.failed
	}

	s.mu.RLock()
	snap := s.buildShardSnapshotLocked(shard)
	s.mu.RUnlock()

	newSize, err := s.backend.CompactShard(shard, snap)
	if err != nil {
		return err
	}
	s.compactions.Add(1)
	s.writeOps.Add(1)

	s.mu.Lock()
	s.shardByteSizes[shard] = newSize
	s.mu.Unlock()
	return nil
}

// CompactAll compacts all shards in parallel, trimming append-only logs into bounded snapshots.
func (s *ShardedGoalStore) CompactAll() error {
	if s == nil {
		return ErrInvalidShardConfig
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.failed != nil {
		return s.failed
	}

	n := s.cfg.ShardCount
	snaps := make([]shardSnapshot, n)
	s.mu.RLock()
	for shard := 0; shard < n; shard++ {
		snaps[shard] = s.buildShardSnapshotLocked(shard)
	}
	s.mu.RUnlock()

	newSizes := make([]int64, n)
	if lb, ok := s.backend.(*localShardBackend); ok {
		err := runParallelOrdered(n, 0, func(shard int) error {
			sz, err := lb.compactShardNoDirSync(shard, snaps[shard])
			if err != nil {
				return err
			}
			newSizes[shard] = sz
			return nil
		})
		if err != nil {
			return err
		}
		if !lb.cfg.DisableSync {
			if err := syncDirectory(lb.dir); err != nil {
				return err
			}
		}
	} else {
		err := runParallelOrdered(n, 0, func(shard int) error {
			sz, err := s.backend.CompactShard(shard, snaps[shard])
			if err != nil {
				return err
			}
			newSizes[shard] = sz
			return nil
		})
		if err != nil {
			return err
		}
	}
	s.compactions.Add(int64(n))
	s.writeOps.Add(int64(n))

	s.mu.Lock()
	for shard := 0; shard < n; shard++ {
		s.shardByteSizes[shard] = newSizes[shard]
	}
	s.mu.Unlock()
	return nil
}

func (s *ShardedGoalStore) buildShardSnapshotLocked(shard int) shardSnapshot {
	ids := s.shardIndex[shard]
	tasks := make([]ShardedTask, 0, len(ids))
	for id := range ids {
		if t, ok := s.tasks[id]; ok {
			tasks = append(tasks, cloneShardedTask(*t))
		}
	}
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].CreatedSeq != tasks[j].CreatedSeq {
			return tasks[i].CreatedSeq < tasks[j].CreatedSeq
		}
		return tasks[i].ID < tasks[j].ID
	})
	return shardSnapshot{
		Version:      1,
		Shard:        shard,
		CompactedSeq: s.shardLastSeq[shard],
		Tasks:        tasks,
	}
}

// Reopen opens a fresh cold ShardedGoalStore instance backed by the same persistent storage,
// rebuilding all task states, dependencies, and ready queues from snapshots and logs alone.
func (s *ShardedGoalStore) Reopen() (*ShardedGoalStore, error) {
	if s == nil || s.backend == nil {
		return nil, ErrInvalidShardConfig
	}
	freshBackend, err := s.backend.Reopen()
	if err != nil {
		return nil, err
	}
	return OpenShardedGoalStore(freshBackend, s.cfg)
}

// Close releases any underlying backend resources.
func (s *ShardedGoalStore) Close() error {
	if s == nil || s.backend == nil {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.backend.Close()
}

// Stats returns a point-in-time snapshot of task state distribution, per-shard sizes, and I/O counts.
func (s *ShardedGoalStore) Stats() ShardedGoalStoreStats {
	if s == nil {
		return ShardedGoalStoreStats{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	st := ShardedGoalStoreStats{
		ShardCount:    s.cfg.ShardCount,
		TotalTasks:    len(s.tasks),
		PerShardTasks: make([]int, s.cfg.ShardCount),
		PerShardBytes: make([]int64, s.cfg.ShardCount),
		LogAppends:    s.logAppends.Load(),
		Compactions:   s.compactions.Load(),
		ReadOps:       s.readOps.Load(),
		WriteOps:      s.writeOps.Load(),
	}
	for _, t := range s.tasks {
		switch t.State {
		case ShardedTaskPending:
			st.PendingTasks++
		case ShardedTaskReady:
			st.ReadyTasks++
		case ShardedTaskDequeued:
			st.DequeuedTasks++
		case ShardedTaskCompleted:
			st.CompletedTasks++
		}
	}
	for i := 0; i < s.cfg.ShardCount; i++ {
		st.PerShardTasks[i] = len(s.shardIndex[i])
		b := s.shardByteSizes[i]
		st.PerShardBytes[i] = b
		st.TotalShardBytes += b
		if b > st.MaxShardBytes {
			st.MaxShardBytes = b
		}
	}
	if s.cfg.ShardCount > 0 {
		st.AvgShardBytes = st.TotalShardBytes / int64(s.cfg.ShardCount)
	}
	return st
}

func hasInBatchCycle(cloned []ShardedTask, batchIdx map[string]int) bool {
	if len(cloned) <= 1 {
		return false
	}
	inDeg := make([]int, len(cloned))
	adj := make([][]int, len(cloned))
	hasInternalEdge := false
	for i := range cloned {
		t := &cloned[i]
		if len(t.PlannedDeps) == 0 && len(t.Dependencies) == 1 {
			if upIdx, ok := batchIdx[t.Dependencies[0]]; ok {
				inDeg[i]++
				adj[upIdx] = append(adj[upIdx], i)
				hasInternalEdge = true
			}
			continue
		}
		if len(t.PlannedDeps) == 0 && len(t.Dependencies) == 0 {
			continue
		}
		for _, dep := range normalizedTaskDeps(*t) {
			if upIdx, ok := batchIdx[dep.TaskID]; ok {
				inDeg[i]++
				adj[upIdx] = append(adj[upIdx], i)
				hasInternalEdge = true
			}
		}
	}
	if !hasInternalEdge {
		return false
	}
	queue := make([]int, 0, len(cloned))
	for i, d := range inDeg {
		if d == 0 {
			queue = append(queue, i)
		}
	}
	visited := 0
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		visited++
		for _, v := range adj[u] {
			inDeg[v]--
			if inDeg[v] == 0 {
				queue = append(queue, v)
			}
		}
	}
	return visited != len(cloned)
}

func validateShardedTaskInput(t ShardedTask) error {
	if len(t.ID) == 0 || len(t.ID) > 256 || strings.TrimSpace(t.ID) != t.ID || !validUTF8NoControl(t.ID) {
		return ErrTaskSpec
	}
	if len(t.GoalID) > 4096 || !validUTF8NoControl(t.GoalID) ||
		len(t.Purpose) > 4096 || !validUTF8NoControl(t.Purpose) ||
		len(t.Scope) > 4096 || !validUTF8NoControl(t.Scope) {
		return ErrTaskSpec
	}
	if t.State != "" && t.State != ShardedTaskPending && t.State != ShardedTaskReady {
		return ErrTaskSpec
	}
	for _, depID := range t.Dependencies {
		if len(depID) == 0 || len(depID) > 256 || strings.TrimSpace(depID) != depID || !validUTF8NoControl(depID) || depID == t.ID {
			return ErrTaskSpec
		}
	}
	for _, dep := range t.PlannedDeps {
		if len(dep.TaskID) == 0 || len(dep.TaskID) > 256 || strings.TrimSpace(dep.TaskID) != dep.TaskID || !validUTF8NoControl(dep.TaskID) || dep.TaskID == t.ID {
			return ErrTaskSpec
		}
		if dep.Outcome != "" && !validTaskOutcome(dep.Outcome) {
			return ErrTaskSpec
		}
	}
	return nil
}

func validTaskOutcome(o TaskOutcome) bool {
	return o == TaskAccepted || o == TaskRejected || o == TaskIncomplete
}

func normalizedTaskDeps(t ShardedTask) []ShardedTaskDep {
	total := len(t.Dependencies) + len(t.PlannedDeps)
	if total == 0 {
		return nil
	}
	out := make([]ShardedTaskDep, 0, total)
	seen := make(map[string]bool, total)
	for _, id := range t.Dependencies {
		key := id + "\x00" + string(TaskAccepted)
		if !seen[key] {
			seen[key] = true
			out = append(out, ShardedTaskDep{TaskID: id, Outcome: TaskAccepted})
		}
	}
	for _, dep := range t.PlannedDeps {
		outcome := dep.Outcome
		if outcome == "" {
			outcome = TaskAccepted
		}
		key := dep.TaskID + "\x00" + string(outcome)
		if !seen[key] {
			seen[key] = true
			out = append(out, ShardedTaskDep{TaskID: dep.TaskID, Outcome: outcome})
		}
	}
	return out
}

func cloneShardedTask(t ShardedTask) ShardedTask {
	out := t
	out.Dependencies = slices.Clone(t.Dependencies)
	out.PlannedDeps = slices.Clone(t.PlannedDeps)
	if t.Spec != nil {
		sp := cloneTaskSpec(*t.Spec)
		out.Spec = &sp
	}
	return out
}

func validateBatchFrames(frames []shardLogFrame, shardCount int) error {
	if len(frames) == 0 {
		return nil
	}
	prev := -1
	for _, f := range frames {
		if f.Shard < 0 || f.Shard >= shardCount {
			return ErrInvalidShardIndex
		}
		if f.Shard <= prev {
			return ErrInvalidShardConfig
		}
		prev = f.Shard
	}
	return nil
}

// ---------------------------------------------------------------------------
// Zero-reflection binary codec for shardLogFrame and shardSnapshot
// ---------------------------------------------------------------------------

func encodeStateByte(st ShardedTaskState) (byte, error) {
	switch st {
	case ShardedTaskPending:
		return 0, nil
	case ShardedTaskReady:
		return 1, nil
	case ShardedTaskDequeued:
		return 2, nil
	case ShardedTaskCompleted:
		return 3, nil
	default:
		return 0, ErrCorruptStore
	}
}

func decodeStateByte(b byte) (ShardedTaskState, error) {
	switch b {
	case 0:
		return ShardedTaskPending, nil
	case 1:
		return ShardedTaskReady, nil
	case 2:
		return ShardedTaskDequeued, nil
	case 3:
		return ShardedTaskCompleted, nil
	default:
		return "", ErrCorruptStore
	}
}

func encodeOutcomeByte(o TaskOutcome) (byte, error) {
	switch o {
	case "":
		return 0, nil
	case TaskAccepted:
		return 1, nil
	case TaskRejected:
		return 2, nil
	case TaskIncomplete:
		return 3, nil
	default:
		return 0, ErrCorruptStore
	}
}

func decodeOutcomeByte(b byte) (TaskOutcome, error) {
	switch b {
	case 0:
		return "", nil
	case 1:
		return TaskAccepted, nil
	case 2:
		return TaskRejected, nil
	case 3:
		return TaskIncomplete, nil
	default:
		return "", ErrCorruptStore
	}
}

func appendBinString(buf []byte, s string) []byte {
	buf = binary.AppendUvarint(buf, uint64(len(s)))
	return append(buf, s...)
}

func readBinString(data []byte, pos int) (string, int, error) {
	n, read := binary.Uvarint(data[pos:])
	if read <= 0 {
		return "", pos, ErrCorruptStore
	}
	pos += read
	if n > uint64(len(data)-pos) {
		return "", pos, ErrCorruptStore
	}
	s := string(data[pos : pos+int(n)])
	return s, pos + int(n), nil
}

func appendBinTask(buf []byte, t ShardedTask) ([]byte, error) {
	stByte, err := encodeStateByte(t.State)
	if err != nil {
		return nil, err
	}
	outByte, err := encodeOutcomeByte(t.Outcome)
	if err != nil {
		return nil, err
	}
	buf = appendBinString(buf, t.ID)
	buf = appendBinString(buf, t.GoalID)
	buf = appendBinString(buf, t.Purpose)
	buf = appendBinString(buf, t.Scope)
	buf = binary.AppendUvarint(buf, uint64(len(t.Dependencies)))
	for _, d := range t.Dependencies {
		buf = appendBinString(buf, d)
	}
	buf = binary.AppendUvarint(buf, uint64(len(t.PlannedDeps)))
	for _, pd := range t.PlannedDeps {
		pdOut, err := encodeOutcomeByte(pd.Outcome)
		if err != nil {
			return nil, err
		}
		buf = appendBinString(buf, pd.TaskID)
		buf = append(buf, pdOut)
	}
	if t.Spec == nil {
		buf = append(buf, 0)
	} else {
		rawSpec, err := json.Marshal(t.Spec)
		if err != nil {
			return nil, err
		}
		buf = append(buf, 1)
		buf = binary.AppendUvarint(buf, uint64(len(rawSpec)))
		buf = append(buf, rawSpec...)
	}
	buf = append(buf, stByte, outByte)
	buf = appendBinString(buf, t.ResultDigest)
	buf = binary.AppendUvarint(buf, t.CreatedSeq)
	return buf, nil
}

func readBinTask(data []byte, pos int) (ShardedTask, int, error) {
	var t ShardedTask
	var err error
	if t.ID, pos, err = readBinString(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}
	if t.GoalID, pos, err = readBinString(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}
	if t.Purpose, pos, err = readBinString(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}
	if t.Scope, pos, err = readBinString(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}
	depCnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || depCnt > uint64(len(data)-pos) {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	pos += read
	if depCnt > 0 {
		t.Dependencies = make([]string, depCnt)
		for i := uint64(0); i < depCnt; i++ {
			if t.Dependencies[i], pos, err = readBinString(data, pos); err != nil {
				return ShardedTask{}, pos, err
			}
		}
	}
	pdCnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || pdCnt > uint64(len(data)-pos) {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	pos += read
	if pdCnt > 0 {
		t.PlannedDeps = make([]ShardedTaskDep, pdCnt)
		for i := uint64(0); i < pdCnt; i++ {
			if t.PlannedDeps[i].TaskID, pos, err = readBinString(data, pos); err != nil {
				return ShardedTask{}, pos, err
			}
			if pos >= len(data) {
				return ShardedTask{}, pos, ErrCorruptStore
			}
			if t.PlannedDeps[i].Outcome, err = decodeOutcomeByte(data[pos]); err != nil {
				return ShardedTask{}, pos, err
			}
			pos++
		}
	}
	if pos >= len(data) {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	hasSpec := data[pos]
	pos++
	switch hasSpec {
	case 0:
	case 1:
		specLen, r := binary.Uvarint(data[pos:])
		if r <= 0 {
			return ShardedTask{}, pos, ErrCorruptStore
		}
		pos += r
		if specLen > uint64(len(data)-pos) {
			return ShardedTask{}, pos, ErrCorruptStore
		}
		var sp TaskSpec
		if json.Unmarshal(data[pos:pos+int(specLen)], &sp) != nil {
			return ShardedTask{}, pos, ErrCorruptStore
		}
		pos += int(specLen)
		t.Spec = &sp
	default:
		return ShardedTask{}, pos, ErrCorruptStore
	}
	if pos+2 > len(data) {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	if t.State, err = decodeStateByte(data[pos]); err != nil {
		return ShardedTask{}, pos, err
	}
	if t.Outcome, err = decodeOutcomeByte(data[pos+1]); err != nil {
		return ShardedTask{}, pos, err
	}
	pos += 2
	if t.ResultDigest, pos, err = readBinString(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}
	cSeq, r := binary.Uvarint(data[pos:])
	if r <= 0 {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	t.CreatedSeq = cSeq
	pos += r
	return t, pos, nil
}

func encodeShardLogFrame(f shardLogFrame) ([]byte, error) {
	if f.Version != 1 || f.Shard < 0 || f.Shard > 65535 {
		return nil, ErrCorruptStore
	}
	var kindByte byte
	est := 16
	switch f.Kind {
	case shardedFrameOpPut:
		kindByte = 1
		est += len(f.Tasks) * 96
	case shardedFrameOpDeq:
		kindByte = 2
		est += len(f.TaskIDs) * 16
	case shardedFrameOpDone:
		kindByte = 3
		est += len(f.Completions) * 80
	default:
		return nil, ErrCorruptStore
	}
	buf := make([]byte, 0, est)
	buf = append(buf, shardedBinFrameMagic...)
	buf = append(buf, byte(f.Version))
	buf = binary.BigEndian.AppendUint16(buf, uint16(f.Shard))
	buf = binary.BigEndian.AppendUint64(buf, f.Seq)
	buf = append(buf, kindByte)
	switch kindByte {
	case 1:
		buf = binary.AppendUvarint(buf, uint64(len(f.Tasks)))
		for _, t := range f.Tasks {
			var err error
			if buf, err = appendBinTask(buf, t); err != nil {
				return nil, err
			}
		}
	case 2:
		buf = binary.AppendUvarint(buf, uint64(len(f.TaskIDs)))
		for _, id := range f.TaskIDs {
			buf = appendBinString(buf, id)
		}
	case 3:
		buf = binary.AppendUvarint(buf, uint64(len(f.Completions)))
		for _, c := range f.Completions {
			ob, err := encodeOutcomeByte(c.Outcome)
			if err != nil {
				return nil, err
			}
			buf = appendBinString(buf, c.TaskID)
			buf = append(buf, ob)
			buf = appendBinString(buf, c.ResultDigest)
		}
	}
	return buf, nil
}

func decodeShardLogFrame(data []byte) (shardLogFrame, error) {
	if len(data) < 16 || string(data[:4]) != shardedBinFrameMagic {
		return shardLogFrame{}, ErrCorruptStore
	}
	f := shardLogFrame{
		Version: int(data[4]),
		Shard:   int(binary.BigEndian.Uint16(data[5:7])),
		Seq:     binary.BigEndian.Uint64(data[7:15]),
	}
	if f.Version != 1 {
		return shardLogFrame{}, ErrCorruptStore
	}
	kindByte := data[15]
	pos := 16
	cnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || cnt > uint64(len(data)-pos) {
		return shardLogFrame{}, ErrCorruptStore
	}
	pos += read
	var err error
	switch kindByte {
	case 1:
		f.Kind = shardedFrameOpPut
		if cnt > 0 {
			f.Tasks = make([]ShardedTask, cnt)
			for i := uint64(0); i < cnt; i++ {
				if f.Tasks[i], pos, err = readBinTask(data, pos); err != nil {
					return shardLogFrame{}, err
				}
			}
		}
	case 2:
		f.Kind = shardedFrameOpDeq
		if cnt > 0 {
			f.TaskIDs = make([]string, cnt)
			for i := uint64(0); i < cnt; i++ {
				if f.TaskIDs[i], pos, err = readBinString(data, pos); err != nil {
					return shardLogFrame{}, err
				}
			}
		}
	case 3:
		f.Kind = shardedFrameOpDone
		if cnt > 0 {
			f.Completions = make([]ShardedTaskCompletion, cnt)
			for i := uint64(0); i < cnt; i++ {
				if f.Completions[i].TaskID, pos, err = readBinString(data, pos); err != nil {
					return shardLogFrame{}, err
				}
				if pos >= len(data) {
					return shardLogFrame{}, ErrCorruptStore
				}
				if f.Completions[i].Outcome, err = decodeOutcomeByte(data[pos]); err != nil {
					return shardLogFrame{}, err
				}
				pos++
				if f.Completions[i].ResultDigest, pos, err = readBinString(data, pos); err != nil {
					return shardLogFrame{}, err
				}
			}
		}
	default:
		return shardLogFrame{}, ErrCorruptStore
	}
	if pos != len(data) {
		return shardLogFrame{}, ErrCorruptStore
	}
	return f, nil
}

func encodeShardSnapshot(snap shardSnapshot) ([]byte, error) {
	if snap.Version != 1 || snap.Shard < 0 || snap.Shard > 65535 {
		return nil, ErrCorruptStore
	}
	buf := make([]byte, 0, 20+len(snap.Tasks)*96)
	buf = append(buf, shardedBinSnapMagic...)
	buf = append(buf, byte(snap.Version))
	buf = binary.BigEndian.AppendUint16(buf, uint16(snap.Shard))
	buf = binary.BigEndian.AppendUint64(buf, snap.CompactedSeq)
	buf = binary.AppendUvarint(buf, uint64(len(snap.Tasks)))
	for _, t := range snap.Tasks {
		var err error
		if buf, err = appendBinTask(buf, t); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func decodeShardSnapshot(data []byte) (shardSnapshot, error) {
	if len(data) < 16 || string(data[:4]) != shardedBinSnapMagic {
		return shardSnapshot{}, ErrCorruptStore
	}
	snap := shardSnapshot{
		Version:      int(data[4]),
		Shard:        int(binary.BigEndian.Uint16(data[5:7])),
		CompactedSeq: binary.BigEndian.Uint64(data[7:15]),
	}
	if snap.Version != 1 {
		return shardSnapshot{}, ErrCorruptStore
	}
	pos := 15
	cnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || cnt > uint64(len(data)-pos) {
		return shardSnapshot{}, ErrCorruptStore
	}
	pos += read
	if cnt > 0 {
		snap.Tasks = make([]ShardedTask, cnt)
		var err error
		for i := uint64(0); i < cnt; i++ {
			if snap.Tasks[i], pos, err = readBinTask(data, pos); err != nil {
				return shardSnapshot{}, err
			}
		}
	}
	if pos != len(data) {
		return shardSnapshot{}, ErrCorruptStore
	}
	return snap, nil
}

// ---------------------------------------------------------------------------
// Backend 1: In-Memory Append-Only Shards
// ---------------------------------------------------------------------------

type memShardStorage struct {
	mu            sync.Mutex
	shardCount    int
	maxShardBytes int
	snaps         []*shardSnapshot
	snapBytes     []int64
	logs          [][]shardLogFrame
	logBytes      []int64
}

type memoryShardBackend struct {
	storage *memShardStorage
}

func newMemoryShardBackend(shardCount, maxShardBytes int) *memoryShardBackend {
	return &memoryShardBackend{
		storage: &memShardStorage{
			shardCount:    shardCount,
			maxShardBytes: maxShardBytes,
			snaps:         make([]*shardSnapshot, shardCount),
			snapBytes:     make([]int64, shardCount),
			logs:          make([][]shardLogFrame, shardCount),
			logBytes:      make([]int64, shardCount),
		},
	}
}

func (b *memoryShardBackend) Init(shardCount int) (int, error) {
	b.storage.mu.Lock()
	defer b.storage.mu.Unlock()
	if b.storage.shardCount != shardCount {
		return 0, fmt.Errorf("%w: memory shard count %d != %d", ErrInvalidShardConfig, b.storage.shardCount, shardCount)
	}
	return b.storage.shardCount, nil
}

func (b *memoryShardBackend) LoadShard(shard int) (*shardSnapshot, []shardLogFrame, int64, error) {
	b.storage.mu.Lock()
	defer b.storage.mu.Unlock()
	if shard < 0 || shard >= b.storage.shardCount {
		return nil, nil, 0, ErrInvalidShardIndex
	}
	var snapCopy *shardSnapshot
	if b.storage.snaps[shard] != nil {
		cp := *b.storage.snaps[shard]
		cp.Tasks = make([]ShardedTask, len(b.storage.snaps[shard].Tasks))
		for i, t := range b.storage.snaps[shard].Tasks {
			cp.Tasks[i] = cloneShardedTask(t)
		}
		snapCopy = &cp
	}
	deltas := cloneLogFrames(b.storage.logs[shard])
	return snapCopy, deltas, b.storage.snapBytes[shard] + b.storage.logBytes[shard], nil
}

func (b *memoryShardBackend) AppendShard(shard int, frame shardLogFrame) (int64, error) {
	if frame.Shard != shard {
		frame.Shard = shard
	}
	sizes, err := b.AppendBatch([]shardLogFrame{frame})
	if err != nil {
		return 0, err
	}
	return sizes[0], nil
}

func (b *memoryShardBackend) AppendBatch(frames []shardLogFrame) ([]int64, error) {
	if len(frames) == 0 {
		return nil, nil
	}
	if err := validateBatchFrames(frames, b.storage.shardCount); err != nil {
		return nil, err
	}
	frameLens := make([]int64, len(frames))
	for i, frame := range frames {
		raw, err := encodeShardLogFrame(frame)
		if err != nil {
			return nil, err
		}
		frameLens[i] = int64(len(raw) + shardedFrameHeaderSz)
	}

	b.storage.mu.Lock()
	defer b.storage.mu.Unlock()
	for i, frame := range frames {
		projected := b.storage.snapBytes[frame.Shard] + b.storage.logBytes[frame.Shard] + frameLens[i]
		if projected > int64(b.storage.maxShardBytes) {
			return nil, fmt.Errorf("%w: shard %d would exceed %d bytes (%d)", ErrShardTooLarge, frame.Shard, b.storage.maxShardBytes, projected)
		}
	}
	newSizes := make([]int64, len(frames))
	for i, frame := range frames {
		b.storage.logs[frame.Shard] = append(b.storage.logs[frame.Shard], cloneLogFrame(frame))
		b.storage.logBytes[frame.Shard] += frameLens[i]
		newSizes[i] = b.storage.snapBytes[frame.Shard] + b.storage.logBytes[frame.Shard]
	}
	return newSizes, nil
}

func (b *memoryShardBackend) CompactShard(shard int, snap shardSnapshot) (int64, error) {
	raw, err := encodeShardSnapshot(snap)
	if err != nil {
		return 0, err
	}
	snapLen := int64(len(raw))

	b.storage.mu.Lock()
	defer b.storage.mu.Unlock()
	if shard < 0 || shard >= b.storage.shardCount {
		return 0, ErrInvalidShardIndex
	}
	if snapLen > int64(b.storage.maxShardBytes) {
		return 0, fmt.Errorf("%w: compacted shard %d exceeds %d bytes (%d)", ErrShardTooLarge, shard, b.storage.maxShardBytes, snapLen)
	}
	cp := snap
	cp.Tasks = make([]ShardedTask, len(snap.Tasks))
	for i, t := range snap.Tasks {
		cp.Tasks[i] = cloneShardedTask(t)
	}
	b.storage.snaps[shard] = &cp
	b.storage.snapBytes[shard] = snapLen
	b.storage.logs[shard] = nil
	b.storage.logBytes[shard] = 0
	return snapLen, nil
}

func (b *memoryShardBackend) ShardByteSize(shard int) (int64, error) {
	b.storage.mu.Lock()
	defer b.storage.mu.Unlock()
	if shard < 0 || shard >= b.storage.shardCount {
		return 0, ErrInvalidShardIndex
	}
	return b.storage.snapBytes[shard] + b.storage.logBytes[shard], nil
}

func (b *memoryShardBackend) Reopen() (ShardBackend, error) {
	return &memoryShardBackend{storage: b.storage}, nil
}

func (b *memoryShardBackend) Close() error { return nil }

func cloneLogFrame(f shardLogFrame) shardLogFrame {
	out := f
	if f.Tasks != nil {
		out.Tasks = make([]ShardedTask, len(f.Tasks))
		for i, t := range f.Tasks {
			out.Tasks[i] = cloneShardedTask(t)
		}
	}
	out.TaskIDs = slices.Clone(f.TaskIDs)
	out.Completions = slices.Clone(f.Completions)
	return out
}

func cloneLogFrames(frames []shardLogFrame) []shardLogFrame {
	if len(frames) == 0 {
		return nil
	}
	out := make([]shardLogFrame, len(frames))
	for i, f := range frames {
		out[i] = cloneLogFrame(f)
	}
	return out
}

// ---------------------------------------------------------------------------
// Backend 2: Per-Shard AEAD-Encrypted Append-Only Filesystem Log + Snapshots
// ---------------------------------------------------------------------------

type localShardMeta struct {
	Version       int `json:"v"`
	ShardCount    int `json:"sc"`
	MaxShardBytes int `json:"ms"`
}

type localShardBackend struct {
	dir        string
	aead       cipher.AEAD
	cfg        ShardedGoalStoreConfig
	shardCount int

	mu        sync.Mutex
	shardMu   []sync.Mutex
	logFiles  []*os.File
	logSizes  []int64
	snapSizes []int64
}

func newLocalShardBackend(dir string, key []byte, cfg ShardedGoalStoreConfig) (*localShardBackend, ShardedGoalStoreConfig, error) {
	if len(key) != 32 {
		return nil, ShardedGoalStoreConfig{}, errors.New("nex: storage key must be 32 random bytes")
	}
	keyCopy := append([]byte(nil), key...)
	block, err := aes.NewCipher(keyCopy)
	clear(keyCopy)
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	return newLocalShardBackendWithAEAD(dir, aead, cfg)
}

func newLocalShardBackendWithAEAD(dir string, aead cipher.AEAD, cfg ShardedGoalStoreConfig) (*localShardBackend, ShardedGoalStoreConfig, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	err = os.Mkdir(abs, 0700)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return nil, ShardedGoalStoreConfig{}, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, ShardedGoalStoreConfig{}, errors.New("nex: store directory must be private (0700), without a symlink")
	}
	if !cfg.DisableSync {
		if err := syncDirectory(filepath.Dir(abs)); err != nil {
			return nil, ShardedGoalStoreConfig{}, err
		}
	}

	b := &localShardBackend{
		dir:  abs,
		aead: aead,
		cfg:  cfg,
	}
	existingCount, err := b.readOrCheckMeta()
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	norm, err := cfg.normalized(existingCount)
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	b.cfg = norm
	b.shardCount = norm.ShardCount
	b.shardMu = make([]sync.Mutex, norm.ShardCount)
	b.logFiles = make([]*os.File, norm.ShardCount)
	b.logSizes = make([]int64, norm.ShardCount)
	b.snapSizes = make([]int64, norm.ShardCount)
	return b, norm, nil
}

func (b *localShardBackend) metaPath() string { return filepath.Join(b.dir, "shards.meta") }
func (b *localShardBackend) snapPath(shard int) string {
	return filepath.Join(b.dir, fmt.Sprintf("shard_%04d.snap", shard))
}
func (b *localShardBackend) logPath(shard int) string {
	return filepath.Join(b.dir, fmt.Sprintf("shard_%04d.log", shard))
}

func (b *localShardBackend) readOrCheckMeta() (int, error) {
	data, err := os.ReadFile(b.metaPath())
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	plain, err := b.openAEAD(data, shardedMetaHeader, []byte(shardedDomainPrefix+"/meta"))
	if err != nil {
		return 0, err
	}
	var meta localShardMeta
	if json.Unmarshal(plain, &meta) != nil || meta.Version != 1 ||
		meta.ShardCount < MinShardCount || meta.ShardCount > MaxShardCount {
		return 0, ErrCorruptStore
	}
	return meta.ShardCount, nil
}

func (b *localShardBackend) Init(shardCount int) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	existing, err := b.readOrCheckMeta()
	if err != nil {
		return 0, err
	}
	if existing > 0 {
		if existing != shardCount {
			return 0, fmt.Errorf("%w: existing meta shard count %d != %d", ErrInvalidShardConfig, existing, shardCount)
		}
		return existing, nil
	}
	meta := localShardMeta{
		Version:       1,
		ShardCount:    shardCount,
		MaxShardBytes: b.cfg.MaxShardBytes,
	}
	plain, err := json.Marshal(meta)
	if err != nil {
		return 0, err
	}
	sealed, err := b.sealAEAD(plain, shardedMetaHeader, []byte(shardedDomainPrefix+"/meta"))
	if err != nil {
		return 0, err
	}
	if err := b.writeAtomicFile(b.metaPath(), sealed, !b.cfg.DisableSync); err != nil {
		return 0, err
	}
	return shardCount, nil
}

func (b *localShardBackend) LoadShard(shard int) (*shardSnapshot, []shardLogFrame, int64, error) {
	return b.loadShard(shard, true)
}

func (b *localShardBackend) loadShardReadOnly(shard int) (*shardSnapshot, []shardLogFrame, int64, error) {
	return b.loadShard(shard, false)
}

func (b *localShardBackend) loadShard(shard int, recordSizes bool) (*shardSnapshot, []shardLogFrame, int64, error) {
	if shard < 0 || shard >= b.shardCount {
		return nil, nil, 0, ErrInvalidShardIndex
	}
	b.shardMu[shard].Lock()
	defer b.shardMu[shard].Unlock()

	var (
		snap     *shardSnapshot
		snapSize int64
	)
	snapRaw, err := os.ReadFile(b.snapPath(shard))
	if err == nil {
		snapSize = int64(len(snapRaw))
		if snapSize > int64(b.cfg.MaxShardBytes) {
			return nil, nil, 0, ErrCorruptStore
		}
		plain, derr := b.openAEAD(snapRaw, shardedSnapHeader, []byte(fmt.Sprintf("%s/snap/%04d", shardedDomainPrefix, shard)))
		if derr != nil {
			return nil, nil, 0, derr
		}
		parsed, perr := decodeShardSnapshot(plain)
		if perr != nil || parsed.Version != 1 || parsed.Shard != shard {
			return nil, nil, 0, ErrCorruptStore
		}
		snap = &parsed
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, 0, err
	}

	var (
		deltas  []shardLogFrame
		logSize int64
	)
	logRaw, err := os.ReadFile(b.logPath(shard))
	if err == nil {
		logSize = int64(len(logRaw))
		if snapSize+logSize > int64(b.cfg.MaxShardBytes) {
			return nil, nil, 0, ErrCorruptStore
		}
		if logSize > 0 {
			if len(logRaw) < len(shardedLogHeader) || string(logRaw[:len(shardedLogHeader)]) != shardedLogHeader {
				return nil, nil, 0, ErrCorruptStore
			}
			pos := len(shardedLogHeader)
			nSize := b.aead.NonceSize()
			minBody := uint32(8 + nSize + b.aead.Overhead())
			for count := 0; pos < len(logRaw); count++ {
				if count >= shardedMaxFrameCount || pos+4 > len(logRaw) {
					return nil, nil, 0, ErrCorruptStore
				}
				bodyLen := binary.BigEndian.Uint32(logRaw[pos : pos+4])
				pos += 4
				if bodyLen < minBody || int64(bodyLen) > int64(b.cfg.MaxShardBytes) || pos+int(bodyLen) > len(logRaw) {
					return nil, nil, 0, ErrCorruptStore
				}
				body := logRaw[pos : pos+int(bodyLen)]
				pos += int(bodyLen)
				seq := binary.BigEndian.Uint64(body[:8])
				nonce := body[8 : 8+nSize]
				ct := body[8+nSize:]
				aad := []byte(fmt.Sprintf("%s/log/%04d/%d", shardedDomainPrefix, shard, seq))
				plain, derr := b.aead.Open(nil, nonce, ct, aad)
				if derr != nil {
					return nil, nil, 0, ErrCorruptStore
				}
				frame, ferr := decodeShardLogFrame(plain)
				if ferr != nil || frame.Version != 1 || frame.Shard != shard || frame.Seq != seq {
					return nil, nil, 0, ErrCorruptStore
				}
				deltas = append(deltas, frame)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, 0, err
	}

	if recordSizes {
		b.snapSizes[shard] = snapSize
		b.logSizes[shard] = logSize
	}
	return snap, deltas, snapSize + logSize, nil
}

func (b *localShardBackend) AppendShard(shard int, frame shardLogFrame) (int64, error) {
	if frame.Shard != shard {
		frame.Shard = shard
	}
	sizes, err := b.AppendBatch([]shardLogFrame{frame})
	if err != nil {
		return 0, err
	}
	return sizes[0], nil
}

func (b *localShardBackend) sealLogFrameBytes(frame shardLogFrame) ([]byte, error) {
	plain, err := encodeShardLogFrame(frame)
	if err != nil {
		return nil, err
	}
	nSize := b.aead.NonceSize()
	nonce := make([]byte, nSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("%s/log/%04d/%d", shardedDomainPrefix, frame.Shard, frame.Seq))
	ct := b.aead.Seal(nil, nonce, plain, aad)
	bodyLen := 8 + nSize + len(ct)
	frameBytes := make([]byte, 4+bodyLen)
	binary.BigEndian.PutUint32(frameBytes[:4], uint32(bodyLen))
	binary.BigEndian.PutUint64(frameBytes[4:12], frame.Seq)
	copy(frameBytes[12:12+nSize], nonce)
	copy(frameBytes[12+nSize:], ct)
	return frameBytes, nil
}

// AppendBatch encodes and validates exact per-shard payload bounds for ALL shards
// in frames BEFORE creating or writing any file on disk, and rolls back any written
// shard files via Truncate/Remove if an unexpected OS I/O error occurs mid-batch.
func (b *localShardBackend) AppendBatch(frames []shardLogFrame) ([]int64, error) {
	if len(frames) == 0 {
		return nil, nil
	}
	if err := validateBatchFrames(frames, b.shardCount); err != nil {
		return nil, err
	}

	// Phase 1: Parallel AEAD encryption in memory with zero disk mutations.
	sealedFrames := make([][]byte, len(frames))
	if err := runParallelOrdered(len(frames), 0, func(i int) error {
		fb, err := b.sealLogFrameBytes(frames[i])
		if err != nil {
			return err
		}
		sealedFrames[i] = fb
		return nil
	}); err != nil {
		return nil, err
	}

	// Phase 2: Acquire per-shard locks in strictly ascending order and validate ALL
	// shard size limits BEFORE opening/creating/writing any file.
	for _, f := range frames {
		b.shardMu[f.Shard].Lock()
	}
	defer func() {
		for i := len(frames) - 1; i >= 0; i-- {
			b.shardMu[frames[i].Shard].Unlock()
		}
	}()

	origSizes := make([]int64, len(frames))
	existsOnDisk := make([]bool, len(frames))
	writeBufs := make([][]byte, len(frames))

	for i, f := range frames {
		shard := f.Shard
		var curLogSize int64
		if b.logFiles[shard] == nil {
			info, statErr := os.Lstat(b.logPath(shard))
			if errors.Is(statErr, os.ErrNotExist) {
				existsOnDisk[i] = false
				curLogSize = 0
			} else if statErr != nil {
				return nil, statErr
			} else {
				existsOnDisk[i] = true
				curLogSize = info.Size()
				b.logSizes[shard] = curLogSize
			}
		} else {
			existsOnDisk[i] = true
			curLogSize = b.logSizes[shard]
		}
		origSizes[i] = curLogSize

		wb := sealedFrames[i]
		if curLogSize == 0 {
			wb = make([]byte, len(shardedLogHeader)+len(sealedFrames[i]))
			copy(wb, shardedLogHeader)
			copy(wb[len(shardedLogHeader):], sealedFrames[i])
		}
		projected := b.snapSizes[shard] + curLogSize + int64(len(wb))
		if projected > int64(b.cfg.MaxShardBytes) {
			return nil, fmt.Errorf("%w: shard %d would exceed %d bytes (%d)", ErrShardTooLarge, shard, b.cfg.MaxShardBytes, projected)
		}
		writeBufs[i] = wb
	}

	// Phase 3: Write and optionally fsync all shards in parallel. Roll back any partial
	// writes on unexpected OS I/O error so no orphaned frame or Seq collision can occur.
	createdFlags := make([]bool, len(frames))
	wroteFlags := make([]bool, len(frames))
	writeErr := runParallelOrdered(len(frames), 0, func(i int) error {
		shard := frames[i].Shard
		f := b.logFiles[shard]
		if f == nil {
			var err error
			f, err = os.OpenFile(b.logPath(shard), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				return err
			}
			b.logFiles[shard] = f
			if !existsOnDisk[i] {
				createdFlags[i] = true
			}
		}
		n, err := f.Write(writeBufs[i])
		if n > 0 || err == nil {
			wroteFlags[i] = true
		}
		if err != nil {
			return err
		}
		if !b.cfg.DisableSync {
			if err := f.Sync(); err != nil {
				return err
			}
		}
		return nil
	})

	rollbackAll := func() error {
		var rbErr error
		for i, f := range frames {
			shard := f.Shard
			if createdFlags[i] && origSizes[i] == 0 {
				if b.logFiles[shard] != nil {
					if cerr := b.logFiles[shard].Close(); cerr != nil && rbErr == nil {
						rbErr = cerr
					}
					b.logFiles[shard] = nil
				}
				if rerr := os.Remove(b.logPath(shard)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) && rbErr == nil {
					rbErr = rerr
				}
				b.logSizes[shard] = 0
				continue
			}
			if wroteFlags[i] && b.logFiles[shard] != nil {
				if terr := b.logFiles[shard].Truncate(origSizes[i]); terr != nil && rbErr == nil {
					rbErr = terr
				}
				if !b.cfg.DisableSync {
					if serr := b.logFiles[shard].Sync(); serr != nil && rbErr == nil {
						rbErr = serr
					}
				}
				if cerr := b.logFiles[shard].Close(); cerr != nil && rbErr == nil {
					rbErr = cerr
				}
				b.logFiles[shard] = nil
			}
			b.logSizes[shard] = origSizes[i]
		}
		return rbErr
	}

	if writeErr != nil {
		if rbErr := rollbackAll(); rbErr != nil {
			return nil, fmt.Errorf("%w: write=%v rollback=%v", ErrCommitUncertain, writeErr, rbErr)
		}
		return nil, writeErr
	}

	anyCreated := false
	for _, c := range createdFlags {
		if c {
			anyCreated = true
			break
		}
	}
	if anyCreated && !b.cfg.DisableSync {
		if err := syncDirectory(b.dir); err != nil {
			if rbErr := rollbackAll(); rbErr != nil {
				return nil, fmt.Errorf("%w: dirsync=%v rollback=%v", ErrCommitUncertain, err, rbErr)
			}
			return nil, err
		}
	}

	newSizes := make([]int64, len(frames))
	for i, f := range frames {
		shard := f.Shard
		b.logSizes[shard] = origSizes[i] + int64(len(writeBufs[i]))
		newSizes[i] = b.snapSizes[shard] + b.logSizes[shard]
	}
	return newSizes, nil
}

func (b *localShardBackend) CompactShard(shard int, snap shardSnapshot) (int64, error) {
	sz, err := b.compactShardNoDirSync(shard, snap)
	if err != nil {
		return 0, err
	}
	if !b.cfg.DisableSync {
		if err := syncDirectory(b.dir); err != nil {
			return 0, err
		}
	}
	return sz, nil
}

func (b *localShardBackend) compactShardNoDirSync(shard int, snap shardSnapshot) (int64, error) {
	if shard < 0 || shard >= b.shardCount {
		return 0, ErrInvalidShardIndex
	}
	plain, err := encodeShardSnapshot(snap)
	if err != nil {
		return 0, err
	}
	aad := []byte(fmt.Sprintf("%s/snap/%04d", shardedDomainPrefix, shard))
	sealed, err := b.sealAEAD(plain, shardedSnapHeader, aad)
	if err != nil {
		return 0, err
	}
	if len(sealed)+len(shardedLogHeader) > b.cfg.MaxShardBytes {
		return 0, fmt.Errorf("%w: compacted shard %d exceeds %d bytes (%d)", ErrShardTooLarge, shard, b.cfg.MaxShardBytes, len(sealed)+len(shardedLogHeader))
	}

	b.shardMu[shard].Lock()
	defer b.shardMu[shard].Unlock()

	if err := b.writeAtomicFile(b.snapPath(shard), sealed, false); err != nil {
		return 0, err
	}
	if b.logFiles[shard] != nil {
		_ = b.logFiles[shard].Close()
		b.logFiles[shard] = nil
	}
	if err := b.writeAtomicFile(b.logPath(shard), []byte(shardedLogHeader), false); err != nil {
		return 0, err
	}
	b.snapSizes[shard] = int64(len(sealed))
	b.logSizes[shard] = int64(len(shardedLogHeader))
	return b.snapSizes[shard] + b.logSizes[shard], nil
}

func (b *localShardBackend) ShardByteSize(shard int) (int64, error) {
	if shard < 0 || shard >= b.shardCount {
		return 0, ErrInvalidShardIndex
	}
	b.shardMu[shard].Lock()
	defer b.shardMu[shard].Unlock()
	return b.snapSizes[shard] + b.logSizes[shard], nil
}

func (b *localShardBackend) Reopen() (ShardBackend, error) {
	fresh, _, err := newLocalShardBackendWithAEAD(b.dir, b.aead, b.cfg)
	if err != nil {
		return nil, err
	}
	return fresh, nil
}

func (b *localShardBackend) Close() error {
	var firstErr error
	for shard := 0; shard < b.shardCount; shard++ {
		b.shardMu[shard].Lock()
		if b.logFiles[shard] != nil {
			if err := b.logFiles[shard].Close(); err != nil && firstErr == nil {
				firstErr = err
			}
			b.logFiles[shard] = nil
		}
		b.shardMu[shard].Unlock()
	}
	return firstErr
}

func (b *localShardBackend) sealAEAD(plain []byte, hdr string, aad []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(hdr)+len(nonce)+len(plain)+b.aead.Overhead())
	out = append(out, hdr...)
	out = append(out, nonce...)
	out = b.aead.Seal(out, nonce, plain, aad)
	return out, nil
}

func (b *localShardBackend) openAEAD(data []byte, hdr string, aad []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(data) < len(hdr)+n+b.aead.Overhead() || string(data[:len(hdr)]) != hdr {
		return nil, ErrCorruptStore
	}
	nonce := data[len(hdr) : len(hdr)+n]
	plain, err := b.aead.Open(nil, nonce, data[len(hdr)+n:], aad)
	if err != nil {
		return nil, ErrCorruptStore
	}
	return plain, nil
}

func (b *localShardBackend) writeAtomicFile(target string, data []byte, syncDir bool) error {
	f, err := os.CreateTemp(b.dir, ".pending-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if !b.cfg.DisableSync {
		if err := f.Sync(); err != nil {
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, target); err != nil {
		return err
	}
	if syncDir {
		return syncDirectory(b.dir)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Backend 3: SQL Dialect (SQLite / Postgres + lock-free readDB)
// ---------------------------------------------------------------------------

type sqlShardSnapEnvelope struct {
	Version  int           `json:"v"`
	Shard    int           `json:"s"`
	Snapshot shardSnapshot `json:"sn"`
}

type sqlShardLogEnvelope struct {
	Version int           `json:"v"`
	Shard   int           `json:"s"`
	Seq     uint64        `json:"q"`
	Frame   shardLogFrame `json:"f"`
}

type sqlShardBackend struct {
	store     *Store
	namespace string
	cfg       ShardedGoalStoreConfig

	mu        sync.Mutex
	snapSizes []int64
	logSizes  []int64
}

func newSQLShardBackend(ctx context.Context, db, readDB *sql.DB, dialect SQLDialect, namespace string, key []byte, cfg ShardedGoalStoreConfig) (*sqlShardBackend, ShardedGoalStoreConfig, error) {
	st, err := OpenSQLStoreWithReadDB(ctx, db, readDB, dialect, namespace, key)
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	b := &sqlShardBackend{
		store:     st,
		namespace: namespace,
		cfg:       cfg,
	}
	existingCount, err := b.readMetaCount()
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	norm, err := cfg.normalized(existingCount)
	if err != nil {
		return nil, ShardedGoalStoreConfig{}, err
	}
	b.cfg = norm
	b.snapSizes = make([]int64, norm.ShardCount)
	b.logSizes = make([]int64, norm.ShardCount)
	return b, norm, nil
}

func (b *sqlShardBackend) metaRecordID() string {
	return Hash("nex-sharded-goal/v3/meta/" + b.namespace)
}

func (b *sqlShardBackend) snapRecordID(shard int) string {
	return Hash(fmt.Sprintf("nex-sharded-goal/v3/snap/%s/%04d", b.namespace, shard))
}

func (b *sqlShardBackend) logRecordID(shard int, seq uint64) string {
	return Hash(fmt.Sprintf("nex-sharded-goal/v3/log/%s/%04d/%d", b.namespace, shard, seq))
}

func (b *sqlShardBackend) readMetaCount() (int, error) {
	metaID := b.metaRecordID()
	var count int
	err := b.store.withReadOnly(metaID, func(tx checkpointTx) error {
		plain, _, err := b.store.readEncryptedWithMeta(tx, metaID)
		if err != nil {
			return err
		}
		var meta localShardMeta
		if json.Unmarshal(plain, &meta) != nil || meta.Version != 1 ||
			meta.ShardCount < MinShardCount || meta.ShardCount > MaxShardCount {
			return ErrCorruptStore
		}
		count = meta.ShardCount
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return count, nil
}

func (b *sqlShardBackend) Init(shardCount int) (int, error) {
	existing, err := b.readMetaCount()
	if err != nil {
		return 0, err
	}
	if existing > 0 {
		if existing != shardCount {
			return 0, fmt.Errorf("%w: existing SQL shard count %d != %d", ErrInvalidShardConfig, existing, shardCount)
		}
		return existing, nil
	}
	metaID := b.metaRecordID()
	actual := shardCount
	err = b.store.withLocked(metaID, func(tx checkpointTx) error {
		exists, err := tx.exists(metaID)
		if err != nil {
			return err
		}
		if exists {
			plain, _, err := b.store.readEncryptedWithMeta(tx, metaID)
			if err != nil {
				return err
			}
			var meta localShardMeta
			if json.Unmarshal(plain, &meta) != nil || meta.Version != 1 ||
				meta.ShardCount < MinShardCount || meta.ShardCount > MaxShardCount {
				return ErrCorruptStore
			}
			if meta.ShardCount != shardCount {
				return fmt.Errorf("%w: existing SQL shard count %d != %d", ErrInvalidShardConfig, meta.ShardCount, shardCount)
			}
			actual = meta.ShardCount
			return nil
		}
		meta := localShardMeta{
			Version:       1,
			ShardCount:    shardCount,
			MaxShardBytes: b.cfg.MaxShardBytes,
		}
		_, _, _, err = b.store.writeWithMeta(tx, metaID, meta)
		return err
	})
	if err != nil {
		return 0, err
	}
	return actual, nil
}

func (b *sqlShardBackend) LoadShard(shard int) (*shardSnapshot, []shardLogFrame, int64, error) {
	return b.loadShard(shard, true)
}

func (b *sqlShardBackend) loadShardReadOnly(shard int) (*shardSnapshot, []shardLogFrame, int64, error) {
	return b.loadShard(shard, false)
}

func (b *sqlShardBackend) loadShard(shard int, recordSizes bool) (*shardSnapshot, []shardLogFrame, int64, error) {
	if shard < 0 || shard >= b.cfg.ShardCount {
		return nil, nil, 0, ErrInvalidShardIndex
	}
	var (
		snap     *shardSnapshot
		snapSize int64
		startSeq uint64 = 1
	)
	snapID := b.snapRecordID(shard)
	err := b.store.withReadOnly(snapID, func(tx checkpointTx) error {
		plain, _, err := b.store.readEncryptedWithMeta(tx, snapID)
		if err != nil {
			return err
		}
		var env sqlShardSnapEnvelope
		if json.Unmarshal(plain, &env) != nil || env.Version != 1 || env.Shard != shard ||
			env.Snapshot.Version != 1 || env.Snapshot.Shard != shard {
			return ErrCorruptStore
		}
		snapCopy := env.Snapshot
		snap = &snapCopy
		snapSize = int64(len(plain))
		startSeq = snap.CompactedSeq + 1
		return nil
	})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, nil, 0, err
	}

	var (
		deltas  []shardLogFrame
		logSize int64
	)
	for seq := startSeq; seq < startSeq+shardedMaxFrameCount; seq++ {
		logID := b.logRecordID(shard, seq)
		var env sqlShardLogEnvelope
		var plainLen int64
		err := b.store.withReadOnly(logID, func(tx checkpointTx) error {
			plain, _, err := b.store.readEncryptedWithMeta(tx, logID)
			if err != nil {
				return err
			}
			if json.Unmarshal(plain, &env) != nil || env.Version != 1 || env.Shard != shard || env.Seq != seq ||
				env.Frame.Version != 1 || env.Frame.Shard != shard || env.Frame.Seq != seq {
				return ErrCorruptStore
			}
			plainLen = int64(len(plain))
			return nil
		})
		if errors.Is(err, ErrNotFound) {
			break
		}
		if err != nil {
			return nil, nil, 0, err
		}
		deltas = append(deltas, env.Frame)
		logSize += plainLen
	}
	if snapSize+logSize > int64(b.cfg.MaxShardBytes) {
		return nil, nil, 0, ErrCorruptStore
	}

	if recordSizes {
		b.mu.Lock()
		b.snapSizes[shard] = snapSize
		b.logSizes[shard] = logSize
		b.mu.Unlock()
	}
	return snap, deltas, snapSize + logSize, nil
}

func (b *sqlShardBackend) AppendShard(shard int, frame shardLogFrame) (int64, error) {
	if frame.Shard != shard {
		frame.Shard = shard
	}
	sizes, err := b.AppendBatch([]shardLogFrame{frame})
	if err != nil {
		return 0, err
	}
	return sizes[0], nil
}

// AppendBatch pre-validates exact payload bounds across ALL touched shards before starting
// any SQL transaction, and commits every shard log frame atomically inside a single SQL
// transaction (acquiring sorted Postgres advisory locks or the SQLite namespace write lock).
func (b *sqlShardBackend) AppendBatch(frames []shardLogFrame) ([]int64, error) {
	if len(frames) == 0 {
		return nil, nil
	}
	if err := validateBatchFrames(frames, b.cfg.ShardCount); err != nil {
		return nil, err
	}
	sb, ok := b.store.backend.(*sqlCheckpointBackend)
	if !ok {
		return nil, ErrInvalidShardConfig
	}
	if err := validateSQLDialect(sb.dialect); err != nil {
		return nil, err
	}

	envs := make([]sqlShardLogEnvelope, len(frames))
	logIDs := make([]string, len(frames))
	plainLens := make([]int64, len(frames))
	aeadOverhead := len(storeHeader) + b.store.aead.NonceSize() + b.store.aead.Overhead()
	for i, frame := range frames {
		env := sqlShardLogEnvelope{
			Version: 1,
			Shard:   frame.Shard,
			Seq:     frame.Seq,
			Frame:   frame,
		}
		raw, err := json.Marshal(env)
		if err != nil {
			return nil, err
		}
		if len(raw)+aeadOverhead > maxCheckpoint {
			return nil, fmt.Errorf("%w: shard %d SQL payload exceeds checkpoint limit (%d)", ErrShardTooLarge, frame.Shard, len(raw)+aeadOverhead)
		}
		envs[i] = env
		logIDs[i] = b.logRecordID(frame.Shard, frame.Seq)
		plainLens[i] = int64(len(raw))
	}

	b.mu.Lock()
	for i, frame := range frames {
		projected := b.snapSizes[frame.Shard] + b.logSizes[frame.Shard] + plainLens[i]
		if projected > int64(b.cfg.MaxShardBytes) {
			b.mu.Unlock()
			return nil, fmt.Errorf("%w: shard %d would exceed %d bytes (%d)", ErrShardTooLarge, frame.Shard, b.cfg.MaxShardBytes, projected)
		}
	}
	b.mu.Unlock()

	ctx := context.Background()
	waitStart := time.Now()
	if sb.dialect == SQLDialectSQLite {
		sb.mu.Lock()
		defer sb.mu.Unlock()
	}

	sqlTx, err := sb.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = sqlTx.Rollback()
		}
	}()

	switch sb.dialect {
	case SQLDialectPostgres:
		lockKeys := make([]int64, len(logIDs))
		for i, id := range logIDs {
			lockKeys[i] = pgAdvisoryLockKey(sb.namespace, id)
		}
		slices.Sort(lockKeys)
		lockKeys = slices.Compact(lockKeys)
		for _, lk := range lockKeys {
			if _, err := sqlTx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", lk); err != nil {
				return nil, err
			}
		}
	case SQLDialectSQLite:
		res, err := sqlTx.ExecContext(ctx, "UPDATE nex_checkpoint_locks SET version = version + 1 WHERE namespace = ?", sb.namespace)
		if err != nil {
			return nil, err
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if rows == 0 {
			return nil, errors.New("nex: SQLite checkpoint lock row missing for namespace")
		}
	default:
		return nil, validateSQLDialect(sb.dialect)
	}

	b.store.lockWaitNanos.Add(time.Since(waitStart).Nanoseconds())
	b.store.lockAcquisitions.Add(1)

	stx := &sqlCheckpointTx{backend: sb, tx: sqlTx}
	for i, id := range logIDs {
		exists, err := stx.exists(id)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, ErrOperationConflict
		}
		if _, _, _, err := b.store.writeWithMeta(stx, id, envs[i]); err != nil {
			return nil, err
		}
	}
	if err := sqlTx.Commit(); err != nil {
		if stx.wrote {
			return nil, fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		return nil, err
	}
	committed = true

	newSizes := make([]int64, len(frames))
	b.mu.Lock()
	for i, frame := range frames {
		b.logSizes[frame.Shard] += plainLens[i]
		newSizes[i] = b.snapSizes[frame.Shard] + b.logSizes[frame.Shard]
	}
	b.mu.Unlock()
	return newSizes, nil
}

func (b *sqlShardBackend) CompactShard(shard int, snap shardSnapshot) (int64, error) {
	if shard < 0 || shard >= b.cfg.ShardCount {
		return 0, ErrInvalidShardIndex
	}
	env := sqlShardSnapEnvelope{
		Version:  1,
		Shard:    shard,
		Snapshot: snap,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	plainLen := int64(len(raw))
	if plainLen > int64(b.cfg.MaxShardBytes) {
		return 0, fmt.Errorf("%w: compacted SQL shard %d exceeds %d bytes (%d)", ErrShardTooLarge, shard, b.cfg.MaxShardBytes, plainLen)
	}

	snapID := b.snapRecordID(shard)
	err = b.store.withLocked(snapID, func(tx checkpointTx) error {
		_, _, _, err := b.store.writeWithMeta(tx, snapID, env)
		return err
	})
	if err != nil {
		return 0, err
	}

	b.mu.Lock()
	b.snapSizes[shard] = plainLen
	b.logSizes[shard] = 0
	b.mu.Unlock()
	return plainLen, nil
}

func (b *sqlShardBackend) ShardByteSize(shard int) (int64, error) {
	if shard < 0 || shard >= b.cfg.ShardCount {
		return 0, ErrInvalidShardIndex
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapSizes[shard] + b.logSizes[shard], nil
}

func (b *sqlShardBackend) Reopen() (ShardBackend, error) {
	sb, ok := b.store.backend.(*sqlCheckpointBackend)
	if !ok {
		return nil, ErrInvalidShardConfig
	}
	freshStore := &Store{aead: b.store.aead}
	freshSB := &sqlCheckpointBackend{
		db:        sb.db,
		dialect:   sb.dialect,
		namespace: sb.namespace,
		store:     freshStore,
	}
	freshSB.readDB.Store(sb.readDB.Load())
	freshStore.backend = freshSB
	return &sqlShardBackend{
		store:     freshStore,
		namespace: b.namespace,
		cfg:       b.cfg,
		snapSizes: make([]int64, b.cfg.ShardCount),
		logSizes:  make([]int64, b.cfg.ShardCount),
	}, nil
}

func (b *sqlShardBackend) Close() error { return nil }
