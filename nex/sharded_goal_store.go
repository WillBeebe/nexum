package nex

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unique"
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
	var stackBuf [256]byte
	var sum [sha256.Size]byte
	if len(taskID) <= len(stackBuf) {
		n := copy(stackBuf[:], taskID)
		sum = sha256.Sum256(stackBuf[:n])
	} else {
		sum = sha256.Sum256([]byte(taskID))
	}
	v := binary.BigEndian.Uint64(sum[:8])
	return int(v % uint64(shardCount))
}

func shardForTaskBytes(taskID []byte, shardCount int) int {
	if shardCount <= 1 {
		return 0
	}
	sum := sha256.Sum256(taskID)
	v := binary.BigEndian.Uint64(sum[:8])
	return int(v % uint64(shardCount))
}

const (
	shardedStatePending  uint8 = 0
	shardedStateReady    uint8 = 1
	shardedStateDequeued uint8 = 2
	shardedStateArchived uint8 = 3 // completed and archived to ShardBackend

	shardedOutcomeNone       uint8 = 0
	shardedOutcomeAccepted   uint8 = 1
	shardedOutcomeRejected   uint8 = 2
	shardedOutcomeIncomplete uint8 = 3

	activeFlagHasExtra uint8 = 1 << 0

	activeBucketEmpty     uint32 = 0
	activeBucketTombstone uint32 = 0xffffffff
	invalidActiveSlot     uint32 = math.MaxUint32

	maxInternedNonGoalStrings = 8192
)

// strInterner deduplicates repeated task metadata strings (GoalID unconditionally,
// and Purpose/Scope up to a cardinality cap) via Go stdlib unique.Handle[string],
// exposing compact 4-byte uint32 IDs so activeTaskSlot stays 100% pointer-free (noscan).
type strInterner struct {
	byHandle map[unique.Handle[string]]uint32
	handles  []unique.Handle[string] // slot 0 reserved for ""
}

func (p *strInterner) intern(s string, force bool) (uint32, bool) {
	if s == "" {
		return 0, true
	}
	h := unique.Make(s)
	if id, ok := p.byHandle[h]; ok {
		return id, true
	}
	if !force && len(p.handles) >= maxInternedNonGoalStrings {
		return 0, false
	}
	if p.byHandle == nil {
		p.byHandle = make(map[unique.Handle[string]]uint32, 8)
		p.handles = make([]unique.Handle[string], 1, 9)
	}
	id := uint32(len(p.handles))
	p.handles = append(p.handles, h)
	p.byHandle[h] = id
	return id, true
}

func (p *strInterner) resolve(id uint32) string {
	if id == 0 || int(id) >= len(p.handles) {
		return ""
	}
	return p.handles[id].Value()
}

func (p *strInterner) reset() {
	p.byHandle = nil
	p.handles = nil
}

// completedSlot is an 8-byte pointer-free (noscan) open-addressed table entry
// storing existence + 2-bit TaskOutcome for an archived completed task.
// Full task fields live durably in ShardBackend and are loaded on demand by GetTask.
type completedSlot struct {
	off     uint32 // 1-based byte offset into completedArchive.arena (0 = empty slot)
	tag     uint16 // 16-bit hash fingerprint for fast L1 mismatch rejection
	lenM1   uint8  // len(id)-1 (exact for validated 1..256-byte task IDs)
	outcome uint8  // shardedOutcomeAccepted / Rejected / Incomplete
}

type completedArchive struct {
	seed     maphash.Seed
	seeded   bool
	slots    []completedSlot // power-of-2 length, 100% noscan
	arena    []byte          // byte 0 is sentinel 0x00 so valid offsets are >= 1, 100% noscan
	count    int
	overflow map[string]uint8 // defensive fallback if arena > 4GiB or len(id) outside [1,256]
}

func (a *completedArchive) initSeed() {
	if !a.seeded {
		a.seed = maphash.MakeSeed()
		a.seeded = true
	}
}

func completedTableCapFor(targetCount int) int {
	capSlots := 16
	for targetCount*100 > capSlots*78 {
		capSlots <<= 1
	}
	return capSlots
}

func (a *completedArchive) prealloc(expectedCount, expectedIDBytes int) {
	a.initSeed()
	if expectedCount <= 0 {
		return
	}
	a.slots = make([]completedSlot, completedTableCapFor(expectedCount))
	if expectedIDBytes > 0 && expectedIDBytes < math.MaxUint32-1 {
		a.arena = make([]byte, 1, 1+expectedIDBytes)
	} else {
		a.arena = []byte{0}
	}
}

func (a *completedArchive) ensureCap(targetCount, extraIDBytes int) {
	a.initSeed()
	if targetCount <= 0 {
		return
	}
	if len(a.slots) == 0 || targetCount*100 > len(a.slots)*78 {
		a.grow(completedTableCapFor(targetCount))
	}
	if extraIDBytes > 0 {
		if len(a.arena) == 0 {
			a.arena = make([]byte, 1, 1+extraIDBytes)
		} else if cap(a.arena)-len(a.arena) < extraIDBytes && uint64(len(a.arena))+uint64(extraIDBytes) < math.MaxUint32 {
			a.arena = slices.Grow(a.arena, extraIDBytes)
		}
	}
}

func (a *completedArchive) grow(newCap int) {
	next := make([]completedSlot, newCap)
	mask := uint64(newCap - 1)
	for _, sl := range a.slots {
		if sl.off == 0 {
			continue
		}
		start := int(sl.off)
		n := int(sl.lenM1) + 1
		h := maphash.Bytes(a.seed, a.arena[start:start+n])
		for pos := h & mask; ; pos = (pos + 1) & mask {
			if next[pos].off == 0 {
				next[pos] = sl
				break
			}
		}
	}
	a.slots = next
}

func (a *completedArchive) lookup(id string) (uint8, bool) {
	if a.count == 0 {
		return 0, false
	}
	n := len(id)
	if len(a.slots) > 0 && n >= 1 && n <= 256 {
		h := maphash.String(a.seed, id)
		tag := uint16(h >> 48)
		lenM1 := uint8(n - 1)
		mask := uint64(len(a.slots) - 1)
		for pos := h & mask; ; pos = (pos + 1) & mask {
			sl := a.slots[pos]
			if sl.off == 0 {
				break
			}
			if sl.tag == tag && sl.lenM1 == lenM1 {
				start := int(sl.off)
				if string(a.arena[start:start+n]) == id {
					return sl.outcome, true
				}
			}
		}
	}
	if a.overflow != nil {
		o, ok := a.overflow[id]
		return o, ok
	}
	return 0, false
}

func (a *completedArchive) lookupBytes(id []byte) (uint8, bool) {
	if a.count == 0 {
		return 0, false
	}
	n := len(id)
	if len(a.slots) > 0 && n >= 1 && n <= 256 {
		h := maphash.Bytes(a.seed, id)
		tag := uint16(h >> 48)
		lenM1 := uint8(n - 1)
		mask := uint64(len(a.slots) - 1)
		for pos := h & mask; ; pos = (pos + 1) & mask {
			sl := a.slots[pos]
			if sl.off == 0 {
				break
			}
			if sl.tag == tag && sl.lenM1 == lenM1 {
				start := int(sl.off)
				if bytes.Equal(a.arena[start:start+n], id) {
					return sl.outcome, true
				}
			}
		}
	}
	if a.overflow != nil {
		o, ok := a.overflow[string(id)]
		return o, ok
	}
	return 0, false
}

func (a *completedArchive) add(id string, outcome uint8) bool {
	a.initSeed()
	n := len(id)
	if n < 1 || n > 256 || uint64(len(a.arena))+uint64(n) >= math.MaxUint32 {
		if _, dup := a.lookup(id); dup {
			return false
		}
		if a.overflow == nil {
			a.overflow = make(map[string]uint8)
		}
		a.overflow[id] = outcome
		a.count++
		return true
	}
	if a.overflow != nil {
		if _, dup := a.overflow[id]; dup {
			return false
		}
	}
	if len(a.slots) == 0 || (a.count+1)*100 > len(a.slots)*78 {
		a.grow(completedTableCapFor(a.count + 1))
	}
	if len(a.arena) == 0 {
		a.arena = []byte{0}
	}
	h := maphash.String(a.seed, id)
	tag := uint16(h >> 48)
	lenM1 := uint8(n - 1)
	mask := uint64(len(a.slots) - 1)
	for pos := h & mask; ; pos = (pos + 1) & mask {
		sl := a.slots[pos]
		if sl.off == 0 {
			off := uint32(len(a.arena))
			a.arena = append(a.arena, id...)
			a.slots[pos] = completedSlot{
				off:     off,
				tag:     tag,
				lenM1:   lenM1,
				outcome: outcome,
			}
			a.count++
			return true
		}
		if sl.tag == tag && sl.lenM1 == lenM1 {
			start := int(sl.off)
			if string(a.arena[start:start+n]) == id {
				return false
			}
		}
	}
}

func (a *completedArchive) addBytes(id []byte, outcome uint8) bool {
	a.initSeed()
	n := len(id)
	if n < 1 || n > 256 || uint64(len(a.arena))+uint64(n) >= math.MaxUint32 {
		return a.add(string(id), outcome)
	}
	if a.overflow != nil {
		if _, dup := a.overflow[string(id)]; dup {
			return false
		}
	}
	if len(a.slots) == 0 || (a.count+1)*100 > len(a.slots)*78 {
		a.grow(completedTableCapFor(a.count + 1))
	}
	if len(a.arena) == 0 {
		a.arena = []byte{0}
	}
	h := maphash.Bytes(a.seed, id)
	tag := uint16(h >> 48)
	lenM1 := uint8(n - 1)
	mask := uint64(len(a.slots) - 1)
	for pos := h & mask; ; pos = (pos + 1) & mask {
		sl := a.slots[pos]
		if sl.off == 0 {
			off := uint32(len(a.arena))
			a.arena = append(a.arena, id...)
			a.slots[pos] = completedSlot{
				off:     off,
				tag:     tag,
				lenM1:   lenM1,
				outcome: outcome,
			}
			a.count++
			return true
		}
		if sl.tag == tag && sl.lenM1 == lenM1 {
			start := int(sl.off)
			if bytes.Equal(a.arena[start:start+n], id) {
				return false
			}
		}
	}
}

// activeTaskSlot is a 48-byte pointer-free (noscan) dense record for an active
// (pending, ready, or dequeued) task. Rare/high-cardinality fields spill into activeExtras.
type activeTaskSlot struct {
	createdSeq   uint64
	idOff        uint32
	depOff       uint32
	firstOutEdge uint32 // 1-based index into outEdges (0 = none)
	lastOutEdge  uint32 // 1-based index into outEdges (0 = none)
	inDegree     uint32
	goalStrID    uint32
	purposeStrID uint32
	scopeStrID   uint32
	depCount     uint16
	shard        uint16
	idLenM1      uint8
	state        uint8
	flags        uint8
	_            uint8
}

type activeTaskExtra struct {
	purpose     string
	scope       string
	extraDeps   []string
	plannedDeps []ShardedTaskDep
	spec        *TaskSpec
}

type activeBucket struct {
	slotIdxPlus1 uint32 // 0=empty, 0xffffffff=tombstone, else slotIdx+1
	tag          uint32 // upper 32 bits of maphash
}

type compactOutEdge struct {
	dependentSlot   uint32
	nextEdge        uint32 // 1-based next edge (0 = end)
	requiredOutcome uint8
	_               [3]byte
}

type pendingDepEdge struct {
	dependentSlot   uint32
	requiredOutcome uint8
}

type readyRingQueue struct {
	buf   []uint32
	head  int
	count int
}

func (q *readyRingQueue) push(slot uint32) {
	if q.count == len(q.buf) {
		newCap := 64
		if len(q.buf) > 0 {
			newCap = len(q.buf) * 2
		}
		next := make([]uint32, newCap)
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
	q.buf[tail] = slot
	q.count++
}

func (q *readyRingQueue) peekReady(n int, isReady func(uint32) bool) (picked []uint32, consumed int) {
	if n <= 0 || q.count == 0 {
		return nil, 0
	}
	capHint := n
	if capHint > q.count {
		capHint = q.count
	}
	picked = make([]uint32, 0, capHint)
	for i := 0; i < q.count && len(picked) < n; i++ {
		idx := (q.head + i) % len(q.buf)
		slot := q.buf[idx]
		consumed++
		if isReady(slot) {
			picked = append(picked, slot)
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
	if len(q.buf) > 0 {
		q.head = (q.head + consumed) % len(q.buf)
	}
	q.count -= consumed
	if q.count == 0 {
		q.buf = nil
		q.head = 0
		return
	}
	if len(q.buf) > 256 && q.count <= len(q.buf)/4 {
		newCap := 64
		for newCap < q.count*2 {
			newCap *= 2
		}
		if newCap < len(q.buf) {
			next := make([]uint32, newCap)
			first := len(q.buf) - q.head
			if first > q.count {
				first = q.count
			}
			copy(next, q.buf[q.head:q.head+first])
			if first < q.count {
				copy(next[first:], q.buf[:q.count-first])
			}
			q.buf = next
			q.head = 0
		}
	}
}

func (q *readyRingQueue) remap(oldToNew []uint32, isReady func(uint32) bool) {
	if q.count == 0 {
		q.buf = nil
		q.head = 0
		return
	}
	live := 0
	for i := 0; i < q.count; i++ {
		oldSlot := q.buf[(q.head+i)%len(q.buf)]
		if isReady(oldSlot) && int(oldSlot) < len(oldToNew) && oldToNew[oldSlot] != invalidActiveSlot {
			live++
		}
	}
	if live == 0 {
		q.buf = nil
		q.head = 0
		q.count = 0
		return
	}
	newCap := 64
	for newCap < live*2 {
		newCap *= 2
	}
	next := make([]uint32, newCap)
	w := 0
	for i := 0; i < q.count; i++ {
		oldSlot := q.buf[(q.head+i)%len(q.buf)]
		if isReady(oldSlot) && int(oldSlot) < len(oldToNew) && oldToNew[oldSlot] != invalidActiveSlot {
			next[w] = oldToNew[oldSlot]
			w++
		}
	}
	q.buf = next
	q.head = 0
	q.count = w
}

func (q *readyRingQueue) reset() {
	q.buf = nil
	q.head = 0
	q.count = 0
}

// ShardedGoalStore distributes tasks across N hash-partitioned append-only shards
// (breaking the 16 MiB single-blob checkpoint limit) and maintains O(1) indexed
// ready queues driven by dense pointer-free (noscan) active slabs, compact edge pools,
// unique.Handle string interning, and cold archival of terminal completed tasks.
type ShardedGoalStore struct {
	cfg     ShardedGoalStoreConfig
	backend ShardBackend

	writeMu sync.Mutex   // serializes mutating batches & compactions while allowing parallel shard I/O within a batch
	failed  error        // sticky error set on uncertain commit / failed rollback; cleared only via Reopen
	mu      sync.RWMutex // protects in-memory indexes & O(1) ready ring (held only for microseconds)

	activeSeed       maphash.Seed
	activeSlots      []activeTaskSlot
	activeBuckets    []activeBucket
	activeIDArena    []byte
	activeDepArena   []byte
	outEdges         []compactOutEdge
	activeExtras     map[uint32]activeTaskExtra
	pendingDeps      map[string][]pendingDepEdge
	activeShardSlots [][]uint32
	strPool          strInterner

	completed completedArchive

	ring readyRingQueue

	activeCount          int
	activeUsed           int // live + tombstone buckets in activeBuckets
	pendingCount         int
	readyCount           int
	dequeuedCount        int
	completedCount       int
	shardTaskCounts      []int
	shardCompletedCounts []int
	shardLastSeq         []uint64
	shardByteSizes       []int64
	nextCreatedSeq       uint64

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
		cfg:                  norm,
		backend:              backend,
		activeSeed:           maphash.MakeSeed(),
		activeShardSlots:     make([][]uint32, norm.ShardCount),
		shardTaskCounts:      make([]int, norm.ShardCount),
		shardCompletedCounts: make([]int, norm.ShardCount),
		shardLastSeq:         make([]uint64, norm.ShardCount),
		shardByteSizes:       make([]int64, norm.ShardCount),
	}
	s.completed.initSeed()
	if err := s.coldLoadAll(); err != nil {
		return nil, err
	}
	return s, nil
}

type coldShardLoadResult struct {
	completedIDs      []byte        // packed [lenM1 byte][id bytes] for completed tasks
	completedOutcomes []uint8       // parallel outcome byte per completed task
	completedOverflow []completedKV // defensive fallback if len(id) outside [1,256]
	completedCount    int
	activeTasks       []ShardedTask
	maxCreatedSeq     uint64
	lastSeq           uint64
	bytes             int64
}

type completedKV struct {
	id      string
	outcome uint8
}

type coldShardLoader interface {
	loadShardCold(shard, shardCount int) (coldShardLoadResult, error)
}

type singleTaskShardLoader interface {
	loadTaskFromShard(shard int, taskID string) (ShardedTask, bool, error)
}

func (s *ShardedGoalStore) coldLoadAll() error {
	n := s.cfg.ShardCount
	loaded := make([]coldShardLoadResult, n)
	cl, hasFastCold := s.backend.(coldShardLoader)
	err := runParallelOrdered(n, 0, func(shard int) error {
		if hasFastCold {
			res, err := cl.loadShardCold(shard, n)
			if err != nil {
				return err
			}
			loaded[shard] = res
			return nil
		}
		snap, deltas, byteSize, err := s.backend.LoadShard(shard)
		if err != nil {
			return err
		}
		res, err := replayShardDataCold(shard, n, snap, deltas, byteSize)
		if err != nil {
			return err
		}
		loaded[shard] = res
		return nil
	})
	if err != nil {
		return err
	}
	s.readOps.Add(int64(n))

	totalCompleted := 0
	totalCompletedIDBytes := 0
	totalActive := 0
	totalActiveIDBytes := 0
	totalActiveDepBytes := 0
	var maxCreatedSeq uint64
	for shard := 0; shard < n; shard++ {
		res := &loaded[shard]
		s.shardLastSeq[shard] = res.lastSeq
		s.shardByteSizes[shard] = res.bytes
		s.shardCompletedCounts[shard] = res.completedCount
		s.shardTaskCounts[shard] = res.completedCount + len(res.activeTasks)
		totalCompleted += res.completedCount
		if len(res.completedIDs) > res.completedCount {
			totalCompletedIDBytes += len(res.completedIDs) - res.completedCount
		}
		totalActive += len(res.activeTasks)
		for i := range res.activeTasks {
			t := &res.activeTasks[i]
			totalActiveIDBytes += len(t.ID)
			for _, d := range t.Dependencies {
				totalActiveDepBytes += 1 + len(d)
			}
		}
		if res.maxCreatedSeq > maxCreatedSeq {
			maxCreatedSeq = res.maxCreatedSeq
		}
	}

	if totalCompleted > 0 {
		s.completed.prealloc(totalCompleted, totalCompletedIDBytes)
	}
	if totalActive > 0 {
		s.preallocActiveLocked(totalActive, totalActiveIDBytes, totalActiveDepBytes)
	}

	for shard := 0; shard < n; shard++ {
		res := &loaded[shard]
		pos := 0
		for _, outByte := range res.completedOutcomes {
			if pos >= len(res.completedIDs) {
				return ErrCorruptStore
			}
			idLen := int(res.completedIDs[pos]) + 1
			pos++
			if pos+idLen > len(res.completedIDs) {
				return ErrCorruptStore
			}
			idBytes := res.completedIDs[pos : pos+idLen]
			pos += idLen
			if !s.completed.addBytes(idBytes, outByte) {
				return ErrCorruptStore
			}
			s.completedCount++
		}
		for _, ov := range res.completedOverflow {
			if !s.completed.add(ov.id, ov.outcome) {
				return ErrCorruptStore
			}
			s.completedCount++
		}
		// Release shard completed buffer eagerly so GC doesn't hold it while loading remaining shards.
		res.completedIDs = nil
		res.completedOutcomes = nil
		res.completedOverflow = nil

		if len(res.activeTasks) > 0 {
			s.activeShardSlots[shard] = make([]uint32, 0, len(res.activeTasks))
		}
		for i := range res.activeTasks {
			t := &res.activeTasks[i]
			if _, dup := s.completed.lookup(t.ID); dup {
				return ErrCorruptStore
			}
			if _, dup := s.findActiveLocked(t.ID); dup {
				return ErrCorruptStore
			}
			stByte, err := encodeStateByte(t.State)
			if err != nil || stByte == shardedStateArchived {
				return ErrCorruptStore
			}
			slotIdx := s.appendActiveSlotLocked(*t, uint16(shard), stByte, 0)
			s.activeShardSlots[shard] = append(s.activeShardSlots[shard], slotIdx)
		}
		res.activeTasks = nil
	}

	s.nextCreatedSeq = maxCreatedSeq
	s.rebuildDAGIndexLocked()
	return nil
}

func replayShardDataCold(shard, shardCount int, snap *shardSnapshot, deltas []shardLogFrame, byteSize int64) (coldShardLoadResult, error) {
	tasks, _, lastSeq, err := replayShardDataSlice(shard, shardCount, snap, deltas)
	if err != nil {
		return coldShardLoadResult{}, err
	}
	res := coldShardLoadResult{
		lastSeq: lastSeq,
		bytes:   byteSize,
	}
	for i := range tasks {
		t := &tasks[i]
		if t.CreatedSeq > res.maxCreatedSeq {
			res.maxCreatedSeq = t.CreatedSeq
		}
		if t.State == ShardedTaskCompleted {
			outByte, err := encodeOutcomeByte(t.Outcome)
			if err != nil {
				return coldShardLoadResult{}, err
			}
			if len(t.ID) >= 1 && len(t.ID) <= 256 {
				res.completedIDs = append(res.completedIDs, byte(len(t.ID)-1))
				res.completedIDs = append(res.completedIDs, t.ID...)
				res.completedOutcomes = append(res.completedOutcomes, outByte)
			} else {
				res.completedOverflow = append(res.completedOverflow, completedKV{id: t.ID, outcome: outByte})
			}
			res.completedCount++
		} else {
			res.activeTasks = append(res.activeTasks, *t)
		}
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// Active slab, open-addressed index, edge pool, and compaction helpers
// ---------------------------------------------------------------------------

func activeBucketCapFor(target int) int {
	c := 16
	for target*100 > c*78 {
		c <<= 1
	}
	return c
}

func (s *ShardedGoalStore) preallocActiveLocked(addCount, addIDBytes, addDepBytes int) {
	if addCount <= 0 {
		return
	}
	targetSlots := len(s.activeSlots) + addCount
	if cap(s.activeSlots) < targetSlots {
		s.activeSlots = slices.Grow(s.activeSlots, addCount)
	}
	targetUsed := s.activeUsed + addCount
	if len(s.activeBuckets) == 0 || targetUsed*100 > len(s.activeBuckets)*78 {
		newCap := activeBucketCapFor(s.activeCount + addCount)
		s.rehashActiveBucketsLocked(newCap)
	}
	if addIDBytes > 0 && cap(s.activeIDArena)-len(s.activeIDArena) < addIDBytes {
		s.activeIDArena = slices.Grow(s.activeIDArena, addIDBytes)
	}
	if addDepBytes > 0 && cap(s.activeDepArena)-len(s.activeDepArena) < addDepBytes {
		s.activeDepArena = slices.Grow(s.activeDepArena, addDepBytes)
	}
}

func (s *ShardedGoalStore) rehashActiveBucketsLocked(newCap int) {
	next := make([]activeBucket, newCap)
	mask := uint64(newCap - 1)
	live := 0
	for i := range s.activeSlots {
		sl := &s.activeSlots[i]
		if sl.state == shardedStateArchived {
			continue
		}
		idBytes := s.activeIDArena[sl.idOff : sl.idOff+uint32(sl.idLenM1)+1]
		h := maphash.Bytes(s.activeSeed, idBytes)
		tag := uint32(h >> 32)
		for pos := h & mask; ; pos = (pos + 1) & mask {
			if next[pos].slotIdxPlus1 == activeBucketEmpty {
				next[pos] = activeBucket{
					slotIdxPlus1: uint32(i) + 1,
					tag:          tag,
				}
				live++
				break
			}
		}
	}
	s.activeBuckets = next
	s.activeUsed = live
}

func (s *ShardedGoalStore) activeIDBytesLocked(slotIdx uint32) []byte {
	sl := &s.activeSlots[slotIdx]
	return s.activeIDArena[sl.idOff : sl.idOff+uint32(sl.idLenM1)+1]
}

func (s *ShardedGoalStore) activeIDStringLocked(slotIdx uint32) string {
	return string(s.activeIDBytesLocked(slotIdx))
}

func (s *ShardedGoalStore) findActiveLocked(id string) (uint32, bool) {
	if s.activeCount == 0 || len(s.activeBuckets) == 0 {
		return 0, false
	}
	n := len(id)
	if n < 1 || n > 256 {
		return 0, false
	}
	lenM1 := uint8(n - 1)
	h := maphash.String(s.activeSeed, id)
	tag := uint32(h >> 32)
	mask := uint64(len(s.activeBuckets) - 1)
	for pos := h & mask; ; pos = (pos + 1) & mask {
		b := s.activeBuckets[pos]
		if b.slotIdxPlus1 == activeBucketEmpty {
			return 0, false
		}
		if b.slotIdxPlus1 == activeBucketTombstone || b.tag != tag {
			continue
		}
		slotIdx := b.slotIdxPlus1 - 1
		sl := &s.activeSlots[slotIdx]
		if sl.idLenM1 == lenM1 && string(s.activeIDArena[sl.idOff:sl.idOff+uint32(n)]) == id {
			return slotIdx, true
		}
	}
}

func (s *ShardedGoalStore) findActiveBytesLocked(id []byte) (uint32, bool) {
	if s.activeCount == 0 || len(s.activeBuckets) == 0 {
		return 0, false
	}
	n := len(id)
	if n < 1 || n > 256 {
		return 0, false
	}
	lenM1 := uint8(n - 1)
	h := maphash.Bytes(s.activeSeed, id)
	tag := uint32(h >> 32)
	mask := uint64(len(s.activeBuckets) - 1)
	for pos := h & mask; ; pos = (pos + 1) & mask {
		b := s.activeBuckets[pos]
		if b.slotIdxPlus1 == activeBucketEmpty {
			return 0, false
		}
		if b.slotIdxPlus1 == activeBucketTombstone || b.tag != tag {
			continue
		}
		slotIdx := b.slotIdxPlus1 - 1
		sl := &s.activeSlots[slotIdx]
		if sl.idLenM1 == lenM1 && bytes.Equal(s.activeIDArena[sl.idOff:sl.idOff+uint32(n)], id) {
			return slotIdx, true
		}
	}
}

func (s *ShardedGoalStore) hasTaskLocked(id string) bool {
	if _, ok := s.findActiveLocked(id); ok {
		return true
	}
	_, done := s.completed.lookup(id)
	return done
}

func (s *ShardedGoalStore) insertActiveBucketLocked(id string, slotIdx uint32) {
	if len(s.activeBuckets) == 0 || (s.activeUsed+1)*100 > len(s.activeBuckets)*78 {
		newCap := activeBucketCapFor(s.activeCount + 1)
		s.rehashActiveBucketsLocked(newCap)
	}
	h := maphash.String(s.activeSeed, id)
	tag := uint32(h >> 32)
	mask := uint64(len(s.activeBuckets) - 1)
	firstTomb := -1
	for pos := h & mask; ; pos = (pos + 1) & mask {
		b := s.activeBuckets[pos]
		if b.slotIdxPlus1 == activeBucketEmpty {
			target := pos
			if firstTomb >= 0 {
				target = uint64(firstTomb)
			} else {
				s.activeUsed++
			}
			s.activeBuckets[target] = activeBucket{
				slotIdxPlus1: slotIdx + 1,
				tag:          tag,
			}
			s.activeCount++
			return
		}
		if b.slotIdxPlus1 == activeBucketTombstone && firstTomb < 0 {
			firstTomb = int(pos)
		}
	}
}

func (s *ShardedGoalStore) removeActiveBucketLocked(id string, expectedSlot uint32) {
	if len(s.activeBuckets) == 0 {
		return
	}
	h := maphash.String(s.activeSeed, id)
	tag := uint32(h >> 32)
	mask := uint64(len(s.activeBuckets) - 1)
	wantPlus1 := expectedSlot + 1
	for pos := h & mask; ; pos = (pos + 1) & mask {
		b := s.activeBuckets[pos]
		if b.slotIdxPlus1 == activeBucketEmpty {
			return
		}
		if b.slotIdxPlus1 == wantPlus1 && b.tag == tag {
			s.activeBuckets[pos] = activeBucket{slotIdxPlus1: activeBucketTombstone}
			s.activeCount--
			return
		}
	}
}

func (s *ShardedGoalStore) appendActiveSlotLocked(t ShardedTask, shard uint16, stByte uint8, inDeg uint32) uint32 {
	idOff := uint32(len(s.activeIDArena))
	s.activeIDArena = append(s.activeIDArena, t.ID...)

	goalID, _ := s.strPool.intern(t.GoalID, true)
	purposeID, purposeInterned := s.strPool.intern(t.Purpose, false)
	scopeID, scopeInterned := s.strPool.intern(t.Scope, false)

	var (
		depOff   uint32
		depCount uint16
		flags    uint8
		extra    activeTaskExtra
		hasExtra bool
	)
	if !purposeInterned {
		extra.purpose = t.Purpose
		hasExtra = true
	}
	if !scopeInterned {
		extra.scope = t.Scope
		hasExtra = true
	}
	if len(t.Dependencies) > 0 {
		canPack := len(t.Dependencies) <= math.MaxUint16
		packedLen := 0
		if canPack {
			for _, d := range t.Dependencies {
				if len(d) < 1 || len(d) > 256 {
					canPack = false
					break
				}
				packedLen += 1 + len(d)
			}
		}
		if canPack && uint64(len(s.activeDepArena))+uint64(packedLen) < math.MaxUint32 {
			depOff = uint32(len(s.activeDepArena))
			depCount = uint16(len(t.Dependencies))
			for _, d := range t.Dependencies {
				s.activeDepArena = append(s.activeDepArena, byte(len(d)-1))
				s.activeDepArena = append(s.activeDepArena, d...)
			}
		} else {
			extra.extraDeps = slices.Clone(t.Dependencies)
			hasExtra = true
		}
	}
	if len(t.PlannedDeps) > 0 {
		extra.plannedDeps = slices.Clone(t.PlannedDeps)
		hasExtra = true
	}
	if t.Spec != nil {
		sp := cloneTaskSpec(*t.Spec)
		extra.spec = &sp
		hasExtra = true
	}

	slotIdx := uint32(len(s.activeSlots))
	if hasExtra {
		flags |= activeFlagHasExtra
		if s.activeExtras == nil {
			s.activeExtras = make(map[uint32]activeTaskExtra)
		}
		s.activeExtras[slotIdx] = extra
	}
	s.activeSlots = append(s.activeSlots, activeTaskSlot{
		createdSeq:   t.CreatedSeq,
		idOff:        idOff,
		depOff:       depOff,
		inDegree:     inDeg,
		goalStrID:    goalID,
		purposeStrID: purposeID,
		scopeStrID:   scopeID,
		depCount:     depCount,
		shard:        shard,
		idLenM1:      uint8(len(t.ID) - 1),
		state:        stByte,
		flags:        flags,
	})
	s.insertActiveBucketLocked(t.ID, slotIdx)
	return slotIdx
}

func (s *ShardedGoalStore) appendOutEdgeLocked(upSlot, depSlot uint32, reqOutcome uint8) {
	s.outEdges = append(s.outEdges, compactOutEdge{
		dependentSlot:   depSlot,
		requiredOutcome: reqOutcome,
	})
	edgeIdx := uint32(len(s.outEdges)) // 1-based
	up := &s.activeSlots[upSlot]
	if up.firstOutEdge == 0 {
		up.firstOutEdge = edgeIdx
		up.lastOutEdge = edgeIdx
	} else {
		s.outEdges[up.lastOutEdge-1].nextEdge = edgeIdx
		up.lastOutEdge = edgeIdx
	}
}

func (s *ShardedGoalStore) materializeActiveLocked(slotIdx uint32) ShardedTask {
	sl := &s.activeSlots[slotIdx]
	st, _ := decodeStateByte(sl.state)
	out := ShardedTask{
		ID:         s.activeIDStringLocked(slotIdx),
		GoalID:     s.strPool.resolve(sl.goalStrID),
		Purpose:    s.strPool.resolve(sl.purposeStrID),
		Scope:      s.strPool.resolve(sl.scopeStrID),
		State:      st,
		CreatedSeq: sl.createdSeq,
	}
	if sl.depCount > 0 {
		deps := make([]string, sl.depCount)
		pos := sl.depOff
		for i := 0; i < int(sl.depCount); i++ {
			n := uint32(s.activeDepArena[pos]) + 1
			pos++
			deps[i] = string(s.activeDepArena[pos : pos+n])
			pos += n
		}
		out.Dependencies = deps
	}
	if sl.flags&activeFlagHasExtra != 0 {
		if ex, ok := s.activeExtras[slotIdx]; ok {
			if ex.purpose != "" {
				out.Purpose = ex.purpose
			}
			if ex.scope != "" {
				out.Scope = ex.scope
			}
			if ex.extraDeps != nil {
				out.Dependencies = slices.Clone(ex.extraDeps)
			}
			if ex.plannedDeps != nil {
				out.PlannedDeps = slices.Clone(ex.plannedDeps)
			}
			if ex.spec != nil {
				sp := cloneTaskSpec(*ex.spec)
				out.Spec = &sp
			}
		}
	}
	return out
}

func (s *ShardedGoalStore) releaseActiveMemoryLocked() {
	s.activeSlots = nil
	s.activeBuckets = nil
	s.activeIDArena = nil
	s.activeDepArena = nil
	s.outEdges = nil
	s.activeExtras = nil
	s.activeUsed = 0
	for i := range s.activeShardSlots {
		s.activeShardSlots[i] = nil
	}
	s.strPool.reset()
	s.ring.reset()
	if len(s.pendingDeps) == 0 {
		s.pendingDeps = nil
	}
}

func (s *ShardedGoalStore) shouldCompactActiveLocked() bool {
	if len(s.activeSlots) >= 1024 && s.activeCount <= len(s.activeSlots)/2 {
		return true
	}
	if len(s.activeBuckets) >= 1024 && s.activeCount <= len(s.activeBuckets)/4 {
		return true
	}
	return false
}

func (s *ShardedGoalStore) compactActiveLocked() {
	if s.activeCount == 0 {
		s.releaseActiveMemoryLocked()
		return
	}
	oldSlots := s.activeSlots
	oldIDArena := s.activeIDArena
	oldDepArena := s.activeDepArena
	oldOutEdges := s.outEdges
	oldExtras := s.activeExtras

	oldToNew := make([]uint32, len(oldSlots))
	for i := range oldToNew {
		oldToNew[i] = invalidActiveSlot
	}

	newIDBytes := 0
	newDepBytes := 0
	shardCounts := make([]int, s.cfg.ShardCount)
	for i := range oldSlots {
		sl := &oldSlots[i]
		if sl.state == shardedStateArchived {
			continue
		}
		newIDBytes += int(sl.idLenM1) + 1
		if sl.depCount > 0 {
			pos := sl.depOff
			for d := 0; d < int(sl.depCount); d++ {
				n := uint32(oldDepArena[pos]) + 1
				pos += 1 + n
			}
			newDepBytes += int(pos - sl.depOff)
		}
		shardCounts[sl.shard]++
	}

	newSlots := make([]activeTaskSlot, 0, s.activeCount)
	newIDArena := make([]byte, 0, newIDBytes)
	var newDepArena []byte
	if newDepBytes > 0 {
		newDepArena = make([]byte, 0, newDepBytes)
	}
	var newExtras map[uint32]activeTaskExtra
	newShardSlots := make([][]uint32, s.cfg.ShardCount)
	for sh, cnt := range shardCounts {
		if cnt > 0 {
			newShardSlots[sh] = make([]uint32, 0, cnt)
		}
	}

	for oldIdx := range oldSlots {
		sl := oldSlots[oldIdx]
		if sl.state == shardedStateArchived {
			continue
		}
		newIdx := uint32(len(newSlots))
		oldToNew[oldIdx] = newIdx

		idLen := uint32(sl.idLenM1) + 1
		newIDOff := uint32(len(newIDArena))
		newIDArena = append(newIDArena, oldIDArena[sl.idOff:sl.idOff+idLen]...)
		sl.idOff = newIDOff

		if sl.depCount > 0 {
			pos := sl.depOff
			for d := 0; d < int(sl.depCount); d++ {
				n := uint32(oldDepArena[pos]) + 1
				pos += 1 + n
			}
			newDepOff := uint32(len(newDepArena))
			newDepArena = append(newDepArena, oldDepArena[sl.depOff:pos]...)
			sl.depOff = newDepOff
		} else {
			sl.depOff = 0
		}

		sl.firstOutEdge = 0
		sl.lastOutEdge = 0
		newSlots = append(newSlots, sl)
		newShardSlots[sl.shard] = append(newShardSlots[sl.shard], newIdx)

		if sl.flags&activeFlagHasExtra != 0 {
			if ex, ok := oldExtras[uint32(oldIdx)]; ok {
				if newExtras == nil {
					newExtras = make(map[uint32]activeTaskExtra)
				}
				newExtras[newIdx] = ex
			}
		}
	}

	var newOutEdges []compactOutEdge
	for oldIdx := range oldSlots {
		newUp := oldToNew[oldIdx]
		if newUp == invalidActiveSlot {
			continue
		}
		edgeIdx := oldSlots[oldIdx].firstOutEdge
		for edgeIdx != 0 {
			e := oldOutEdges[edgeIdx-1]
			edgeIdx = e.nextEdge
			if int(e.dependentSlot) >= len(oldToNew) {
				continue
			}
			newDep := oldToNew[e.dependentSlot]
			if newDep == invalidActiveSlot {
				continue
			}
			newOutEdges = append(newOutEdges, compactOutEdge{
				dependentSlot:   newDep,
				requiredOutcome: e.requiredOutcome,
			})
			newEdgeIdx := uint32(len(newOutEdges))
			up := &newSlots[newUp]
			if up.firstOutEdge == 0 {
				up.firstOutEdge = newEdgeIdx
				up.lastOutEdge = newEdgeIdx
			} else {
				newOutEdges[up.lastOutEdge-1].nextEdge = newEdgeIdx
				up.lastOutEdge = newEdgeIdx
			}
		}
	}

	s.ring.remap(oldToNew, func(oldSlot uint32) bool {
		return int(oldSlot) < len(oldSlots) && oldSlots[oldSlot].state == shardedStateReady
	})

	if len(s.pendingDeps) > 0 {
		newPending := make(map[string][]pendingDepEdge, len(s.pendingDeps))
		for upID, edges := range s.pendingDeps {
			remapped := make([]pendingDepEdge, 0, len(edges))
			for _, e := range edges {
				if int(e.dependentSlot) < len(oldToNew) && oldToNew[e.dependentSlot] != invalidActiveSlot {
					remapped = append(remapped, pendingDepEdge{
						dependentSlot:   oldToNew[e.dependentSlot],
						requiredOutcome: e.requiredOutcome,
					})
				}
			}
			if len(remapped) > 0 {
				newPending[upID] = remapped
			}
		}
		if len(newPending) > 0 {
			s.pendingDeps = newPending
		} else {
			s.pendingDeps = nil
		}
	}

	s.activeSlots = newSlots
	s.activeIDArena = newIDArena
	s.activeDepArena = newDepArena
	s.outEdges = newOutEdges
	s.activeExtras = newExtras
	s.activeShardSlots = newShardSlots
	s.rehashActiveBucketsLocked(activeBucketCapFor(len(newSlots)))
}

func (s *ShardedGoalStore) rebuildDAGIndexLocked() {
	s.outEdges = nil
	s.pendingDeps = nil
	s.ring.reset()
	s.pendingCount = 0
	s.readyCount = 0
	s.dequeuedCount = 0

	if s.activeCount == 0 {
		s.releaseActiveMemoryLocked()
		return
	}

	for i := range s.activeSlots {
		s.activeSlots[i].firstOutEdge = 0
		s.activeSlots[i].lastOutEdge = 0
	}

	readySlots := make([]uint32, 0)
	for i := range s.activeSlots {
		slotIdx := uint32(i)
		sl := &s.activeSlots[i]
		if sl.state == shardedStateArchived {
			continue
		}

		unsatisfied := uint32(0)
		if sl.depCount == 1 && sl.flags&activeFlagHasExtra == 0 {
			pos := sl.depOff
			depLen := uint32(s.activeDepArena[pos]) + 1
			depBytes := s.activeDepArena[pos+1 : pos+1+depLen]
			if out, done := s.completed.lookupBytes(depBytes); done {
				if out != shardedOutcomeAccepted {
					unsatisfied = 1
				}
			} else if upSlot, ok := s.findActiveBytesLocked(depBytes); ok {
				unsatisfied = 1
				s.appendOutEdgeLocked(upSlot, slotIdx, shardedOutcomeAccepted)
			} else {
				unsatisfied = 1
				if s.pendingDeps == nil {
					s.pendingDeps = make(map[string][]pendingDepEdge)
				}
				depID := string(depBytes)
				s.pendingDeps[depID] = append(s.pendingDeps[depID], pendingDepEdge{
					dependentSlot:   slotIdx,
					requiredOutcome: shardedOutcomeAccepted,
				})
			}
		} else if sl.depCount > 0 || (sl.flags&activeFlagHasExtra != 0) {
			t := s.materializeActiveLocked(slotIdx)
			deps := normalizedTaskDeps(t)
			for _, dep := range deps {
				reqOut, _ := encodeOutcomeByte(dep.Outcome)
				if out, done := s.completed.lookup(dep.TaskID); done {
					if out == reqOut {
						continue
					}
					unsatisfied++
					continue
				}
				unsatisfied++
				if upSlot, ok := s.findActiveLocked(dep.TaskID); ok {
					s.appendOutEdgeLocked(upSlot, slotIdx, reqOut)
				} else {
					if s.pendingDeps == nil {
						s.pendingDeps = make(map[string][]pendingDepEdge)
					}
					s.pendingDeps[dep.TaskID] = append(s.pendingDeps[dep.TaskID], pendingDepEdge{
						dependentSlot:   slotIdx,
						requiredOutcome: reqOut,
					})
				}
			}
		}
		// Re-fetch pointer in case outEdges grew (activeSlots didn't change, safe either way).
		s.activeSlots[i].inDegree = unsatisfied
		if s.activeSlots[i].state == shardedStateDequeued {
			s.dequeuedCount++
			continue
		}
		if unsatisfied == 0 {
			s.activeSlots[i].state = shardedStateReady
			readySlots = append(readySlots, slotIdx)
		} else {
			s.activeSlots[i].state = shardedStatePending
			s.pendingCount++
		}
	}

	sort.Slice(readySlots, func(i, j int) bool {
		a := &s.activeSlots[readySlots[i]]
		b := &s.activeSlots[readySlots[j]]
		if a.createdSeq != b.createdSeq {
			return a.createdSeq < b.createdSeq
		}
		return bytes.Compare(s.activeIDBytesLocked(readySlots[i]), s.activeIDBytesLocked(readySlots[j])) < 0
	})
	for _, slotIdx := range readySlots {
		s.ring.push(slotIdx)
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
	return s.activeCount + s.completedCount
}

// InDegree returns the current unsatisfied dependency count for taskID in O(1).
func (s *ShardedGoalStore) InDegree(taskID string) (int, bool) {
	if s == nil {
		return 0, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if slotIdx, ok := s.findActiveLocked(taskID); ok {
		return int(s.activeSlots[slotIdx].inDegree), true
	}
	if _, done := s.completed.lookup(taskID); done {
		return 0, true
	}
	return 0, false
}

// GetTask returns a detached copy of taskID from the store index (O(1) for active tasks;
// on-demand single-shard read from ShardBackend for archived terminal completed tasks).
func (s *ShardedGoalStore) GetTask(taskID string) (ShardedTask, error) {
	if s == nil {
		return ShardedTask{}, ErrInvalidShardConfig
	}
	s.mu.RLock()
	if slotIdx, ok := s.findActiveLocked(taskID); ok {
		out := s.materializeActiveLocked(slotIdx)
		s.mu.RUnlock()
		return out, nil
	}
	_, isCompleted := s.completed.lookup(taskID)
	s.mu.RUnlock()
	if !isCompleted {
		return ShardedTask{}, ErrNotFound
	}

	shard := shardForTask(taskID, s.cfg.ShardCount)
	if loader, ok := s.backend.(singleTaskShardLoader); ok {
		task, found, err := loader.loadTaskFromShard(shard, taskID)
		if err != nil {
			return ShardedTask{}, err
		}
		s.readOps.Add(1)
		if !found {
			return ShardedTask{}, ErrNotFound
		}
		return task, nil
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
		return ShardedTask{}, err
	}
	s.readOps.Add(1)
	task, found, err := extractTaskFromShardData(shard, s.cfg.ShardCount, taskID, snap, deltas)
	if err != nil {
		return ShardedTask{}, err
	}
	if !found {
		return ShardedTask{}, ErrNotFound
	}
	return cloneShardedTask(task), nil
}

func extractTaskFromShardData(shard, shardCount int, taskID string, snap *shardSnapshot, deltas []shardLogFrame) (ShardedTask, bool, error) {
	var (
		found   bool
		current ShardedTask
		lastSeq uint64
	)
	if snap != nil {
		if snap.Version != 1 || snap.Shard != shard {
			return ShardedTask{}, false, ErrCorruptStore
		}
		lastSeq = snap.CompactedSeq
		for i := range snap.Tasks {
			if snap.Tasks[i].ID == taskID {
				current = snap.Tasks[i]
				found = true
				break
			}
		}
	}
	for _, f := range deltas {
		if f.Version != 1 || f.Shard != shard {
			return ShardedTask{}, false, ErrCorruptStore
		}
		if snap != nil && f.Seq <= snap.CompactedSeq {
			continue
		}
		if f.Seq != lastSeq+1 {
			return ShardedTask{}, false, ErrCorruptStore
		}
		lastSeq = f.Seq
		switch f.Kind {
		case shardedFrameOpPut:
			for i := range f.Tasks {
				if f.Tasks[i].ID == taskID {
					current = f.Tasks[i]
					found = true
				}
			}
		case shardedFrameOpDeq:
			if found {
				for _, id := range f.TaskIDs {
					if id == taskID {
						current.State = ShardedTaskDequeued
					}
				}
			}
		case shardedFrameOpDone:
			if found {
				for _, c := range f.Completions {
					if c.TaskID == taskID {
						current.State = ShardedTaskCompleted
						current.Outcome = c.Outcome
						current.ResultDigest = c.ResultDigest
					}
				}
			}
		default:
			return ShardedTask{}, false, ErrCorruptStore
		}
	}
	return current, found, nil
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
	tasks, _, _, err := replayShardDataSlice(shard, s.cfg.ShardCount, snap, deltas)
	if err != nil {
		return nil, err
	}
	out := make([]ShardedTask, len(tasks))
	for i := range tasks {
		out[i] = cloneShardedTask(tasks[i])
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
	batchIdx := make(map[string]int, len(tasks))
	prepared := make([]ShardedTask, len(tasks))
	shards := make([]uint16, len(tasks))
	inDegrees := make([]uint32, len(tasks))
	shardCounts := make([]int, s.cfg.ShardCount)
	seqCursor := s.nextCreatedSeq
	addIDBytes := 0
	addDepBytes := 0

	for i, raw := range tasks {
		if err := validateShardedTaskInput(raw); err != nil {
			s.mu.RUnlock()
			return err
		}
		if s.hasTaskLocked(raw.ID) {
			s.mu.RUnlock()
			return ErrExists
		}
		if _, dup := batchIdx[raw.ID]; dup {
			s.mu.RUnlock()
			return ErrExists
		}
		cp := raw
		seqCursor++
		cp.CreatedSeq = seqCursor
		cp.Outcome = ""
		cp.ResultDigest = ""
		cp.State = ShardedTaskPending
		prepared[i] = cp
		batchIdx[cp.ID] = i
		sh := shardForTask(cp.ID, s.cfg.ShardCount)
		shards[i] = uint16(sh)
		shardCounts[sh]++
		addIDBytes += len(cp.ID)
		for _, d := range cp.Dependencies {
			addDepBytes += 1 + len(d)
		}
	}

	// Reject in-batch dependency cycles in O(batch + batch_edges) without scanning active tasks.
	if hasInBatchCycle(prepared, batchIdx) {
		s.mu.RUnlock()
		return ErrTaskSpec
	}

	byShard := make([][]ShardedTask, s.cfg.ShardCount)
	nonEmptyShards := 0
	for sh, cnt := range shardCounts {
		if cnt > 0 {
			byShard[sh] = make([]ShardedTask, 0, cnt)
			nonEmptyShards++
		}
	}

	for i := range prepared {
		t := &prepared[i]
		unsatisfied := uint32(0)
		if len(t.PlannedDeps) == 0 && len(t.Dependencies) == 1 {
			if out, done := s.completed.lookup(t.Dependencies[0]); done {
				if out != shardedOutcomeAccepted {
					unsatisfied = 1
				}
			} else {
				unsatisfied = 1
			}
		} else if len(t.PlannedDeps) > 0 || len(t.Dependencies) > 1 {
			deps := normalizedTaskDeps(*t)
			for _, dep := range deps {
				reqOut, _ := encodeOutcomeByte(dep.Outcome)
				if out, done := s.completed.lookup(dep.TaskID); done {
					if out == reqOut {
						continue
					}
					unsatisfied++
					continue
				}
				unsatisfied++
			}
		}
		inDegrees[i] = unsatisfied
		if unsatisfied == 0 {
			t.State = ShardedTaskReady
		} else {
			t.State = ShardedTaskPending
		}
		sh := shards[i]
		byShard[sh] = append(byShard[sh], *t)
	}

	frames := make([]shardLogFrame, 0, nonEmptyShards)
	for shard := 0; shard < s.cfg.ShardCount; shard++ {
		if len(byShard[shard]) == 0 {
			continue
		}
		frames = append(frames, shardLogFrame{
			Version: 1,
			Shard:   shard,
			Seq:     s.shardLastSeq[shard] + 1,
			Kind:    shardedFrameOpPut,
			Tasks:   byShard[shard],
		})
	}
	s.mu.RUnlock()

	if err := s.appendBatchAtomic(frames); err != nil {
		return err
	}

	s.mu.Lock()
	s.preallocActiveLocked(len(prepared), addIDBytes, addDepBytes)
	addEdges := 0
	for i := range prepared {
		if inDegrees[i] > 0 {
			addEdges += len(prepared[i].Dependencies) + len(prepared[i].PlannedDeps)
		}
	}
	if addEdges > 0 && cap(s.outEdges)-len(s.outEdges) < addEdges {
		s.outEdges = slices.Grow(s.outEdges, addEdges)
	}
	batchSlots := make([]uint32, len(prepared))
	for i := range prepared {
		cp := prepared[i]
		deg := inDegrees[i]
		stByte := shardedStatePending
		if deg == 0 {
			stByte = shardedStateReady
			s.readyCount++
		} else {
			s.pendingCount++
		}
		sh := shards[i]
		slotIdx := s.appendActiveSlotLocked(cp, sh, stByte, deg)
		batchSlots[i] = slotIdx
		s.activeShardSlots[sh] = append(s.activeShardSlots[sh], slotIdx)
		s.shardTaskCounts[sh]++

		if len(s.pendingDeps) > 0 {
			if waiting, ok := s.pendingDeps[cp.ID]; ok {
				for _, e := range waiting {
					s.appendOutEdgeLocked(slotIdx, e.dependentSlot, e.requiredOutcome)
				}
				delete(s.pendingDeps, cp.ID)
				if len(s.pendingDeps) == 0 {
					s.pendingDeps = nil
				}
			}
		}
	}

	for i := range prepared {
		slotIdx := batchSlots[i]
		deg := inDegrees[i]
		if deg == 0 {
			s.ring.push(slotIdx)
			continue
		}
		t := &prepared[i]
		if len(t.PlannedDeps) == 0 && len(t.Dependencies) == 1 {
			depID := t.Dependencies[0]
			if _, done := s.completed.lookup(depID); !done {
				if upSlot, ok := s.findActiveLocked(depID); ok {
					s.appendOutEdgeLocked(upSlot, slotIdx, shardedOutcomeAccepted)
				} else {
					if s.pendingDeps == nil {
						s.pendingDeps = make(map[string][]pendingDepEdge)
					}
					s.pendingDeps[depID] = append(s.pendingDeps[depID], pendingDepEdge{
						dependentSlot:   slotIdx,
						requiredOutcome: shardedOutcomeAccepted,
					})
				}
			}
		} else if len(t.PlannedDeps) > 0 || len(t.Dependencies) > 1 {
			deps := normalizedTaskDeps(*t)
			for _, dep := range deps {
				reqOut, _ := encodeOutcomeByte(dep.Outcome)
				if _, done := s.completed.lookup(dep.TaskID); done {
					continue
				}
				if upSlot, ok := s.findActiveLocked(dep.TaskID); ok {
					s.appendOutEdgeLocked(upSlot, slotIdx, reqOut)
				} else {
					if s.pendingDeps == nil {
						s.pendingDeps = make(map[string][]pendingDepEdge)
					}
					s.pendingDeps[dep.TaskID] = append(s.pendingDeps[dep.TaskID], pendingDepEdge{
						dependentSlot:   slotIdx,
						requiredOutcome: reqOut,
					})
				}
			}
		}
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
	pickedSlots, consumed := s.ring.peekReady(n, func(slotIdx uint32) bool {
		return int(slotIdx) < len(s.activeSlots) && s.activeSlots[slotIdx].state == shardedStateReady
	})
	if len(pickedSlots) == 0 {
		s.mu.RUnlock()
		if consumed > 0 {
			s.mu.Lock()
			s.ring.discard(consumed)
			s.mu.Unlock()
		}
		return nil, nil
	}

	byShard := make([][]string, s.cfg.ShardCount)
	nonEmptyShards := 0
	out := make([]ShardedTask, len(pickedSlots))
	for i, slotIdx := range pickedSlots {
		cp := s.materializeActiveLocked(slotIdx)
		cp.State = ShardedTaskDequeued
		out[i] = cp
		sh := int(s.activeSlots[slotIdx].shard)
		if len(byShard[sh]) == 0 {
			nonEmptyShards++
		}
		byShard[sh] = append(byShard[sh], cp.ID)
	}

	frames := make([]shardLogFrame, 0, nonEmptyShards)
	for shard := 0; shard < s.cfg.ShardCount; shard++ {
		if len(byShard[shard]) == 0 {
			continue
		}
		frames = append(frames, shardLogFrame{
			Version: 1,
			Shard:   shard,
			Seq:     s.shardLastSeq[shard] + 1,
			Kind:    shardedFrameOpDeq,
			TaskIDs: byShard[shard],
		})
	}
	s.mu.RUnlock()

	if err := s.appendBatchAtomic(frames); err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.ring.discard(consumed)
	for _, slotIdx := range pickedSlots {
		if int(slotIdx) < len(s.activeSlots) && s.activeSlots[slotIdx].state == shardedStateReady {
			s.activeSlots[slotIdx].state = shardedStateDequeued
			s.readyCount--
			s.dequeuedCount++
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
// propagating dependency decrements in O(sum(out-degree)), archiving terminal completed
// tasks out of active RAM slabs, and returning newly ready task IDs.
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
	seen := make(map[string]struct{}, len(completions))
	compSlots := make([]uint32, len(completions))
	compOuts := make([]uint8, len(completions))
	byShard := make([][]ShardedTaskCompletion, s.cfg.ShardCount)
	nonEmptyShards := 0
	batchIDBytes := 0

	for i, c := range completions {
		if !validTaskOutcome(c.Outcome) || len(c.ResultDigest) > 4096 || !validUTF8NoControl(c.ResultDigest) {
			s.mu.RUnlock()
			return nil, ErrTaskSpec
		}
		if _, dup := seen[c.TaskID]; dup {
			s.mu.RUnlock()
			return nil, ErrTaskClosed
		}
		seen[c.TaskID] = struct{}{}
		slotIdx, ok := s.findActiveLocked(c.TaskID)
		if !ok {
			if _, done := s.completed.lookup(c.TaskID); done {
				s.mu.RUnlock()
				return nil, ErrTaskClosed
			}
			s.mu.RUnlock()
			return nil, ErrNotFound
		}
		if s.activeSlots[slotIdx].inDegree > 0 {
			s.mu.RUnlock()
			return nil, ErrTaskDependency
		}
		outByte, err := encodeOutcomeByte(c.Outcome)
		if err != nil {
			s.mu.RUnlock()
			return nil, ErrTaskSpec
		}
		compSlots[i] = slotIdx
		compOuts[i] = outByte
		sh := int(s.activeSlots[slotIdx].shard)
		if len(byShard[sh]) == 0 {
			nonEmptyShards++
		}
		byShard[sh] = append(byShard[sh], c)
		batchIDBytes += len(c.TaskID)
	}

	frames := make([]shardLogFrame, 0, nonEmptyShards)
	for shard := 0; shard < s.cfg.ShardCount; shard++ {
		if len(byShard[shard]) == 0 {
			continue
		}
		frames = append(frames, shardLogFrame{
			Version:     1,
			Shard:       shard,
			Seq:         s.shardLastSeq[shard] + 1,
			Kind:        shardedFrameOpDone,
			Completions: byShard[shard],
		})
	}
	s.mu.RUnlock()

	if err := s.appendBatchAtomic(frames); err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.completed.ensureCap(s.completed.count+len(completions), batchIDBytes)
	var newlyReady []string
	for i, c := range completions {
		slotIdx := compSlots[i]
		outByte := compOuts[i]
		sl := &s.activeSlots[slotIdx]
		switch sl.state {
		case shardedStateReady:
			s.readyCount--
		case shardedStateDequeued:
			s.dequeuedCount--
		case shardedStatePending:
			s.pendingCount--
		}
		edgeIdx := sl.firstOutEdge
		sh := int(sl.shard)
		hasExtra := sl.flags&activeFlagHasExtra != 0

		sl.state = shardedStateArchived
		sl.firstOutEdge = 0
		sl.lastOutEdge = 0
		if hasExtra {
			delete(s.activeExtras, slotIdx)
		}
		s.removeActiveBucketLocked(c.TaskID, slotIdx)
		s.completed.add(c.TaskID, outByte)
		s.completedCount++
		s.shardCompletedCounts[sh]++

		for edgeIdx != 0 {
			e := s.outEdges[edgeIdx-1]
			edgeIdx = e.nextEdge
			if e.requiredOutcome != outByte {
				continue
			}
			depSlot := &s.activeSlots[e.dependentSlot]
			if depSlot.state == shardedStateArchived {
				continue
			}
			if depSlot.inDegree > 0 {
				depSlot.inDegree--
			}
			if depSlot.inDegree == 0 && depSlot.state == shardedStatePending {
				depSlot.state = shardedStateReady
				s.pendingCount--
				s.readyCount++
				s.ring.push(e.dependentSlot)
				newlyReady = append(newlyReady, s.activeIDStringLocked(e.dependentSlot))
			}
		}
	}

	if s.activeCount == 0 {
		s.releaseActiveMemoryLocked()
	} else if s.shouldCompactActiveLocked() {
		s.compactActiveLocked()
	}
	s.mu.Unlock()
	return newlyReady, nil
}

func (s *ShardedGoalStore) appendBatchAtomic(frames []shardLogFrame) error {
	if len(frames) == 0 {
		return nil
	}
	if !slices.IsSortedFunc(frames, func(a, b shardLogFrame) int {
		if a.Shard < b.Shard {
			return -1
		}
		if a.Shard > b.Shard {
			return 1
		}
		return 0
	}) {
		sort.Slice(frames, func(i, j int) bool {
			return frames[i].Shard < frames[j].Shard
		})
	}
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

	snap, err := s.buildShardSnapshotForCompaction(shard)
	if err != nil {
		return err
	}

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

// CompactAll compacts all shards in parallel, trimming append-only logs into bounded snapshots
// while streaming per shard to bound peak transient memory.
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
	newSizes := make([]int64, n)
	if lb, ok := s.backend.(*localShardBackend); ok {
		err := runParallelOrdered(n, 0, func(shard int) error {
			snap, err := s.buildShardSnapshotForCompaction(shard)
			if err != nil {
				return err
			}
			sz, err := lb.compactShardNoDirSync(shard, snap)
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
			snap, err := s.buildShardSnapshotForCompaction(shard)
			if err != nil {
				return err
			}
			sz, err := s.backend.CompactShard(shard, snap)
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

func replayShardDataSlice(shard, shardCount int, snap *shardSnapshot, deltas []shardLogFrame) ([]ShardedTask, map[string]int, uint64, error) {
	totalPut := 0
	if snap != nil {
		if snap.Version != 1 || snap.Shard != shard {
			return nil, nil, 0, ErrCorruptStore
		}
		totalPut += len(snap.Tasks)
	}
	for i := range deltas {
		f := &deltas[i]
		if snap != nil && f.Seq <= snap.CompactedSeq {
			continue
		}
		if f.Kind == shardedFrameOpPut {
			totalPut += len(f.Tasks)
		}
	}
	tasks := make([]ShardedTask, 0, totalPut)
	idxByID := make(map[string]int, totalPut)
	var lastSeq uint64
	if snap != nil {
		lastSeq = snap.CompactedSeq
		for i := range snap.Tasks {
			t := snap.Tasks[i]
			if shardForTask(t.ID, shardCount) != shard {
				return nil, nil, 0, ErrCorruptStore
			}
			if _, dup := idxByID[t.ID]; dup {
				return nil, nil, 0, ErrCorruptStore
			}
			idxByID[t.ID] = len(tasks)
			tasks = append(tasks, t)
		}
	}
	for _, f := range deltas {
		if f.Version != 1 || f.Shard != shard {
			return nil, nil, 0, ErrCorruptStore
		}
		if snap != nil && f.Seq <= snap.CompactedSeq {
			continue
		}
		if f.Seq != lastSeq+1 {
			return nil, nil, 0, ErrCorruptStore
		}
		lastSeq = f.Seq
		switch f.Kind {
		case shardedFrameOpPut:
			for i := range f.Tasks {
				t := f.Tasks[i]
				if shardForTask(t.ID, shardCount) != shard {
					return nil, nil, 0, ErrCorruptStore
				}
				if _, dup := idxByID[t.ID]; dup {
					return nil, nil, 0, ErrCorruptStore
				}
				idxByID[t.ID] = len(tasks)
				tasks = append(tasks, t)
			}
		case shardedFrameOpDeq:
			for _, id := range f.TaskIDs {
				idx, ok := idxByID[id]
				if !ok || tasks[idx].State == ShardedTaskCompleted {
					return nil, nil, 0, ErrCorruptStore
				}
				tasks[idx].State = ShardedTaskDequeued
			}
		case shardedFrameOpDone:
			for _, c := range f.Completions {
				idx, ok := idxByID[c.TaskID]
				if !ok || tasks[idx].State == ShardedTaskCompleted {
					return nil, nil, 0, ErrCorruptStore
				}
				tasks[idx].State = ShardedTaskCompleted
				tasks[idx].Outcome = c.Outcome
				tasks[idx].ResultDigest = c.ResultDigest
			}
		default:
			return nil, nil, 0, ErrCorruptStore
		}
	}
	return tasks, idxByID, lastSeq, nil
}

// buildShardSnapshotForCompaction constructs the full sorted snapshot for shard
// under s.writeMu. Active tasks come from RAM slabs; if shard has archived completed
// tasks, those immutable terminal records are recovered from ShardBackend for this shard only.
func (s *ShardedGoalStore) buildShardSnapshotForCompaction(shard int) (shardSnapshot, error) {
	s.mu.RLock()
	compactedSeq := s.shardLastSeq[shard]
	hasArchived := s.shardCompletedCounts[shard] > 0
	slotList := s.activeShardSlots[shard]
	activeList := make([]ShardedTask, 0, len(slotList))
	for _, slotIdx := range slotList {
		if int(slotIdx) < len(s.activeSlots) && s.activeSlots[slotIdx].state != shardedStateArchived {
			activeList = append(activeList, s.materializeActiveLocked(slotIdx))
		}
	}
	s.mu.RUnlock()

	var tasks []ShardedTask
	if !hasArchived {
		tasks = activeList
	} else {
		var (
			prevSnap   *shardSnapshot
			prevDeltas []shardLogFrame
			err        error
		)
		if ro, ok := s.backend.(readOnlyShardLoader); ok {
			prevSnap, prevDeltas, _, err = ro.loadShardReadOnly(shard)
		} else {
			prevSnap, prevDeltas, _, err = s.backend.LoadShard(shard)
		}
		if err != nil {
			return shardSnapshot{}, err
		}
		replayed, idxByID, _, err := replayShardDataSlice(shard, s.cfg.ShardCount, prevSnap, prevDeltas)
		if err != nil {
			return shardSnapshot{}, err
		}
		// Overlay up-to-date RAM state (e.g. Pending -> Ready transitions) for active tasks.
		for i := range activeList {
			t := activeList[i]
			if idx, ok := idxByID[t.ID]; ok {
				replayed[idx] = t
			} else {
				idxByID[t.ID] = len(replayed)
				replayed = append(replayed, t)
			}
		}
		tasks = replayed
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
		CompactedSeq: compactedSeq,
		Tasks:        tasks,
	}, nil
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
		ShardCount:     s.cfg.ShardCount,
		TotalTasks:     s.activeCount + s.completedCount,
		PendingTasks:   s.pendingCount,
		ReadyTasks:     s.readyCount,
		DequeuedTasks:  s.dequeuedCount,
		CompletedTasks: s.completedCount,
		PerShardTasks:  make([]int, s.cfg.ShardCount),
		PerShardBytes:  make([]int64, s.cfg.ShardCount),
		LogAppends:     s.logAppends.Load(),
		Compactions:    s.compactions.Load(),
		ReadOps:        s.readOps.Load(),
		WriteOps:       s.writeOps.Load(),
	}
	for i := 0; i < s.cfg.ShardCount; i++ {
		st.PerShardTasks[i] = s.shardTaskCounts[i]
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

const (
	shardBufPoolMaxCap = 512 << 10 // cap pooled buffers at 512 KiB so pools never retain oversized slabs
)

var shardByteBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 4096)
		return &b
	},
}

func getShardBuf(hint int) *[]byte {
	bp := shardByteBufPool.Get().(*[]byte)
	if cap(*bp) < hint {
		*bp = make([]byte, 0, hint)
	} else {
		*bp = (*bp)[:0]
	}
	return bp
}

func putShardBuf(bp *[]byte) {
	if bp == nil || cap(*bp) > shardBufPoolMaxCap {
		return
	}
	*bp = (*bp)[:0]
	shardByteBufPool.Put(bp)
}

func uvarintLen(x uint64) int {
	n := 1
	for x >= 0x80 {
		x >>= 7
		n++
	}
	return n
}

func binStringLen(s string) int {
	return uvarintLen(uint64(len(s))) + len(s)
}

func exactBinTaskWireSize(t ShardedTask) (int, error) {
	if _, err := encodeStateByte(t.State); err != nil {
		return 0, err
	}
	if _, err := encodeOutcomeByte(t.Outcome); err != nil {
		return 0, err
	}
	n := binStringLen(t.ID) + binStringLen(t.GoalID) + binStringLen(t.Purpose) + binStringLen(t.Scope)
	n += uvarintLen(uint64(len(t.Dependencies)))
	for _, d := range t.Dependencies {
		n += binStringLen(d)
	}
	n += uvarintLen(uint64(len(t.PlannedDeps)))
	for _, pd := range t.PlannedDeps {
		if _, err := encodeOutcomeByte(pd.Outcome); err != nil {
			return 0, err
		}
		n += binStringLen(pd.TaskID) + 1
	}
	if t.Spec == nil {
		n++
	} else {
		rawSpec, err := json.Marshal(t.Spec)
		if err != nil {
			return 0, err
		}
		n += 1 + uvarintLen(uint64(len(rawSpec))) + len(rawSpec)
	}
	n += 2 + binStringLen(t.ResultDigest) + uvarintLen(t.CreatedSeq)
	return n, nil
}

func exactShardLogFrameWireSize(f shardLogFrame) (int64, error) {
	if f.Version != 1 || f.Shard < 0 || f.Shard > 65535 {
		return 0, ErrCorruptStore
	}
	n := 16
	switch f.Kind {
	case shardedFrameOpPut:
		n += uvarintLen(uint64(len(f.Tasks)))
		for i := range f.Tasks {
			tn, err := exactBinTaskWireSize(f.Tasks[i])
			if err != nil {
				return 0, err
			}
			n += tn
		}
	case shardedFrameOpDeq:
		n += uvarintLen(uint64(len(f.TaskIDs)))
		for _, id := range f.TaskIDs {
			n += binStringLen(id)
		}
	case shardedFrameOpDone:
		n += uvarintLen(uint64(len(f.Completions)))
		for i := range f.Completions {
			c := &f.Completions[i]
			if _, err := encodeOutcomeByte(c.Outcome); err != nil {
				return 0, err
			}
			n += binStringLen(c.TaskID) + 1 + binStringLen(c.ResultDigest)
		}
	default:
		return 0, ErrCorruptStore
	}
	return int64(n), nil
}

func exactShardSnapshotWireSize(snap shardSnapshot) (int64, error) {
	if snap.Version != 1 || snap.Shard < 0 || snap.Shard > 65535 {
		return 0, ErrCorruptStore
	}
	n := 15 + uvarintLen(uint64(len(snap.Tasks)))
	for i := range snap.Tasks {
		tn, err := exactBinTaskWireSize(snap.Tasks[i])
		if err != nil {
			return 0, err
		}
		n += tn
	}
	return int64(n), nil
}

// ---------------------------------------------------------------------------
// Zero-state compact codec for memoryShardBackend (stack string dict + raw
// 32-byte hex packing + prefix coding; zero flate state, 100% noscan blobs)
// ---------------------------------------------------------------------------

func shardedIsLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func shardedFromHexNibble(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c - 'a' + 10
}

func appendCompactHexOrStr(buf []byte, s string) []byte {
	if s == "" {
		return append(buf, 0)
	}
	if shardedIsLowerHex64(s) {
		buf = append(buf, 1)
		var raw [32]byte
		for i := 0; i < 32; i++ {
			raw[i] = (shardedFromHexNibble(s[i*2]) << 4) | shardedFromHexNibble(s[i*2+1])
		}
		return append(buf, raw[:]...)
	}
	buf = append(buf, 2)
	return appendBinString(buf, s)
}

func readCompactHexOrStr(data []byte, pos int) (string, int, error) {
	if pos >= len(data) {
		return "", pos, ErrCorruptStore
	}
	tag := data[pos]
	pos++
	switch tag {
	case 0:
		return "", pos, nil
	case 1:
		if pos+32 > len(data) {
			return "", pos, ErrCorruptStore
		}
		var hexBuf [64]byte
		hex.Encode(hexBuf[:], data[pos:pos+32])
		return string(hexBuf[:]), pos + 32, nil
	case 2:
		return readBinString(data, pos)
	default:
		return "", pos, ErrCorruptStore
	}
}

func sharedPrefixLen255(a, b string) int {
	limit := len(a)
	if len(b) < limit {
		limit = len(b)
	}
	if limit > 255 {
		limit = 255
	}
	i := 0
	for i < limit && a[i] == b[i] {
		i++
	}
	return i
}

func appendPrefixCoded(buf []byte, base, s string) []byte {
	common := sharedPrefixLen255(base, s)
	buf = append(buf, byte(common))
	return appendBinString(buf, s[common:])
}

func readPrefixCodedBytes(data []byte, pos int, base []byte, dst []byte) ([]byte, int, error) {
	if pos >= len(data) {
		return nil, pos, ErrCorruptStore
	}
	common := int(data[pos])
	pos++
	if common > len(base) {
		return nil, pos, ErrCorruptStore
	}
	suf, nextPos, err := readBinBytes(data, pos)
	if err != nil {
		return nil, pos, err
	}
	out := append(dst[:0], base[:common]...)
	out = append(out, suf...)
	return out, nextPos, nil
}

type memCompactDict struct {
	vals [32]string
	n    int
}

func (d *memCompactDict) encode(buf []byte, s string) []byte {
	if s == "" {
		return append(buf, 0x7f)
	}
	for i := 0; i < d.n; i++ {
		if d.vals[i] == s {
			return append(buf, byte(0x80|i))
		}
	}
	if d.n < len(d.vals) {
		d.vals[d.n] = s
		d.n++
		buf = append(buf, 0x40)
		return appendCompactHexOrStr(buf, s)
	}
	buf = append(buf, 0x00)
	return appendCompactHexOrStr(buf, s)
}

func (d *memCompactDict) decode(data []byte, pos int) (string, int, error) {
	if pos >= len(data) {
		return "", pos, ErrCorruptStore
	}
	b := data[pos]
	pos++
	if b == 0x7f {
		return "", pos, nil
	}
	if b&0x80 != 0 {
		idx := int(b & 0x7f)
		if idx >= d.n {
			return "", pos, ErrCorruptStore
		}
		return d.vals[idx], pos, nil
	}
	switch b {
	case 0x40:
		s, nextPos, err := readCompactHexOrStr(data, pos)
		if err != nil {
			return "", pos, err
		}
		if d.n >= len(d.vals) {
			return "", pos, ErrCorruptStore
		}
		s = unique.Make(s).Value()
		d.vals[d.n] = s
		d.n++
		return s, nextPos, nil
	case 0x00:
		return readCompactHexOrStr(data, pos)
	default:
		return "", pos, ErrCorruptStore
	}
}

func appendMemCompactTask(buf []byte, t ShardedTask, prevID *string, dict *memCompactDict) ([]byte, error) {
	stByte, err := encodeStateByte(t.State)
	if err != nil {
		return nil, err
	}
	outByte, err := encodeOutcomeByte(t.Outcome)
	if err != nil {
		return nil, err
	}
	buf = appendPrefixCoded(buf, *prevID, t.ID)
	*prevID = t.ID
	buf = dict.encode(buf, t.GoalID)
	buf = dict.encode(buf, t.Purpose)
	buf = dict.encode(buf, t.Scope)
	buf = binary.AppendUvarint(buf, uint64(len(t.Dependencies)))
	for _, d := range t.Dependencies {
		buf = appendPrefixCoded(buf, t.ID, d)
	}
	buf = binary.AppendUvarint(buf, uint64(len(t.PlannedDeps)))
	for _, pd := range t.PlannedDeps {
		pdOut, err := encodeOutcomeByte(pd.Outcome)
		if err != nil {
			return nil, err
		}
		buf = appendPrefixCoded(buf, t.ID, pd.TaskID)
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
	buf = append(buf, (stByte<<4)|outByte)
	buf = appendCompactHexOrStr(buf, t.ResultDigest)
	buf = binary.AppendUvarint(buf, t.CreatedSeq)
	return buf, nil
}

func readMemCompactTask(data []byte, pos int, prevID *[]byte, scratch *[]byte, dict *memCompactDict, depSlab *[]string) (ShardedTask, int, error) {
	var t ShardedTask
	var err error
	idBytes, pos, err := readPrefixCodedBytes(data, pos, *prevID, *scratch)
	if err != nil {
		return ShardedTask{}, pos, err
	}
	*scratch = idBytes
	*prevID = append((*prevID)[:0], idBytes...)
	t.ID = string(idBytes)

	if t.GoalID, pos, err = dict.decode(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}
	if t.Purpose, pos, err = dict.decode(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}
	if t.Scope, pos, err = dict.decode(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}

	depCnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || depCnt > uint64(len(data)-pos) {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	pos += read
	if depCnt > 0 {
		var deps []string
		if depSlab != nil && depCnt <= 8 {
			if cap(*depSlab)-len(*depSlab) < int(depCnt) {
				*depSlab = make([]string, 0, max(int(depCnt), 64))
			}
			base := len(*depSlab)
			*depSlab = (*depSlab)[:base+int(depCnt)]
			deps = (*depSlab)[base : base+int(depCnt) : base+int(depCnt)]
		} else {
			deps = make([]string, depCnt)
		}
		for i := uint64(0); i < depCnt; i++ {
			var depBytes []byte
			depBytes, pos, err = readPrefixCodedBytes(data, pos, *prevID, *scratch)
			if err != nil {
				return ShardedTask{}, pos, err
			}
			*scratch = depBytes
			deps[i] = string(depBytes)
		}
		t.Dependencies = deps
	}

	pdCnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || pdCnt > uint64(len(data)-pos) {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	pos += read
	if pdCnt > 0 {
		t.PlannedDeps = make([]ShardedTaskDep, pdCnt)
		for i := uint64(0); i < pdCnt; i++ {
			var pdBytes []byte
			pdBytes, pos, err = readPrefixCodedBytes(data, pos, *prevID, *scratch)
			if err != nil {
				return ShardedTask{}, pos, err
			}
			*scratch = pdBytes
			t.PlannedDeps[i].TaskID = string(pdBytes)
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
		if r <= 0 || specLen > uint64(len(data)-pos-r) {
			return ShardedTask{}, pos, ErrCorruptStore
		}
		pos += r
		var sp TaskSpec
		if json.Unmarshal(data[pos:pos+int(specLen)], &sp) != nil {
			return ShardedTask{}, pos, ErrCorruptStore
		}
		pos += int(specLen)
		t.Spec = &sp
	default:
		return ShardedTask{}, pos, ErrCorruptStore
	}

	if pos >= len(data) {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	packed := data[pos]
	pos++
	if t.State, err = decodeStateByte(packed >> 4); err != nil {
		return ShardedTask{}, pos, err
	}
	if t.Outcome, err = decodeOutcomeByte(packed & 0x0f); err != nil {
		return ShardedTask{}, pos, err
	}
	if t.ResultDigest, pos, err = readCompactHexOrStr(data, pos); err != nil {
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

func encodeMemCompactLogFrame(f shardLogFrame) ([]byte, error) {
	if f.Version != 1 || f.Shard < 0 || f.Shard > 65535 {
		return nil, ErrCorruptStore
	}
	var kindByte byte
	est := 16
	switch f.Kind {
	case shardedFrameOpPut:
		kindByte = 1
		est += len(f.Tasks)*56 + 128
	case shardedFrameOpDeq:
		kindByte = 2
		est += len(f.TaskIDs)*10 + 16
	case shardedFrameOpDone:
		kindByte = 3
		est += len(f.Completions)*44 + 16
	default:
		return nil, ErrCorruptStore
	}
	bp := getShardBuf(est)
	defer putShardBuf(bp)
	buf := (*bp)[:0]
	buf = append(buf, byte(f.Version))
	buf = binary.BigEndian.AppendUint16(buf, uint16(f.Shard))
	buf = binary.BigEndian.AppendUint64(buf, f.Seq)
	buf = append(buf, kindByte)
	var prevID string
	var dict memCompactDict
	switch kindByte {
	case 1:
		buf = binary.AppendUvarint(buf, uint64(len(f.Tasks)))
		for i := range f.Tasks {
			var err error
			if buf, err = appendMemCompactTask(buf, f.Tasks[i], &prevID, &dict); err != nil {
				return nil, err
			}
		}
	case 2:
		buf = binary.AppendUvarint(buf, uint64(len(f.TaskIDs)))
		for _, id := range f.TaskIDs {
			buf = appendPrefixCoded(buf, prevID, id)
			prevID = id
		}
	case 3:
		buf = binary.AppendUvarint(buf, uint64(len(f.Completions)))
		for i := range f.Completions {
			c := &f.Completions[i]
			ob, err := encodeOutcomeByte(c.Outcome)
			if err != nil {
				return nil, err
			}
			buf = appendPrefixCoded(buf, prevID, c.TaskID)
			prevID = c.TaskID
			buf = append(buf, ob)
			buf = appendCompactHexOrStr(buf, c.ResultDigest)
		}
	}
	*bp = buf
	out := make([]byte, len(buf))
	copy(out, buf)
	return out, nil
}

func decodeMemCompactLogFrame(data []byte) (shardLogFrame, error) {
	if len(data) < 12 {
		return shardLogFrame{}, ErrCorruptStore
	}
	f := shardLogFrame{
		Version: int(data[0]),
		Shard:   int(binary.BigEndian.Uint16(data[1:3])),
		Seq:     binary.BigEndian.Uint64(data[3:11]),
	}
	if f.Version != 1 {
		return shardLogFrame{}, ErrCorruptStore
	}
	kindByte := data[11]
	pos := 12
	cnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || cnt > uint64(len(data)-pos) {
		return shardLogFrame{}, ErrCorruptStore
	}
	pos += read
	var prevID, scratch []byte
	var dict memCompactDict
	var depSlab []string
	var err error
	switch kindByte {
	case 1:
		f.Kind = shardedFrameOpPut
		if cnt > 0 {
			f.Tasks = make([]ShardedTask, cnt)
			for i := uint64(0); i < cnt; i++ {
				if f.Tasks[i], pos, err = readMemCompactTask(data, pos, &prevID, &scratch, &dict, &depSlab); err != nil {
					return shardLogFrame{}, err
				}
			}
		}
	case 2:
		f.Kind = shardedFrameOpDeq
		if cnt > 0 {
			f.TaskIDs = make([]string, cnt)
			for i := uint64(0); i < cnt; i++ {
				var idBytes []byte
				idBytes, pos, err = readPrefixCodedBytes(data, pos, prevID, scratch)
				if err != nil {
					return shardLogFrame{}, err
				}
				scratch = idBytes
				prevID = append(prevID[:0], idBytes...)
				f.TaskIDs[i] = string(idBytes)
			}
		}
	case 3:
		f.Kind = shardedFrameOpDone
		if cnt > 0 {
			f.Completions = make([]ShardedTaskCompletion, cnt)
			for i := uint64(0); i < cnt; i++ {
				var idBytes []byte
				idBytes, pos, err = readPrefixCodedBytes(data, pos, prevID, scratch)
				if err != nil {
					return shardLogFrame{}, err
				}
				scratch = idBytes
				prevID = append(prevID[:0], idBytes...)
				f.Completions[i].TaskID = string(idBytes)
				if pos >= len(data) {
					return shardLogFrame{}, ErrCorruptStore
				}
				if f.Completions[i].Outcome, err = decodeOutcomeByte(data[pos]); err != nil {
					return shardLogFrame{}, err
				}
				pos++
				if f.Completions[i].ResultDigest, pos, err = readCompactHexOrStr(data, pos); err != nil {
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

func encodeMemCompactSnapshot(snap shardSnapshot) ([]byte, error) {
	if snap.Version != 1 || snap.Shard < 0 || snap.Shard > 65535 {
		return nil, ErrCorruptStore
	}
	bp := getShardBuf(16 + len(snap.Tasks)*56 + 128)
	defer putShardBuf(bp)
	buf := (*bp)[:0]
	buf = append(buf, byte(snap.Version))
	buf = binary.BigEndian.AppendUint16(buf, uint16(snap.Shard))
	buf = binary.BigEndian.AppendUint64(buf, snap.CompactedSeq)
	buf = binary.AppendUvarint(buf, uint64(len(snap.Tasks)))
	var prevID string
	var dict memCompactDict
	for i := range snap.Tasks {
		var err error
		if buf, err = appendMemCompactTask(buf, snap.Tasks[i], &prevID, &dict); err != nil {
			return nil, err
		}
	}
	*bp = buf
	out := make([]byte, len(buf))
	copy(out, buf)
	return out, nil
}

func decodeMemCompactSnapshot(data []byte) (shardSnapshot, error) {
	if len(data) < 12 {
		return shardSnapshot{}, ErrCorruptStore
	}
	snap := shardSnapshot{
		Version:      int(data[0]),
		Shard:        int(binary.BigEndian.Uint16(data[1:3])),
		CompactedSeq: binary.BigEndian.Uint64(data[3:11]),
	}
	if snap.Version != 1 {
		return shardSnapshot{}, ErrCorruptStore
	}
	pos := 11
	cnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || cnt > uint64(len(data)-pos) {
		return shardSnapshot{}, ErrCorruptStore
	}
	pos += read
	if cnt > 0 {
		snap.Tasks = make([]ShardedTask, cnt)
		var prevID, scratch []byte
		var dict memCompactDict
		var depSlab []string
		var err error
		for i := uint64(0); i < cnt; i++ {
			if snap.Tasks[i], pos, err = readMemCompactTask(data, pos, &prevID, &scratch, &dict, &depSlab); err != nil {
				return shardSnapshot{}, err
			}
		}
	}
	if pos != len(data) {
		return shardSnapshot{}, ErrCorruptStore
	}
	return snap, nil
}

func decodeMemCompactSnapshotCold(data []byte, shard, shardCount int, byteSize int64) (coldShardLoadResult, error) {
	if len(data) < 12 {
		return coldShardLoadResult{}, ErrCorruptStore
	}
	version := int(data[0])
	snapShard := int(binary.BigEndian.Uint16(data[1:3]))
	compactedSeq := binary.BigEndian.Uint64(data[3:11])
	if version != 1 || snapShard != shard {
		return coldShardLoadResult{}, ErrCorruptStore
	}
	pos := 11
	cnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || cnt > uint64(len(data)-pos) {
		return coldShardLoadResult{}, ErrCorruptStore
	}
	pos += read
	res := coldShardLoadResult{
		lastSeq: compactedSeq,
		bytes:   byteSize,
	}
	if cnt > 0 {
		res.completedOutcomes = make([]uint8, 0, cnt)
		res.completedIDs = make([]byte, 0, cnt*12)
	}
	var prevID, scratch []byte
	var dict memCompactDict
	var depSlab []string
	for i := uint64(0); i < cnt; i++ {
		// Decode dict entries monotonically so dict state stays exact even when skipping completed tasks.
		t, nextPos, err := readMemCompactTask(data, pos, &prevID, &scratch, &dict, &depSlab)
		if err != nil {
			return coldShardLoadResult{}, err
		}
		if shardForTask(t.ID, shardCount) != shard {
			return coldShardLoadResult{}, ErrCorruptStore
		}
		if t.CreatedSeq > res.maxCreatedSeq {
			res.maxCreatedSeq = t.CreatedSeq
		}
		if t.State == ShardedTaskCompleted {
			outByte, err := encodeOutcomeByte(t.Outcome)
			if err != nil {
				return coldShardLoadResult{}, err
			}
			if len(t.ID) >= 1 && len(t.ID) <= 256 {
				res.completedIDs = append(res.completedIDs, byte(len(t.ID)-1))
				res.completedIDs = append(res.completedIDs, t.ID...)
				res.completedOutcomes = append(res.completedOutcomes, outByte)
			} else {
				res.completedOverflow = append(res.completedOverflow, completedKV{id: t.ID, outcome: outByte})
			}
			res.completedCount++
		} else {
			res.activeTasks = append(res.activeTasks, t)
		}
		pos = nextPos
	}
	if pos != len(data) {
		return coldShardLoadResult{}, ErrCorruptStore
	}
	if len(res.completedOutcomes) == 0 {
		res.completedOutcomes = nil
		res.completedIDs = nil
	}
	return res, nil
}

func estimatedBinTaskSize(t ShardedTask) int {
	n := binStringLen(t.ID) + binStringLen(t.GoalID) + binStringLen(t.Purpose) + binStringLen(t.Scope)
	n += uvarintLen(uint64(len(t.Dependencies)))
	for _, d := range t.Dependencies {
		n += binStringLen(d)
	}
	n += uvarintLen(uint64(len(t.PlannedDeps)))
	for _, pd := range t.PlannedDeps {
		n += binStringLen(pd.TaskID) + 1
	}
	if t.Spec == nil {
		n++
	} else {
		n += 256
	}
	n += 2 + binStringLen(t.ResultDigest) + uvarintLen(t.CreatedSeq)
	return n
}

func estimatedShardLogFrameSize(f shardLogFrame) int {
	est := 16
	switch f.Kind {
	case shardedFrameOpPut:
		est += uvarintLen(uint64(len(f.Tasks)))
		for i := range f.Tasks {
			est += estimatedBinTaskSize(f.Tasks[i])
		}
	case shardedFrameOpDeq:
		est += uvarintLen(uint64(len(f.TaskIDs)))
		for _, id := range f.TaskIDs {
			est += binStringLen(id)
		}
	case shardedFrameOpDone:
		est += uvarintLen(uint64(len(f.Completions)))
		for i := range f.Completions {
			est += binStringLen(f.Completions[i].TaskID) + 1 + binStringLen(f.Completions[i].ResultDigest)
		}
	}
	return est
}

func estimatedShardSnapshotSize(snap shardSnapshot) int {
	est := 15 + uvarintLen(uint64(len(snap.Tasks)))
	for i := range snap.Tasks {
		est += estimatedBinTaskSize(snap.Tasks[i])
	}
	return est
}

func appendBinString(buf []byte, s string) []byte {
	buf = binary.AppendUvarint(buf, uint64(len(s)))
	return append(buf, s...)
}

func readBinBytes(data []byte, pos int) ([]byte, int, error) {
	n, read := binary.Uvarint(data[pos:])
	if read <= 0 {
		return nil, pos, ErrCorruptStore
	}
	pos += read
	if n > uint64(len(data)-pos) {
		return nil, pos, ErrCorruptStore
	}
	return data[pos : pos+int(n)], pos + int(n), nil
}

func readBinString(data []byte, pos int) (string, int, error) {
	b, nextPos, err := readBinBytes(data, pos)
	if err != nil {
		return "", pos, err
	}
	if len(b) == 0 {
		return "", nextPos, nil
	}
	return string(b), nextPos, nil
}

// readBinStringDedup avoids heap allocations for repeated metadata strings (GoalID/Purpose/Scope)
// by zero-alloc comparing against last and backing distinct values with unique.Handle[string].
func readBinStringDedup(data []byte, pos int, last *string, internUnique bool) (string, int, error) {
	b, nextPos, err := readBinBytes(data, pos)
	if err != nil {
		return "", pos, err
	}
	if len(b) == 0 {
		return "", nextPos, nil
	}
	if len(b) == len(*last) && string(b) == *last {
		return *last, nextPos, nil
	}
	var s string
	if internUnique {
		s = unique.Make(string(b)).Value()
	} else {
		s = string(b)
	}
	*last = s
	return s, nextPos, nil
}

type binDecodeCache struct {
	lastGoal    string
	lastPurpose string
	lastScope   string
	depSlab     []string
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

func readBinTaskWithCache(data []byte, pos int, cache *binDecodeCache) (ShardedTask, int, error) {
	var t ShardedTask
	var err error
	if t.ID, pos, err = readBinString(data, pos); err != nil {
		return ShardedTask{}, pos, err
	}
	if cache != nil {
		if t.GoalID, pos, err = readBinStringDedup(data, pos, &cache.lastGoal, true); err != nil {
			return ShardedTask{}, pos, err
		}
		if t.Purpose, pos, err = readBinStringDedup(data, pos, &cache.lastPurpose, true); err != nil {
			return ShardedTask{}, pos, err
		}
		if t.Scope, pos, err = readBinStringDedup(data, pos, &cache.lastScope, true); err != nil {
			return ShardedTask{}, pos, err
		}
	} else {
		if t.GoalID, pos, err = readBinString(data, pos); err != nil {
			return ShardedTask{}, pos, err
		}
		if t.Purpose, pos, err = readBinString(data, pos); err != nil {
			return ShardedTask{}, pos, err
		}
		if t.Scope, pos, err = readBinString(data, pos); err != nil {
			return ShardedTask{}, pos, err
		}
	}
	depCnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || depCnt > uint64(len(data)-pos) {
		return ShardedTask{}, pos, ErrCorruptStore
	}
	pos += read
	if depCnt > 0 {
		var deps []string
		if cache != nil && depCnt <= 8 {
			if cap(cache.depSlab)-len(cache.depSlab) < int(depCnt) {
				cache.depSlab = make([]string, 0, max(int(depCnt), 64))
			}
			base := len(cache.depSlab)
			cache.depSlab = cache.depSlab[:base+int(depCnt)]
			deps = cache.depSlab[base : base+int(depCnt) : base+int(depCnt)]
		} else {
			deps = make([]string, depCnt)
		}
		for i := uint64(0); i < depCnt; i++ {
			if deps[i], pos, err = readBinString(data, pos); err != nil {
				return ShardedTask{}, pos, err
			}
		}
		t.Dependencies = deps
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

// skipOrScanBinTask validates a binary task record in-place and returns its exact
// byte span and key header fields without allocating any strings or slices.
func scanBinTaskRaw(data []byte, pos int) (
	startPos int,
	nextPos int,
	idBytes []byte,
	stateByte byte,
	outcomeByte byte,
	createdSeq uint64,
	err error,
) {
	startPos = pos
	if idBytes, pos, err = readBinBytes(data, pos); err != nil {
		return startPos, pos, nil, 0, 0, 0, err
	}
	if _, pos, err = readBinBytes(data, pos); err != nil { // GoalID
		return startPos, pos, nil, 0, 0, 0, err
	}
	if _, pos, err = readBinBytes(data, pos); err != nil { // Purpose
		return startPos, pos, nil, 0, 0, 0, err
	}
	if _, pos, err = readBinBytes(data, pos); err != nil { // Scope
		return startPos, pos, nil, 0, 0, 0, err
	}
	depCnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || depCnt > uint64(len(data)-pos) {
		return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
	}
	pos += read
	for i := uint64(0); i < depCnt; i++ {
		if _, pos, err = readBinBytes(data, pos); err != nil {
			return startPos, pos, nil, 0, 0, 0, err
		}
	}
	pdCnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || pdCnt > uint64(len(data)-pos) {
		return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
	}
	pos += read
	for i := uint64(0); i < pdCnt; i++ {
		if _, pos, err = readBinBytes(data, pos); err != nil {
			return startPos, pos, nil, 0, 0, 0, err
		}
		if pos >= len(data) {
			return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
		}
		if _, err = decodeOutcomeByte(data[pos]); err != nil {
			return startPos, pos, nil, 0, 0, 0, err
		}
		pos++
	}
	if pos >= len(data) {
		return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
	}
	hasSpec := data[pos]
	pos++
	switch hasSpec {
	case 0:
	case 1:
		specLen, r := binary.Uvarint(data[pos:])
		if r <= 0 {
			return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
		}
		pos += r
		if specLen > uint64(len(data)-pos) {
			return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
		}
		var sp TaskSpec
		if json.Unmarshal(data[pos:pos+int(specLen)], &sp) != nil {
			return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
		}
		pos += int(specLen)
	default:
		return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
	}
	if pos+2 > len(data) {
		return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
	}
	stateByte = data[pos]
	outcomeByte = data[pos+1]
	if _, err = decodeStateByte(stateByte); err != nil {
		return startPos, pos, nil, 0, 0, 0, err
	}
	if _, err = decodeOutcomeByte(outcomeByte); err != nil {
		return startPos, pos, nil, 0, 0, 0, err
	}
	pos += 2
	if _, pos, err = readBinBytes(data, pos); err != nil { // ResultDigest
		return startPos, pos, nil, 0, 0, 0, err
	}
	cSeq, r := binary.Uvarint(data[pos:])
	if r <= 0 {
		return startPos, pos, nil, 0, 0, 0, ErrCorruptStore
	}
	pos += r
	return startPos, pos, idBytes, stateByte, outcomeByte, cSeq, nil
}

// decodeShardSnapshotCold streams a binary shardSnapshot directly into packed completed
// IDs + active tasks, performing all format/shard/JSON checks while allocating ZERO
// ShardedTask/string/slice objects for completed terminal tasks.
func decodeShardSnapshotCold(data []byte, shard, shardCount int, byteSize int64) (coldShardLoadResult, error) {
	if len(data) < 16 || string(data[:4]) != shardedBinSnapMagic {
		return coldShardLoadResult{}, ErrCorruptStore
	}
	version := int(data[4])
	snapShard := int(binary.BigEndian.Uint16(data[5:7]))
	compactedSeq := binary.BigEndian.Uint64(data[7:15])
	if version != 1 || snapShard != shard {
		return coldShardLoadResult{}, ErrCorruptStore
	}
	pos := 15
	cnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || cnt > uint64(len(data)-pos) {
		return coldShardLoadResult{}, ErrCorruptStore
	}
	pos += read
	res := coldShardLoadResult{
		lastSeq: compactedSeq,
		bytes:   byteSize,
	}
	if cnt > 0 {
		res.completedOutcomes = make([]uint8, 0, cnt)
		res.completedIDs = make([]byte, 0, cnt*12)
	}
	var cache binDecodeCache
	for i := uint64(0); i < cnt; i++ {
		startPos, nextPos, idBytes, stByte, outByte, cSeq, err := scanBinTaskRaw(data, pos)
		if err != nil {
			return coldShardLoadResult{}, err
		}
		if shardForTaskBytes(idBytes, shardCount) != shard {
			return coldShardLoadResult{}, ErrCorruptStore
		}
		if cSeq > res.maxCreatedSeq {
			res.maxCreatedSeq = cSeq
		}
		if stByte == shardedStateArchived {
			if len(idBytes) >= 1 && len(idBytes) <= 256 {
				res.completedIDs = append(res.completedIDs, byte(len(idBytes)-1))
				res.completedIDs = append(res.completedIDs, idBytes...)
				res.completedOutcomes = append(res.completedOutcomes, outByte)
			} else {
				res.completedOverflow = append(res.completedOverflow, completedKV{id: string(idBytes), outcome: outByte})
			}
			res.completedCount++
		} else {
			if res.activeTasks == nil {
				rem := int(cnt - i)
				if rem > 64 {
					res.activeTasks = make([]ShardedTask, 0, rem)
				}
			}
			t, _, err := readBinTaskWithCache(data, startPos, &cache)
			if err != nil {
				return coldShardLoadResult{}, err
			}
			res.activeTasks = append(res.activeTasks, t)
		}
		pos = nextPos
	}
	if pos != len(data) {
		return coldShardLoadResult{}, ErrCorruptStore
	}
	if len(res.completedOutcomes) == 0 {
		res.completedOutcomes = nil
		res.completedIDs = nil
	}
	return res, nil
}

// findTaskInBinSnapshot scans a binary shardSnapshot for taskID without allocating
// any ShardedTask structs or strings for non-matching tasks.
func findTaskInBinSnapshot(data []byte, shard int, taskID string) (ShardedTask, uint64, bool, error) {
	if len(data) < 16 || string(data[:4]) != shardedBinSnapMagic {
		return ShardedTask{}, 0, false, ErrCorruptStore
	}
	if int(data[4]) != 1 || int(binary.BigEndian.Uint16(data[5:7])) != shard {
		return ShardedTask{}, 0, false, ErrCorruptStore
	}
	compactedSeq := binary.BigEndian.Uint64(data[7:15])
	pos := 15
	cnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || cnt > uint64(len(data)-pos) {
		return ShardedTask{}, 0, false, ErrCorruptStore
	}
	pos += read
	var found ShardedTask
	var hasFound bool
	for i := uint64(0); i < cnt; i++ {
		startPos, nextPos, idBytes, _, _, _, err := scanBinTaskRaw(data, pos)
		if err != nil {
			return ShardedTask{}, 0, false, err
		}
		if !hasFound && len(idBytes) == len(taskID) && string(idBytes) == taskID {
			t, _, err := readBinTaskWithCache(data, startPos, nil)
			if err != nil {
				return ShardedTask{}, 0, false, err
			}
			found = t
			hasFound = true
		}
		pos = nextPos
	}
	if pos != len(data) {
		return ShardedTask{}, 0, false, ErrCorruptStore
	}
	return found, compactedSeq, hasFound, nil
}

func applyBinLogFrameToTask(data []byte, shard int, taskID string, compactedSeq uint64, hasSnap bool, lastSeq *uint64, current *ShardedTask, found *bool) error {
	if len(data) < 16 || string(data[:4]) != shardedBinFrameMagic {
		return ErrCorruptStore
	}
	if int(data[4]) != 1 || int(binary.BigEndian.Uint16(data[5:7])) != shard {
		return ErrCorruptStore
	}
	seq := binary.BigEndian.Uint64(data[7:15])
	if hasSnap && seq <= compactedSeq {
		return nil
	}
	if seq != *lastSeq+1 {
		return ErrCorruptStore
	}
	*lastSeq = seq
	kindByte := data[15]
	pos := 16
	cnt, read := binary.Uvarint(data[pos:])
	if read <= 0 || cnt > uint64(len(data)-pos) {
		return ErrCorruptStore
	}
	pos += read
	switch kindByte {
	case 1:
		for i := uint64(0); i < cnt; i++ {
			startPos, nextPos, idBytes, _, _, _, err := scanBinTaskRaw(data, pos)
			if err != nil {
				return err
			}
			if len(idBytes) == len(taskID) && string(idBytes) == taskID {
				t, _, err := readBinTaskWithCache(data, startPos, nil)
				if err != nil {
					return err
				}
				*current = t
				*found = true
			}
			pos = nextPos
		}
	case 2:
		for i := uint64(0); i < cnt; i++ {
			idBytes, nextPos, err := readBinBytes(data, pos)
			if err != nil {
				return err
			}
			if *found && len(idBytes) == len(taskID) && string(idBytes) == taskID {
				current.State = ShardedTaskDequeued
			}
			pos = nextPos
		}
	case 3:
		for i := uint64(0); i < cnt; i++ {
			idBytes, nextPos, err := readBinBytes(data, pos)
			if err != nil {
				return err
			}
			pos = nextPos
			if pos >= len(data) {
				return ErrCorruptStore
			}
			out, err := decodeOutcomeByte(data[pos])
			if err != nil {
				return err
			}
			pos++
			digBytes, nextPos, err := readBinBytes(data, pos)
			if err != nil {
				return err
			}
			if *found && len(idBytes) == len(taskID) && string(idBytes) == taskID {
				current.State = ShardedTaskCompleted
				current.Outcome = out
				current.ResultDigest = string(digBytes)
			}
			pos = nextPos
		}
	default:
		return ErrCorruptStore
	}
	if pos != len(data) {
		return ErrCorruptStore
	}
	return nil
}

func encodeShardLogFrameInto(buf []byte, f shardLogFrame) ([]byte, error) {
	if f.Version != 1 || f.Shard < 0 || f.Shard > 65535 {
		return nil, ErrCorruptStore
	}
	var kindByte byte
	switch f.Kind {
	case shardedFrameOpPut:
		kindByte = 1
	case shardedFrameOpDeq:
		kindByte = 2
	case shardedFrameOpDone:
		kindByte = 3
	default:
		return nil, ErrCorruptStore
	}
	est := estimatedShardLogFrameSize(f)
	if cap(buf) < est {
		buf = make([]byte, 0, est)
	} else {
		buf = buf[:0]
	}
	buf = append(buf, shardedBinFrameMagic...)
	buf = append(buf, byte(f.Version))
	buf = binary.BigEndian.AppendUint16(buf, uint16(f.Shard))
	buf = binary.BigEndian.AppendUint64(buf, f.Seq)
	buf = append(buf, kindByte)
	switch kindByte {
	case 1:
		buf = binary.AppendUvarint(buf, uint64(len(f.Tasks)))
		for i := range f.Tasks {
			var err error
			if buf, err = appendBinTask(buf, f.Tasks[i]); err != nil {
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
		for i := range f.Completions {
			c := &f.Completions[i]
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

func encodeShardLogFrame(f shardLogFrame) ([]byte, error) {
	return encodeShardLogFrameInto(nil, f)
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
	var cache binDecodeCache
	switch kindByte {
	case 1:
		f.Kind = shardedFrameOpPut
		if cnt > 0 {
			f.Tasks = make([]ShardedTask, cnt)
			for i := uint64(0); i < cnt; i++ {
				if f.Tasks[i], pos, err = readBinTaskWithCache(data, pos, &cache); err != nil {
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

func encodeShardSnapshotInto(buf []byte, snap shardSnapshot) ([]byte, error) {
	if snap.Version != 1 || snap.Shard < 0 || snap.Shard > 65535 {
		return nil, ErrCorruptStore
	}
	est := estimatedShardSnapshotSize(snap)
	if cap(buf) < est {
		buf = make([]byte, 0, est)
	} else {
		buf = buf[:0]
	}
	buf = append(buf, shardedBinSnapMagic...)
	buf = append(buf, byte(snap.Version))
	buf = binary.BigEndian.AppendUint16(buf, uint16(snap.Shard))
	buf = binary.BigEndian.AppendUint64(buf, snap.CompactedSeq)
	buf = binary.AppendUvarint(buf, uint64(len(snap.Tasks)))
	for i := range snap.Tasks {
		var err error
		if buf, err = appendBinTask(buf, snap.Tasks[i]); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func encodeShardSnapshot(snap shardSnapshot) ([]byte, error) {
	return encodeShardSnapshotInto(nil, snap)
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
		var cache binDecodeCache
		for i := uint64(0); i < cnt; i++ {
			if snap.Tasks[i], pos, err = readBinTaskWithCache(data, pos, &cache); err != nil {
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
// Backend 1: In-Memory Append-Only Shards (compact pointer-free binary blobs)
// ---------------------------------------------------------------------------

type memShardStorage struct {
	mu            sync.Mutex
	shardCount    int
	maxShardBytes int
	snaps         [][]byte   // compressed/raw encoded shardSnapshot per shard (noscan)
	snapBytes     []int64    // exact uncompressed wire bytes for MaxShardBytes accounting
	logs          [][][]byte // compressed/raw encoded shardLogFrame per shard (noscan)
	logBytes      []int64    // exact uncompressed wire bytes + shardedFrameHeaderSz
}

type memoryShardBackend struct {
	storage *memShardStorage
}

func newMemoryShardBackend(shardCount, maxShardBytes int) *memoryShardBackend {
	return &memoryShardBackend{
		storage: &memShardStorage{
			shardCount:    shardCount,
			maxShardBytes: maxShardBytes,
			snaps:         make([][]byte, shardCount),
			snapBytes:     make([]int64, shardCount),
			logs:          make([][][]byte, shardCount),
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
	if shard < 0 || shard >= b.storage.shardCount {
		b.storage.mu.Unlock()
		return nil, nil, 0, ErrInvalidShardIndex
	}
	snapBlob := b.storage.snaps[shard]
	var logBlobs [][]byte
	if len(b.storage.logs[shard]) > 0 {
		logBlobs = append([][]byte(nil), b.storage.logs[shard]...)
	}
	totalBytes := b.storage.snapBytes[shard] + b.storage.logBytes[shard]
	b.storage.mu.Unlock()

	var snapCopy *shardSnapshot
	if len(snapBlob) > 0 {
		parsed, err := decodeMemCompactSnapshot(snapBlob)
		if err != nil {
			return nil, nil, 0, err
		}
		snapCopy = &parsed
	}
	var deltas []shardLogFrame
	if len(logBlobs) > 0 {
		deltas = make([]shardLogFrame, len(logBlobs))
		for i, blob := range logBlobs {
			frame, err := decodeMemCompactLogFrame(blob)
			if err != nil {
				return nil, nil, 0, err
			}
			deltas[i] = frame
		}
	}
	return snapCopy, deltas, totalBytes, nil
}

func (b *memoryShardBackend) loadShardReadOnly(shard int) (*shardSnapshot, []shardLogFrame, int64, error) {
	return b.LoadShard(shard)
}

func (b *memoryShardBackend) loadShardCold(shard, shardCount int) (coldShardLoadResult, error) {
	b.storage.mu.Lock()
	if shard < 0 || shard >= b.storage.shardCount {
		b.storage.mu.Unlock()
		return coldShardLoadResult{}, ErrInvalidShardIndex
	}
	snapBlob := b.storage.snaps[shard]
	var logBlobs [][]byte
	if len(b.storage.logs[shard]) > 0 {
		logBlobs = append([][]byte(nil), b.storage.logs[shard]...)
	}
	totalBytes := b.storage.snapBytes[shard] + b.storage.logBytes[shard]
	b.storage.mu.Unlock()

	if len(logBlobs) == 0 {
		if len(snapBlob) == 0 {
			return coldShardLoadResult{bytes: totalBytes}, nil
		}
		return decodeMemCompactSnapshotCold(snapBlob, shard, shardCount, totalBytes)
	}

	snap, deltas, byteSize, err := b.LoadShard(shard)
	if err != nil {
		return coldShardLoadResult{}, err
	}
	return replayShardDataCold(shard, shardCount, snap, deltas, byteSize)
}

func (b *memoryShardBackend) loadTaskFromShard(shard int, taskID string) (ShardedTask, bool, error) {
	snap, deltas, _, err := b.LoadShard(shard)
	if err != nil {
		return ShardedTask{}, false, err
	}
	return extractTaskFromShardData(shard, b.storage.shardCount, taskID, snap, deltas)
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
		wireLen, err := exactShardLogFrameWireSize(frame)
		if err != nil {
			return nil, err
		}
		frameLens[i] = wireLen + shardedFrameHeaderSz
	}

	// Pre-check projected shard bounds before compact encoding so rejected oversized batches do zero encode work.
	b.storage.mu.Lock()
	for i, frame := range frames {
		projected := b.storage.snapBytes[frame.Shard] + b.storage.logBytes[frame.Shard] + frameLens[i]
		if projected > int64(b.storage.maxShardBytes) {
			b.storage.mu.Unlock()
			return nil, fmt.Errorf("%w: shard %d would exceed %d bytes (%d)", ErrShardTooLarge, frame.Shard, b.storage.maxShardBytes, projected)
		}
	}
	b.storage.mu.Unlock()

	payloads := make([][]byte, len(frames))
	for i, frame := range frames {
		enc, err := encodeMemCompactLogFrame(frame)
		if err != nil {
			return nil, err
		}
		payloads[i] = enc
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
		b.storage.logs[frame.Shard] = append(b.storage.logs[frame.Shard], payloads[i])
		b.storage.logBytes[frame.Shard] += frameLens[i]
		newSizes[i] = b.storage.snapBytes[frame.Shard] + b.storage.logBytes[frame.Shard]
	}
	return newSizes, nil
}

func (b *memoryShardBackend) CompactShard(shard int, snap shardSnapshot) (int64, error) {
	snapLen, err := exactShardSnapshotWireSize(snap)
	if err != nil {
		return 0, err
	}
	if snapLen > int64(b.storage.maxShardBytes) {
		return 0, fmt.Errorf("%w: compacted shard %d exceeds %d bytes (%d)", ErrShardTooLarge, shard, b.storage.maxShardBytes, snapLen)
	}
	payload, err := encodeMemCompactSnapshot(snap)
	if err != nil {
		return 0, err
	}

	b.storage.mu.Lock()
	defer b.storage.mu.Unlock()
	if shard < 0 || shard >= b.storage.shardCount {
		return 0, ErrInvalidShardIndex
	}
	if snapLen > int64(b.storage.maxShardBytes) {
		return 0, fmt.Errorf("%w: compacted shard %d exceeds %d bytes (%d)", ErrShardTooLarge, shard, b.storage.maxShardBytes, snapLen)
	}
	b.storage.snaps[shard] = payload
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

func appendShard4(dst []byte, shard int) []byte {
	if shard >= 0 && shard < 10000 {
		return append(dst,
			byte('0'+(shard/1000)%10),
			byte('0'+(shard/100)%10),
			byte('0'+(shard/10)%10),
			byte('0'+shard%10),
		)
	}
	return strconv.AppendInt(dst, int64(shard), 10)
}

func appendShardSnapAAD(dst []byte, shard int) []byte {
	dst = append(dst, shardedDomainPrefix...)
	dst = append(dst, "/snap/"...)
	return appendShard4(dst, shard)
}

func appendShardLogAAD(dst []byte, shard int, seq uint64) []byte {
	dst = append(dst, shardedDomainPrefix...)
	dst = append(dst, "/log/"...)
	dst = appendShard4(dst, shard)
	dst = append(dst, '/')
	return strconv.AppendUint(dst, seq, 10)
}

func (b *localShardBackend) LoadShard(shard int) (*shardSnapshot, []shardLogFrame, int64, error) {
	return b.loadShard(shard, true)
}

func (b *localShardBackend) loadShardReadOnly(shard int) (*shardSnapshot, []shardLogFrame, int64, error) {
	return b.loadShard(shard, false)
}

func (b *localShardBackend) loadShardCold(shard, shardCount int) (coldShardLoadResult, error) {
	if shard < 0 || shard >= b.shardCount {
		return coldShardLoadResult{}, ErrInvalidShardIndex
	}
	b.shardMu[shard].Lock()
	defer b.shardMu[shard].Unlock()

	var (
		snapRaw  []byte
		snapSize int64
	)
	snapRaw, err := os.ReadFile(b.snapPath(shard))
	if err == nil {
		snapSize = int64(len(snapRaw))
		if snapSize > int64(b.cfg.MaxShardBytes) {
			return coldShardLoadResult{}, ErrCorruptStore
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return coldShardLoadResult{}, err
	} else {
		snapRaw = nil
	}

	var (
		logRaw  []byte
		logSize int64
	)
	logRaw, err = os.ReadFile(b.logPath(shard))
	if err == nil {
		logSize = int64(len(logRaw))
		if snapSize+logSize > int64(b.cfg.MaxShardBytes) {
			return coldShardLoadResult{}, ErrCorruptStore
		}
		if logSize > 0 && (len(logRaw) < len(shardedLogHeader) || string(logRaw[:len(shardedLogHeader)]) != shardedLogHeader) {
			return coldShardLoadResult{}, ErrCorruptStore
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return coldShardLoadResult{}, err
	} else {
		logRaw = nil
	}

	hasLogFrames := len(logRaw) > len(shardedLogHeader)
	if !hasLogFrames {
		if len(snapRaw) == 0 {
			b.snapSizes[shard] = snapSize
			b.logSizes[shard] = logSize
			return coldShardLoadResult{bytes: snapSize + logSize}, nil
		}
		var aadBuf [64]byte
		aad := appendShardSnapAAD(aadBuf[:0], shard)
		plainBuf := getShardBuf(len(snapRaw))
		defer putShardBuf(plainBuf)
		plain, derr := b.openAEADInto(*plainBuf, snapRaw, shardedSnapHeader, aad)
		if derr != nil {
			return coldShardLoadResult{}, derr
		}
		*plainBuf = plain
		res, cerr := decodeShardSnapshotCold(plain, shard, shardCount, snapSize+logSize)
		if cerr != nil {
			return coldShardLoadResult{}, cerr
		}
		b.snapSizes[shard] = snapSize
		b.logSizes[shard] = logSize
		return res, nil
	}

	// Snapshot + non-empty log frames: decrypt & replay, then partition into completed/active.
	plainBuf := getShardBuf(max(len(snapRaw), 4096))
	defer putShardBuf(plainBuf)
	var snap *shardSnapshot
	if len(snapRaw) > 0 {
		var aadBuf [64]byte
		aad := appendShardSnapAAD(aadBuf[:0], shard)
		plain, derr := b.openAEADInto(*plainBuf, snapRaw, shardedSnapHeader, aad)
		if derr != nil {
			return coldShardLoadResult{}, derr
		}
		*plainBuf = plain
		parsed, perr := decodeShardSnapshot(plain)
		if perr != nil || parsed.Version != 1 || parsed.Shard != shard {
			return coldShardLoadResult{}, ErrCorruptStore
		}
		snap = &parsed
	}

	var deltas []shardLogFrame
	pos := len(shardedLogHeader)
	nSize := b.aead.NonceSize()
	minBody := uint32(8 + nSize + b.aead.Overhead())
	var aadBuf [64]byte
	for count := 0; pos < len(logRaw); count++ {
		if count >= shardedMaxFrameCount || pos+4 > len(logRaw) {
			return coldShardLoadResult{}, ErrCorruptStore
		}
		bodyLen := binary.BigEndian.Uint32(logRaw[pos : pos+4])
		pos += 4
		if bodyLen < minBody || int64(bodyLen) > int64(b.cfg.MaxShardBytes) || pos+int(bodyLen) > len(logRaw) {
			return coldShardLoadResult{}, ErrCorruptStore
		}
		body := logRaw[pos : pos+int(bodyLen)]
		pos += int(bodyLen)
		seq := binary.BigEndian.Uint64(body[:8])
		nonce := body[8 : 8+nSize]
		ct := body[8+nSize:]
		aad := appendShardLogAAD(aadBuf[:0], shard, seq)
		plain, derr := b.aead.Open((*plainBuf)[:0], nonce, ct, aad)
		if derr != nil {
			return coldShardLoadResult{}, ErrCorruptStore
		}
		*plainBuf = plain
		frame, ferr := decodeShardLogFrame(plain)
		if ferr != nil || frame.Version != 1 || frame.Shard != shard || frame.Seq != seq {
			return coldShardLoadResult{}, ErrCorruptStore
		}
		deltas = append(deltas, frame)
	}

	b.snapSizes[shard] = snapSize
	b.logSizes[shard] = logSize
	return replayShardDataCold(shard, shardCount, snap, deltas, snapSize+logSize)
}

func (b *localShardBackend) loadTaskFromShard(shard int, taskID string) (ShardedTask, bool, error) {
	if shard < 0 || shard >= b.shardCount {
		return ShardedTask{}, false, ErrInvalidShardIndex
	}
	b.shardMu[shard].Lock()
	defer b.shardMu[shard].Unlock()

	var (
		current      ShardedTask
		found        bool
		compactedSeq uint64
		hasSnap      bool
		lastSeq      uint64
		snapSize     int64
	)
	plainBuf := getShardBuf(4096)
	defer putShardBuf(plainBuf)

	snapRaw, err := os.ReadFile(b.snapPath(shard))
	if err == nil {
		snapSize = int64(len(snapRaw))
		if snapSize > int64(b.cfg.MaxShardBytes) {
			return ShardedTask{}, false, ErrCorruptStore
		}
		var aadBuf [64]byte
		aad := appendShardSnapAAD(aadBuf[:0], shard)
		plain, derr := b.openAEADInto(*plainBuf, snapRaw, shardedSnapHeader, aad)
		if derr != nil {
			return ShardedTask{}, false, derr
		}
		*plainBuf = plain
		var ferr error
		current, compactedSeq, found, ferr = findTaskInBinSnapshot(plain, shard, taskID)
		if ferr != nil {
			return ShardedTask{}, false, ferr
		}
		hasSnap = true
		lastSeq = compactedSeq
	} else if !errors.Is(err, os.ErrNotExist) {
		return ShardedTask{}, false, err
	}

	logRaw, err := os.ReadFile(b.logPath(shard))
	if err == nil {
		logSize := int64(len(logRaw))
		if snapSize+logSize > int64(b.cfg.MaxShardBytes) {
			return ShardedTask{}, false, ErrCorruptStore
		}
		if logSize > 0 {
			if len(logRaw) < len(shardedLogHeader) || string(logRaw[:len(shardedLogHeader)]) != shardedLogHeader {
				return ShardedTask{}, false, ErrCorruptStore
			}
			pos := len(shardedLogHeader)
			nSize := b.aead.NonceSize()
			minBody := uint32(8 + nSize + b.aead.Overhead())
			var aadBuf [64]byte
			for count := 0; pos < len(logRaw); count++ {
				if count >= shardedMaxFrameCount || pos+4 > len(logRaw) {
					return ShardedTask{}, false, ErrCorruptStore
				}
				bodyLen := binary.BigEndian.Uint32(logRaw[pos : pos+4])
				pos += 4
				if bodyLen < minBody || int64(bodyLen) > int64(b.cfg.MaxShardBytes) || pos+int(bodyLen) > len(logRaw) {
					return ShardedTask{}, false, ErrCorruptStore
				}
				body := logRaw[pos : pos+int(bodyLen)]
				pos += int(bodyLen)
				seq := binary.BigEndian.Uint64(body[:8])
				nonce := body[8 : 8+nSize]
				ct := body[8+nSize:]
				aad := appendShardLogAAD(aadBuf[:0], shard, seq)
				plain, derr := b.aead.Open((*plainBuf)[:0], nonce, ct, aad)
				if derr != nil {
					return ShardedTask{}, false, ErrCorruptStore
				}
				*plainBuf = plain
				if err := applyBinLogFrameToTask(plain, shard, taskID, compactedSeq, hasSnap, &lastSeq, &current, &found); err != nil {
					return ShardedTask{}, false, err
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ShardedTask{}, false, err
	}
	return current, found, nil
}

func (b *localShardBackend) loadShard(shard int, recordSizes bool) (*shardSnapshot, []shardLogFrame, int64, error) {
	if shard < 0 || shard >= b.shardCount {
		return nil, nil, 0, ErrInvalidShardIndex
	}
	b.shardMu[shard].Lock()
	defer b.shardMu[shard].Unlock()

	plainBuf := getShardBuf(4096)
	defer putShardBuf(plainBuf)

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
		var aadBuf [64]byte
		aad := appendShardSnapAAD(aadBuf[:0], shard)
		plain, derr := b.openAEADInto(*plainBuf, snapRaw, shardedSnapHeader, aad)
		if derr != nil {
			return nil, nil, 0, derr
		}
		*plainBuf = plain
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
			var aadBuf [64]byte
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
				aad := appendShardLogAAD(aadBuf[:0], shard, seq)
				plain, derr := b.aead.Open((*plainBuf)[:0], nonce, ct, aad)
				if derr != nil {
					return nil, nil, 0, ErrCorruptStore
				}
				*plainBuf = plain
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
	plainBuf := getShardBuf(estimatedShardLogFrameSize(frame))
	defer putShardBuf(plainBuf)
	plain, err := encodeShardLogFrameInto(*plainBuf, frame)
	if err != nil {
		return nil, err
	}
	*plainBuf = plain
	nSize := b.aead.NonceSize()
	bodyLen := 8 + nSize + len(plain) + b.aead.Overhead()
	frameBytes := make([]byte, 4+8+nSize, 4+bodyLen)
	binary.BigEndian.PutUint32(frameBytes[:4], uint32(bodyLen))
	binary.BigEndian.PutUint64(frameBytes[4:12], frame.Seq)
	nonce := frameBytes[12 : 12+nSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	var aadBuf [64]byte
	aad := appendShardLogAAD(aadBuf[:0], frame.Shard, frame.Seq)
	frameBytes = b.aead.Seal(frameBytes, nonce, plain, aad)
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
	plainBuf := getShardBuf(estimatedShardSnapshotSize(snap))
	defer putShardBuf(plainBuf)
	plain, err := encodeShardSnapshotInto(*plainBuf, snap)
	if err != nil {
		return 0, err
	}
	*plainBuf = plain
	var aadBuf [64]byte
	aad := appendShardSnapAAD(aadBuf[:0], shard)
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
	nSize := b.aead.NonceSize()
	out := make([]byte, len(hdr)+nSize, len(hdr)+nSize+len(plain)+b.aead.Overhead())
	copy(out, hdr)
	nonce := out[len(hdr) : len(hdr)+nSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out = b.aead.Seal(out, nonce, plain, aad)
	return out, nil
}

func (b *localShardBackend) openAEAD(data []byte, hdr string, aad []byte) ([]byte, error) {
	return b.openAEADInto(nil, data, hdr, aad)
}

func (b *localShardBackend) openAEADInto(dst, data []byte, hdr string, aad []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(data) < len(hdr)+n+b.aead.Overhead() || string(data[:len(hdr)]) != hdr {
		return nil, ErrCorruptStore
	}
	nonce := data[len(hdr) : len(hdr)+n]
	plain, err := b.aead.Open(dst[:0], nonce, data[len(hdr)+n:], aad)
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
