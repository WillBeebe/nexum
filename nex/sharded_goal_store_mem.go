package nex

import (
	"fmt"
	"sync"
)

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
