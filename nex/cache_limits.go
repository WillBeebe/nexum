package nex

import "github.com/WillBeebe/nexum/v3/nex/internal/coordcore"

const cacheEntryOverheadBytes int64 = 256

type cacheOrderItem struct {
	key string
	seq uint64
}

type boundedCacheEntry[V any] struct {
	val         V
	meta        checkpointMeta
	seq         uint64
	approxBytes int64
}

type boundedCacheStats struct {
	entries, bytes, evictions int64
}

// boundedCache is a generation-tagged FIFO cache with optional entry-count and
// approximate-byte bounds. Callers must hold the owning store's mutex.
type boundedCache[V any] struct {
	entries     map[string]boundedCacheEntry[V]
	order       []cacheOrderItem
	head        int
	peakEntries int
	nextSeq     uint64
	maxEntries  int
	maxBytes    int64
	totalBytes  int64
	evictions   int64
}

func cacheEntryBytes(plainLen int) int64 {
	v, err := coordcore.TryCacheEntryBytes(int64(plainLen))
	if err != nil {
		return cacheEntryOverheadBytes
	}
	return v
}

func (c *boundedCache[V]) policyState() coordcore.CachePolicyState {
	return coordcore.CachePolicyState{
		MaxEntries: int64(c.maxEntries), MaxBytes: c.maxBytes, TotalBytes: c.totalBytes,
		EntryCount: int64(len(c.entries)), PeakEntries: int64(c.peakEntries),
		Evictions: c.evictions, NextSeq: c.nextSeq,
	}
}

func (c *boundedCache[V]) get(key string) (V, bool) {
	if c.entries != nil {
		if entry, ok := c.entries[key]; ok {
			return entry.val, true
		}
	}
	var zero V
	return zero, false
}

func (c *boundedCache[V]) removeEntry(key string, approxBytes int64) {
	delete(c.entries, key)
	if nb, err := coordcore.TryCacheAfterRemoveBytes(c.totalBytes, approxBytes, int64(len(c.entries))); err == nil {
		c.totalBytes = nb
	} else {
		c.totalBytes = 0
	}
}

func (c *boundedCache[V]) delete(key string) {
	prev, ok := c.entries[key]
	if !ok {
		return
	}
	c.removeEntry(key, prev.approxBytes)
	c.compactIfNeeded()
}

func (c *boundedCache[V]) evictOne(skipKey string) bool {
	if skipKey != "" && len(c.entries) <= 1 {
		if _, onlySelf := c.entries[skipKey]; onlySelf {
			return false
		}
	}
	for c.head < len(c.order) {
		item := c.order[c.head]
		c.order[c.head] = cacheOrderItem{}
		c.head++
		victim, live := c.entries[item.key]
		if !live || victim.seq != item.seq {
			continue
		}
		if skipKey != "" && item.key == skipKey {
			c.nextSeq++
			victim.seq = c.nextSeq
			c.entries[skipKey] = victim
			c.order = append(c.order, cacheOrderItem{key: skipKey, seq: victim.seq})
			continue
		}
		c.removeEntry(item.key, victim.approxBytes)
		c.evictions++
		return true
	}
	return false
}

func (c *boundedCache[V]) put(key string, val V, meta checkpointMeta, approxBytes int64, defaultMaxEntries int) {
	if approxBytes < 0 {
		approxBytes = 0
	}
	prev, existed := c.entries[key]
	plan, err := coordcore.TryCachePlanPut(c.policyState(), int64(defaultMaxEntries), existed, existed && prev.meta.isNewerSQLThan(meta), prev.approxBytes, approxBytes)
	if err != nil || plan.Action == 0 {
		return
	}
	switch plan.Action {
	case 1:
		delete(c.entries, key)
		c.totalBytes = plan.NewTotalBytes
		c.evictions = plan.NewEvictions
	case 2:
		c.totalBytes = plan.NewTotalBytes
		prev.val, prev.meta, prev.approxBytes = val, meta, approxBytes
		c.entries[key] = prev
		for plan.EffMaxBytes > 0 && c.totalBytes > plan.EffMaxBytes {
			if !c.evictOne(key) {
				break
			}
		}
	case 3:
		for {
			need, nerr := coordcore.TryCacheNeedsEviction(plan.EffMaxEntries, plan.EffMaxBytes, int64(len(c.entries)), c.totalBytes, approxBytes, true)
			if nerr != nil || !need || !c.evictOne("") {
				break
			}
		}
		c.compactIfNeeded()
		if c.entries == nil {
			c.entries = make(map[string]boundedCacheEntry[V])
		}
		c.nextSeq++
		c.entries[key] = boundedCacheEntry[V]{val: val, meta: meta, seq: c.nextSeq, approxBytes: approxBytes}
		if len(c.entries) > c.peakEntries {
			c.peakEntries = len(c.entries)
		}
		c.totalBytes += approxBytes
		c.order = append(c.order, cacheOrderItem{key: key, seq: c.nextSeq})
		return
	}
	if plan.NeedCompact {
		c.compactIfNeeded()
	}
}

func (c *boundedCache[V]) setLimits(maxEntries int, maxBytes int64, defaultMaxEntries int) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	c.maxEntries, c.maxBytes = maxEntries, maxBytes
	plan, err := coordcore.TryCachePlanSetLimits(c.policyState(), int64(maxEntries), maxBytes, int64(defaultMaxEntries))
	if err != nil {
		return
	}
	if plan.Disabled {
		c.maxBytes, c.evictions, c.entries, c.peakEntries, c.order, c.head, c.totalBytes = 0, plan.NewEvictions, nil, 0, nil, 0, 0
		return
	}
	for {
		need, nerr := coordcore.TryCacheNeedsEviction(plan.EffMaxEntries, plan.EffMaxBytes, int64(len(c.entries)), c.totalBytes, 0, false)
		if nerr != nil || !need || !c.evictOne("") {
			break
		}
	}
	c.compactIfNeeded()
}

func (c *boundedCache[V]) compactIfNeeded() {
	plan, err := coordcore.TryCachePlanCompact(int64(len(c.entries)), int64(c.peakEntries), int64(c.head), int64(len(c.order)), int64(cap(c.order)))
	if err != nil {
		return
	}
	if plan.ClearAll {
		c.entries, c.peakEntries, c.order, c.head = nil, 0, nil, 0
		return
	}
	if plan.ShrinkMap {
		shrunk := make(map[string]boundedCacheEntry[V], len(c.entries))
		for k, v := range c.entries {
			shrunk[k] = v
		}
		c.entries, c.peakEntries = shrunk, len(shrunk)
	}
	if !plan.CompactOrder {
		return
	}
	var compacted []cacheOrderItem
	if plan.ReallocOrder {
		compacted = make([]cacheOrderItem, 0, int(plan.NewOrderCap))
	} else {
		compacted = c.order[:0]
	}
	for i := c.head; i < len(c.order); i++ {
		if entry, live := c.entries[c.order[i].key]; live && entry.seq == c.order[i].seq {
			compacted = append(compacted, c.order[i])
		}
	}
	if !plan.ReallocOrder {
		clear(c.order[len(compacted):])
	}
	c.order, c.head = compacted, 0
}

func (c *boundedCache[V]) stats() boundedCacheStats {
	return boundedCacheStats{entries: int64(len(c.entries)), bytes: c.totalBytes, evictions: c.evictions}
}
