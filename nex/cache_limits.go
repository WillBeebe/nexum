package nex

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
	entries   int64
	bytes     int64
	evictions int64
}

// boundedCache is a generation-tagged FIFO cache with optional entry-count and
// approximate-byte bounds. Callers must hold the owning store's mutex.
//
// Zero values are ready to use; defaultMaxEntries is passed lazily into put
// and setLimits so zero-valued store structs in tests remain bounded.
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
	if plainLen < 0 {
		plainLen = 0
	}
	return int64(plainLen) + cacheEntryOverheadBytes
}

func (c *boundedCache[V]) effectiveLimits(defaultMaxEntries int) (disabled bool, effMaxEntries int, effMaxBytes int64) {
	if c.maxEntries < 0 {
		return true, 0, 0
	}
	if c.maxEntries == 0 && c.maxBytes <= 0 {
		return false, defaultMaxEntries, 0
	}
	if c.maxEntries == 0 {
		return false, 0, c.maxBytes
	}
	if c.maxBytes <= 0 {
		return false, c.maxEntries, 0
	}
	return false, c.maxEntries, c.maxBytes
}

func (c *boundedCache[V]) get(key string) (V, bool) {
	if c.entries == nil {
		var zero V
		return zero, false
	}
	entry, ok := c.entries[key]
	if !ok {
		var zero V
		return zero, false
	}
	return entry.val, true
}

func (c *boundedCache[V]) removeEntry(key string, approxBytes int64) {
	delete(c.entries, key)
	c.totalBytes -= approxBytes
	if c.totalBytes < 0 || len(c.entries) == 0 {
		c.totalBytes = 0
	}
}

func (c *boundedCache[V]) delete(key string) {
	if c.entries == nil {
		return
	}
	prev, ok := c.entries[key]
	if !ok {
		return
	}
	c.removeEntry(key, prev.approxBytes)
	if len(c.entries) == 0 {
		c.entries = nil
		c.peakEntries = 0
		c.order = nil
		c.head = 0
		return
	}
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
			// Never self-evict on overwrite; re-tag and re-enqueue at tail.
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
	disabled, effMaxEntries, effMaxBytes := c.effectiveLimits(defaultMaxEntries)
	if disabled {
		return
	}

	if prev, existed := c.entries[key]; existed {
		if prev.meta.isNewerSQLThan(meta) {
			return
		}
		if effMaxBytes > 0 && approxBytes > effMaxBytes {
			c.removeEntry(key, prev.approxBytes)
			c.evictions++
			c.compactIfNeeded()
			return
		}
		c.totalBytes += approxBytes - prev.approxBytes
		if c.totalBytes < 0 {
			c.totalBytes = 0
		}
		prev.val = val
		prev.meta = meta
		prev.approxBytes = approxBytes
		c.entries[key] = prev

		for effMaxBytes > 0 && c.totalBytes > effMaxBytes {
			if !c.evictOne(key) {
				break
			}
		}
		c.compactIfNeeded()
		return
	}

	if effMaxBytes > 0 && approxBytes > effMaxBytes {
		return
	}
	for (effMaxEntries > 0 && len(c.entries) >= effMaxEntries) ||
		(effMaxBytes > 0 && c.totalBytes+approxBytes > effMaxBytes && len(c.entries) > 0) {
		if !c.evictOne("") {
			break
		}
	}
	c.compactIfNeeded()
	if c.entries == nil {
		c.entries = make(map[string]boundedCacheEntry[V])
	}
	c.nextSeq++
	c.entries[key] = boundedCacheEntry[V]{
		val:         val,
		meta:        meta,
		seq:         c.nextSeq,
		approxBytes: approxBytes,
	}
	if len(c.entries) > c.peakEntries {
		c.peakEntries = len(c.entries)
	}
	c.totalBytes += approxBytes
	c.order = append(c.order, cacheOrderItem{key: key, seq: c.nextSeq})
}

func (c *boundedCache[V]) setLimits(maxEntries int, maxBytes int64, defaultMaxEntries int) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	c.maxEntries = maxEntries
	c.maxBytes = maxBytes
	disabled, effMaxEntries, effMaxBytes := c.effectiveLimits(defaultMaxEntries)
	if disabled {
		c.maxBytes = 0
		if len(c.entries) > 0 {
			c.evictions += int64(len(c.entries))
		}
		c.entries = nil
		c.peakEntries = 0
		c.order = nil
		c.head = 0
		c.totalBytes = 0
		return
	}
	for (effMaxEntries > 0 && len(c.entries) > effMaxEntries) ||
		(effMaxBytes > 0 && c.totalBytes > effMaxBytes && len(c.entries) > 0) {
		if !c.evictOne("") {
			break
		}
	}
	c.compactIfNeeded()
}

func (c *boundedCache[V]) compactIfNeeded() {
	if len(c.entries) == 0 {
		c.entries = nil
		c.peakEntries = 0
		c.order = nil
		c.head = 0
		return
	}
	// Go maps never shrink bucket arrays after deletions; reallocate once live
	// occupancy falls to <=25% of high-watermark above a small floor.
	if c.peakEntries >= 64 && len(c.entries) <= c.peakEntries/4 {
		shrunk := make(map[string]boundedCacheEntry[V], len(c.entries))
		for k, v := range c.entries {
			shrunk[k] = v
		}
		c.entries = shrunk
		c.peakEntries = len(shrunk)
	}
	if len(c.order) == 0 {
		return
	}
	shrinkLimit := max(len(c.entries)*4, 256)
	if c.head < cap(c.order)/2 &&
		len(c.order)-c.head < max(len(c.entries)*2, 64) &&
		cap(c.order) <= shrinkLimit {
		return
	}
	var compacted []cacheOrderItem
	if cap(c.order) > shrinkLimit {
		compacted = make([]cacheOrderItem, 0, max(len(c.entries)*2, 16))
	} else {
		compacted = c.order[:0]
	}
	for i := c.head; i < len(c.order); i++ {
		item := c.order[i]
		if entry, live := c.entries[item.key]; live && entry.seq == item.seq {
			compacted = append(compacted, item)
		}
	}
	if cap(c.order) <= shrinkLimit {
		clear(c.order[len(compacted):])
	}
	c.order = compacted
	c.head = 0
}

func (c *boundedCache[V]) stats() boundedCacheStats {
	return boundedCacheStats{
		entries:   int64(len(c.entries)),
		bytes:     c.totalBytes,
		evictions: c.evictions,
	}
}
