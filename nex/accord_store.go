package nex

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/internal/he"
)

// AccordStep builds one command inside AccordStore.Transact from the latest
// in-batch AccordView. Returning apply=false skips the step.
type AccordStep func(view AccordView) (cmd AccordCommand, signature []byte, apply bool, err error)

type storedAccord struct {
	Version  int             `json:"version"`
	Bundle   AccordBundle    `json:"bundle"`
	Head     string          `json:"head"`
	Snapshot *accordSnapshot `json:"snapshot,omitempty"`
}

type cachedAccord struct {
	meta            checkpointMeta
	plainDigest     [32]byte
	spec            AccordSpec
	events          []AccordEvent
	view            AccordView
	evidenceByID    map[string]EvidenceSlot
	roleVoterCount  map[string]uint64
	roleVoterWeight map[string]uint64
	sealedPub       *he.Paillier
	seenCmds        map[accordActorReqKey]accordSeenCommand
	eventsHasher    accordEventsHasher
}

// AccordStore persists Accord histories through AES-256-GCM authenticated
// local checkpoints, per-accord OS file locks, and a bounded authenticated cache
// (512 entries by default, configurable via SetCacheLimits).
// Use a separate private directory from Contract, Protocol, Goal, and Coordination stores.
type AccordStore struct {
	store              *Store
	mu                 sync.Mutex
	cache              boundedCache[cachedAccord]
	snapshotRestores   atomic.Int64
	snapshotTailEvents atomic.Int64
}

// OpenAccordStore opens or creates a private (0700) encrypted Accord store.
func OpenAccordStore(dir string, key []byte) (*AccordStore, error) {
	s, err := OpenStore(dir, key)
	if err != nil {
		return nil, err
	}
	return &AccordStore{store: s}, nil
}

// SetCacheLimits configures the accord cache's entry and approximate-byte bounds.
func (s *AccordStore) SetCacheLimits(maxEntries int, maxBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cache.setLimits(maxEntries, maxBytes, maxCachedAccords)
	s.mu.Unlock()
}

// Stats returns lock, encrypted checkpoint read/write, AEAD decrypt, replay
// validation, cache, and directory sync counters.
func (s *AccordStore) Stats() StoreStats {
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

// loadLocked authenticates and loads accord id; callers MUST hold s.store.withLocked(id, ...) or s.store.withReadOnly(id, ...).
func (s *AccordStore) loadLocked(tx checkpointTx, id string) (*Accord, bool, error) {
	plainJSON, meta, err := s.store.readEncryptedWithMeta(tx, id)
	if err != nil {
		return nil, false, err
	}
	if !utf8.Valid(plainJSON) {
		return nil, false, ErrCorruptStore
	}
	plainDigest := sha256.Sum256(plainJSON)

	s.mu.Lock()
	entry, hit := s.cache.get(id)
	s.mu.Unlock()
	if hit && entry.meta.same(meta) && entry.plainDigest == plainDigest {
		s.store.cacheHits.Add(1)
		return restoreCachedAccord(entry), true, nil
	}

	s.store.cacheMisses.Add(1)
	s.store.replayValidationOps.Add(1)

	var rec storedAccord
	if json.Unmarshal(plainJSON, &rec) != nil || rec.Version != accordStoreVersion {
		return nil, false, ErrCorruptStore
	}
	var a *Accord
	if rec.Snapshot != nil {
		tailCount := 0
		a, tailCount, err = restoreAccordFromSnapshot(rec.Bundle, rec.Snapshot, id, rec.Head, 0)
		if err != nil {
			return nil, false, ErrCorruptStore
		}
		s.snapshotRestores.Add(1)
		if tailCount > 0 {
			s.snapshotTailEvents.Add(int64(tailCount))
		}
	} else {
		a, err = replayAccordBundle(rec.Bundle, id, rec.Head)
		if err != nil {
			return nil, false, ErrCorruptStore
		}
	}

	s.putCacheLocked(id, snapshotCachedAccord(meta, plainDigest, a), len(plainJSON))
	return a, false, nil
}

func (s *AccordStore) putCacheLocked(id string, entry cachedAccord, plainLen int) {
	s.mu.Lock()
	s.cache.put(id, entry, entry.meta, cacheEntryBytes(plainLen), maxCachedAccords)
	s.mu.Unlock()
}

func snapshotCachedAccord(meta checkpointMeta, plainDigest [32]byte, a *Accord) cachedAccord {
	evMap := make(map[string]EvidenceSlot, len(a.evidenceByID))
	for k, v := range a.evidenceByID {
		evMap[k] = v
	}
	rcMap := make(map[string]uint64, len(a.roleVoterCount))
	for k, v := range a.roleVoterCount {
		rcMap[k] = v
	}
	rwMap := make(map[string]uint64, len(a.roleVoterWeight))
	for k, v := range a.roleVoterWeight {
		rwMap[k] = v
	}
	return cachedAccord{
		meta:            meta,
		plainDigest:     plainDigest,
		spec:            cloneAccordSpec(a.spec),
		events:          cloneAccordEvents(a.events),
		view:            cloneAccordView(a.view),
		evidenceByID:    evMap,
		roleVoterCount:  rcMap,
		roleVoterWeight: rwMap,
		sealedPub:       a.sealedPub,
		seenCmds:        cloneSeenCmds(a.seenCmds),
		eventsHasher:    a.eventsHasher.clone(),
	}
}

func cloneSeenCmds(in map[accordActorReqKey]accordSeenCommand) map[accordActorReqKey]accordSeenCommand {
	if in == nil {
		return nil
	}
	out := make(map[accordActorReqKey]accordSeenCommand, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func restoreCachedAccord(entry cachedAccord) *Accord {
	evMap := make(map[string]EvidenceSlot, len(entry.evidenceByID))
	for k, v := range entry.evidenceByID {
		evMap[k] = v
	}
	rcMap := make(map[string]uint64, len(entry.roleVoterCount))
	for k, v := range entry.roleVoterCount {
		rcMap[k] = v
	}
	rwMap := make(map[string]uint64, len(entry.roleVoterWeight))
	for k, v := range entry.roleVoterWeight {
		rwMap[k] = v
	}
	return &Accord{
		spec:            cloneAccordSpec(entry.spec),
		events:          cloneAccordEvents(entry.events),
		view:            cloneAccordView(entry.view),
		evidenceByID:    evMap,
		roleVoterCount:  rcMap,
		roleVoterWeight: rwMap,
		sealedPub:       entry.sealedPub,
		seenCmds:        cloneSeenCmds(entry.seenCmds),
		eventsHasher:    entry.eventsHasher.clone(),
	}
}

// invalidateCacheLocked drops the cached entry for id. Callers MUST hold s.store.withLock(id, ...).
func (s *AccordStore) invalidateCacheLocked(id string) {
	s.mu.Lock()
	s.cache.delete(id)
	s.mu.Unlock()
}

// Create validates and inserts a new Accord. Existing IDs are rejected with ErrExists.
func (s *AccordStore) Create(spec AccordSpec) (string, error) {
	a, err := NewAccord(spec)
	if err != nil {
		return "", err
	}
	v := a.View()
	err = s.store.withLocked(v.ID, func(tx checkpointTx) error {
		exists, err := tx.exists(v.ID)
		if err != nil {
			return err
		}
		if exists {
			return ErrExists
		}
		s.invalidateCacheLocked(v.ID)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, v.ID, storedAccord{
			Version:  accordStoreVersion,
			Bundle:   a.Bundle(),
			Head:     v.Head,
			Snapshot: buildAccordSnapshot(a),
		})
		if err != nil {
			return err
		}
		entry := snapshotCachedAccord(meta, plainDigest, a)
		tx.onCommit(func() {
			s.putCacheLocked(v.ID, entry, plainLen)
		})
		return nil
	})
	return v.ID, err
}

// View returns a durable, detached AccordView after confirming durability.
func (s *AccordStore) View(id string) (AccordView, error) {
	var v AccordView
	err := s.store.withReadOnly(id, func(tx checkpointTx) error {
		a, fromCache, err := s.loadLocked(tx, id)
		if err != nil {
			return err
		}
		if err = s.store.syncDirForRead(fromCache); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		v = a.View()
		return nil
	})
	return v, err
}

// Prepare builds a command skeleton pinned to the stored Accord's current Head.
func (s *AccordStore) Prepare(id, actor, grant, scope, action, requestID string, height uint64) (AccordCommand, error) {
	v, err := s.View(id)
	if err != nil {
		return AccordCommand{}, err
	}
	return AccordCommand{
		RequestID: requestID,
		AccordID:  id,
		Head:      v.Head,
		Actor:     actor,
		GrantID:   grant,
		Scope:     scope,
		Action:    action,
		Height:    height,
	}, nil
}

// Apply verifies and durably commits one signed AccordCommand. Exact retries of
// already-committed signed commands confirm durability and return
// their original receipt hash without overwriting the current checkpoint.
func (s *AccordStore) Apply(id string, cmd AccordCommand, signature []byte, height uint64) (string, error) {
	var head string
	err := s.store.withLocked(id, func(tx checkpointTx) error {
		a, _, err := s.loadLocked(tx, id)
		if err != nil {
			return err
		}
		prior := a.View().Head
		head, err = a.Apply(cmd, signature, height)
		if err != nil {
			return err
		}
		v := a.View()
		if v.Head == prior {
			if err = s.store.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
			return nil
		}
		s.invalidateCacheLocked(id)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, id, storedAccord{
			Version:  accordStoreVersion,
			Bundle:   a.Bundle(),
			Head:     v.Head,
			Snapshot: buildAccordSnapshot(a),
		})
		if err != nil {
			return err
		}
		entry := snapshotCachedAccord(meta, plainDigest, a)
		tx.onCommit(func() {
			s.putCacheLocked(id, entry, plainLen)
		})
		return nil
	})
	return head, err
}

// Export confirms durability and returns a detached offline-verifiable AccordBundle.
func (s *AccordStore) Export(id string) (AccordBundle, error) {
	var b AccordBundle
	err := s.store.withReadOnly(id, func(tx checkpointTx) error {
		a, _, err := s.loadLocked(tx, id)
		if err != nil {
			return err
		}
		if err = s.store.syncDir(); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		b = a.Bundle()
		return nil
	})
	return b, err
}

// Transact executes multiple signed steps atomically under the per-accord
// lock, persisting at most one checkpoint replacement if the head advances.
func (s *AccordStore) Transact(id string, height uint64, steps ...AccordStep) (AccordView, error) {
	var out AccordView
	err := s.store.withLocked(id, func(tx checkpointTx) error {
		a, _, err := s.loadLocked(tx, id)
		if err != nil {
			return err
		}
		prior := a.View().Head
		for _, step := range steps {
			if step == nil {
				continue
			}
			cmd, sig, applyStep, err := step(a.View())
			if err != nil {
				return err
			}
			if !applyStep {
				continue
			}
			if _, err := a.Apply(cmd, sig, height); err != nil {
				return err
			}
		}
		v := a.View()
		if v.Head == prior {
			if err = s.store.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
			out = v
			return nil
		}
		s.invalidateCacheLocked(id)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, id, storedAccord{
			Version:  accordStoreVersion,
			Bundle:   a.Bundle(),
			Head:     v.Head,
			Snapshot: buildAccordSnapshot(a),
		})
		if err != nil {
			return err
		}
		entry := snapshotCachedAccord(meta, plainDigest, a)
		tx.onCommit(func() {
			s.putCacheLocked(id, entry, plainLen)
		})
		out = v
		return nil
	})
	return out, err
}
