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
	meta              checkpointMeta
	plainDigest       [32]byte
	spec              AccordSpec
	events            []AccordEvent
	view              AccordView
	participantsByID  map[string]int
	rolesByID         map[string]int
	grantSortedRoles  [][]string
	evidenceByID      map[string]EvidenceSlot
	roleVoterCount    map[string]uint64
	roleVoterWeight   map[string]uint64
	sealedPub         *he.Paillier
	seenCmds          map[accordActorReqKey]accordSeenCommand
	approvedActors    map[string]struct{}
	eventsHasher      accordEventsHasher
	optionsJSON       []byte
	evidenceJSON      []byte
	sealedBallotsJSON []byte
	vetoesJSON        []byte
	voteJSONBuf       []byte
	voteJSONSpans     []accordByteSpan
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

// loadReadOnlyLocked returns an immutable cachedAccord entry on hit (zero Accord
// reconstruction or deep clones), or loads/replays and caches on miss.
// Callers MUST hold s.store.withReadOnly(id, ...) or s.store.withLocked(id, ...).
func (s *AccordStore) loadReadOnlyLocked(tx checkpointTx, id string) (cachedAccord, bool, error) {
	plainJSON, meta, err := s.store.readEncryptedWithMeta(tx, id)
	if err != nil {
		return cachedAccord{}, false, err
	}
	if !utf8.Valid(plainJSON) {
		return cachedAccord{}, false, ErrCorruptStore
	}
	plainDigest := sha256.Sum256(plainJSON)

	s.mu.Lock()
	entry, hit := s.cache.get(id)
	s.mu.Unlock()
	if hit && entry.meta.same(meta) && entry.plainDigest == plainDigest {
		s.store.cacheHits.Add(1)
		return entry, true, nil
	}

	s.store.cacheMisses.Add(1)
	s.store.replayValidationOps.Add(1)

	var rec storedAccord
	if json.Unmarshal(plainJSON, &rec) != nil || rec.Version != accordStoreVersion {
		return cachedAccord{}, false, ErrCorruptStore
	}
	var a *Accord
	if rec.Snapshot != nil {
		tailCount := 0
		a, tailCount, err = restoreAccordFromSnapshot(rec.Bundle, rec.Snapshot, id, rec.Head, 0)
		if err != nil {
			return cachedAccord{}, false, ErrCorruptStore
		}
		s.snapshotRestores.Add(1)
		if tailCount > 0 {
			s.snapshotTailEvents.Add(int64(tailCount))
		}
	} else {
		a, err = replayAccordBundle(rec.Bundle, id, rec.Head)
		if err != nil {
			return cachedAccord{}, false, ErrCorruptStore
		}
	}

	entry = moveAccordToCache(meta, plainDigest, a)
	s.putCacheLocked(id, entry, len(plainJSON))
	return entry, false, nil
}

// loadLocked authenticates and loads a mutable Accord for id; callers MUST hold s.store.withLocked(id, ...) or s.store.withReadOnly(id, ...).
func (s *AccordStore) loadLocked(tx checkpointTx, id string) (*Accord, bool, error) {
	entry, fromCache, err := s.loadReadOnlyLocked(tx, id)
	if err != nil {
		return nil, false, err
	}
	return restoreCachedAccord(entry), fromCache, nil
}

func (s *AccordStore) putCacheLocked(id string, entry cachedAccord, plainLen int) {
	s.mu.Lock()
	s.cache.put(id, entry, entry.meta, cacheEntryBytes(plainLen), maxCachedAccords)
	s.mu.Unlock()
}

func clipBytes(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b[:len(b):len(b)]
}

func clipAccordView(v AccordView) AccordView {
	if len(v.Options) > 0 {
		v.Options = v.Options[:len(v.Options):len(v.Options)]
	}
	if len(v.Evidence) > 0 {
		v.Evidence = v.Evidence[:len(v.Evidence):len(v.Evidence)]
	}
	if len(v.Votes) > 0 {
		v.Votes = v.Votes[:len(v.Votes):len(v.Votes)]
	}
	if len(v.SealedBallots) > 0 {
		v.SealedBallots = v.SealedBallots[:len(v.SealedBallots):len(v.SealedBallots)]
	}
	if len(v.Vetoes) > 0 {
		v.Vetoes = v.Vetoes[:len(v.Vetoes):len(v.Vetoes)]
	}
	return v
}

// moveAccordToCache transfers ownership of a local, no-longer-mutated *Accord
// into an immutable cachedAccord with 3-index clipped CoW slices (zero deep clones).
func moveAccordToCache(meta checkpointMeta, plainDigest [32]byte, a *Accord) cachedAccord {
	events := a.events
	if len(events) > 0 {
		events = events[:len(events):len(events)]
	}
	spans := a.voteJSONSpans
	if len(spans) > 0 {
		spans = spans[:len(spans):len(spans)]
	}
	return cachedAccord{
		meta:              meta,
		plainDigest:       plainDigest,
		spec:              a.spec,
		events:            events,
		view:              clipAccordView(a.view),
		participantsByID:  a.participantsByID,
		rolesByID:         a.rolesByID,
		grantSortedRoles:  a.grantSortedRoles,
		evidenceByID:      a.evidenceByID,
		roleVoterCount:    a.roleVoterCount,
		roleVoterWeight:   a.roleVoterWeight,
		sealedPub:         a.sealedPub,
		seenCmds:          a.seenCmds,
		approvedActors:    a.approvedActors,
		eventsHasher:      a.eventsHasher,
		optionsJSON:       clipBytes(a.optionsJSON),
		evidenceJSON:      clipBytes(a.evidenceJSON),
		sealedBallotsJSON: clipBytes(a.sealedBallotsJSON),
		vetoesJSON:        clipBytes(a.vetoesJSON),
		voteJSONBuf:       clipBytes(a.voteJSONBuf),
		voteJSONSpans:     spans,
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

func cloneApprovedActors(in map[string]struct{}) map[string]struct{} {
	if in == nil {
		return nil
	}
	out := make(map[string]struct{}, len(in))
	for k := range in {
		out[k] = struct{}{}
	}
	return out
}

func restoreCachedAccord(entry cachedAccord) *Accord {
	return &Accord{
		spec:              entry.spec,
		events:            entry.events,
		view:              entry.view,
		participantsByID:  entry.participantsByID,
		rolesByID:         entry.rolesByID,
		grantSortedRoles:  entry.grantSortedRoles,
		evidenceByID:      entry.evidenceByID,
		roleVoterCount:    entry.roleVoterCount,
		roleVoterWeight:   entry.roleVoterWeight,
		sealedPub:         entry.sealedPub,
		seenCmds:          cloneSeenCmds(entry.seenCmds),
		approvedActors:    cloneApprovedActors(entry.approvedActors),
		eventsHasher:      entry.eventsHasher.clone(),
		sharedSlices:      accordSharedAll,
		optionsJSON:       entry.optionsJSON,
		evidenceJSON:      entry.evidenceJSON,
		sealedBallotsJSON: entry.sealedBallotsJSON,
		vetoesJSON:        entry.vetoesJSON,
		voteJSONBuf:       entry.voteJSONBuf,
		voteJSONSpans:     entry.voteJSONSpans,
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
	id := a.view.ID
	head := a.view.Head
	err = s.store.withLocked(id, func(tx checkpointTx) error {
		exists, err := tx.exists(id)
		if err != nil {
			return err
		}
		if exists {
			return ErrExists
		}
		s.invalidateCacheLocked(id)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, id, storedAccord{
			Version:  accordStoreVersion,
			Bundle:   AccordBundle{Spec: a.spec, Events: a.events},
			Head:     head,
			Snapshot: buildAccordSnapshot(a),
		})
		if err != nil {
			return err
		}
		entry := moveAccordToCache(meta, plainDigest, a)
		tx.onCommit(func() {
			s.putCacheLocked(id, entry, plainLen)
		})
		return nil
	})
	return id, err
}

// View returns a durable, detached AccordView after confirming durability.
func (s *AccordStore) View(id string) (AccordView, error) {
	var v AccordView
	err := s.store.withReadOnly(id, func(tx checkpointTx) error {
		entry, fromCache, err := s.loadReadOnlyLocked(tx, id)
		if err != nil {
			return err
		}
		if err = s.store.syncDirForRead(fromCache); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		v = cloneAccordView(entry.view)
		return nil
	})
	return v, err
}

// Prepare builds a command skeleton pinned to the stored Accord's current Head.
func (s *AccordStore) Prepare(id, actor, grant, scope, action, requestID string, height uint64) (AccordCommand, error) {
	var head string
	err := s.store.withReadOnly(id, func(tx checkpointTx) error {
		entry, fromCache, err := s.loadReadOnlyLocked(tx, id)
		if err != nil {
			return err
		}
		if err = s.store.syncDirForRead(fromCache); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		head = entry.view.Head
		return nil
	})
	if err != nil {
		return AccordCommand{}, err
	}
	return AccordCommand{
		RequestID: requestID,
		AccordID:  id,
		Head:      head,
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
		prior := a.view.Head
		head, err = a.Apply(cmd, signature, height)
		if err != nil {
			return err
		}
		headNow := a.view.Head
		if headNow == prior {
			if err = s.store.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
			return nil
		}
		s.invalidateCacheLocked(id)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, id, storedAccord{
			Version:  accordStoreVersion,
			Bundle:   AccordBundle{Spec: a.spec, Events: a.events},
			Head:     headNow,
			Snapshot: buildAccordSnapshot(a),
		})
		if err != nil {
			return err
		}
		entry := moveAccordToCache(meta, plainDigest, a)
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
		entry, _, err := s.loadReadOnlyLocked(tx, id)
		if err != nil {
			return err
		}
		if err = s.store.syncDir(); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		b = AccordBundle{
			Spec:   cloneAccordSpec(entry.spec),
			Events: cloneAccordEvents(entry.events),
		}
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
		prior := a.view.Head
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
		headNow := a.view.Head
		if headNow == prior {
			if err = s.store.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
			out = a.View()
			return nil
		}
		s.invalidateCacheLocked(id)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, id, storedAccord{
			Version:  accordStoreVersion,
			Bundle:   AccordBundle{Spec: a.spec, Events: a.events},
			Head:     headNow,
			Snapshot: buildAccordSnapshot(a),
		})
		if err != nil {
			return err
		}
		out = a.View()
		entry := moveAccordToCache(meta, plainDigest, a)
		tx.onCommit(func() {
			s.putCacheLocked(id, entry, plainLen)
		})
		return nil
	})
	return out, err
}
