package nex

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync"
)

// ProtocolStore persists agreement/delegation histories through the existing
// authenticated storage and lock implementation (local OS-lock files or SQL).
// Use a directory or SQL namespace separate from other stores. No resource
// budget or currency is required to enter, execute, or complete a Protocol.
const maxCachedProtocols = 1024

type ProtocolStore struct {
	store *Store
	mu    sync.Mutex
	cache boundedCache[cachedProtocol]
}

type cachedProtocol struct {
	meta        checkpointMeta
	plainDigest [32]byte // SHA-256 of AES-256-GCM-authenticated storedProtocol JSON plaintext read under s.store.withLocked(id) or s.store.withReadOnly(id)
	spec        ProtocolSpec
	events      []ProtocolEvent
	view        ProtocolView
}

// ProtocolStep builds one command inside Transact from the latest in-batch ProtocolView. apply=false skips the step.
type ProtocolStep func(view ProtocolView) (cmd ProtocolCommand, signature []byte, apply bool, err error)

// The wrapper format is independent of the signed specification version.
const protocolStoreVersion = 1

type storedProtocol struct {
	Version int
	Bundle  ProtocolBundle
	Head    string
}

func OpenProtocolStore(dir string, key []byte) (*ProtocolStore, error) {
	s, err := OpenStore(dir, key)
	if err != nil {
		return nil, err
	}
	return &ProtocolStore{store: s}, nil
}

// SetCacheLimits configures the protocol cache's entry and approximate-byte bounds.
func (s *ProtocolStore) SetCacheLimits(maxEntries int, maxBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cache.setLimits(maxEntries, maxBytes, maxCachedProtocols)
	s.mu.Unlock()
}

func (s *ProtocolStore) Stats() StoreStats {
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

// loadLocked authenticates and loads protocol id; callers MUST hold s.store.withLocked(id, ...) or s.store.withReadOnly(id, ...) across the entire call.
func (s *ProtocolStore) loadLocked(tx checkpointTx, id string) (*Protocol, bool, error) {
	return s.loadLockedOpts(tx, id, true)
}

func (s *ProtocolStore) loadLockedOpts(tx checkpointTx, id string, updateCache bool) (*Protocol, bool, error) {
	var (
		out       *Protocol
		fromCache bool
	)
	err := s.store.withDecryptedCheckpoint(tx, id, func(plainJSON []byte, meta checkpointMeta) error {
		plainDigest := sha256.Sum256(plainJSON)
		s.mu.Lock()
		entry, hit := s.cache.get(id)
		s.mu.Unlock()
		if hit && entry.meta.same(meta) && entry.plainDigest == plainDigest {
			s.store.cacheHits.Add(1)
			out = &Protocol{
				spec:   cloneProtocolSpec(entry.spec),
				events: cloneProtocolEvents(entry.events),
				view:   cloneProtocolView(entry.view),
			}
			fromCache = true
			return nil
		}
		s.store.cacheMisses.Add(1)
		s.store.replayValidationOps.Add(1)
		var r storedProtocol
		if json.Unmarshal(plainJSON, &r) != nil || r.Version != protocolStoreVersion {
			return ErrCorruptStore
		}
		p, err := replayProtocolBundle(r.Bundle, id, r.Head)
		if err != nil {
			return ErrCorruptStore
		}
		if updateCache {
			s.putCacheLocked(id, cachedProtocol{
				meta:        meta,
				plainDigest: plainDigest,
				spec:        cloneProtocolSpec(p.spec),
				events:      cloneProtocolEvents(p.events),
				view:        cloneProtocolView(p.view),
			}, len(plainJSON))
		}
		out = p
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, fromCache, nil
}

// loadViewLockedOpts authenticates protocol id and returns a detached ProtocolView
// directly from cache on hit without cloning Spec or Events.
func (s *ProtocolStore) loadViewLockedOpts(tx checkpointTx, id string, updateCache bool) (ProtocolView, bool, error) {
	var (
		view      ProtocolView
		fromCache bool
	)
	err := s.store.withDecryptedCheckpoint(tx, id, func(plainJSON []byte, meta checkpointMeta) error {
		plainDigest := sha256.Sum256(plainJSON)
		s.mu.Lock()
		entry, hit := s.cache.get(id)
		s.mu.Unlock()
		if hit && entry.meta.same(meta) && entry.plainDigest == plainDigest {
			s.store.cacheHits.Add(1)
			view = cloneProtocolView(entry.view)
			fromCache = true
			return nil
		}
		s.store.cacheMisses.Add(1)
		s.store.replayValidationOps.Add(1)
		var r storedProtocol
		if json.Unmarshal(plainJSON, &r) != nil || r.Version != protocolStoreVersion {
			return ErrCorruptStore
		}
		p, err := replayProtocolBundle(r.Bundle, id, r.Head)
		if err != nil {
			return ErrCorruptStore
		}
		if updateCache {
			s.putCacheLocked(id, cachedProtocol{
				meta:        meta,
				plainDigest: plainDigest,
				spec:        cloneProtocolSpec(p.spec),
				events:      cloneProtocolEvents(p.events),
				view:        cloneProtocolView(p.view),
			}, len(plainJSON))
		}
		view = p.view
		return nil
	})
	if err != nil {
		return ProtocolView{}, false, err
	}
	return view, fromCache, nil
}

// loadBundleLocked authenticates protocol id and returns a detached ProtocolBundle
// directly from cache on hit without double-cloning through *Protocol.
func (s *ProtocolStore) loadBundleLocked(tx checkpointTx, id string) (ProtocolBundle, bool, error) {
	var (
		bundle    ProtocolBundle
		fromCache bool
	)
	err := s.store.withDecryptedCheckpoint(tx, id, func(plainJSON []byte, meta checkpointMeta) error {
		plainDigest := sha256.Sum256(plainJSON)
		s.mu.Lock()
		entry, hit := s.cache.get(id)
		s.mu.Unlock()
		if hit && entry.meta.same(meta) && entry.plainDigest == plainDigest {
			s.store.cacheHits.Add(1)
			bundle = ProtocolBundle{
				Spec:   cloneProtocolSpec(entry.spec),
				Events: cloneProtocolEvents(entry.events),
			}
			fromCache = true
			return nil
		}
		s.store.cacheMisses.Add(1)
		s.store.replayValidationOps.Add(1)
		var r storedProtocol
		if json.Unmarshal(plainJSON, &r) != nil || r.Version != protocolStoreVersion {
			return ErrCorruptStore
		}
		p, err := replayProtocolBundle(r.Bundle, id, r.Head)
		if err != nil {
			return ErrCorruptStore
		}
		s.putCacheLocked(id, cachedProtocol{
			meta:        meta,
			plainDigest: plainDigest,
			spec:        cloneProtocolSpec(p.spec),
			events:      cloneProtocolEvents(p.events),
			view:        cloneProtocolView(p.view),
		}, len(plainJSON))
		bundle = ProtocolBundle{Spec: p.spec, Events: p.events}
		return nil
	})
	if err != nil {
		return ProtocolBundle{}, false, err
	}
	return bundle, fromCache, nil
}

func (s *ProtocolStore) putCacheLocked(id string, entry cachedProtocol, plainLen int) {
	s.mu.Lock()
	s.cache.put(id, entry, entry.meta, cacheEntryBytes(plainLen), maxCachedProtocols)
	s.mu.Unlock()
}

// invalidateCacheLocked drops the in-memory entry for id. Callers MUST hold s.store.withLocked(id, ...).
func (s *ProtocolStore) invalidateCacheLocked(id string) {
	s.mu.Lock()
	s.cache.delete(id)
	s.mu.Unlock()
}

func (s *ProtocolStore) createInTx(tx checkpointTx, p *Protocol) (*cachedProtocol, int, error) {
	v := p.View()
	exists, err := tx.exists(v.ID)
	if err != nil {
		return nil, 0, err
	}
	if exists {
		return nil, 0, ErrExists
	}
	s.invalidateCacheLocked(v.ID)
	meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, v.ID, storedProtocol{protocolStoreVersion, p.Bundle(), v.Head})
	if err != nil {
		return nil, 0, err
	}
	entry := cachedProtocol{
		meta:        meta,
		plainDigest: plainDigest,
		spec:        cloneProtocolSpec(p.spec),
		events:      cloneProtocolEvents(p.events),
		view:        cloneProtocolView(p.view),
	}
	return &entry, plainLen, nil
}

func (s *ProtocolStore) createWithParent(parentTx checkpointTx, spec ProtocolSpec) (string, error) {
	if childTx, ok := childSQLiteTx(parentTx, s.store); ok {
		p, err := NewProtocol(spec)
		if err != nil {
			return "", err
		}
		v := p.View()
		if err := validateStoreID(v.ID); err != nil {
			return "", err
		}
		_, _, err = s.createInTx(childTx, p)
		return v.ID, err
	}
	return s.Create(spec)
}

func (s *ProtocolStore) viewWithParent(parentTx checkpointTx, id string) (ProtocolView, error) {
	if childTx, ok := childSQLiteTx(parentTx, s.store); ok {
		if err := validateStoreID(id); err != nil {
			return ProtocolView{}, err
		}
		v, _, err := s.loadViewLockedOpts(childTx, id, false)
		if err != nil {
			return ProtocolView{}, err
		}
		return v, nil
	}
	return s.View(id)
}

func (s *ProtocolStore) Create(spec ProtocolSpec) (string, error) {
	p, err := NewProtocol(spec)
	if err != nil {
		return "", err
	}
	v := p.View()
	err = s.store.withLocked(v.ID, func(tx checkpointTx) error {
		warm, plainLen, cerr := s.createInTx(tx, p)
		if cerr != nil {
			return cerr
		}
		if warm != nil {
			entry := *warm
			tx.onCommit(func() {
				s.putCacheLocked(v.ID, entry, plainLen)
			})
		}
		return nil
	})
	return v.ID, err
}
func (s *ProtocolStore) View(id string) (ProtocolView, error) {
	var v ProtocolView
	err := s.store.withReadOnly(id, func(tx checkpointTx) error {
		loaded, fromCache, err := s.loadViewLockedOpts(tx, id, true)
		if err != nil {
			return err
		}
		if err = s.store.syncDirForRead(fromCache); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		v = loaded
		return nil
	})
	return v, err
}
func (s *ProtocolStore) Prepare(id, actor, grant, scope, action, request string, height uint64) (ProtocolCommand, error) {
	v, err := s.View(id)
	if err != nil {
		return ProtocolCommand{}, err
	}
	return ProtocolCommand{ProtocolID: id, Head: v.Head, Actor: actor, GrantID: grant, Scope: scope, Action: action, RequestID: request, Height: height}, nil
}
func (s *ProtocolStore) Apply(id string, c ProtocolCommand, signature []byte, height uint64) (string, error) {
	return s.apply(id, c, signature, height, false)
}

// ApplyV1 is the compatibility path for relays that have no authoritative
// height source. It cannot advance a version 2 agreement.
func (s *ProtocolStore) ApplyV1(id string, c ProtocolCommand, signature []byte, height uint64) (string, error) {
	return s.apply(id, c, signature, height, true)
}

func (s *ProtocolStore) apply(id string, c ProtocolCommand, signature []byte, height uint64, v1Only bool) (string, error) {
	var head string
	err := s.store.withLocked(id, func(tx checkpointTx) error {
		p, _, err := s.loadLocked(tx, id)
		if err != nil {
			return err
		}
		if v1Only && p.spec.Version != ProtocolVersion {
			return ErrProtocolAuthority
		}
		prior := p.View().Head
		head, err = p.Apply(c, signature, height)
		if err != nil {
			return err
		}
		if head == prior {
			if err = s.store.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
			return nil
		}
		// Exact retry of an older command can return an older receipt. Persist only
		// if the actual current state advanced, never overwrite with that old head.
		v := p.View()
		if v.Head == prior {
			// An older event can still be an exact retry. A failed directory
			// sync is durability uncertainty, not a definitive refusal.
			if err = s.store.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
			return nil
		}
		s.invalidateCacheLocked(id)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, id, storedProtocol{protocolStoreVersion, p.Bundle(), v.Head})
		if err != nil {
			return err
		}
		entry := cachedProtocol{
			meta:        meta,
			plainDigest: plainDigest,
			spec:        cloneProtocolSpec(p.spec),
			events:      cloneProtocolEvents(p.events),
			view:        cloneProtocolView(p.view),
		}
		tx.onCommit(func() {
			s.putCacheLocked(id, entry, plainLen)
		})
		return nil
	})
	return head, err
}
func (s *ProtocolStore) Export(id string) (ProtocolBundle, error) {
	var b ProtocolBundle
	err := s.store.withReadOnly(id, func(tx checkpointTx) error {
		loaded, _, err := s.loadBundleLocked(tx, id)
		if err != nil {
			return err
		}
		if err = s.store.syncDir(); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		b = loaded
		return nil
	})
	return b, err
}

func (s *ProtocolStore) Transact(id string, height uint64, steps ...ProtocolStep) (ProtocolView, error) {
	var out ProtocolView
	err := s.store.withLocked(id, func(tx checkpointTx) error {
		p, _, err := s.loadLocked(tx, id)
		if err != nil {
			return err
		}
		prior := p.View().Head
		for _, step := range steps {
			if step == nil {
				continue
			}
			cmd, sig, applyStep, err := step(p.View())
			if err != nil {
				return err
			}
			if !applyStep {
				continue
			}
			if _, err := p.Apply(cmd, sig, height); err != nil {
				return err
			}
		}
		v := p.View()
		if v.Head == prior {
			if err = s.store.syncDir(); err != nil {
				return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
			}
			out = v
			return nil
		}
		s.invalidateCacheLocked(id)
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, id, storedProtocol{protocolStoreVersion, p.Bundle(), v.Head})
		if err != nil {
			return err
		}
		entry := cachedProtocol{
			meta:        meta,
			plainDigest: plainDigest,
			spec:        cloneProtocolSpec(p.spec),
			events:      cloneProtocolEvents(p.events),
			view:        cloneProtocolView(p.view),
		}
		tx.onCommit(func() {
			s.putCacheLocked(id, entry, plainLen)
		})
		out = v
		return nil
	})
	return out, err
}
