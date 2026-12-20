package nex

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
)

// AccordV3DerivedIndex holds rebuildable public query metadata derived strictly
// from the persisted intact signed public V3AccordExportBundle JSON bytes.
// No private capabilities or Paillier secret keys are ever stored here.
type AccordV3DerivedIndex struct {
	AccordID             string         `json:"accord_id"`
	SpecDigest           string         `json:"spec_digest"`
	Head                 string         `json:"head"`
	WireKind             WireKind       `json:"wire_kind"`
	Privacy              BallotPrivacy  `json:"privacy"`
	Phase                AccordPhase    `json:"phase"`
	WinningOptionID      string         `json:"winning_option_id,omitempty"`
	WinningCommitment    string         `json:"winning_commitment,omitempty"`
	DeadlockReason       DeadlockReason `json:"deadlock_reason,omitempty"`
	ParticipatingCount   uint64         `json:"participating_count"`
	ParticipatingWeight  uint64         `json:"participating_weight"`
	PromotedFromAccordID string         `json:"promoted_from_accord_id,omitempty"`
	EvidenceCount        int            `json:"evidence_count"`
}

type storedAccordV3Record struct {
	WireGeneration    int                   `json:"wire_generation"`
	WireSchema        string                `json:"wire_schema"`
	StoreSchema       string                `json:"store_schema"`
	AccordID          string                `json:"accord_id"`
	RawSignedBytes    []byte                `json:"raw_signed_bytes"`
	SignedBytesSHA256 string                `json:"signed_bytes_sha256"`
	Derived           *AccordV3DerivedIndex `json:"derived,omitempty"`
}

const maxCachedAccords = 512

// AccordV3Store persists exact canonical signed public V3 Accord bundles
// (public, two_phase_sealed, and threshold_paillier) separately from rebuildable
// derived indexes, guarded by an AES-256-GCM authenticated StoreProfileMarker.
// It NEVER persists private keys, shares, or ballot openings.
type AccordV3Store struct {
	store *Store
	dir   string
	mu    sync.Mutex
	cache boundedCache[cachedAccordV3]
}

type cachedAccordV3 struct {
	meta        checkpointMeta
	plainDigest [32]byte
	rec         storedAccordV3Record
}

func accordV3StoreKey(accordID string) string {
	return AnchorObjectID(CheckpointAccord, accordID)
}

// OpenAccordV3Store opens or creates a V3-marked encrypted store for public
// V3 Accord bundles. Rejects non-empty unmarked directories (ErrStoreProfileMissing)
// and incompatible profile markers (ErrStoreProfileMismatch) before mutation.
func OpenAccordV3Store(dir string, key []byte) (*AccordV3Store, error) {
	s, err := OpenStore(dir, key)
	if err != nil {
		return nil, err
	}
	if err := ensureStoreProfileMarker(s, dir, WireStoreKindAccordV3); err != nil {
		return nil, err
	}
	return &AccordV3Store{
		store: s,
		dir:   dir,
	}, nil
}

// SetCacheLimits configures the accord checkpoint cache's entry and approximate-byte bounds.
func (s *AccordV3Store) SetCacheLimits(maxEntries int, maxBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cache.setLimits(maxEntries, maxBytes, maxCachedAccords)
	s.mu.Unlock()
}

// Stats returns storage and cache statistics for s.
func (s *AccordV3Store) Stats() StoreStats {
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

func (s *AccordV3Store) putCacheLocked(key string, entry cachedAccordV3, plainLen int) {
	s.mu.Lock()
	s.cache.put(key, entry, entry.meta, cacheEntryBytes(plainLen), maxCachedAccords)
	s.mu.Unlock()
}

func deriveAccordV3Index(bundle V3AccordExportBundle, res V3AccordVerifiedResult) AccordV3DerivedIndex {
	var promotedFrom string
	switch bundle.WireKind {
	case WireKindAccordTwoPhaseSealedV3:
		if bundle.TwoPhaseSealed != nil && bundle.TwoPhaseSealed.Spec.Promotion != nil {
			promotedFrom = bundle.TwoPhaseSealed.Spec.Promotion.SourceAccordID
		}
	case WireKindAccordThresholdV3:
		if bundle.Threshold != nil && bundle.Threshold.Accord.Spec.Promotion != nil {
			promotedFrom = bundle.Threshold.Accord.Spec.Promotion.SourceAccordID
		}
	}
	return AccordV3DerivedIndex{
		AccordID:             res.AccordID,
		SpecDigest:           res.SpecDigest,
		Head:                 res.Head,
		WireKind:             bundle.WireKind,
		Privacy:              res.Privacy,
		Phase:                res.Phase,
		WinningOptionID:      res.Decision.WinningOptionID,
		WinningCommitment:    res.WinningCommitment,
		DeadlockReason:       res.Decision.DeadlockReason,
		ParticipatingCount:   res.Decision.ParticipatingCount,
		ParticipatingWeight:  res.Decision.ParticipatingWeight,
		PromotedFromAccordID: promotedFrom,
		EvidenceCount:        len(res.Evidence),
	}
}

// PutVerified strictly encodes, offline-verifies, and atomically persists exact
// signed public bytes of bundle alongside its derived index.
//   - Exact idempotent retry (identical signed bytes) confirms durability and returns the committed index.
//   - Conflicting terminal bundle for an already-committed AccordID fails closed with ErrOperationConflict.
func (s *AccordV3Store) PutVerified(bundle V3AccordExportBundle, sodCtx TrustedSoDContextV3) (AccordV3DerivedIndex, error) {
	if s == nil || s.store == nil {
		return AccordV3DerivedIndex{}, ErrAccordSpec
	}
	rawBytes, err := EncodeV3AccordExportBundleCanonical(bundle)
	if err != nil {
		return AccordV3DerivedIndex{}, err
	}
	// Round-trip through strict decoder to guarantee stored bytes satisfy the
	// full wire contract before committing.
	strictBundle, err := DecodeV3AccordExportBundleStrict(rawBytes)
	if err != nil {
		return AccordV3DerivedIndex{}, err
	}
	res, err := VerifyV3AccordBundle(strictBundle, "", "", sodCtx)
	if err != nil {
		return AccordV3DerivedIndex{}, err
	}
	bytesDigest := CanonicalJSONDigest(rawBytes)
	idx := deriveAccordV3Index(strictBundle, res)
	key := accordV3StoreKey(res.AccordID)

	var out AccordV3DerivedIndex
	err = s.store.withLocked(key, func(tx checkpointTx) error {
		exists, err := tx.exists(key)
		if err != nil {
			return err
		}
		if exists {
			existing, err := s.loadLocked(tx, key)
			if err != nil {
				return err
			}
			if existing.SignedBytesSHA256 == bytesDigest && string(existing.RawSignedBytes) == string(rawBytes) {
				if err := s.store.syncDir(); err != nil {
					return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
				}
				if existing.Derived != nil {
					out = *existing.Derived
				} else {
					out = idx
				}
				return nil
			}
			// Never overwrite an already-terminal Accord with conflicting bytes!
			if existing.Derived != nil && existing.Derived.Phase != AccordPhaseOpen {
				return ErrOperationConflict
			}
		}

		rec := storedAccordV3Record{
			WireGeneration:    WireGenerationV3,
			WireSchema:        WireSchemaV3,
			StoreSchema:       StoreSchemaV3,
			AccordID:          res.AccordID,
			RawSignedBytes:    rawBytes,
			SignedBytesSHA256: bytesDigest,
			Derived:           &idx,
		}
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, key, rec)
		if err != nil {
			return err
		}
		out = idx
		entry := cachedAccordV3{meta: meta, plainDigest: plainDigest, rec: cloneStoredAccordV3(rec)}
		tx.onCommit(func() {
			s.putCacheLocked(key, entry, plainLen)
		})
		return nil
	})
	return out, err
}

// View returns the derived index for accordID after confirming durability.
func (s *AccordV3Store) View(accordID string) (AccordV3DerivedIndex, error) {
	if s == nil || s.store == nil || !validAccordID(accordID) {
		return AccordV3DerivedIndex{}, ErrNotFound
	}
	key := accordV3StoreKey(accordID)
	var out AccordV3DerivedIndex
	err := s.store.withReadOnly(key, func(tx checkpointTx) error {
		rec, err := s.loadLocked(tx, key)
		if err != nil {
			return err
		}
		if err := s.store.syncDir(); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		if rec.Derived == nil {
			return ErrCorruptStore
		}
		out = *rec.Derived
		return nil
	})
	return out, err
}

// ExportSignedBytes returns the exact persisted signed public JSON bytes intact
// (never reconstructed from derived index fields and never re-signed).
func (s *AccordV3Store) ExportSignedBytes(accordID string) ([]byte, error) {
	if s == nil || s.store == nil || !validAccordID(accordID) {
		return nil, ErrNotFound
	}
	key := accordV3StoreKey(accordID)
	var raw []byte
	err := s.store.withReadOnly(key, func(tx checkpointTx) error {
		rec, err := s.loadLocked(tx, key)
		if err != nil {
			return err
		}
		if err := s.store.syncDir(); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
		}
		if CanonicalJSONDigest(rec.RawSignedBytes) != rec.SignedBytesSHA256 {
			return ErrCorruptStore
		}
		raw = slices.Clone(rec.RawSignedBytes)
		return nil
	})
	return raw, err
}

// ExportBundle strictly decodes the intact persisted signed bytes into a
// V3AccordExportBundle without executing any downstream actions.
func (s *AccordV3Store) ExportBundle(accordID string) (V3AccordExportBundle, error) {
	raw, err := s.ExportSignedBytes(accordID)
	if err != nil {
		return V3AccordExportBundle{}, err
	}
	return DecodeV3AccordExportBundleStrict(raw)
}

// RebuildIndex discards the stored derived view for accordID and rebuilds it
// purely from the intact persisted signed public JSON bytes via offline
// verification without re-signing anything.
func (s *AccordV3Store) RebuildIndex(accordID string, sodCtx TrustedSoDContextV3) (AccordV3DerivedIndex, error) {
	if s == nil || s.store == nil || !validAccordID(accordID) {
		return AccordV3DerivedIndex{}, ErrNotFound
	}
	key := accordV3StoreKey(accordID)
	var rebuilt AccordV3DerivedIndex
	err := s.store.withLocked(key, func(tx checkpointTx) error {
		rec, err := s.loadLocked(tx, key)
		if err != nil {
			return err
		}
		if CanonicalJSONDigest(rec.RawSignedBytes) != rec.SignedBytesSHA256 {
			return ErrCorruptStore
		}
		bundle, err := DecodeV3AccordExportBundleStrict(rec.RawSignedBytes)
		if err != nil {
			return ErrCorruptStore
		}
		res, err := VerifyV3AccordBundle(bundle, accordID, "", sodCtx)
		if err != nil {
			return ErrCorruptStore
		}
		rebuilt = deriveAccordV3Index(bundle, res)
		rec.Derived = &rebuilt
		meta, plainDigest, plainLen, err := s.store.writeWithMeta(tx, key, rec)
		if err != nil {
			return err
		}
		entry := cachedAccordV3{meta: meta, plainDigest: plainDigest, rec: cloneStoredAccordV3(rec)}
		tx.onCommit(func() {
			s.putCacheLocked(key, entry, plainLen)
		})
		return nil
	})
	return rebuilt, err
}

func (s *AccordV3Store) loadLocked(tx checkpointTx, key string) (storedAccordV3Record, error) {
	plain, meta, err := s.store.readEncryptedWithMeta(tx, key)
	if err != nil {
		return storedAccordV3Record{}, err
	}
	plainDigest := sha256.Sum256(plain)
	s.mu.Lock()
	entry, hit := s.cache.get(key)
	s.mu.Unlock()
	if hit && entry.meta.same(meta) && entry.plainDigest == plainDigest {
		s.store.cacheHits.Add(1)
		return cloneStoredAccordV3(entry.rec), nil
	}
	s.store.cacheMisses.Add(1)
	s.store.replayValidationOps.Add(1)

	var rec storedAccordV3Record
	if err := json.Unmarshal(plain, &rec); err != nil {
		return storedAccordV3Record{}, ErrCorruptStore
	}
	if rec.WireGeneration != WireGenerationV3 || rec.WireSchema != WireSchemaV3 || rec.StoreSchema != StoreSchemaV3 || len(rec.RawSignedBytes) == 0 {
		return storedAccordV3Record{}, ErrStoreProfileMismatch
	}
	s.putCacheLocked(key, cachedAccordV3{meta: meta, plainDigest: plainDigest, rec: cloneStoredAccordV3(rec)}, len(plain))
	return rec, nil
}

func cloneStoredAccordV3(r storedAccordV3Record) storedAccordV3Record {
	out := r
	out.RawSignedBytes = slices.Clone(r.RawSignedBytes)
	if r.Derived != nil {
		d := *r.Derived
		out.Derived = &d
	}
	return out
}
