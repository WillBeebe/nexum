package nex

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// storeProfileMarkerID is the deterministic 64-hex SHA-256 Store checkpoint key
// holding the AES-256-GCM authenticated StoreProfileMarker for a V3 store.
var storeProfileMarkerID = Hash("nexum/store-profile-marker/v3")

// ProtocolV3DerivedIndex holds rebuildable query metadata derived strictly from
// the intact persisted signed public bytes (never re-signed on rebuild).
type ProtocolV3DerivedIndex struct {
	ProtocolID        string      `json:"protocol_id"`
	SpecDigest        string      `json:"spec_digest"`
	TranscriptDigest  string      `json:"transcript_digest,omitempty"`
	TerminalHead      string      `json:"terminal_head,omitempty"`
	Outcome           TaskOutcome `json:"outcome,omitempty"`
	ProtocolPhase     string      `json:"protocol_phase"`
	AuthorityID       string      `json:"authority_id,omitempty"`
	StageCount        int         `json:"stage_count"`
	ExecutedStages    int         `json:"executed_stages"`
	HasWitnessDissent bool        `json:"has_witness_dissent,omitempty"`
	SuccessorDigests  []string    `json:"successor_digests,omitempty"`
}

// storedProtocolV3Record separates exact signed public bytes from derived index
// projections so derived views can be discarded and rebuilt offline without
// re-signing anything.
type storedProtocolV3Record struct {
	WireGeneration     int                     `json:"wire_generation"`
	WireSchema         string                  `json:"wire_schema"`
	StoreSchema        string                  `json:"store_schema"`
	ProtocolID         string                  `json:"protocol_id"`
	RawSpecBytes       []byte                  `json:"raw_spec_bytes"`
	RawTranscriptBytes []byte                  `json:"raw_transcript_bytes,omitempty"`
	RawTerminalBytes   []byte                  `json:"raw_terminal_bytes,omitempty"`
	RawSoDProofBytes   []byte                  `json:"raw_sod_proof_bytes,omitempty"`
	Authority          *Public                 `json:"authority,omitempty"`
	Derived            *ProtocolV3DerivedIndex `json:"derived,omitempty"`
}

// ProtocolV3Store persists native V3 protocol specs, transcripts, and terminal
// bindings with an authenticated StoreProfileMarker, intact signed public bytes,
// and rebuildable derived indexes.
type ProtocolV3Store struct {
	store *Store
	dir   string
	mu    sync.Mutex
	cache map[string]cachedProtocolV3
}

type cachedProtocolV3 struct {
	meta        checkpointMeta
	plainDigest [32]byte
	rec         storedProtocolV3Record
}

func protocolV3StoreKey(protocolID string) string {
	return AnchorObjectID(CheckpointProtocol, protocolID)
}

// ensureStoreProfileMarker checks or initializes the authenticated V3 profile
// marker on a local encrypted Store.
//   - Existing non-empty directory missing marker -> ErrStoreProfileMissing (before mutation)
//   - Existing marker with mismatched generation/schema/kind -> ErrStoreProfileMismatch (before mutation)
//   - Fresh empty directory -> atomically writes authenticated StoreProfileMarker
func ensureStoreProfileMarker(s *Store, dir string, expectedKind WireStoreKind) error {
	// Pre-flight non-mutating check: if the directory already holds any files
	// without the V3 StoreProfileMarker checkpoint, fail closed BEFORE acquiring
	// a lock file so rejected legacy/foreign directories are never mutated.
	if dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		hasMarkerFile := false
		hasOtherEntries := false
		for _, e := range entries {
			name := e.Name()
			if name == storeProfileMarkerID+".nex" {
				hasMarkerFile = true
			} else if name != storeProfileMarkerID+".lock" {
				hasOtherEntries = true
			}
		}
		if !hasMarkerFile && hasOtherEntries {
			return fmt.Errorf("%w: directory %q is non-empty and lacks v3 store profile marker", ErrStoreProfileMissing, filepath.Base(dir))
		}
	}

	var found bool
	var rawMarker []byte
	err := s.withReadOnly(storeProfileMarkerID, func(tx checkpointTx) error {
		exists, err := tx.exists(storeProfileMarkerID)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}
		plain, _, err := s.readEncryptedWithMeta(tx, storeProfileMarkerID)
		if err != nil {
			return err
		}
		found = true
		rawMarker = append([]byte(nil), plain...)
		return nil
	})
	if err != nil {
		return err
	}
	if found {
		if _, err := DecodeStoreProfileMarkerStrict(rawMarker, expectedKind); err != nil {
			return fmt.Errorf("%w: %w", ErrStoreProfileMismatch, err)
		}
		return nil
	}

	// Empty fresh namespace: atomically persist authenticated marker under lock.
	marker := NewStoreProfileMarker(expectedKind)
	return s.withLocked(storeProfileMarkerID, func(tx checkpointTx) error {
		exists, err := tx.exists(storeProfileMarkerID)
		if err != nil {
			return err
		}
		if exists {
			plain, _, err := s.readEncryptedWithMeta(tx, storeProfileMarkerID)
			if err != nil {
				return err
			}
			if _, err := DecodeStoreProfileMarkerStrict(plain, expectedKind); err != nil {
				return fmt.Errorf("%w: %w", ErrStoreProfileMismatch, err)
			}
			return nil
		}
		_, _, _, err = s.writeWithMeta(tx, storeProfileMarkerID, marker)
		return err
	})
}

// OpenProtocolV3Store opens or initializes a V3-marked private encrypted store
// for native ProtocolSpecV3 records. Fails closed on unmarked non-empty stores
// or incompatible profile markers before mutating any state.
func OpenProtocolV3Store(dir string, key []byte) (*ProtocolV3Store, error) {
	s, err := OpenStore(dir, key)
	if err != nil {
		return nil, err
	}
	if err := ensureStoreProfileMarker(s, dir, WireStoreKindProtocolV3); err != nil {
		return nil, err
	}
	return &ProtocolV3Store{
		store: s,
		dir:   dir,
		cache: make(map[string]cachedProtocolV3),
	}, nil
}

// Create validates a native V3 ProtocolSpecV3, stores its exact canonical JSON
// bytes intact alongside its derived index, and rejects duplicates with ErrExists.
func (s *ProtocolV3Store) Create(spec ProtocolSpecV3) (string, error) {
	if s == nil || s.store == nil {
		return "", ErrProtocolV3Spec
	}
	rawSpec, err := EncodeProtocolSpecV3Canonical(spec)
	if err != nil {
		return "", err
	}
	digest, err := spec.Digest()
	if err != nil {
		return "", err
	}
	key := protocolV3StoreKey(spec.ProtocolID)
	rec := storedProtocolV3Record{
		WireGeneration: WireGenerationV3,
		WireSchema:     WireSchemaV3,
		StoreSchema:    StoreSchemaV3,
		ProtocolID:     spec.ProtocolID,
		RawSpecBytes:   rawSpec,
		Derived: &ProtocolV3DerivedIndex{
			ProtocolID:    spec.ProtocolID,
			SpecDigest:    digest,
			ProtocolPhase: "open",
			StageCount:    len(spec.Stages),
		},
	}
	err = s.store.withLocked(key, func(tx checkpointTx) error {
		exists, err := tx.exists(key)
		if err != nil {
			return err
		}
		if exists {
			return ErrExists
		}
		meta, plainDigest, _, err := s.store.writeWithMeta(tx, key, rec)
		if err != nil {
			return err
		}
		tx.onCommit(func() {
			s.mu.Lock()
			s.cache[key] = cachedProtocolV3{meta: meta, plainDigest: plainDigest, rec: cloneStoredProtocolV3(rec)}
			s.mu.Unlock()
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	return spec.ProtocolID, nil
}

// RecordTranscript verifies exec offline against the stored intact ProtocolSpecV3
// bytes (with reconstructed SoD context if provided) and persists exact canonical
// transcript bytes.
func (s *ProtocolV3Store) RecordTranscript(protocolID string, exec ProtocolV3Transcript, sodProof *CausalSoDProofBundle, sodCtx TrustedSoDContextV3) (ProtocolV3DerivedIndex, error) {
	if s == nil || s.store == nil || !validAccordID(protocolID) {
		return ProtocolV3DerivedIndex{}, ErrProtocolV3Transcript
	}
	rawExec, err := EncodeProtocolV3TranscriptCanonical(exec)
	if err != nil {
		return ProtocolV3DerivedIndex{}, err
	}
	var rawSoD []byte
	if sodProof != nil {
		rawSoD, err = EncodeCanonicalJSON(sodProof, MaxWireBundleBytes)
		if err != nil {
			return ProtocolV3DerivedIndex{}, err
		}
	}
	key := protocolV3StoreKey(protocolID)
	var out ProtocolV3DerivedIndex
	err = s.store.withLocked(key, func(tx checkpointTx) error {
		rec, err := s.loadLocked(tx, key)
		if err != nil {
			return err
		}
		if len(rec.RawTerminalBytes) > 0 {
			return ErrProtocolV3Transition
		}
		spec, err := DecodeProtocolSpecV3Strict(rec.RawSpecBytes)
		if err != nil {
			return ErrCorruptStore
		}
		derived, err := verifyAndDeriveTranscriptV3(spec, exec, sodProof, sodCtx.RequireCausalSoD, "", sodCtx)
		if err != nil {
			return err
		}
		rec.RawTranscriptBytes = rawExec
		if len(rawSoD) > 0 {
			rec.RawSoDProofBytes = rawSoD
		}
		rec.Derived = &ProtocolV3DerivedIndex{
			ProtocolID:        spec.ProtocolID,
			SpecDigest:        derived.specDigest,
			TranscriptDigest:  derived.transcriptDigest,
			ProtocolPhase:     "active",
			StageCount:        len(spec.Stages),
			ExecutedStages:    len(exec.Stages),
			HasWitnessDissent: len(derived.dissentingWitnesses) > 0,
		}
		meta, plainDigest, _, err := s.store.writeWithMeta(tx, key, rec)
		if err != nil {
			return err
		}
		out = *rec.Derived
		tx.onCommit(func() {
			s.mu.Lock()
			s.cache[key] = cachedProtocolV3{meta: meta, plainDigest: plainDigest, rec: cloneStoredProtocolV3(rec)}
			s.mu.Unlock()
		})
		return nil
	})
	return out, err
}

// Finalize verifies a signed TaskTerminalBindingV3 against the stored intact
// spec and transcript bytes, persists the intact terminal bytes, and updates
// the derived index. Exact idempotent retries return the committed index.
func (s *ProtocolV3Store) Finalize(protocolID string, authority Public, terminal TaskTerminalBindingV3, sodProof *CausalSoDProofBundle, sodCtx TrustedSoDContextV3) (ProtocolV3DerivedIndex, error) {
	if s == nil || s.store == nil || !validAccordID(protocolID) {
		return ProtocolV3DerivedIndex{}, ErrProtocolV3Evidence
	}
	rawTerm, err := EncodeTaskTerminalBindingV3Canonical(terminal)
	if err != nil {
		return ProtocolV3DerivedIndex{}, err
	}
	var rawSoD []byte
	if sodProof != nil {
		rawSoD, err = EncodeCanonicalJSON(sodProof, MaxWireBundleBytes)
		if err != nil {
			return ProtocolV3DerivedIndex{}, err
		}
	}
	key := protocolV3StoreKey(protocolID)
	var out ProtocolV3DerivedIndex
	err = s.store.withLocked(key, func(tx checkpointTx) error {
		rec, err := s.loadLocked(tx, key)
		if err != nil {
			return err
		}
		// Exact retry after commit returns committed derived index cleanly.
		if len(rec.RawTerminalBytes) > 0 {
			if string(rec.RawTerminalBytes) == string(rawTerm) && rec.Derived != nil {
				if err := s.store.syncDir(); err != nil {
					return fmt.Errorf("%w: %v", ErrCommitUncertain, err)
				}
				out = *rec.Derived
				return nil
			}
			return ErrOperationConflict
		}
		spec, err := DecodeProtocolSpecV3Strict(rec.RawSpecBytes)
		if err != nil {
			return ErrCorruptStore
		}
		var exec ProtocolV3Transcript
		if len(rec.RawTranscriptBytes) > 0 {
			exec, err = DecodeProtocolV3TranscriptStrict(rec.RawTranscriptBytes)
			if err != nil {
				return ErrCorruptStore
			}
		} else {
			exec = ProtocolV3Transcript{ProtocolID: spec.ProtocolID}
		}
		effectiveSoD := sodProof
		if effectiveSoD == nil && len(rec.RawSoDProofBytes) > 0 {
			var decoded CausalSoDProofBundle
			if err := DecodeStrictJSON(rec.RawSoDProofBytes, MaxWireBundleBytes, &decoded); err != nil {
				return ErrCorruptStore
			}
			effectiveSoD = &decoded
		}
		bundle := ProtocolV3EvidenceBundle{
			WireGeneration: WireGenerationV3,
			WireSchema:     WireSchemaV3,
			WireKind:       WireKindProtocolV3Bundle,
			Authority:      clonePublic(authority),
			Spec:           spec,
			Transcript:     exec,
			Terminal:       terminal,
			SoDProof:       effectiveSoD,
		}
		fact, err := VerifyProtocolV3EvidenceBundle(bundle, ProtocolV3EvidencePins{
			ExpectedProtocolID: spec.ProtocolID,
			ExpectedAuthority:  authority.ID(),
			SoDContext:         sodCtx,
		})
		if err != nil {
			return err
		}
		specDigest, _ := spec.Digest()
		trDigest, _ := ComputeProtocolV3TranscriptDigest(spec, exec)
		authCopy := clonePublic(authority)
		rec.Authority = &authCopy
		rec.RawTerminalBytes = rawTerm
		if len(rawSoD) > 0 {
			rec.RawSoDProofBytes = rawSoD
		}
		rec.Derived = &ProtocolV3DerivedIndex{
			ProtocolID:        spec.ProtocolID,
			SpecDigest:        specDigest,
			TranscriptDigest:  trDigest,
			TerminalHead:      fact.ProtocolHead,
			Outcome:           fact.Outcome,
			ProtocolPhase:     fact.ProtocolPhase,
			AuthorityID:       fact.AuthorityID,
			StageCount:        len(spec.Stages),
			ExecutedStages:    len(exec.Stages),
			HasWitnessDissent: fact.HasWitnessDissent,
			SuccessorDigests:  slices.Clone(fact.SuccessorSpecs),
		}
		meta, plainDigest, _, err := s.store.writeWithMeta(tx, key, rec)
		if err != nil {
			return err
		}
		out = *rec.Derived
		tx.onCommit(func() {
			s.mu.Lock()
			s.cache[key] = cachedProtocolV3{meta: meta, plainDigest: plainDigest, rec: cloneStoredProtocolV3(rec)}
			s.mu.Unlock()
		})
		return nil
	})
	return out, err
}

// View returns the derived index for protocolID after confirming durability.
func (s *ProtocolV3Store) View(protocolID string) (ProtocolV3DerivedIndex, error) {
	if s == nil || s.store == nil || !validAccordID(protocolID) {
		return ProtocolV3DerivedIndex{}, ErrNotFound
	}
	key := protocolV3StoreKey(protocolID)
	var out ProtocolV3DerivedIndex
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
		out.SuccessorDigests = slices.Clone(out.SuccessorDigests)
		return nil
	})
	return out, err
}

// ExportSignedBytes returns the exact persisted signed public JSON bytes intact
// without re-marshaling or re-signing them.
func (s *ProtocolV3Store) ExportSignedBytes(protocolID string) (rawSpec, rawTranscript, rawTerminal, rawSoD []byte, err error) {
	if s == nil || s.store == nil || !validAccordID(protocolID) {
		return nil, nil, nil, nil, ErrNotFound
	}
	key := protocolV3StoreKey(protocolID)
	err = s.store.withReadOnly(key, func(tx checkpointTx) error {
		rec, lerr := s.loadLocked(tx, key)
		if lerr != nil {
			return lerr
		}
		if serr := s.store.syncDir(); serr != nil {
			return fmt.Errorf("%w: %v", ErrCommitUncertain, serr)
		}
		rawSpec = slices.Clone(rec.RawSpecBytes)
		rawTranscript = slices.Clone(rec.RawTranscriptBytes)
		rawTerminal = slices.Clone(rec.RawTerminalBytes)
		rawSoD = slices.Clone(rec.RawSoDProofBytes)
		return nil
	})
	return rawSpec, rawTranscript, rawTerminal, rawSoD, err
}

// ExportBundle decodes the persisted signed public bytes and returns an
// offline-verifiable ProtocolV3EvidenceBundle for a finalized protocol.
func (s *ProtocolV3Store) ExportBundle(protocolID string) (ProtocolV3EvidenceBundle, error) {
	if s == nil || s.store == nil || !validAccordID(protocolID) {
		return ProtocolV3EvidenceBundle{}, ErrNotFound
	}
	key := protocolV3StoreKey(protocolID)
	var bundle ProtocolV3EvidenceBundle
	err := s.store.withReadOnly(key, func(tx checkpointTx) error {
		rec, err := s.loadLocked(tx, key)
		if err != nil {
			return err
		}
		if len(rec.RawTerminalBytes) == 0 || rec.Authority == nil {
			return ErrProtocolV3Evidence
		}
		spec, err := DecodeProtocolSpecV3Strict(rec.RawSpecBytes)
		if err != nil {
			return ErrCorruptStore
		}
		var exec ProtocolV3Transcript
		if len(rec.RawTranscriptBytes) > 0 {
			exec, err = DecodeProtocolV3TranscriptStrict(rec.RawTranscriptBytes)
			if err != nil {
				return ErrCorruptStore
			}
		} else {
			exec = ProtocolV3Transcript{ProtocolID: spec.ProtocolID}
		}
		term, err := DecodeTaskTerminalBindingV3Strict(rec.RawTerminalBytes)
		if err != nil {
			return ErrCorruptStore
		}
		var sod *CausalSoDProofBundle
		if len(rec.RawSoDProofBytes) > 0 {
			var decoded CausalSoDProofBundle
			if err := DecodeStrictJSON(rec.RawSoDProofBytes, MaxWireBundleBytes, &decoded); err != nil {
				return ErrCorruptStore
			}
			sod = &decoded
		}
		bundle = ProtocolV3EvidenceBundle{
			WireGeneration: WireGenerationV3,
			WireSchema:     WireSchemaV3,
			WireKind:       WireKindProtocolV3Bundle,
			Authority:      clonePublic(*rec.Authority),
			Spec:           spec,
			Transcript:     exec,
			Terminal:       term,
			SoDProof:       sod,
		}
		return nil
	})
	return bundle, err
}

// RebuildIndex discards the stored derived view for protocolID and rebuilds it
// deterministically from the intact persisted signed public bytes without
// re-signing anything.
func (s *ProtocolV3Store) RebuildIndex(protocolID string, sodCtx TrustedSoDContextV3) (ProtocolV3DerivedIndex, error) {
	if s == nil || s.store == nil || !validAccordID(protocolID) {
		return ProtocolV3DerivedIndex{}, ErrNotFound
	}
	key := protocolV3StoreKey(protocolID)
	var rebuilt ProtocolV3DerivedIndex
	err := s.store.withLocked(key, func(tx checkpointTx) error {
		rec, err := s.loadLocked(tx, key)
		if err != nil {
			return err
		}
		spec, err := DecodeProtocolSpecV3Strict(rec.RawSpecBytes)
		if err != nil {
			return ErrCorruptStore
		}
		specDigest, err := spec.Digest()
		if err != nil {
			return ErrCorruptStore
		}
		var sod *CausalSoDProofBundle
		if len(rec.RawSoDProofBytes) > 0 {
			var decoded CausalSoDProofBundle
			if err := DecodeStrictJSON(rec.RawSoDProofBytes, MaxWireBundleBytes, &decoded); err != nil {
				return ErrCorruptStore
			}
			sod = &decoded
		}
		if len(rec.RawTerminalBytes) > 0 {
			if rec.Authority == nil {
				return ErrCorruptStore
			}
			var exec ProtocolV3Transcript
			if len(rec.RawTranscriptBytes) > 0 {
				exec, err = DecodeProtocolV3TranscriptStrict(rec.RawTranscriptBytes)
				if err != nil {
					return ErrCorruptStore
				}
			} else {
				exec = ProtocolV3Transcript{ProtocolID: spec.ProtocolID}
			}
			term, err := DecodeTaskTerminalBindingV3Strict(rec.RawTerminalBytes)
			if err != nil {
				return ErrCorruptStore
			}
			fact, err := VerifyProtocolV3EvidenceBundle(ProtocolV3EvidenceBundle{
				WireGeneration: WireGenerationV3,
				WireSchema:     WireSchemaV3,
				WireKind:       WireKindProtocolV3Bundle,
				Authority:      *rec.Authority,
				Spec:           spec,
				Transcript:     exec,
				Terminal:       term,
				SoDProof:       sod,
			}, ProtocolV3EvidencePins{
				ExpectedProtocolID: spec.ProtocolID,
				ExpectedAuthority:  rec.Authority.ID(),
				SoDContext:         sodCtx,
			})
			if err != nil {
				return ErrCorruptStore
			}
			trDigest, _ := ComputeProtocolV3TranscriptDigest(spec, exec)
			rebuilt = ProtocolV3DerivedIndex{
				ProtocolID:        spec.ProtocolID,
				SpecDigest:        specDigest,
				TranscriptDigest:  trDigest,
				TerminalHead:      fact.ProtocolHead,
				Outcome:           fact.Outcome,
				ProtocolPhase:     fact.ProtocolPhase,
				AuthorityID:       fact.AuthorityID,
				StageCount:        len(spec.Stages),
				ExecutedStages:    len(exec.Stages),
				HasWitnessDissent: fact.HasWitnessDissent,
				SuccessorDigests:  slices.Clone(fact.SuccessorSpecs),
			}
		} else if len(rec.RawTranscriptBytes) > 0 {
			exec, err := DecodeProtocolV3TranscriptStrict(rec.RawTranscriptBytes)
			if err != nil {
				return ErrCorruptStore
			}
			derived, err := verifyAndDeriveTranscriptV3(spec, exec, sod, sodCtx.RequireCausalSoD, "", sodCtx)
			if err != nil {
				return ErrCorruptStore
			}
			rebuilt = ProtocolV3DerivedIndex{
				ProtocolID:        spec.ProtocolID,
				SpecDigest:        specDigest,
				TranscriptDigest:  derived.transcriptDigest,
				ProtocolPhase:     "active",
				StageCount:        len(spec.Stages),
				ExecutedStages:    len(exec.Stages),
				HasWitnessDissent: len(derived.dissentingWitnesses) > 0,
			}
		} else {
			rebuilt = ProtocolV3DerivedIndex{
				ProtocolID:    spec.ProtocolID,
				SpecDigest:    specDigest,
				ProtocolPhase: "open",
				StageCount:    len(spec.Stages),
			}
		}

		// Persist rebuilt index while leaving exact signed bytes untouched!
		rec.Derived = &rebuilt
		meta, plainDigest, _, err := s.store.writeWithMeta(tx, key, rec)
		if err != nil {
			return err
		}
		tx.onCommit(func() {
			s.mu.Lock()
			s.cache[key] = cachedProtocolV3{meta: meta, plainDigest: plainDigest, rec: cloneStoredProtocolV3(rec)}
			s.mu.Unlock()
		})
		return nil
	})
	return rebuilt, err
}

func (s *ProtocolV3Store) loadLocked(tx checkpointTx, key string) (storedProtocolV3Record, error) {
	plain, meta, err := s.store.readEncryptedWithMeta(tx, key)
	if err != nil {
		return storedProtocolV3Record{}, err
	}
	plainDigest := sha256.Sum256(plain)
	s.mu.Lock()
	if entry, hit := s.cache[key]; hit && entry.meta.same(meta) && entry.plainDigest == plainDigest {
		s.mu.Unlock()
		return cloneStoredProtocolV3(entry.rec), nil
	}
	s.mu.Unlock()

	var rec storedProtocolV3Record
	if err := json.Unmarshal(plain, &rec); err != nil {
		return storedProtocolV3Record{}, ErrCorruptStore
	}
	if rec.WireGeneration != WireGenerationV3 || rec.WireSchema != WireSchemaV3 || rec.StoreSchema != StoreSchemaV3 || len(rec.RawSpecBytes) == 0 {
		return storedProtocolV3Record{}, ErrStoreProfileMismatch
	}
	s.mu.Lock()
	s.cache[key] = cachedProtocolV3{meta: meta, plainDigest: plainDigest, rec: cloneStoredProtocolV3(rec)}
	s.mu.Unlock()
	return rec, nil
}

func cloneStoredProtocolV3(r storedProtocolV3Record) storedProtocolV3Record {
	out := r
	out.RawSpecBytes = slices.Clone(r.RawSpecBytes)
	out.RawTranscriptBytes = slices.Clone(r.RawTranscriptBytes)
	out.RawTerminalBytes = slices.Clone(r.RawTerminalBytes)
	out.RawSoDProofBytes = slices.Clone(r.RawSoDProofBytes)
	if r.Authority != nil {
		cp := clonePublic(*r.Authority)
		out.Authority = &cp
	}
	if r.Derived != nil {
		d := *r.Derived
		d.SuccessorDigests = slices.Clone(r.Derived.SuccessorDigests)
		out.Derived = &d
	}
	return out
}
