package adapter

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/nex"
)

// DefaultHistory is the retained-row bound per tenant. Admission fails when
// it is reached. Rows are not deleted to free a pending slot.
const DefaultHistory = 1024

type itemRecord struct {
	Version   int
	Item      OutboundItem
	Status    string
	Original  *AuthenticatedResponse
	Candidate *AuthenticatedResponse
	NextTry   time.Time
	Attempts  int
	// VerifiedSignature and Authority are written by RecordVerified.
	// Both empty means the row has local vault provenance only.
	VerifiedSignature []byte
	Authority         nex.Public
}

const (
	admissionGateFile = "admission.gate"
	admissionGateAAD  = vaultHeader + "/admission.gate/v1"
)

type admissionGateRecord struct {
	Version    int    `json:"version"`
	Stopped    bool   `json:"stopped"`
	Generation uint64 `json:"generation"`
}

// OutboxStats reports actual vault lock, box read/write, AEAD decrypt, and
// metadata-index hit/miss counts for an Outbox handle.
type OutboxStats struct {
	LockAcquisitions int64
	BoxReads         int64
	AuthDecryptOps   int64
	IndexHits        int64
	IndexMisses      int64
	BoxWrites        int64
}

type cachedBoxMeta struct {
	meta    boxFileMeta
	tenant  string
	status  string
	nextTry time.Time
}

type tenantOutboxCounts struct {
	pending int
	total   int
}

func sameBoxMeta(a, b boxFileMeta) bool {
	return a.valid && a == b
}

// Outbox retains exact signed commands until a verified result is recorded.
type Outbox struct {
	vault        *vault
	Quota        int
	HistoryLimit int
	now          func() time.Time
	// Serialize admission changes from the initial latch through the vault
	// write. An overlapping resume must not clear a stop still awaiting I/O.
	admissionMu sync.Mutex
	// mu guards the in-process stopped latch and clock callback; admission.gate
	// persists the admission gate across processes sharing or copying the vault.
	mu      sync.Mutex
	stopped bool
	// stopUnpersisted is set when StopAdmission latched in-process but could
	// not write the durable gate. While set, a durable gate reading
	// Stopped=false must not clear the in-process latch (fail closed).
	stopUnpersisted bool
	// index caches validated per-box metadata under o.vault.withLock, avoiding
	// O(N) full-vault AEAD decrypts and multi-megabyte JSON unmarshals on
	// Enqueue, Due, and Unresolved when .box files are unchanged on disk.
	index             map[string]cachedBoxMeta
	tenantCounts      map[string]tenantOutboxCounts
	totalBoxes        int
	countsInitialized bool
	lastEpoch         uint64
	lastLockState     lockState
	lastDirMeta       boxFileMeta

	lockAcquisitions atomic.Int64
	boxReads         atomic.Int64
	authDecryptOps   atomic.Int64
	indexHits        atomic.Int64
	indexMisses      atomic.Int64
	boxWrites        atomic.Int64
}

func OpenOutbox(dir string, key []byte) (*Outbox, error) {
	v, err := openVault(dir, key)
	if err != nil {
		return nil, err
	}
	return &Outbox{
		vault:        v,
		Quota:        DefaultQuota,
		now:          time.Now,
		index:        make(map[string]cachedBoxMeta),
		tenantCounts: make(map[string]tenantOutboxCounts),
	}, nil
}

// Stats returns a snapshot of actual lock, box I/O, AEAD decrypt, and metadata
// index counters for o.
func (o *Outbox) Stats() OutboxStats {
	if o == nil {
		return OutboxStats{}
	}
	return OutboxStats{
		LockAcquisitions: o.lockAcquisitions.Load(),
		BoxReads:         o.boxReads.Load(),
		AuthDecryptOps:   o.authDecryptOps.Load(),
		IndexHits:        o.indexHits.Load(),
		IndexMisses:      o.indexMisses.Load(),
		BoxWrites:        o.boxWrites.Load(),
	}
}

func (o *Outbox) withLock(fn func() error) error {
	return o.vault.withLock(func() error {
		o.lockAcquisitions.Add(1)
		return fn()
	})
}

func (o *Outbox) deleteIndexLocked(id string) {
	old, ok := o.index[id]
	if !ok {
		return
	}
	delete(o.index, id)
	o.totalBoxes--
	if c, has := o.tenantCounts[old.tenant]; has {
		c.total--
		if !terminalOutbox(old.status) {
			c.pending--
		}
		if c.total <= 0 {
			delete(o.tenantCounts, old.tenant)
		} else {
			o.tenantCounts[old.tenant] = c
		}
	}
}

func (o *Outbox) setIndexLocked(id string, meta boxFileMeta, rec itemRecord) {
	if o.index == nil {
		o.index = make(map[string]cachedBoxMeta)
	}
	if o.tenantCounts == nil {
		o.tenantCounts = make(map[string]tenantOutboxCounts)
	}
	if old, ok := o.index[id]; ok {
		if old.tenant == rec.Item.Tenant {
			oldTerm := terminalOutbox(old.status)
			newTerm := terminalOutbox(rec.Status)
			if oldTerm != newTerm {
				c := o.tenantCounts[old.tenant]
				if oldTerm {
					c.pending++
				} else {
					c.pending--
				}
				o.tenantCounts[old.tenant] = c
			}
			o.index[id] = cachedBoxMeta{
				meta:    meta,
				tenant:  rec.Item.Tenant,
				status:  rec.Status,
				nextTry: rec.NextTry,
			}
			return
		}
		o.deleteIndexLocked(id)
	}
	o.index[id] = cachedBoxMeta{
		meta:    meta,
		tenant:  rec.Item.Tenant,
		status:  rec.Status,
		nextTry: rec.NextTry,
	}
	o.totalBoxes++
	c := o.tenantCounts[rec.Item.Tenant]
	c.total++
	if !terminalOutbox(rec.Status) {
		c.pending++
	}
	o.tenantCounts[rec.Item.Tenant] = c
}

func (o *Outbox) pruneIndexLocked(ids []string) {
	if len(o.index) == 0 {
		return
	}
	matched := 0
	for _, id := range ids {
		if _, ok := o.index[id]; ok {
			matched++
		}
	}
	if matched == len(o.index) {
		return
	}
	live := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		live[id] = struct{}{}
	}
	for id := range o.index {
		if _, ok := live[id]; !ok {
			o.deleteIndexLocked(id)
		}
	}
}

func (o *Outbox) readBoxLocked(id string) (itemRecord, boxFileMeta, error) {
	var stored itemRecord
	meta, err := o.vault.readWithMeta(id, &stored)
	if errors.Is(err, ErrNotFound) {
		if _, had := o.index[id]; had {
			o.deleteIndexLocked(id)
			o.countsInitialized = false
		}
		return itemRecord{}, boxFileMeta{}, err
	}
	o.boxReads.Add(1)
	o.authDecryptOps.Add(1)
	if err != nil {
		o.deleteIndexLocked(id)
		o.countsInitialized = false
		return itemRecord{}, boxFileMeta{}, err
	}
	return stored, meta, nil
}

func (o *Outbox) writeBoxLocked(id string, rec itemRecord) error {
	// Capture pre-write coherence state BEFORE writing so calls that skip
	// ensureSyncedLocked (Reconcile, RecordVerified) never absorb foreign writes
	// from sibling in-process handles or sibling OS processes.
	wasSynced := o.countsInitialized
	var preEpoch uint64
	var preLock lockState
	var preDirMeta boxFileMeta
	if wasSynced {
		if o.vault.dirEpoch != nil {
			preEpoch = o.vault.dirEpoch.Load()
		}
		var err error
		preLock, err = o.vault.readLockStateLocked()
		if err != nil || !preLock.valid || preLock != o.lastLockState || preEpoch != o.lastEpoch {
			wasSynced = false
		} else {
			preDirMeta, err = o.vault.dirMeta()
			if err != nil || !sameBoxMeta(preDirMeta, o.lastDirMeta) {
				wasSynced = false
			}
		}
	}

	meta, err := o.vault.writeWithMeta(id, rec)
	if err != nil {
		o.deleteIndexLocked(id)
		o.countsInitialized = false
		return err
	}
	o.boxWrites.Add(1)
	o.setIndexLocked(id, meta, rec)

	if !wasSynced {
		o.countsInitialized = false
		return nil
	}
	var postEpoch uint64
	if o.vault.dirEpoch != nil {
		postEpoch = o.vault.dirEpoch.Load()
	}
	postLock, lockErr := o.vault.readLockStateLocked()
	if postEpoch != preEpoch+1 ||
		lockErr != nil || !postLock.valid ||
		postLock.nonce != preLock.nonce || postLock.gen != preLock.gen+1 {
		o.countsInitialized = false
		return nil
	}
	if dm, derr := o.vault.dirMeta(); derr == nil {
		o.lastEpoch = postEpoch
		o.lastLockState = postLock
		o.lastDirMeta = dm
	} else {
		o.countsInitialized = false
	}
	return nil
}

func (o *Outbox) metaForIDLocked(id string) (cachedBoxMeta, *itemRecord, error) {
	meta, err := o.vault.statMeta(id)
	if err != nil {
		o.deleteIndexLocked(id)
		return cachedBoxMeta{}, nil, err
	}
	if entry, ok := o.index[id]; ok && sameBoxMeta(entry.meta, meta) {
		o.indexHits.Add(1)
		return entry, nil, nil
	}
	o.indexMisses.Add(1)
	stored, readMeta, err := o.readBoxLocked(id)
	if err != nil {
		return cachedBoxMeta{}, nil, err
	}
	if err := validateStored(stored); err != nil {
		return cachedBoxMeta{}, nil, err
	}
	o.setIndexLocked(id, readMeta, stored)
	return o.index[id], &stored, nil
}

func (o *Outbox) ensureSyncedLocked() error {
	var curEpoch uint64
	if o.vault.dirEpoch != nil {
		curEpoch = o.vault.dirEpoch.Load()
	}
	curLock, lockErr := o.vault.readLockStateLocked()
	curDirMeta, err := o.vault.dirMeta()
	if err != nil {
		o.countsInitialized = false
		return err
	}
	if o.countsInitialized &&
		curEpoch == o.lastEpoch &&
		lockErr == nil && curLock.valid && curLock == o.lastLockState &&
		sameBoxMeta(curDirMeta, o.lastDirMeta) {
		return nil
	}
	o.countsInitialized = false
	scanLock, err := o.vault.ensureLockStateLocked()
	if err != nil {
		return err
	}
	if o.vault.dirEpoch != nil {
		curEpoch = o.vault.dirEpoch.Load()
	}
	curDirMeta, err = o.vault.dirMeta()
	if err != nil {
		return err
	}
	ids, err := o.vault.listIDs()
	if err != nil {
		return err
	}
	o.pruneIndexLocked(ids)
	for _, id := range ids {
		if _, _, err := o.metaForIDLocked(id); err != nil {
			return err
		}
	}
	var postEpoch uint64
	if o.vault.dirEpoch != nil {
		postEpoch = o.vault.dirEpoch.Load()
	}
	postLock, postLockErr := o.vault.readLockStateLocked()
	postDirMeta, postDirErr := o.vault.dirMeta()
	if postEpoch == curEpoch &&
		postLockErr == nil && postLock.valid && postLock == scanLock &&
		postDirErr == nil && sameBoxMeta(postDirMeta, curDirMeta) {
		o.lastEpoch = curEpoch
		o.lastLockState = scanLock
		o.lastDirMeta = curDirMeta
		o.countsInitialized = true
	}
	return nil
}

func (o *Outbox) SetNow(now func() time.Time) {
	if now == nil {
		return
	}
	o.mu.Lock()
	o.now = now
	o.mu.Unlock()
}

func (o *Outbox) clock() time.Time {
	o.mu.Lock()
	fn := o.now
	o.mu.Unlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

func (o *Outbox) setStopped(stopped bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopped = stopped
}

// syncStoppedFromGate adopts the durable gate's Stopped value, except that a
// stop which failed to persist stays latched until a durable write succeeds.
func (o *Outbox) syncStoppedFromGate(stopped bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stopUnpersisted && !stopped {
		o.stopped = true
		return
	}
	o.stopped = stopped
}

// setStoppedDurable records a stop/resume that was written to the durable gate.
func (o *Outbox) setStoppedDurable(stopped bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stopped = stopped
	o.stopUnpersisted = false
}

// StopAdmission stops new Enqueue calls. The in-process latch is always set,
// even when the durable gate cannot be read or written; in that case the error
// is returned and the latch stays closed until a later successful
// StopAdmission, SealAdmission or ResumeAdmission persists the gate.
func (o *Outbox) StopAdmission() error {
	if o == nil {
		return ErrItem
	}
	if o.vault == nil {
		o.setStopped(true)
		return nil
	}
	o.admissionMu.Lock()
	defer o.admissionMu.Unlock()
	o.mu.Lock()
	o.stopped = true
	o.stopUnpersisted = true
	o.mu.Unlock()
	return o.withLock(func() error {
		gate, _, err := o.readAdmissionGateLocked()
		if err != nil {
			return err
		}
		gate.Stopped = true
		if err := o.writeAdmissionGateLocked(gate); err != nil {
			return err
		}
		o.setStoppedDurable(true)
		return nil
	})
}

// SealAdmission durably stops new Enqueue calls at the given fence generation.
// Any process opening or copying this vault observes ErrAdmissionStopped on
// Enqueue until ResumeAdmission succeeds at or above generation.
func (o *Outbox) SealAdmission(generation uint64) error {
	if o == nil || o.vault == nil {
		return ErrItem
	}
	o.admissionMu.Lock()
	defer o.admissionMu.Unlock()
	return o.withLock(func() error {
		gate, exists, err := o.readAdmissionGateLocked()
		if err != nil {
			return err
		}
		if generation < gate.Generation {
			if exists {
				o.syncStoppedFromGate(gate.Stopped)
			}
			return ErrActivation
		}
		gate.Stopped = true
		gate.Generation = generation
		if err := o.writeAdmissionGateLocked(gate); err != nil {
			return err
		}
		o.setStoppedDurable(true)
		return nil
	})
}

// ResumeAdmission reopens admission at generation, refusing any generation
// older than the durable gate generation.
func (o *Outbox) ResumeAdmission(generation uint64) error {
	if o == nil || o.vault == nil {
		return ErrItem
	}
	o.admissionMu.Lock()
	defer o.admissionMu.Unlock()
	return o.withLock(func() error {
		gate, exists, err := o.readAdmissionGateLocked()
		if err != nil {
			return err
		}
		if generation < gate.Generation {
			if exists {
				o.syncStoppedFromGate(gate.Stopped)
			}
			return ErrActivation
		}
		gate.Stopped = false
		gate.Generation = generation
		if err := o.writeAdmissionGateLocked(gate); err != nil {
			return err
		}
		o.setStoppedDurable(false)
		return nil
	})
}

// AdmissionSealed reports whether admission is stopped and the persisted gate
// generation recorded in admission.gate.
func (o *Outbox) AdmissionSealed() (bool, uint64, error) {
	if o == nil || o.vault == nil {
		return true, 0, ErrItem
	}
	var (
		sealed bool
		gen    uint64
	)
	err := o.withLock(func() error {
		gate, exists, err := o.readAdmissionGateLocked()
		if err != nil {
			return err
		}
		if exists {
			o.syncStoppedFromGate(gate.Stopped)
		}
		sealed = o.admissionStopped()
		gen = gate.Generation
		return nil
	})
	if err != nil {
		return false, 0, err
	}
	return sealed, gen, nil
}

func (o *Outbox) readAdmissionGateLocked() (admissionGateRecord, bool, error) {
	var gate admissionGateRecord
	err := o.vault.readNamed(admissionGateFile, admissionGateAAD, &gate)
	if errors.Is(err, ErrNotFound) {
		return admissionGateRecord{Version: Version}, false, nil
	}
	if err != nil {
		return admissionGateRecord{}, false, err
	}
	if gate.Version != Version {
		return admissionGateRecord{}, false, ErrVersion
	}
	return gate, true, nil
}

func (o *Outbox) writeAdmissionGateLocked(gate admissionGateRecord) error {
	wasSynced := o.countsInitialized
	var preEpoch uint64
	var preLock lockState
	var preDirMeta boxFileMeta
	if wasSynced {
		if o.vault.dirEpoch != nil {
			preEpoch = o.vault.dirEpoch.Load()
		}
		var err error
		preLock, err = o.vault.readLockStateLocked()
		if err != nil || !preLock.valid || preLock != o.lastLockState || preEpoch != o.lastEpoch {
			wasSynced = false
		} else {
			preDirMeta, err = o.vault.dirMeta()
			if err != nil || !sameBoxMeta(preDirMeta, o.lastDirMeta) {
				wasSynced = false
			}
		}
	}

	gate.Version = Version
	if err := o.vault.writeNamed(admissionGateFile, admissionGateAAD, gate); err != nil {
		o.countsInitialized = false
		return err
	}
	if !wasSynced {
		o.countsInitialized = false
		return nil
	}
	var postEpoch uint64
	if o.vault.dirEpoch != nil {
		postEpoch = o.vault.dirEpoch.Load()
	}
	postLock, lockErr := o.vault.readLockStateLocked()
	if postEpoch != preEpoch || lockErr != nil || !postLock.valid || postLock != preLock {
		o.countsInitialized = false
		return nil
	}
	if dm, derr := o.vault.dirMeta(); derr == nil {
		o.lastDirMeta = dm
	} else {
		o.countsInitialized = false
	}
	return nil
}

func (o *Outbox) admissionStopped() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.stopped
}

func (o *Outbox) Enqueue(item OutboundItem) error {
	if o == nil || o.vault == nil {
		return ErrItem
	}
	if err := validateItem(item); err != nil {
		return err
	}
	item.Retry = item.Retry.normalized()
	id := recordID(item.Tenant, item.OperationID)
	return o.withLock(func() error {
		gate, exists, err := o.readAdmissionGateLocked()
		if err != nil {
			return err
		}
		if exists {
			o.syncStoppedFromGate(gate.Stopped)
		}
		if o.admissionStopped() {
			return ErrAdmissionStopped
		}
		if err := o.ensureSyncedLocked(); err != nil {
			return err
		}
		if _, existsInIndex := o.index[id]; existsInIndex {
			existing, existingMeta, err := o.readBoxLocked(id)
			if err == nil {
				if err := validateStored(existing); err != nil {
					return err
				}
				o.setIndexLocked(id, existingMeta, existing)
				if existing.Item.Tenant != item.Tenant {
					return ErrTenant
				}
				if !bytes.Equal(existing.Item.SignedObject, item.SignedObject) ||
					existing.Item.AgreementID != item.AgreementID ||
					existing.Item.Destination != item.Destination ||
					existing.Item.Kind != item.Kind {
					return ErrConflict
				}
				return nil
			}
			if err != ErrNotFound {
				return err
			}
		}
		if !o.countsInitialized {
			if err := o.ensureSyncedLocked(); err != nil {
				return err
			}
		}
		if err = o.checkBoundsLocked(item.Tenant); err != nil {
			return err
		}
		return o.writeBoxLocked(id, itemRecord{Version: Version, Item: item, Status: StatusPending})
	})
}

func (o *Outbox) Get(tenant, operationID string) (RecordedItem, error) {
	var rec RecordedItem
	if err := validateID(tenant); err != nil {
		return rec, err
	}
	if err := validateID(operationID); err != nil {
		return rec, err
	}
	err := o.withLock(func() error {
		id := recordID(tenant, operationID)
		stored, info, err := o.readBoxLocked(id)
		if err != nil {
			return err
		}
		if err := validateStored(stored); err != nil {
			return err
		}
		o.setIndexLocked(id, info, stored)
		if stored.Item.Tenant != tenant {
			return ErrTenant
		}
		rec = recorded(stored)
		return nil
	})
	return rec, err
}

func (o *Outbox) Due(tenant string) ([]RecordedItem, error) {
	if err := validateID(tenant); err != nil {
		return nil, err
	}
	now := o.clock()
	var out []RecordedItem
	err := o.withLock(func() error {
		o.countsInitialized = false
		scanLock, scanLockErr := o.vault.ensureLockStateLocked()
		var scanEpoch uint64
		if o.vault.dirEpoch != nil {
			scanEpoch = o.vault.dirEpoch.Load()
		}
		scanDirMeta, scanDirErr := o.vault.dirMeta()

		ids, err := o.vault.listIDs()
		if err != nil {
			return err
		}
		o.pruneIndexLocked(ids)
		for _, id := range ids {
			meta, loaded, err := o.metaForIDLocked(id)
			if err != nil {
				return err
			}
			if meta.tenant != tenant || terminalOutbox(meta.status) {
				continue
			}
			if !meta.nextTry.IsZero() && now.Before(meta.nextTry) {
				continue
			}
			var stored itemRecord
			if loaded != nil {
				stored = *loaded
			} else {
				var readMeta boxFileMeta
				stored, readMeta, err = o.readBoxLocked(id)
				if err != nil {
					return err
				}
				if err = validateStored(stored); err != nil {
					return err
				}
				o.setIndexLocked(id, readMeta, stored)
				if stored.Item.Tenant != tenant || terminalOutbox(stored.Status) {
					continue
				}
				if !stored.NextTry.IsZero() && now.Before(stored.NextTry) {
					continue
				}
			}
			out = append(out, recorded(stored))
		}
		var postEpoch uint64
		if o.vault.dirEpoch != nil {
			postEpoch = o.vault.dirEpoch.Load()
		}
		postLock, postLockErr := o.vault.readLockStateLocked()
		postDirMeta, postDirErr := o.vault.dirMeta()
		if scanLockErr == nil && scanLock.valid &&
			postEpoch == scanEpoch &&
			postLockErr == nil && postLock.valid && postLock == scanLock &&
			scanDirErr == nil && postDirErr == nil && sameBoxMeta(postDirMeta, scanDirMeta) {
			o.lastEpoch = scanEpoch
			o.lastLockState = scanLock
			o.lastDirMeta = scanDirMeta
			o.countsInitialized = true
		}
		return nil
	})
	return out, err
}

func (o *Outbox) Unresolved(tenant string) ([]RecordedItem, error) {
	if err := validateID(tenant); err != nil {
		return nil, err
	}
	var out []RecordedItem
	err := o.withLock(func() error {
		o.countsInitialized = false
		scanLock, scanLockErr := o.vault.ensureLockStateLocked()
		var scanEpoch uint64
		if o.vault.dirEpoch != nil {
			scanEpoch = o.vault.dirEpoch.Load()
		}
		scanDirMeta, scanDirErr := o.vault.dirMeta()

		ids, err := o.vault.listIDs()
		if err != nil {
			return err
		}
		o.pruneIndexLocked(ids)
		for _, id := range ids {
			meta, loaded, err := o.metaForIDLocked(id)
			if err != nil {
				return err
			}
			if meta.tenant != tenant || meta.status == StatusResolved {
				continue
			}
			var stored itemRecord
			if loaded != nil {
				stored = *loaded
			} else {
				var readMeta boxFileMeta
				stored, readMeta, err = o.readBoxLocked(id)
				if err != nil {
					return err
				}
				if err = validateStored(stored); err != nil {
					return err
				}
				o.setIndexLocked(id, readMeta, stored)
				if stored.Item.Tenant != tenant || stored.Status == StatusResolved {
					continue
				}
			}
			out = append(out, recorded(stored))
		}
		var postEpoch uint64
		if o.vault.dirEpoch != nil {
			postEpoch = o.vault.dirEpoch.Load()
		}
		postLock, postLockErr := o.vault.readLockStateLocked()
		postDirMeta, postDirErr := o.vault.dirMeta()
		if scanLockErr == nil && scanLock.valid &&
			postEpoch == scanEpoch &&
			postLockErr == nil && postLock.valid && postLock == scanLock &&
			scanDirErr == nil && postDirErr == nil && sameBoxMeta(postDirMeta, scanDirMeta) {
			o.lastEpoch = scanEpoch
			o.lastLockState = scanLock
			o.lastDirMeta = scanDirMeta
			o.countsInitialized = true
		}
		return nil
	})
	return out, err
}

// ReconcileDue resubmits only when backoff has elapsed. Explicit Reconcile
// still retries immediately so an operator can force reconciliation.
func (o *Outbox) ReconcileDue(tenant, operationID string, auth Authority) (AuthenticatedResponse, error) {
	return o.reconcile(tenant, operationID, auth, true)
}

// Reconcile resubmits the identical signed bytes. It never calls Prepare.
func (o *Outbox) Reconcile(tenant, operationID string, auth Authority) (AuthenticatedResponse, error) {
	return o.reconcile(tenant, operationID, auth, false)
}

func (o *Outbox) reconcile(tenant, operationID string, auth Authority, enforceDue bool) (AuthenticatedResponse, error) {
	var resp AuthenticatedResponse
	if o == nil || o.vault == nil || auth == nil {
		return resp, ErrItem
	}
	if err := validateID(tenant); err != nil {
		return resp, err
	}
	if err := validateID(operationID); err != nil {
		return resp, err
	}
	err := o.withLock(func() error {
		id := recordID(tenant, operationID)
		stored, info, err := o.readBoxLocked(id)
		if err != nil {
			return err
		}
		if err := validateStored(stored); err != nil {
			return err
		}
		o.setIndexLocked(id, info, stored)
		if stored.Item.Tenant != tenant {
			return ErrTenant
		}
		pre, fErr := adaptercore.TryOutboxReconcilePrecheck(stored.Status, stored.Original != nil, enforceDue, !stored.NextTry.IsZero() && o.clock().Before(stored.NextTry))
		if fErr != nil {
			return ErrCorrupt
		}
		switch pre {
		case "return_original":
			resp = *stored.Original
			return nil
		case "ErrConflict":
			return ErrConflict
		case "ErrDefinitive":
			if stored.Original != nil {
				resp = *stored.Original
			}
			return ErrDefinitive
		case "ErrNotDue":
			return ErrNotDue
		}
		got, err := auth.Apply(stored.Item)
		stored.Attempts++
		stored.NextTry = o.clock().Add(backoff(stored.Item.Retry, stored.Attempts))
		rk, _ := boundUTF8(string(got.Kind), 32)
		isConflict := err == ErrConflict || errors.Is(err, nex.ErrOperationConflict)
		dec, fErr := adaptercore.TryOutboxReconcileOutcome(err != nil, isConflict, rk, got.Definitive, err == nil && validCandidate(stored.Item, got))
		if fErr != nil {
			return ErrCorrupt
		}
		stored.Status = dec.NextStatus
		if dec.ClearCandidate {
			stored.Candidate = nil
		}
		if dec.SetCandidate {
			cp := got
			stored.Candidate = &cp
		}
		if dec.SetOriginal {
			cp := got
			stored.Original = &cp
		}
		if dec.ClearNextTry {
			stored.NextTry = time.Time{}
		}
		if writeErr := o.writeBoxLocked(id, stored); writeErr != nil {
			return writeErr
		}
		resp = got
		if dec.ErrCode == "apply_err" {
			return err
		}
		if dec.ErrCode != "" {
			return mapAdapterErr(dec.ErrCode, ErrResponse)
		}
		return nil
	})
	return resp, err
}

// RecordVerified persists a verified result before marking the item resolved.
func (o *Outbox) RecordVerified(tenant, operationID string, resp AuthenticatedResponse, authority nex.Public, signature []byte) error {
	if err := validateID(tenant); err != nil {
		return err
	}
	if err := validateID(operationID); err != nil {
		return err
	}
	return o.withLock(func() error {
		id := recordID(tenant, operationID)
		stored, info, err := o.readBoxLocked(id)
		if err != nil {
			return err
		}
		if err := validateStored(stored); err != nil {
			return err
		}
		o.setIndexLocked(id, info, stored)
		if stored.Item.Tenant != tenant || resp.Tenant != tenant {
			return ErrTenant
		}
		if resp.AgreementID != stored.Item.AgreementID || resp.RequestID != stored.Item.OperationID {
			return ErrForeign
		}
		if resp.CommandHash != CommandHash(stored.Item.SignedObject) {
			return ErrForeign
		}
		if resp.Error != "" || resp.Version != Version || resp.Kind != ResultAgreement {
			return ErrResponse
		}
		if !responseMatchesKind(stored.Item.Kind, resp) {
			return ErrResponse
		}
		if err := VerifyResponse(authority, resp, signature); err != nil {
			return ErrResponse
		}
		candMatch := stored.Candidate != nil && sameTerminal(*stored.Candidate, resp)
		origMatch := stored.Original != nil && sameTerminal(*stored.Original, resp)
		ver, fErr := adaptercore.TryOutboxRecordVerifiedCheck(stored.Status, stored.Candidate != nil, candMatch, stored.Original != nil, origMatch)
		if fErr != nil || ver == "ErrConflict" {
			return ErrConflict
		}
		if ver == "idempotent_ok" {
			return nil
		}
		copy := resp
		stored.Original = &copy
		stored.Candidate = nil
		stored.Status = StatusResolved
		stored.NextTry = time.Time{}
		stored.VerifiedSignature = append([]byte(nil), signature...)
		stored.Authority = authority
		return o.writeBoxLocked(id, stored)
	})
}

func (o *Outbox) enforceBounds(tenant string) error {
	if err := o.ensureSyncedLocked(); err != nil {
		return err
	}
	return o.checkBoundsLocked(tenant)
}

func (o *Outbox) checkBoundsLocked(tenant string) error {
	counts := o.tenantCounts[tenant]
	res, err := adaptercore.TryOutboxCheckBounds(int64(o.Quota), int64(o.HistoryLimit), int64(counts.pending), int64(counts.total))
	if err != nil || !res.Ok {
		return ErrQuota
	}
	return nil
}

func validKind(kind Kind) bool {
	return kind == KindAgreement || kind == KindProtocol || kind == KindAccord
}

const (
	maxDefaultSignedObjectBytes      = 64 << 10
	maxProtocolSpecSignedObjectBytes = nex.MaxWireSpecBytes + (64 << 10)
	maxProtocolSignedObjectBytes     = nex.MaxWireBundleBytes + (64 << 10)
	maxAccordPublicSignedObjectBytes = nex.MaxWireAttestBytes + (64 << 10)
	maxAccordSealedSignedObjectBytes = nex.MaxWireBundleBytes + (64 << 10)
)

func maxSignedObjectBytes(kind Kind) int {
	k, ok := boundUTF8(string(kind), 32)
	if !ok {
		return maxDefaultSignedObjectBytes
	}
	n, err := adaptercore.TryOutboxMaxSignedBytes(k, "", "", false, nex.MaxWireSpecBytes, nex.MaxWireBundleBytes, nex.MaxWireAttestBytes)
	if err != nil {
		return maxDefaultSignedObjectBytes
	}
	return int(n)
}

func maxProtocolActionSignedObjectBytes(cmd *ProtocolCommandV3) int {
	act := "create"
	if cmd != nil {
		if a, ok := boundUTF8(string(cmd.Action), 32); ok {
			act = a
		}
	}
	n, err := adaptercore.TryOutboxMaxSignedBytes(string(KindProtocol), act, "", false, nex.MaxWireSpecBytes, nex.MaxWireBundleBytes, nex.MaxWireAttestBytes)
	if err != nil {
		return maxProtocolSpecSignedObjectBytes
	}
	return int(n)
}

func maxAccordActionSignedObjectBytes(cmd *AccordCommandV3) int {
	wk := "unknown"
	hasAttests := false
	if cmd != nil {
		if w, ok := boundUTF8(string(cmd.Bundle.WireKind), 64); ok && w != "" {
			wk = w
		}
		hasAttests = cmd.Bundle.Public != nil && len(cmd.Bundle.Public.Attests) > 0
	}
	n, err := adaptercore.TryOutboxMaxSignedBytes(string(KindAccord), "", wk, hasAttests, nex.MaxWireSpecBytes, nex.MaxWireBundleBytes, nex.MaxWireAttestBytes)
	if err != nil {
		return maxAccordPublicSignedObjectBytes
	}
	return int(n)
}

func validateItem(item OutboundItem) error {
	if item.Version != Version || !validKind(item.Kind) {
		return ErrItem
	}
	if err := validateID(item.Tenant); err != nil {
		return err
	}
	if err := validateID(item.AgreementID); err != nil {
		return err
	}
	if err := validateID(item.OperationID); err != nil {
		return err
	}
	if err := validateID(item.Destination); err != nil {
		return err
	}
	if len(item.SignedObject) == 0 || len(item.SignedObject) > maxSignedObjectBytes(item.Kind) {
		return ErrItem
	}
	payload, err := DecodePayload(item.SignedObject)
	if err != nil {
		return err
	}
	if payload.Kind != item.Kind {
		return ErrItem
	}
	switch item.Kind {
	case KindAgreement:
		if payload.Operation == nil || payload.Operation.ID != item.OperationID || payload.Operation.Command.Terms != item.AgreementID {
			return ErrItem
		}
	case KindProtocol:
		if payload.Protocol == nil || payload.Protocol.RequestID != item.OperationID || payload.Protocol.ProtocolID != item.AgreementID {
			return ErrItem
		}
		if len(item.SignedObject) > maxProtocolActionSignedObjectBytes(payload.Protocol) {
			return ErrItem
		}
	case KindAccord:
		if payload.Accord == nil || payload.Accord.RequestID != item.OperationID || payload.Accord.AccordID != item.AgreementID {
			return ErrItem
		}
		if len(item.SignedObject) > maxAccordActionSignedObjectBytes(payload.Accord) {
			return ErrItem
		}
	default:
		return ErrItem
	}
	return nil
}

func validCandidate(item OutboundItem, resp AuthenticatedResponse) bool {
	if resp.Version != Version || resp.Kind != ResultAgreement || resp.Error != "" {
		return false
	}
	if resp.Tenant != item.Tenant || resp.AgreementID != item.AgreementID || resp.RequestID != item.OperationID {
		return false
	}
	if resp.CommandHash != CommandHash(item.SignedObject) {
		return false
	}
	return responseMatchesKind(item.Kind, resp)
}

func terminalOutbox(status string) bool {
	s, ok := boundUTF8(status, 32)
	if !ok {
		return false
	}
	b, err := adaptercore.TryOutboxIsTerminal(s)
	return err == nil && b
}

func validateStored(stored itemRecord) error {
	if stored.Version != Version {
		return ErrVersion
	}
	if err := validateItem(stored.Item); err != nil {
		return err
	}
	st, ok := boundUTF8(stored.Status, 32)
	if !ok {
		return ErrCorrupt
	}
	hasSig := len(stored.VerifiedSignature) > 0
	hasAuth := len(stored.Authority.Signing) > 0
	sigOK := false
	if stored.Status == StatusResolved && stored.Original != nil && hasSig && hasAuth {
		sigOK = VerifyResponse(stored.Authority, *stored.Original, stored.VerifiedSignature) == nil
	}
	candValid := stored.Candidate != nil && validCandidate(stored.Item, *stored.Candidate)
	res, err := adaptercore.TryOutboxValidateStoredStatus(
		int64(stored.Version), st, stored.Original != nil, stored.Original != nil && stored.Original.Error != "",
		hasSig, hasAuth, sigOK, stored.Candidate != nil, candValid,
	)
	if err != nil {
		return ErrCorrupt
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrCorrupt)
	}
	return nil
}

func responseMatchesKind(kind Kind, resp AuthenticatedResponse) bool {
	k, ok := boundUTF8(string(kind), 32)
	if !ok {
		return false
	}
	res, err := adaptercore.TryOutboxResponseMatchesKind(
		k, resp.Result != nil, resp.Result != nil && resp.Result.Head != "",
		resp.Result != nil && resp.Result.Head == resp.ReceiptHead, resp.ReceiptHead != "",
	)
	return err == nil && res
}

func sameTerminal(a, b AuthenticatedResponse) bool {
	if a.Version != b.Version || a.Tenant != b.Tenant || a.AgreementID != b.AgreementID ||
		a.RequestID != b.RequestID || a.CommandHash != b.CommandHash || a.Kind != b.Kind ||
		a.ReceiptHead != b.ReceiptHead || a.Phase != b.Phase || a.WorkOutcome != b.WorkOutcome ||
		a.Error != b.Error || a.Definitive != b.Definitive || (a.Result == nil) != (b.Result == nil) {
		return false
	}
	return a.Result == nil || *a.Result == *b.Result
}

func recorded(s itemRecord) RecordedItem {
	return RecordedItem{Item: s.Item, Status: s.Status, Original: s.Original, NextTry: s.NextTry, Attempts: s.Attempts}
}

func statusFor(got AuthenticatedResponse, err error) string {
	rk, _ := boundUTF8(string(got.Kind), 32)
	isConflict := err == ErrConflict || errors.Is(err, nex.ErrOperationConflict)
	st, fErr := adaptercore.TryOutboxStatusFor(rk, got.Definitive, isConflict)
	if fErr != nil {
		return StatusUnknown
	}
	return st
}

func backoff(p RetryPolicy, attempts int) time.Duration {
	res, err := adaptercore.TryRetryNormalizeAndBackoffNs(int64(p.InitialBackoff), int64(p.MaxBackoff), int64(attempts))
	if err != nil {
		return 2 * time.Second
	}
	return time.Duration(res.F2)
}
