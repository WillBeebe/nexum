package adapter

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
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

func (m boxFileMeta) toF5() adapterw5.BoxMeta {
	return adapterw5.BoxMeta{
		Valid: m.valid, Dev: m.dev, Ino: m.ino,
		ModSec: m.modSec, ModNsec: m.modNsec, Size: m.size,
	}
}

func sameBoxMeta(a, b boxFileMeta) bool {
	ok, err := adapterw5.TryOutboxSameBoxMeta(a.toF5(), b.toF5())
	return err == nil && ok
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
		res, err := adapterw5.TryOutboxIndexDeleteDelta(int64(c.pending), int64(c.total), boundOrSentinel(old.status, 32, ""))
		if err != nil {
			o.countsInitialized = false
			return
		}
		if res.F2 {
			delete(o.tenantCounts, old.tenant)
		} else {
			o.tenantCounts[old.tenant] = tenantOutboxCounts{pending: int(res.F0), total: int(res.F1)}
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
	old, hadOld := o.index[id]
	plan, err := adapterw5.TryOutboxIndexSetPlan(
		hadOld, hadOld && old.tenant == rec.Item.Tenant,
		boundOrSentinel(old.status, 32, ""), boundOrSentinel(rec.Status, 32, ""),
	)
	if err != nil {
		o.countsInitialized = false
		return
	}
	if plan.DeleteOldFirst {
		o.deleteIndexLocked(id)
	}
	o.index[id] = cachedBoxMeta{
		meta:    meta,
		tenant:  rec.Item.Tenant,
		status:  rec.Status,
		nextTry: rec.NextTry,
	}
	if !plan.UpdateExistingSameTenant {
		o.totalBoxes += int(plan.TotalDelta)
	}
	c := o.tenantCounts[rec.Item.Tenant]
	c.total += int(plan.TotalDelta)
	c.pending += int(plan.PendingDelta)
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

func (o *Outbox) coherenceSnapLocked() adapterw5.CoherenceSnap {
	return adapterw5.CoherenceSnap{
		CountsInitialized: o.countsInitialized,
		LastEpoch:         o.lastEpoch,
		LastLockValid:     o.lastLockState.valid,
		LastLockNonce:     o.lastLockState.nonce,
		LastLockGen:       o.lastLockState.gen,
		LastDirMeta:       o.lastDirMeta.toF5(),
	}
}

func (o *Outbox) capturePreWriteLocked() (bool, uint64, lockState) {
	if !o.countsInitialized {
		return false, 0, lockState{}
	}
	var preEpoch uint64
	if o.vault.dirEpoch != nil {
		preEpoch = o.vault.dirEpoch.Load()
	}
	preLock, lockErr := o.vault.readLockStateLocked()
	preDirMeta, dirErr := o.vault.dirMeta()
	if lockErr != nil || dirErr != nil {
		return false, 0, lockState{}
	}
	hit, fErr := adapterw5.TryOutboxCoherenceHit(
		o.coherenceSnapLocked(), preEpoch, preLock.valid, preLock.nonce, preLock.gen, preDirMeta.toF5(),
	)
	if fErr != nil || !hit {
		return false, 0, lockState{}
	}
	return true, preEpoch, preLock
}

func (o *Outbox) writeBoxLocked(id string, rec itemRecord) error {
	// Capture pre-write coherence state BEFORE writing so calls that skip
	// ensureSyncedLocked (Reconcile, RecordVerified) never absorb foreign writes
	// from sibling in-process handles or sibling OS processes.
	wasSynced, preEpoch, preLock := o.capturePreWriteLocked()

	meta, err := o.vault.writeWithMeta(id, rec)
	if err != nil {
		o.deleteIndexLocked(id)
		o.countsInitialized = false
		return err
	}
	o.boxWrites.Add(1)
	o.setIndexLocked(id, meta, rec)

	var postEpoch uint64
	if o.vault.dirEpoch != nil {
		postEpoch = o.vault.dirEpoch.Load()
	}
	postLock, lockErr := o.vault.readLockStateLocked()
	dm, derr := o.vault.dirMeta()
	keep, fErr := adapterw5.TryOutboxCoherenceAfterBoxWrite(
		wasSynced, preEpoch, postEpoch, preLock.valid, preLock.nonce, preLock.gen,
		lockErr == nil && postLock.valid, postLock.nonce, postLock.gen, derr == nil,
	)
	if fErr != nil || !keep {
		o.countsInitialized = false
		return nil
	}
	o.lastEpoch = postEpoch
	o.lastLockState = postLock
	o.lastDirMeta = dm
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
	hit, fErr := adapterw5.TryOutboxCoherenceHit(
		o.coherenceSnapLocked(), curEpoch, lockErr == nil && curLock.valid, curLock.nonce, curLock.gen, curDirMeta.toF5(),
	)
	if fErr == nil && hit {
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
	okSync, fErr := adapterw5.TryOutboxCoherenceAfterScan(
		scanLock.valid, scanLock.nonce, scanLock.gen, curEpoch, postEpoch,
		postLockErr == nil && postLock.valid, postLock.nonce, postLock.gen,
		curDirMeta.toF5(), postDirMeta.toF5(),
	)
	if fErr == nil && postDirErr == nil && okSync {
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
	if next, err := adapterw5.TryOutboxSyncStoppedFromGate(o.stopped, o.stopUnpersisted, stopped); err == nil {
		o.stopped = next.F0
		o.stopUnpersisted = next.F1
	} else {
		o.stopped = true
	}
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

func (o *Outbox) setAdmissionGate(isSeal bool, generation uint64) error {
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
		o.mu.Lock()
		curStopped, curUnpersisted := o.stopped, o.stopUnpersisted
		o.mu.Unlock()
		step, fErr := adapterw5.TryOutboxAdmissionSealOrResume(
			isSeal, curStopped, curUnpersisted, gate.Stopped, gate.Generation, exists, generation,
		)
		if fErr != nil {
			return ErrActivation
		}
		if !step.Ok {
			o.mu.Lock()
			o.stopped = step.NextInprocStopped
			o.stopUnpersisted = step.NextUnpersisted
			o.mu.Unlock()
			return mapAdapterErr(step.ErrCode, ErrActivation)
		}
		gate.Stopped = step.NextGateStopped
		gate.Generation = step.NextGateGen
		if err := o.writeAdmissionGateLocked(gate); err != nil {
			return err
		}
		o.setStoppedDurable(step.NextInprocStopped)
		return nil
	})
}

// SealAdmission durably stops new Enqueue calls at the given fence generation.
// Any process opening or copying this vault observes ErrAdmissionStopped on
// Enqueue until ResumeAdmission succeeds at or above generation.
func (o *Outbox) SealAdmission(generation uint64) error {
	return o.setAdmissionGate(true, generation)
}

// ResumeAdmission reopens admission at generation, refusing any generation
// older than the durable gate generation.
func (o *Outbox) ResumeAdmission(generation uint64) error {
	return o.setAdmissionGate(false, generation)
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
	if err != nil && !errors.Is(err, ErrNotFound) {
		return admissionGateRecord{}, false, err
	}
	gRes, fErr := adapterw5.TryOutboxValidateAdmissionGate(errors.Is(err, ErrNotFound), int64(gate.Version))
	exists, err := unwrapW5(gRes, fErr, ErrVersion)
	if err != nil {
		return admissionGateRecord{}, false, err
	}
	if !exists {
		return admissionGateRecord{Version: Version}, false, nil
	}
	return gate, true, nil
}

func (o *Outbox) writeAdmissionGateLocked(gate admissionGateRecord) error {
	wasSynced, preEpoch, preLock := o.capturePreWriteLocked()

	gate.Version = Version
	if err := o.vault.writeNamed(admissionGateFile, admissionGateAAD, gate); err != nil {
		o.countsInitialized = false
		return err
	}
	var postEpoch uint64
	if o.vault.dirEpoch != nil {
		postEpoch = o.vault.dirEpoch.Load()
	}
	postLock, lockErr := o.vault.readLockStateLocked()
	dm, derr := o.vault.dirMeta()
	keep, fErr := adapterw5.TryOutboxCoherenceAfterGateWrite(
		wasSynced, preEpoch, postEpoch, preLock.valid, preLock.nonce, preLock.gen,
		lockErr == nil && postLock.valid, postLock.nonce, postLock.gen, derr == nil,
	)
	if fErr != nil || !keep {
		o.countsInitialized = false
		return nil
	}
	o.lastDirMeta = dm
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
				return w5(ErrConflict).unit(adapterw5.TryOutboxEnqueueExistingCheck(
					existing.Item.Tenant == item.Tenant,
					bytes.Equal(existing.Item.SignedObject, item.SignedObject),
					existing.Item.AgreementID == item.AgreementID,
					existing.Item.Destination == item.Destination,
					existing.Item.Kind == item.Kind,
				))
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

func (o *Outbox) scanTenantItems(tenant string, dueOnly bool, now time.Time) ([]RecordedItem, error) {
	if err := validateID(tenant); err != nil {
		return nil, err
	}
	match := func(entryTenant, status string, nextTry time.Time) bool {
		if dueOnly {
			ok, err := adapterw5.TryOutboxIsDue(entryTenant == tenant, boundOrSentinel(status, 32, ""), nextTry.IsZero(), now.Before(nextTry))
			return err == nil && ok
		}
		ok, err := adapterw5.TryOutboxIsUnresolved(entryTenant == tenant, boundOrSentinel(status, 32, ""))
		return err == nil && ok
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
			if !match(meta.tenant, meta.status, meta.nextTry) {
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
				if !match(stored.Item.Tenant, stored.Status, stored.NextTry) {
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
		okSync, fErr := adapterw5.TryOutboxCoherenceAfterScan(
			scanLockErr == nil && scanLock.valid, scanLock.nonce, scanLock.gen, scanEpoch, postEpoch,
			postLockErr == nil && postLock.valid, postLock.nonce, postLock.gen,
			scanDirMeta.toF5(), postDirMeta.toF5(),
		)
		if fErr == nil && scanDirErr == nil && postDirErr == nil && okSync {
			o.lastEpoch = scanEpoch
			o.lastLockState = scanLock
			o.lastDirMeta = scanDirMeta
			o.countsInitialized = true
		}
		return nil
	})
	return out, err
}

func (o *Outbox) Due(tenant string) ([]RecordedItem, error) {
	return o.scanTenantItems(tenant, true, o.clock())
}

func (o *Outbox) Unresolved(tenant string) ([]RecordedItem, error) {
	return o.scanTenantItems(tenant, false, time.Time{})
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
		rk := boundOrSentinel(string(got.Kind), 32, "")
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
		if err := w5(ErrResponse).unit(adapterw5.TryOutboxRecordVerifiedPrecheck(
			stored.Item.Tenant == tenant, resp.Tenant == tenant,
			resp.AgreementID == stored.Item.AgreementID, resp.RequestID == stored.Item.OperationID,
			resp.CommandHash == CommandHash(stored.Item.SignedObject), resp.Error == "",
			int64(resp.Version), boundOrSentinel(string(resp.Kind), 32, "__invalid__"),
			responseMatchesKind(stored.Item.Kind, resp), VerifyResponse(authority, resp, signature) == nil,
		)); err != nil {
			return err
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
	ok, err := adapterw5.TryOutboxValidKind(boundOrSentinel(string(kind), 32, "__invalid__"))
	return err == nil && ok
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
	ik := boundOrSentinel(string(item.Kind), 32, "__invalid__")
	allIDsOK := validateID(item.Tenant) == nil && validateID(item.AgreementID) == nil &&
		validateID(item.OperationID) == nil && validateID(item.Destination) == nil
	if err := w5(ErrItem).unit(adapterw5.TryOutboxValidateItemHeader(
		int64(item.Version), ik, allIDsOK, int64(len(item.SignedObject)), int64(maxSignedObjectBytes(item.Kind)),
	)); err != nil {
		return err
	}
	payload, err := DecodePayload(item.SignedObject)
	if err != nil {
		return err
	}
	var hasBody, opEq, agEq bool
	var maxAction int64
	switch item.Kind {
	case KindAgreement:
		if payload.Operation != nil {
			hasBody = true
			opEq = payload.Operation.ID == item.OperationID
			agEq = payload.Operation.Command.Terms == item.AgreementID
		}
	case KindProtocol:
		if payload.Protocol != nil {
			hasBody = true
			opEq = payload.Protocol.RequestID == item.OperationID
			agEq = payload.Protocol.ProtocolID == item.AgreementID
			maxAction = int64(maxProtocolActionSignedObjectBytes(payload.Protocol))
		}
	case KindAccord:
		if payload.Accord != nil {
			hasBody = true
			opEq = payload.Accord.RequestID == item.OperationID
			agEq = payload.Accord.AccordID == item.AgreementID
			maxAction = int64(maxAccordActionSignedObjectBytes(payload.Accord))
		}
	}
	return w5(ErrItem).unit(adapterw5.TryOutboxValidateItemBinding(
		ik, boundOrSentinel(string(payload.Kind), 32, "__invalid__"),
		hasBody, opEq, agEq, int64(len(item.SignedObject)), maxAction,
	))
}

func validCandidate(item OutboundItem, resp AuthenticatedResponse) bool {
	ok, err := adapterw5.TryOutboxValidCandidate(
		int64(resp.Version), boundOrSentinel(string(resp.Kind), 32, "__invalid__"),
		resp.Error == "", resp.Tenant == item.Tenant, resp.AgreementID == item.AgreementID,
		resp.RequestID == item.OperationID, resp.CommandHash == CommandHash(item.SignedObject),
		responseMatchesKind(item.Kind, resp),
	)
	return err == nil && ok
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
	strEq := a.Tenant == b.Tenant && a.AgreementID == b.AgreementID && a.RequestID == b.RequestID &&
		a.CommandHash == b.CommandHash && a.ReceiptHead == b.ReceiptHead && a.Phase == b.Phase &&
		a.WorkOutcome == b.WorkOutcome && a.Error == b.Error
	resEq := a.Result == nil || b.Result == nil || *a.Result == *b.Result
	ok, err := adapterw5.TryOutboxSameTerminal(
		int64(a.Version), int64(b.Version), strEq,
		boundOrSentinel(string(a.Kind), 32, "__invalid__"), boundOrSentinel(string(b.Kind), 32, "__invalid__"),
		a.Definitive, b.Definitive, a.Result != nil, b.Result != nil, resEq,
	)
	return err == nil && ok
}

func recorded(s itemRecord) RecordedItem {
	return RecordedItem{Item: s.Item, Status: s.Status, Original: s.Original, NextTry: s.NextTry, Attempts: s.Attempts}
}

func statusFor(got AuthenticatedResponse, err error) string {
	rk := boundOrSentinel(string(got.Kind), 32, "")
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
