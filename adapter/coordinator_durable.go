package adapter

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"math"
	"strings"
	"sync"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
)

const (
	coordinatorGateFile = "coordinator.gate"
	coordinatorGateAAD  = vaultHeader + "/coordinator.gate/v1"
	coordinatorLockFile = "coordinator.lock"
)

const (
	coordStateUnissued       = "unissued"
	coordStateActive         = "active"
	coordStateFencedUnproven = "fenced_unproven"
	coordStateFencedProven   = "fenced_proven"
)

const (
	coordAdmissionOpen    = "open"
	coordAdmissionStopped = "stopped"
)

type coordinatorRecord struct {
	Version     int        `json:"version"`
	State       string     `json:"state"`
	Generation  uint64     `json:"generation"`
	OwnerID     string     `json:"owner_id"`
	TokenSHA256 [32]byte   `json:"token_sha256"`
	Token       []byte     `json:"token"`
	Checkpoint  Checkpoint `json:"checkpoint"`
	FenceProof  bool       `json:"fence_proof"`
	Admission   string     `json:"admission"`
}

func (r coordinatorRecord) toLeaseState() (adaptercore.LeaseState, bool) {
	st, ok1 := boundUTF8(r.State, 32)
	ow, ok2 := boundUTF8(r.OwnerID, 256)
	ad, ok3 := boundUTF8(r.Admission, 32)
	if !ok1 || !ok2 || !ok3 {
		return adaptercore.LeaseState{}, false
	}
	return adaptercore.LeaseState{
		State: st, Generation: r.Generation, OwnerId: ow, Admission: ad,
		CheckpointSet: r.Checkpoint.Set, CheckpointGen: r.Checkpoint.Generation,
		CheckpointHeadNonblank: strings.TrimSpace(r.Checkpoint.Head) != "",
		FenceProof:             r.FenceProof, HasToken: len(r.Token) > 0,
	}, true
}

func (r *coordinatorRecord) applyLeaseState(st adaptercore.LeaseState) {
	r.State = st.State
	r.Generation = st.Generation
	r.OwnerID = st.OwnerId
	r.Admission = st.Admission
	r.FenceProof = st.FenceProof
	r.Checkpoint.Set = st.CheckpointSet
	r.Checkpoint.Generation = st.CheckpointGen
	if !st.CheckpointSet {
		r.Checkpoint.Head = ""
	}
}

type DurableCoordinator struct {
	vault  *vault
	cfgMu  sync.RWMutex
	scope  string
	sealer EpochSealer
}

var _ FenceCoordinator = (*DurableCoordinator)(nil)
var _ HandoffReady = (*DurableCoordinator)(nil)

func OpenCoordinator(dir string, key []byte) (*DurableCoordinator, error) {
	v, err := openVault(dir, key)
	if err != nil {
		return nil, err
	}
	c := &DurableCoordinator{vault: v, scope: "default"}
	if err := c.withLock(func() error { _, err := c.readOrInitLocked(); return err }); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *DurableCoordinator) SetEpochSealer(scope string, sealer EpochSealer) {
	if c == nil {
		return
	}
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if strings.TrimSpace(scope) != "" {
		c.scope = scope
	}
	c.sealer = sealer
}

func (c *DurableCoordinator) sealerConfig() (string, EpochSealer) {
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.scope, c.sealer
}

func (c *DurableCoordinator) withLock(fn func() error) error {
	if c == nil || c.vault == nil {
		return ErrItem
	}
	return c.vault.withNamedLock(coordinatorLockFile, fn)
}

func (c *DurableCoordinator) readOrInitLocked() (coordinatorRecord, error) {
	var rec coordinatorRecord
	err := c.vault.readNamed(coordinatorGateFile, coordinatorGateAAD, &rec)
	if errors.Is(err, ErrNotFound) {
		initRec := coordinatorRecord{Version: Version, State: coordStateUnissued, Admission: coordAdmissionStopped}
		if err := c.writeLocked(initRec); err != nil {
			return coordinatorRecord{}, err
		}
		return initRec, nil
	}
	if err != nil {
		return coordinatorRecord{}, err
	}
	if err := validateCoordinatorRecord(rec); err != nil {
		return coordinatorRecord{}, err
	}
	return rec, nil
}

func (c *DurableCoordinator) readLocked() (coordinatorRecord, error) {
	var rec coordinatorRecord
	if err := c.vault.readNamed(coordinatorGateFile, coordinatorGateAAD, &rec); err != nil {
		return coordinatorRecord{}, err
	}
	if err := validateCoordinatorRecord(rec); err != nil {
		return coordinatorRecord{}, err
	}
	return rec, nil
}

func (c *DurableCoordinator) writeLocked(rec coordinatorRecord) error {
	rec.Version = Version
	if err := validateCoordinatorRecord(rec); err != nil {
		return err
	}
	return c.vault.writeNamed(coordinatorGateFile, coordinatorGateAAD, rec)
}

func validateCoordinatorRecord(rec coordinatorRecord) error {
	st, ok := rec.toLeaseState()
	if !ok {
		return ErrCorrupt
	}
	tokenHashMatch := false
	if len(rec.Token) == 32 {
		sum := sha256.Sum256(rec.Token)
		tokenHashMatch = subtle.ConstantTimeCompare(sum[:], rec.TokenSHA256[:]) == 1
	}
	res, err := adaptercore.TryLeaseValidateRecord(int64(rec.Version), st, int64(len(rec.Token)), 0, false, false, tokenHashMatch)
	if err != nil {
		return ErrCorrupt
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrCorrupt)
	}
	return nil
}

func fenceFromRecord(rec coordinatorRecord) Fence {
	return Fence{Version: Version, Generation: rec.Generation, Owner: rec.OwnerID, Token: append([]byte(nil), rec.Token...)}
}

func mintCoordinatorRecord(next adaptercore.LeaseState) (coordinatorRecord, error) {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return coordinatorRecord{}, err
	}
	rec := coordinatorRecord{Version: Version, TokenSHA256: sha256.Sum256(token), Token: token}
	rec.applyLeaseState(next)
	return rec, nil
}

func (c *DurableCoordinator) withLease(fallbackErr error, fn func(coordinatorRecord, adaptercore.LeaseState) error) error {
	if c == nil || c.vault == nil {
		return fallbackErr
	}
	return c.withLock(func() error {
		rec, err := c.readLocked()
		if err != nil {
			return err
		}
		st, ok := rec.toLeaseState()
		if !ok {
			return fallbackErr
		}
		return fn(rec, st)
	})
}

func (c *DurableCoordinator) checkLease(fallbackErr error, check func(adaptercore.LeaseState) (adaptercore.F5Result[adaptercore.F5Unit, string], error)) error {
	return c.withLease(fallbackErr, func(_ coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := check(st)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, fallbackErr)
		}
		return nil
	})
}

func (c *DurableCoordinator) readFenceIf(check func(adaptercore.LeaseState) (adaptercore.F5Result[adaptercore.F5Unit, string], error)) (Fence, error) {
	var out Fence
	err := c.withLease(ErrFenced, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := check(st)
		if fErr != nil || !res.Ok {
			return ErrFenced
		}
		out = fenceFromRecord(rec)
		return nil
	})
	return out, err
}

func (c *DurableCoordinator) Current() (Fence, error) {
	return c.readFenceIf(adaptercore.TryLeaseCheckCurrent)
}

func (c *DurableCoordinator) Historical() (Fence, error) {
	return c.readFenceIf(adaptercore.TryLeaseCheckHistorical)
}

func (c *DurableCoordinator) Admission() string {
	mode := coordAdmissionStopped
	if err := c.withLease(ErrFenced, func(_ coordinatorRecord, st adaptercore.LeaseState) error {
		m, fErr := adaptercore.TryLeaseEffectiveAdmission(st)
		if fErr != nil {
			return fErr
		}
		mode = m
		return nil
	}); err != nil {
		return coordAdmissionStopped
	}
	return mode
}

func (c *DurableCoordinator) Issue(owner string) (Fence, error) {
	ow, ok := boundUTF8(owner, 256)
	if !ok || validateID(owner) != nil {
		return Fence{}, ErrItem
	}
	var out Fence
	err := c.withLease(ErrActivation, func(_ coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := adaptercore.TryLeaseStepIssue(st, ow, math.MaxUint64)
		if fErr != nil {
			return ErrActivation
		}
		if !res.Ok {
			return mapAdapterErr(res.Err, ErrActivation)
		}
		next, err := mintCoordinatorRecord(res.Val)
		if err != nil {
			return err
		}
		if err := c.writeLocked(next); err != nil {
			return err
		}
		out = fenceFromRecord(next)
		return nil
	})
	return out, err
}

func (c *DurableCoordinator) RecordCheckpoint(head string) error {
	if strings.TrimSpace(head) == "" {
		return ErrActivation
	}
	return c.withLease(ErrFenced, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := adaptercore.TryLeaseStepRecordCheckpoint(st, true)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrFenced)
		}
		rec.applyLeaseState(res.Val)
		rec.Checkpoint.Head = head
		return c.writeLocked(rec)
	})
}

func (c *DurableCoordinator) StopAdmission() error {
	return c.withLease(ErrFenced, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := adaptercore.TryLeaseStepStopAdmission(st)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrFenced)
		}
		if !res.Val.F1 {
			return nil
		}
		rec.applyLeaseState(res.Val.F0)
		return c.writeLocked(rec)
	})
}

func (c *DurableCoordinator) Resume() error {
	return c.withLease(ErrFenced, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := adaptercore.TryLeaseStepResume(st)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrActivation)
		}
		rec.applyLeaseState(res.Val)
		return c.writeLocked(rec)
	})
}

func (c *DurableCoordinator) StopAndFence(owner string) (Fence, error) {
	return c.StopAndFenceContext(context.Background(), owner)
}

func (c *DurableCoordinator) confirmFenceProofLocked(ow string, checkGen bool, expectedGen uint64, requireStopped bool, errCode string, fallbackErr error) (uint64, bool, error) {
	var gen uint64
	var alreadyProven bool
	err := c.withLease(fallbackErr, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := adaptercore.TryLeaseStepConfirmFenceCheck(st, ow, checkGen, expectedGen, requireStopped, errCode)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, fallbackErr)
		}
		gen = rec.Generation
		alreadyProven = res.Val.F1
		if res.Val.F1 || !checkGen {
			return nil
		}
		rec.applyLeaseState(res.Val.F0)
		return c.writeLocked(rec)
	})
	return gen, alreadyProven, err
}

func (c *DurableCoordinator) StopAndFenceContext(ctx context.Context, owner string) (Fence, error) {
	ow, ok := boundUTF8(owner, 256)
	if !ok || validateID(owner) != nil {
		return Fence{}, ErrItem
	}
	if c == nil || c.vault == nil {
		return Fence{}, ErrFenced
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scope, sealer := c.sealerConfig()
	var fencedGen uint64
	var out Fence
	err := c.withLease(ErrFenced, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := adaptercore.TryLeaseStepStopAndFence(st, ow, sealer != nil)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrFenced)
		}
		rec.applyLeaseState(res.Val)
		if err := c.writeLocked(rec); err != nil {
			return err
		}
		fencedGen = rec.Generation
		out = fenceFromRecord(rec)
		return nil
	})
	if err != nil || sealer == nil {
		return out, err
	}
	if err := sealer.SealFenceEpoch(ctx, scope, fencedGen); err != nil {
		return Fence{}, err
	}
	if _, _, err = c.confirmFenceProofLocked(ow, true, fencedGen, false, "ErrFenced", ErrFenced); err != nil {
		return Fence{}, err
	}
	return out, nil
}

func (c *DurableCoordinator) ConfirmFenceProof(owner string) error {
	return c.ConfirmFenceProofContext(context.Background(), owner)
}

func (c *DurableCoordinator) ConfirmFenceProofContext(ctx context.Context, owner string) error {
	ow, ok := boundUTF8(owner, 256)
	if !ok || validateID(owner) != nil {
		return ErrItem
	}
	if c == nil || c.vault == nil {
		return ErrActivation
	}
	if ctx == nil {
		ctx = context.Background()
	}
	gen, alreadyProven, err := c.confirmFenceProofLocked(ow, false, 0, true, "ErrActivation", ErrActivation)
	if err != nil || alreadyProven {
		return err
	}
	if scope, sealer := c.sealerConfig(); sealer != nil {
		if err := sealer.SealFenceEpoch(ctx, scope, gen); err != nil {
			return err
		}
	}
	_, _, err = c.confirmFenceProofLocked(ow, true, gen, true, "ErrActivation", ErrActivation)
	return err
}

func (c *DurableCoordinator) DisableFenceProof() error {
	return c.withLease(ErrActivation, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		next, fErr := adaptercore.TryLeaseStepDisableFenceProof(st)
		if fErr != nil {
			return ErrActivation
		}
		rec.applyLeaseState(next)
		return c.writeLocked(rec)
	})
}

func (c *DurableCoordinator) Activate(newOwner, observedHead string) (Fence, error) {
	ow, ok := boundUTF8(newOwner, 256)
	if !ok || validateID(newOwner) != nil {
		return Fence{}, ErrItem
	}
	if observedHead == "" {
		return Fence{}, ErrActivation
	}
	var out Fence
	err := c.withLease(ErrActivation, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		res, fErr := adaptercore.TryLeaseStepActivate(st, ow, true, observedHead == rec.Checkpoint.Head, math.MaxUint64)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrActivation)
		}
		next, err := mintCoordinatorRecord(res.Val)
		if err != nil {
			return err
		}
		if err := c.writeLocked(next); err != nil {
			return err
		}
		out = fenceFromRecord(next)
		return nil
	})
	return out, err
}

func (c *DurableCoordinator) Authorize(fence Fence, fn func() error) error {
	if c == nil || c.vault == nil || fn == nil {
		return ErrItem
	}
	return c.withLease(ErrFenced, func(rec coordinatorRecord, st adaptercore.LeaseState) error {
		ow, ok2 := boundUTF8(fence.Owner, 256)
		if !ok2 {
			return ErrFenced
		}
		sum := sha256.Sum256(fence.Token)
		tokenMatch := len(rec.Token) == 32 && len(fence.Token) == 32 && subtle.ConstantTimeCompare(sum[:], rec.TokenSHA256[:]) == 1
		res, fErr := adaptercore.TryLeaseCheckAdmit(st, fence.Generation, ow, tokenMatch)
		if fErr != nil || !res.Ok {
			return mapAdapterErr(res.Err, ErrFenced)
		}
		return fn()
	})
}

func (c *DurableCoordinator) ReadyForHandoff() error {
	return c.checkLease(ErrActivation, adaptercore.TryLeaseReadyForHandoff)
}
