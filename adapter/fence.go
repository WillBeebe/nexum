package adapter

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"math"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
)

var ErrGenerationOverflow = errors.New("adapter: fence generation overflow")

type Fence struct {
	Version    int
	Generation uint64
	Owner      string
	Token      []byte
}

type Checkpoint struct {
	Head       string
	Generation uint64
	Set        bool
}

type AuthorityGuard interface {
	Authorize(fence Fence, fn func() error) error
}

type EpochSealer interface {
	SealFenceEpoch(ctx context.Context, scope string, generation uint64) error
}

type FenceCoordinator interface {
	AuthorityGuard
	Current() (Fence, error)
	Historical() (Fence, error)
	Admission() string
	Issue(owner string) (Fence, error)
	RecordCheckpoint(head string) error
	StopAdmission() error
	Resume() error
	StopAndFence(owner string) (Fence, error)
	Activate(newOwner, observedHead string) (Fence, error)
}

type HandoffReady interface {
	ReadyForHandoff() error
}

var _ FenceCoordinator = (*Coordinator)(nil)
var _ HandoffReady = (*Coordinator)(nil)

type Coordinator struct {
	mu         sync.Mutex
	lease      adaptercore.LeaseState
	generation uint64
	token      []byte
	checkpoint Checkpoint
	bound      []*Owner
}

func (c *Coordinator) leaseStateLocked() adaptercore.LeaseState {
	st := c.lease
	if norm, err := adapterw5.TryCoordNormalizeLeaseState(boundOrSentinel(st.State, 32, ""), boundOrSentinel(st.Admission, 32, "")); err == nil {
		st.State = norm.F0
		st.Admission = norm.F1
	} else {
		st.State = coordStateUnissued
		st.Admission = coordAdmissionStopped
	}
	st.Generation = c.generation
	st.CheckpointSet = c.checkpoint.Set
	st.CheckpointGen = c.checkpoint.Generation
	st.CheckpointHeadNonblank = strings.TrimSpace(c.checkpoint.Head) != ""
	st.HasToken = len(c.token) > 0
	return st
}

func (c *Coordinator) Current() (Fence, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, err := adaptercore.TryLeaseCheckCurrent(c.leaseStateLocked())
	if err != nil || !res.Ok {
		return Fence{}, ErrFenced
	}
	return c.fenceLocked(), nil
}

func (c *Coordinator) Historical() (Fence, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, err := adaptercore.TryLeaseCheckHistorical(c.leaseStateLocked())
	if err != nil || !res.Ok {
		return Fence{}, ErrFenced
	}
	return c.fenceLocked(), nil
}

func (c *Coordinator) Admission() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	mode, err := adaptercore.TryLeaseEffectiveAdmission(c.leaseStateLocked())
	if err != nil {
		return coordAdmissionStopped
	}
	return mode
}

func (c *Coordinator) Issue(owner string) (Fence, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ow, ok := boundUTF8(owner, 256)
	if !ok {
		return Fence{}, ErrItem
	}
	res, err := adaptercore.TryLeaseStepIssue(c.leaseStateLocked(), ow, math.MaxUint64)
	if err != nil {
		return Fence{}, ErrActivation
	}
	if !res.Ok {
		return Fence{}, mapAdapterErr(res.Err, ErrActivation)
	}
	return c.commitMintedLocked(res.Val)
}

func (c *Coordinator) RecordCheckpoint(head string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, err := adaptercore.TryLeaseStepRecordCheckpoint(c.leaseStateLocked(), strings.TrimSpace(head) != "")
	if err != nil {
		return ErrActivation
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrFenced)
	}
	c.lease = res.Val
	c.checkpoint = Checkpoint{Head: head, Generation: c.lease.Generation, Set: true}
	return nil
}

func (c *Coordinator) StopAdmission() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, err := adaptercore.TryLeaseStepStopAdmission(c.leaseStateLocked())
	if err != nil {
		return ErrFenced
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrFenced)
	}
	c.lease = res.Val.F0
	if res.Val.F1 {
		c.projectAllLocked()
	}
	return nil
}

func (c *Coordinator) Resume() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, err := adaptercore.TryLeaseStepResume(c.leaseStateLocked())
	if err != nil {
		return ErrFenced
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrActivation)
	}
	c.lease = res.Val
	c.projectAllLocked()
	return nil
}

func (c *Coordinator) StopAndFence(owner string) (Fence, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ow, ok := boundUTF8(owner, 256)
	if !ok {
		return Fence{}, ErrItem
	}
	res, err := adaptercore.TryLeaseStepStopAndFence(c.leaseStateLocked(), ow, false)
	if err != nil {
		return Fence{}, ErrFenced
	}
	if !res.Ok {
		return Fence{}, mapAdapterErr(res.Err, ErrFenced)
	}
	if c.lease.Admission != coordAdmissionStopped {
		c.lease.Admission = coordAdmissionStopped
		c.projectAllLocked()
	}
	c.lease = res.Val
	return c.fenceLocked(), nil
}

func (c *Coordinator) DisableFenceProof() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if next, err := adaptercore.TryLeaseStepDisableFenceProof(c.leaseStateLocked()); err == nil {
		c.lease = next
	}
}

func (c *Coordinator) Activate(newOwner, observedHead string) (Fence, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ow, ok := boundUTF8(newOwner, 256)
	if !ok {
		return Fence{}, ErrItem
	}
	res, err := adaptercore.TryLeaseStepActivate(
		c.leaseStateLocked(), ow, observedHead != "", observedHead == c.checkpoint.Head, math.MaxUint64,
	)
	if err != nil {
		return Fence{}, ErrActivation
	}
	if !res.Ok {
		return Fence{}, mapAdapterErr(res.Err, ErrActivation)
	}
	return c.commitMintedLocked(res.Val)
}

func (c *Coordinator) Authorize(fence Fence, fn func() error) error {
	if c == nil || fn == nil {
		return ErrItem
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ow, ok := boundUTF8(fence.Owner, 256)
	if !ok {
		return ErrFenced
	}
	tokenMatch := subtle.ConstantTimeCompare(fence.Token, c.token) == 1
	res, err := adaptercore.TryLeaseCheckAdmit(c.leaseStateLocked(), fence.Generation, ow, tokenMatch)
	if err != nil {
		return ErrFenced
	}
	if !res.Ok {
		return mapAdapterErr(res.Err, ErrFenced)
	}
	c.lease.Inflight++
	defer func() { c.lease.Inflight-- }()
	return fn()
}

func (c *Coordinator) commitMintedLocked(next adaptercore.LeaseState) (Fence, error) {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return Fence{}, err
	}
	c.token = token
	c.lease = next
	c.generation = next.Generation
	c.checkpoint = Checkpoint{}
	c.projectAllLocked()
	return c.fenceLocked(), nil
}

func (c *Coordinator) fenceLocked() Fence {
	return Fence{Version: Version, Generation: c.generation, Owner: c.lease.OwnerId, Token: append([]byte(nil), c.token...)}
}

func (c *Coordinator) register(o *Owner) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bound = append(c.bound, o)
	c.projectLocked(o)
}

func (c *Coordinator) projectAllLocked() {
	for _, o := range c.bound {
		c.projectLocked(o)
	}
}

func (c *Coordinator) projectLocked(o *Owner) {
	if o == nil {
		return
	}
	o.stateMu.Lock()
	defer o.stateMu.Unlock()
	st := c.leaseStateLocked()
	proj, err := adapterw5.TryFenceProjectOwner(
		o.isRetired(), st.State, st.Admission, st.Generation,
		o.ID == st.OwnerId, o.Fence.Generation, subtle.ConstantTimeCompare(o.Fence.Token, c.token) == 1,
	)
	if err != nil {
		o.Active = false
		o.Admission = false
		return
	}
	o.Active = proj.F0
	o.Admission = proj.F1
}

func (c *Coordinator) ReadyForHandoff() error {
	if c == nil {
		return ErrActivation
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	res, err := adaptercore.TryLeaseReadyForHandoff(c.leaseStateLocked())
	if err != nil || !res.Ok {
		return ErrActivation
	}
	return nil
}

func isNilCoordinator(coord FenceCoordinator) bool {
	if coord == nil {
		return true
	}
	v := reflect.ValueOf(coord)
	return v.Kind() == reflect.Ptr && v.IsNil()
}

func HandoffCoordinatorDir(coord FenceCoordinator, src, dst string) error {
	coordNil := isNilCoordinator(coord)
	var hasHR, readyOK, histOK bool
	var adm string
	if !coordNil {
		var hr HandoffReady
		hr, hasHR = coord.(HandoffReady)
		if hasHR {
			readyOK = hr.ReadyForHandoff() == nil
		}
		if readyOK {
			_, herr := coord.Historical()
			histOK = herr == nil
			adm = boundOrSentinel(coord.Admission(), 32, "")
		}
	}
	if err := w5(ErrActivation).unit(adapterw5.TryFenceHandoffCheck(coordNil, hasHR, readyOK, histOK, adm)); err != nil {
		return err
	}
	return CopyPrivateDir(src, dst)
}

func HandoffPrivateDir(coord *Coordinator, src, dst string) error {
	if coord == nil {
		return ErrActivation
	}
	return HandoffCoordinatorDir(coord, src, dst)
}

type Owner struct {
	ID        string
	Fence     Fence
	Active    bool
	Inner     Authority
	Admission bool
	coord     FenceCoordinator
	stateMu   sync.Mutex
	retired   atomic.Bool
}

func (o *Owner) isRetired() bool {
	return o == nil || o.retired.Load()
}

func (o *Owner) Submit(env RoutingEnvelope, fence Fence) (AuthenticatedResponse, error) {
	base := AuthenticatedResponse{
		Version: Version, Tenant: env.Item.Tenant, AgreementID: env.Item.AgreementID,
		RequestID: env.Item.OperationID, CommandHash: CommandHash(env.Item.SignedObject), Kind: ResultRefused,
	}
	if err := w5(ErrFenced).unit(adapterw5.TryFenceOwnerSubmitCheck(o == nil, o == nil || isNilCoordinator(o.coord), o == nil || o.Inner == nil, false, true, true, 1, 1, true)); err != nil {
		base.Error = err.Error()
		return base, err
	}
	var resp AuthenticatedResponse
	var applyErr error
	var ran bool
	err := o.coord.Authorize(fence, func() error {
		if err := w5(ErrFenced).unit(adapterw5.TryFenceOwnerSubmitCheck(
			false, false, false, o.isRetired(), o.ID != "", o.ID == fence.Owner,
			env.Generation, fence.Generation, FencesEqual(o.Fence, fence),
		)); err != nil {
			return err
		}
		ran = true
		resp, applyErr = o.Inner.Apply(env.Item)
		return nil
	})
	if err != nil {
		base.Error = err.Error()
		return base, err
	}
	if !ran {
		base.Error = ErrFenced.Error()
		return base, ErrFenced
	}
	return resp, applyErr
}

func (o *Owner) Deactivate() {
	if o == nil {
		return
	}
	if mem, ok := o.coord.(*Coordinator); ok && mem != nil {
		mem.mu.Lock()
		defer mem.mu.Unlock()
	}
	o.stateMu.Lock()
	defer o.stateMu.Unlock()
	o.retired.Store(true)
	o.Active = false
	o.Admission = false
}

func BindCoordinatorOwner(coord FenceCoordinator, id string, fence Fence, inner Authority) *Owner {
	if isNilCoordinator(coord) {
		coord = nil
	}
	o := &Owner{ID: id, Fence: cloneFence(fence), Inner: inner, coord: coord}
	if coord == nil {
		return o
	}
	if mem, ok := coord.(*Coordinator); ok {
		mem.register(o)
		return o
	}
	cur, err := coord.Current()
	adm := ""
	if err == nil {
		adm = boundOrSentinel(coord.Admission(), 32, "")
	}
	proj, fErr := adapterw5.TryFenceBindOwnerProjection(err == nil, cur.Generation, id == cur.Owner, FencesEqual(o.Fence, cur), adm)
	o.stateMu.Lock()
	if fErr == nil {
		o.Active = proj.F0
		o.Admission = proj.F1
	}
	o.stateMu.Unlock()
	return o
}

func BindOwner(coord *Coordinator, id string, fence Fence, inner Authority) *Owner {
	if coord == nil {
		return BindCoordinatorOwner(nil, id, fence, inner)
	}
	return BindCoordinatorOwner(coord, id, fence, inner)
}

func ActivateCoordinatorReplacement(coord FenceCoordinator, src *Owner, newID, observedHead string, inner Authority) (*Owner, error) {
	if err := w5(ErrActivation).unit(adapterw5.TryFenceActivateReplacementPrecheck(isNilCoordinator(coord), ownerStillActive(src))); err != nil {
		return nil, err
	}
	fence, err := coord.Activate(newID, observedHead)
	if err != nil {
		return nil, err
	}
	return BindCoordinatorOwner(coord, newID, fence, inner), nil
}

func ActivateReplacement(coord *Coordinator, src *Owner, newID, observedHead string, inner Authority) (*Owner, error) {
	if coord == nil {
		return nil, ErrActivation
	}
	return ActivateCoordinatorReplacement(coord, src, newID, observedHead, inner)
}

func ownerStillActive(o *Owner) bool {
	if o == nil {
		return false
	}
	if mem, ok := o.coord.(*Coordinator); ok && mem != nil {
		mem.mu.Lock()
		defer mem.mu.Unlock()
	}
	o.stateMu.Lock()
	defer o.stateMu.Unlock()
	active, err := adapterw5.TryFenceOwnerIsActive(false, o.Active, o.retired.Load())
	return err == nil && active
}

func cloneFence(f Fence) Fence {
	f.Token = append([]byte(nil), f.Token...)
	return f
}

func FencesEqual(a, b Fence) bool {
	ok, err := adapterw5.TryFenceEqual(a.Generation, b.Generation, a.Owner == b.Owner, subtle.ConstantTimeCompare(a.Token, b.Token) == 1, bytes.Equal(a.Token, b.Token))
	return err == nil && ok
}
