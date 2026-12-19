package he

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
)

const (
	defaultKeyPoolMaxPerBucket = 8
	defaultKeyPoolMaxBuckets   = 16
)

// DealerDisposalEvent summarizes deterministic cleanup of a ThresholdDealer's
// shares and setup state.
type DealerDisposalEvent struct {
	Provider       ProviderIdentity
	Bits           int
	Threshold      int
	Total          int
	DetachedShares int
	WipedShares    int
	Reason         string
}

// ThresholdDealer owns the linear setup obligation for a (Threshold, Total)
// threshold Paillier key generation ceremony. Undetached shares are revoked and
// wiped deterministically on Abort, error, or pool eviction.
type ThresholdDealer struct {
	mu        sync.Mutex
	provider  Provider
	identity  ProviderIdentity
	params    ThresholdParams
	pub       *ThresholdPublicKey
	shares    []*ThresholdKeyShare
	detached  []bool
	exposed   atomic.Bool
	bound     bool
	aborted   atomic.Bool
	disposed  bool
	onDispose func(DealerDisposalEvent)
}

// NewThresholdDealer runs CheckEnforcementReady BEFORE generating a threshold key
// and wraps the resulting shares inside a disposable linear dealer obligation.
func NewThresholdDealer(p Provider, params ThresholdParams, enforce bool) (*ThresholdDealer, error) {
	return NewThresholdDealerWithHook(p, params, enforce, nil)
}

// NewThresholdDealerWithHook behaves like NewThresholdDealer and registers an
// optional deterministic disposal callback invoked once on completion, abort, or error.
func NewThresholdDealerWithHook(p Provider, params ThresholdParams, enforce bool, onDispose func(DealerDisposalEvent)) (*ThresholdDealer, error) {
	if p == nil {
		if onDispose != nil {
			onDispose(DealerDisposalEvent{
				Bits:      params.Bits,
				Threshold: params.Threshold,
				Total:     params.Total,
				Reason:    "error",
			})
		}
		return nil, ErrProviderNotRegistered
	}
	norm := normalizeThresholdParamsForPool(params)
	caps := p.Capabilities()
	req := ReadinessRequest{
		RequiredOps: OpThresholdKeyGen | OpThresholdShareVerify | OpThresholdPartialDecrypt,
		ModulusBits: norm.Bits,
		Threshold:   norm.Threshold,
		Total:       norm.Total,
		Enforce:     enforce,
	}
	if err := CheckEnforcementReady(p, req); err != nil {
		if onDispose != nil {
			onDispose(DealerDisposalEvent{
				Provider:  caps.Identity,
				Bits:      norm.Bits,
				Threshold: norm.Threshold,
				Total:     norm.Total,
				Reason:    "error",
			})
		}
		return nil, err
	}

	pk, shares, err := p.GenerateThresholdKey(norm)
	if err != nil {
		for _, sh := range shares {
			sh.Wipe()
		}
		if onDispose != nil {
			onDispose(DealerDisposalEvent{
				Provider:  caps.Identity,
				Bits:      norm.Bits,
				Threshold: norm.Threshold,
				Total:     norm.Total,
				Reason:    "error",
			})
		}
		return nil, err
	}

	return &ThresholdDealer{
		provider:  p,
		identity:  caps.Identity,
		params:    norm,
		pub:       pk,
		shares:    shares,
		detached:  make([]bool, len(shares)),
		onDispose: onDispose,
	}, nil
}

// SetDisposalHook attaches or replaces the disposal callback before disposal occurs.
func (d *ThresholdDealer) SetDisposalHook(fn func(DealerDisposalEvent)) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.aborted.Load() {
		d.onDispose = fn
	}
}

// ProviderIdentity returns the immutable provider identity that produced this dealer.
func (d *ThresholdDealer) ProviderIdentity() ProviderIdentity {
	if d == nil {
		return ProviderIdentity{}
	}
	return d.identity
}

// Params returns the normalized threshold parameters for this dealer.
func (d *ThresholdDealer) Params() ThresholdParams {
	if d == nil {
		return ThresholdParams{}
	}
	return d.params
}

// PublicKey marks the dealer as exposed (ineligible for pool return) and
// returns a detached clone of the public threshold key.
func (d *ThresholdDealer) PublicKey() *ThresholdPublicKey {
	if d == nil || d.aborted.Load() {
		return nil
	}
	d.exposed.Store(true)
	return d.pub.Clone()
}

// Bind marks the dealer as bound to an Accord ceremony (one-time transition).
func (d *ThresholdDealer) Bind() error {
	if d == nil || d.aborted.Load() {
		return ErrKeyWiped
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.aborted.Load() {
		return ErrKeyWiped
	}
	if d.bound {
		return ErrKeyExposed
	}
	d.bound = true
	d.exposed.Store(true)
	return nil
}

// IsExposed reports whether the dealer's public key, binding, or any share has been exposed.
func (d *ThresholdDealer) IsExposed() bool {
	if d == nil {
		return false
	}
	return d.exposed.Load()
}

// IsAborted reports whether the dealer has been aborted/disposed.
func (d *ThresholdDealer) IsAborted() bool {
	if d == nil {
		return true
	}
	return d.aborted.Load()
}

// Remaining returns the count of shares still held by the dealer.
func (d *ThresholdDealer) Remaining() int {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	rem := 0
	for _, sh := range d.shares {
		if sh != nil {
			rem++
		}
	}
	return rem
}

// DetachShare transfers ownership of the 1-based authority share out of the dealer.
// Once all shares are detached, the disposal hook fires with Reason="completed".
func (d *ThresholdDealer) DetachShare(index int) (*ThresholdKeyShare, error) {
	if d == nil || d.aborted.Load() {
		return nil, ErrKeyWiped
	}
	d.mu.Lock()
	if d.aborted.Load() {
		d.mu.Unlock()
		return nil, ErrKeyWiped
	}
	if index < 1 || index > len(d.shares) || d.detached[index-1] || d.shares[index-1] == nil {
		d.mu.Unlock()
		return nil, ErrThresholdKeyShare
	}
	d.exposed.Store(true)
	sh := d.shares[index-1]
	d.shares[index-1] = nil
	d.detached[index-1] = true

	detachedCount := 0
	rem := 0
	for i := range d.shares {
		if d.detached[i] {
			detachedCount++
		}
		if d.shares[i] != nil {
			rem++
		}
	}
	var hook func(DealerDisposalEvent)
	var ev DealerDisposalEvent
	if rem == 0 {
		d.aborted.Store(true)
		if !d.disposed {
			d.disposed = true
			hook = d.onDispose
			ev = DealerDisposalEvent{
				Provider:       d.identity,
				Bits:           d.params.Bits,
				Threshold:      d.params.Threshold,
				Total:          d.params.Total,
				DetachedShares: detachedCount,
				WipedShares:    0,
				Reason:         "completed",
			}
		}
	}
	d.mu.Unlock()

	if hook != nil {
		hook(ev)
	}
	return sh, nil
}

// Abort revokes and wipes all remaining undetached shares once and fires the disposal hook.
func (d *ThresholdDealer) Abort() {
	d.AbortWithReason("aborted")
}

// AbortWithReason behaves like Abort with an explicit disposal reason.
func (d *ThresholdDealer) AbortWithReason(reason string) {
	if d == nil {
		return
	}
	if reason == "" {
		reason = "aborted"
	}
	d.aborted.Store(true)

	var hook func(DealerDisposalEvent)
	var ev DealerDisposalEvent
	d.mu.Lock()
	if !d.disposed {
		d.disposed = true
		detachedCount := 0
		wipedCount := 0
		for i, sh := range d.shares {
			if d.detached[i] {
				detachedCount++
			}
			if sh != nil {
				sh.Wipe()
				d.shares[i] = nil
				wipedCount++
			}
		}
		hook = d.onDispose
		ev = DealerDisposalEvent{
			Provider:       d.identity,
			Bits:           d.params.Bits,
			Threshold:      d.params.Threshold,
			Total:          d.params.Total,
			DetachedShares: detachedCount,
			WipedShares:    wipedCount,
			Reason:         reason,
		}
	}
	d.mu.Unlock()
	if hook != nil {
		hook(ev)
	}
}

// PaillierPoolKey isolates single-authority Paillier pools by exact provider
// identity (ID, Revision, Profile) and modulus bit size.
type PaillierPoolKey struct {
	Provider ProviderIdentity
	Bits     int
}

// ThresholdPoolKey isolates threshold dealer pools by exact provider identity
// (ID, Revision, Profile) and (Bits, Threshold, Total).
type ThresholdPoolKey struct {
	Provider  ProviderIdentity
	Bits      int
	Threshold int
	Total     int
}

// KeyPoolStats summarizes pool capacity and synchronous disposal/rejection counts.
type KeyPoolStats struct {
	Available        int
	Buckets          int
	MaxPerBucket     int
	MaxBuckets       int
	WipedOnOverflow  int
	WipedOnReconfig  int
	WipedOnClose     int
	RejectedExposed  int
	RejectedMismatch int
	RejectedWiped    int
	Closed           bool
}

var errPoolClosed = errors.New("he: key pool closed")

type keyBucketPool[K comparable, V any] struct {
	mu           sync.Mutex
	maxPerBucket int
	maxBuckets   int
	closed       bool
	buckets      map[K][]V
	bucketOrder  []K
	stats        KeyPoolStats
}

func newKeyBucketPool[K comparable, V any](maxPerBucket, maxBuckets int) keyBucketPool[K, V] {
	if maxPerBucket <= 0 {
		maxPerBucket = defaultKeyPoolMaxPerBucket
	}
	if maxBuckets <= 0 {
		maxBuckets = defaultKeyPoolMaxBuckets
	}
	return keyBucketPool[K, V]{
		maxPerBucket: maxPerBucket,
		maxBuckets:   maxBuckets,
		buckets:      make(map[K][]V),
	}
}

func (bp *keyBucketPool[K, V]) pop(key K) (V, bool, error) {
	var zero V
	bp.mu.Lock()
	defer bp.mu.Unlock()
	if bp.closed {
		return zero, false, errPoolClosed
	}
	q := bp.buckets[key]
	if len(q) == 0 {
		return zero, false, nil
	}
	item := q[len(q)-1]
	q[len(q)-1] = zero
	q = q[:len(q)-1]
	if len(q) == 0 {
		delete(bp.buckets, key)
		bp.removeBucketOrderLocked(key)
	} else {
		bp.buckets[key] = q
	}
	return item, true, nil
}

func (bp *keyBucketPool[K, V]) canWarmBucket(key K, count int) (int, error) {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	if bp.closed {
		return 0, errPoolClosed
	}
	if _, exists := bp.buckets[key]; !exists && len(bp.buckets) >= bp.maxBuckets {
		return 0, nil
	}
	need := min(count, bp.maxPerBucket) - len(bp.buckets[key])
	if need < 0 {
		need = 0
	}
	return need, nil
}

func (bp *keyBucketPool[K, V]) push(key K, item V) (stored bool, closeEvict bool, overflowEvict bool) {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	if bp.closed {
		bp.stats.WipedOnClose++
		return false, true, false
	}
	q, exists := bp.buckets[key]
	if !exists {
		if len(bp.buckets) >= bp.maxBuckets {
			bp.stats.WipedOnOverflow++
			return false, false, true
		}
		bp.bucketOrder = append(bp.bucketOrder, key)
	}
	if len(q) >= bp.maxPerBucket {
		bp.stats.WipedOnOverflow++
		return false, false, true
	}
	bp.buckets[key] = append(q, item)
	return true, false, false
}

func (bp *keyBucketPool[K, V]) reconfigure(maxPerBucket, maxBuckets int) []V {
	if maxPerBucket < 0 {
		maxPerBucket = 0
	}
	if maxBuckets < 0 {
		maxBuckets = 0
	}
	var evicted []V
	bp.mu.Lock()
	bp.maxPerBucket = maxPerBucket
	bp.maxBuckets = maxBuckets
	for len(bp.bucketOrder) > maxBuckets {
		key := bp.bucketOrder[0]
		bp.bucketOrder = bp.bucketOrder[1:]
		evicted = append(evicted, bp.buckets[key]...)
		delete(bp.buckets, key)
	}
	for _, key := range slices.Clone(bp.bucketOrder) {
		q := bp.buckets[key]
		if len(q) > maxPerBucket {
			evicted = append(evicted, q[maxPerBucket:]...)
			if maxPerBucket == 0 {
				delete(bp.buckets, key)
				bp.removeBucketOrderLocked(key)
			} else {
				clear(q[maxPerBucket:])
				bp.buckets[key] = q[:maxPerBucket]
			}
		}
	}
	bp.stats.WipedOnReconfig += len(evicted)
	bp.mu.Unlock()
	return evicted
}

func (bp *keyBucketPool[K, V]) closeAll() []V {
	var evicted []V
	bp.mu.Lock()
	bp.closed = true
	for key, q := range bp.buckets {
		evicted = append(evicted, q...)
		delete(bp.buckets, key)
	}
	bp.bucketOrder = nil
	bp.stats.WipedOnClose += len(evicted)
	bp.mu.Unlock()
	return evicted
}

func (bp *keyBucketPool[K, V]) availableFor(key K) int {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	return len(bp.buckets[key])
}

func (bp *keyBucketPool[K, V]) snapshotStats() KeyPoolStats {
	bp.mu.Lock()
	defer bp.mu.Unlock()
	avail := 0
	for _, q := range bp.buckets {
		avail += len(q)
	}
	st := bp.stats
	st.Available = avail
	st.Buckets = len(bp.buckets)
	st.MaxPerBucket = bp.maxPerBucket
	st.MaxBuckets = bp.maxBuckets
	st.Closed = bp.closed
	return st
}

func (bp *keyBucketPool[K, V]) recordRejection(kind string) {
	bp.mu.Lock()
	switch kind {
	case "wiped":
		bp.stats.RejectedWiped++
	case "exposed":
		bp.stats.RejectedExposed++
	case "mismatch":
		bp.stats.RejectedMismatch++
	}
	bp.mu.Unlock()
}

func (bp *keyBucketPool[K, V]) removeBucketOrderLocked(key K) {
	for i, k := range bp.bucketOrder {
		if k == key {
			bp.bucketOrder = append(bp.bucketOrder[:i], bp.bucketOrder[i+1:]...)
			return
		}
	}
}

// PaillierKeyPool caches unexposed single-authority Paillier keys isolated by
// {ProviderID, Revision, Profile, Bits} and wipes keys on overflow, reconfig,
// shutdown, or exposed/mismatched release.
type PaillierKeyPool struct {
	inner keyBucketPool[PaillierPoolKey, *Paillier]
}

// NewPaillierKeyPool constructs an isolated PaillierKeyPool with bounded per-bucket
// and bucket-count limits.
func NewPaillierKeyPool(maxPerBucket, maxBuckets int) *PaillierKeyPool {
	return &PaillierKeyPool{
		inner: newKeyBucketPool[PaillierPoolKey, *Paillier](maxPerBucket, maxBuckets),
	}
}

// Warm pre-populates up to count unexposed keys for p and bits after checking readiness.
func (pool *PaillierKeyPool) Warm(p Provider, bits, count int, enforce bool) error {
	if pool == nil || p == nil {
		return ErrProviderNotRegistered
	}
	if bits == 0 {
		bits = DefaultPaillierBits
	}
	if err := CheckEnforcementReady(p, ReadinessRequest{
		RequiredOps: OpPaillierKeyGen | OpPaillierDecryptAndProve,
		ModulusBits: bits,
		Enforce:     enforce,
	}); err != nil {
		return err
	}
	if count <= 0 {
		return nil
	}
	key := PaillierPoolKey{Provider: p.Capabilities().Identity, Bits: bits}
	need, err := pool.inner.canWarmBucket(key, count)
	if err != nil || need == 0 {
		return err
	}
	for range need {
		k, err := p.GeneratePaillier(bits)
		if err != nil {
			return err
		}
		if err := pool.Release(p, k); err != nil {
			return err
		}
	}
	return nil
}

// Acquire verifies provider readiness and returns an isolated key matching p and bits.
func (pool *PaillierKeyPool) Acquire(p Provider, bits int, enforce bool) (*Paillier, error) {
	if p == nil {
		return nil, ErrProviderNotRegistered
	}
	if bits == 0 {
		bits = DefaultPaillierBits
	}
	if err := CheckEnforcementReady(p, ReadinessRequest{
		RequiredOps: OpPaillierKeyGen | OpPaillierDecryptAndProve,
		ModulusBits: bits,
		Enforce:     enforce,
	}); err != nil {
		return nil, err
	}
	caps := p.Capabilities()
	key := PaillierPoolKey{Provider: caps.Identity, Bits: bits}

	if pool != nil {
		for {
			k, ok, err := pool.inner.pop(key)
			if err != nil {
				return nil, err
			}
			if !ok {
				break
			}
			if k == nil || k.IsWiped() || k.IsExposed() || !k.ProviderIdentity().Equal(caps.Identity) {
				if k != nil {
					k.Wipe()
				}
				continue
			}
			return k, nil
		}
	}
	return p.GeneratePaillier(bits)
}

// Release returns an unused, unexposed Paillier key to its isolated bucket, or
// synchronously wipes it on exposure, provider mismatch, overflow, or closed pool.
func (pool *PaillierKeyPool) Release(p Provider, k *Paillier) error {
	if k == nil {
		return nil
	}
	if k.IsWiped() {
		if pool != nil {
			pool.inner.recordRejection("wiped")
		}
		return ErrKeyWiped
	}
	if k.IsExposed() {
		k.Wipe()
		if pool != nil {
			pool.inner.recordRejection("exposed")
		}
		return ErrKeyExposed
	}
	if p == nil {
		k.Wipe()
		return ErrProviderNotRegistered
	}
	caps := p.Capabilities()
	if !k.ProviderIdentity().Equal(caps.Identity) {
		k.Wipe()
		if pool != nil {
			pool.inner.recordRejection("mismatch")
		}
		return ErrProviderMismatch
	}
	if pool == nil {
		k.Wipe()
		return nil
	}
	key := PaillierPoolKey{Provider: caps.Identity, Bits: k.KeySize()}
	stored, closeEvict, overflowEvict := pool.inner.push(key, k)
	if !stored {
		k.Wipe()
		if closeEvict {
			return errPoolClosed
		}
		_ = overflowEvict
	}
	return nil
}

// Reconfigure updates pool bounds and synchronously wipes any evicted keys.
func (pool *PaillierKeyPool) Reconfigure(maxPerBucket, maxBuckets int) {
	if pool == nil {
		return
	}
	for _, k := range pool.inner.reconfigure(maxPerBucket, maxBuckets) {
		k.Wipe()
	}
}

// Close marks the pool closed and synchronously wipes all pooled keys.
func (pool *PaillierKeyPool) Close() {
	if pool == nil {
		return
	}
	for _, k := range pool.inner.closeAll() {
		k.Wipe()
	}
}

// AvailableFor returns the number of pooled keys in the bucket for (id, bits).
func (pool *PaillierKeyPool) AvailableFor(id ProviderIdentity, bits int) int {
	if pool == nil {
		return 0
	}
	if bits == 0 {
		bits = DefaultPaillierBits
	}
	return pool.inner.availableFor(PaillierPoolKey{Provider: id, Bits: bits})
}

// Stats returns a point-in-time snapshot of pool capacity and disposal counts.
func (pool *PaillierKeyPool) Stats() KeyPoolStats {
	if pool == nil {
		return KeyPoolStats{}
	}
	return pool.inner.snapshotStats()
}

// ThresholdDealerPool caches unbound, unexposed ThresholdDealers isolated by
// {ProviderID, Revision, Profile, Bits, Threshold, Total} and aborts/wipes dealers
// synchronously on overflow, reconfig, shutdown, or exposed/mismatched release.
type ThresholdDealerPool struct {
	inner keyBucketPool[ThresholdPoolKey, *ThresholdDealer]
}

// NewThresholdDealerPool constructs an isolated ThresholdDealerPool.
func NewThresholdDealerPool(maxPerBucket, maxBuckets int) *ThresholdDealerPool {
	return &ThresholdDealerPool{
		inner: newKeyBucketPool[ThresholdPoolKey, *ThresholdDealer](maxPerBucket, maxBuckets),
	}
}

func normalizeThresholdParamsForPool(params ThresholdParams) ThresholdParams {
	if params.Bits == 0 {
		params.Bits = DefaultThresholdPaillierBits
	}
	return params
}

// Warm pre-populates up to count unbound dealers for p and params after checking readiness.
func (pool *ThresholdDealerPool) Warm(p Provider, params ThresholdParams, count int, enforce bool) error {
	if pool == nil || p == nil {
		return ErrProviderNotRegistered
	}
	norm := normalizeThresholdParamsForPool(params)
	if err := CheckEnforcementReady(p, ReadinessRequest{
		RequiredOps: OpThresholdKeyGen | OpThresholdShareVerify | OpThresholdPartialDecrypt,
		ModulusBits: norm.Bits,
		Threshold:   norm.Threshold,
		Total:       norm.Total,
		Enforce:     enforce,
	}); err != nil {
		return err
	}
	if count <= 0 {
		return nil
	}
	key := ThresholdPoolKey{
		Provider:  p.Capabilities().Identity,
		Bits:      norm.Bits,
		Threshold: norm.Threshold,
		Total:     norm.Total,
	}
	need, err := pool.inner.canWarmBucket(key, count)
	if err != nil || need == 0 {
		return err
	}
	for range need {
		d, err := NewThresholdDealer(p, norm, enforce)
		if err != nil {
			return err
		}
		if err := pool.Release(p, d); err != nil {
			return err
		}
	}
	return nil
}

// Acquire verifies provider readiness and returns an isolated unbound dealer matching p and params.
func (pool *ThresholdDealerPool) Acquire(p Provider, params ThresholdParams, enforce bool) (*ThresholdDealer, error) {
	if p == nil {
		return nil, ErrProviderNotRegistered
	}
	norm := normalizeThresholdParamsForPool(params)
	if err := CheckEnforcementReady(p, ReadinessRequest{
		RequiredOps: OpThresholdKeyGen | OpThresholdShareVerify | OpThresholdPartialDecrypt,
		ModulusBits: norm.Bits,
		Threshold:   norm.Threshold,
		Total:       norm.Total,
		Enforce:     enforce,
	}); err != nil {
		return nil, err
	}
	caps := p.Capabilities()
	key := ThresholdPoolKey{
		Provider:  caps.Identity,
		Bits:      norm.Bits,
		Threshold: norm.Threshold,
		Total:     norm.Total,
	}
	if pool != nil {
		for {
			d, ok, err := pool.inner.pop(key)
			if err != nil {
				return nil, err
			}
			if !ok {
				break
			}
			if d == nil || d.IsAborted() || d.IsExposed() || !d.ProviderIdentity().Equal(caps.Identity) || d.Remaining() != norm.Total {
				if d != nil {
					d.AbortWithReason("stale_pool_entry")
				}
				continue
			}
			return d, nil
		}
	}
	return NewThresholdDealer(p, norm, enforce)
}

// Release returns an unbound, unexposed dealer to its isolated bucket, or
// synchronously aborts/wipes it on exposure, mismatch, overflow, or closed pool.
func (pool *ThresholdDealerPool) Release(p Provider, d *ThresholdDealer) error {
	if d == nil {
		return nil
	}
	if d.IsAborted() {
		if pool != nil {
			pool.inner.recordRejection("wiped")
		}
		return ErrKeyWiped
	}
	if d.IsExposed() || d.Remaining() != d.params.Total {
		d.AbortWithReason("exposed")
		if pool != nil {
			pool.inner.recordRejection("exposed")
		}
		return ErrKeyExposed
	}
	if p == nil {
		d.AbortWithReason("provider_missing")
		return ErrProviderNotRegistered
	}
	caps := p.Capabilities()
	if !d.ProviderIdentity().Equal(caps.Identity) {
		d.AbortWithReason("provider_mismatch")
		if pool != nil {
			pool.inner.recordRejection("mismatch")
		}
		return ErrProviderMismatch
	}
	if pool == nil {
		d.Abort()
		return nil
	}
	key := ThresholdPoolKey{
		Provider:  caps.Identity,
		Bits:      d.params.Bits,
		Threshold: d.params.Threshold,
		Total:     d.params.Total,
	}
	stored, closeEvict, overflowEvict := pool.inner.push(key, d)
	if !stored {
		if closeEvict {
			d.AbortWithReason("pool_closed")
			return errPoolClosed
		}
		if overflowEvict {
			d.AbortWithReason("pool_overflow")
		}
	}
	return nil
}

// Reconfigure updates pool bounds and synchronously aborts/wipes any evicted dealers.
func (pool *ThresholdDealerPool) Reconfigure(maxPerBucket, maxBuckets int) {
	if pool == nil {
		return
	}
	for _, d := range pool.inner.reconfigure(maxPerBucket, maxBuckets) {
		d.AbortWithReason("pool_reconfig")
	}
}

// Close marks the pool closed and synchronously aborts/wipes all pooled dealers.
func (pool *ThresholdDealerPool) Close() {
	if pool == nil {
		return
	}
	for _, d := range pool.inner.closeAll() {
		d.AbortWithReason("pool_closed")
	}
}

// AvailableFor returns the number of pooled dealers in the bucket for (id, params).
func (pool *ThresholdDealerPool) AvailableFor(id ProviderIdentity, params ThresholdParams) int {
	if pool == nil {
		return 0
	}
	norm := normalizeThresholdParamsForPool(params)
	return pool.inner.availableFor(ThresholdPoolKey{
		Provider:  id,
		Bits:      norm.Bits,
		Threshold: norm.Threshold,
		Total:     norm.Total,
	})
}

// Stats returns a point-in-time snapshot of pool capacity and disposal counts.
func (pool *ThresholdDealerPool) Stats() KeyPoolStats {
	if pool == nil {
		return KeyPoolStats{}
	}
	return pool.inner.snapshotStats()
}
