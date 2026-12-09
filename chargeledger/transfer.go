package chargeledger

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"sync"

	"github.com/WillBeebe/nexum/v3/internal/nexum"
)

// ScopeAction classifies deterministic budget-conservation operations across
// hierarchical swarm/task scopes (e.g., TreeBudget pools and nex_budget_transfer).
type ScopeAction string

const (
	ScopeReserve  ScopeAction = "reserve"
	ScopeCommit   ScopeAction = "commit"
	ScopeRelease  ScopeAction = "release"
	ScopeTransfer ScopeAction = "transfer"
	ScopeReclaim  ScopeAction = "reclaim"
)

const (
	scopeReceiptDomain = "nexum/charge/scope-receipt/v1"
	scopeStateDomain   = "nexum/charge/scope-state/v1"
)

var (
	ErrScopeUnknown      = errors.New("charge: unknown budget scope")
	ErrScopeInvalid      = errors.New("charge: invalid budget scope operation")
	ErrReservationExists = errors.New("charge: reservation already exists")
	ErrReservationNotFnd = errors.New("charge: reservation not found")
	ErrConservation      = errors.New("charge: budget conservation violated")
)

// ScopeAccount tracks deterministic available, reserved, and spent budget for
// a single named scope (root swarm, child swarm, or worker budget envelope).
type ScopeAccount struct {
	Scope     string `json:"scope"`
	Available uint64 `json:"available"`
	Reserved  uint64 `json:"reserved"`
	Spent     uint64 `json:"spent"`
	Revision  uint64 `json:"revision"`
}

// Total returns Available + Reserved + Spent with overflow checking.
func (a ScopeAccount) Total() (uint64, error) {
	if a.Available > MaxChargeAmount || a.Reserved > MaxChargeAmount || a.Spent > MaxChargeAmount {
		return 0, ErrChargeAmount
	}
	s1, c1 := bits.Add64(a.Available, a.Reserved, 0)
	if c1 != 0 || s1 > MaxChargeAmount {
		return 0, ErrChargeAmount
	}
	s2, c2 := bits.Add64(s1, a.Spent, 0)
	if c2 != 0 || s2 > MaxChargeAmount {
		return 0, ErrChargeAmount
	}
	return s2, nil
}

// ScopeReservation represents an active, unsettled reservation on one scope.
type ScopeReservation struct {
	ID     string `json:"id"`
	Scope  string `json:"scope"`
	Amount uint64 `json:"amount"`
}

// ScopeReceipt is a canonical, hash-chained record of one conservation-preserving
// Reserve, Commit, Release, Transfer, or Reclaim transition.
type ScopeReceipt struct {
	Seq        uint64      `json:"seq"`
	NetworkID  Hash        `json:"network_id"`
	ResourceID Hash        `json:"resource_id"`
	Action     ScopeAction `json:"action"`
	FromScope  string      `json:"from_scope"`
	ToScope    string      `json:"to_scope,omitempty"`
	RefID      string      `json:"ref_id,omitempty"`
	Amount     uint64      `json:"amount"`
	Consumed   uint64      `json:"consumed"`
	Released   uint64      `json:"released"`
	PrevHash   Hash        `json:"prev_hash"`
	StateRoot  Hash        `json:"state_root"`
}

// Canonical encodes r deterministically for hashing and Ed25519 signing.
func (r ScopeReceipt) Canonical() []byte {
	var b encoder
	b.u64(r.Seq)
	b.hash(r.NetworkID)
	b.hash(r.ResourceID)
	b.str(string(r.Action))
	b.str(r.FromScope)
	b.str(r.ToScope)
	b.str(r.RefID)
	b.u64(r.Amount)
	b.u64(r.Consumed)
	b.u64(r.Released)
	b.hash(r.PrevHash)
	b.hash(r.StateRoot)
	return b.Bytes()
}

// Hash returns the domain-separated Keccak-256 digest of r.
func (r ScopeReceipt) Hash() Hash {
	return nexum.ChargeDigest(scopeReceiptDomain, r.Canonical())
}

// SignedScopeReceipt binds a ScopeReceipt to an Ed25519 signature.
type SignedScopeReceipt struct {
	Receipt   ScopeReceipt `json:"receipt"`
	Signer    Party        `json:"signer,omitempty"`
	Signature []byte       `json:"signature,omitempty"`
}

// SignScopeReceipt signs r under scopeReceiptDomain using key.
func SignScopeReceipt(r ScopeReceipt, key ed25519.PrivateKey) (SignedScopeReceipt, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedScopeReceipt{}, ErrChargeSignature
	}
	pub := key.Public().(ed25519.PublicKey)
	digest := r.Hash()
	sig := ed25519.Sign(key, digest[:])
	return SignedScopeReceipt{
		Receipt:   r,
		Signer:    ChargeParty(pub),
		Signature: sig,
	}, nil
}

// VerifySignedScopeReceipt checks that sr carries a valid Ed25519 signature by
// pub over sr.Receipt.Hash().
func VerifySignedScopeReceipt(sr SignedScopeReceipt, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize || len(sr.Signature) != ed25519.SignatureSize {
		return ErrChargeSignature
	}
	if sr.Signer != ChargeParty(pub) {
		return ErrChargeSignature
	}
	digest := sr.Receipt.Hash()
	if !ed25519.Verify(pub, digest[:], sr.Signature) {
		return ErrChargeSignature
	}
	return nil
}

// VerifyBudgetGrantConservation verifies that all grants are bounded and that
// sum(grants) <= rootMax without overflow.
func VerifyBudgetGrantConservation(rootMax uint64, grants []BudgetGrant) error {
	if rootMax > MaxChargeAmount {
		return ErrChargeAmount
	}
	var sum uint64
	for _, g := range grants {
		if g.Amount > MaxChargeAmount {
			return ErrChargeAmount
		}
		next, carry := bits.Add64(sum, g.Amount, 0)
		if carry != 0 || next > MaxChargeAmount {
			return ErrChargeAmount
		}
		sum = next
	}
	if sum > rootMax {
		return fmt.Errorf("%w: child grants %d exceed root max %d", ErrConservation, sum, rootMax)
	}
	return nil
}

// ScopeSnapshot is a deep-copied, concurrency-safe view of a ScopeLedger.
type ScopeSnapshot struct {
	RootScope    string                      `json:"root_scope"`
	RootMax      uint64                      `json:"root_max"`
	NetworkID    Hash                        `json:"network_id"`
	ResourceID   Hash                        `json:"resource_id"`
	Seq          uint64                      `json:"seq"`
	ReceiptHead  Hash                        `json:"receipt_head"`
	StateRoot    Hash                        `json:"state_root"`
	Scopes       map[string]ScopeAccount     `json:"scopes"`
	Reservations map[string]ScopeReservation `json:"reservations"`
}

// ScopeLedger enforces exact conservation across hierarchical budget scopes
// (sum of Available + Reserved + Spent across all scopes == RootMax, and sum of
// child scope allocations <= RootMax) with hash-chained, optionally Ed25519-
// signed receipts for Reserve, Commit, Release, Transfer, and Reclaim.
type ScopeLedger struct {
	mu           sync.Mutex
	rootScope    string
	rootMax      uint64
	networkID    Hash
	resourceID   Hash
	seq          uint64
	receiptHead  Hash
	scopes       map[string]ScopeAccount
	reservations map[string]ScopeReservation
	receipts     []SignedScopeReceipt
}

// NewScopeLedger constructs a deterministic scope-budget ledger rooted at
// rootScope with exact total supply maxTokens (1..MaxChargeAmount).
func NewScopeLedger(rootScope string, maxTokens uint64, networkID, resourceID Hash) (*ScopeLedger, error) {
	if rootScope == "" {
		return nil, ErrScopeInvalid
	}
	if maxTokens == 0 || maxTokens > MaxChargeAmount {
		return nil, ErrChargeAmount
	}
	return &ScopeLedger{
		rootScope:  rootScope,
		rootMax:    maxTokens,
		networkID:  networkID,
		resourceID: resourceID,
		scopes: map[string]ScopeAccount{
			rootScope: {Scope: rootScope, Available: maxTokens},
		},
		reservations: map[string]ScopeReservation{},
	}, nil
}

func validateOptionalSigner(key ed25519.PrivateKey) error {
	if key != nil && len(key) != ed25519.PrivateKeySize {
		return ErrChargeSignature
	}
	return nil
}

func (l *ScopeLedger) stateRootLocked() Hash {
	var b encoder
	b.hash(l.networkID)
	b.hash(l.resourceID)
	b.str(l.rootScope)
	b.u64(l.rootMax)
	b.u64(l.seq)
	b.u32(uint32(len(l.scopes)))
	for _, k := range sorted(l.scopes) {
		a := l.scopes[k]
		b.str(a.Scope)
		b.u64(a.Available)
		b.u64(a.Reserved)
		b.u64(a.Spent)
		b.u64(a.Revision)
	}
	b.u32(uint32(len(l.reservations)))
	for _, k := range sorted(l.reservations) {
		r := l.reservations[k]
		b.str(r.ID)
		b.str(r.Scope)
		b.u64(r.Amount)
	}
	return nexum.ChargeDigest(scopeStateDomain, b.Bytes())
}

func (l *ScopeLedger) finalizeReceiptLocked(r ScopeReceipt, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	l.seq++
	r.Seq = l.seq
	r.NetworkID = l.networkID
	r.ResourceID = l.resourceID
	r.PrevHash = l.receiptHead
	r.StateRoot = l.stateRootLocked()

	var sr SignedScopeReceipt
	if signer != nil {
		var err error
		sr, err = SignScopeReceipt(r, signer)
		if err != nil {
			l.seq--
			return SignedScopeReceipt{}, err
		}
	} else {
		sr = SignedScopeReceipt{Receipt: r}
	}
	l.receiptHead = r.Hash()
	l.receipts = append(l.receipts, sr)
	return sr, nil
}

// Reserve locks amount from scope's Available balance under reservationID.
func (l *ScopeLedger) Reserve(scope, reservationID string, amount uint64, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	if scope == "" || reservationID == "" {
		return SignedScopeReceipt{}, ErrScopeInvalid
	}
	if amount == 0 || amount > MaxChargeAmount {
		return SignedScopeReceipt{}, ErrChargeAmount
	}
	if err := validateOptionalSigner(signer); err != nil {
		return SignedScopeReceipt{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.reservations[reservationID]; exists {
		return SignedScopeReceipt{}, ErrReservationExists
	}
	acct, ok := l.scopes[scope]
	if !ok {
		return SignedScopeReceipt{}, ErrScopeUnknown
	}
	if acct.Available < amount {
		return SignedScopeReceipt{}, ErrBudgetCapacity
	}
	acct.Available -= amount
	acct.Reserved += amount
	acct.Revision++
	l.scopes[scope] = acct
	l.reservations[reservationID] = ScopeReservation{ID: reservationID, Scope: scope, Amount: amount}

	return l.finalizeReceiptLocked(ScopeReceipt{
		Action:    ScopeReserve,
		FromScope: scope,
		RefID:     reservationID,
		Amount:    amount,
	}, signer)
}

// Commit settles an active reservation: consumed <= reserved is charged to Spent,
// and reserved - consumed is returned immediately to the scope's Available balance.
func (l *ScopeLedger) Commit(reservationID string, consumed uint64, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	if reservationID == "" {
		return SignedScopeReceipt{}, ErrScopeInvalid
	}
	if consumed > MaxChargeAmount {
		return SignedScopeReceipt{}, ErrChargeAmount
	}
	if err := validateOptionalSigner(signer); err != nil {
		return SignedScopeReceipt{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	res, ok := l.reservations[reservationID]
	if !ok {
		return SignedScopeReceipt{}, ErrReservationNotFnd
	}
	if consumed > res.Amount {
		return SignedScopeReceipt{}, ErrChargeAmount
	}
	released := res.Amount - consumed
	acct, ok := l.scopes[res.Scope]
	if !ok || acct.Reserved < res.Amount {
		return SignedScopeReceipt{}, ErrConservation
	}
	acct.Reserved -= res.Amount
	acct.Spent += consumed
	acct.Available += released
	acct.Revision++
	l.scopes[res.Scope] = acct
	delete(l.reservations, reservationID)

	return l.finalizeReceiptLocked(ScopeReceipt{
		Action:    ScopeCommit,
		FromScope: res.Scope,
		RefID:     reservationID,
		Amount:    res.Amount,
		Consumed:  consumed,
		Released:  released,
	}, signer)
}

// Release cancels an active reservation, returning 100% of its reserved amount to
// the scope's Available balance.
func (l *ScopeLedger) Release(reservationID string, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	if reservationID == "" {
		return SignedScopeReceipt{}, ErrScopeInvalid
	}
	if err := validateOptionalSigner(signer); err != nil {
		return SignedScopeReceipt{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	res, ok := l.reservations[reservationID]
	if !ok {
		return SignedScopeReceipt{}, ErrReservationNotFnd
	}
	acct, ok := l.scopes[res.Scope]
	if !ok || acct.Reserved < res.Amount {
		return SignedScopeReceipt{}, ErrConservation
	}
	acct.Reserved -= res.Amount
	acct.Available += res.Amount
	acct.Revision++
	l.scopes[res.Scope] = acct
	delete(l.reservations, reservationID)

	return l.finalizeReceiptLocked(ScopeReceipt{
		Action:    ScopeRelease,
		FromScope: res.Scope,
		RefID:     reservationID,
		Amount:    res.Amount,
		Released:  res.Amount,
	}, signer)
}

// Transfer moves available budget from fromScope to toScope (creating toScope
// if not yet present), preserving exact root conservation and child-grant bounds.
func (l *ScopeLedger) Transfer(fromScope, toScope string, amount uint64, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	return l.move(ScopeTransfer, fromScope, toScope, amount, signer)
}

// Reclaim moves unused Available budget from fromScope back to toScope (e.g.,
// from a completed or pruned child swarm back to its parent/root pool).
func (l *ScopeLedger) Reclaim(fromScope, toScope string, amount uint64, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	return l.move(ScopeReclaim, fromScope, toScope, amount, signer)
}

// ReclaimAll reclaims all remaining Available budget from fromScope back to toScope.
// Returns ErrBudgetCapacity if fromScope has zero available budget.
func (l *ScopeLedger) ReclaimAll(fromScope, toScope string, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	if fromScope == "" || toScope == "" || fromScope == toScope {
		return SignedScopeReceipt{}, ErrScopeInvalid
	}
	if err := validateOptionalSigner(signer); err != nil {
		return SignedScopeReceipt{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	src, ok := l.scopes[fromScope]
	if !ok {
		return SignedScopeReceipt{}, ErrScopeUnknown
	}
	if src.Available == 0 {
		return SignedScopeReceipt{}, ErrBudgetCapacity
	}
	return l.moveLocked(ScopeReclaim, fromScope, toScope, src.Available, signer)
}

func (l *ScopeLedger) move(action ScopeAction, fromScope, toScope string, amount uint64, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	if fromScope == "" || toScope == "" || fromScope == toScope {
		return SignedScopeReceipt{}, ErrScopeInvalid
	}
	if amount == 0 || amount > MaxChargeAmount {
		return SignedScopeReceipt{}, ErrChargeAmount
	}
	if err := validateOptionalSigner(signer); err != nil {
		return SignedScopeReceipt{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.moveLocked(action, fromScope, toScope, amount, signer)
}

func (l *ScopeLedger) moveLocked(action ScopeAction, fromScope, toScope string, amount uint64, signer ed25519.PrivateKey) (SignedScopeReceipt, error) {
	src, ok := l.scopes[fromScope]
	if !ok {
		return SignedScopeReceipt{}, ErrScopeUnknown
	}
	if src.Available < amount {
		return SignedScopeReceipt{}, ErrBudgetCapacity
	}
	dst, ok := l.scopes[toScope]
	if !ok {
		if action == ScopeReclaim {
			return SignedScopeReceipt{}, ErrScopeUnknown
		}
		dst = ScopeAccount{Scope: toScope}
	}
	if dst.Available > MaxChargeAmount-amount {
		return SignedScopeReceipt{}, ErrChargeAmount
	}
	src.Available -= amount
	src.Revision++
	dst.Available += amount
	dst.Revision++
	l.scopes[fromScope] = src
	l.scopes[toScope] = dst

	return l.finalizeReceiptLocked(ScopeReceipt{
		Action:    action,
		FromScope: fromScope,
		ToScope:   toScope,
		Amount:    amount,
	}, signer)
}

// ScopeBalance returns a snapshot of one scope's account.
func (l *ScopeLedger) ScopeBalance(scope string) (ScopeAccount, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.scopes[scope]
	return a, ok
}

// ChildGrantsTotal returns sum(Available + Reserved + Spent) across all non-root
// scopes. Under conservation this is always <= RootMax.
func (l *ScopeLedger) ChildGrantsTotal() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	var sum uint64
	for name, a := range l.scopes {
		if name == l.rootScope {
			continue
		}
		tot, err := a.Total()
		if err != nil {
			return MaxChargeAmount
		}
		sum += tot
	}
	return sum
}

// VerifyConservation checks all conservation invariants:
//  1. Active reservation totals match each scope's Reserved balance.
//  2. sum_all_scopes(Available + Reserved + Spent) == RootMax.
//  3. sum_child_scopes(Available + Reserved + Spent) <= RootMax.
func (l *ScopeLedger) VerifyConservation() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	resByScope := make(map[string]uint64, len(l.scopes))
	for _, r := range l.reservations {
		if r.Amount == 0 || r.Amount > MaxChargeAmount {
			return ErrConservation
		}
		if _, ok := l.scopes[r.Scope]; !ok {
			return ErrConservation
		}
		next, carry := bits.Add64(resByScope[r.Scope], r.Amount, 0)
		if carry != 0 || next > MaxChargeAmount {
			return ErrConservation
		}
		resByScope[r.Scope] = next
	}
	var total, childTotal uint64
	for name, a := range l.scopes {
		if name != a.Scope {
			return ErrConservation
		}
		if a.Reserved != resByScope[name] {
			return fmt.Errorf("%w: scope %q reserved %d != active reservations %d", ErrConservation, name, a.Reserved, resByScope[name])
		}
		acctTotal, err := a.Total()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrConservation, err)
		}
		next, carry := bits.Add64(total, acctTotal, 0)
		if carry != 0 || next > MaxChargeAmount {
			return ErrConservation
		}
		total = next
		if name != l.rootScope {
			cNext, cCarry := bits.Add64(childTotal, acctTotal, 0)
			if cCarry != 0 || cNext > MaxChargeAmount {
				return ErrConservation
			}
			childTotal = cNext
		}
	}
	if total != l.rootMax {
		return fmt.Errorf("%w: total supply %d != root max %d", ErrConservation, total, l.rootMax)
	}
	if childTotal > l.rootMax {
		return fmt.Errorf("%w: child grants %d > root max %d", ErrConservation, childTotal, l.rootMax)
	}
	return nil
}

// VerifyReceiptChain validates the append-only receipt hash chain from sequence 1
// to head. If pub is non-nil, every receipt must also carry a valid Ed25519
// signature from pub.
func (l *ScopeLedger) VerifyReceiptChain(pub ed25519.PublicKey) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var prev Hash
	for i, sr := range l.receipts {
		wantSeq := uint64(i + 1)
		if sr.Receipt.Seq != wantSeq {
			return fmt.Errorf("%w: receipt seq %d want %d", ErrHistory, sr.Receipt.Seq, wantSeq)
		}
		if sr.Receipt.PrevHash != prev {
			return fmt.Errorf("%w: broken receipt chain at seq %d", ErrHistory, wantSeq)
		}
		if pub != nil {
			if err := VerifySignedScopeReceipt(sr, pub); err != nil {
				return err
			}
		} else if len(sr.Signature) > 0 {
			pk, err := hex.DecodeString(string(sr.Signer))
			if err != nil || len(pk) != ed25519.PublicKeySize {
				return ErrChargeSignature
			}
			if err := VerifySignedScopeReceipt(sr, ed25519.PublicKey(pk)); err != nil {
				return err
			}
		}
		prev = sr.Receipt.Hash()
	}
	if prev != l.receiptHead {
		return fmt.Errorf("%w: receipt head mismatch", ErrHistory)
	}
	return nil
}

// Snapshot returns a deep copy of the current ScopeLedger state.
func (l *ScopeLedger) Snapshot() ScopeSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	scopes := make(map[string]ScopeAccount, len(l.scopes))
	for k, v := range l.scopes {
		scopes[k] = v
	}
	reservations := make(map[string]ScopeReservation, len(l.reservations))
	for k, v := range l.reservations {
		reservations[k] = v
	}
	return ScopeSnapshot{
		RootScope:    l.rootScope,
		RootMax:      l.rootMax,
		NetworkID:    l.networkID,
		ResourceID:   l.resourceID,
		Seq:          l.seq,
		ReceiptHead:  l.receiptHead,
		StateRoot:    l.stateRootLocked(),
		Scopes:       scopes,
		Reservations: reservations,
	}
}

// Receipts returns a deep-copied slice of all emitted receipts in sequence order.
func (l *ScopeLedger) Receipts() []SignedScopeReceipt {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]SignedScopeReceipt, len(l.receipts))
	for i, sr := range l.receipts {
		sr.Signature = append([]byte(nil), sr.Signature...)
		out[i] = sr
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Receipt.Seq < out[j].Receipt.Seq })
	return out
}
