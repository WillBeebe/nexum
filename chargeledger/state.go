// Package chargeledger implements the single-writer, plaintext resource
// reference host and deterministic budget-conservation ledger. It is not a
// confidential resource scheduler or fleet consensus.
package chargeledger

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/WillBeebe/nexum/v3/internal/nexum"
)

// Re-exported charge protocol types, constants, errors, and helpers so external
// modules importing github.com/WillBeebe/nexum/v3/chargeledger do not need to
// import internal/nexum.
type (
	Hash          = nexum.ChargeHash
	Party         = nexum.Party
	Charge        = nexum.Charge
	ChargeTerms   = nexum.ChargeTerms
	ChargeCommand = nexum.ChargeCommand
	ChargeMode    = nexum.ChargeMode
	UsagePolicy   = nexum.UsagePolicy
	ChargeAction  = nexum.ChargeAction
	ChargeStatus  = nexum.ChargeStatus
)

const (
	ChargeVersion         = nexum.ChargeVersion
	MaxChargeAmount       = nexum.MaxChargeAmount
	MaxChargeCommandBytes = nexum.MaxChargeCommandBytes

	ChargeFixed    = nexum.ChargeFixed
	ChargeVariable = nexum.ChargeVariable

	WorkerMetered     = nexum.WorkerMetered
	RequesterApproved = nexum.RequesterApproved

	ChargeAuthorize = nexum.ChargeAuthorize
	ChargeConsume   = nexum.ChargeConsume
	ChargeReject    = nexum.ChargeReject
	ChargeExpire    = nexum.ChargeExpire

	ChargeReserved = nexum.ChargeReserved
	ChargeSettled  = nexum.ChargeSettled
	ChargeReleased = nexum.ChargeReleased
)

// ChargeParty derives a self-certifying Ed25519 party identifier.
func ChargeParty(key ed25519.PublicKey) Party { return nexum.ChargeParty(key) }

// ChargeDigest computes the domain-separated Keccak-256 digest used by chargeledger.
func ChargeDigest(domain string, data []byte) Hash { return nexum.ChargeDigest(domain, data) }

var (
	ErrBudgetCapacity = errors.New("charge: insufficient resource budget")
	ErrResource       = errors.New("charge: resource mismatch")
	ErrRequest        = errors.New("charge: request conflict")
	ErrCapacity       = errors.New("charge: capacity exceeded")
	ErrHistory        = errors.New("charge: invalid committed history")

	ErrChargeTerms        = nexum.ErrChargeTerms
	ErrChargeSignature    = nexum.ErrChargeSignature
	ErrChargeAmount       = nexum.ErrChargeAmount
	ErrChargeExpired      = nexum.ErrChargeExpired
	ErrChargeClosed       = nexum.ErrChargeClosed
	ErrChargeRevision     = nexum.ErrChargeRevision
	ErrChargeVersion      = nexum.ErrChargeVersion
	ErrChargeEncoding     = nexum.ErrChargeEncoding
	ErrChargeConfidential = nexum.ErrChargeConfidential
	ErrWrongParty         = nexum.ErrWrongParty
	ErrSameParty          = nexum.ErrSameParty
)

type Resource struct {
	ID         Hash
	Definition string
}
type BudgetGrant struct {
	ResourceID Hash
	Party      nexum.Party
	Amount     uint64
}
type Genesis struct {
	Version              uint32
	NetworkID            Hash
	Resources            []Resource
	Grants               []BudgetGrant
	MaxLive, MaxCommands uint32
	Difficulty           int
}
type BudgetAccount struct {
	ResourceID          Hash
	Party               nexum.Party
	Available, Revision uint64
}
type Request struct {
	Digest Hash
	Height uint64
	Index  uint32
}
type State struct {
	Height      uint64
	Budgets     map[string]BudgetAccount
	Charges     map[string]nexum.Charge
	Requests    map[string]Request
	GenesisHash Hash
}
type Receipt struct {
	ChargeID                          Hash
	Action                            nexum.ChargeAction
	Actor                             nexum.Party
	Height                            uint64
	Index                             uint32
	BeforeRevision, AfterRevision     uint64
	Status                            nexum.ChargeStatus
	Consumed, Released                uint64
	CommandDigest, Evidence, Previous Hash
}

func (r Receipt) Canonical() []byte {
	var b encoder
	b.hash(r.ChargeID)
	b.u8(uint8(r.Action))
	b.str(string(r.Actor))
	b.u64(r.Height)
	b.u32(r.Index)
	b.u64(r.BeforeRevision)
	b.u64(r.AfterRevision)
	b.u8(uint8(r.Status))
	b.u64(r.Consumed)
	b.u64(r.Released)
	b.hash(r.CommandDigest)
	b.hash(r.Evidence)
	b.hash(r.Previous)
	return b.Bytes()
}
func (r Receipt) Hash() Hash                          { return nexum.ChargeDigest("nexum/charge/receipt/v1", r.Canonical()) }
func id(h Hash) string                                { return hex.EncodeToString(h[:]) }
func accountKey(u Hash, p nexum.Party) string         { return id(u) + ":" + string(p) }
func requestKey(n Hash, p nexum.Party, r Hash) string { return id(n) + ":" + string(p) + ":" + id(r) }
func sorted[T any](m map[string]T) []string {
	k := make([]string, 0, len(m))
	for v := range m {
		k = append(k, v)
	}
	sort.Strings(k)
	return k
}

type encoder struct{ bytes.Buffer }

func (b *encoder) u8(v uint8)    { b.WriteByte(v) }
func (b *encoder) u32(v uint32)  { binary.Write(&b.Buffer, binary.BigEndian, v) }
func (b *encoder) u64(v uint64)  { binary.Write(&b.Buffer, binary.BigEndian, v) }
func (b *encoder) hash(v Hash)   { b.Write(v[:]) }
func (b *encoder) blob(v []byte) { b.u32(uint32(len(v))); b.Write(v) }
func (b *encoder) str(v string)  { b.blob([]byte(v)) }
func (b *encoder) optional(v *uint64) {
	if v == nil {
		b.u8(0)
	} else {
		b.u8(1)
		b.u64(*v)
	}
}

func (g Genesis) canonical() []byte {
	var b encoder
	b.u32(g.Version)
	b.hash(g.NetworkID)
	b.u32(g.MaxLive)
	b.u32(g.MaxCommands)
	b.u32(uint32(g.Difficulty))
	units := append([]Resource(nil), g.Resources...)
	sort.Slice(units, func(i, j int) bool { return id(units[i].ID) < id(units[j].ID) })
	b.u32(uint32(len(units)))
	for _, u := range units {
		b.hash(u.ID)
		b.str(u.Definition)
	}
	as := append([]BudgetGrant(nil), g.Grants...)
	sort.Slice(as, func(i, j int) bool {
		return accountKey(as[i].ResourceID, as[i].Party) < accountKey(as[j].ResourceID, as[j].Party)
	})
	b.u32(uint32(len(as)))
	for _, a := range as {
		b.hash(a.ResourceID)
		b.str(string(a.Party))
		b.u64(a.Amount)
	}
	return b.Bytes()
}
func (g Genesis) Hash() Hash { return nexum.ChargeDigest("nexum/charge/genesis/v1", g.canonical()) }
func NewState(g Genesis) (*State, error) {
	if g.Version != nexum.ChargeVersion {
		return nil, nexum.ErrChargeVersion
	}
	if g.NetworkID == (Hash{}) || g.MaxLive == 0 || g.MaxLive > 1024 || g.MaxCommands == 0 || g.MaxCommands > 128 || g.Difficulty < 0 || g.Difficulty > 16 || len(g.Resources) == 0 || len(g.Resources) > 128 || len(g.Grants) > 4096 {
		return nil, nexum.ErrChargeTerms
	}
	units := map[Hash]bool{}
	totals := map[Hash]uint64{}
	for _, u := range g.Resources {
		if u.ID == (Hash{}) || u.Definition == "" || len(u.Definition) > 256 || units[u.ID] {
			return nil, nexum.ErrChargeTerms
		}
		units[u.ID] = true
	}
	s := &State{Budgets: map[string]BudgetAccount{}, Charges: map[string]nexum.Charge{}, Requests: map[string]Request{}, GenesisHash: g.Hash()}
	for _, a := range g.Grants {
		pk, e := hex.DecodeString(string(a.Party))
		if e != nil || len(pk) != 32 || nexum.ChargeParty(pk) != a.Party {
			return nil, nexum.ErrWrongParty
		}
		if !units[a.ResourceID] {
			return nil, ErrResource
		}
		if a.Amount > nexum.MaxChargeAmount || totals[a.ResourceID] > nexum.MaxChargeAmount-a.Amount {
			return nil, nexum.ErrChargeAmount
		}
		k := accountKey(a.ResourceID, a.Party)
		if _, ok := s.Budgets[k]; ok {
			return nil, nexum.ErrChargeTerms
		}
		s.Budgets[k] = BudgetAccount{ResourceID: a.ResourceID, Party: a.Party, Available: a.Amount}
		totals[a.ResourceID] += a.Amount
	}
	return s, nil
}
func (s *State) clone() *State {
	if s == nil {
		return nil
	}
	n := &State{Height: s.Height, GenesisHash: s.GenesisHash, Budgets: map[string]BudgetAccount{}, Charges: map[string]nexum.Charge{}, Requests: map[string]Request{}}
	for k, v := range s.Budgets {
		n.Budgets[k] = v
	}
	for k, v := range s.Charges {
		if v.Consumed != nil {
			x := *v.Consumed
			v.Consumed = &x
		}
		if v.Released != nil {
			x := *v.Released
			v.Released = &x
		}
		n.Charges[k] = v
	}
	for k, v := range s.Requests {
		n.Requests[k] = v
	}
	return n
}

// Root is a sorted, length-delimited flat state commitment under domain
// nexum/charge/state/v1. This reference profile deliberately does not expose
// partial Merkle proofs. Malformed charges or nil states return an error
// before any byte of them is hashed.
func (s *State) Root() (Hash, error) {
	if err := s.ValidateCharges(); err != nil {
		return Hash{}, err
	}
	return s.commitment(), nil
}

// Commitment hashes validated state and is an alias for Root.
func (s *State) Commitment() (Hash, error) {
	return s.Root()
}
func (s *State) commitment() Hash {
	var b encoder
	b.hash(s.GenesisHash)
	b.u64(s.Height)
	b.u32(uint32(len(s.Budgets)))
	for _, k := range sorted(s.Budgets) {
		a := s.Budgets[k]
		b.str(k)
		b.hash(a.ResourceID)
		b.str(string(a.Party))
		b.u64(a.Available)
		b.u64(a.Revision)
	}
	b.u32(uint32(len(s.Charges)))
	for _, k := range sorted(s.Charges) {
		c := s.Charges[k]
		b.str(k)
		b.blob(c.Terms.Canonical())
		b.u8(uint8(c.Status))
		b.u64(c.Revision)
		b.u64(c.ReservedAtHeight)
		b.u64(c.ClosedAtHeight)
		b.optional(c.Consumed)
		b.optional(c.Released)
		b.u8(uint8(c.CloseReason))
		b.hash(c.ReceiptHead)
	}
	b.u32(uint32(len(s.Requests)))
	for _, k := range sorted(s.Requests) {
		r := s.Requests[k]
		b.str(k)
		b.hash(r.Digest)
		b.u64(r.Height)
		b.u32(r.Index)
	}
	return nexum.ChargeDigest("nexum/charge/state/v1", b.Bytes())
}

// ValidateCharges checks closure, identity and authoritative height. A due
// reservation is not a legal persisted state; expiry is applied before commands.
func (s *State) ValidateCharges() error {
	if s == nil {
		return ErrHistory
	}
	for k, a := range s.Budgets {
		if k != accountKey(a.ResourceID, a.Party) {
			return fmt.Errorf("%w: budget owner", ErrHistory)
		}
		if a.Available > nexum.MaxChargeAmount {
			return nexum.ErrChargeAmount
		}
	}
	for k, c := range s.Charges {
		if err := c.Validate(); err != nil {
			return err
		}
		if k != id(c.Terms.ID()) {
			return fmt.Errorf("%w: charge identity", ErrHistory)
		}
		if c.ReservedAtHeight > s.Height {
			return fmt.Errorf("%w: reserve height", ErrHistory)
		}
		if c.Status == nexum.ChargeReserved {
			if s.Height >= c.Terms.ExpiresAtHeight {
				return fmt.Errorf("%w: due reservation", ErrHistory)
			}
			continue
		}
		if c.ClosedAtHeight > s.Height {
			return fmt.Errorf("%w: close height", ErrHistory)
		}
	}
	return nil
}
func (s *State) AvailableBudget(unit Hash, party nexum.Party) uint64 {
	if s == nil {
		return 0
	}
	return s.Budgets[accountKey(unit, party)].Available
}

// ValidatedAvailableBudget returns the party's available resource budget after
// validating state closure, map identity, and authoritative height.
func (s *State) ValidatedAvailableBudget(unit Hash, party nexum.Party) (uint64, error) {
	if err := s.ValidateCharges(); err != nil {
		return 0, err
	}
	return s.Budgets[accountKey(unit, party)].Available, nil
}

// WorkerUsage attributes validated settled consumption for one worker and
// resource. It checks state closure, map identity, authoritative height, and
// MaxChargeAmount overflow before returning. It grants no scheduling authority.
// Malformed charges or nil states return an error rather than zero usage.
func (s *State) WorkerUsage(resource Hash, worker nexum.Party) (uint64, error) {
	if err := s.ValidateCharges(); err != nil {
		return 0, err
	}
	var used uint64
	for _, c := range s.Charges {
		if c.Status != nexum.ChargeSettled || c.Terms.ResourceID != resource || c.Terms.Worker != worker {
			continue
		}
		consumed, _, err := c.TerminalUsage()
		if err != nil {
			return 0, err
		}
		if consumed > nexum.MaxChargeAmount || used > nexum.MaxChargeAmount-consumed {
			return 0, nexum.ErrChargeAmount
		}
		used += consumed
	}
	return used, nil
}

// ValidatedWorkerUsage is a non-panicking alias for WorkerUsage.
func (s *State) ValidatedWorkerUsage(resource Hash, worker nexum.Party) (uint64, error) {
	return s.WorkerUsage(resource, worker)
}
func (s *State) Charge(chargeID Hash) (nexum.Charge, bool) {
	if s == nil {
		return nexum.Charge{}, false
	}
	c, ok := s.Charges[id(chargeID)]
	if !ok {
		return nexum.Charge{}, false
	}
	if c.Consumed != nil {
		x := *c.Consumed
		c.Consumed = &x
	}
	if c.Released != nil {
		x := *c.Released
		c.Released = &x
	}
	return c, true
}
func (s *State) adjustBudget(unit Hash, party nexum.Party, amount uint64, debit bool) error {
	if s == nil {
		return ErrHistory
	}
	if s.Budgets == nil {
		s.Budgets = map[string]BudgetAccount{}
	}
	k := accountKey(unit, party)
	a := s.Budgets[k]
	a.ResourceID = unit
	a.Party = party
	if a.Revision == ^uint64(0) {
		return nexum.ErrChargeRevision
	}
	if debit {
		if a.Available < amount {
			return ErrBudgetCapacity
		}
		a.Available -= amount
	} else {
		if amount > nexum.MaxChargeAmount || a.Available > nexum.MaxChargeAmount-amount {
			return nexum.ErrChargeAmount
		}
		a.Available += amount
	}
	a.Revision++
	s.Budgets[k] = a
	return nil
}
func (s *State) conservation(g Genesis) error {
	if s == nil {
		return ErrHistory
	}
	want := map[Hash]uint64{}
	got := map[Hash]uint64{}
	wantOwner := map[string]uint64{}
	gotOwner := map[string]uint64{}
	units := map[Hash]bool{}
	for _, u := range g.Resources {
		units[u.ID] = true
	}
	for _, a := range g.Grants {
		if !units[a.ResourceID] || a.Amount > nexum.MaxChargeAmount || want[a.ResourceID] > nexum.MaxChargeAmount-a.Amount {
			return ErrHistory
		}
		ownerKey := accountKey(a.ResourceID, a.Party)
		if wantOwner[ownerKey] > nexum.MaxChargeAmount-a.Amount {
			return ErrHistory
		}
		want[a.ResourceID] += a.Amount
		wantOwner[ownerKey] += a.Amount
	}
	addOwner := func(resource Hash, party nexum.Party, amount uint64) error {
		key := accountKey(resource, party)
		if amount > nexum.MaxChargeAmount || gotOwner[key] > nexum.MaxChargeAmount-amount {
			return ErrHistory
		}
		gotOwner[key] += amount
		return nil
	}
	add := func(u Hash, n uint64) error {
		if !units[u] || n > nexum.MaxChargeAmount || got[u] > nexum.MaxChargeAmount-n {
			return ErrHistory
		}
		got[u] += n
		return nil
	}
	for _, a := range s.Budgets {
		if err := addOwner(a.ResourceID, a.Party, a.Available); err != nil {
			return err
		}
		if err := add(a.ResourceID, a.Available); err != nil {
			return err
		}
	}
	for _, c := range s.Charges {
		if err := c.Validate(); err != nil {
			return err
		}
		// Released quantity is already back in the requester's available
		// balance. Consumed stays attributed to that requester. A worker's
		// performed usage is not an allowance.
		var amount uint64
		if c.Status == nexum.ChargeReserved {
			amount = c.Terms.MaxAmount
		} else {
			consumed, _, err := c.TerminalUsage()
			if err != nil {
				return err
			}
			amount = consumed
		}
		if err := addOwner(c.Terms.ResourceID, c.Terms.Requester, amount); err != nil {
			return err
		}
		if err := add(c.Terms.ResourceID, amount); err != nil {
			return err
		}
	}
	for u := range units {
		if got[u] != want[u] {
			return fmt.Errorf("%w: resource accounting", ErrHistory)
		}
	}
	for key, amount := range wantOwner {
		if gotOwner[key] != amount {
			return fmt.Errorf("%w: requester budget ownership", ErrHistory)
		}
	}
	for key, amount := range gotOwner {
		if wantOwner[key] != amount {
			return fmt.Errorf("%w: ungranted resource allowance", ErrHistory)
		}
	}
	return nil
}
