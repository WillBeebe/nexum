package chargeledger

import (
	"bytes"
	"fmt"
	"reflect"

	"github.com/WillBeebe/nexum/v2/internal/l2"
	"github.com/WillBeebe/nexum/v2/internal/nexum"
	"github.com/WillBeebe/nexum/v2/internal/pow"
)

// ChargeHeader and SealHeader alias the internal batch header and PoW seal
// types so external consumers can inspect Batch without importing internal/.
type (
	ChargeHeader = l2.ChargeHeader
	SealHeader   = pow.Header
)

type Batch struct {
	Header   l2.ChargeHeader
	Seal     pow.Header
	Commands [][]byte
	Receipts []Receipt
}
type History struct {
	Genesis Genesis
	Batches []Batch
}
type Result struct {
	Height               uint64
	Index                uint32
	Receipt              Receipt
	StateRoot, BatchHash Hash
}

func batchHash(b Batch) Hash { var out Hash; copy(out[:], b.Seal.Hash()); return out }
func operationsRoot(commands [][]byte) Hash {
	var b encoder
	b.u32(uint32(len(commands)))
	for _, c := range commands {
		b.blob(c)
	}
	return nexum.ChargeDigest("nexum/charge/operations/v1", b.Bytes())
}
func receiptsRoot(receipts []Receipt) Hash {
	var b encoder
	b.u32(uint32(len(receipts)))
	for _, r := range receipts {
		b.blob(r.Canonical())
	}
	return nexum.ChargeDigest("nexum/charge/receipts/v1", b.Bytes())
}

func (s *State) authenticate(c nexum.ChargeCommand) (nexum.Party, error) {
	if s == nil {
		return "", ErrHistory
	}
	if c.NetworkID == (Hash{}) {
		return "", nexum.ErrChargeTerms
	}
	if c.Action == nexum.ChargeAuthorize && c.Terms != nil {
		return c.Authenticate(*c.Terms)
	}
	prior, ok := s.Charges[id(c.ChargeID)]
	if !ok {
		return "", nexum.ErrChargeTerms
	}
	return c.Authenticate(prior.Terms)
}
func (s *State) cached(c nexum.ChargeCommand) (Request, bool, error) {
	if s == nil {
		return Request{}, false, ErrHistory
	}
	actor, err := s.authenticate(c)
	if err != nil {
		return Request{}, false, err
	}
	r, ok := s.Requests[requestKey(c.NetworkID, actor, c.RequestID)]
	if ok && r.Digest != c.Digest() {
		return Request{}, false, ErrRequest
	}
	return r, ok, nil
}
func expiryFirst(receipts []Receipt) error {
	user := false
	var height uint64
	for i, r := range receipts {
		if i == 0 {
			height = r.Height
		} else if r.Height != height {
			return fmt.Errorf("%w: mixed receipt height", ErrHistory)
		}
		if r.Action == nexum.ChargeExpire {
			if user {
				return fmt.Errorf("%w: expiry after command", ErrHistory)
			}
			continue
		}
		user = true
	}
	return nil
}
func transition(g Genesis, prior *State, commands [][]byte) (*State, []Receipt, error) {
	if prior == nil || len(commands) > int(g.MaxCommands) {
		if prior == nil {
			return nil, nil, ErrHistory
		}
		return nil, nil, ErrCapacity
	}
	if prior.Height == ^uint64(0) {
		return nil, nil, ErrHistory
	}
	if err := prior.ValidateCharges(); err != nil {
		return nil, nil, err
	}
	s := prior.clone()
	s.Height++
	receipts := make([]Receipt, 0)
	record := func(before *nexum.Charge, after nexum.Charge, actor nexum.Party, action nexum.ChargeAction, command, evidence Hash) error {
		if err := after.Validate(); err != nil {
			return err
		}
		switch action {
		case nexum.ChargeAuthorize:
			if after.Status != nexum.ChargeReserved {
				return nexum.ErrBadState
			}
		case nexum.ChargeConsume:
			if after.Status != nexum.ChargeSettled || after.CloseReason != nexum.ChargeConsume {
				return nexum.ErrBadState
			}
		case nexum.ChargeReject, nexum.ChargeExpire:
			if after.Status != nexum.ChargeReleased || after.CloseReason != action {
				return nexum.ErrBadState
			}
		default:
			return nexum.ErrBadState
		}
		r := Receipt{ChargeID: after.Terms.ID(), Action: action, Actor: actor, Height: s.Height, Index: uint32(len(receipts)), AfterRevision: after.Revision, Status: after.Status, CommandDigest: command, Evidence: evidence}
		if before != nil {
			if err := before.Validate(); err != nil {
				return err
			}
			r.BeforeRevision = before.Revision
			r.Previous = before.ReceiptHead
		}
		if after.Status != nexum.ChargeReserved {
			consumed, released, err := after.TerminalUsage()
			if err != nil {
				return err
			}
			r.Consumed = consumed
			r.Released = released
		}
		after.ReceiptHead = r.Hash()
		s.Charges[id(r.ChargeID)] = after
		receipts = append(receipts, r)
		return nil
	}
	release := func(c nexum.Charge) error {
		// Released capacity returns only to the original requester.
		// Consumption is an attribution record, never a worker allowance.
		_, released, err := c.TerminalUsage()
		if err != nil {
			return err
		}
		return s.adjustBudget(c.Terms.ResourceID, c.Terms.Requester, released, false)
	}
	live := 0
	for _, k := range sorted(s.Charges) {
		c := s.Charges[k]
		if c.Status != nexum.ChargeReserved {
			continue
		}
		if c.Terms.ExpiresAtHeight > s.Height {
			live++
			continue
		}
		n, err := nexum.ExpireCharge(c, s.Height)
		if err != nil {
			return nil, nil, err
		}
		if err = release(n); err != nil {
			return nil, nil, err
		}
		if err = record(&c, n, "", nexum.ChargeExpire, Hash{}, Hash{}); err != nil {
			return nil, nil, err
		}
	}
	for _, wire := range commands {
		c, err := nexum.DecodeChargeCommand(wire)
		if err != nil {
			return nil, nil, err
		}
		if c.NetworkID != g.NetworkID {
			return nil, nil, nexum.ErrChargeTerms
		}
		actor, err := s.authenticate(c)
		if err != nil {
			return nil, nil, err
		}
		key := requestKey(c.NetworkID, actor, c.RequestID)
		if _, exists := s.Requests[key]; exists {
			return nil, nil, ErrRequest
		}
		previous, exists := s.Charges[id(c.ChargeID)]
		var p *nexum.Charge
		if exists {
			p = &previous
		}
		n, err := nexum.TransitionCharge(p, c, s.Height)
		if err != nil {
			return nil, nil, err
		}
		if c.Action == nexum.ChargeAuthorize {
			for _, existing := range s.Charges {
				if existing.Terms.Requester == n.Terms.Requester && existing.Terms.RequesterNonce == n.Terms.RequesterNonce {
					return nil, nil, ErrRequest
				}
			}
			known := false
			for _, u := range g.Resources {
				if u.ID == n.Terms.ResourceID {
					known = true
					break
				}
			}
			if !known {
				return nil, nil, ErrResource
			}
			if live >= int(g.MaxLive) {
				return nil, nil, ErrCapacity
			}
			if err = s.adjustBudget(n.Terms.ResourceID, n.Terms.Requester, n.Terms.MaxAmount, true); err != nil {
				return nil, nil, err
			}
			live++
		} else {
			if err = release(n); err != nil {
				return nil, nil, err
			}
			live--
		}
		s.Requests[key] = Request{Digest: c.Digest(), Height: s.Height, Index: uint32(len(receipts))}
		if err = record(p, n, actor, c.Action, c.Digest(), c.Evidence); err != nil {
			return nil, nil, err
		}
	}
	if err := expiryFirst(receipts); err != nil {
		return nil, nil, err
	}
	if err := s.ValidateCharges(); err != nil {
		return nil, nil, err
	}
	if err := s.conservation(g); err != nil {
		return nil, nil, err
	}
	return s, receipts, nil
}
func build(g Genesis, s *State, parent Hash, commands [][]byte) (Batch, *State, error) {
	n, receipts, err := transition(g, s, commands)
	if err != nil {
		return Batch{}, nil, err
	}
	priorRoot, err := s.Root()
	if err != nil {
		return Batch{}, nil, err
	}
	nextRoot, err := n.Root()
	if err != nil {
		return Batch{}, nil, err
	}
	h := l2.ChargeHeader{Version: nexum.ChargeVersion, NetworkID: g.NetworkID, Height: n.Height, Parent: parent, PriorState: priorRoot, Operations: operationsRoot(commands), Receipts: receiptsRoot(receipts), NextState: nextRoot}
	seal, err := l2.SealCharge(h, g.Difficulty)
	if err != nil {
		return Batch{}, nil, err
	}
	return Batch{Header: h, Seal: seal, Commands: commands, Receipts: receipts}, n, nil
}

// VerifyHistory replays every resource transition from the trusted genesis.
// The caller must pin expectedGenesis; accepting an attacker's genesis would
// authenticate their own allocations and seal policy, not the intended ledger.
func VerifyHistory(h History, expectedGenesis Hash) (*State, error) {
	if h.Genesis.Hash() != expectedGenesis {
		return nil, ErrHistory
	}
	s, err := NewState(h.Genesis)
	if err != nil {
		return nil, err
	}
	parent := expectedGenesis
	for _, b := range h.Batches {
		s, err = verifyBatch(h.Genesis, s, parent, b)
		if err != nil {
			return nil, err
		}
		parent = batchHash(b)
	}
	return s, nil
}
func verifyBatch(g Genesis, s *State, parent Hash, b Batch) (*State, error) {
	if len(b.Commands) > int(g.MaxCommands) || len(b.Receipts) > int(g.MaxLive+g.MaxCommands) {
		return nil, ErrCapacity
	}
	for _, command := range b.Commands {
		if len(command) > nexum.MaxChargeCommandBytes {
			return nil, ErrCapacity
		}
	}
	priorRoot, err := s.Root()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHistory, err)
	}
	if b.Header.Version != nexum.ChargeVersion || b.Header.NetworkID != g.NetworkID || b.Header.Height != s.Height+1 || b.Header.Parent != parent || b.Header.PriorState != priorRoot || b.Header.Operations != operationsRoot(b.Commands) {
		return nil, ErrHistory
	}
	if err := l2.VerifyChargeSeal(b.Header, b.Seal, g.Difficulty); err != nil {
		return nil, err
	}
	n, receipts, err := transition(g, s, b.Commands)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHistory, err)
	}
	nextRoot, err := n.Root()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHistory, err)
	}
	if b.Header.NextState != nextRoot || b.Header.Receipts != receiptsRoot(receipts) || len(b.Receipts) != len(receipts) {
		return nil, ErrHistory
	}
	for i, r := range receipts {
		if !bytes.Equal(r.Canonical(), b.Receipts[i].Canonical()) {
			return nil, ErrHistory
		}
	}
	return n, nil
}
func resultAt(h History, r Request) (Result, error) {
	if r.Height == 0 || r.Height > uint64(len(h.Batches)) {
		return Result{}, ErrHistory
	}
	b := h.Batches[r.Height-1]
	if int(r.Index) >= len(b.Receipts) {
		return Result{}, ErrHistory
	}
	receipt := b.Receipts[r.Index]
	if receipt.CommandDigest != r.Digest {
		return Result{}, ErrHistory
	}
	return Result{Height: r.Height, Index: r.Index, Receipt: receipt, StateRoot: b.Header.NextState, BatchHash: batchHash(b)}, nil
}

// equalState checks the derived persisted cache; replay remains authoritative.
func equalState(a, b *State) bool { return reflect.DeepEqual(a, b) }
