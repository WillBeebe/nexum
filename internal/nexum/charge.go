package nexum

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"math"
	"math/bits"
)

// Charge v1 accounts for nontransferable resource reservations and usage.
// It is a plaintext reference protocol, separate from legacy escrow receipts.
const ChargeVersion uint32 = 1
const MaxChargeAmount uint64 = math.MaxInt64
const MaxChargeCommandBytes = 2048

type ChargeHash [32]byte
type ChargeMode uint8

const (
	ChargeFixed    ChargeMode = 1
	ChargeVariable ChargeMode = 2
)

type UsagePolicy uint8

const (
	WorkerMetered     UsagePolicy = 1
	RequesterApproved UsagePolicy = 2
)

type ChargeAction uint8

const (
	ChargeAuthorize ChargeAction = 1
	ChargeConsume   ChargeAction = 2
	ChargeReject    ChargeAction = 3
	ChargeExpire    ChargeAction = 4
)

type ChargeStatus uint8

const (
	ChargeReserved ChargeStatus = 1
	ChargeSettled  ChargeStatus = 2
	ChargeReleased ChargeStatus = 3
)

var (
	ErrChargeTerms        = errors.New("charge: invalid terms")
	ErrChargeSignature    = errors.New("charge: bad signature")
	ErrChargeAmount       = errors.New("charge: amount out of range")
	ErrChargeExpired      = errors.New("charge: expired")
	ErrChargeClosed       = errors.New("charge: already closed")
	ErrChargeRevision     = errors.New("charge: revision conflict")
	ErrChargeVersion      = errors.New("charge: unsupported version")
	ErrChargeEncoding     = errors.New("charge: noncanonical encoding")
	ErrChargeConfidential = errors.New("charge: confidential execution unavailable; v1 evaluates resource allowances in plaintext")
)

type ChargeTerms struct {
	Version                    uint32
	NetworkID                  ChargeHash
	Requester, Worker          Party
	RequesterNonce, ResourceID ChargeHash
	Mode                       ChargeMode
	Policy                     UsagePolicy
	MaxAmount, ExpiresAtHeight uint64
	WorkTermsHash              ChargeHash
}

type Charge struct {
	Terms                                      ChargeTerms
	Status                                     ChargeStatus
	Revision, ReservedAtHeight, ClosedAtHeight uint64
	// Consumed and Released are both absent while reserved and both present
	// once terminal. A nil side is malformed; it is not zero usage.
	Consumed, Released *uint64
	CloseReason        ChargeAction
	ReceiptHead        ChargeHash
}

type ChargeCommand struct {
	Version                        uint32
	NetworkID, ChargeID, RequestID ChargeHash
	ExpectedRevision               uint64
	Action                         ChargeAction
	// Terms is present only for authorization. Amount is zero except for
	// capture, where variable usage may be zero and fixed usage equals the
	// reservation. Evidence commits the work receipt or rejection reason.
	Terms               *ChargeTerms
	Amount              uint64
	Evidence            ChargeHash
	Signature, Approval []byte
}

// ChargeParty is a self-certifying Ed25519 identity for the reference host.
// No unauthenticated alias-to-key lookup is performed by the kernel.
func ChargeParty(key ed25519.PublicKey) Party { return Party(hex.EncodeToString(key)) }
func chargePublic(p Party) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(string(p))
	if err != nil || len(b) != ed25519.PublicKeySize || ChargeParty(b) != p {
		return nil, ErrWrongParty
	}
	return ed25519.PublicKey(b), nil
}
func (t ChargeTerms) Validate() error {
	if t.Version != ChargeVersion {
		return ErrChargeVersion
	}
	if t.NetworkID == (ChargeHash{}) || t.RequesterNonce == (ChargeHash{}) || t.ResourceID == (ChargeHash{}) || t.WorkTermsHash == (ChargeHash{}) || t.ExpiresAtHeight == 0 {
		return ErrChargeTerms
	}
	if _, e := chargePublic(t.Requester); e != nil {
		return e
	}
	if _, e := chargePublic(t.Worker); e != nil {
		return e
	}
	if t.Requester == t.Worker {
		return ErrSameParty
	}
	if t.MaxAmount == 0 || t.MaxAmount > MaxChargeAmount {
		return ErrChargeAmount
	}
	if t.Mode != ChargeFixed && t.Mode != ChargeVariable {
		return ErrChargeTerms
	}
	if t.Policy != WorkerMetered && t.Policy != RequesterApproved {
		return ErrChargeTerms
	}
	return nil
}
func (t ChargeTerms) ID() ChargeHash { return ChargeDigest("nexum/charge/terms/v1", t.Canonical()) }

func (c ChargeCommand) ValidateShape() error {
	if c.Version != ChargeVersion {
		return ErrChargeVersion
	}
	if c.NetworkID == (ChargeHash{}) || c.ChargeID == (ChargeHash{}) || c.RequestID == (ChargeHash{}) {
		return ErrChargeTerms
	}
	if c.Amount > MaxChargeAmount {
		return ErrChargeAmount
	}
	switch c.Action {
	case ChargeAuthorize:
		if c.Terms == nil || c.ExpectedRevision != 0 || c.Amount != 0 || c.Evidence != (ChargeHash{}) || len(c.Approval) != 0 {
			return ErrChargeTerms
		}
		if err := c.Terms.Validate(); err != nil {
			return err
		}
		if c.Terms.ID() != c.ChargeID || c.Terms.NetworkID != c.NetworkID {
			return ErrChargeTerms
		}
	case ChargeConsume:
		if c.Terms != nil || c.ExpectedRevision != 1 || c.Evidence == (ChargeHash{}) {
			return ErrChargeTerms
		}
	case ChargeReject:
		if c.Terms != nil || c.ExpectedRevision != 1 || c.Amount != 0 || c.Evidence == (ChargeHash{}) || len(c.Approval) != 0 {
			return ErrChargeTerms
		}
	default:
		return ErrChargeTerms
	}
	return nil
}
func (c ChargeCommand) Digest() ChargeHash {
	return ChargeDigest("nexum/charge/command/v1", c.Unsigned())
}
func (c *ChargeCommand) Sign(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return ErrChargeSignature
	}
	if err := c.ValidateShape(); err != nil {
		return err
	}
	d := c.Digest()
	c.Signature = ed25519.Sign(key, d[:])
	return nil
}
func (c *ChargeCommand) Approve(key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize || c.Action != ChargeConsume {
		return ErrChargeSignature
	}
	d := c.Digest()
	c.Approval = ed25519.Sign(key, d[:])
	return nil
}
func (c ChargeCommand) Authenticate(t ChargeTerms) (Party, error) {
	if err := t.Validate(); err != nil {
		return "", err
	}
	if err := c.ValidateShape(); err != nil {
		return "", err
	}
	if t.ID() != c.ChargeID || t.NetworkID != c.NetworkID {
		return "", ErrChargeTerms
	}
	actor := t.Worker
	if c.Action == ChargeAuthorize {
		actor = t.Requester
	}
	key, err := chargePublic(actor)
	if err != nil {
		return "", err
	}
	d := c.Digest()
	if !ed25519.Verify(key, d[:], c.Signature) {
		return "", ErrChargeSignature
	}
	if c.Action == ChargeConsume && t.Policy == RequesterApproved {
		requester, err := chargePublic(t.Requester)
		if err != nil || !ed25519.Verify(requester, d[:], c.Approval) {
			return "", ErrChargeSignature
		}
	} else if len(c.Approval) != 0 {
		return "", ErrChargeSignature
	}
	return actor, nil
}

// chargeClosure is the terminal consumed/released pair. It is not a wire type
// and does not change canonical charge encoding.
type chargeClosure struct {
	Consumed, Released uint64
	Reason             ChargeAction
	Height             uint64
}

func chargeRemainder(maximum, consumed uint64) (uint64, error) {
	if consumed > maximum || maximum > MaxChargeAmount || consumed > MaxChargeAmount {
		return 0, ErrChargeAmount
	}
	released, borrow := bits.Sub64(maximum, consumed, 0)
	if borrow != 0 {
		return 0, ErrChargeAmount
	}
	return released, nil
}

// closure reports a terminal pair. One-sided quantities are an error and are
// not read as zero. A bare reservation has no closure.
func (c Charge) closure() (chargeClosure, bool, error) {
	if c.Consumed == nil || c.Released == nil {
		if c.Consumed != nil || c.Released != nil || c.CloseReason != 0 || c.ClosedAtHeight != 0 {
			return chargeClosure{}, false, ErrChargeTerms
		}
		return chargeClosure{}, false, nil
	}
	return chargeClosure{Consumed: *c.Consumed, Released: *c.Released, Reason: c.CloseReason, Height: c.ClosedAtHeight}, true, nil
}

// Validate checks revision, closure pairing, quantities and close height.
// Reserved charges are revision 1 with no closure. Terminal charges are
// revision 2 with a reason, paired quantities and consumed+released=maximum.
// Close heights are compared with the reservation and the expiry. Sealed
// batches start at height 1, so a reservation at 0 is not a committed charge.
// A terminal height is not rejected merely for being positive, and a present
// pointer is not treated as a height.
func (c Charge) Validate() error {
	if err := c.Terms.Validate(); err != nil {
		return err
	}
	closed, present, err := c.closure()
	if err != nil {
		return err
	}
	if c.ReservedAtHeight == 0 || c.ReservedAtHeight >= c.Terms.ExpiresAtHeight {
		return ErrChargeTerms
	}
	switch c.Status {
	case ChargeReserved:
		if c.Revision != 1 {
			return ErrChargeRevision
		}
		if present {
			return ErrChargeTerms
		}
		return nil
	case ChargeSettled, ChargeReleased:
		if !present {
			return ErrChargeTerms
		}
		if c.Revision != 2 {
			return ErrChargeRevision
		}
		sum, carry := bits.Add64(closed.Consumed, closed.Released, 0)
		if carry != 0 || closed.Consumed > MaxChargeAmount || closed.Released > MaxChargeAmount || sum != c.Terms.MaxAmount {
			return ErrChargeAmount
		}
		if closed.Height < c.ReservedAtHeight {
			return ErrChargeTerms
		}
		switch c.Status {
		case ChargeSettled:
			if closed.Reason != ChargeConsume {
				return ErrBadState
			}
			if c.Terms.Mode == ChargeFixed && closed.Consumed != c.Terms.MaxAmount {
				return ErrChargeAmount
			}
			if closed.Height >= c.Terms.ExpiresAtHeight {
				return ErrChargeExpired
			}
		case ChargeReleased:
			if closed.Consumed != 0 {
				return ErrChargeAmount
			}
			switch closed.Reason {
			case ChargeReject:
				if closed.Height >= c.Terms.ExpiresAtHeight {
					return ErrChargeExpired
				}
			case ChargeExpire:
				if closed.Height < c.Terms.ExpiresAtHeight {
					return ErrNotYet
				}
			default:
				return ErrBadState
			}
		}
		return nil
	default:
		return ErrBadState
	}
}

// TerminalUsage returns validated settled or released quantities.
// The zero results are meaningful only when err is nil; a malformed closure
// is not reported as zero usage.
func (c Charge) TerminalUsage() (consumed, released uint64, err error) {
	if err = c.Validate(); err != nil {
		return 0, 0, err
	}
	closed, present, err := c.closure()
	if err != nil {
		return 0, 0, err
	}
	if !present || (c.Status != ChargeSettled && c.Status != ChargeReleased) {
		return 0, 0, ErrChargeTerms
	}
	return closed.Consumed, closed.Released, nil
}

func finishCharge(c Charge) (Charge, error) {
	if err := c.Validate(); err != nil {
		return Charge{}, err
	}
	return c, nil
}

// TransitionCharge is pure. Funding, receipt creation and persistence are the
// host's atomic responsibility. System expiry is not a signed client command.
func TransitionCharge(prior *Charge, c ChargeCommand, height uint64) (Charge, error) {
	if height == 0 {
		return Charge{}, ErrChargeTerms
	}
	if prior != nil {
		if err := prior.Validate(); err != nil {
			return Charge{}, err
		}
	}
	if prior == nil {
		if c.Action != ChargeAuthorize || c.Terms == nil {
			return Charge{}, ErrChargeTerms
		}
		if _, err := c.Authenticate(*c.Terms); err != nil {
			return Charge{}, err
		}
		if height >= c.Terms.ExpiresAtHeight {
			return Charge{}, ErrChargeExpired
		}
		return finishCharge(Charge{Terms: *c.Terms, Status: ChargeReserved, Revision: 1, ReservedAtHeight: height})
	}
	if _, err := c.Authenticate(prior.Terms); err != nil {
		return Charge{}, err
	}
	if prior.Status != ChargeReserved {
		return Charge{}, ErrChargeClosed
	}
	if c.ExpectedRevision != prior.Revision {
		return Charge{}, ErrChargeRevision
	}
	if height >= prior.Terms.ExpiresAtHeight {
		return Charge{}, ErrChargeExpired
	}
	n := *prior
	var used, back uint64
	switch c.Action {
	case ChargeConsume:
		// Variable usage may be zero. Fixed usage must equal the reservation.
		if c.Amount > n.Terms.MaxAmount || (n.Terms.Mode == ChargeFixed && c.Amount != n.Terms.MaxAmount) {
			return Charge{}, ErrChargeAmount
		}
		released, err := chargeRemainder(n.Terms.MaxAmount, c.Amount)
		if err != nil {
			return Charge{}, err
		}
		n.Status = ChargeSettled
		used = c.Amount
		back = released
	case ChargeReject:
		released, err := chargeRemainder(n.Terms.MaxAmount, 0)
		if err != nil {
			return Charge{}, err
		}
		n.Status = ChargeReleased
		used = 0
		back = released
	default:
		return Charge{}, ErrBadState
	}
	n.CloseReason = c.Action
	n.ClosedAtHeight = height
	n.Revision++
	n.Consumed = &used
	n.Released = &back
	return finishCharge(n)
}
func ExpireCharge(prior Charge, height uint64) (Charge, error) {
	if err := prior.Validate(); err != nil {
		return Charge{}, err
	}
	if prior.Status != ChargeReserved {
		return Charge{}, ErrChargeClosed
	}
	if height < prior.Terms.ExpiresAtHeight {
		return Charge{}, ErrNotYet
	}
	released, err := chargeRemainder(prior.Terms.MaxAmount, 0)
	if err != nil {
		return Charge{}, err
	}
	prior.Status = ChargeReleased
	prior.CloseReason = ChargeExpire
	prior.Revision++
	prior.ClosedAtHeight = height
	used := uint64(0)
	back := released
	prior.Consumed = &used
	prior.Released = &back
	return finishCharge(prior)
}
