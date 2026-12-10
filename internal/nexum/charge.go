package nexum

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"math"
)

// MaxChargeAmount bounds deterministic budget accounting in chargeledger so
// additions stay strictly below uint64 overflow.
const MaxChargeAmount uint64 = math.MaxInt64

// ChargeHash is a 32-byte domain-separated SHA-256 digest.
type ChargeHash [32]byte

var (
	ErrChargeSignature = errors.New("charge: bad signature")
	ErrChargeAmount    = errors.New("charge: amount out of range")
)

// ChargeParty is a self-certifying Ed25519 identity for chargeledger scopes and receipts.
func ChargeParty(key ed25519.PublicKey) Party { return Party(hex.EncodeToString(key)) }
