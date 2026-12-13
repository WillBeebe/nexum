// Package chargeledger implements the deterministic budget-conservation
// ledger and hash-chained Ed25519-signed ScopeReceipts for hierarchical swarm
// scopes.
package chargeledger

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"sort"

	"github.com/WillBeebe/nexum/v3/internal/nexum"
)

// Re-exported charge protocol types and limits so external modules importing
// github.com/WillBeebe/nexum/v3/chargeledger do not need to import internal/nexum.
type (
	Hash  = nexum.ChargeHash
	Party = nexum.Party
)

const MaxChargeAmount = nexum.MaxChargeAmount

// ChargeParty derives a self-certifying Ed25519 party identifier.
func ChargeParty(key ed25519.PublicKey) Party { return nexum.ChargeParty(key) }

// ChargeDigest computes the domain-separated SHA-256 digest used by chargeledger.
func ChargeDigest(domain string, payload []byte) Hash { return nexum.ChargeDigest(domain, payload) }

var (
	ErrBudgetCapacity = errors.New("charge: insufficient resource budget")
	ErrHistory        = errors.New("charge: invalid committed history")

	ErrChargeSignature = nexum.ErrChargeSignature
	ErrChargeAmount    = nexum.ErrChargeAmount
)

type BudgetGrant struct {
	ResourceID Hash
	Party      nexum.Party
	Amount     uint64
}

func sorted[T any](m map[string]T) []string {
	k := make([]string, 0, len(m))
	for v := range m {
		k = append(k, v)
	}
	sort.Strings(k)
	return k
}

type encoder struct{ buf []byte }

func (b *encoder) u32(v uint32)  { b.buf = binary.BigEndian.AppendUint32(b.buf, v) }
func (b *encoder) u64(v uint64)  { b.buf = binary.BigEndian.AppendUint64(b.buf, v) }
func (b *encoder) hash(v Hash)   { b.buf = append(b.buf, v[:]...) }
func (b *encoder) blob(v []byte) { b.u32(uint32(len(v))); b.buf = append(b.buf, v...) }
func (b *encoder) str(v string)  { b.u32(uint32(len(v))); b.buf = append(b.buf, v...) }
func (b *encoder) Bytes() []byte { return b.buf }
