// Package trust verifies independently anchored, single-root key logs and
// persists monotonic local floor anchors.
package trust

import (
	"context"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	BundleSchema     = "nexum/trust-bundle/v1"
	EventSchema      = "nexum/key-event/v1"
	CheckpointSchema = "nexum/key-checkpoint/v1"
)

type TrustBundle struct {
	Schema     string             `json:"schema"`
	Events     []nex.SignedPacket `json:"events"`
	Checkpoint nex.SignedPacket   `json:"checkpoint"`
}

type Head struct {
	Sequence string `json:"sequence"`
	Hash     string `json:"hash"`
}

type Delegation struct {
	Principal string     `json:"principal"`
	Role      string     `json:"role"`
	Scope     string     `json:"scope"`
	Key       nex.Public `json:"key"`
	NotBefore string     `json:"not_before"`
	NotAfter  string     `json:"not_after"`
}

type Event struct {
	Schema   string      `json:"schema"`
	Domain   string      `json:"domain"`
	Sequence string      `json:"sequence"`
	Previous string      `json:"previous"`
	Op       string      `json:"op"`
	Target   string      `json:"target,omitempty"`
	Next     *Delegation `json:"next,omitempty"`
	Reason   string      `json:"reason,omitempty"`
}

type Checkpoint struct {
	Schema  string `json:"schema"`
	Domain  string `json:"domain"`
	Head    Head   `json:"head"`
	Expires string `json:"expires"`
}

// Anchor is provisioned locally. Floor is mandatory even on first use.
type Anchor struct {
	Root   nex.Public
	Domain string
	Floor  Head
	MaxAge time.Duration
}

type Query struct {
	KeyID, Principal, Role, Scope string
	SignedAt, Now                 time.Time
	At                            Head
}

// Snapshot is a verified immutable view, never constructed from the message by a caller.
type Snapshot interface {
	Domain() string
	Head() Head
	Resolve(Query) (nex.Public, error)
}

// KeyLog signs root log records, verifies trust bundles against local anchors,
// and atomically advances the durable monotonic floor via CAS.
type KeyLog interface {
	Append(context.Context, contract.Signer, Event, time.Time) (nex.SignedPacket, error)
	Seal(context.Context, contract.Signer, Checkpoint, time.Time) (nex.SignedPacket, error)
	Verify(raw []byte, anchor Anchor, now time.Time) (Snapshot, error)
	Advance(context.Context, Anchor, Snapshot) error
}
