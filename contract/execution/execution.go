// Package execution defines pure contracts and verifiers for execution grants,
// sandbox attestations, control observations, and historical run traces.
// Only a trusted host adapter can admit, launch or observe a worker.
package execution

import (
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/trust"
)

const (
	GrantSchema       = "nexum/execution-grant/v1"
	ReceiptSchema     = "nexum/sandbox-attestation/v1"
	ObservationSchema = "nexum/control-observation/v1"
)

type Reservation struct {
	ID           string `json:"id"`
	Fence        string `json:"fence"`
	Machine      string `json:"machine"`
	GrantsSHA256 string `json:"grants_sha256"`
}

type Mount struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	Access string `json:"access"`
}

type Model struct {
	ID        string `json:"id"`
	Tokens    string `json:"tokens"`
	USDMicros string `json:"usd_micros"`
}

type Limits struct {
	CPUMilli       string   `json:"cpu_milli"`
	MemoryBytes    string   `json:"memory_bytes"`
	TimeoutSeconds string   `json:"timeout_seconds"`
	MaxOpenFiles   string   `json:"max_open_files"`
	ComputeCredits string   `json:"compute_credits"`
	SpendUSDMicros string   `json:"spend_usd_micros"`
	Models         []Model  `json:"models"`
	Mounts         []Mount  `json:"mounts"`
	Tools          []string `json:"tools"`
	Regions        []string `json:"regions"`
	EnvAllowlist   []string `json:"env_allowlist"`
	Egress         string   `json:"egress"`
}

type ExecutionGrant struct {
	Schema          string           `json:"schema"`
	Attempt         contract.Attempt `json:"attempt"`
	AgreementDigest string           `json:"agreement_digest"`
	Revision        string           `json:"revision"`
	Reservation     Reservation      `json:"reservation"`
	ProfileDigest   string           `json:"profile_digest"`
	Host            string           `json:"host"`
	Session         string           `json:"session"`
	Observer        string           `json:"observer"`
	NotBefore       string           `json:"not_before"`
	Expires         string           `json:"expires"`
	Limits          Limits           `json:"limits"`
	Required        []string         `json:"required"`
}

type Control struct {
	Name  string        `json:"name"`
	State string        `json:"state"`
	Proof *contract.Ref `json:"proof,omitempty"`
}

type SandboxAttestation struct {
	Schema      string           `json:"schema"`
	GrantID     string           `json:"grant_id"`
	GrantSHA256 string           `json:"grant_sha256"`
	Attempt     contract.Attempt `json:"attempt"`
	Reservation Reservation      `json:"reservation"`
	Host        string           `json:"host"`
	Session     string           `json:"session"`
	Started     string           `json:"started,omitempty"`
	Ended       string           `json:"ended"`
	Outcome     string           `json:"outcome"`
	Controls    []Control        `json:"controls"`
	JournalHead string           `json:"journal_head,omitempty"`
	Result      *contract.Ref    `json:"result,omitempty"`
}

// Expected is independently reconstructed from verified issuer records by a
// local adapter. A copy of the received grant is not an acceptable source.
type Expected struct {
	Domain, Scope, Audience, Issuer string
	Grant                           ExecutionGrant
	MaxAge                          time.Duration
}

// Input is raw for signature verification. Manifest is absent for a grant.
type Input struct{ Packet, Body, Manifest []byte }

// Checks is implemented by a trusted consumer, never by a claimant.
type Checks interface {
	Control(grant ExecutionGrant, receipt SandboxAttestation, c Control) error
	Journal(grant ExecutionGrant, receipt SandboxAttestation) error
	Result(grant ExecutionGrant, receipt SandboxAttestation) error
}

type Review struct {
	GrantID, ReceiptID, Outcome string
	CheckedAt                   trust.Head
}

// Verifier checks grants and reviews completed runs under current trust.
// Neither method authorizes a side effect. Authority must be checked by the
// resource owner in the same operation as the fenced effect.
type Verifier interface {
	CheckGrant(input Input, view trust.Snapshot, want Expected, now time.Time, height uint64) (ExecutionGrant, error)
	ReviewRun(grant, receipt Input, view trust.Snapshot, want Expected, manifest contract.Ref, checks Checks, now time.Time) (Review, error)
}

// Observation is a hash-bound adapter record, not a second signature.
type Observation struct {
	Schema     string       `json:"schema"`
	GrantID    string       `json:"grant_id"`
	Session    string       `json:"session"`
	Name       string       `json:"name"`
	Adapter    string       `json:"adapter"`
	ObservedAt string       `json:"observed_at"`
	Evidence   contract.Ref `json:"evidence"`
}
