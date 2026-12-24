package adapter

import (
	"errors"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
	"github.com/WillBeebe/nexum/v3/nex"
)

const Version = 1

// DefaultQuota is the maximum unresolved outbound items per tenant.
const DefaultQuota = 64

const (
	DomainResponse = "adapter-response"
	DomainFence    = "adapter-fence"
)

type Kind string

const (
	KindAgreement Kind = "agreement"
	KindProtocol  Kind = "protocol"
	KindAccord    Kind = "accord"
)

type ResultKind string

const (
	ResultAgreement ResultKind = "agreement_result"
	ResultUncertain ResultKind = "uncertain"
	ResultConflict  ResultKind = "conflict"
	ResultRefused   ResultKind = "refused"
)

const (
	// StatusPending has not been submitted.
	StatusPending = "pending"
	// StatusUnknown is retryable: the outcome is unknown or the refusal may
	// succeed on an exact retry. It is not a verified terminal.
	StatusUnknown = "unknown"
	// StatusAwaiting holds an authority response that is not yet verified.
	StatusAwaiting = "awaiting-verification"
	// StatusResolved is a verified success. StatusConflict is a verified
	// conflict. StatusRefused is a definitive refusal of these exact bytes.
	StatusResolved = "resolved"
	StatusConflict = "conflict"
	StatusRefused  = "refused"
)

var (
	ErrQuota            = errors.New("adapter: outbound quota exhausted")
	ErrDefinitive       = errors.New("adapter: exact command definitively refused")
	ErrTenant           = errors.New("adapter: tenant mismatch")
	ErrForeign          = errors.New("adapter: foreign agreement or command")
	ErrLostResponse     = errors.New("adapter: transport response lost")
	ErrFenced           = errors.New("adapter: owner fenced or inactive")
	ErrActivation       = errors.New("adapter: activation refused")
	ErrEffectUnknown    = errors.New("adapter: effect outcome unknown")
	ErrAdmissionStopped = errors.New("adapter: admission stopped")
	ErrCorrupt          = errors.New("adapter: invalid or unauthenticated outbox record")
	ErrNotFound         = errors.New("adapter: item not found")
	ErrConflict         = errors.New("adapter: operation ID already retained with different content")
	ErrUnresolved       = errors.New("adapter: outcome unresolved")
	ErrVersion          = errors.New("adapter: unsupported version")
	ErrStorageKey       = errors.New("adapter: storage key must be 32 random bytes")
	ErrStorageDir       = errors.New("adapter: directory must be private (0700), without a symlink")
	ErrItem             = errors.New("adapter: invalid outbound item")
	ErrResponse         = errors.New("adapter: unauthenticated or mismatched response")
	ErrEffectReexecute  = errors.New("adapter: refused automatic reexecution")
	ErrConcurrentOwner  = errors.New("adapter: previous owner still active")
	ErrNotDue           = errors.New("adapter: backoff not elapsed")
	errRecordTooLarge   = errors.New("adapter: record too large")
)

type RetryPolicy struct {
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

var adapterCoreErrs = map[string]error{
	"ErrQuota":                     ErrQuota,
	"ErrDefinitive":                ErrDefinitive,
	"ErrTenant":                    ErrTenant,
	"ErrForeign":                   ErrForeign,
	"ErrLostResponse":              ErrLostResponse,
	"ErrFenced":                    ErrFenced,
	"ErrActivation":                ErrActivation,
	"ErrEffectUnknown":             ErrEffectUnknown,
	"ErrAdmissionStopped":          ErrAdmissionStopped,
	"ErrCorrupt":                   ErrCorrupt,
	"ErrNotFound":                  ErrNotFound,
	"ErrConflict":                  ErrConflict,
	"ErrUnresolved":                ErrUnresolved,
	"ErrVersion":                   ErrVersion,
	"ErrItem":                      ErrItem,
	"ErrResponse":                  ErrResponse,
	"ErrEffectReexecute":           ErrEffectReexecute,
	"ErrConcurrentOwner":           ErrConcurrentOwner,
	"ErrNotDue":                    ErrNotDue,
	"ErrGenerationOverflow":        ErrGenerationOverflow,
	"ErrStorageKey":                ErrStorageKey,
	"ErrStorageDir":                ErrStorageDir,
	"ErrRecordTooLarge":            errRecordTooLarge,
	"ErrWireKindMismatch":          nex.ErrWireKindMismatch,
	"ErrWireUnsupportedGeneration": nex.ErrWireUnsupportedGeneration,
	"ErrWireUnsupportedSchema":     nex.ErrWireUnsupportedSchema,
	"ErrOperationConflict":         nex.ErrOperationConflict,
	"ErrAccordBinding":             nex.ErrAccordBinding,
	"ErrAccordStale":               nex.ErrAccordStale,
	"ErrPublicAccordV3Signature":   nex.ErrPublicAccordV3Signature,
	"ErrPublicAccordV3Spec":        nex.ErrPublicAccordV3Spec,
	"ErrTwoPhaseSpec":              nex.ErrTwoPhaseSpec,
}

func mapAdapterErr(code string, fallback error) error {
	if err, ok := adapterCoreErrs[code]; ok {
		return err
	}
	return fallback
}

type w5Fallback struct{ err error }

func w5(fallback error) w5Fallback { return w5Fallback{err: fallback} }

func (f w5Fallback) unit(res adapterw5.F5Result[adapterw5.F5Unit, string], fErr error) error {
	return unwrapW5Unit(res, fErr, f.err)
}

func unwrapW5[T any](res adapterw5.F5Result[T, string], fErr error, fallback error) (T, error) {
	if fErr != nil {
		var zero T
		return zero, fallback
	}
	if !res.Ok {
		var zero T
		return zero, mapAdapterErr(res.Err, fallback)
	}
	return res.Val, nil
}

func unwrapW5Unit(res adapterw5.F5Result[adapterw5.F5Unit, string], fErr error, fallback error) error {
	_, err := unwrapW5(res, fErr, fallback)
	return err
}

func boundUTF8(s string, maxLen int) (string, bool) {
	if !utf8.ValidString(s) || len(s) > maxLen {
		return "", false
	}
	return s, true
}

func (p RetryPolicy) normalized() RetryPolicy {
	res, err := adaptercore.TryRetryNormalizeAndBackoffNs(int64(p.InitialBackoff), int64(p.MaxBackoff), 1)
	if err != nil {
		return RetryPolicy{InitialBackoff: 50 * time.Millisecond, MaxBackoff: 2 * time.Second}
	}
	return RetryPolicy{InitialBackoff: time.Duration(res.F0), MaxBackoff: time.Duration(res.F1)}
}

// OutboundItem is persisted before send. It never contains signing or storage keys.
type OutboundItem struct {
	Version      int
	Tenant       string
	AgreementID  string
	OperationID  string
	Kind         Kind
	SignedObject []byte
	Destination  string
	CreatedAt    time.Time
	Retry        RetryPolicy
}

// AuthenticatedResponse binds tenant, agreement, request and command commitment.
// An agreement result carries the existing Nexum receipt, not a transport status.
type AuthenticatedResponse struct {
	Version     int
	Tenant      string
	AgreementID string
	RequestID   string
	CommandHash string
	Kind        ResultKind
	Result      *nex.Result
	ReceiptHead string
	Phase       string
	WorkOutcome string
	Error       string
	// Definitive marks a refusal of this exact signed command. A zero value
	// stays retryable.
	Definitive bool
}

// WorkSucceeded reports whether declared work was accepted in a finalized V3
// protocol record. Protocol completion alone is not success: a rejected or
// incomplete return can finalize the protocol without succeeding.
// WorkSucceeded is a convenience predicate over an already validated index.
// It is not authentication of caller-built JSON.
func WorkSucceeded(v nex.ProtocolV3DerivedIndex) bool {
	out, ok1 := boundUTF8(string(v.Outcome), 32)
	ph, ok2 := boundUTF8(v.ProtocolPhase, 32)
	if !ok1 || !ok2 {
		return false
	}
	ok, err := adaptercore.TryWorkSucceeded(out, ph, v.TerminalHead != "")
	return err == nil && ok
}

type ViewSnapshot struct {
	AgreementID string
	Head        string
	Phase       string
	Status      nex.Status
	WorkOutcome string
}

type RecordedItem struct {
	Item     OutboundItem
	Status   string
	Original *AuthenticatedResponse
	NextTry  time.Time
	Attempts int
}

type Authority interface {
	Apply(item OutboundItem) (AuthenticatedResponse, error)
	View(tenant, agreementID string) (ViewSnapshot, error)
}

type RoutingEnvelope struct {
	Item       OutboundItem
	Generation uint64
}
