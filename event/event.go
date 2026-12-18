// Package event defines signed, hash-chained codifiable observations.
//
// Envelopes carry a frozen JSON record signed with nex.Sign under Domain,
// bounded identifiers and attribute values, and optional sequential digest
// links so verifiers can check authorship, schema bounds, and chain continuity
// offline.
package event

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	Schema           = "nexum/event/v1"
	Domain           = "nexum/codifiable-event/v1"
	GenesisPrev      = "genesis"
	MaxAttrs         = 16
	MaxMetrics       = 16
	MaxTokenLen      = 96
	MaxValueLen      = 256
	MaxEnvelopeBytes = 16384
)

// Record is the signed body of a codifiable observation.
// Field order, names, types, and JSON tags are part of the frozen wire schema.
type Record struct {
	Attrs            map[string]string `json:"attrs,omitempty"`
	Metrics          map[string]int64  `json:"metrics,omitempty"`
	Component        string            `json:"component"`
	Kind             string            `json:"kind"`
	Action           string            `json:"action"`
	Outcome          string            `json:"outcome,omitempty"`
	CodifyTarget     string            `json:"codify_target,omitempty"`
	SubjectDigest    string            `json:"subject_digest,omitempty"`
	PolicyDigest     string            `json:"policy_digest,omitempty"`
	PrevDigest       string            `json:"prev_digest,omitempty"`
	Origin           string            `json:"origin,omitempty"`
	Seq              uint64            `json:"seq,omitempty"`
	ObservedAtUnixMs int64             `json:"observed_at_unix_ms"`
	Count            int64             `json:"count,omitempty"`
}

// Envelope wraps a Record with its schema version, author public identity, and
// Ed25519 signature produced under Domain.
type Envelope struct {
	Schema    string     `json:"schema"`
	Author    nex.Public `json:"author"`
	Record    Record     `json:"record"`
	Signature []byte     `json:"signature"`
}

func (r Record) clone() Record {
	r.Attrs = maps.Clone(r.Attrs)
	r.Metrics = maps.Clone(r.Metrics)
	return r
}

func (e Envelope) clone() Envelope {
	e.Author = nex.Public{
		Signing:    slices.Clone(e.Author.Signing),
		Encryption: slices.Clone(e.Author.Encryption),
	}
	e.Record = e.Record.clone()
	e.Signature = slices.Clone(e.Signature)
	return e
}

func isLowerAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func isTokenByte(b byte) bool {
	return isLowerAlnum(b) || b == '_' || b == '.' || b == ':' || b == '/' || b == '-'
}

func isToken(s string) bool {
	if len(s) == 0 || len(s) > MaxTokenLen || !isLowerAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isTokenByte(s[i]) {
			return false
		}
	}
	return true
}

func isDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

// Validate checks required tokens, optional tokens and digests, map cardinality
// limits, attribute value encoding, and non-negative numeric fields.
func (r Record) Validate() error {
	if len(r.Attrs) > MaxAttrs {
		return fmt.Errorf("event: attrs count %d exceeds %d", len(r.Attrs), MaxAttrs)
	}
	if len(r.Metrics) > MaxMetrics {
		return fmt.Errorf("event: metrics count %d exceeds %d", len(r.Metrics), MaxMetrics)
	}
	if !isToken(r.Component) {
		return errors.New("event: invalid component")
	}
	if !isToken(r.Kind) {
		return errors.New("event: invalid kind")
	}
	if !isToken(r.Action) {
		return errors.New("event: invalid action")
	}
	if r.Outcome != "" && !isToken(r.Outcome) {
		return errors.New("event: invalid outcome")
	}
	if r.CodifyTarget != "" && !isToken(r.CodifyTarget) {
		return errors.New("event: invalid codify_target")
	}
	if r.Origin != "" && !isToken(r.Origin) {
		return errors.New("event: invalid origin")
	}
	if r.SubjectDigest != "" && !isDigest(r.SubjectDigest) {
		return errors.New("event: invalid subject_digest")
	}
	if r.PolicyDigest != "" && !isDigest(r.PolicyDigest) {
		return errors.New("event: invalid policy_digest")
	}
	if r.PrevDigest != "" && r.PrevDigest != GenesisPrev && !isDigest(r.PrevDigest) {
		return errors.New("event: invalid prev_digest")
	}
	if r.ObservedAtUnixMs < 0 {
		return errors.New("event: observed_at_unix_ms must be non-negative")
	}
	if r.Count < 0 {
		return errors.New("event: count must be non-negative")
	}
	for _, k := range slices.Sorted(maps.Keys(r.Attrs)) {
		if !isToken(k) {
			return errors.New("event: invalid attr key")
		}
		v := r.Attrs[k]
		if len(v) > MaxValueLen {
			return fmt.Errorf("event: attr %q value length %d exceeds %d", k, len(v), MaxValueLen)
		}
		if !utf8.ValidString(v) {
			return fmt.Errorf("event: attr %q value is not valid UTF-8", k)
		}
		if strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("event: attr %q value contains disallowed control character", k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(r.Metrics)) {
		if !isToken(k) {
			return errors.New("event: invalid metric key")
		}
	}
	return nil
}

// Sign validates r, signs it with id under Domain, verifies the resulting
// envelope (including its marshaled byte limit), and returns a detached copy.
func Sign(id nex.Identity, r Record) (Envelope, error) {
	pub, err := id.Public()
	if err != nil {
		return Envelope{}, fmt.Errorf("event: invalid identity: %w", err)
	}
	return SignWith(pub, func(domain string, v any) ([]byte, error) {
		return nex.Sign(id, domain, v), nil
	}, r)
}

// SignWith validates pub and r, invokes sign with Domain and a detached copy of
// r, verifies the resulting envelope against pub and MaxEnvelopeBytes, and
// returns a detached copy.
func SignWith(pub nex.Public, sign func(domain string, v any) ([]byte, error), r Record) (Envelope, error) {
	if sign == nil {
		return Envelope{}, errors.New("event: nil signer")
	}
	if err := pub.Validate(); err != nil {
		return Envelope{}, fmt.Errorf("event: invalid author: %w", err)
	}
	if err := r.Validate(); err != nil {
		return Envelope{}, err
	}
	author := nex.Public{
		Signing:    slices.Clone(pub.Signing),
		Encryption: slices.Clone(pub.Encryption),
	}
	rec := r.clone()
	probe := Envelope{
		Schema:    Schema,
		Author:    author,
		Record:    rec,
		Signature: make([]byte, ed25519.SignatureSize),
	}
	raw, err := json.Marshal(probe)
	if err != nil {
		return Envelope{}, fmt.Errorf("event: marshal envelope: %w", err)
	}
	if len(raw) > MaxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("event: envelope exceeds %d bytes (%d)", MaxEnvelopeBytes, len(raw))
	}
	sig, err := sign(Domain, rec.clone())
	if err != nil {
		return Envelope{}, err
	}
	env := Envelope{
		Schema:    Schema,
		Author:    author,
		Record:    rec,
		Signature: slices.Clone(sig),
	}
	if err := env.Verify(); err != nil {
		return Envelope{}, err
	}
	return env, nil
}

// Verify checks the schema version, record validity, marshaled envelope size,
// and author signature over Record under Domain.
func (e Envelope) Verify() error {
	if e.Schema != Schema {
		return errors.New("event: unsupported schema")
	}
	if err := e.Record.Validate(); err != nil {
		return err
	}
	if len(e.Author.Signing) > MaxEnvelopeBytes || len(e.Author.Encryption) > MaxEnvelopeBytes || len(e.Signature) > MaxEnvelopeBytes {
		return fmt.Errorf("event: envelope exceeds %d bytes", MaxEnvelopeBytes)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("event: marshal envelope: %w", err)
	}
	if len(raw) > MaxEnvelopeBytes {
		return fmt.Errorf("event: envelope exceeds %d bytes (%d)", MaxEnvelopeBytes, len(raw))
	}
	if len(e.Signature) != ed25519.SignatureSize {
		return errors.New("event: invalid signature length")
	}
	if err := nex.Verify(e.Author, Domain, e.Record, e.Signature); err != nil {
		return fmt.Errorf("event: verify signature: %w", err)
	}
	return nil
}

// Digest returns the lowercase SHA-256 hex digest of the JSON-encoded envelope.
func (e Envelope) Digest() (string, error) {
	return nex.TryHash(e)
}

// VerifyChain checks every envelope in order, enforcing an optional author ID
// pin, strictly sequential Seq starting at 1 or the first envelope's non-zero
// Seq, PrevDigest == GenesisPrev on index 0 whenever PrevDigest is non-empty or
// Seq == 1, and PrevDigest equal to the preceding envelope's Digest thereafter.
func VerifyChain(envelopes []Envelope, pinAuthorID string) error {
	var prevSeq uint64
	var prevDigest string
	for i, env := range envelopes {
		if err := env.Verify(); err != nil {
			return fmt.Errorf("event: chain[%d]: %w", i, err)
		}
		if pinAuthorID != "" && env.Author.ID() != pinAuthorID {
			return fmt.Errorf("event: chain[%d]: author mismatch", i)
		}
		if i == 0 {
			if env.Record.Seq == 0 {
				return errors.New("event: chain[0]: seq must be >= 1")
			}
			if (env.Record.PrevDigest != "" || env.Record.Seq == 1) && env.Record.PrevDigest != GenesisPrev {
				return errors.New("event: chain[0]: prev_digest must be genesis")
			}
		} else {
			if prevSeq == math.MaxUint64 {
				return fmt.Errorf("event: chain[%d]: seq overflow after %d", i, prevSeq)
			}
			if env.Record.Seq != prevSeq+1 {
				return fmt.Errorf("event: chain[%d]: non-sequential seq %d (want %d)", i, env.Record.Seq, prevSeq+1)
			}
			if env.Record.PrevDigest != prevDigest {
				return fmt.Errorf("event: chain[%d]: prev_digest mismatch", i)
			}
		}
		digest, err := env.Digest()
		if err != nil {
			return fmt.Errorf("event: chain[%d]: %w", i, err)
		}
		prevSeq = env.Record.Seq
		prevDigest = digest
	}
	return nil
}

// SanitizeToken converts raw into a valid token matching
// ^[a-z0-9][a-z0-9_.:/-]{0,95}$, returning "other" if nothing remains.
func SanitizeToken(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "other"
	}
	buf := make([]byte, 0, min(len(s), MaxTokenLen))
	started := false
	for _, r := range s {
		var b byte
		if r < utf8.RuneSelf && isTokenByte(byte(r)) {
			b = byte(r)
		} else {
			b = '_'
		}
		if !started {
			if !isLowerAlnum(b) {
				continue
			}
			started = true
		}
		buf = append(buf, b)
		if len(buf) == MaxTokenLen {
			break
		}
	}
	if len(buf) == 0 {
		return "other"
	}
	return string(buf)
}

// SanitizeValue normalizes invalid UTF-8, replaces NUL, CR, and LF with spaces,
// trims surrounding whitespace, and truncates on a UTF-8 rune boundary to at
// most MaxValueLen bytes.
func SanitizeValue(raw string) string {
	s := strings.ToValidUTF8(raw, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if r == '\x00' || r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > MaxValueLen {
		cut := MaxValueLen
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}

// Observer receives verified event envelopes.
type Observer interface {
	ObserveEvent(Envelope)
}

// ObserverFunc adapts a function to an Observer.
type ObserverFunc func(Envelope)

// ObserveEvent invokes f with env when f is non-nil.
func (f ObserverFunc) ObserveEvent(env Envelope) {
	if f != nil {
		f(env)
	}
}

type subscriber struct {
	id  uint64
	obs Observer
}

// Bus is a concurrency-safe fan-out broadcaster for event envelopes.
// The zero value is ready for use.
type Bus struct {
	mu   sync.RWMutex
	next uint64
	subs []subscriber
}

var _ Observer = (*Bus)(nil)

// Subscribe registers obs and returns an idempotent unsubscribe function.
// Calling Subscribe on a nil Bus or with a nil Observer returns a no-op.
func (b *Bus) Subscribe(obs Observer) func() {
	if b == nil || obs == nil {
		return func() {}
	}
	b.mu.Lock()
	b.next++
	id := b.next
	b.subs = append(b.subs, subscriber{id: id, obs: obs})
	b.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			for i, s := range b.subs {
				if s.id == id {
					copy(b.subs[i:], b.subs[i+1:])
					b.subs[len(b.subs)-1] = subscriber{}
					b.subs = b.subs[:len(b.subs)-1]
					return
				}
			}
		})
	}
}

// Publish delivers a detached copy of env to each current subscriber without
// holding the bus lock and without retaining caller buffers.
func (b *Bus) Publish(env Envelope) {
	if b == nil {
		return
	}
	b.mu.RLock()
	if len(b.subs) == 0 {
		b.mu.RUnlock()
		return
	}
	snapshot := make([]Observer, len(b.subs))
	for i, s := range b.subs {
		snapshot[i] = s.obs
	}
	b.mu.RUnlock()

	for _, obs := range snapshot {
		obs.ObserveEvent(env.clone())
	}
}

// ObserveEvent publishes env to the bus's subscribers.
func (b *Bus) ObserveEvent(env Envelope) {
	b.Publish(env)
}

// Emit signs r with id and, on success, delivers a detached copy of the
// envelope to obs when obs is non-nil.
func Emit(obs Observer, id nex.Identity, r Record) (Envelope, error) {
	env, err := Sign(id, r)
	if err != nil {
		return Envelope{}, err
	}
	if obs != nil {
		obs.ObserveEvent(env.clone())
	}
	return env, nil
}

// FromReceipt constructs a sanitized Record describing receipt without copying
// private keys, raw signatures, or free-form receipt notes. SubjectDigest is
// receipt.Hash when it is a lowercase 64-hex digest, or nex.Hash(receipt)
// otherwise. Caller-supplied attrs and metrics are sanitized, copied, and
// bounded to MaxAttrs and MaxMetrics without overwriting receipt metadata keys.
func FromReceipt(component, action, outcome string, receipt nex.Receipt, observedAtUnixMs int64, attrs map[string]string, metrics map[string]int64) Record {
	if observedAtUnixMs < 0 {
		observedAtUnixMs = 0
	}
	act := strings.TrimSpace(action)
	if act == "" {
		act = receipt.Action
	}
	var outOutcome string
	if strings.TrimSpace(outcome) != "" {
		outOutcome = SanitizeToken(outcome)
	}
	subject := receipt.Hash
	if !isDigest(subject) {
		if d, err := nex.TryHash(receipt); err == nil {
			subject = d
		} else {
			subject = ""
		}
	}

	outAttrs := make(map[string]string)
	if strings.TrimSpace(receipt.Action) != "" {
		outAttrs["receipt_action"] = SanitizeToken(receipt.Action)
	}
	if strings.TrimSpace(string(receipt.Actor)) != "" {
		outAttrs["receipt_actor"] = SanitizeValue(string(receipt.Actor))
	}
	if isDigest(receipt.PrevHash) || receipt.PrevHash == GenesisPrev {
		outAttrs["receipt_prev_hash"] = receipt.PrevHash
	}
	if len(receipt.ActorKey) > 0 {
		sum := sha256.Sum256(receipt.ActorKey)
		outAttrs["receipt_actor_key_digest"] = hex.EncodeToString(sum[:])
	}
	if len(receipt.ActorKey) > 0 && len(receipt.ActorSignature) > 0 {
		outAttrs["receipt_signed"] = "true"
	}
	for _, k := range slices.Sorted(maps.Keys(attrs)) {
		if len(outAttrs) >= MaxAttrs {
			break
		}
		sk := SanitizeToken(k)
		if _, exists := outAttrs[sk]; exists {
			continue
		}
		outAttrs[sk] = SanitizeValue(attrs[k])
	}
	if len(outAttrs) == 0 {
		outAttrs = nil
	}

	outMetrics := make(map[string]int64)
	if receipt.Seq > 0 {
		outMetrics["receipt_seq"] = int64(receipt.Seq)
	}
	if !receipt.At.IsZero() {
		outMetrics["receipt_at_unix_ms"] = receipt.At.UTC().UnixMilli()
	}
	for _, k := range slices.Sorted(maps.Keys(metrics)) {
		if len(outMetrics) >= MaxMetrics {
			break
		}
		sk := SanitizeToken(k)
		if _, exists := outMetrics[sk]; exists {
			continue
		}
		outMetrics[sk] = metrics[k]
	}
	if len(outMetrics) == 0 {
		outMetrics = nil
	}

	return Record{
		Attrs:            outAttrs,
		Metrics:          outMetrics,
		Component:        SanitizeToken(component),
		Kind:             "receipt",
		Action:           SanitizeToken(act),
		Outcome:          outOutcome,
		SubjectDigest:    subject,
		ObservedAtUnixMs: observedAtUnixMs,
	}
}
