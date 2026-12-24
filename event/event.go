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
	"slices"
	"strings"
	"sync"

	"github.com/WillBeebe/nexum/v3/event/internal/eventw5"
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

func boundedStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return ""
}

func isLowerAlnum(b byte) bool {
	ok, err := eventw5.TryIsLowerAlnum(b)
	return err == nil && ok
}

func isToken(s string) bool {
	ok, err := eventw5.TryIsToken(int64(len(s)), boundedStr(s, 128))
	return err == nil && ok
}

func isDigest(s string) bool {
	ok, err := eventw5.TryIsDigest(int64(len(s)), boundedStr(s, 128))
	return err == nil && ok
}

// Validate checks required tokens, optional tokens and digests, map cardinality
// limits, attribute value encoding, and non-negative numeric fields.
func (r Record) Validate() error {
	var attrEntries []eventw5.AttrCheckEntry
	if len(r.Attrs) <= MaxAttrs {
		attrEntries = make([]eventw5.AttrCheckEntry, 0, len(r.Attrs))
		for _, k := range slices.Sorted(maps.Keys(r.Attrs)) {
			v := r.Attrs[k]
			var vb []uint8
			if len(v) <= MaxValueLen {
				vb = []byte(v)
			}
			attrEntries = append(attrEntries, eventw5.AttrCheckEntry{
				KeyLen:   int64(len(k)),
				Key:      boundedStr(k, 128),
				ValLen:   int64(len(v)),
				ValBytes: vb,
			})
		}
	}
	var metricEntries []eventw5.MetricKeyEntry
	if len(r.Metrics) <= MaxMetrics {
		metricEntries = make([]eventw5.MetricKeyEntry, 0, len(r.Metrics))
		for _, k := range slices.Sorted(maps.Keys(r.Metrics)) {
			metricEntries = append(metricEntries, eventw5.MetricKeyEntry{
				KeyLen: int64(len(k)),
				Key:    boundedStr(k, 128),
			})
		}
	}
	dec, err := eventw5.TryValidateRecord(eventw5.RecordValidationInput{
		AttrsCount:       int64(len(r.Attrs)),
		MetricsCount:     int64(len(r.Metrics)),
		ComponentLen:     int64(len(r.Component)),
		Component:        boundedStr(r.Component, 128),
		KindLen:          int64(len(r.Kind)),
		Kind:             boundedStr(r.Kind, 128),
		ActionLen:        int64(len(r.Action)),
		Action:           boundedStr(r.Action, 128),
		OutcomeLen:       int64(len(r.Outcome)),
		Outcome:          boundedStr(r.Outcome, 128),
		CodifyTargetLen:  int64(len(r.CodifyTarget)),
		CodifyTarget:     boundedStr(r.CodifyTarget, 128),
		OriginLen:        int64(len(r.Origin)),
		Origin:           boundedStr(r.Origin, 128),
		SubjectDigestLen: int64(len(r.SubjectDigest)),
		SubjectDigest:    boundedStr(r.SubjectDigest, 128),
		PolicyDigestLen:  int64(len(r.PolicyDigest)),
		PolicyDigest:     boundedStr(r.PolicyDigest, 128),
		PrevDigestLen:    int64(len(r.PrevDigest)),
		PrevDigest:       boundedStr(r.PrevDigest, 128),
		ObservedAtUnixMs: r.ObservedAtUnixMs,
		Count:            r.Count,
		Attrs:            attrEntries,
		Metrics:          metricEntries,
	})
	if err != nil {
		return fmt.Errorf("event: validation failed: %w", err)
	}
	if dec.Ok {
		return nil
	}
	switch dec.ErrCode {
	case "too_many_attrs":
		return fmt.Errorf("event: attrs count %d exceeds %d", dec.Actual, MaxAttrs)
	case "too_many_metrics":
		return fmt.Errorf("event: metrics count %d exceeds %d", dec.Actual, MaxMetrics)
	case "invalid_component":
		return errors.New("event: invalid component")
	case "invalid_kind":
		return errors.New("event: invalid kind")
	case "invalid_action":
		return errors.New("event: invalid action")
	case "invalid_outcome":
		return errors.New("event: invalid outcome")
	case "invalid_codify_target":
		return errors.New("event: invalid codify_target")
	case "invalid_origin":
		return errors.New("event: invalid origin")
	case "invalid_subject_digest":
		return errors.New("event: invalid subject_digest")
	case "invalid_policy_digest":
		return errors.New("event: invalid policy_digest")
	case "invalid_prev_digest":
		return errors.New("event: invalid prev_digest")
	case "neg_observed_at":
		return errors.New("event: observed_at_unix_ms must be non-negative")
	case "neg_count":
		return errors.New("event: count must be non-negative")
	case "invalid_attr_key":
		return errors.New("event: invalid attr key")
	case "attr_too_long":
		return fmt.Errorf("event: attr %q value length %d exceeds %d", dec.Key, dec.Actual, MaxValueLen)
	case "attr_bad_utf8":
		return fmt.Errorf("event: attr %q value is not valid UTF-8", dec.Key)
	case "attr_control":
		return fmt.Errorf("event: attr %q value contains disallowed control character", dec.Key)
	case "invalid_metric_key":
		return errors.New("event: invalid metric key")
	default:
		return errors.New("event: invalid record")
	}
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
	pubOK := false
	var pubErr error
	if sign != nil {
		pubErr = pub.Validate()
		pubOK = pubErr == nil
	}
	var recErr error
	recOK := false
	if sign != nil && pubOK {
		recErr = r.Validate()
		recOK = recErr == nil
	}
	pre, err := eventw5.TryValidateSignWithPre(sign != nil, pubOK, recOK)
	if err != nil {
		return Envelope{}, err
	}
	if !pre.Ok {
		switch pre.ErrCode {
		case "nil_signer":
			return Envelope{}, errors.New("event: nil signer")
		case "invalid_author":
			return Envelope{}, fmt.Errorf("event: invalid author: %w", pubErr)
		default:
			return Envelope{}, recErr
		}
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
	szDec, err := eventw5.TryValidateSignWithSize(int64(len(raw)))
	if err != nil {
		return Envelope{}, err
	}
	if !szDec.Ok {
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
	schemaOK := e.Schema == Schema
	var recErr error
	recOK := false
	if schemaOK {
		recErr = e.Record.Validate()
		recOK = recErr == nil
	}
	var rawLen int64
	if schemaOK && recOK && len(e.Author.Signing) <= MaxEnvelopeBytes && len(e.Author.Encryption) <= MaxEnvelopeBytes && len(e.Signature) <= MaxEnvelopeBytes {
		raw, err := json.Marshal(e)
		if err != nil {
			return fmt.Errorf("event: marshal envelope: %w", err)
		}
		rawLen = int64(len(raw))
	}
	dec, err := eventw5.TryValidateEnvelopeMeta(schemaOK, recOK, int64(len(e.Author.Signing)), int64(len(e.Author.Encryption)), int64(len(e.Signature)), rawLen)
	if err != nil {
		return err
	}
	if !dec.Ok {
		switch dec.ErrCode {
		case "unsupported_schema":
			return errors.New("event: unsupported schema")
		case "invalid_record":
			return recErr
		case "envelope_exceeds_limit":
			return fmt.Errorf("event: envelope exceeds %d bytes", MaxEnvelopeBytes)
		case "envelope_exceeds_bytes":
			return fmt.Errorf("event: envelope exceeds %d bytes (%d)", MaxEnvelopeBytes, dec.Actual)
		case "invalid_sig_len":
			return errors.New("event: invalid signature length")
		default:
			return errors.New("event: invalid envelope")
		}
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
		verr := env.Verify()
		authorMatch := pinAuthorID == "" || env.Author.ID() == pinAuthorID
		dec, err := eventw5.TryValidateChainStep(eventw5.ChainStepInput{
			Idx:                int64(i),
			EnvOk:              verr == nil,
			HasPin:             pinAuthorID != "",
			AuthorMatches:      authorMatch,
			Seq:                env.Record.Seq,
			PrevDigestLen:      int64(len(env.Record.PrevDigest)),
			PrevDigest:         boundedStr(env.Record.PrevDigest, 128),
			PrevSeq:            prevSeq,
			ExpectedPrevDigest: prevDigest,
		})
		if err != nil {
			return fmt.Errorf("event: chain[%d]: %w", i, err)
		}
		if !dec.Ok {
			switch dec.ErrCode {
			case "verify_failed":
				return fmt.Errorf("event: chain[%d]: %w", i, verr)
			case "author_mismatch":
				return fmt.Errorf("event: chain[%d]: author mismatch", i)
			case "chain0_seq_zero":
				return errors.New("event: chain[0]: seq must be >= 1")
			case "chain0_prev_not_genesis":
				return errors.New("event: chain[0]: prev_digest must be genesis")
			case "seq_overflow":
				return fmt.Errorf("event: chain[%d]: seq overflow after %d", i, prevSeq)
			case "non_sequential_seq":
				return fmt.Errorf("event: chain[%d]: non-sequential seq %d (want %d)", i, env.Record.Seq, prevSeq+1)
			case "prev_digest_mismatch":
				return fmt.Errorf("event: chain[%d]: prev_digest mismatch", i)
			default:
				return fmt.Errorf("event: chain[%d]: invalid chain", i)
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
	if len(s) > 65536 {
		// Advance past leading non-alphanumeric bytes safely before passing a bounded slice.
		start := 0
		for start < len(s) && !isLowerAlnum(s[start]) {
			start++
		}
		s = s[start:min(len(s), start+1024)]
	}
	res, err := eventw5.TrySanitizeTokenBytes([]byte(s))
	if err != nil || !res.Ok || len(res.Val) == 0 {
		return "other"
	}
	return string(res.Val)
}

// SanitizeValue normalizes invalid UTF-8, replaces NUL, CR, and LF with spaces,
// trims surrounding whitespace, and truncates on a UTF-8 rune boundary to at
// most MaxValueLen bytes.
func SanitizeValue(raw string) string {
	b := []byte(raw)
	if len(b) > 65536 {
		s := strings.ToValidUTF8(raw, "\uFFFD")
		s = strings.Map(func(r rune) rune {
			if r == '\x00' || r == '\r' || r == '\n' {
				return ' '
			}
			return r
		}, s)
		s = strings.TrimSpace(s)
		cut, err := eventw5.TryUtf8Cut256([]byte(s[:min(len(s), 512)]))
		if err != nil {
			return ""
		}
		return s[:cut]
	}
	res, err := eventw5.TrySanitizeValueBytes(b)
	if err != nil || !res.Ok {
		return ""
	}
	return string(res.Val)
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
	trimmedAct := strings.TrimSpace(action)
	trimmedOutcome := strings.TrimSpace(outcome)
	var receiptSeq uint64
	if receipt.Seq > 0 {
		receiptSeq = uint64(receipt.Seq)
	}
	plan, err := eventw5.TryPlanFromReceiptMeta(eventw5.FromReceiptMetaInput{
		ObservedAtUnixMs: observedAtUnixMs,
		ActionLen:        int64(len(trimmedAct)),
		ActionEmpty:      trimmedAct == "",
		OutcomeEmpty:     trimmedOutcome == "",
		HasValidSubject:  isDigest(receipt.Hash),
		HasValidPrevHash: isDigest(receipt.PrevHash) || receipt.PrevHash == GenesisPrev,
		ActorKeyLen:      int64(len(receipt.ActorKey)),
		ActorSigLen:      int64(len(receipt.ActorSignature)),
		ReceiptSeq:       receiptSeq,
		ReceiptAtZero:    receipt.At.IsZero(),
	})
	if err != nil {
		if observedAtUnixMs < 0 {
			observedAtUnixMs = 0
		}
		plan = eventw5.FromReceiptMetaPlan{
			ObservedAtUnixMs:      observedAtUnixMs,
			UseReceiptAction:      trimmedAct == "",
			IncludeOutcome:        trimmedOutcome != "",
			UseReceiptSubject:     isDigest(receipt.Hash),
			IncludePrevHash:       isDigest(receipt.PrevHash) || receipt.PrevHash == GenesisPrev,
			IncludeActorKeyDigest: len(receipt.ActorKey) > 0,
			IncludeReceiptSigned:  len(receipt.ActorKey) > 0 && len(receipt.ActorSignature) > 0,
			IncludeReceiptSeq:     receipt.Seq > 0,
			IncludeReceiptAt:      !receipt.At.IsZero(),
		}
	}
	act := trimmedAct
	if plan.UseReceiptAction {
		act = receipt.Action
	}
	var outOutcome string
	if plan.IncludeOutcome {
		outOutcome = SanitizeToken(outcome)
	}
	subject := receipt.Hash
	if !plan.UseReceiptSubject {
		if d, herr := nex.TryHash(receipt); herr == nil {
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
	if plan.IncludePrevHash {
		outAttrs["receipt_prev_hash"] = receipt.PrevHash
	}
	if plan.IncludeActorKeyDigest {
		sum := sha256.Sum256(receipt.ActorKey)
		outAttrs["receipt_actor_key_digest"] = hex.EncodeToString(sum[:])
	}
	if plan.IncludeReceiptSigned {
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
	if plan.IncludeReceiptSeq {
		outMetrics["receipt_seq"] = int64(receipt.Seq)
	}
	if plan.IncludeReceiptAt {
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
		ObservedAtUnixMs: plan.ObservedAtUnixMs,
	}
}
