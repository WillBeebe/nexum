// Package message implements consent to open a sealed message. Acceptance is
// consent to receive this envelope, not agreement to its undisclosed contents.
// Text and content keys stay at the agents; the relay validates signed steps.
package message

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/internal/message/internal/messagew5"
)

const (
	Kind          = "message.sealed/v1"
	MaxText       = 64 * 1024
	MaxInvitation = 1024
	HPKESuite     = "HPKE-X25519-HKDF-SHA256-AES256GCM"
)

func boundedStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return ""
}

func mapMsgErr(dec messagew5.MsgDecision, ferr error) error {
	if ferr != nil {
		return ErrInvalid
	}
	if dec.Ok {
		return nil
	}
	switch dec.ErrCode {
	case "ErrParty":
		return ErrParty
	case "ErrState":
		return ErrState
	case "ErrExpired":
		return ErrExpired
	case "ErrNotReady":
		return ErrNotReady
	default:
		return ErrInvalid
	}
}

func supportedKeySuite(s string) bool {
	ok, err := messagew5.TrySupportedKeySuite(int64(len(s)), boundedStr(s, 64))
	return err == nil && ok
}

var (
	ErrInvalid  = errors.New("message: invalid signed envelope or receipt")
	ErrParty    = errors.New("message: wrong party")
	ErrState    = errors.New("message: illegal state transition")
	ErrExpired  = errors.New("message: offer expired")
	ErrNotReady = errors.New("message: key not released")
)

// Public is a self-certifying identity. Pin the complete record out of band;
// its ID commits to both keys. A future number registry can resolve to this ID.
type Public struct {
	Signing    []byte `json:"signing_key"`
	Encryption []byte `json:"encryption_key"`
}

const (
	publicIDPrefix = "nex/message/v1/identity\x00{\"signing_key\":"
	publicIDMiddle = ",\"encryption_key\":"
)

func (p Public) ID() string {
	sigLen := 4 // "null"
	if p.Signing != nil {
		sigLen = 2 + base64.StdEncoding.EncodedLen(len(p.Signing))
	}
	encLen := 4 // "null"
	if p.Encryption != nil {
		encLen = 2 + base64.StdEncoding.EncodedLen(len(p.Encryption))
	}
	total := len(publicIDPrefix) + sigLen + len(publicIDMiddle) + encLen + 1

	var stackBuf [256]byte
	var buf []byte
	if total <= len(stackBuf) {
		buf = stackBuf[:total]
	} else {
		buf = make([]byte, total)
	}

	pos := copy(buf, publicIDPrefix)
	if p.Signing == nil {
		pos += copy(buf[pos:], "null")
	} else {
		buf[pos] = '"'
		pos++
		base64.StdEncoding.Encode(buf[pos:], p.Signing)
		pos += base64.StdEncoding.EncodedLen(len(p.Signing))
		buf[pos] = '"'
		pos++
	}
	pos += copy(buf[pos:], publicIDMiddle)
	if p.Encryption == nil {
		pos += copy(buf[pos:], "null")
	} else {
		buf[pos] = '"'
		pos++
		base64.StdEncoding.Encode(buf[pos:], p.Encryption)
		pos += base64.StdEncoding.EncodedLen(len(p.Encryption))
		buf[pos] = '"'
		pos++
	}
	buf[pos] = '}'

	sum := sha256.Sum256(buf)
	var hexBuf [64]byte
	hex.Encode(hexBuf[:], sum[:])
	return string(hexBuf[:])
}

var x25519LowOrderProbe = func() *ecdh.PrivateKey {
	var probe [32]byte
	probe[0] = 1
	k, err := ecdh.X25519().NewPrivateKey(probe[:])
	if err != nil {
		panic(err)
	}
	return k
}()

const (
	x25519CacheShards      = 16
	x25519CachePerShardMax = 256
)

type x25519KeyShard struct {
	mu    sync.RWMutex
	keys  map[[32]byte]struct{}
	order [][32]byte
}

var validX25519Keys [x25519CacheShards]x25519KeyShard

func validX25519CacheHas(key [32]byte) bool {
	s := &validX25519Keys[key[0]&(x25519CacheShards-1)]
	s.mu.RLock()
	_, ok := s.keys[key]
	s.mu.RUnlock()
	return ok
}

func validX25519CachePut(key [32]byte) {
	s := &validX25519Keys[key[0]&(x25519CacheShards-1)]
	s.mu.Lock()
	if s.keys == nil {
		s.keys = make(map[[32]byte]struct{}, 32)
	}
	if _, exists := s.keys[key]; !exists {
		if len(s.keys) >= x25519CachePerShardMax && len(s.order) > 0 {
			evict := s.order[0]
			s.order = s.order[1:]
			delete(s.keys, evict)
		}
		s.keys[key] = struct{}{}
		s.order = append(s.order, key)
	}
	s.mu.Unlock()
}

func allZero32(b []byte) bool {
	if len(b) < 32 {
		return false
	}
	ok, err := messagew5.TryAllZero32(b[:32])
	return err == nil && ok
}

func (p Public) Validate() error {
	var enc []byte
	if len(p.Encryption) <= 64 {
		enc = p.Encryption
	}
	if ok, err := messagew5.TryValidatePublicShape(int64(len(p.Signing)), enc); err != nil || !ok {
		return ErrInvalid
	}
	var key [32]byte
	copy(key[:], p.Encryption)
	if validX25519CacheHas(key) {
		return nil
	}
	peer, err := ecdh.X25519().NewPublicKey(p.Encryption)
	if err != nil {
		return err
	}
	// NewPublicKey checks length only. ECDH also rejects low-order keys that
	// would make the shared secret all zero. Validated keys are memoized in a
	// bounded sharded cache so repeated signature/bundle verifications run in O(1).
	if _, err = x25519LowOrderProbe.ECDH(peer); err != nil {
		return err
	}
	validX25519CachePut(key)
	return nil
}

// Identity is private agent state, never sent to the relay.
type Identity struct {
	Signing    []byte `json:"signing_private"`
	Encryption []byte `json:"encryption_private"`
}

func NewIdentity() (Identity, error) {
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	encryption, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	return Identity{Signing: signing, Encryption: encryption.Bytes()}, nil
}

func (i Identity) Public() (Public, error) {
	var matchesSeed bool
	var want ed25519.PrivateKey
	if len(i.Signing) == ed25519.PrivateKeySize {
		want = ed25519.NewKeyFromSeed(i.Signing[:ed25519.SeedSize])
		matchesSeed = subtle.ConstantTimeCompare([]byte(want), i.Signing) == 1
	}
	if ok, err := messagew5.TryValidateIdentityShape(int64(len(i.Signing)), matchesSeed); err != nil || !ok {
		return Public{}, ErrInvalid
	}
	k, err := ecdh.X25519().NewPrivateKey(i.Encryption)
	if err != nil {
		return Public{}, err
	}
	return Public{Signing: []byte(want.Public().(ed25519.PublicKey)), Encryption: k.PublicKey().Bytes()}, nil
}

type Terms struct {
	Kind           string     `json:"kind"`
	ID             string     `json:"id"`
	Sender         Public     `json:"sender"`
	Recipient      Public     `json:"recipient"`
	Invitation     string     `json:"invitation"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	ReleaseBy      *time.Time `json:"release_by,omitempty"`
	KeySuite       string     `json:"key_suite,omitempty"`
	ConversationID string     `json:"conversation_id,omitempty"`
	ReplyTo        string     `json:"reply_to,omitempty"`
	ReplyChain     string     `json:"reply_chain,omitempty"`
}

type Offer struct {
	Terms      Terms  `json:"terms"`
	Ciphertext []byte `json:"ciphertext"`
	Signature  []byte `json:"signature"`
}

func (o Offer) unsigned() Offer { o.Signature = nil; return o }
func (o Offer) Hash() string    { return digest("offer", o.unsigned()) }

func (o Offer) Verify() error {
	t := o.Terms
	var rbSec, rbNsec int64
	if t.ReleaseBy != nil {
		rbSec, rbNsec = t.ReleaseBy.Unix(), int64(t.ReleaseBy.Nanosecond())
	}
	dec, err := messagew5.TryValidateOffer(messagew5.OfferVerifySpec{
		KeySuiteLen:      int64(len(t.KeySuite)),
		KeySuite:         boundedStr(t.KeySuite, 64),
		ConvIdLen:        int64(len(t.ConversationID)),
		ConvId:           boundedStr(t.ConversationID, 128),
		ReplyToLen:       int64(len(t.ReplyTo)),
		ReplyTo:          boundedStr(t.ReplyTo, 128),
		ReplyChainLen:    int64(len(t.ReplyChain)),
		ReplyChain:       boundedStr(t.ReplyChain, 128),
		HasReleaseBy:     t.ReleaseBy != nil,
		ReleaseBySec:     rbSec,
		ReleaseByNsec:    rbNsec,
		KindLen:          int64(len(t.Kind)),
		Kind:             boundedStr(t.Kind, 64),
		IdLen:            int64(len(t.ID)),
		Id:               boundedStr(t.ID, 128),
		SenderValid:      t.Sender.Validate() == nil,
		RecipientValid:   t.Recipient.Validate() == nil,
		SameParty:        t.Sender.ID() == t.Recipient.ID(),
		InvitationLen:    int64(len(t.Invitation)),
		InvitationUtf8Ok: utf8.ValidString(t.Invitation),
		CreatedZero:      t.CreatedAt.IsZero(),
		CreatedSec:       t.CreatedAt.Unix(),
		CreatedNsec:      int64(t.CreatedAt.Nanosecond()),
		ExpiresSec:       t.ExpiresAt.Unix(),
		ExpiresNsec:      int64(t.ExpiresAt.Nanosecond()),
		CiphertextLen:    int64(len(o.Ciphertext)),
		SigOk:            verify(t.Sender, "offer", o.unsigned(), o.Signature),
	})
	return mapMsgErr(dec, err)
}

type Decision struct {
	EnvelopeHash string    `json:"envelope_hash"`
	Action       string    `json:"action"` // agree | reject
	At           time.Time `json:"at"`
	Signature    []byte    `json:"signature"`
}

func (d Decision) unsigned() Decision { d.Signature = nil; return d }
func (d Decision) Hash() string       { return digest("decision", d.unsigned()) }
func (d Decision) Verify(o Offer) error {
	dec, err := messagew5.TryValidateDecision(messagew5.DecisionVerifySpec{
		OfferOk:        o.Verify() == nil,
		EnvelopeHashEq: d.EnvelopeHash == o.Hash(),
		Action:         boundedStr(d.Action, 16),
		AtSec:          d.At.Unix(),
		AtNsec:         int64(d.At.Nanosecond()),
		CreatedSec:     o.Terms.CreatedAt.Unix(),
		CreatedNsec:    int64(o.Terms.CreatedAt.Nanosecond()),
		ExpiresSec:     o.Terms.ExpiresAt.Unix(),
		ExpiresNsec:    int64(o.Terms.ExpiresAt.Nanosecond()),
		SigOk:          verify(o.Terms.Recipient, "decision", d.unsigned(), d.Signature),
	})
	return mapMsgErr(dec, err)
}

func Decide(i Identity, o Offer, action string, now time.Time) (Decision, error) {
	p, err := i.Public()
	if err != nil {
		return Decision{}, err
	}
	if err := o.Verify(); err != nil {
		return Decision{}, err
	}
	at := now.UTC()
	dec, ferr := messagew5.TryValidateDecidePre(
		p.ID() == o.Terms.Recipient.ID(),
		int64(len(action)),
		boundedStr(action, 16),
		at.Unix(), int64(at.Nanosecond()),
		o.Terms.CreatedAt.Unix(), int64(o.Terms.CreatedAt.Nanosecond()),
		o.Terms.ExpiresAt.Unix(), int64(o.Terms.ExpiresAt.Nanosecond()),
	)
	if merr := mapMsgErr(dec, ferr); merr != nil {
		return Decision{}, merr
	}
	d := Decision{EnvelopeHash: o.Hash(), Action: action, At: at}
	d.Signature = sign(i, "decision", d.unsigned())
	if err := d.Verify(o); err != nil {
		return Decision{}, err
	}
	return d, nil
}

type Release struct {
	EnvelopeHash   string `json:"envelope_hash"`
	AcceptanceHash string `json:"acceptance_hash"`
	Ephemeral      []byte `json:"ephemeral_key"`
	WrappedKey     []byte `json:"wrapped_key"`
	Signature      []byte `json:"signature"`
}

func (r Release) unsigned() Release { r.Signature = nil; return r }
func (r Release) Verify(o Offer, d Decision) error {
	dec, err := messagew5.TryValidateRelease(messagew5.ReleaseVerifySpec{
		DecisionOk:       d.Verify(o) == nil,
		DecisionAction:   boundedStr(d.Action, 16),
		EnvelopeHashEq:   r.EnvelopeHash == o.Hash(),
		AcceptanceHashEq: r.AcceptanceHash == d.Hash(),
		EphemeralLen:     int64(len(r.Ephemeral)),
		WrappedKeyLen:    int64(len(r.WrappedKey)),
		SigOk:            verify(o.Terms.Sender, "release", r.unsigned(), r.Signature),
	})
	return mapMsgErr(dec, err)
}

// Record is a linked chain of signed receipts: offer -> decision -> release.
// Each step commits to its predecessor; the relay cannot substitute an offer
// or invent either agent's consent. This is not distributed finality.
type Record struct {
	Offer    Offer     `json:"offer"`
	Decision *Decision `json:"decision,omitempty"`
	Release  *Release  `json:"release,omitempty"`
}

func (r Record) Verify() error {
	if err := r.Offer.Verify(); err != nil {
		return err
	}
	if r.Decision != nil {
		if err := r.Decision.Verify(r.Offer); err != nil {
			return err
		}
	}
	if r.Release != nil {
		if r.Decision == nil {
			return ErrInvalid
		}
		return r.Release.Verify(r.Offer, *r.Decision)
	}
	return nil
}

func (r Record) State(now time.Time) string {
	var decAction string
	if r.Decision != nil {
		decAction = boundedStr(r.Decision.Action, 16)
	}
	var rbSec, rbNsec int64
	if r.Offer.Terms.ReleaseBy != nil {
		rbSec, rbNsec = r.Offer.Terms.ReleaseBy.Unix(), int64(r.Offer.Terms.ReleaseBy.Nanosecond())
	}
	st, err := messagew5.TryRecordState(
		r.Release != nil,
		r.Decision != nil,
		decAction,
		r.Offer.Terms.ReleaseBy != nil,
		now.Unix(), int64(now.Nanosecond()),
		rbSec, rbNsec,
		r.Offer.Terms.ExpiresAt.Unix(), int64(r.Offer.Terms.ExpiresAt.Nanosecond()),
	)
	if err != nil {
		return "expired"
	}
	return st
}

// canonicalStatus is the stored relay fact. Expiry is evaluated from the
// offer timestamp when a caller asks; it is not written as a status.
func canonicalStatus(r Record) string {
	var decAction string
	if r.Decision != nil {
		decAction = boundedStr(r.Decision.Action, 16)
	}
	st, err := messagew5.TryCanonicalStatus(r.Release != nil, r.Decision != nil, decAction)
	if err != nil {
		return "offered"
	}
	return st
}

func (r Record) ApplyDecision(d Decision, now time.Time) (Record, error) {
	if err := d.Verify(r.Offer); err != nil {
		return r, err
	}
	nowPlusMin := now.Add(time.Minute)
	equalExisting := r.Decision != nil && equalJSON(*r.Decision, d)
	dec, ferr := messagew5.TryPlanApplyDecision(
		true,
		r.Decision != nil,
		equalExisting,
		now.Unix(), int64(now.Nanosecond()),
		r.Offer.Terms.ExpiresAt.Unix(), int64(r.Offer.Terms.ExpiresAt.Nanosecond()),
		d.At.Unix(), int64(d.At.Nanosecond()),
		nowPlusMin.Unix(), int64(nowPlusMin.Nanosecond()),
	)
	if merr := mapMsgErr(dec, ferr); merr != nil {
		return r, merr
	}
	if dec.Action == "noop" {
		return r, nil
	}
	r.Decision = &d
	return r, nil
}

func (r Record) ApplyRelease(release Release) (Record, error) {
	return r.ApplyReleaseAt(release, time.Time{})
}

func (r Record) ApplyReleaseAt(release Release, now time.Time) (Record, error) {
	if r.Decision == nil {
		return r, ErrState
	}
	if err := release.Verify(r.Offer, *r.Decision); err != nil {
		return r, err
	}
	equalExisting := r.Release != nil && equalJSON(*r.Release, release)
	var rbSec, rbNsec int64
	if r.Offer.Terms.ReleaseBy != nil {
		rbSec, rbNsec = r.Offer.Terms.ReleaseBy.Unix(), int64(r.Offer.Terms.ReleaseBy.Nanosecond())
	}
	dec, ferr := messagew5.TryPlanApplyRelease(
		true,
		true,
		r.Release != nil,
		equalExisting,
		now.IsZero(),
		r.Offer.Terms.ReleaseBy != nil,
		now.Unix(), int64(now.Nanosecond()),
		rbSec, rbNsec,
	)
	if merr := mapMsgErr(dec, ferr); merr != nil {
		return r, merr
	}
	if dec.Action == "noop" {
		return r, nil
	}
	r.Release = &release
	return r, nil
}

func wire(domain string, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("message: cannot encode protocol value: %v", err))
	}
	return append([]byte("nex/message/v1/"+domain+"\x00"), b...)
}
func digest(domain string, v any) string {
	h := sha256.Sum256(wire(domain, v))
	return hex.EncodeToString(h[:])
}
func sign(i Identity, domain string, v any) []byte {
	return ed25519.Sign(i.Signing, wire(domain, v))
}
func verify(p Public, domain string, v any, sig []byte) bool {
	return len(p.Signing) == ed25519.PublicKeySize && ed25519.Verify(p.Signing, wire(domain, v), sig)
}
func equalJSON(a, b any) bool { return string(wire("equal", a)) == string(wire("equal", b)) }
func validID(id string) bool  { return validHash(id) }

// validHash accepts exactly a lowercase 64-hex digest, like Record hashes.
func validHash(h string) bool {
	ok, err := messagew5.TryValidHash(int64(len(h)), boundedStr(h, 128))
	return err == nil && ok
}
