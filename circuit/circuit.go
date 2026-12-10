// Package circuit supplies Comlink's signed, ephemeral circuit protocol.
// It has no storage API. Speech never enters the circuit receipt hash.
package circuit

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/WillBeebe/nexum/v3/internal/message"
)

type Identity = message.Identity
type Public = message.Public

func NewIdentity() (Identity, error) { return message.NewIdentity() }

var numberPattern = regexp.MustCompile(`^[0-9a-z]{128}$`)
var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var ErrInvalid = errors.New("circuit: invalid signature, packet or transition")

// Fixed non-zero X25519 scalar used solely to reject low-order peer public keys
// without allocating RNG entropy or risking nil-key dereference during Packet.Verify.
var x25519LowOrderProbe = func() *ecdh.PrivateKey {
	var raw [32]byte
	raw[0] = 9
	k, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		panic(err)
	}
	return k
}()

const MaxText = 64 * 1024

type Credential struct {
	Number    string `json:"number"`
	Owner     Public `json:"owner"`
	Mother    []byte `json:"mother"`
	Signature []byte `json:"signature"`
}

func wire(domain string, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprintf("circuit: cannot encode protocol value: %v", err))
	}
	return append([]byte("nex/comlink/v1/"+domain+"\x00"), b...)
}
func digest(domain string, v any) string {
	h := sha256.Sum256(wire(domain, v))
	return hex.EncodeToString(h[:])
}
func (c Credential) unsigned() Credential { c.Signature = nil; return c }
func Mint(mother Identity, number string, owner Public) (Credential, error) {
	p, e := mother.Public()
	if e != nil {
		return Credential{}, e
	}
	c := Credential{Number: number, Owner: owner, Mother: p.Signing}
	c.Signature = ed25519.Sign(mother.Signing, wire("number", c.unsigned()))
	return c, c.Verify()
}
func (c Credential) Verify() error {
	if !numberPattern.MatchString(c.Number) || c.Owner.Validate() != nil || len(c.Mother) != 32 || !ed25519.Verify(c.Mother, wire("number", c.unsigned()), c.Signature) {
		return ErrInvalid
	}
	return nil
}

// Roots maps the eight-character Mother prefix to an explicitly admitted key.
func (c Credential) Admitted(roots map[string]string) error {
	if c.Verify() != nil || roots[c.Number[:8]] != base64.StdEncoding.EncodeToString(c.Mother) {
		return ErrInvalid
	}
	return nil
}
func RegistrationProof(i Identity, session string) []byte {
	return ed25519.Sign(i.Signing, wire("register", session))
}

// SessionEpoch binds packets to a connection without revealing the MCP session
// bearer identifier to the other party.
func SessionEpoch(session string) string { return digest("session-epoch", session) }
func VerifyRegistration(c Credential, session string, proof []byte) error {
	if c.Verify() != nil || len(session) < 16 || !ed25519.Verify(c.Owner.Signing, wire("register", session), proof) {
		return ErrInvalid
	}
	return nil
}
func RandomID() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

type Packet struct {
	Epoch     string `json:"epoch"`
	Kind      string `json:"kind"`
	Call      string `json:"call"`
	From      string `json:"from"`
	To        string `json:"to"`
	Type      string `json:"type"`
	Seq       uint64 `json:"seq"`
	Previous  string `json:"previous"`
	Key       []byte `json:"key,omitempty"`
	Body      []byte `json:"body,omitempty"`
	Signature []byte `json:"signature"`
}

func (p Packet) unsigned() Packet { p.Signature = nil; return p }
func (p Packet) Hash() string     { return digest("packet", p.unsigned()) }
func (p *Packet) Sign(i Identity) {
	p.Signature = ed25519.Sign(i.Signing, wire("packet", p.unsigned()))
}
func (p Packet) Verify(owner Public) error {
	if len(p.Epoch) < 16 || len(p.Epoch) > 256 || p.Kind != "comlink.circuit" || !hashPattern.MatchString(p.Call) || !numberPattern.MatchString(p.From) || !numberPattern.MatchString(p.To) || p.From == p.To || p.Seq == 0 || p.Seq > 1<<53 || len(p.Body) > MaxText+28 || owner.Validate() != nil || !ed25519.Verify(owner.Signing, wire("packet", p.unsigned()), p.Signature) {
		return ErrInvalid
	}
	switch p.Type {
	case "dial", "answer":
		if len(p.Key) != 32 || len(p.Body) != 0 {
			return ErrInvalid
		}
		k, e := ecdh.X25519().NewPublicKey(p.Key)
		if e != nil {
			return ErrInvalid
		}
		if _, e = x25519LowOrderProbe.ECDH(k); e != nil {
			return ErrInvalid
		}
	case "say", "agree":
		if len(p.Key) != 0 || len(p.Body) < 28 {
			return ErrInvalid
		}
	case "reject", "hangup":
		if len(p.Key) != 0 || len(p.Body) != 0 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

type State struct {
	ID        string            `json:"id"`
	Caller    Credential        `json:"caller"`
	Callee    Credential        `json:"callee"`
	Phase     string            `json:"phase"`
	Head      string            `json:"head"`
	Sequences map[string]uint64 `json:"sequences"`
	Dial      Packet            `json:"dial"`
	Answer    *Packet           `json:"answer,omitempty"`
}

func Open(caller, callee Credential, p Packet) (State, error) {
	if caller.Verify() != nil || callee.Verify() != nil || p.Verify(caller.Owner) != nil || p.Type != "dial" || p.From != caller.Number || p.To != callee.Number || p.Seq != 1 || p.Previous != "" {
		return State{}, ErrInvalid
	}
	s := State{ID: p.Call, Caller: caller, Callee: callee, Phase: "ringing", Head: p.Hash(), Sequences: map[string]uint64{p.From: 1}, Dial: p}
	if s.validate() != nil {
		return State{}, ErrInvalid
	}
	return s, nil
}
func Apply(s State, p Packet) (State, error) {
	if s.validate() != nil {
		return s, ErrInvalid
	}
	owner, other := s.Caller, s.Callee
	if p.From == s.Callee.Number {
		owner, other = s.Callee, s.Caller
	}
	if p.Epoch != s.Dial.Epoch || p.Call != s.ID || p.From != owner.Number || p.To != other.Number || p.Verify(owner.Owner) != nil || p.Previous != s.Head || p.Seq != s.Sequences[p.From]+1 {
		return s, ErrInvalid
	}
	next := s
	next.Sequences = map[string]uint64{}
	for k, v := range s.Sequences {
		next.Sequences[k] = v
	}
	switch p.Type {
	case "answer", "reject":
		if s.Phase != "ringing" || p.From != s.Callee.Number {
			return s, ErrInvalid
		}
		if p.Type == "answer" {
			next.Phase = "accepted"
			next.Answer = &p
		} else {
			next.Phase = "rejected"
		}
	case "say", "agree":
		if s.Phase != "accepted" {
			return s, ErrInvalid
		}
	case "hangup":
		if s.Phase != "accepted" && s.Phase != "ringing" {
			return s, ErrInvalid
		}
		next.Phase = "closed"
	default:
		return s, ErrInvalid
	}
	next.Sequences[p.From] = p.Seq
	// say and agree stay out of the receipt head. JSON state is not a replay
	// of those packets; Open and Apply remain the transition authority.
	if p.Type != "say" && p.Type != "agree" {
		next.Head = p.Hash()
	}
	if next.validate() != nil {
		return s, ErrInvalid
	}
	return next, nil
}

// validate checks credentials, phase, id, head and sequence-map shape.
// Accepted carries a verified answer bound to the dial. Ringing and rejected
// do not. Closed may be a ringing close (no answer) or an answered close.
// Exported JSON does not prove the speech sequence.
func (s State) validate() error {
	if s.Caller.Verify() != nil || s.Callee.Verify() != nil || s.Caller.Number == s.Callee.Number {
		return ErrInvalid
	}
	if !hashPattern.MatchString(s.ID) || s.ID != s.Dial.Call || !hashPattern.MatchString(s.Head) {
		return ErrInvalid
	}
	if s.Dial.Verify(s.Caller.Owner) != nil || s.Dial.Type != "dial" || s.Dial.From != s.Caller.Number || s.Dial.To != s.Callee.Number || s.Dial.Seq != 1 || s.Dial.Previous != "" {
		return ErrInvalid
	}
	if len(s.Sequences) == 0 || len(s.Sequences) > 2 || s.Sequences[s.Caller.Number] == 0 {
		return ErrInvalid
	}
	for number, seq := range s.Sequences {
		if (number != s.Caller.Number && number != s.Callee.Number) || seq == 0 || seq > 1<<53 {
			return ErrInvalid
		}
	}
	switch s.Phase {
	case "ringing":
		if s.Answer != nil || s.Head != s.Dial.Hash() || len(s.Sequences) != 1 || s.Sequences[s.Caller.Number] != 1 {
			return ErrInvalid
		}
	case "rejected":
		if s.Answer != nil || s.Sequences[s.Callee.Number] == 0 {
			return ErrInvalid
		}
	case "accepted":
		if s.boundAnswer() != nil || s.Head != s.Answer.Hash() || s.Sequences[s.Callee.Number] == 0 {
			return ErrInvalid
		}
	case "closed":
		if s.Answer != nil && (s.boundAnswer() != nil || s.Sequences[s.Callee.Number] == 0) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// boundAnswer requires the callee's signed answer to name this dial, its
// endpoints and its epoch. A closed circuit may keep that answer.
func (s State) boundAnswer() error {
	if s.Answer == nil {
		return ErrInvalid
	}
	a := *s.Answer
	if a.Type != "answer" || a.Verify(s.Callee.Owner) != nil || a.From != s.Callee.Number || a.To != s.Caller.Number || a.Call != s.ID || a.Epoch != s.Dial.Epoch || a.Seq != 1 || a.Previous != s.Dial.Hash() {
		return ErrInvalid
	}
	return nil
}
func Ephemeral() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

// Key derives a fresh circuit key from both signed ephemeral contributions.
// The local role is whichever signed contribution matches private. peer must
// be the other contribution. A nil key or a mismatched handshake is refused.
func Key(private *ecdh.PrivateKey, peer []byte, s State) ([]byte, error) {
	if private == nil || s.validate() != nil || s.Phase != "accepted" || s.Answer == nil {
		return nil, ErrInvalid
	}
	local := private.PublicKey().Bytes()
	var counterparty []byte
	switch {
	case bytes.Equal(local, s.Dial.Key):
		counterparty = s.Answer.Key
	case bytes.Equal(local, s.Answer.Key):
		counterparty = s.Dial.Key
	default:
		return nil, ErrInvalid
	}
	if len(counterparty) != len(peer) || !bytes.Equal(peer, counterparty) {
		return nil, ErrInvalid
	}
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, ErrInvalid
	}
	shared, err := private.ECDH(pub)
	if err != nil {
		return nil, ErrInvalid
	}
	return hkdf.Key(sha256.New, shared, nil, "nex/comlink/circuit-key/v1/"+s.Head, 32)
}
func aad(p Packet) []byte { p.Body = nil; p.Signature = nil; return wire("speech", p) }
func aead(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(b)
}
func Seal(key, text []byte, p *Packet, i Identity) error {
	if (p.Type != "say" && p.Type != "agree") || len(text) > MaxText {
		return ErrInvalid
	}
	g, e := aead(key)
	if e != nil {
		return e
	}
	nonce := make([]byte, g.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return e
	}
	p.Body = g.Seal(nonce, nonce, text, aad(*p))
	p.Sign(i)
	return nil
}
func Unseal(key []byte, p Packet, owner Public) ([]byte, error) {
	if (p.Type != "say" && p.Type != "agree") || p.Verify(owner) != nil {
		return nil, ErrInvalid
	}
	g, e := aead(key)
	if e != nil {
		return nil, e
	}
	return g.Open(nil, p.Body[:g.NonceSize()], p.Body[g.NonceSize():], aad(p))
}

// Expiration is an exchange timer, never a claim of fulfillment or payment.
var RingTimeout = 30 * time.Second

func (s State) String() string { return fmt.Sprintf("%s %s", s.ID, s.Phase) }
