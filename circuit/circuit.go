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
	"maps"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit/internal/circuitcore"
	"github.com/WillBeebe/nexum/v3/internal/message"
)

type Identity = message.Identity
type Public = message.Public

func NewIdentity() (Identity, error) { return message.NewIdentity() }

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
	sigOK := len(c.Mother) == 32 && ed25519.Verify(c.Mother, wire("number", c.unsigned()), c.Signature)
	ok, err := circuitcore.TryCheckCredential(c.Number, c.Owner.Validate() == nil, int64(len(c.Mother)), sigOK)
	if err != nil || !ok {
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
	credOK := c.Verify() == nil
	sigOK := credOK && ed25519.Verify(c.Owner.Signing, wire("register", session), proof)
	ok, err := circuitcore.TryCheckRegistration(credOK, int64(len(session)), sigOK)
	if err != nil || !ok {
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

func x25519Valid(key []byte) bool {
	if len(key) != 32 {
		return false
	}
	k, err := ecdh.X25519().NewPublicKey(key)
	if err != nil {
		return false
	}
	_, err = x25519LowOrderProbe.ECDH(k)
	return err == nil
}

func (p Packet) toCore(owner Public) circuitcore.PacketSpec {
	ownerOK := owner.Validate() == nil
	sigOK := ownerOK && ed25519.Verify(owner.Signing, wire("packet", p.unsigned()), p.Signature)
	return circuitcore.PacketSpec{
		EpochLen:   int64(len(p.Epoch)),
		Kind:       p.Kind,
		Call:       p.Call,
		From:       p.From,
		To:         p.To,
		PktType:    p.Type,
		Seq:        p.Seq,
		Previous:   p.Previous,
		KeyLen:     int64(len(p.Key)),
		BodyLen:    int64(len(p.Body)),
		OwnerValid: ownerOK,
		SigOk:      sigOK,
		X25519Ok:   x25519Valid(p.Key),
	}
}

func (p Packet) Verify(owner Public) error {
	ok, err := circuitcore.TryVerifyPacket(p.toCore(owner), MaxText)
	if err != nil || !ok {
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

func (s State) toCore() circuitcore.StateSpec {
	var hasForeign, hasBadVal bool
	for number, seq := range s.Sequences {
		if number != s.Caller.Number && number != s.Callee.Number {
			hasForeign = true
		}
		if seq == 0 || seq > 1<<53 {
			hasBadVal = true
		}
	}
	var ansSpec circuitcore.PacketSpec
	var ansOK, ansEpochEq bool
	var ansHash string
	if s.Answer != nil {
		ansSpec = s.Answer.toCore(s.Callee.Owner)
		ansOK = s.Answer.Verify(s.Callee.Owner) == nil
		ansHash = s.Answer.Hash()
		ansEpochEq = s.Answer.Epoch == s.Dial.Epoch
	}
	return circuitcore.StateSpec{
		Id:                s.ID,
		CallerOk:          s.Caller.Verify() == nil,
		CallerNum:         s.Caller.Number,
		CalleeOk:          s.Callee.Verify() == nil,
		CalleeNum:         s.Callee.Number,
		Phase:             s.Phase,
		Head:              s.Head,
		SeqLen:            int64(len(s.Sequences)),
		CallerSeq:         s.Sequences[s.Caller.Number],
		CalleeSeq:         s.Sequences[s.Callee.Number],
		HasForeignSeq:     hasForeign,
		HasBadSeqVal:      hasBadVal,
		DialOk:            s.Dial.Verify(s.Caller.Owner) == nil,
		DialHash:          s.Dial.Hash(),
		Dial:              s.Dial.toCore(s.Caller.Owner),
		HasAnswer:         s.Answer != nil,
		AnswerOk:          ansOK,
		AnswerHash:        ansHash,
		AnswerEpochEqDial: ansEpochEq,
		Answer:            ansSpec,
	}
}

func (s State) validate() error {
	ok, err := circuitcore.TryValidateState(s.toCore())
	if err != nil || !ok {
		return ErrInvalid
	}
	return nil
}

func Open(caller, callee Credential, p Packet) (State, error) {
	res, err := circuitcore.TryPlanOpen(
		caller.Verify() == nil, callee.Verify() == nil,
		caller.Number, callee.Number,
		p.toCore(caller.Owner), p.Verify(caller.Owner) == nil, p.Hash(),
	)
	if err != nil || !res.Ok {
		return State{}, ErrInvalid
	}
	return State{
		ID:        res.Val.Id,
		Caller:    caller,
		Callee:    callee,
		Phase:     res.Val.Phase,
		Head:      res.Val.Head,
		Sequences: map[string]uint64{caller.Number: res.Val.CallerSeq},
		Dial:      p,
	}, nil
}

func Apply(s State, p Packet) (State, error) {
	owner := s.Caller
	if p.From == s.Callee.Number {
		owner = s.Callee
	}
	res, err := circuitcore.TryPlanApply(
		s.toCore(), p.toCore(owner.Owner), p.Verify(owner.Owner) == nil,
		p.Hash(), p.Epoch == s.Dial.Epoch,
	)
	if err != nil || !res.Ok {
		return s, ErrInvalid
	}
	next := s
	next.Sequences = maps.Clone(s.Sequences)
	next.Phase = res.Val.Phase
	next.Head = res.Val.Head
	if res.Val.SetAnswer {
		ans := p
		next.Answer = &ans
	}
	if res.Val.UpdateCalleeSeq {
		next.Sequences[s.Callee.Number] = res.Val.NewSeq
	} else {
		next.Sequences[s.Caller.Number] = res.Val.NewSeq
	}
	return next, nil
}

func Ephemeral() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

// Key derives a fresh circuit key from both signed ephemeral contributions.
// The local role is whichever signed contribution matches private. peer must
// be the other contribution. A nil key or a mismatched handshake is refused.
func Key(private *ecdh.PrivateKey, peer []byte, s State) ([]byte, error) {
	var local []byte
	if private != nil {
		local = private.PublicKey().Bytes()
	}
	var dialKey, ansKey []byte
	dialKey = s.Dial.Key
	if s.Answer != nil {
		ansKey = s.Answer.Key
	}
	res, err := circuitcore.TrySelectKeyRole(
		private != nil, s.validate() == nil, s.Phase, s.Answer != nil,
		bytes.Equal(local, dialKey), bytes.Equal(local, ansKey),
		bytes.Equal(peer, dialKey), bytes.Equal(peer, ansKey),
	)
	if err != nil || !res.Ok {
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
	if ok, err := circuitcore.TryCheckSeal(p.Type, int64(len(text)), MaxText); err != nil || !ok {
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
	if ok, err := circuitcore.TryCheckUnseal(p.Type, p.Verify(owner) == nil); err != nil || !ok {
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
