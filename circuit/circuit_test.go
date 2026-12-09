package circuit

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEncryptedConsentCircuit(t *testing.T) {
	mother, _ := NewIdentity()
	a, _ := NewIdentity()
	b, _ := NewIdentity()
	pa, _ := a.Public()
	pb, _ := b.Public()
	ca, _ := Mint(mother, "mother00"+strings.Repeat("a", 120), pa)
	cb, _ := Mint(mother, "mother00"+strings.Repeat("b", 120), pb)
	roots := map[string]string{"mother00": base64.StdEncoding.EncodeToString(ca.Mother)}
	if ca.Admitted(roots) != nil {
		t.Fatal("valid Mother not admitted")
	}
	forged := ca
	forged.Number = "mother00" + strings.Repeat("c", 120)
	if forged.Verify() == nil {
		t.Fatal("number substitution")
	}
	epoch := RandomID()
	if VerifyRegistration(ca, epoch, RegistrationProof(a, epoch)) != nil || VerifyRegistration(ca, RandomID(), RegistrationProof(a, epoch)) == nil {
		t.Fatal("registration replay")
	}
	x, _ := Ephemeral()
	y, _ := Ephemeral()
	dial := Packet{Kind: "comlink.circuit", Epoch: epoch, Call: RandomID(), From: ca.Number, To: cb.Number, Type: "dial", Seq: 1, Key: x.PublicKey().Bytes()}
	dial.Sign(a)
	state, e := Open(ca, cb, dial)
	if e != nil {
		t.Fatal(e)
	}
	early := Packet{Kind: "comlink.circuit", Epoch: epoch, Call: state.ID, From: ca.Number, To: cb.Number, Type: "say", Seq: 2, Previous: state.Head}
	_ = Seal(make([]byte, 32), []byte("secret"), &early, a)
	if _, e = Apply(state, early); e == nil {
		t.Fatal("speech before consent")
	}
	answer := Packet{Kind: "comlink.circuit", Epoch: epoch, Call: state.ID, From: cb.Number, To: ca.Number, Type: "answer", Seq: 1, Previous: state.Head, Key: y.PublicKey().Bytes()}
	answer.Sign(b)
	state, e = Apply(state, answer)
	if e != nil {
		t.Fatal(e)
	}
	ka, e := Key(x, answer.Key, state)
	if e != nil {
		t.Fatal(e)
	}
	kb, e := Key(y, dial.Key, state)
	if e != nil || !bytes.Equal(ka, kb) {
		t.Fatal("key agreement")
	}
	speech := Packet{Kind: "comlink.circuit", Epoch: epoch, Call: state.ID, From: ca.Number, To: cb.Number, Type: "say", Seq: 2, Previous: state.Head}
	plaintext := []byte("Only the recipient should receive this secret.")
	if e = Seal(ka, plaintext, &speech, a); e != nil {
		t.Fatal(e)
	}
	before := state.Head
	state, e = Apply(state, speech)
	if e != nil {
		t.Fatal(e)
	}
	if state.Head != before {
		t.Fatal("speech entered receipt chain")
	}
	raw, _ := json.Marshal(state)
	if bytes.Contains(raw, speech.Body) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(speech.Body))) {
		t.Fatal("speech stored in circuit state")
	}
	text, e := Unseal(kb, speech, pa)
	if e != nil || !bytes.Equal(text, plaintext) {
		t.Fatal("decryption", e)
	}
	if _, e = Unseal(make([]byte, 32), speech, pa); e == nil {
		t.Fatal("outsider decrypted")
	}
	if _, e = Apply(state, speech); e == nil {
		t.Fatal("speech replay")
	}
	bad := speech
	bad.Body = append([]byte(nil), speech.Body...)
	bad.Body[12] ^= 1
	if _, e = Unseal(kb, bad, pa); e == nil {
		t.Fatal("tampered ciphertext")
	}
	close := Packet{Kind: "comlink.circuit", Epoch: epoch, Call: state.ID, From: cb.Number, To: ca.Number, Type: "hangup", Seq: 2, Previous: state.Head}
	close.Sign(b)
	state, e = Apply(state, close)
	if e != nil {
		t.Fatal(e)
	}
	speech.Seq = 3
	speech.Previous = state.Head
	speech.Sign(a)
	if _, e = Apply(state, speech); e == nil {
		t.Fatal("speech after hangup")
	}
	close.Epoch = RandomID()
	close.Sign(b)
	if _, e = Apply(state, close); e == nil {
		t.Fatal("cross-session replay")
	}
}

func TestCircuitBoundaries(t *testing.T) {
	a, b, ca, cb, callerKey, calleeKey, ringing := openTestCall(t)
	if ringing.Answer != nil || ringing.validate() != nil {
		t.Fatal("ringing state")
	}
	answer := Packet{Kind: "comlink.circuit", Epoch: ringing.Dial.Epoch, Call: ringing.ID, From: cb.Number, To: ca.Number, Type: "answer", Seq: 1, Previous: ringing.Head, Key: calleeKey.PublicKey().Bytes()}
	answer.Sign(b)
	accepted, err := Apply(ringing, answer)
	if err != nil || accepted.Phase != "accepted" || accepted.Answer == nil || accepted.validate() != nil {
		t.Fatal("answer", err)
	}
	if _, err = Key(nil, answer.Key, accepted); err == nil {
		t.Fatal("nil private key")
	}
	if _, err = Key(callerKey, ringing.Dial.Key, accepted); err == nil {
		t.Fatal("caller used its own contribution as the peer")
	}
	stranger, err := Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Key(stranger, answer.Key, accepted); err == nil {
		t.Fatal("unrelated private key")
	}
	if _, err = Key(callerKey, nil, accepted); err == nil {
		t.Fatal("missing peer")
	}
	ka, err := Key(callerKey, answer.Key, accepted)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := Key(calleeKey, ringing.Dial.Key, accepted)
	if err != nil || !bytes.Equal(ka, kb) {
		t.Fatal("role from signed contributions", err)
	}
	speech := sayPacket(accepted, ca, 2)
	if err = Seal(ka, []byte("secret"), &speech, a); err != nil {
		t.Fatal(err)
	}
	replaySeq := speech
	replaySeq.Seq = 1
	replaySeq.Sign(a)

	substituted := accepted
	other, err := Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	alt := answer
	alt.Key = other.PublicKey().Bytes()
	alt.Sign(b)
	substituted.Answer = &alt
	if substituted.validate() == nil {
		t.Fatal("answer substitution")
	}
	if _, err = Apply(substituted, speech); err == nil {
		t.Fatal("speech on substituted answer")
	}
	dialAnswer := accepted
	dialAnswer.Answer = &dialAnswer.Dial
	if dialAnswer.validate() == nil {
		t.Fatal("dial stored as answer")
	}

	corrupt := accepted
	corrupt.Caller.Signature = append([]byte(nil), corrupt.Caller.Signature...)
	corrupt.Caller.Signature[0] ^= 1
	before, _ := json.Marshal(corrupt)
	if _, err = Apply(corrupt, speech); err == nil {
		t.Fatal("corrupted credential")
	}
	after, _ := json.Marshal(corrupt)
	if !bytes.Equal(before, after) {
		t.Fatal("failed apply mutated state")
	}
	unknown := accepted
	unknown.Phase = "accept"
	if unknown.validate() == nil {
		t.Fatal("unknown phase")
	}
	if _, err = Apply(unknown, speech); err == nil {
		t.Fatal("unknown phase accepted speech")
	}
	for name, breakSeq := range map[string]func(*State){
		"nil":     func(s *State) { s.Sequences = nil },
		"zero":    func(s *State) { s.Sequences[ca.Number] = 0 },
		"huge":    func(s *State) { s.Sequences[ca.Number] = 1<<53 + 1 },
		"foreign": func(s *State) { s.Sequences[strings.Repeat("c", 128)] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := accepted
			bad.Sequences = map[string]uint64{}
			for k, v := range accepted.Sequences {
				bad.Sequences[k] = v
			}
			breakSeq(&bad)
			if bad.validate() == nil {
				t.Fatal("invalid counter")
			}
			pkt := speech
			if name == "nil" || name == "zero" {
				pkt = replaySeq
			}
			if _, err = Apply(bad, pkt); err == nil {
				t.Fatal("invalid counter accepted")
			}
		})
	}
	head := accepted.Head
	accepted, err = Apply(accepted, speech)
	if err != nil || accepted.Head != head || accepted.Answer == nil {
		t.Fatal("speech entered receipt head", err)
	}
	raw, _ := json.Marshal(accepted)
	if bytes.Contains(raw, speech.Body) {
		t.Fatal("speech stored in circuit state")
	}
	agree := Packet{Kind: "comlink.circuit", Epoch: accepted.Dial.Epoch, Call: accepted.ID, From: cb.Number, To: ca.Number, Type: "agree", Seq: 2, Previous: accepted.Head}
	if err = Seal(kb, []byte("yes"), &agree, b); err != nil {
		t.Fatal(err)
	}
	accepted, err = Apply(accepted, agree)
	if err != nil || accepted.Head != head {
		t.Fatal("agree entered receipt head", err)
	}
	raw, _ = json.Marshal(accepted)
	if bytes.Contains(raw, agree.Body) {
		t.Fatal("agree stored in circuit state")
	}

	closed, err := Apply(accepted, hangup(accepted, cb, b, 3))
	if err != nil || closed.Phase != "closed" || closed.Answer == nil || closed.Answer.Hash() != answer.Hash() || closed.validate() != nil {
		t.Fatal("answered close dropped the answer", err)
	}
	if (closed.Phase == "accepted") == (closed.Answer != nil) {
		t.Fatal("closed circuit must be allowed to retain an answer")
	}
	if _, err = Key(callerKey, answer.Key, closed); err == nil {
		t.Fatal("key from closed circuit")
	}
	if _, err = Apply(closed, sayPacket(closed, ca, 3)); err == nil {
		t.Fatal("speech after close")
	}

	ringingClose, err := Apply(ringing, hangup(ringing, ca, a, 2))
	if err != nil || ringingClose.Phase != "closed" || ringingClose.Answer != nil || ringingClose.validate() != nil {
		t.Fatal("ringing close invented an answer", err)
	}
	if _, err = Key(callerKey, answer.Key, ringingClose); err == nil {
		t.Fatal("key from unanswered close")
	}

	lowOrderDial := Packet{
		Kind: "comlink.circuit", Epoch: RandomID(), Call: RandomID(),
		From: ca.Number, To: cb.Number, Type: "dial", Seq: 1, Key: make([]byte, 32),
	}
	lowOrderDial.Sign(a)
	if err := lowOrderDial.Verify(ca.Owner); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for low-order X25519 dial key, got %v", err)
	}
}

func openTestCall(t *testing.T) (Identity, Identity, Credential, Credential, *ecdh.PrivateKey, *ecdh.PrivateKey, State) {
	t.Helper()
	mother, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pa, _ := a.Public()
	pb, _ := b.Public()
	ca, err := Mint(mother, "mother00"+strings.Repeat("a", 120), pa)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := Mint(mother, "mother00"+strings.Repeat("b", 120), pb)
	if err != nil {
		t.Fatal(err)
	}
	callerKey, err := Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	calleeKey, err := Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	epoch := RandomID()
	dial := Packet{Kind: "comlink.circuit", Epoch: epoch, Call: RandomID(), From: ca.Number, To: cb.Number, Type: "dial", Seq: 1, Key: callerKey.PublicKey().Bytes()}
	dial.Sign(a)
	state, err := Open(ca, cb, dial)
	if err != nil {
		t.Fatal(err)
	}
	return a, b, ca, cb, callerKey, calleeKey, state
}

func sayPacket(s State, from Credential, seq uint64) Packet {
	to := s.Callee.Number
	if from.Number == s.Callee.Number {
		to = s.Caller.Number
	}
	return Packet{Kind: "comlink.circuit", Epoch: s.Dial.Epoch, Call: s.ID, From: from.Number, To: to, Type: "say", Seq: seq, Previous: s.Head}
}

func hangup(s State, from Credential, signer Identity, seq uint64) Packet {
	to := s.Callee.Number
	if from.Number == s.Callee.Number {
		to = s.Caller.Number
	}
	p := Packet{Kind: "comlink.circuit", Epoch: s.Dial.Epoch, Call: s.ID, From: from.Number, To: to, Type: "hangup", Seq: seq, Previous: s.Head}
	p.Sign(signer)
	return p
}
