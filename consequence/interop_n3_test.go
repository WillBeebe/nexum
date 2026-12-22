package consequence

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

func n3ConsequenceIdentity(t *testing.T) (nex.Identity, nex.Public) {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("nex.NewIdentity: %v", err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("id.Public: %v", err)
	}
	return id, pub
}

func n3ConsequenceReducer(before, action, evidence []byte) ([]byte, error) {
	type state struct {
		Seq     int   `json:"seq"`
		Balance int64 `json:"balance"`
	}
	type cmd struct {
		Delta int64 `json:"delta"`
	}
	type ev struct {
		Confirmed bool `json:"confirmed"`
	}

	var st state
	if len(before) > 0 {
		if err := json.Unmarshal(before, &st); err != nil {
			return nil, err
		}
	}
	var c cmd
	if err := json.Unmarshal(action, &c); err != nil {
		return nil, err
	}
	var e ev
	if err := json.Unmarshal(evidence, &e); err != nil {
		return nil, err
	}
	if !e.Confirmed {
		return nil, errors.New("unconfirmed evidence cannot advance state")
	}
	st.Seq++
	st.Balance += c.Delta
	return json.Marshal(st)
}

// TestN3ConsequenceProvisionalIntentCannotAuthorize verifies that a provisional
// actor-signed Authorize Intent / OpenIntent inspection can never stand in as
// authorized execution or satisfy Verify/Replay without an independent observer
// commitment.
func TestN3ConsequenceProvisionalIntentCannotAuthorize(t *testing.T) {
	t.Parallel()

	actor, actorPub := n3ConsequenceIdentity(t)
	observer, observerPub := n3ConsequenceIdentity(t)
	initial := []byte(`{"seq":0,"balance":100}`)
	aesKey := sha256.Sum256([]byte("nexum-n3-consequence-aes-key"))
	spec := Spec{
		Actor:    actorPub,
		Observer: observerPub,
		Policy:   nex.Hash("org.example.state-machine/v1"),
		Initial:  nex.Hash(initial),
	}

	action := []byte(`{"delta":25}`)
	intent, err := Authorize(spec, nil, "", initial, aesKey[:], actor, action, n3ConsequenceReducer)
	if err != nil {
		t.Fatalf("Authorize: %v", err)
	}

	openedAction, err := OpenIntent(spec, nil, "", initial, aesKey[:], intent, n3ConsequenceReducer)
	if err != nil {
		t.Fatalf("OpenIntent: %v", err)
	}
	if string(openedAction) != string(action) {
		t.Fatalf("OpenIntent = %q, want %q", openedAction, action)
	}

	// Wrong or empty actor identity fails Authorize BEFORE signing and matches
	// both consequence.ErrInvalid and decision.ErrInvalid.
	if badIntent, err := Authorize(spec, nil, "", initial, aesKey[:], observer, action, n3ConsequenceReducer); !errors.Is(err, ErrInvalid) || !errors.Is(err, decision.ErrInvalid) || len(badIntent.Action.Signature) != 0 {
		t.Fatalf("Authorize(wrong actor) = (sig=%d, err=%v), want ErrInvalid+decision.ErrInvalid", len(badIntent.Action.Signature), err)
	}
	if badIntent, err := Authorize(spec, nil, "", initial, aesKey[:], nex.Identity{}, action, n3ConsequenceReducer); !errors.Is(err, ErrInvalid) || !errors.Is(err, decision.ErrInvalid) || len(badIntent.Action.Signature) != 0 {
		t.Fatalf("Authorize(empty actor) = (sig=%d, err=%v), want ErrInvalid+decision.ErrInvalid", len(badIntent.Action.Signature), err)
	}

	// Forging a Step directly from a provisional Intent (without observer signature
	// or with actor acting as self-observer) must fail closed with ErrInvalid.
	forgedStep := Step{
		Action:    intent.Action,
		Before:    intent.Before,
		After:     nex.Hash([]byte(`{"seq":1,"balance":125}`)),
		ActionBox: intent.ActionBox,
	}
	if err := Verify(spec, []Step{forgedStep}, forgedStep.Outcome.ID()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify(unsigned forged step) = %v, want ErrInvalid", err)
	}
	if _, err := Replay(spec, []Step{forgedStep}, forgedStep.Outcome.ID(), initial, aesKey[:], n3ConsequenceReducer); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Replay(provisional forged step) = %v, want ErrInvalid", err)
	}

	// Provisional Intent with no committed Step cannot produce a Disclosure.
	if d, err := Disclose(spec, nil, "", initial, aesKey[:], n3ConsequenceReducer); !errors.Is(err, ErrInvalid) || len(d.State) != 0 {
		t.Fatalf("Disclose(provisional empty steps) = (len=%d, err=%v), want ErrInvalid", len(d.State), err)
	}

	// Unconfirmed evidence fails Observe BEFORE signing an outcome.
	if badStep, badState, err := Observe(spec, nil, "", initial, aesKey[:], observer, intent, []byte(`{"confirmed":false}`), n3ConsequenceReducer); err == nil || len(badState) != 0 || len(badStep.Outcome.Signature) != 0 {
		t.Fatalf("Observe(unconfirmed evidence) unexpectedly succeeded: sig=%d state=%q err=%v", len(badStep.Outcome.Signature), badState, err)
	}

	// Actor cannot self-observe an Intent when Observer is distinct.
	if _, _, err := Observe(spec, nil, "", initial, aesKey[:], actor, intent, []byte(`{"confirmed":true}`), n3ConsequenceReducer); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Observe with actor identity error = %v, want ErrInvalid", err)
	}

	// Only independent Observer attestation yields an authorized verifiable step.
	step1, state1, err := Observe(spec, nil, "", initial, aesKey[:], observer, intent, []byte(`{"confirmed":true}`), n3ConsequenceReducer)
	if err != nil {
		t.Fatalf("Observe(observer): %v", err)
	}
	head1 := step1.Outcome.ID()
	if err := Verify(spec, []Step{step1}, head1); err != nil {
		t.Fatalf("Verify(step1): %v", err)
	}
	replayed, err := Replay(spec, []Step{step1}, head1, initial, aesKey[:], n3ConsequenceReducer)
	if err != nil {
		t.Fatalf("Replay(step1): %v", err)
	}
	if string(replayed) != string(state1) {
		t.Fatalf("Replay state = %q, want %q", replayed, state1)
	}

	// Selective Disclosure opens only the committed final state and fails closed on tampering.
	disc, err := Disclose(spec, []Step{step1}, head1, initial, aesKey[:], n3ConsequenceReducer)
	if err != nil {
		t.Fatalf("Disclose(step1): %v", err)
	}
	if string(disc.State) != string(state1) {
		t.Fatalf("Disclose state = %q, want %q", disc.State, state1)
	}
	if err := VerifyDisclosure(spec, []Step{step1}, head1, disc); err != nil {
		t.Fatalf("VerifyDisclosure(step1): %v", err)
	}
	tamperedDisc := Disclosure{State: append([]byte(nil), disc.State...), Salt: append([]byte(nil), disc.Salt...)}
	tamperedDisc.State[0] ^= 0x01
	if err := VerifyDisclosure(spec, []Step{step1}, head1, tamperedDisc); !errors.Is(err, ErrInvalid) {
		t.Fatalf("VerifyDisclosure(tampered state) = %v, want ErrInvalid", err)
	}
	if err := VerifyDisclosure(spec, []Step{step1}, "", disc); !errors.Is(err, ErrStale) {
		t.Fatalf("VerifyDisclosure(empty head) = %v, want ErrStale", err)
	}

	// Verification against empty/stale head while step exists must fail closed with ErrStale.
	if err := Verify(spec, []Step{step1}, ""); !errors.Is(err, ErrStale) {
		t.Fatalf("Verify(empty head) = %v, want ErrStale", err)
	}
}

// TestN3ConsequenceTamperAndSeparationFailClosed verifies fail-closed checks on
// policy, initial digest, ciphertext, observer separation, and head tampering.
func TestN3ConsequenceTamperAndSeparationFailClosed(t *testing.T) {
	t.Parallel()

	actor, actorPub := n3ConsequenceIdentity(t)
	observer, observerPub := n3ConsequenceIdentity(t)
	initial := []byte(`{"seq":0,"balance":50}`)
	aesKey := sha256.Sum256([]byte("nexum-n3-consequence-aes-key-2"))

	spec := Spec{
		Actor:    actorPub,
		Observer: observerPub,
		Policy:   nex.Hash("org.example.ledger/v1"),
		Initial:  nex.Hash(initial),
	}
	step1, state1, err := Append(
		spec,
		nil,
		"",
		initial,
		aesKey[:],
		actor,
		observer,
		[]byte(`{"delta":10}`),
		[]byte(`{"confirmed":true}`),
		n3ConsequenceReducer,
	)
	if err != nil {
		t.Fatalf("Append(step1): %v", err)
	}
	head1 := step1.Outcome.ID()
	if string(state1) == "" {
		t.Fatalf("expected non-empty state1")
	}

	// Wrong policy digest (different 64-hex hash) fails Verify and Replay.
	badPolicy := spec
	badPolicy.Policy = nex.Hash("org.example.ledger/v999")
	if err := Verify(badPolicy, []Step{step1}, head1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify(badPolicy) = %v, want ErrInvalid", err)
	}
	if _, err := Replay(badPolicy, []Step{step1}, head1, initial, aesKey[:], n3ConsequenceReducer); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Replay(badPolicy) = %v, want ErrInvalid", err)
	}

	// Tampered initial bytes fail Replay against pinned Spec.Initial.
	if _, err := Replay(spec, []Step{step1}, head1, []byte(`{"seq":0,"balance":999}`), aesKey[:], n3ConsequenceReducer); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Replay(tampered initial) = %v, want ErrInvalid", err)
	}

	// Tampered ActionBox / EvidenceBox fails Replay.
	badBox := step1
	badBox.EvidenceBox = append([]byte(nil), step1.EvidenceBox...)
	badBox.EvidenceBox[len(badBox.EvidenceBox)-1] ^= 0xff
	if _, err := Replay(spec, []Step{badBox}, head1, initial, aesKey[:], n3ConsequenceReducer); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Replay(tampered EvidenceBox) = %v, want ErrInvalid", err)
	}

	// Stale head fails Verify and Replay.
	if err := Verify(spec, []Step{step1}, nex.Hash("wrong-head")); !errors.Is(err, ErrStale) {
		t.Fatalf("Verify(stale head) = %v, want ErrStale", err)
	}
	if _, err := Replay(spec, []Step{step1}, nex.Hash("wrong-head"), initial, aesKey[:], n3ConsequenceReducer); !errors.Is(err, ErrStale) {
		t.Fatalf("Replay(stale head) = %v, want ErrStale", err)
	}

	// Wrong signer forging an Outcome decision node must fail Verify and Replay.
	attacker, attackerPub := n3ConsequenceIdentity(t)
	forgedRec := step1.Outcome.Record
	forgedRec.Author = attackerPub.ID()
	forgedNode, err := decision.Sign(attacker, forgedRec)
	if err != nil {
		t.Fatalf("decision.Sign(attacker): %v", err)
	}
	forgedSignerStep := step1
	forgedSignerStep.Outcome = forgedNode
	if vErr := Verify(spec, []Step{forgedSignerStep}, forgedSignerStep.Outcome.ID()); !errors.Is(vErr, ErrInvalid) {
		t.Fatalf("Verify(attacker outcome) = %v, want ErrInvalid", vErr)
	}
	if _, rErr := Replay(spec, []Step{forgedSignerStep}, forgedSignerStep.Outcome.ID(), initial, aesKey[:], n3ConsequenceReducer); !errors.Is(rErr, ErrInvalid) {
		t.Fatalf("Replay(attacker outcome) = %v, want ErrInvalid", rErr)
	}

	// Self-observation / colliding actor==observer identity fails closed with ErrInvalid.
	sameSpec := spec
	sameSpec.Observer = actorPub
	if st, _, err := Append(sameSpec, nil, "", initial, aesKey[:], actor, actor, []byte(`{"delta":1}`), []byte(`{"confirmed":true}`), n3ConsequenceReducer); !errors.Is(err, ErrInvalid) || len(st.Action.Signature) != 0 || len(st.Outcome.Signature) != 0 {
		t.Fatalf("Append(actor==observer) = (aSig=%d, oSig=%d, err=%v), want ErrInvalid", len(st.Action.Signature), len(st.Outcome.Signature), err)
	}

	// Tampered Outcome signature unconditionally fails Verify with ErrInvalid.
	badOutcomeStep := step1
	badOutcomeStep.Outcome = decision.Node{Signature: []byte("tampered")}
	if vErr := Verify(spec, []Step{badOutcomeStep}, badOutcomeStep.Outcome.ID()); !errors.Is(vErr, ErrInvalid) {
		t.Fatalf("Verify(tampered outcome) = %v, want ErrInvalid", vErr)
	}
}
