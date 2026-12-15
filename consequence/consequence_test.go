package consequence

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

type fixture struct {
	s                              Spec
	actor, observer                nex.Identity
	key, initial, action, evidence []byte
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func fresh(t *testing.T) fixture {
	t.Helper()
	a, err := nex.NewIdentity()
	check(t, err)
	b, err := nex.NewIdentity()
	check(t, err)
	ap, err := a.Public()
	check(t, err)
	bp, err := b.Public()
	check(t, err)
	initial := []byte("private starting balance")
	key := make([]byte, 32)
	rand.Read(key)
	return fixture{Spec{ap, bp, nex.Hash("private log v1"), nex.Hash(initial)}, a, b, key, initial, []byte("allocate one room"), []byte("room reached capacity")}
}

func logResult(state, action, evidence []byte) ([]byte, error) {
	return bytes.Join([][]byte{state, action, evidence}, []byte("|")), nil
}

func (f fixture) step(t *testing.T, prefix ...Step) Step {
	t.Helper()
	head := ""
	if len(prefix) > 0 {
		head = prefix[len(prefix)-1].Outcome.ID()
	}
	st, _, err := Append(f.s, prefix, head, f.initial, f.key, f.actor, f.observer, f.action, f.evidence, logResult)
	check(t, err)
	return st
}

func TestRestartAndIndependentObservation(t *testing.T) {
	f := fresh(t)
	first := f.step(t)
	prefix := []Step{first}
	head := first.Outcome.ID()
	intent, err := Authorize(f.s, prefix, head, f.initial, f.key, f.actor, f.action, logResult)
	check(t, err)
	if Verify(f.s, prefix, intent.Action.ID()) == nil {
		t.Fatal("pending action advanced history")
	}
	action, err := OpenIntent(f.s, prefix, head, f.initial, f.key, intent, logResult)
	check(t, err)
	if !bytes.Equal(action, f.action) {
		t.Fatal("wrong intent")
	}
	action[0] ^= 1
	second, state, err := Observe(f.s, prefix, head, f.initial, f.key, f.observer, intent, f.evidence, logResult)
	check(t, err)
	expected := bytes.Join([][]byte{f.initial, f.action, f.evidence, f.action, f.evidence}, []byte("|"))
	if !bytes.Equal(state, expected) || first.After != second.Before || second.After == nex.Hash(expected) {
		t.Fatal("bad state")
	}
	if bytes.Equal(first.ActionBox, second.ActionBox) || bytes.Equal(first.EvidenceBox, second.EvidenceBox) {
		t.Fatal("reused ciphertext")
	}
	all := []Step{first, second}
	pin := second.Outcome.ID()
	if _, _, err := Observe(f.s, all, pin, f.initial, f.key, f.observer, intent, f.evidence, logResult); err == nil {
		t.Fatal("reused intent")
	}
	intent.ActionBox[0] ^= 1
	intent.Action.Record.Parents[0] = ""
	intent.Action.Signature[0] ^= 1
	if _, err := OpenIntent(f.s, prefix, head, f.initial, f.key, intent, logResult); err == nil {
		t.Fatal("modified intent")
	}
	raw, err := json.Marshal(all)
	check(t, err)
	for _, plain := range [][]byte{f.initial, f.action, f.evidence, f.actor.Signing, f.observer.Signing, f.key} {
		if bytes.Contains(raw, plain) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(plain))) {
			t.Fatal("secret in portable record")
		}
	}
	var restored []Step
	check(t, json.Unmarshal(raw, &restored))
	check(t, Verify(f.s, restored, pin))
	replayed, err := Replay(f.s, restored, pin, f.initial, f.key, logResult)
	check(t, err)
	if !bytes.Equal(replayed, expected) {
		t.Fatal("restart lost state")
	}
	graph, err := decision.New(f.s.ID(), []nex.Public{f.s.Actor, f.s.Observer})
	check(t, err)
	check(t, graph.Merge([]decision.Node{second.Outcome, first.Action, second.Action, first.Outcome}))
	if graph.Head(f.s.Observer.ID()) != pin || graph.Head(f.s.Actor.ID()) != second.Action.ID() {
		t.Fatal("graph mismatch")
	}
}

func TestForkAndTamper(t *testing.T) {
	f := fresh(t)
	a := f.step(t)
	b := f.step(t, a)
	c := f.step(t, a)
	tip := b.Outcome.ID()
	for _, steps := range [][]Step{nil, {a}, {b}, {b, a}, {a, c}, {a, a, b}, {a, b, c}, {a, {}}, {a, {Action: b.Action}}} {
		if Verify(f.s, steps, tip) == nil {
			t.Fatal("accepted fork or partial history")
		}
	}
	if Verify(f.s, []Step{a, c, b}, tip) == nil {
		t.Fatal("accepted competing child")
	}
	if _, _, err := Append(f.s, []Step{a}, tip, f.initial, f.key, f.actor, f.observer, f.action, f.evidence, logResult); !errors.Is(err, ErrStale) {
		t.Fatal("stale append", err)
	}
	for _, edit := range []func(*Step){
		func(s *Step) { s.Before = f.s.Initial },
		func(s *Step) { s.After = f.s.Initial },
		func(s *Step) { s.Action.Signature[0] ^= 1 },
		func(s *Step) { s.Outcome.Signature[0] ^= 1 },
		func(s *Step) { s.EvidenceBox[0] ^= 1 },
		func(s *Step) { s.ActionBox[0] ^= 1 },
		func(s *Step) { s.ActionBox = nil },
		func(s *Step) { s.EvidenceBox = s.EvidenceBox[:9] },
		func(s *Step) {
			s.Action.Record.Previous = ""
			n, err := decision.Sign(f.actor, s.Action.Record)
			check(t, err)
			s.Action = n
		},
		func(s *Step) {
			s.Outcome.Record.Parents = nil
			n, err := decision.Sign(f.observer, s.Outcome.Record)
			check(t, err)
			s.Outcome = n
		},
	} {
		st := f.step(t, a)
		edit(&st)
		called := false
		state, err := Replay(f.s, []Step{a, st}, st.Outcome.ID(), f.initial, f.key, func(x, y, z []byte) ([]byte, error) { called = true; return logResult(x, y, z) })
		if err == nil || state != nil || called {
			t.Fatal("allowed invalid record through public verification")
		}
	}
}

func TestPolicyAndAEAD(t *testing.T) {
	f := fresh(t)
	a := f.step(t)
	other := f.s
	other.Policy = nex.Hash("other policy")
	if Verify(other, []Step{a}, a.Outcome.ID()) == nil {
		t.Fatal("wrong policy")
	}
	wrong := bytes.Clone(f.key)
	wrong[0] ^= 1
	if got, err := Replay(f.s, []Step{a}, a.Outcome.ID(), f.initial, wrong, logResult); got != nil || err == nil {
		t.Fatal("wrong key")
	}
	// Two valid signatures can describe a state that violates the reader's
	// pinned rules. Public authenticity alone does not establish policy.
	forged, _, err := Append(f.s, nil, "", f.initial, f.key, f.actor, f.observer, f.action, f.evidence, func(_, _, _ []byte) ([]byte, error) { return []byte("impossible"), nil })
	check(t, err)
	check(t, Verify(f.s, []Step{forged}, forged.Outcome.ID()))
	if got, err := Replay(f.s, []Step{forged}, forged.Outcome.ID(), f.initial, f.key, logResult); err == nil || got != nil {
		t.Fatal("forged state")
	}
	// A signed transplant of a genuine encrypted observation must fail
	// even if it describes the same policy, state, action and evidence bytes.
	twin := f.step(t)
	twin.After = a.After
	twin.EvidenceBox = a.EvidenceBox
	scope := frontier{ledger: f.s.ID(), observer: f.s.Observer.ID(), state: f.s.Initial}
	twin.Outcome, err = decision.Sign(f.observer, scope.outcomeRecord(twin.Action.ID(), twin.After, twin.EvidenceBox))
	check(t, err)
	check(t, Verify(f.s, []Step{twin}, twin.Outcome.ID()))
	if got, err := Replay(f.s, []Step{twin}, twin.Outcome.ID(), f.initial, f.key, logResult); err == nil || got != nil {
		t.Fatal("transplanted evidence")
	}
}

func TestRefusal(t *testing.T) {
	f := fresh(t)
	alias := f.s
	alias.Observer.Signing = alias.Actor.Signing
	if Verify(alias, nil, "") == nil {
		t.Fatal("same signer in two roles")
	}
	if Verify(Spec{}, nil, "") == nil {
		t.Fatal("missing genesis")
	}
	if !errors.Is(Verify(f.s, make([]Step, MaxSteps+1), ""), ErrLimit) {
		t.Fatal("step limit")
	}
	deny := errors.New("no remaining capacity")
	for _, change := range []func(*fixture){
		func(f *fixture) { f.key = f.key[:16] },
		func(f *fixture) { f.initial = nil },
		func(f *fixture) { f.initial = []byte("replacement") },
		func(f *fixture) { f.action = nil },
		func(f *fixture) { f.evidence = nil },
		func(f *fixture) { f.evidence = make([]byte, MaxPayload+1) },
		func(f *fixture) { f.actor = nex.Identity{} },
		func(f *fixture) { f.observer = f.actor },
	} {
		x := f
		change(&x)
		st, got, err := Append(x.s, nil, "", x.initial, x.key, x.actor, x.observer, x.action, x.evidence, logResult)
		if err == nil || got != nil || st.Action.Signature != nil || st.Outcome.Signature != nil {
			t.Fatal("invalid input accepted")
		}
	}
	for _, reduce := range []Reduce{nil, func(_, _, _ []byte) ([]byte, error) { return nil, nil }, func(_, _, _ []byte) ([]byte, error) { return []byte("x"), deny }} {
		st, got, err := Append(f.s, nil, "", f.initial, f.key, f.actor, f.observer, f.action, f.evidence, reduce)
		if err == nil || got != nil || st.Action.Signature != nil || st.Outcome.Signature != nil {
			t.Fatal("invalid reducer accepted")
		}
	}
}
