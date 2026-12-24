package delegation_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/delegation"
	"github.com/WillBeebe/nexum/v3/nex"
)

func identity(t testing.TB) (nex.Identity, nex.Public) {
	t.Helper()
	k, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	p, err := k.Public()
	if err != nil {
		t.Fatal(err)
	}
	return k, p
}

type assignment struct {
	spec          delegation.Spec
	owner, helper nex.Identity
	proof         string
}

func setup(t testing.TB) assignment {
	t.Helper()
	owner, p := identity(t)
	helper, q := identity(t)
	spec, err := delegation.New(p, q, nex.Hash("review the first page"))
	if err != nil {
		t.Fatal(err)
	}
	return assignment{spec, owner, helper, nex.Hash([]byte("corrections"))}
}

func tip(steps []delegation.Step) string {
	if len(steps) == 0 {
		return ""
	}
	return steps[len(steps)-1].ID()
}

func (a assignment) make(t testing.TB, steps []delegation.Step, action string) delegation.Step {
	t.Helper()
	actor := a.owner
	if action == delegation.Decline || action == delegation.Deliver {
		actor = a.helper
	}
	evidence := ""
	if action != delegation.Ask && action != delegation.Decline {
		evidence = a.proof
	}
	step, err := delegation.Sign(a.spec, steps, tip(steps), actor, action, evidence)
	if err != nil {
		t.Fatal(err)
	}
	return step
}

func TestResponsibility(t *testing.T) {
	a := setup(t)
	spec := a.spec
	for _, path := range [][]string{
		{delegation.Direct},
		{delegation.Ask, delegation.Fulfill},
		{delegation.Ask, delegation.Deliver},
		{delegation.Ask, delegation.Decline, delegation.Fulfill},
	} {
		t.Run(strings.Join(path, "-"), func(t *testing.T) {
			state, err := delegation.Verify(spec, nil, "")
			if err != nil || state.Last != "" || state.Liable != spec.Principal.ID() || state.Closed() {
				t.Fatal(state, err)
			}
			var steps []delegation.Step
			var nodes []decision.Node
			for _, action := range path {
				step := a.make(t, steps, action)
				// A receiver with only the public pins and serialized receipts
				// must derive the same state, even across restarts.
				wire, err := json.Marshal(step)
				if err != nil {
					t.Fatal(err)
				}
				var remote delegation.Step
				if err := json.Unmarshal(wire, &remote); err != nil {
					t.Fatal(err)
				}
				prev := state.Head
				state, err = delegation.Receive(spec, steps, prev, remote)
				if err != nil || state.Last != action || state.Head == prev || state.Head != step.ID() {
					t.Fatal(state, err)
				}
				steps = append(steps, remote)
				nodes = append(nodes, remote.Node)
				replayed, err := delegation.Verify(spec, steps, state.Head)
				if err != nil || state != replayed {
					t.Fatal(replayed, err)
				}
				if _, err := delegation.Verify(spec, steps, prev); !errors.Is(err, delegation.ErrStale) {
					t.Fatal("stale head accepted")
				}
				if _, err := delegation.Verify(spec, steps[:len(steps)-1], state.Head); !errors.Is(err, delegation.ErrStale) {
					t.Fatal("truncated prefix accepted")
				}
				for _, old := range steps {
					same, err := delegation.Receive(spec, steps, state.Head, old)
					if err != nil || state != same {
						t.Fatal("duplicate changed responsibility", same, err)
					}
				}
				if action == delegation.Ask || action == delegation.Decline {
					if state.Closed() || state.Liable != spec.Principal.ID() || state.CompletedBy != "" || state.Evidence != "" {
						t.Fatal("request transferred responsibility", state)
					}
				} else {
					want := spec.Principal.ID()
					if action == delegation.Deliver {
						want = spec.Delegate.ID()
					}
					if !state.Closed() || state.CompletedBy != want || state.Evidence != a.proof || state.Liable != "" {
						t.Fatal("bad completion", state)
					}
				}
			}
			g, err := decision.New(spec.ID(), []nex.Public{spec.Principal, spec.Delegate})
			if err != nil {
				t.Fatal(err)
			}
			slices.Reverse(nodes)
			if err := g.Merge(nodes); err != nil {
				t.Fatal(err)
			}
			ancestry, err := g.Closure([]string{state.Head})
			if err != nil || len(ancestry) != len(steps) {
				t.Fatal("missing causal link", err)
			}
		})
	}
}

func TestTransitionTable(t *testing.T) {
	a := setup(t)
	ask := []delegation.Step{a.make(t, nil, delegation.Ask)}
	declined := append(ask, a.make(t, ask, delegation.Decline))
	delivered := append(ask, a.make(t, ask, delegation.Deliver))
	direct := []delegation.Step{a.make(t, nil, delegation.Direct)}
	fulfilled := append(declined, a.make(t, declined, delegation.Fulfill))
	for _, test := range []struct {
		steps   []delegation.Step
		allowed []string
	}{
		{nil, []string{delegation.Direct, delegation.Ask}},
		{ask, []string{delegation.Fulfill, delegation.Deliver, delegation.Decline}},
		{declined, []string{delegation.Fulfill}},
		{delivered, nil}, {direct, nil}, {fulfilled, nil},
	} {
		for _, action := range []string{delegation.Direct, delegation.Ask, delegation.Deliver, delegation.Decline, delegation.Fulfill, "", "approve"} {
			for i, actor := range []nex.Identity{a.owner, a.helper, {}} {
				for _, ev := range []string{"", a.proof, "bad", strings.Repeat("F", 64)} {
					ok := slices.Contains(test.allowed, action)
					helper := action == delegation.Decline || action == delegation.Deliver
					ok = ok && (helper && i == 1 || !helper && i == 0)
					if action == delegation.Ask || action == delegation.Decline {
						ok = ok && ev == ""
					} else {
						ok = ok && ev == a.proof
					}
					_, err := delegation.Sign(a.spec, test.steps, tip(test.steps), actor, action, ev)
					if (err == nil) != ok {
						t.Fatalf("step %d, %s, key %d, evidence %q returned %v", len(test.steps), action, i, ev, err)
					}
				}
			}
		}
	}
}

func TestInvalidPins(t *testing.T) {
	a := setup(t)
	spec := a.spec
	second, err := delegation.New(spec.Principal, spec.Delegate, spec.Task)
	if err != nil || second.ID() == spec.ID() {
		t.Fatal("expected a fresh nonce", err)
	}
	alias := spec.Delegate
	alias.Signing = spec.Principal.Signing
	if _, err := delegation.New(spec.Principal, alias, spec.Task); err == nil {
		t.Fatal("accepted shared signing authority")
	}
	for _, edit := range []func(*delegation.Spec){
		func(s *delegation.Spec) { s.Nonce = "" },
		func(s *delegation.Spec) { s.Task = "not a digest" },
		func(s *delegation.Spec) { s.Principal = nex.Public{} },
		func(s *delegation.Spec) { s.Delegate = s.Principal },
		func(s *delegation.Spec) { s.Delegate = alias },
	} {
		s := spec
		edit(&s)
		if _, err := delegation.Verify(s, nil, ""); err == nil {
			t.Fatal("accepted invalid spec")
		}
	}
	q := a.make(t, nil, delegation.Ask)
	for _, edit := range []func(*delegation.Spec){
		func(s *delegation.Spec) { s.Nonce = second.Nonce },
		func(s *delegation.Spec) { s.Task = nex.Hash("other work") },
		func(s *delegation.Spec) { s.Principal, s.Delegate = s.Delegate, s.Principal },
		func(s *delegation.Spec) { _, s.Delegate = identity(t) },
	} {
		s := spec
		edit(&s)
		if _, err := delegation.Verify(s, []delegation.Step{q}, q.ID()); err == nil {
			t.Fatal("accepted substituted pins")
		}
	}
}

func TestConflictsAndEvidence(t *testing.T) {
	a := setup(t)
	q := a.make(t, nil, delegation.Ask)
	open := []delegation.Step{q}
	d := a.make(t, open, delegation.Decline)
	declined := []delegation.Step{q, d}
	done := a.make(t, declined, delegation.Fulfill)
	other := a.make(t, open, delegation.Deliver)
	early := a.make(t, open, delegation.Fulfill)
	if _, err := delegation.Sign(a.spec, declined, q.ID(), a.owner, delegation.Fulfill, a.proof); !errors.Is(err, delegation.ErrStale) {
		t.Fatal("signed on stale head")
	}
	for _, steps := range [][]delegation.Step{
		{q, q}, {d, q}, {other}, {q, done}, {q, d, early}, {q, d, other}, {q, other, early}, {q, d, done, done},
	} {
		if got, err := delegation.Verify(a.spec, steps, tip(steps)); err == nil || got != (delegation.State{}) {
			t.Fatal("invalid history returned state", got, err)
		}
	}
	// A correct signature alone cannot substitute the wrong signer,
	// scope, dependency, or action commitment.
	for _, edit := range []func(*decision.Record){
		func(r *decision.Record) { r.Author = a.spec.Principal.ID() },
		func(r *decision.Record) { r.Parents = nil },
		func(r *decision.Record) { r.Previous = q.ID(); r.Parents = nil },
		func(r *decision.Record) { r.Content = nex.Hash("other content") },
		func(r *decision.Record) { r.Scope = nex.Hash("other scope") },
		func(r *decision.Record) { r.Ledger = nex.Hash("other ledger") },
	} {
		changed := other
		r := other.Node.Record
		edit(&r)
		key := a.helper
		if r.Author == a.spec.Principal.ID() {
			key = a.owner
		}
		var err error
		changed.Node, err = decision.Sign(key, r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := delegation.Receive(a.spec, open, q.ID(), changed); err == nil {
			t.Fatal("unexpected signed receipt accepted")
		}
	}
	complete := []delegation.Step{q, other}
	for _, edit := range []func(*delegation.Step){
		func(s *delegation.Step) { s.Action = delegation.Decline; s.Evidence = "" },
		func(s *delegation.Step) { s.Evidence = nex.Hash("wrong evidence") },
		func(s *delegation.Step) { s.Node.Signature = nil },
		func(s *delegation.Step) { s.Node.Record.Scope = nex.Hash("foreign scope") },
	} {
		changed := other
		edit(&changed)
		for _, prefix := range [][]delegation.Step{open, complete} {
			if _, err := delegation.Receive(a.spec, prefix, tip(prefix), changed); err == nil {
				t.Fatal("altered step accepted as new or as duplicate")
			}
		}
	}
}

func TestStaleHeadErrorsOnOversizedAndNonUTF8(t *testing.T) {
	a := setup(t)
	ask := a.make(t, nil, delegation.Ask)
	for _, badHead := range []string{
		strings.Repeat("x", 65),
		strings.Repeat("y", 200),
		"bad\xff",
	} {
		if _, err := delegation.Verify(a.spec, nil, badHead); !errors.Is(err, delegation.ErrStale) {
			t.Fatalf("Verify(nil, %q) = %v, want ErrStale", badHead, err)
		}
		if _, err := delegation.Sign(a.spec, nil, badHead, a.owner, delegation.Ask, ""); !errors.Is(err, delegation.ErrStale) {
			t.Fatalf("Sign(nil, %q) = %v, want ErrStale", badHead, err)
		}
		if _, err := delegation.Receive(a.spec, nil, badHead, ask); !errors.Is(err, delegation.ErrStale) {
			t.Fatalf("Receive(nil, %q) = %v, want ErrStale", badHead, err)
		}
	}
}
