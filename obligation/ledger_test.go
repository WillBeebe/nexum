package obligation

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

type journal struct {
	t       *testing.T
	keys    [5]nex.Identity
	ids     [5]string
	spec    Spec
	entries []Entry
	head    string
}

func newJournal(t *testing.T) *journal {
	j := &journal{t: t, spec: Spec{Policy: nex.Hash("match/v1"), Nonce: nex.Hash(t.Name())}}
	for i := range j.keys {
		k, err := nex.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := k.Public()
		if err != nil {
			t.Fatal(err)
		}
		j.keys[i], j.ids[i] = k, pub.ID()
		if i < 4 {
			j.spec.Members = append(j.spec.Members, pub)
		}
	}
	j.spec.Referee = j.ids[3]
	return j
}

func (j *journal) add(i int, a Action) string {
	j.t.Helper()
	e, err := Sign(j.spec, j.entries, j.head, j.keys[i], a)
	if err != nil {
		j.t.Fatalf("actor %d %s: %v", i, a.Kind, err)
	}
	j.entries = append(j.entries, e)
	j.head = e.ID()
	return j.head
}

func (j *journal) reject(i int, a Action, want error) {
	j.t.Helper()
	if _, err := Sign(j.spec, j.entries, j.head, j.keys[i], a); !errors.Is(err, want) {
		j.t.Fatalf("actor %d %s: %v, want %v", i, a.Kind, err, want)
	}
}

func (j *journal) state() State {
	j.t.Helper()
	s, err := Verify(j.spec, j.entries, j.head)
	if err != nil {
		j.t.Fatal(err)
	}
	return s
}

func start(priority int) Action {
	return Action{Kind: Originate, Terms: nex.Hash("ok"), Priority: priority}
}
func act(kind, id string) Action      { return Action{Kind: kind, Duty: id} }
func peer(kind, id, to string) Action { return Action{Kind: kind, Duty: id, Peer: to} }
func proof(kind, id, value string) Action {
	return Action{Kind: kind, Duty: id, Evidence: nex.Hash(value)}
}

func TestConsentPreservesLiability(t *testing.T) {
	j := newJournal(t)
	c, a, b := j.ids[0], j.ids[1], j.ids[2]
	low := j.add(0, start(1))
	d := j.add(0, start(99))
	if w := j.state().Work(c); len(w) != 2 || w[0].ID != d || w[1].ID != low {
		t.Fatal(w)
	}
	j.add(0, peer(Transfer, d, a))
	j.reject(0, act(Release, d), ErrInvalid)
	j.reject(2, act(Assume, d), ErrInvalid)
	j.add(1, act(Assume, d))
	j.reject(1, act(Release, d), ErrInvalid)
	j.add(0, act(Release, d))
	j.add(1, peer(Delegate, d, b))
	j.reject(1, proof(Deliver, d, "skip consent"), ErrInvalid)
	j.add(2, act(Decline, d))
	j.add(1, peer(Delegate, d, b))
	j.add(2, act(Accept, d))
	j.reject(2, peer(Transfer, d, a), ErrInvalid)
	j.reject(0, act(Recall, d), ErrInvalid)
	j.add(1, act(Recall, d))
	j.add(1, peer(Transfer, d, b))
	j.add(1, act(Cancel, d))
	j.add(1, peer(Transfer, d, b))
	j.add(2, act(Assume, d))
	j.reject(1, act(Release, d), ErrInvalid)
	if s := j.state().Duties[d]; s.Owner != a || s.Performer != a || !s.Assumed || s.CanWork() {
		t.Fatal(s)
	}
	j.add(0, act(Release, d))
	s := j.state()
	if w := s.Work(b); len(w) != 1 || w[0].Owner != b || w[0].Creditor != c || w[0].Terms != start(99).Terms || w[0].Priority != 99 || w[0].Transfers != 2 {
		t.Fatal(w)
	}
	j.add(2, proof(Withdraw, d, "cannot finish"))
	j.reject(2, proof(Forgive, d, "self pardon"), ErrInvalid)
	j.add(0, proof(Forgive, d, "waived"))
	j.reject(2, proof(Repair, d, "late"), ErrInvalid)
	j.add(0, proof(Abandon, low, "stop"))
	s = j.state()
	if s.Relations[Pair{c, b}] != (Relationship{Delegated: 1, Withdrawn: 1, Forgiven: 1}) || s.Duties[low].Status != Abandoned {
		t.Fatal(s)
	}
	if _, err := json.Marshal(s); err != nil {
		t.Fatal(err)
	}
	var nodes []decision.Node
	for _, e := range j.entries {
		nodes = append(nodes, e.Node)
	}
	slices.Reverse(nodes)
	g, err := decision.New(j.spec.ID(), j.spec.Members)
	if err != nil {
		t.Fatal(err)
	}
	if err = g.Merge(nodes); err != nil {
		t.Fatal(err)
	}
}

func TestFalseConfirmationAndRepair(t *testing.T) {
	j := newJournal(t)
	c, w := j.ids[0], j.ids[1]
	d := j.add(0, start(70))
	j.add(0, peer(Delegate, d, w))
	j.add(1, act(Accept, d))
	j.add(1, proof(Deliver, d, "bad"))
	j.reject(1, act(Confirm, d), ErrInvalid)
	j.reject(3, proof(Fail, d, "early"), ErrInvalid)
	j.add(0, act(Confirm, d))
	check := func(a, b string) (bool, error) { return a == b, nil }
	for _, bad := range [][3]string{{"ok", "bad", nex.Hash("other")}, {"ok", "ok", j.spec.Policy}, {"ko", "bad", j.spec.Policy}} {
		if _, err := Assess(j.spec, j.entries, j.head, d, bad[2], bad[0], bad[1], check); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	offline := errors.New("offline")
	if _, err := Assess(j.spec, j.entries, j.head, d, j.spec.Policy, "ok", "bad", func(string, string) (bool, error) { return false, offline }); err != offline {
		t.Fatal(err)
	}
	verdict := func(work string) Action {
		a, err := Assess(j.spec, j.entries, j.head, d, j.spec.Policy, "ok", work, check)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	fail := verdict("bad")
	j.reject(0, fail, ErrInvalid)
	changed := fail
	changed.Kind = Pass
	j.reject(3, changed, ErrInvalid)
	debt := j.add(3, fail)
	j.reject(0, start(2), ErrCapacity)
	j.reject(1, proof(Repair, d, "bad"), ErrInvalid)
	j.add(1, proof(Repair, d, "again"))
	j.add(0, act(Confirm, d))
	j.reject(3, fail, ErrInvalid)
	second := j.add(3, verdict("again"))
	j.reject(1, proof(Repair, d, "bad"), ErrInvalid)
	j.add(1, proof(Repair, d, "ok"))
	j.add(0, act(Dispute, d))
	j.add(3, verdict("ok"))
	s := j.state()
	if s.Costs[c] != 2 || s.Duties[d].Status != Completed || s.Duties[d].Attempts != 2 || s.Duties[d].Failures != 2 || s.Relations[Pair{c, w}] != (Relationship{Delegated: 1, Completed: 1, Repaired: 1, Failed: 2, FalseConfirmations: 2}) {
		t.Fatal(s)
	}
	slot := proof(Forfeit, debt, "turn 1")
	j.reject(0, slot, ErrInvalid)
	j.add(3, slot)
	j.reject(3, slot, ErrInvalid)
	j.reject(3, proof(Forfeit, second, "turn 1"), ErrInvalid)
	j.reject(0, start(20), ErrCapacity)
	j.add(3, proof(Forfeit, second, "turn 2"))
	j.add(0, start(20))
	if s = j.state(); s.Costs[c] != 0 || s.Charges[debt].Spent != slot.Evidence || s.Charges[second].Duty != d {
		t.Fatal(s)
	}
}

func TestDisputeAndDirectReview(t *testing.T) {
	for _, ref := range []bool{true, false} {
		j := newJournal(t)
		if !ref {
			j.spec.Referee = ""
		}
		d := j.add(0, start(50))
		j.add(0, proof(Deliver, d, "bad"))
		j.add(0, act(Dispute, d))
		if ref {
			j.add(3, proof(Fail, d, "failed"))
		}
		if s := j.state(); len(s.Charges) != 0 || s.Duties[d].Status != Broken {
			t.Fatal(s)
		}
		j.add(0, proof(Repair, d, "good"))
		j.add(0, act(Confirm, d))
		if ref {
			j.add(3, proof(Pass, d, "passed"))
		}
		if s := j.state(); s.Duties[d].Status != Completed {
			t.Fatal(s)
		}
	}
}

func TestRejectConflictingHistories(t *testing.T) {
	j := newJournal(t)
	for _, i := range []int{3, 4} {
		j.reject(i, start(1), ErrInvalid)
	}
	for _, a := range []Action{start(0), start(101), {Kind: Originate, Priority: 1, Terms: "text"}, {Kind: "unknown"}} {
		j.reject(0, a, ErrInvalid)
	}
	d := j.add(0, start(3))
	j.reject(0, peer(Transfer, d, j.ids[3]), ErrInvalid)
	j.reject(0, Action{Kind: Delegate, Duty: d, Peer: j.ids[1], Priority: 1}, ErrInvalid)
	j.add(0, peer(Delegate, d, j.ids[1]))
	// Even a valid member signature on a fabricated acceptance cannot grant work.
	r, err := verify(j.spec, j.entries, j.head)
	if err != nil {
		t.Fatal(err)
	}
	a := act(Accept, d)
	node, err := decision.Sign(j.keys[2], r.record(j.ids[2], a))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := Verify(j.spec, append(slices.Clone(j.entries), Entry{a, node}), node.ID()); err == nil || s.Duties != nil {
		t.Fatal(err)
	}
	j.add(1, a)
	for i := range 6 {
		s, es, head := j.spec, slices.Clone(j.entries), j.head
		switch i {
		case 0:
			es[0].Action.Priority++
		case 1:
			es = es[1:]
		case 2:
			s.Policy = nex.Hash("forged")
		case 3:
			s.Members = append(slices.Clone(s.Members), s.Members[0])
		case 4:
			head = d
		case 5:
			es[0], es[1] = es[1], es[0]
		}
		if st, err := Verify(s, es, head); err == nil || st.Head != "" || st.Duties != nil {
			t.Fatalf("case %d returned %+v", i, st)
		}
	}
}
