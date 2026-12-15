package decision_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

var ledger = nex.Hash("fixture / decisions")

type seat struct {
	key nex.Identity
	pub nex.Public
}

func newSeat(t *testing.T) seat {
	t.Helper()
	k, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	p, err := k.Public()
	if err != nil {
		t.Fatal(err)
	}
	return seat{k, p}
}

func (s seat) sign(t *testing.T, content, previous string, parents ...string) decision.Node {
	t.Helper()
	n, err := decision.Sign(s.key, decision.Record{
		Ledger: ledger, Author: s.pub.ID(), Scope: nex.Hash("scope/" + content), Content: nex.Hash(content),
		Previous: previous, Parents: parents,
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func replica(t *testing.T, seats ...seat) *decision.Graph {
	t.Helper()
	var pins []nex.Public
	for _, s := range seats {
		pins = append(pins, s.pub)
	}
	g, err := decision.New(ledger, pins)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func merge(t *testing.T, g *decision.Graph, nodes ...decision.Node) {
	t.Helper()
	if err := g.Merge(nodes); err != nil {
		t.Fatal(err)
	}
}

func TestNestedDAGSync(t *testing.T) {
	a, b, c := newSeat(t), newSeat(t), newSeat(t)
	left, right := replica(t, a, b, c), replica(t, c, b, a)
	start := a.sign(t, "open", "")
	first := b.sign(t, "proposal", "", start.ID())
	second := c.sign(t, "alternative", "", start.ID())
	pick := a.sign(t, "decision", start.ID(), second.ID(), first.ID())
	revise := b.sign(t, "revision", first.ID(), pick.ID())
	merge(t, left, pick, first, start, first, second)
	merge(t, right, second, start)
	subset, err := left.Closure([]string{first.ID()})
	if err != nil || len(subset) != 2 || subset[0].ID() != start.ID() || subset[1].ID() != first.ID() {
		t.Fatalf("closure: %v %v", len(subset), err)
	}
	delta, err := left.Missing([]string{second.ID(), nex.Hash("unrecognized peer tip")})
	if err != nil || len(delta) != 2 || delta[0].ID() != first.ID() || delta[1].ID() != pick.ID() {
		t.Fatalf("delta: %v %v", len(delta), err)
	}
	merge(t, right, revise, delta[1], delta[0])
	merge(t, left, revise)
	if left.Root() != right.Root() || !maps.Equal(left.Heads(), right.Heads()) || left.Head(a.pub.ID()) != pick.ID() || left.Head(b.pub.ID()) != revise.ID() {
		t.Fatal("replicas diverged")
	}
	x, err := json.Marshal(left.Nodes())
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(right.Nodes())
	if err != nil || !bytes.Equal(x, y) {
		t.Fatal("nondeterministic snapshot")
	}
	var replay []decision.Node
	if err := json.Unmarshal(x, &replay); err != nil {
		t.Fatal(err)
	}
	reboot := replica(t, a, b, c)
	for _, n := range replay {
		merge(t, reboot, n)
	}
	merge(t, reboot, replay...)
	if reboot.Root() != left.Root() {
		t.Fatal("restart changed root")
	}
	if got, err := left.Missing(slices.Collect(maps.Values(right.Heads()))); err != nil || len(got) != 0 {
		t.Fatal("sent known history")
	}
	if _, err := left.Closure([]string{nex.Hash("absent")}); !errors.Is(err, decision.ErrMissing) {
		t.Fatal("accepted absent root")
	}
	if _, err := left.Missing([]string{"bad"}); !errors.Is(err, decision.ErrInvalid) {
		t.Fatal("accepted invalid inventory")
	}
}

func TestAtomicRefusal(t *testing.T) {
	a, b, c := newSeat(t), newSeat(t), newSeat(t)
	g := replica(t, a, b)
	root := a.sign(t, "first", "")
	merge(t, g, root)
	before := g.Root()
	change := a.sign(t, "new", root.ID())
	citation := b.sign(t, "citation", "", root.ID())
	bad := func(edit func(*decision.Node)) decision.Node {
		n := b.sign(t, "citation", "", root.ID())
		edit(&n)
		return n
	}
	foreign := citation.Record
	foreign.Ledger = nex.Hash("other ledger")
	other, err := decision.Sign(b.key, foreign)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		node decision.Node
		want error
	}{
		{"untrusted", c.sign(t, "authorship", ""), decision.ErrInvalid},
		{"different ledger", other, decision.ErrInvalid},
		{"second genesis", a.sign(t, "other", ""), decision.ErrFork},
		{"siblings", a.sign(t, "conflict", root.ID()), decision.ErrFork},
		{"wrong author predecessor", b.sign(t, "wrong predecessor", root.ID()), decision.ErrFork},
		{"missing citation", b.sign(t, "dependent", "", nex.Hash("absent")), decision.ErrMissing},
		{"missing predecessor", b.sign(t, "dependent", nex.Hash("absent")), decision.ErrMissing},
		{"author", bad(func(n *decision.Node) { n.Record.Author = a.pub.ID() }), decision.ErrInvalid},
		{"scope", bad(func(n *decision.Node) { n.Record.Scope = nex.Hash("another") }), decision.ErrInvalid},
		{"content", bad(func(n *decision.Node) { n.Record.Content = nex.Hash("substitute") }), decision.ErrInvalid},
		{"signature", bad(func(n *decision.Node) { n.Signature[0] ^= 1 }), decision.ErrInvalid},
		{"omitted edge", bad(func(n *decision.Node) { n.Record.Parents = nil }), decision.ErrInvalid},
		{"wrong domain", bad(func(n *decision.Node) { n.Signature = nex.Sign(b.key, "other", n.Record) }), decision.ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := g.Merge([]decision.Node{change, tc.node}); !errors.Is(err, tc.want) {
				t.Fatalf("got %v want %v", err, tc.want)
			}
			if g.Root() != before || len(g.Nodes()) != 1 {
				t.Fatal("partial batch applied")
			}
		})
	}
	merge(t, g, change, citation)
	if err := g.Merge([]decision.Node{a.sign(t, "stale", root.ID())}); !errors.Is(err, decision.ErrFork) {
		t.Fatal("accepted successor on a stale head")
	}
}

func TestPinsOrderAndCopies(t *testing.T) {
	a, b := newSeat(t), newSeat(t)
	invalid := nex.Public{Signing: a.pub.Signing, Encryption: b.pub.Encryption}
	for _, pins := range [][]nex.Public{nil, {{}}, {a.pub, a.pub}, {a.pub, invalid}} {
		if _, err := decision.New(ledger, pins); err == nil {
			t.Fatal("invalid roster")
		}
	}
	if _, err := decision.New("private text", []nex.Public{a.pub}); err == nil {
		t.Fatal("non-digest ledger")
	}
	x := a.sign(t, "root", "")
	y := a.sign(t, "child", x.ID())
	deps := []string{x.ID(), y.ID()}
	slices.Sort(deps)
	slices.Reverse(deps)
	z := b.sign(t, "join", "", deps...)
	if deps[0] < deps[1] || !slices.IsSorted(z.Record.Parents) {
		t.Fatal("canonical order or input mutation")
	}
	unsorted := z.Record
	unsorted.Parents = deps
	if err := replica(t, a, b).Merge([]decision.Node{x, y, {Record: unsorted, Signature: nex.Sign(b.key, "decision/v1", unsorted)}}); err == nil {
		t.Fatal("accepted signed noncanonical order")
	}
	wrong := z.Record
	wrong.Author = a.pub.ID()
	if _, err := decision.Sign(b.key, wrong); err == nil {
		t.Fatal("wrong author")
	}
	for _, invalid := range [][]string{{x.ID(), x.ID()}, {strings.Repeat("A", 64)}, {"raw"}, make([]string, decision.MaxParents+1)} {
		r := z.Record
		r.Parents = invalid
		if _, err := decision.Sign(b.key, r); err == nil {
			t.Fatal("invalid parents")
		}
	}
	r := y.Record
	r.Parents = []string{x.ID()}
	if _, err := decision.Sign(a.key, r); err == nil {
		t.Fatal("duplicate predecessor")
	}
	g := replica(t, a, b)
	id := z.ID()
	b.pub.Signing[0] ^= 1
	merge(t, g, x, y, z)
	z.Signature[0] ^= 1
	z.Record.Parents[0] = "changed"
	snap := g.Nodes()
	snap[2].Signature[1] ^= 1
	snap[2].Record.Parents[1] = "changed"
	heads := g.Heads()
	delete(heads, r.Author)
	n, ok := g.Node(id)
	if !ok || n.ID() != id || g.Head(r.Author) != y.ID() {
		t.Fatal("mutable alias to graph state")
	}
}

func TestParallelBranchesAndFanIn(t *testing.T) {
	people := make([]seat, 25)
	for i := range people {
		people[i] = newSeat(t)
	}
	g := replica(t, people...)
	var parents []string
	var wg sync.WaitGroup
	for _, s := range people[1:] {
		n := s.sign(t, "independent branch", "")
		parents = append(parents, n.ID())
		wg.Go(func() {
			if err := g.Merge([]decision.Node{n}); err != nil {
				t.Error(err)
			}
			_ = g.Root()
			_ = g.Nodes()
		})
	}
	wg.Wait()
	join := people[0].sign(t, "review", "", parents...)
	merge(t, g, join)
	proof, err := g.Closure([]string{join.ID()})
	if err != nil || len(proof) != len(people) {
		t.Fatal("missing branch")
	}
	fresh := replica(t, people...)
	slices.Reverse(proof)
	merge(t, fresh, proof...)
	if fresh.Root() != g.Root() {
		t.Fatal("replay diverged")
	}
}

func TestCapacityAndOpaqueContent(t *testing.T) {
	a := newSeat(t)
	g := replica(t, a)
	root := g.Root()
	if _, err := decision.New(ledger, make([]nex.Public, decision.MaxAuthors+1)); !errors.Is(err, decision.ErrLimit) {
		t.Fatal(err)
	}
	if err := g.Merge(make([]decision.Node, decision.MaxNodes+1)); !errors.Is(err, decision.ErrLimit) {
		t.Fatal(err)
	}
	if _, err := g.Missing(make([]string, decision.MaxNodes+1)); !errors.Is(err, decision.ErrLimit) {
		t.Fatal(err)
	}
	n := a.sign(t, "opaque", "")
	raw := n.Record
	raw.Content = "a private record"
	if _, err := decision.Sign(a.key, raw); !errors.Is(err, decision.ErrInvalid) {
		t.Fatal(err)
	}
	if err := g.Merge([]decision.Node{{Record: raw, Signature: nex.Sign(a.key, "decision/v1", raw)}}); !errors.Is(err, decision.ErrInvalid) {
		t.Fatal(err)
	}
	n.Record.Parents = make([]string, decision.MaxParents+1)
	if err := g.Merge([]decision.Node{n}); !errors.Is(err, decision.ErrLimit) {
		t.Fatal(err)
	}
	if root != g.Root() {
		t.Fatal("capacity error changed state")
	}
}

func TestIsolatedVerificationNeedsSeparateAncestryCheck(t *testing.T) {
	a, b := newSeat(t), newSeat(t)
	n := a.sign(t, "child", nex.Hash("unseen"))
	if err := n.Verify(a.pub); err != nil {
		t.Fatal(err)
	}
	if err := n.Verify(b.pub); !errors.Is(err, decision.ErrInvalid) {
		t.Fatal("wrong author")
	}
	if err := replica(t, a).Merge([]decision.Node{n}); !errors.Is(err, decision.ErrMissing) {
		t.Fatal("missing predecessor")
	}
	n.Record.Author = b.pub.ID()
	n.Signature = nex.Sign(a.key, "decision/v1", n.Record)
	if err := n.Verify(a.pub); !errors.Is(err, decision.ErrInvalid) {
		t.Fatal("unpinned author ID")
	}
	n.Record.Author = a.pub.ID()
	n.Record.Parents = []string{n.Record.Previous}
	n.Signature = nex.Sign(a.key, "decision/v1", n.Record)
	if err := n.Verify(a.pub); !errors.Is(err, decision.ErrInvalid) {
		t.Fatal("noncanonical link")
	}
}
