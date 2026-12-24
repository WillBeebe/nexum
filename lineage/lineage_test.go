package lineage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/circuit"
	"github.com/WillBeebe/nexum/v3/identity"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestBoundDisclosures(t *testing.T) {
	key, _ := nex.NewIdentity()
	o, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	sibling, _ := New(key)
	if o.ID() == sibling.ID() || o.Verify(sibling.ID()) == nil {
		t.Fatal("confused subjects")
	}
	pin := o.ID()
	scope := nex.Hash("question")
	a, err := o.Record(key, "", scope, nil, []byte("private doubt"), "I will ask again")
	if err != nil {
		t.Fatal(err)
	}
	b, err := o.Record(key, a.Node.ID(), scope, nil, []byte("other thought"), "")
	if err != nil {
		t.Fatal(err)
	}
	c, err := o.Record(key, b.Node.ID(), nex.Hash("reconsideration"), []string{a.Node.ID()}, []byte("unshared"), "I changed my mind")
	if err != nil {
		t.Fatal(err)
	}
	events := []Event{a, b, c}
	head := c.Node.ID()
	g, err := o.Restore(pin, head, events)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = o.Restore(pin, head, events[:2]); err == nil {
		t.Fatal("rollback")
	}
	bad := b
	bad.Body = []byte("changed")
	if _, err = o.Restore(pin, head, []Event{a, bad, c}); err == nil {
		t.Fatal("bad opening")
	}
	if _, err = o.Publish(key, g, b, "catalog", "", nil); err == nil {
		t.Fatal("no approved summary")
	}
	first, err := o.Publish(key, g, a, "catalog", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	last, err := o.Publish(key, g, c, "catalog", first.Publication.ID(), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := []Disclosure{first, last}
	tip := last.Publication.ID()
	if _, err = o.VerifyShared(pin, tip, "catalog", p); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p)
	if bytes.Contains(raw, []byte(a.Salt)) || bytes.Contains(raw, []byte("private doubt")) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(a.Body))) {
		t.Fatal("disclosed body")
	}
	if _, err = o.VerifyShared(pin, tip, "different", p); err == nil {
		t.Fatal("wrong audience")
	}
	if _, err = sibling.VerifyShared(sibling.ID(), tip, "catalog", p); err == nil {
		t.Fatal("other history")
	}
	if _, err = o.VerifyShared(pin, tip, "catalog", p[:1]); err == nil {
		t.Fatal("omitted revision")
	}
	p[0].Summary = "not the choice"
	if _, err = o.VerifyShared(pin, tip, "catalog", p); err == nil {
		t.Fatal("changed content")
	}
}

type registry struct {
	head     identity.Head
	endpoint identity.Observation
}

func (r registry) CurrentBinding(context.Context, identity.Reference) (identity.Head, error) {
	return r.head, nil
}
func (r registry) CurrentEndpoint(context.Context, identity.Reference) (identity.Observation, error) {
	return r.endpoint, nil
}
func TestCurrentRoute(t *testing.T) {
	k, _ := nex.NewIdentity()
	o, _ := New(k)
	m, _ := circuit.NewIdentity()
	mp, _ := m.Public()
	route, _ := circuit.NewIdentity()
	rp, _ := route.Public()
	number := "carrier0" + strings.Repeat("v", 120)
	cred, err := circuit.Mint(m, number, rp)
	if err != nil {
		t.Fatal(err)
	}
	ep, err := identity.FromComlink(cred, map[string]string{"carrier0": base64.StdEncoding.EncodeToString(mp.Signing)})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	b, err := identity.Issue(k, o.Reference(), "reader", []identity.Endpoint{ep}, []identity.Identity{route}, at, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	current := registry{identity.Head{Reference: b.Reference(), Revision: 1, Hash: b.Hash(), CheckedAt: at}, identity.Observation{Endpoint: ep, CheckedAt: at}}
	check := func(audience string, now time.Time) error {
		_, e := o.VerifyRoute(context.Background(), o.ID(), audience, []identity.Binding{b}, current, now)
		return e
	}
	if err = check("reader", at); err != nil {
		t.Fatal(err)
	}
	if check("someone-else", at) == nil || check("reader", at.Add(time.Minute)) == nil {
		t.Fatal("wrong audience or stale observation")
	}
	current.head.Revoked = true
	if check("reader", at) == nil {
		t.Fatal("registry withdrawal ignored")
	}
}

func TestSharedRejectsRepeatedPrivatePredecessors(t *testing.T) {
	key, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	o, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	record := func(previous, summary string) Event {
		t.Helper()
		e, err := o.Record(key, previous, nex.Hash("scope"), nil, []byte("private"), summary)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	// Each private branch restores independently. The two signatures on the
	// audience chain do not establish that both sources belong to one branch.
	publish := func(previous string, branch ...Event) Disclosure {
		t.Helper()
		tip := branch[len(branch)-1]
		g, err := o.Restore(o.ID(), tip.Node.ID(), branch)
		if err != nil {
			t.Fatal(err)
		}
		d, err := o.Publish(key, g, tip, "peer", previous, nil)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	a := record("", "first")
	b := record(a.Node.ID(), "second")
	c := record(b.Node.ID(), "third")
	first := publish("", a)
	second := publish("", a, b)
	for _, tc := range []struct {
		name   string
		start  Disclosure
		branch []Event
	}{
		{"replay", second, []Event{a, b}},
		{"competing genesis", first, []Event{record("", "other first")}},
		{"hidden predecessor fork", second, []Event{a, record(a.Node.ID(), "other second")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// One unrelated publication separates the conflicting pair.
			middle := publish(tc.start.Publication.ID(), a, b, c)
			proofs := []Disclosure{tc.start, middle}
			if _, err := o.VerifyShared(o.ID(), middle.Publication.ID(), "peer", proofs); err != nil {
				t.Fatal(err)
			}
			last := publish(middle.Publication.ID(), tc.branch...)
			if g, err := o.VerifyShared(o.ID(), last.Publication.ID(), "peer", append(proofs, last)); err != ErrInvalid || g != nil {
				t.Fatal("accepted a conflicting source or replay", err)
			}
		})
	}
}

func TestSummaryAudience4096BoundsAndStaleHead(t *testing.T) {
	key, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	o, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	pin := o.ID()
	scope := nex.Hash("bounds")
	s4096 := strings.Repeat("s", 4096)
	s4097 := strings.Repeat("s", 4097)
	a4096 := strings.Repeat("a", 4096)
	a4097 := strings.Repeat("a", 4097)

	// Record rejects >4096B and non-UTF-8 summary, accepts exact 4096B.
	if _, err := o.Record(key, "", scope, nil, []byte("body"), s4097); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Record 4097B summary = %v, want ErrInvalid", err)
	}
	if _, err := o.Record(key, "", scope, nil, []byte("body"), "bad\xff"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Record non-UTF-8 summary = %v, want ErrInvalid", err)
	}
	ev, err := o.Record(key, "", scope, nil, []byte("body"), s4096)
	if err != nil {
		t.Fatalf("Record 4096B summary: %v", err)
	}
	g, err := o.Restore(pin, ev.Node.ID(), []Event{ev})
	if err != nil {
		t.Fatalf("Restore 4096B summary: %v", err)
	}

	// Publish & VerifyShared reject >4096B and non-UTF-8 audience, accept exact 4096B.
	if _, err := o.Publish(key, g, ev, a4097, "", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Publish 4097B audience = %v, want ErrInvalid", err)
	}
	if _, err := o.Publish(key, g, ev, "bad\xff", "", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Publish non-UTF-8 audience = %v, want ErrInvalid", err)
	}
	d, err := o.Publish(key, g, ev, a4096, "", nil)
	if err != nil {
		t.Fatalf("Publish 4096B audience/summary: %v", err)
	}
	if _, err := o.VerifyShared(pin, d.Publication.ID(), a4096, []Disclosure{d}); err != nil {
		t.Fatalf("VerifyShared 4096B audience/summary: %v", err)
	}
	if _, err := o.VerifyShared(pin, d.Publication.ID(), a4097, []Disclosure{d}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("VerifyShared 4097B audience = %v, want ErrInvalid", err)
	}

	// Oversized and non-UTF-8 head pins return ErrStale in both Restore and VerifyShared.
	for _, badHead := range []string{strings.Repeat("x", 65), strings.Repeat("y", 200), "bad\xff"} {
		if _, err := o.Restore(pin, badHead, []Event{ev}); !errors.Is(err, ErrStale) {
			t.Fatalf("Restore(%q) = %v, want ErrStale", badHead, err)
		}
		if _, err := o.VerifyShared(pin, badHead, a4096, []Disclosure{d}); !errors.Is(err, ErrStale) {
			t.Fatalf("VerifyShared(%q) = %v, want ErrStale", badHead, err)
		}
	}
}
