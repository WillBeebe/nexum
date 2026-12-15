package lineage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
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
