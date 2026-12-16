package initiative

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation"
)

func TestOnePrivateDraftOneDuty(t *testing.T) {
	key, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.Public()
	if err != nil {
		t.Fatal(err)
	}
	owner, packet := pub.ID(), nex.Hash("discovery")
	at := time.Unix(1, 0)
	a := New()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	discovery := Signal{Revision: packet}
	r, err := a.Next(owner, "", discovery, packet, at)
	ok(err)
	ok(a.Reserve(owner, r, at))
	if _, err = a.Next(owner, "", discovery, packet, at); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	q := Question{Ask: "Should we build a ramp?", Stakes: "Access", Stop: "On inspection", When: Trigger{"reply", "inspection"}}
	ok(a.Decide(r.ID, Decision{Action: "open", Reason: "Investigate", Question: &q}, at))
	if _, err = a.Next(owner, "", discovery, packet, at); !errors.Is(err, ErrQuiet) {
		t.Fatal(err)
	}
	if _, err = a.Next(nex.Hash("other"), "", discovery, packet, at); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	s := Signal{Event: q.When, Revision: nex.Hash("inspection reply")}
	p, err := a.Next(owner, r.ID, s, packet, at)
	ok(err)
	ok(a.Reserve(owner, p, at))
	ok(a.Decide(p.ID, Decision{Action: "draft", Draft: "Private ramp design", Reason: "Inspection complete"}, at))
	if _, err = a.Proposal(r.ID, 60); err == nil {
		t.Fatal("draft escaped before hold")
	}
	ok(a.Hold(r.ID, nex.Hash("task"), nex.Hash("signed terms")))
	action, err := a.Proposal(r.ID, 60)
	ok(err)
	spec := obligation.Spec{Members: []nex.Public{pub}, Nonce: nex.Hash("nonce"), Policy: nex.Hash("verify")}
	e, err := obligation.Sign(spec, nil, "", key, action)
	ok(err)
	history := []obligation.Entry{e}
	b, err := json.Marshal(history)
	ok(err)
	if strings.Contains(string(b), "ramp") || strings.Contains(string(b), r.ID) {
		t.Fatal("private question or ID disclosed")
	}
	if err = a.Reconcile(r.ID, spec, history, ""); !errors.Is(err, obligation.ErrStale) {
		t.Fatal(err)
	}
	ok(a.Reconcile(r.ID, spec, history, e.ID()))
	if a.Items[r.ID].State != "linked" {
		t.Fatal(a.Items)
	}
	head := e.ID()
	for _, step := range []obligation.Action{{Kind: obligation.Deliver, Duty: e.ID(), Evidence: nex.Hash("done")}, {Kind: obligation.Confirm, Duty: e.ID()}} {
		node, err := obligation.Sign(spec, history, head, key, step)
		ok(err)
		history = append(history, node)
		head = node.ID()
	}
	ok(a.Reconcile(r.ID, spec, history[:2], history[1].ID()))
	if err = a.Reconcile(r.ID, spec, history[:1], e.ID()); !errors.Is(err, obligation.ErrStale) {
		t.Fatal(err)
	}
	ok(a.Reconcile(r.ID, spec, history, head))
	if item := a.Items[r.ID]; item.State != "settled" || item.Outcome != "accept" || item.BookHead != head {
		t.Fatal(item)
	}
	action.Priority++
	if _, err = obligation.Sign(spec, history, head, key, action); !errors.Is(err, obligation.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestNoImpliedAuthority(t *testing.T) {
	at := time.Unix(0, 0)
	owner, packet := nex.Hash("owner"), nex.Hash("initial")
	for _, action := range []string{"abandon", "pass"} {
		a := New()
		s := Signal{Revision: packet}
		r, err := a.Next(owner, "", s, packet, at)
		if err != nil || a.Reserve(owner, r, at) != nil || a.Decide(r.ID, Decision{Action: action, Reason: "Nothing to do"}, at) != nil {
			t.Fatal(err)
		}
		if len(a.Items) != 0 {
			t.Fatal(a.Items)
		}
		if _, err = a.Next(owner, "", s, packet, at); !errors.Is(err, ErrQuiet) {
			t.Fatal(err)
		}
	}
}
