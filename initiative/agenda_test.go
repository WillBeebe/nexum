package initiative

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/initiative/internal/initiativecore"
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

func TestInitiativeTextBoundsAndPreservationParity(t *testing.T) {
	at := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	owner, packet := nex.Hash("owner"), nex.Hash("packet")

	// 1. Exact v3.10.1 512-byte text boundary on Namespace, Reason, Question fields, Draft, Retire.
	s512 := strings.Repeat("a", 512)
	s513 := strings.Repeat("a", 513)

	if _, err := Namespace(s513).New().Next(owner, "", Signal{Revision: packet}, packet, at); !errors.Is(err, ErrInvalid) {
		t.Fatalf("513B namespace: got %v, want ErrInvalid", err)
	}
	if _, err := Namespace("bad\xff").New().Next(owner, "", Signal{Revision: packet}, packet, at); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-UTF-8 namespace: got %v, want ErrInvalid", err)
	}
	a := Namespace(s512).New()
	r, err := a.Next(owner, "", Signal{Revision: packet}, packet, at)
	if err != nil {
		t.Fatalf("512B namespace Next: %v", err)
	}
	if err := a.Reserve(owner, r, at); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	// Pending agenda must return ErrPending even if discovery Signal.Revision is >64B or non-UTF-8.
	for _, rev := range []string{strings.Repeat("x", 65), "bad\xff"} {
		if _, err := a.Next(owner, "", Signal{Revision: rev}, packet, at); !errors.Is(err, ErrPending) {
			t.Fatalf("Next with pending + rev %q: got %v, want ErrPending", rev, err)
		}
	}

	trig := Trigger{Kind: "reply", Ref: "reply-1"}
	badQ := Question{Ask: s513, Stakes: s512, Stop: s512, When: trig}
	if err := a.Decide(r.ID, Decision{Action: "open", Reason: s512, Question: &badQ}, at); !errors.Is(err, ErrInvalid) {
		t.Fatalf("513B Ask: got %v, want ErrInvalid", err)
	}
	goodQ := Question{Ask: s512, Stakes: s512, Stop: s512, When: trig}
	if err := a.Decide(r.ID, Decision{Action: "open", Reason: s513, Question: &goodQ}, at); !errors.Is(err, ErrInvalid) {
		t.Fatalf("513B Reason: got %v, want ErrInvalid", err)
	}
	if err := a.Decide(r.ID, Decision{Action: "open", Reason: s512, Question: &goodQ}, at); err != nil {
		t.Fatalf("512B open Decide: %v", err)
	}

	// 2. Decide("wait" / "close" / "decline") must NOT wipe existing cur.Draft (>512B or non-UTF-8) or corrupt cur.When.
	for _, tc := range []struct {
		name     string
		action   string
		until    *Trigger
		curDraft string
		curWhen  Trigger
	}{
		{"wait preserves >512B draft", "wait", &Trigger{Kind: "reply", Ref: "reply-2"}, strings.Repeat("d", 600), trig},
		{"close preserves >512B draft and cur.When", "close", nil, strings.Repeat("d", 600), Trigger{Kind: strings.Repeat("k", 40), Ref: "bad\xff"}},
		{"decline preserves non-UTF-8 draft", "decline", nil, "draft\xffraw", Trigger{Kind: "reply", Ref: strings.Repeat("r", 200)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ag := New()
			att := Attempt{ID: nex.Hash(tc.name), Inquiry: nex.Hash("inq-" + tc.name), Packet: packet}
			ag.Items[att.Inquiry] = Item{
				ID:       att.Inquiry,
				State:    "waiting",
				Question: Question{Ask: "a", Stakes: "s", Stop: "p", When: tc.curWhen},
				Draft:    tc.curDraft,
			}
			ag.Pending = &att
			if err := ag.Decide(att.ID, Decision{Action: tc.action, Reason: "ok", Until: tc.until}, at); err != nil {
				t.Fatalf("Decide(%s): %v", tc.action, err)
			}
			got := ag.Items[att.Inquiry]
			if got.Draft != tc.curDraft {
				t.Fatalf("Decide(%s) altered Draft: got len=%d want len=%d", tc.action, len(got.Draft), len(tc.curDraft))
			}
			if tc.action != "wait" && got.When != tc.curWhen {
				t.Fatalf("Decide(%s) altered When: got %+v want %+v", tc.action, got.When, tc.curWhen)
			}
		})
	}

	// 3. Draft / Retire 512B boundary.
	p, err := a.Next(owner, r.ID, Signal{Event: trig, Revision: nex.Hash("rev1")}, packet, at)
	if err != nil || a.Reserve(owner, p, at) != nil {
		t.Fatalf("Next/Reserve follow-up: %v", err)
	}
	if err := a.Decide(p.ID, Decision{Action: "draft", Draft: s513, Reason: "r"}, at); !errors.Is(err, ErrInvalid) {
		t.Fatalf("513B Draft: got %v, want ErrInvalid", err)
	}
	if err := a.Decide(p.ID, Decision{Action: "draft", Draft: s512, Reason: "r"}, at); err != nil {
		t.Fatalf("512B Draft: %v", err)
	}
	if err := a.Retire(r.ID, s513); !errors.Is(err, ErrInvalid) {
		t.Fatalf("513B Retire reason: got %v, want ErrInvalid", err)
	}
	if err := a.Retire(r.ID, s512); err != nil {
		t.Fatalf("512B Retire reason: %v", err)
	}

	// 4. Unicode whitespace parity with strings.TrimSpace across all valid Unicode scalars.
	for r := rune(0); r <= 0x10FFFF; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		s := string(r)
		want := strings.TrimSpace(s) != ""
		got, err := initiativecore.TryValidText(s)
		if err != nil || got != want {
			t.Fatalf("U+%04X: TryValidText=(%v, %v), want %v", r, got, err, want)
		}
	}
}
