// Package initiative replays one participant's private questions. It has no scheduler,
// signing key, model client, message transport or budget authority.
package initiative

import (
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

// A Question states the decision this evidence could change.
type Question struct {
	Ask, Stakes, Stop string
	When              Trigger
}

// Decision is the complete output a reasoning worker may suggest.
type Decision struct {
	Action, Reason string
	Question       *Question `json:",omitempty"`
	Draft          string    `json:",omitempty"`
	Until          *Trigger  `json:",omitempty"`
}

type Signal struct {
	Event    Trigger
	Revision string
}

// A reservation is consumed before dispatch. It remains pending even if
// the caller loses its acknowledgment. The packet pin binds a supervised
// reasoning turn to its actual input independently of delivery retries.
type Attempt struct {
	ID, Inquiry, Packet string
	Signal              Signal
}

type Item struct {
	Question
	ID, State, Reason              string
	Draft                          string `json:",omitempty"`
	Task, Terms, BookHead, Outcome string `json:",omitempty"`
}

type Agenda struct {
	Items     map[string]Item
	Pending   *Attempt `json:",omitempty"`
	consumed  map[string]bool
	owner     string
	namespace Namespace
}

var ErrInvalid = errors.New("invalid initiative transition")
var ErrQuiet = errors.New("no new opportunity")
var ErrPending = errors.New("reconcile pending initiative attempt first")

// New creates a private agenda. Rebuild it by replaying the authenticated
// events in order. The exported fields alone omit consumed opportunities.
func New() *Agenda { return Default.New() }

// New uses a pinned namespace for compatibility with existing journals.
func (ns Namespace) New() *Agenda {
	return &Agenda{namespace: ns, Items: map[string]Item{}, consumed: map[string]bool{}}
}

func text(s string) bool { return len(s) <= 512 && strings.TrimSpace(s) != "" && utf8.ValidString(s) }
func pin(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// Next is a pure eligibility check. Dates have a single occurrence.
// Discovery is explicit, deduplicated by the operator-selected packet.
func (a *Agenda) Next(owner, id string, s Signal, packet string, at time.Time) (Attempt, error) {
	var empty Attempt
	if a == nil || !text(string(a.namespace)) || a.consumed == nil || a.Items == nil || !pin(owner) || !pin(packet) || (a.owner != "" && a.owner != owner) {
		return empty, ErrInvalid
	}
	if a.Pending != nil {
		return empty, ErrPending
	}
	var t Trigger
	if id == "" {
		if s != (Signal{Revision: packet}) {
			return empty, ErrInvalid
		}
		t = Trigger{Kind: "discovery"}
	} else {
		q, ok := a.Items[id]
		if !ok {
			return empty, ErrInvalid
		}
		if q.State != "waiting" || !q.When.Match(s.Event, at) {
			return empty, ErrQuiet
		}
		t = q.When
		if t.Kind == "date" && s.Revision != "" || t.Kind != "date" && !pin(s.Revision) {
			return empty, ErrInvalid
		}
	}
	key := a.namespace.Opportunity(owner, id, t, s.Revision)
	if a.consumed[key] {
		return empty, ErrQuiet
	}
	return Attempt{ID: key, Inquiry: id, Signal: s, Packet: packet}, nil
}

func (a *Agenda) Reserve(owner string, r Attempt, at time.Time) error {
	want, err := a.Next(owner, r.Inquiry, r.Signal, r.Packet, at)
	if err != nil {
		return err
	}
	if want != r {
		return ErrInvalid
	}
	a.owner = owner
	a.consumed[r.ID] = true
	a.Pending = &r
	return nil
}

// Decide never creates a shared obligation. A pass consumes its discovery
// opportunity without creating an inquiry. An abandoned turn cannot retry
// the same input implicitly.
func (a *Agenda) Decide(attempt string, d Decision, at time.Time) error {
	p := a.Pending
	if p == nil || attempt != p.ID || !text(d.Reason) {
		return ErrInvalid
	}
	if d.Action == "abandon" || p.Inquiry == "" && d.Action == "pass" {
		if d.Question != nil || d.Until != nil || d.Draft != "" {
			return ErrInvalid
		}
		a.Pending = nil
		return nil
	}
	var item Item
	if p.Inquiry == "" || d.Action == "revise" {
		id, action := p.Inquiry, "revise"
		if id == "" {
			id, action = p.ID, "open"
		}
		q := d.Question
		if d.Action != action || q == nil || !text(q.Ask) || !text(q.Stakes) || !text(q.Stop) || !q.When.Valid() || d.Draft != "" || d.Until != nil {
			return ErrInvalid
		}
		// Preserve the inquiry ID and all consumed evidence across revisions.
		item = Item{ID: id, State: "waiting", Question: *q}
	} else {
		item = a.Items[p.Inquiry]
		if d.Question != nil || d.Action != "draft" && d.Draft != "" || d.Action != "wait" && d.Until != nil {
			return ErrInvalid
		}
		switch d.Action {
		case "draft":
			if !text(d.Draft) {
				return ErrInvalid
			}
			item.State = "draft"
			item.Draft = d.Draft
		case "wait":
			if d.Until == nil || !d.Until.Valid() {
				return ErrInvalid
			}
			item.When = *d.Until
		case "close", "decline":
			item.State = d.Action
		default:
			return ErrInvalid
		}
	}
	if item.State == "waiting" && item.When.Kind == "date" && item.When.Match(Trigger{}, at) {
		return ErrInvalid
	}
	item.Reason = d.Reason
	a.Items[item.ID] = item
	a.Pending = nil
	return nil
}

// Hold records release intent before the owner signs planner admission.
func (a *Agenda) Hold(id, task, terms string) error {
	item := a.Items[id]
	if a.Pending != nil || item.State != "draft" || !pin(task) || !pin(terms) {
		return ErrInvalid
	}
	for _, q := range a.Items {
		if q.Task == task {
			return ErrInvalid
		}
	}
	item.State, item.Task, item.Terms = "prepared", task, terms
	a.Items[id] = item
	return nil
}

func (a *Agenda) Link(id, task, head, status string) error {
	item := a.Items[id]
	if item.Task != task || !pin(head) || a.Pending != nil {
		return ErrInvalid
	}
	if item.State != "prepared" && item.State != "linked" && !(status == "withdrawn" && item.State == "settled") {
		return ErrInvalid
	}
	if item.BookHead == head {
		return ErrQuiet
	}
	switch status {
	case "open":
		item.State = "linked"
	case "accept", "reject", "withdrawn":
		item.State = "settled"
	default:
		return ErrInvalid
	}
	item.BookHead, item.Outcome = head, status
	a.Items[id] = item
	return nil
}

// Retire is local. It cannot cancel a live agreement or resurrect a refusal.
func (a *Agenda) Retire(id, reason string) error {
	item := a.Items[id]
	if !text(reason) || a.Pending != nil || item.State != "waiting" && item.State != "draft" && item.State != "prepared" {
		return ErrInvalid
	}
	item.Reason, item.State = reason, "decline"
	a.Items[id] = item
	return nil
}
