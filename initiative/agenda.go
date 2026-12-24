// Package initiative replays one participant's private questions. It has no scheduler,
// signing key, model client, message transport or budget authority.
package initiative

import (
	"errors"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/initiative/internal/initiativecore"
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

func mapInitErr(code string) error {
	switch code {
	case "ErrQuiet":
		return ErrQuiet
	case "ErrPending":
		return ErrPending
	default:
		return ErrInvalid
	}
}

func safeStr(s string, maxLen int, fallback string) string {
	if len(s) > maxLen || !utf8.ValidString(s) {
		return fallback
	}
	return s
}

func fromCoreTrigger(t initiativecore.TriggerSpec) Trigger {
	return Trigger{Kind: t.Kind, Ref: t.Ref}
}

// Next is a pure eligibility check. Dates have a single occurrence.
// Discovery is explicit, deduplicated by the operator-selected packet.
func (a *Agenda) Next(owner, id string, s Signal, packet string, at time.Time) (Attempt, error) {
	var empty Attempt
	if a == nil {
		return empty, ErrInvalid
	}
	var itemExists bool
	var itemState string
	var itemWhen initiativecore.TriggerSpec
	if id != "" {
		q, ok := a.Items[id]
		itemExists = ok
		if ok {
			itemState = safeStr(q.State, 32, "__invalid__")
			itemWhen = q.When.toSafeCore()
		}
	}
	sigRev := s.Revision
	if id != "" && (len(sigRev) > 64 || !utf8.ValidString(sigRev)) {
		sigRev = "__bad_rev__"
	}
	res, err := initiativecore.TryPlanNext(initiativecore.NextReq{
		AgendaNonnil:   true,
		NamespaceText:  string(a.namespace),
		ConsumedNonnil: a.consumed != nil,
		ItemsNonnil:    a.Items != nil,
		Owner:          owner,
		AgendaOwner:    a.owner,
		HasPending:     a.Pending != nil,
		IdEmpty:        id == "",
		ItemExists:     itemExists,
		ItemState:      itemState,
		ItemWhen:       itemWhen,
		SigEvent:       s.Event.toSafeCore(),
		SigRevision:    sigRev,
		Packet:         packet,
		At:             toDateParts(at),
	})
	if err != nil {
		return empty, ErrInvalid
	}
	if !res.Ok {
		return empty, mapInitErr(res.Err)
	}
	key := a.namespace.Opportunity(owner, id, fromCoreTrigger(res.Val.Trigger), res.Val.Revision)
	consRes, err := initiativecore.TryCheckNextConsumed(a.consumed[key])
	if err != nil {
		return empty, ErrInvalid
	}
	if !consRes.Ok {
		return empty, mapInitErr(consRes.Err)
	}
	return Attempt{ID: key, Inquiry: id, Signal: s, Packet: packet}, nil
}

func (a *Agenda) Reserve(owner string, r Attempt, at time.Time) error {
	want, err := a.Next(owner, r.Inquiry, r.Signal, r.Packet, at)
	if err != nil {
		return err
	}
	res, err := initiativecore.TryCheckReserveEqual(
		want.ID, want.Inquiry, want.Signal.Event.Kind, want.Signal.Event.Ref, want.Signal.Revision, want.Packet,
		r.ID, r.Inquiry, r.Signal.Event.Kind, r.Signal.Event.Ref, r.Signal.Revision, r.Packet,
	)
	if err != nil || !res.Ok {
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
	var req initiativecore.DecideReq
	req.HasPending = p != nil
	if p != nil {
		req.AttemptMatches = attempt == p.ID
		req.PInquiryEmpty = p.Inquiry == ""
		if p.Inquiry != "" {
			cur := a.Items[p.Inquiry]
			req.CurState = safeStr(cur.State, 32, "__invalid__")
			req.CurWhen = cur.When.toSafeCore()
			req.CurDraft = safeStr(cur.Draft, 512, "")
		}
	}
	req.Action = d.Action
	req.Reason = d.Reason
	req.Draft = d.Draft
	req.At = toDateParts(at)
	if d.Question != nil {
		req.HasQuestion = true
		req.QAsk = d.Question.Ask
		req.QStakes = d.Question.Stakes
		req.QStop = d.Question.Stop
		req.QWhen = d.Question.When.toCore()
	}
	if d.Until != nil {
		req.HasUntil = true
		req.Until = d.Until.toCore()
	}
	res, err := initiativecore.TryPlanDecide(req)
	if err != nil {
		return ErrInvalid
	}
	if !res.Ok {
		return mapInitErr(res.Err)
	}
	out := res.Val
	if out.ClearOnly {
		a.Pending = nil
		return nil
	}
	var item Item
	if out.ReplaceQuestion {
		id := p.Inquiry
		if out.UsePendingId {
			id = p.ID
		}
		item = Item{ID: id, State: out.NextState, Question: *d.Question, Reason: out.NextReason}
	} else {
		item = a.Items[p.Inquiry]
		item.State = out.NextState
		item.When = fromCoreTrigger(out.NextWhen)
		item.Draft = out.NextDraft
		item.Reason = out.NextReason
	}
	a.Items[item.ID] = item
	a.Pending = nil
	return nil
}

// Hold records release intent before the owner signs planner admission.
func (a *Agenda) Hold(id, task, terms string) error {
	item := a.Items[id]
	var dup bool
	for _, q := range a.Items {
		if q.Task == task {
			dup = true
			break
		}
	}
	res, err := initiativecore.TryPlanHold(a.Pending != nil, safeStr(item.State, 32, "__invalid__"), task, terms, dup)
	if err != nil {
		return ErrInvalid
	}
	if !res.Ok {
		return mapInitErr(res.Err)
	}
	item.State, item.Task, item.Terms = res.Val, task, terms
	a.Items[id] = item
	return nil
}

func (a *Agenda) Link(id, task, head, status string) error {
	item := a.Items[id]
	res, err := initiativecore.TryPlanLink(
		a.Pending != nil, safeStr(item.State, 32, "__invalid__"),
		safeStr(item.Task, 64, "__invalid__"), safeStr(item.BookHead, 64, "__invalid__"),
		task, head, status,
	)
	if err != nil {
		return ErrInvalid
	}
	if !res.Ok {
		return mapInitErr(res.Err)
	}
	item.State, item.BookHead, item.Outcome = res.Val, head, status
	a.Items[id] = item
	return nil
}

// Retire is local. It cannot cancel a live agreement or resurrect a refusal.
func (a *Agenda) Retire(id, reason string) error {
	item := a.Items[id]
	res, err := initiativecore.TryPlanRetire(a.Pending != nil, safeStr(item.State, 32, "__invalid__"), reason)
	if err != nil {
		return ErrInvalid
	}
	if !res.Ok {
		return mapInitErr(res.Err)
	}
	item.Reason, item.State = reason, res.Val
	a.Items[id] = item
	return nil
}
