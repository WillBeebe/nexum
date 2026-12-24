// Package obligation carries responsibilities across agents, machines and
// model changes. Each ledger has its own membership, policy and admission
// order. No ledger is a global identity, reputation or authorization service.
package obligation

import (
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation/internal/obligationcore"
)

const domain = "nex.obligation/v1"

// Kinds of signed action. Each has an exact field set (see README).
const (
	Originate = "originate"
	Delegate  = "delegate"
	Accept    = "accept"
	Decline   = "decline"
	Recall    = "recall"
	Transfer  = "transfer"
	Assume    = "assume"
	Release   = "release"
	Cancel    = "cancel"
	Deliver   = "deliver"
	Withdraw  = "withdraw"
	Confirm   = "confirm"
	Dispute   = "dispute"
	Pass      = "pass"
	Fail      = "fail"
	Repair    = "repair"
	Forgive   = "forgive"
	Abandon   = "abandon"
	Forfeit   = "forfeit"
)

const (
	OpenDuty  = "open"
	Broken    = "broken"
	Delivered = "delivered"
	Reviewed  = "reviewed"
	Completed = "completed"
	Forgiven  = "forgiven"
	Abandoned = "abandoned"
)

var (
	ErrInvalid  = errors.New("obligation: invalid spec, signature or action")
	ErrStale    = errors.New("obligation: stale head or conflicting history")
	ErrCapacity = errors.New("obligation: outstanding capacity charge")
)

func mapOblErr(code string) error {
	switch code {
	case "ErrStale":
		return ErrStale
	case "ErrCapacity":
		return ErrCapacity
	case "ErrLimit":
		return decision.ErrLimit
	default:
		return ErrInvalid
	}
}

// Spec pins a fresh nonce, policy commitment and ordered membership. If
// present, Referee is the public ID of a member who can only adjudicate
// evidence and attest to lost capacity. Pin this spec outside the wire.
type Spec struct {
	Nonce   string       `json:"nonce"`
	Policy  string       `json:"policy"`
	Members []nex.Public `json:"members"`
	Referee string       `json:"referee,omitempty"`
}

func (s Spec) ID() string {
	return nex.Hash(struct {
		Domain string
		Spec   Spec
	}{domain, s})
}

// Action carries commitments only. Terms binds the original purpose, its
// acceptance criteria and the relevant domain. Evidence binds a delivery,
// assessment, withdrawal, waiver or spent capacity slot. Optional Source binds
// a one-use initiative per originator, even after closure.
type Action struct {
	Kind     string `json:"kind"`
	Duty     string `json:"duty,omitempty"`
	Peer     string `json:"peer,omitempty"`
	Terms    string `json:"terms,omitempty"`
	Evidence string `json:"evidence,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Source   string `json:"source,omitempty"`
	Basis    string `json:"basis,omitempty"`
}

type Entry struct {
	Action Action        `json:"action"`
	Node   decision.Node `json:"node"`
}

func (e Entry) ID() string { return e.Node.ID() }

// Duty.ID is the originating entry ID. The terms and priority never change.
// Performer is doing the work. Owner is liable to Creditor even when another
// member accepts a delegation. Pending transfers leave both fields intact.
type Duty struct {
	ID, Owner, Creditor, Performer, Terms, Status, Source string
	Priority                                              int
	Proposal, Candidate                                   string
	Assumed                                               bool
	Delivery, Review, Assessment                          string
	Failures, Attempts, Transfers                         int
}

func (d Duty) Closed() bool {
	ok, err := obligationcore.TryDutyClosed(d.Status)
	return err == nil && ok
}

func (d Duty) CanWork() bool {
	ok, err := obligationcore.TryDutyCanWork(d.Proposal, d.Status)
	return err == nil && ok
}

// Relationship is evidence in one direction. A repair never subtracts a
// breach. A waiver never counts as successful performance.
type Relationship struct {
	Delegated, Withdrawn, Failed, Completed, Repaired, Forgiven, FalseConfirmations int
}
type Pair struct{ Creditor, Performer string }

// MarshalText makes a verified relationship index usable in JSON reports.
func (p Pair) MarshalText() ([]byte, error) {
	if ok, err := obligationcore.TryPairValid(p.Creditor, p.Performer); err != nil || !ok {
		return nil, ErrInvalid
	}
	return []byte(p.Creditor + ":" + p.Performer), nil
}

// Charge is indexed by the exact adverse ruling that created it.
type Charge struct{ Duty, Debtor, Spent string }

// State is an untrusted projection until reconstructed by Verify. Preserve
// the entries and a separately trusted head, never just this projection.
type State struct {
	Head      string
	Duties    map[string]Duty
	Costs     map[string]int
	Charges   map[string]Charge
	Relations map[Pair]Relationship
}

// Work returns active work for a member, ordered by descending priority and
// then stable duty ID. The IDs break ties independently of map iteration.
func (s State) Work(member string) []Duty {
	var ds []Duty
	cost := int64(s.Costs[member])
	for _, d := range s.Duties {
		if ok, err := obligationcore.TryDutyWorkEligible(d.Performer, member, d.Proposal, d.Status, cost); err == nil && ok {
			ds = append(ds, d)
		}
	}
	slices.SortFunc(ds, func(a, b Duty) int {
		if a.Priority != b.Priority {
			return b.Priority - a.Priority
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return ds
}

type replay struct {
	State
	id, referee         string
	keys                map[string]nex.Public
	tips                map[string]string
	spent               map[string]bool
	sources, deliveries map[[2]string]bool
}

func begin(s Spec) (*replay, error) {
	r := &replay{
		State:   State{Duties: make(map[string]Duty), Costs: make(map[string]int), Charges: make(map[string]Charge), Relations: make(map[Pair]Relationship)},
		referee: s.Referee, keys: make(map[string]nex.Public), tips: make(map[string]string), spent: make(map[string]bool),
		sources: make(map[[2]string]bool), deliveries: make(map[[2]string]bool),
	}
	signing := make(map[string]bool)
	allValid, distinct := true, true
	for _, m := range s.Members {
		if m.Validate() != nil {
			allValid = false
			break
		}
		if signing[string(m.Signing)] {
			distinct = false
			break
		}
		signing[string(m.Signing)] = true
		r.keys[m.ID()] = m
	}
	_, refInKeys := r.keys[s.Referee]
	res, err := obligationcore.TryCheckSpec(
		s.Nonce, s.Policy, int64(len(s.Members)), decision.MaxAuthors,
		allValid, distinct, s.Referee, refInKeys,
	)
	if err != nil {
		return nil, ErrInvalid
	}
	if !res.Ok {
		return nil, mapOblErr(res.Err)
	}
	r.id = s.ID()
	return r, nil
}

func (r *replay) record(author string, a Action) decision.Record {
	scope := a.Duty
	if a.Kind == Originate {
		scope = a.Terms
	}
	rec := decision.Record{Ledger: r.id, Author: author, Scope: scope, Previous: r.tips[author],
		Content: nex.Hash(struct {
			Domain string
			Action Action
		}{domain + "/action", a})}
	// The author's previous link and the local admission tip commit to every
	// earlier entry, including capacity losses on otherwise unrelated duties.
	if rec.Previous != r.Head {
		rec.Parents = []string{r.Head}
	}
	return rec
}

func (r *replay) add(e Entry) error {
	author := e.Node.Record.Author
	m, ok := r.keys[author]
	if !ok {
		return ErrInvalid
	}
	rec := r.record(author, e.Action)
	got := e.Node.Record
	if rec.Author != got.Author || rec.Ledger != got.Ledger || rec.Content != got.Content ||
		rec.Scope != got.Scope || rec.Previous != got.Previous || !slices.Equal(rec.Parents, got.Parents) ||
		e.Node.Verify(m) != nil {
		return ErrInvalid
	}
	id := e.ID()
	if err := r.apply(author, e.Action, id); err != nil {
		return err
	}
	r.Head = id
	r.tips[author] = id
	return nil
}

func verify(s Spec, entries []Entry, head string) (*replay, error) {
	lRes, err := obligationcore.TryCheckVerifyLen(int64(len(entries)), decision.MaxNodes, false)
	if err != nil {
		return nil, ErrInvalid
	}
	if !lRes.Ok {
		return nil, mapOblErr(lRes.Err)
	}
	r, err := begin(s)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if err := r.add(e); err != nil {
			return nil, err
		}
	}
	safeHead := head
	if len(safeHead) > 128 || !utf8.ValidString(safeHead) {
		safeHead = "__invalid_head__"
	}
	hRes, err := obligationcore.TryCheckVerifyHead(r.Head, safeHead)
	if err != nil {
		return nil, ErrInvalid
	}
	if !hRes.Ok {
		return nil, mapOblErr(hRes.Err)
	}
	return r, nil
}

// Verify authenticates the complete ordered history against two independent
// pins. The empty ledger has head "". No partial projection escapes on error.
func Verify(s Spec, entries []Entry, head string) (State, error) {
	r, err := verify(s, entries, head)
	if err != nil {
		return State{}, err
	}
	return r.State, nil
}

// Sign signs a legal next action on one verified prefix. The caller checks
// private openings and authority before signing. Commit with CompareAndSwap
// or Store.Append before publishing anything.
func Sign(s Spec, entries []Entry, head string, actor nex.Identity, a Action) (Entry, error) {
	lRes, err := obligationcore.TryCheckVerifyLen(int64(len(entries)), decision.MaxNodes, true)
	if err != nil {
		return Entry{}, ErrInvalid
	}
	if !lRes.Ok {
		return Entry{}, mapOblErr(lRes.Err)
	}
	r, err := verify(s, entries, head)
	if err != nil {
		return Entry{}, err
	}
	return r.sign(actor, a)
}

func (r *replay) sign(actor nex.Identity, a Action) (Entry, error) {
	pub, err := actor.Public()
	if err != nil {
		return Entry{}, ErrInvalid
	}
	author := pub.ID()
	if _, ok := r.keys[author]; !ok {
		return Entry{}, ErrInvalid
	}
	// Evaluate on this disposable projection before using signing authority.
	if err := r.apply(author, a, ""); err != nil {
		return Entry{}, err
	}
	node, err := decision.Sign(actor, r.record(author, a))
	if err != nil {
		return Entry{}, ErrInvalid
	}
	return Entry{Action: a, Node: node}, nil
}
