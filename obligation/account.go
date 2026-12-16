package obligation

import (
	"errors"

	"github.com/WillBeebe/nexum/v3/delegation"
)

// Unilateral actions in a verified personal journal. Bilateral actions use
// delegation.Move.Action. A threadless delegation.Solo works on an earlier duty.
const (
	AccountOffer       = "offer"
	AccountUnavailable = "unavailable"
	AccountRest        = "rest"
	AccountOriginate   = Originate
)

var ErrAccount = errors.New("obligation: invalid personal history or unavailable capacity")

// AccountEvent is a private projection input. ID identifies a verified source
// decision. Round names one opportunity to act. Thread, Principal and Partner
// are empty on unilateral decisions. Work is the opened proposal, delivery or
// correction. Priority (0 for unranked, otherwise 1–100) is set at invitation
// or origination and stays with the work through model replacement.
type AccountEvent struct {
	ID, Round, Origin, Action, Work string
	Thread, Principal, Partner      string
	Priority                        int
}

// AccountPolicy is pinned locally for the entire replay. Both predicates must
// be deterministic. Check evaluates the actual work against its accepted terms.
type AccountPolicy struct {
	Terms func(terms string) bool
	Check func(terms, work string) bool
}

// AccountDuty retains the decision that set the terms, the decision that
// opened the obligation and the most recent attempt. The account holder
// owes this work to Creditor. A self-initiated duty has the same event ID
// for Thread, TermsID and OpenedBy.
type AccountDuty struct {
	Thread, Creditor, Terms, Attempt string
	TermsID, OpenedBy, LastAttempt   string
	Priority                         int
}

// AccountHistory records observations in one direction. Confirmed counts
// only checked work. Corrections never rewrite earlier observations.
type AccountHistory struct {
	Accepted, Declined, Delivered, Withdrawn, Broken            int
	Confirmed, FalseConfirmations, Disputed, Attempts, Repaired int
}

// AccountRelation separates work commissioned by the account holder from
// work offered to them. A private repair is observable only by its author.
type AccountRelation struct {
	AsPrincipal, AsPartner AccountHistory
}

// Account is rebuilt from the verified journal. Open is in creation order.
// Target names the highest priority eligible duty for this round, with older
// duties first at equal priority. An empty Target means no personal attempt
// is available. Eligibility freezes before concurrent work arrives.
//
// Available records willingness to collaborate. Spent is the personal turn.
// PartnerSlot identifies the thread holding or consuming the independent
// helper turn. ChargedBy identifies the confirmation pending forfeiture.
type Account struct {
	Round, Target, PartnerSlot, ChargedBy                     string
	Available, Spent, ForfeitNext                             bool
	FalseConfirmations, Forfeited, Broken, Attempts, Repaired int
	Originated, Fulfilled                                     int
	Open                                                      []AccountDuty
	Peers                                                     map[string]AccountRelation
}

type accountJob struct {
	duty          AccountDuty
	partner, last string
	valid         bool
}

type accountReplay struct {
	Account
	me           string
	policy       AccountPolicy
	rounds, used map[string]bool
	jobs         map[string]accountJob
	targetIndex  int
}

// ReplayAccount checks one participant's capacity and obligations in one
// domain. Authenticate the complete ordered source, accepted terms and role
// bindings first (for example via delegation.VerifyMoves). Include a proposed
// move at the end for admission, then commit against the original journal
// head. No returned projection can authorize a new move by itself.
func ReplayAccount(me string, events []AccountEvent, policy AccountPolicy) (Account, error) {
	if me == "" || policy.Terms == nil || policy.Check == nil {
		return Account{}, ErrAccount
	}
	r := accountReplay{
		me: me, policy: policy,
		rounds: make(map[string]bool), used: make(map[string]bool),
		jobs: make(map[string]accountJob),
	}
	r.Peers = make(map[string]AccountRelation)
	seen := make(map[string]bool)
	for _, e := range events {
		if e.ID == "" || seen[e.ID] || e.Round == "" || e.Priority < 0 || e.Priority > 100 ||
			(e.Priority != 0 && e.Action != delegation.Invite && e.Action != AccountOriginate) {
			return Account{}, ErrAccount
		}
		seen[e.ID] = true
		if e.Thread == "" {
			if e.Origin != me || e.Principal != "" || e.Partner != "" || !r.personal(e) {
				return Account{}, ErrAccount
			}
		} else if !r.bilateral(e) {
			return Account{}, ErrAccount
		}
	}
	return r.Account, nil
}

func (r *accountReplay) personal(e AccountEvent) bool {
	if e.Action == AccountOffer || e.Action == AccountUnavailable {
		if r.rounds[e.Round] || r.Round != "" && (!r.Spent || len(r.jobs) != 0) {
			return false
		}
		r.rounds[e.Round] = true
		r.Round, r.Available, r.Spent = e.Round, e.Action == AccountOffer, false
		r.PartnerSlot, r.Target = "", ""
		if !r.ForfeitNext {
			for i, d := range r.Open {
				if r.Target == "" || d.Priority > r.Open[r.targetIndex].Priority {
					r.targetIndex, r.Target = i, d.Thread
				}
			}
		}
		return true
	}
	if r.Round != e.Round || r.Spent || r.ForfeitNext && e.Action != AccountRest {
		return false
	}
	switch e.Action {
	case AccountRest:
		if r.ForfeitNext {
			r.Forfeited++
			r.ForfeitNext, r.ChargedBy = false, ""
		}
	case delegation.Solo:
		if r.Target == "" || e.Work == "" {
			return false
		}
		r.attempt(e)
	case AccountOriginate:
		if r.used[e.ID] || !r.policy.Terms(e.Work) {
			return false
		}
		r.used[e.ID] = true
		r.Originated++
		r.Open = append(r.Open, AccountDuty{
			Thread: e.ID, Creditor: r.me, Terms: e.Work,
			TermsID: e.ID, OpenedBy: e.ID, Priority: e.Priority,
		})
	default:
		return false
	}
	r.Spent, r.Target = true, ""
	return true
}

func (r *accountReplay) attempt(e AccountEvent) {
	i := r.targetIndex
	d := &r.Open[i]
	d.Attempt, d.LastAttempt = e.Work, e.ID
	pass := r.policy.Check(d.Terms, e.Work)
	if d.Creditor == r.me {
		if pass {
			r.Fulfilled++
		}
	} else {
		peer := r.Peers[d.Creditor]
		peer.AsPartner.Attempts++
		r.Attempts++
		if pass {
			peer.AsPartner.Repaired++
			r.Repaired++
		}
		r.Peers[d.Creditor] = peer
	}
	if pass {
		r.Open = append(r.Open[:i], r.Open[i+1:]...)
	}
}

func (r *accountReplay) bilateral(e AccountEvent) bool {
	if !r.Available || r.Round != e.Round || e.Principal == "" || e.Partner == "" ||
		e.Principal == e.Partner || (r.me != e.Principal && r.me != e.Partner) {
		return false
	}
	principal := r.me == e.Principal
	peer := e.Principal
	if principal {
		peer = e.Partner
	}
	relation := r.Peers[peer]
	history := &relation.AsPartner
	if principal {
		history = &relation.AsPrincipal
	}
	j, exists := r.jobs[e.Thread]
	if e.Action != delegation.Invite && (!exists || e.Principal != j.duty.Creditor || e.Partner != j.partner) {
		return false
	}
	switch e.Action {
	case delegation.Invite:
		if e.Origin != e.Principal || r.used[e.Thread] || !r.policy.Terms(e.Work) || principal && (r.Spent || r.ForfeitNext) {
			return false
		}
		r.used[e.Thread] = true
		if principal {
			r.Spent, r.Target = true, ""
		}
		j.partner = e.Partner
		j.duty = AccountDuty{Thread: e.Thread, Creditor: e.Principal, Terms: e.Work, TermsID: e.ID, Priority: e.Priority}
	case delegation.Accept, delegation.Decline, delegation.Counter:
		if !r.respond(&j, e, history) {
			return false
		}
	case delegation.Deliver, delegation.Withdraw:
		if e.Origin != e.Partner || j.last != delegation.Accept {
			return false
		}
		if e.Action == delegation.Deliver {
			if e.Work == "" {
				return false
			}
			history.Delivered++
			j.duty.Attempt, j.duty.LastAttempt = e.Work, e.ID
			j.valid = r.policy.Check(j.duty.Terms, e.Work)
		} else {
			history.Withdrawn++
		}
		if !j.valid {
			history.Broken++
			if !principal {
				j.duty.OpenedBy = e.ID
				r.Open = append(r.Open, j.duty)
				r.Broken++
			}
		}
	case delegation.Confirm, delegation.Dispute:
		if e.Origin != e.Principal || j.last != delegation.Deliver {
			return false
		}
		if e.Action == delegation.Dispute {
			history.Disputed++
		} else if j.valid {
			history.Confirmed++
		} else {
			history.FalseConfirmations++
			if principal {
				r.FalseConfirmations++
				r.ForfeitNext, r.ChargedBy = true, e.ID
			}
		}
	case delegation.Close, delegation.Solo:
		if e.Origin != e.Principal {
			return false
		}
		switch j.last {
		case delegation.Invite:
			if e.Action != delegation.Close {
				return false
			}
		case delegation.Dispute, delegation.Decline, delegation.Withdraw:
		default:
			return false
		}
	default:
		return false
	}
	r.Peers[peer] = relation
	switch e.Action {
	case delegation.Confirm, delegation.Close, delegation.Solo:
		delete(r.jobs, e.Thread)
	default:
		j.last = e.Action
		r.jobs[e.Thread] = j
	}
	return true
}

func (r *accountReplay) respond(j *accountJob, e AccountEvent, history *AccountHistory) bool {
	switch j.last {
	case delegation.Invite:
		if e.Origin != e.Partner {
			return false
		}
	case delegation.Counter:
		if e.Origin != e.Principal || e.Action == delegation.Counter {
			return false
		}
	default:
		return false
	}
	if e.Action == delegation.Decline {
		if r.me == e.Partner && r.PartnerSlot == e.Thread {
			r.PartnerSlot = ""
		}
		history.Declined++
		return true
	}
	if r.me == e.Partner {
		if r.PartnerSlot != "" && r.PartnerSlot != e.Thread {
			return false
		}
		r.PartnerSlot = e.Thread
	}
	if e.Action == delegation.Counter {
		if !r.policy.Terms(e.Work) {
			return false
		}
		j.duty.Terms, j.duty.TermsID = e.Work, e.ID
	} else {
		history.Accepted++
	}
	return true
}
