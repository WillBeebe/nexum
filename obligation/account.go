package obligation

import (
	"errors"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/delegation"
	"github.com/WillBeebe/nexum/v3/obligation/internal/obligationcore"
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

func safeAcctStr(s string, maxLen int) string {
	if len(s) > maxLen || !utf8.ValidString(s) {
		return "__invalid__"
	}
	return s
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
		if !r.stepEvent(e, seen) {
			return Account{}, ErrAccount
		}
		seen[e.ID] = true
	}
	return r.Account, nil
}

func (r *accountReplay) stepEvent(e AccountEvent, seen map[string]bool) bool {
	j, jExists := r.jobs[e.Thread]
	var termsOK, checkOK bool
	if e.Thread == "" {
		if e.Action == AccountOriginate {
			termsOK = r.policy.Terms(e.Work)
		} else if e.Action == delegation.Solo && r.Target != "" && e.Work != "" {
			checkOK = r.policy.Check(r.Open[r.targetIndex].Terms, e.Work)
		}
	} else {
		if e.Action == delegation.Invite || e.Action == delegation.Counter {
			termsOK = r.policy.Terms(e.Work)
		} else if e.Action == delegation.Deliver && jExists && e.Work != "" {
			checkOK = r.policy.Check(j.duty.Terms, e.Work)
		}
	}
	var targetCreditorEqMe bool
	if r.Target != "" {
		targetCreditorEqMe = r.Open[r.targetIndex].Creditor == r.me
	}
	ctx := obligationcore.AcctEventCtx{
		IdNonempty:           e.ID != "",
		SeenId:               seen[e.ID],
		RoundNonempty:        e.Round != "",
		RoundSeen:            r.rounds[e.Round],
		RoundMatches:         r.Round == e.Round,
		RoundEmpty:           r.Round == "",
		Available:            r.Available,
		Spent:                r.Spent,
		ForfeitNext:          r.ForfeitNext,
		TargetEmpty:          r.Target == "",
		JobsLen:              int64(len(r.jobs)),
		Priority:             int64(e.Priority),
		Action:               e.Action,
		WorkNonempty:         e.Work != "",
		TermsOk:              termsOK,
		CheckOk:              checkOK,
		ThreadEmpty:          e.Thread == "",
		OriginEqMe:           e.Origin == r.me,
		OriginEqPrincipal:    e.Origin == e.Principal,
		OriginEqPartner:      e.Origin == e.Partner,
		PrincipalNonempty:    e.Principal != "",
		PartnerNonempty:      e.Partner != "",
		PrincipalEqPartner:   e.Principal == e.Partner,
		MeIsPrincipal:        r.me == e.Principal,
		MeIsPartner:          r.me == e.Partner,
		UsedId:               r.used[e.ID],
		UsedThread:           r.used[e.Thread],
		HasJob:               jExists,
		JobCreditorMatches:   e.Principal == j.duty.Creditor,
		JobPartnerMatches:    e.Partner == j.partner,
		JobLast:              safeAcctStr(j.last, 32),
		JobValid:             j.valid,
		PartnerSlotEmpty:     r.PartnerSlot == "",
		PartnerSlotEqThread:  r.PartnerSlot == e.Thread,
		TargetCreditorEqMe:   targetCreditorEqMe,
	}
	res, err := obligationcore.TryPlanAccountEvent(ctx)
	if err != nil || !res.Ok {
		return false
	}
	out := res.Val
	if out.NextRoundStart {
		r.rounds[e.Round] = true
		r.Round, r.Available, r.Spent = e.Round, out.NextAvailable, out.NextSpent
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
	r.Available, r.Spent, r.ForfeitNext = out.NextAvailable, out.NextSpent, out.NextForfeitNext
	if out.ClearChargedBy {
		r.ChargedBy = ""
	}
	if out.SetChargedBy {
		r.ChargedBy = e.ID
	}
	if out.ClearTarget {
		r.Target = ""
	}
	switch out.PartnerSlotMode {
	case 1:
		r.PartnerSlot = ""
	case 2:
		r.PartnerSlot = e.Thread
	}
	if out.MarkUsedId {
		r.used[e.ID] = true
	}
	if out.MarkUsedThread {
		r.used[e.Thread] = true
	}
	r.Forfeited += int(out.DeltaForfeited)
	r.Originated += int(out.DeltaOriginated)
	r.Fulfilled += int(out.DeltaFulfilled)
	r.Broken += int(out.DeltaBroken)
	r.Attempts += int(out.DeltaAttempts)
	r.Repaired += int(out.DeltaRepaired)
	r.FalseConfirmations += int(out.DeltaFalseConfirmations)

	if out.AddOrigDuty {
		r.Open = append(r.Open, AccountDuty{
			Thread: e.ID, Creditor: r.me, Terms: e.Work,
			TermsID: e.ID, OpenedBy: e.ID, Priority: e.Priority,
		})
	}
	if out.AttemptTarget {
		i := r.targetIndex
		d := &r.Open[i]
		d.Attempt, d.LastAttempt = e.Work, e.ID
		if out.HAttempts > 0 {
			peer := r.Peers[d.Creditor]
			peer.AsPartner.Attempts += int(out.HAttempts)
			peer.AsPartner.Repaired += int(out.HRepaired)
			r.Peers[d.Creditor] = peer
		}
		if out.AttemptPass {
			r.Open = append(r.Open[:i], r.Open[i+1:]...)
		}
	}
	if out.Mode == 3 {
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
		history.Accepted += int(out.HAccepted)
		history.Declined += int(out.HDeclined)
		history.Delivered += int(out.HDelivered)
		history.Withdrawn += int(out.HWithdrawn)
		history.Broken += int(out.HBroken)
		history.Confirmed += int(out.HConfirmed)
		history.FalseConfirmations += int(out.HFalseConfirmations)
		history.Disputed += int(out.HDisputed)
		r.Peers[peer] = relation

		if e.Action == delegation.Invite {
			j.partner = e.Partner
			j.duty = AccountDuty{Thread: e.Thread, Creditor: e.Principal, Terms: e.Work, TermsID: e.ID, Priority: e.Priority}
		} else {
			if out.JobSetTerms {
				j.duty.Terms, j.duty.TermsID = e.Work, e.ID
			}
			if out.JobSetAttempt {
				j.duty.Attempt, j.duty.LastAttempt = e.Work, e.ID
			}
			j.valid = out.JobNextValid
			if out.AddBrokenDuty {
				j.duty.OpenedBy = e.ID
				r.Open = append(r.Open, j.duty)
			}
		}
		if out.DelJob {
			delete(r.jobs, e.Thread)
		} else if out.UpsertJob {
			j.last = e.Action
			r.jobs[e.Thread] = j
		}
	}
	return true
}
