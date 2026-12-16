package obligation_test

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/WillBeebe/nexum/v3/delegation"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation"
)

var accountPolicy = obligation.AccountPolicy{
	Terms: func(s string) bool { return s == "red" || s == "blue" },
	Check: func(terms, work string) bool { return work == terms+"!" },
}

func accountPersonal(me, round, action, work string) obligation.AccountEvent {
	return obligation.AccountEvent{ID: round + "/" + me + "/" + action, Round: round, Origin: me, Action: action, Work: work}
}

func accountPair(round, owner, helper, author, action, work string) obligation.AccountEvent {
	thread := round + "/" + owner + "/" + helper
	return obligation.AccountEvent{
		ID: thread + "/" + action, Thread: thread, Round: round,
		Principal: owner, Partner: helper, Origin: author, Action: action, Work: work,
	}
}

func accountOK(t *testing.T, me string, events []obligation.AccountEvent) obligation.Account {
	t.Helper()
	a, err := obligation.ReplayAccount(me, events, accountPolicy)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func accountReject(t *testing.T, me string, events []obligation.AccountEvent, next ...obligation.AccountEvent) {
	t.Helper()
	for _, e := range next {
		a, err := obligation.ReplayAccount(me, append(slices.Clone(events), e), accountPolicy)
		if !errors.Is(err, obligation.ErrAccount) || !reflect.DeepEqual(a, obligation.Account{}) {
			t.Fatalf("admitted %v or released partial state: %v", e, err)
		}
	}
}

// Project the same signed transcript from both ends. Each holder has a
// separate personal turn, journal order and consequence.
func TestAccountVerifiedThread(t *testing.T) {
	owner, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	helper, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	p, err := owner.Public()
	if err != nil {
		t.Fatal(err)
	}
	h, err := helper.Public()
	if err != nil {
		t.Fatal(err)
	}
	agreement := delegation.Agreement{Principal: p, Partner: h, Nonce: nex.Hash("single order")}
	events := []obligation.AccountEvent{
		accountPair("1", p.ID(), h.ID(), p.ID(), "invite", "blue"),
		accountPair("1", p.ID(), h.ID(), h.ID(), "accept", ""),
		accountPair("1", p.ID(), h.ID(), h.ID(), "deliver", "red!"),
		accountPair("1", p.ID(), h.ID(), p.ID(), "confirm", ""),
	}
	var moves []delegation.Move
	var head string
	for i := range events {
		e := &events[i]
		e.Thread, e.ID = agreement.ID(), ""
		key := owner
		if e.Origin == h.ID() {
			key = helper
		}
		m, err := delegation.SignMove(agreement, moves, head, key, e.Action, nex.Hash(e))
		if err != nil {
			t.Fatal(err)
		}
		moves = append(moves, m)
		head = m.ID()
		if delegation.VerifyMoves(agreement, moves, head) != nil || m.Body != nex.Hash(e) {
			t.Fatal("unverified input")
		}
		e.ID = head
	}
	a := append([]obligation.AccountEvent{accountPersonal(p.ID(), "1", "offer", "")}, events...)
	b := append([]obligation.AccountEvent{accountPersonal(h.ID(), "1", "offer", "")}, events...)
	requester, worker := accountOK(t, p.ID(), a), accountOK(t, h.ID(), b)
	if !requester.ForfeitNext || requester.ChargedBy != head || requester.FalseConfirmations != 1 ||
		len(requester.Open) != 0 || requester.Peers[h.ID()].AsPrincipal.Confirmed != 0 ||
		worker.ForfeitNext || len(worker.Open) != 1 || worker.Target != "" ||
		worker.Open[0].TermsID != events[0].ID || worker.Open[0].OpenedBy != events[2].ID ||
		worker.Peers[p.ID()].AsPartner.FalseConfirmations != 1 {
		t.Fatal("incorrect attribution")
	}

	// A false confirmation costs the next personal opportunity. It never
	// prevents helping someone else or disappears by changing availability.
	a = append(a, accountPersonal(p.ID(), "2", "offer", ""))
	accountReject(t, p.ID(), a,
		accountPersonal(p.ID(), "3", "unavailable", ""),
		accountPersonal(p.ID(), "2", "originate", "red"),
		accountPair("2", p.ID(), h.ID(), p.ID(), "invite", "blue"),
		accountPersonal(p.ID(), "2", "solo", "blue!"))
	a = append(a,
		accountPair("2", h.ID(), p.ID(), h.ID(), "invite", "red"),
		accountPair("2", h.ID(), p.ID(), p.ID(), "accept", ""),
		accountPair("2", h.ID(), p.ID(), p.ID(), "deliver", "red!"),
		accountPair("2", h.ID(), p.ID(), h.ID(), "confirm", ""),
		accountPersonal(p.ID(), "2", "rest", ""))
	accountReject(t, p.ID(), a, accountPersonal(p.ID(), "2", "originate", "blue"))
	requester = accountOK(t, p.ID(), a)
	peer := requester.Peers[h.ID()]
	if requester.ForfeitNext || requester.ChargedBy != "" || requester.Forfeited != 1 ||
		peer.AsPrincipal.FalseConfirmations != 1 || peer.AsPartner.Confirmed != 1 {
		t.Fatal("incorrect capacity charge or reversed relationship")
	}

	// An attempt applies to earlier work only. Failed attempts consume the
	// turn and preserve the duty and its original terms.
	accountReject(t, h.ID(), b, accountPersonal(h.ID(), "1", "solo", "blue!"))
	b = append(b, accountPersonal(h.ID(), "1", "rest", ""), accountPersonal(h.ID(), "2", "unavailable", ""), accountPersonal(h.ID(), "2", "solo", "red!"))
	worker = accountOK(t, h.ID(), b)
	if worker.Repaired != 0 || worker.Attempts != 1 || worker.Open[0].LastAttempt != b[len(b)-1].ID {
		t.Fatal("bad repair credited")
	}
	b = append(b, accountPersonal(h.ID(), "3", "offer", ""), accountPersonal(h.ID(), "3", "solo", "blue!"))
	worker = accountOK(t, h.ID(), b)
	if len(worker.Open) != 0 || worker.Open == nil || worker.Attempts != 2 || worker.Repaired != 1 ||
		worker.Broken != 1 || worker.Peers[p.ID()].AsPartner.Repaired != 1 {
		t.Fatal("repair lost original breach or wrong attribution")
	}
	accountReject(t, h.ID(), b, accountPersonal(h.ID(), "3", "rest", ""))
}

func TestAccountInitiativePriorityAndEligibility(t *testing.T) {
	first := accountPersonal("a", "1", "originate", "red")
	first.Priority = 10
	second := accountPersonal("a", "2", "originate", "blue")
	second.Priority = 10
	incoming := accountPair("3", "b", "a", "b", "invite", "red")
	incoming.Priority = 90
	history := []obligation.AccountEvent{
		accountPersonal("a", "1", "unavailable", ""), first,
		accountPersonal("a", "2", "offer", ""), second,
		accountPersonal("a", "3", "offer", ""), incoming,
		accountPair("3", "b", "a", "a", "counter", "blue"),
		accountPair("3", "b", "a", "b", "accept", ""),
		accountPair("3", "b", "a", "a", "withdraw", ""),
		accountPair("3", "b", "a", "b", "close", ""),
	}
	a := accountOK(t, "a", history)
	if a.Target != first.ID || a.Originated != 2 || a.Broken != 1 || a.Open[0].Creditor != "a" ||
		a.Open[2].Terms != "blue" || a.Open[2].TermsID != history[6].ID || a.Open[2].OpenedBy != history[8].ID {
		t.Fatal("concurrent work displaced earlier target or lost counteroffer")
	}
	history = append(history, accountPersonal("a", "3", "solo", "red!"), accountPersonal("a", "4", "offer", ""))
	a = accountOK(t, "a", history)
	if a.Target != incoming.Thread || a.Fulfilled != 1 || a.Attempts != 0 || a.Open[0].Thread != second.ID {
		t.Fatal("wrong priority or self-credit counted as repair")
	}
	history = append(history, accountPersonal("a", "4", "solo", "blue!"), accountPersonal("a", "5", "unavailable", ""))
	a = accountOK(t, "a", history)
	if a.Target != second.ID || a.Repaired != 1 || a.Peers["b"].AsPartner.Withdrawn != 1 {
		t.Fatal("repair lost provenance or failed to resume earlier purpose")
	}
	// A caller cannot rewrite a checked prefix by mutating the returned view.
	a.Open[0].Terms = "changed"
	delete(a.Peers, "b")
	if got := accountOK(t, "a", history); got.Open[0].Terms != "blue" || got.Peers["b"].AsPartner.Repaired != 1 {
		t.Fatal("projection leaked into next replay")
	}
}

func TestAccountReservationAndDisposition(t *testing.T) {
	history := []obligation.AccountEvent{
		accountPersonal("a", "1", "offer", ""),
		accountPair("1", "b", "a", "b", "invite", "red"),
		accountPair("1", "b", "a", "a", "counter", "blue"),
		accountPair("1", "c", "a", "c", "invite", "blue"),
	}
	accept := accountPair("1", "c", "a", "a", "accept", "")
	accountReject(t, "a", history, accept, accountPair("1", "b", "a", "a", "accept", ""))
	history = append(history,
		accountPair("1", "b", "a", "b", "decline", ""),
		accountPair("1", "b", "a", "b", "close", ""),
		accept,
		accountPair("1", "c", "a", "a", "deliver", "blue!"),
		accountPair("1", "c", "a", "c", "dispute", ""),
		accountPair("1", "c", "a", "c", "solo", ""),
		accountPair("1", "d", "a", "d", "invite", "blue"),
		accountPersonal("a", "1", "rest", ""))
	accountReject(t, "a", history, accountPair("1", "d", "a", "a", "accept", ""), accountPersonal("a", "2", "offer", ""))
	history = append(history, accountPair("1", "d", "a", "a", "decline", ""), accountPair("1", "d", "a", "d", "close", ""))
	a := accountOK(t, "a", history)
	if a.Broken != 0 || a.PartnerSlot != accept.Thread || a.Peers["b"].AsPartner.Declined != 1 ||
		a.Peers["c"].AsPartner.Disputed != 1 || a.Peers["c"].AsPartner.Confirmed != 0 {
		t.Fatal("invalid disposition or spent helper slot released")
	}
}

func TestAccountRejectsInvalidPrefixes(t *testing.T) {
	start := accountPersonal("a", "1", "offer", "")
	invite := accountPair("1", "a", "b", "a", "invite", "red")
	accountReject(t, "a", nil, invite, accountPersonal("b", "1", "offer", ""), accountPersonal("a", "", "offer", ""))
	events := []obligation.AccountEvent{start}
	duplicate := invite
	duplicate.ID = start.ID
	bad := invite
	bad.Priority = 101
	accountReject(t, "a", events,
		start, accountPersonal("a", "2", "offer", ""), duplicate, bad, accountPersonal("a", "1", "reset", ""),
		accountPersonal("a", "1", "originate", "unknown"),
		accountPair("1", "a", "b", "a", "invite", "unknown"),
		accountPair("1", "c", "d", "c", "invite", "blue"),
		accountPair("1", "a", "a", "a", "invite", "blue"),
		accountPair("1", "a", "b", "b", "invite", "blue"))
	events = append(events, invite)
	changed := accountPair("1", "a", "c", "c", "accept", "")
	changed.Thread = invite.Thread
	priority := accountPair("1", "a", "b", "b", "accept", "")
	priority.Priority = 1
	accountReject(t, "a", events, changed, priority, accountPersonal("a", "1", "rest", ""),
		accountPair("1", "a", "b", "a", "confirm", ""),
		accountPair("1", "a", "b", "b", "deliver", "red!"),
		accountPair("1", "a", "b", "b", "close", ""),
		accountPair("1", "a", "b", "a", "solo", ""),
		accountPair("1", "a", "b", "a", "accept", ""),
		accountPair("1", "a", "b", "a", "other", ""),
		accountPair("1", "a", "b", "b", "counter", "unknown"))
	accepted := append(slices.Clone(events), accountPair("1", "a", "b", "b", "accept", ""))
	accountReject(t, "a", accepted,
		accountPair("1", "a", "b", "b", "deliver", ""),
		accountPair("1", "a", "b", "a", "close", ""),
		accountPair("1", "a", "b", "b", "decline", ""))
	events = append(events, accountPair("1", "a", "b", "a", "close", ""), accountPersonal("a", "2", "offer", ""))
	reuse := accountPair("2", "a", "b", "a", "invite", "red")
	reuse.Thread = invite.Thread
	accountReject(t, "a", events, reuse)
	accountReject(t, "a", []obligation.AccountEvent{accountPersonal("a", "1", "unavailable", "")}, invite)
	if _, err := obligation.ReplayAccount("a", nil, obligation.AccountPolicy{}); !errors.Is(err, obligation.ErrAccount) {
		t.Fatal("absent policy accepted")
	}
}
