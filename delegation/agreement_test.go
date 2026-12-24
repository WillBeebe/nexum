package delegation_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/delegation"
	"github.com/WillBeebe/nexum/v3/nex"
)

func parties(t *testing.T) (delegation.Agreement, nex.Identity, nex.Identity) {
	t.Helper()
	owner, principal := identity(t)
	helper, partner := identity(t)
	return delegation.Agreement{Principal: principal, Partner: partner, Nonce: nex.Hash("first review")}, owner, helper
}

// Each row is an independently specified state of the protocol. Try every
// action under both identities, including terminal and concurrent responses.
func TestMoveTransitions(t *testing.T) {
	a, owner, helper := parties(t)
	actions := strings.Fields("invite accept counter decline close deliver withdraw confirm dispute solo unknown")
	type turns struct{ principal, partner string }
	allowed := map[string]turns{
		"":         {"invite", ""},
		"invite":   {"close", "accept counter decline"},
		"counter":  {"accept decline", ""},
		"accept":   {"", "deliver withdraw"},
		"deliver":  {"confirm dispute", ""},
		"decline":  {"solo close", ""},
		"dispute":  {"solo close", ""},
		"withdraw": {"solo close", ""},
	}
	var walk func([]delegation.Move, string, string)
	walk = func(path []delegation.Move, last, head string) {
		t.Helper()
		if err := delegation.VerifyMoves(a, path, head); err != nil {
			t.Fatalf("verify after %q: %v", last, err)
		}
		if _, ok := allowed[last]; !ok {
			graph, err := decision.New(a.ID(), []nex.Public{a.Principal, a.Partner})
			if err != nil {
				t.Fatal(err)
			}
			var nodes []decision.Node
			for i := len(path) - 1; i >= 0; i-- {
				nodes = append(nodes, path[i].Node)
			}
			if err = graph.Merge(nodes); err != nil {
				t.Fatal(err)
			}
			all, err := graph.Closure([]string{head})
			if err != nil || len(all) != len(path) {
				t.Fatal("incomplete negotiation ancestry", err)
			}
		}
		next := allowed[last]
		for i, actor := range []nex.Identity{owner, helper} {
			names := strings.Fields([]string{next.principal, next.partner}[i])
			for _, action := range actions {
				m, err := delegation.SignMove(a, path, head, actor, action, nex.Hash("message for "+action))
				if !slices.Contains(names, action) {
					if !errors.Is(err, delegation.ErrInvalid) || m.Node.Signature != nil {
						t.Fatalf("signed invalid action %q by role %d after %q", action, i, last)
					}
					continue
				}
				if err != nil {
					t.Fatalf("sign %q by role %d after %q: %v", action, i, last, err)
				}
				wire, err := json.Marshal(append(path, m))
				if err != nil {
					t.Fatal(err)
				}
				var delivered []delegation.Move
				if err := json.Unmarshal(wire, &delivered); err != nil {
					t.Fatal(err)
				}
				if err := delegation.VerifyMoves(a, delivered, head); !errors.Is(err, delegation.ErrStale) {
					t.Fatal("accepted mismatched head", err)
				}
				if err := delegation.VerifyMoves(a, path, m.ID()); !errors.Is(err, delegation.ErrStale) {
					t.Fatal("accepted shortened history", err)
				}
				walk(delivered, action, m.ID())
			}
		}
	}
	walk(nil, "", "")
}

func TestMovePins(t *testing.T) {
	a, owner, helper := parties(t)
	for _, bad := range []string{"", strings.Repeat("1", 63), strings.Repeat("F", 64), "text"} {
		changed := a
		changed.Nonce = bad
		if delegation.VerifyMoves(changed, nil, "") == nil {
			t.Fatal("invalid nonce accepted")
		}
		if _, err := delegation.SignMove(a, nil, "", owner, "invite", bad); !errors.Is(err, delegation.ErrInvalid) {
			t.Fatal("invalid body accepted")
		}
	}
	changed := a
	changed.Partner.Signing = changed.Principal.Signing
	if delegation.VerifyMoves(changed, nil, "") == nil {
		t.Fatal("accepted shared signing identity")
	}
	changed.Partner = nex.Public{}
	if delegation.VerifyMoves(changed, nil, "") == nil {
		t.Fatal("accepted malformed signer")
	}
	if err := delegation.VerifyMoves(a, make([]delegation.Move, 7), ""); !errors.Is(err, delegation.ErrInvalid) {
		t.Fatal("accepted overlong history")
	}

	makeMove := func(path []delegation.Move, actor nex.Identity, action, body string) delegation.Move {
		t.Helper()
		var head string
		if len(path) > 0 {
			head = path[len(path)-1].ID()
		}
		m, err := delegation.SignMove(a, path, head, actor, action, nex.Hash(body))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	invite := makeMove(nil, owner, "invite", "Check every page")
	prefix := []delegation.Move{invite}
	counter := makeMove(prefix, helper, "counter", "Only the first page")
	other := makeMove(prefix, helper, "counter", "Only the last page")
	terms := []delegation.Move{invite, counter}
	accept := makeMove(terms, owner, "accept", "Agreed")
	steps := []delegation.Move{invite, counter, accept}
	if _, err := delegation.SignMove(a, steps, counter.ID(), helper, "deliver", nex.Hash("edits")); !errors.Is(err, delegation.ErrStale) {
		t.Fatal("signed against stale head")
	}
	for _, wrong := range []delegation.Agreement{
		{Principal: a.Principal, Partner: a.Partner, Nonce: nex.Hash("different")},
		{Principal: a.Partner, Partner: a.Principal, Nonce: a.Nonce},
	} {
		if wrong.ID() == a.ID() || delegation.VerifyMoves(wrong, steps, accept.ID()) == nil {
			t.Fatal("accepted another assignment")
		}
	}
	for _, path := range [][]delegation.Move{
		{invite, other, accept}, {invite, accept}, {counter, invite, accept}, {invite, counter, counter, accept},
	} {
		if delegation.VerifyMoves(a, path, accept.ID()) == nil {
			t.Fatal("accepted substitution, omission, reordering or duplicate")
		}
	}
	for name, change := range map[string]func(*delegation.Move){
		"action":    func(m *delegation.Move) { m.Action = "decline" },
		"body":      func(m *delegation.Move) { m.Body = other.Body },
		"signature": func(m *delegation.Move) { m.Node.Signature = make([]byte, 64) },
		"missing causal link": func(m *delegation.Move) {
			r := m.Node.Record
			r.Parents = nil
			var err error
			m.Node, err = decision.Sign(owner, r)
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		path := slices.Clone(steps)
		change(&path[2])
		head := path[2].ID()
		if !errors.Is(delegation.VerifyMoves(a, path, head), delegation.ErrInvalid) {
			t.Fatal("accepted altered " + name)
		}
		if _, err := delegation.SignMove(a, path, head, helper, "withdraw", nex.Hash("late")); !errors.Is(err, delegation.ErrInvalid) {
			t.Fatal("signed after altered " + name)
		}
	}
}

func TestAgreementStaleHeadErrorsOnOversizedAndNonUTF8(t *testing.T) {
	a, owner, _ := parties(t)
	for _, badHead := range []string{
		strings.Repeat("x", 65),
		strings.Repeat("y", 200),
		"bad\xff",
	} {
		if err := delegation.VerifyMoves(a, nil, badHead); !errors.Is(err, delegation.ErrStale) {
			t.Fatalf("VerifyMoves(nil, %q) = %v, want ErrStale", badHead, err)
		}
		if _, err := delegation.SignMove(a, nil, badHead, owner, delegation.Invite, nex.Hash("msg")); !errors.Is(err, delegation.ErrStale) {
			t.Fatalf("SignMove(nil, %q) = %v, want ErrStale", badHead, err)
		}
	}
}
