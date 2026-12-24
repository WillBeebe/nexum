package initiative

import (
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/initiative/internal/initiativecore"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation"
)

// Proposal constructs an unsigned action for a held draft. The owner must
// review the private draft, its terms and its priority before signing. Only
// the commitment leaves the agenda. Retries use the same source, even if
// another worker rewrites the draft or proposes a different priority.
func (a *Agenda) Proposal(id string, priority int) (obligation.Action, error) {
	item := a.Items[id]
	res, err := initiativecore.TryCheckProposal(
		a.Pending != nil, safeStr(item.State, 32, "__invalid__"),
		a.owner, item.Terms, item.Task, int64(priority),
	)
	if err != nil || !res.Ok {
		return obligation.Action{}, ErrInvalid
	}
	return obligation.Action{Kind: obligation.Originate, Terms: item.Terms, Priority: priority, Source: a.source(id)}, nil
}

func (a *Agenda) source(id string) string {
	return nex.Hash([4]string{"nex.initiative/release/v1", string(a.namespace), a.owner, id})
}

// Reconcile verifies the externally pinned ledger before linking a private
// initiative to its public outcome. A failed attempt remains open for repair.
// Replay these events with the same independently admitted, advancing heads.
func (a *Agenda) Reconcile(id string, s obligation.Spec, entries []obligation.Entry, head string) error {
	item := a.Items[id]
	res, err := initiativecore.TryCheckReconcilePre(a.Pending != nil, safeStr(item.State, 32, "__invalid__"), a.owner)
	if err != nil || !res.Ok {
		return ErrInvalid
	}
	state, err := obligation.Verify(s, entries, head)
	if err != nil {
		return err
	}
	if item.BookHead != "" {
		extends := false
		for _, e := range entries {
			if e.ID() == item.BookHead {
				extends = true
				break
			}
		}
		if !extends {
			return obligation.ErrStale
		}
	}
	source := a.source(id)
	for _, d := range state.Duties {
		if d.Creditor != a.owner || d.Source != source || d.Terms != item.Terms {
			continue
		}
		ds := d.Status
		if len(ds) > 32 || !utf8.ValidString(ds) {
			ds = ""
		}
		status, err := initiativecore.TryReconcileLinkStatus(ds)
		if err != nil {
			return ErrInvalid
		}
		return a.Link(id, item.Task, head, status)
	}
	return ErrInvalid
}
