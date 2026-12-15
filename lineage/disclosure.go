package lineage

import (
	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
	"unicode/utf8"
)

func validSummary(s string) bool { return utf8.ValidString(s) && len(s) <= 4096 }

// Disclosure reveals the selected statement, its signed private commitment
// and opaque dependency IDs. It never contains private text or the salt.
// Presenting this proof links identities. Use only on an approved boundary.
type Disclosure struct {
	Source                    decision.Node
	Hidden, Summary, Audience string
	Publication               decision.Node
}

func (d Disclosure) binding() string {
	return nex.Hash([]string{Namespace + "/disclose", d.Audience, d.Source.ID(), d.Hidden, d.Summary})
}

// Publish requires a verified source graph and a separate signature. Receiving
// a private record is insufficient to authorize disclosure of even its summary.
func (o Origin) Publish(key nex.Identity, private *decision.Graph, e Event, audience, previous string, parents []string) (Disclosure, error) {
	if private == nil || !validSummary(audience) || audience == "" || e.Summary == "" || !validSummary(e.Summary) || o.Verify(o.ID()) != nil {
		return Disclosure{}, ErrInvalid
	}
	node, ok := private.Node(e.Node.ID())
	if !ok || node.Record.Ledger != o.Private() || node.Record.Author != o.Authority.ID() || !hex64.MatchString(e.Salt) || content(e.hidden(), e.Summary) != node.Record.Content {
		return Disclosure{}, ErrInvalid
	}
	d := Disclosure{Source: node, Hidden: e.hidden(), Summary: e.Summary, Audience: audience}
	var err error
	d.Publication, err = decision.Sign(key, decision.Record{Author: o.Authority.ID(), Ledger: o.Shared(audience), Scope: nex.Hash([]string{Namespace + "/audience", audience}), Previous: previous, Parents: parents, Content: d.binding()})
	if err != nil {
		return Disclosure{}, err
	}
	return d, nil
}

// VerifyShared checks the disclosed chain against its externally pinned tip.
// A private predecessor, including the empty genesis predecessor, may appear
// once in the disclosed sources. Unseen private ancestry remains unverified.
// A private reviewer can additionally require Source.ID() in a restored graph.
func (o Origin) VerifyShared(pin, head, audience string, proofs []Disclosure) (*decision.Graph, error) {
	if o.Verify(pin) != nil || audience == "" || !validSummary(audience) || len(proofs) > decision.MaxNodes {
		return nil, ErrInvalid
	}
	graph, err := decision.New(o.Shared(audience), []nex.Public{o.Authority})
	if err != nil {
		return nil, err
	}
	var nodes []decision.Node
	seenPrevious := make(map[string]bool, len(proofs))
	prev := ""
	for _, d := range proofs {
		r := d.Source.Record
		p := d.Publication.Record
		if d.Audience != audience || d.Summary == "" || !validSummary(d.Summary) || !hex64.MatchString(d.Hidden) || r.Author != o.Authority.ID() || r.Ledger != o.Private() || r.Content != content(d.Hidden, d.Summary) || p.Content != d.binding() || p.Previous != prev || p.Scope != nex.Hash([]string{Namespace + "/audience", audience}) {
			return nil, ErrInvalid
		}
		if err := d.Source.Verify(o.Authority); err != nil {
			return nil, err
		}
		// A linear publication chain can still expose a replay or a fork
		// of the private log, even when the predecessor itself is hidden.
		if seenPrevious[r.Previous] {
			return nil, ErrInvalid
		}
		seenPrevious[r.Previous] = true
		nodes = append(nodes, d.Publication)
		prev = d.Publication.ID()
	}
	if prev != head {
		return nil, ErrStale
	}
	if err = graph.Merge(nodes); err != nil {
		return nil, err
	}
	return graph, nil
}
