package lineage

import (
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/lineage/internal/lineagecore"
	"github.com/WillBeebe/nexum/v3/nex"
)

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
	preRes, err := lineagecore.TryCheckPublishPre(
		private != nil,
		utf8.ValidString(audience), int64(len(audience)),
		utf8.ValidString(e.Summary), int64(len(e.Summary)),
		o.Verify(o.ID()) == nil,
	)
	if err != nil || !preRes.Ok {
		return Disclosure{}, ErrInvalid
	}
	node, ok := private.Node(e.Node.ID())
	nRes, err := lineagecore.TryCheckPublishNode(
		ok, node.Record.Ledger == o.Private(), node.Record.Author == o.Authority.ID(),
		e.Salt, content(e.hidden(), e.Summary) == node.Record.Content,
	)
	if err != nil || !nRes.Ok {
		return Disclosure{}, ErrInvalid
	}
	d := Disclosure{Source: node, Hidden: e.hidden(), Summary: e.Summary, Audience: audience}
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
	preRes, err := lineagecore.TryCheckVerifySharedPre(
		o.Verify(pin) == nil,
		utf8.ValidString(audience), int64(len(audience)),
		int64(len(proofs)), decision.MaxNodes,
	)
	if err != nil || !preRes.Ok {
		return nil, ErrInvalid
	}
	graph, err := decision.New(o.Shared(audience), []nex.Public{o.Authority})
	if err != nil {
		return nil, err
	}
	var nodes []decision.Node
	seenPrevious := make(map[string]bool, len(proofs))
	prev := ""
	expectedScope := nex.Hash([]string{Namespace + "/audience", audience})
	for _, d := range proofs {
		r := d.Source.Record
		p := d.Publication.Record
		sRes, err := lineagecore.TryStepVerifyShared(
			d.Audience == audience, utf8.ValidString(d.Summary), int64(len(d.Summary)), d.Hidden,
			r.Author, o.Authority.ID(), r.Ledger, o.Private(),
			r.Content == content(d.Hidden, d.Summary), p.Content, d.binding(),
			p.Previous, prev, p.Scope, expectedScope,
			d.Source.Verify(o.Authority) == nil, seenPrevious[r.Previous],
		)
		if err != nil || !sRes.Ok {
			return nil, ErrInvalid
		}
		seenPrevious[r.Previous] = true
		nodes = append(nodes, d.Publication)
		prev = d.Publication.ID()
	}
	hRes, err := lineagecore.TryCheckRestoreHead(prev, safeHead(head))
	if err != nil {
		return nil, ErrInvalid
	}
	if !hRes.Ok {
		return nil, mapLinErr(hRes.Err)
	}
	if err = graph.Merge(nodes); err != nil {
		return nil, err
	}
	return graph, nil
}
