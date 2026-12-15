// Package lineage separates a durable subject from the model, process and
// endpoint currently speaking for it. Keys remain at the issuer. An observer
// pins the subject and a frontier through an independent channel.
package lineage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/identity"
	"github.com/WillBeebe/nexum/v3/nex"
	"regexp"
	"time"
)

const Namespace = "nex.lineage/v1"

var ErrInvalid = errors.New("lineage: invalid identity, disclosure or memory")
var ErrStale = errors.New("lineage: expected frontier differs")
var hex64 = regexp.MustCompile("^[0-9a-f]{64}$")

// Origin is an immutable registration. A new random nonce separates even
// identical charters with the same signing authority.
type Origin struct {
	Authority nex.Public
	Nonce     string
	Signature []byte
}

func nonce() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func New(key nex.Identity) (Origin, error) {
	p, err := key.Public()
	if err != nil {
		return Origin{}, err
	}
	o := Origin{Authority: p, Nonce: nonce()}
	o.Signature = nex.Sign(key, Namespace, o.unsigned())
	return o, nil
}
func (o Origin) unsigned() Origin { o.Signature = nil; return o }
func (o Origin) ID() string       { return nex.Hash(o) }
func (o Origin) Reference() identity.Reference {
	return identity.Reference{Namespace: Namespace, Authority: o.Authority.ID(), ID: o.ID()}
}
func (o Origin) Verify(pin string) error {
	if !hex64.MatchString(o.Nonce) || o.ID() != pin || nex.Verify(o.Authority, Namespace, o.unsigned(), o.Signature) != nil {
		return ErrInvalid
	}
	return nil
}

// VerifyRoute checks a fresh, audience-specific binding against a verifier's
// own native registry. A historical decision never grants endpoint access.
func (o Origin) VerifyRoute(ctx context.Context, pin, audience string, history []identity.Binding, resolver identity.Resolver, now time.Time) (identity.Binding, error) {
	if err := o.Verify(pin); err != nil {
		return identity.Binding{}, err
	}
	policy := identity.Policy{Subject: o.Reference(), Audience: audience, Issuers: map[string]nex.Public{o.Authority.ID(): o.Authority}}
	return identity.Verify(ctx, history, policy, resolver, now)
}
func (o Origin) Shared(audience string) string {
	return nex.Hash([]string{Namespace, "shared", o.ID(), audience})
}
func (o Origin) Private() string { return nex.Hash([]string{Namespace, "private", o.ID()}) }

// Event is an opening of an author's signed private commitment. The opaque
// body is local. Summary must be chosen before signing and can be empty.
type Event struct {
	Node    decision.Node
	Salt    string
	Body    []byte
	Summary string
}

func (e Event) hidden() string {
	return nex.Hash(struct {
		Domain, Salt string
		Body         []byte
	}{Namespace + "/hidden", e.Salt, e.Body})
}
func content(hidden, summary string) string {
	return nex.Hash([]string{Namespace + "/content", hidden, summary})
}
func (o Origin) Record(key nex.Identity, previous, scope string, parents []string, body []byte, summary string) (Event, error) {
	if o.Verify(o.ID()) != nil || len(body) == 0 || len(body) > 1<<20 || !validSummary(summary) {
		return Event{}, ErrInvalid
	}
	e := Event{Salt: nonce(), Body: append([]byte(nil), body...), Summary: summary}
	var err error
	e.Node, err = decision.Sign(key, decision.Record{Ledger: o.Private(), Author: o.Authority.ID(), Scope: scope, Content: content(e.hidden(), e.Summary), Previous: previous, Parents: parents})
	if err != nil {
		return Event{}, err
	}
	return e, nil
}

// Restore validates an ordered private log under an independent head pin.
// The empty head authorizes only an empty log. Return a graph only after all
// openings, parent links, author signatures and the frontier have checked out.
func (o Origin) Restore(pin, head string, events []Event) (*decision.Graph, error) {
	if o.Verify(pin) != nil || len(events) > decision.MaxNodes {
		return nil, ErrInvalid
	}
	nodes := make([]decision.Node, 0, len(events))
	prev := ""
	for _, e := range events {
		if e.Node.Record.Previous != prev || !hex64.MatchString(e.Salt) || len(e.Body) == 0 || len(e.Body) > 1<<20 || !validSummary(e.Summary) || content(e.hidden(), e.Summary) != e.Node.Record.Content {
			return nil, ErrInvalid
		}
		nodes = append(nodes, e.Node)
		prev = e.Node.ID()
	}
	if prev != head {
		return nil, ErrStale
	}
	g, err := decision.New(o.Private(), []nex.Public{o.Authority})
	if err != nil {
		return nil, err
	}
	if err = g.Merge(nodes); err != nil {
		return nil, err
	}
	return g, nil
}
