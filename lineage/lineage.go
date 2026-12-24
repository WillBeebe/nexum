// Package lineage separates a durable subject from the model, process and
// endpoint currently speaking for it. Keys remain at the issuer. An observer
// pins the subject and a frontier through an independent channel.
package lineage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/identity"
	"github.com/WillBeebe/nexum/v3/lineage/internal/lineagecore"
	"github.com/WillBeebe/nexum/v3/nex"
)

const Namespace = "nex.lineage/v1"

var ErrInvalid = errors.New("lineage: invalid identity, disclosure or memory")
var ErrStale = errors.New("lineage: expected frontier differs")

func mapLinErr(code string) error {
	if code == "ErrStale" {
		return ErrStale
	}
	return ErrInvalid
}

func safeHead(head string) string {
	if len(head) > 128 || !utf8.ValidString(head) {
		return "__invalid_head__"
	}
	return head
}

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
	sigOK := nex.Verify(o.Authority, Namespace, o.unsigned(), o.Signature) == nil
	res, err := lineagecore.TryCheckOriginVerify(o.Nonce, o.ID(), pin, sigOK)
	if err != nil || !res.Ok {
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
	res, err := lineagecore.TryCheckRecordInputs(o.Verify(o.ID()) == nil, int64(len(body)), utf8.ValidString(summary), int64(len(summary)))
	if err != nil || !res.Ok {
		return Event{}, ErrInvalid
	}
	e := Event{Salt: nonce(), Body: append([]byte(nil), body...), Summary: summary}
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
	preRes, err := lineagecore.TryCheckRestorePre(o.Verify(pin) == nil, int64(len(events)), decision.MaxNodes)
	if err != nil || !preRes.Ok {
		return nil, ErrInvalid
	}
	nodes := make([]decision.Node, 0, len(events))
	prev := ""
	for _, e := range events {
		stepRes, err := lineagecore.TryStepRestore(
			e.Node.Record.Previous, prev, e.Salt, int64(len(e.Body)),
			utf8.ValidString(e.Summary), int64(len(e.Summary)),
			content(e.hidden(), e.Summary) == e.Node.Record.Content,
		)
		if err != nil || !stepRes.Ok {
			return nil, ErrInvalid
		}
		nodes = append(nodes, e.Node)
		prev = e.Node.ID()
	}
	hRes, err := lineagecore.TryCheckRestoreHead(prev, safeHead(head))
	if err != nil {
		return nil, ErrInvalid
	}
	if !hRes.Ok {
		return nil, mapLinErr(hRes.Err)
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
