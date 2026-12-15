package delegation

import (
	"bytes"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

const agreementDomain = "nex.delegation/agreement/v1"

// Negotiated work also uses Decline and Deliver. The principal remains
// responsible for checking the returned work against the accepted terms.
const (
	Invite   = "invite"
	Counter  = "counter"
	Accept   = "accept"
	Withdraw = "withdraw"
	Confirm  = "confirm"
	Dispute  = "dispute"
	Solo     = "solo"
	Close    = "close"
)

// Agreement pins two independent signers for one negotiation. Choose a
// unique lowercase SHA-256 Nonce and pin the agreement before accepting moves.
type Agreement struct {
	Principal, Partner nex.Public
	Nonce              string
}

// ID commits to the roles, signer identities and unique negotiation.
func (a Agreement) ID() string {
	return nex.Hash([]string{agreementDomain, a.Principal.ID(), a.Partner.ID(), a.Nonce})
}

// Move binds an action to the lowercase SHA-256 digest of its message.
// Callers check the message against Body before interpreting its contents.
type Move struct {
	Action, Body string
	Node         decision.Node
}

// ID returns the signed decision ID, suitable for pinning independently.
func (m Move) ID() string { return m.Node.ID() }

// The longest path is invite, counter, accept, deliver, dispute, solo.
const maxMoves = 6

type negotiation struct {
	last, head         string
	principal, partner string // most recent move by each signer
}

// Set Previous to the signer's own latest move. If the peer spoke last,
// cite their response as an additional parent to bind the exact prefix.
func (n negotiation) record(a Agreement, action, body string) (decision.Record, nex.Public, error) {
	var r decision.Record
	if !digest.MatchString(body) {
		return r, nex.Public{}, ErrInvalid
	}
	author := a.Principal
	r.Previous = n.principal
	switch {
	case n.last == "" && action == Invite:
	case n.last == Invite && action == Close:
	case n.last == Invite && (action == Accept || action == Counter || action == Decline),
		n.last == Accept && (action == Deliver || action == Withdraw):
		author = a.Partner
		r.Previous = n.partner
	case n.last == Counter && (action == Accept || action == Decline):
	case n.last == Deliver && (action == Confirm || action == Dispute):
	case (n.last == Decline || n.last == Withdraw || n.last == Dispute) && (action == Solo || action == Close):
	default:
		return decision.Record{}, nex.Public{}, ErrInvalid
	}
	if n.head != r.Previous {
		r.Parents = []string{n.head}
	}
	r.Ledger, r.Author, r.Scope = a.ID(), author.ID(), a.Nonce
	r.Content = nex.Hash([]string{agreementDomain + "/move", action, body})
	return r, author, nil
}

func replayMoves(a Agreement, moves []Move, head string) (negotiation, error) {
	var n negotiation
	if len(moves) > maxMoves || !digest.MatchString(a.Nonce) || a.Principal.Validate() != nil ||
		a.Partner.Validate() != nil || bytes.Equal(a.Principal.Signing, a.Partner.Signing) {
		return n, ErrInvalid
	}
	for _, m := range moves {
		want, author, err := n.record(a, m.Action, m.Body)
		if err != nil || !matches(m.Node.Record, want) || m.Node.Verify(author) != nil {
			return negotiation{}, ErrInvalid
		}
		n.last, n.head = m.Action, m.ID()
		if want.Author == a.Principal.ID() {
			n.principal = n.head
		} else {
			n.partner = n.head
		}
	}
	if n.head != head {
		return negotiation{}, ErrStale
	}
	return n, nil
}

// VerifyMoves checks an ordered negotiation against the pinned agreement and
// head. Only an empty history has an empty head. A valid prefix can still
// require work. Only a Confirm records that the principal approved delivery.
func VerifyMoves(a Agreement, moves []Move, head string) error {
	_, err := replayMoves(a, moves, head)
	return err
}

// SignMove authenticates one legal response to the pinned prefix. Persist the
// new move and head atomically before sending. A counteroffer binds only when
// the principal accepts. After acceptance only the partner can deliver or
// withdraw. A dispute leaves the principal to complete or close the work.
func SignMove(a Agreement, moves []Move, head string, actor nex.Identity, action, body string) (Move, error) {
	n, err := replayMoves(a, moves, head)
	if err != nil {
		return Move{}, err
	}
	r, _, err := n.record(a, action, body)
	if err != nil {
		return Move{}, err
	}
	node, err := decision.Sign(actor, r)
	if err != nil {
		return Move{}, ErrInvalid
	}
	return Move{Action: action, Body: body, Node: node}, nil
}
