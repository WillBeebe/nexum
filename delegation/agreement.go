package delegation

import (
	"bytes"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/delegation/internal/delegationcore"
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

func (a Agreement) toCore() delegationcore.AgreementInput {
	return delegationcore.AgreementInput{
		AgreementId:    a.ID(),
		PrincipalId:    a.Principal.ID(),
		PartnerId:      a.Partner.ID(),
		Nonce:          a.Nonce,
		PrincipalValid: a.Principal.Validate() == nil,
		PartnerValid:   a.Partner.Validate() == nil,
		DistinctKeys:   !bytes.Equal(a.Principal.Signing, a.Partner.Signing),
	}
}

// Move binds an action to the lowercase SHA-256 digest of its message.
// Callers check the message against Body before interpreting its contents.
type Move struct {
	Action, Body string
	Node         decision.Node
}

// ID returns the signed decision ID, suitable for pinning independently.
func (m Move) ID() string { return m.Node.ID() }

type negotiation struct {
	core delegationcore.NegotiationCursor
}

func (n negotiation) record(a Agreement, ai delegationcore.AgreementInput, action, body string) (decision.Record, delegationcore.RecordExpectation, nex.Public, error) {
	res, err := delegationcore.TryPlanMoveRecord(n.core, ai, action, body)
	if err != nil {
		return decision.Record{}, delegationcore.RecordExpectation{}, nex.Public{}, ErrInvalid
	}
	if !res.Ok {
		return decision.Record{}, delegationcore.RecordExpectation{}, nex.Public{}, mapErr(res.Err)
	}
	author := a.Principal
	if res.Val.IsDelegate {
		author = a.Partner
	}
	content := nex.Hash([]string{agreementDomain + "/move", action, body})
	return buildRecord(res.Val, content), res.Val, author, nil
}

func replayMoves(a Agreement, moves []Move, head string) (negotiation, delegationcore.AgreementInput, error) {
	ai := a.toCore()
	startRes, err := delegationcore.TryStartNegotiation(ai, int64(len(moves)))
	if err != nil {
		return negotiation{}, ai, ErrInvalid
	}
	if !startRes.Ok {
		return negotiation{}, ai, mapErr(startRes.Err)
	}
	n := negotiation{core: startRes.Val}
	for _, m := range moves {
		want, exp, author, err := n.record(a, ai, m.Action, m.Body)
		if err != nil {
			return negotiation{}, ai, err
		}
		sigOK := m.Node.Verify(author) == nil
		stepRes, err := delegationcore.TryApplyMoveStep(
			n.core, ai, exp, recordView(m.Node.Record), want.Content, sigOK, m.ID(), m.Action,
		)
		if err != nil {
			return negotiation{}, ai, ErrInvalid
		}
		if !stepRes.Ok {
			return negotiation{}, ai, mapErr(stepRes.Err)
		}
		n.core = stepRes.Val
	}
	finRes, err := delegationcore.TryFinalizeNegotiation(n.core, safeHead(head))
	if err != nil {
		return negotiation{}, ai, ErrInvalid
	}
	if !finRes.Ok {
		return negotiation{}, ai, mapErr(finRes.Err)
	}
	return n, ai, nil
}

// VerifyMoves checks an ordered negotiation against the pinned agreement and
// head. Only an empty history has an empty head. A valid prefix can still
// require work. Only a Confirm records that the principal approved delivery.
func VerifyMoves(a Agreement, moves []Move, head string) error {
	_, _, err := replayMoves(a, moves, head)
	return err
}

// SignMove authenticates one legal response to the pinned prefix. Persist the
// new move and head atomically before sending. A counteroffer binds only when
// the principal accepts. After acceptance only the partner can deliver or
// withdraw. A dispute leaves the principal to complete or close the work.
func SignMove(a Agreement, moves []Move, head string, actor nex.Identity, action, body string) (Move, error) {
	n, ai, err := replayMoves(a, moves, head)
	if err != nil {
		return Move{}, err
	}
	r, _, _, err := n.record(a, ai, action, body)
	if err != nil {
		return Move{}, err
	}
	node, err := decision.Sign(actor, r)
	if err != nil {
		return Move{}, ErrInvalid
	}
	return Move{Action: action, Body: body, Node: node}, nil
}
