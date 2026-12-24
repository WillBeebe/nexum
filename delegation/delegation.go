// Package delegation tracks one principal's responsibility across an optional
// request for help. Only signed delivery or personal fulfillment closes it.
package delegation

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/delegation/internal/delegationcore"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	domain = "nex.delegation/v1"

	// Direct closes an assignment without asking another party.
	Direct = "direct"
	// Ask invites the delegate to deliver. Liability stays with the principal.
	Ask = "ask"
	// Deliver accepts and completes the requested work in a single step.
	Deliver = "deliver"
	// Decline refuses the invitation, leaving the assignment outstanding.
	Decline = "decline"
	// Fulfill records the principal's own work after an ask or decline.
	Fulfill = "fulfill"
)

var (
	ErrInvalid = errors.New("delegation: invalid assignment, receipt or transition")
	ErrStale   = errors.New("delegation: history differs from the pinned head")
)

func isDigest(s string) bool {
	ok, err := delegationcore.TryIsHex64(s)
	return err == nil && ok
}

func mapErr(code string) error {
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

// Spec binds a unique assignment to two distinct signing identities. Task
// commits to the scope, requirements and evidence policy. Pin Spec or its ID
// independently. Task and Nonce must be lowercase 32-byte hex values.
type Spec struct {
	Principal nex.Public `json:"principal"`
	Delegate  nex.Public `json:"delegate"`
	Nonce     string     `json:"nonce"`
	Task      string     `json:"task"`
}

// New chooses a fresh random nonce. A caller with a stable assignment ID can
// instead construct a Spec with an independently chosen unique Nonce.
func New(principal, delegate nex.Public, task string) (Spec, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Spec{}, err
	}
	s := Spec{principal, delegate, hex.EncodeToString(nonce[:]), task}
	if !s.valid() {
		return Spec{}, ErrInvalid
	}
	return s, nil
}

func (s Spec) toCore() delegationcore.SpecInput {
	return delegationcore.SpecInput{
		PrincipalId:    s.Principal.ID(),
		DelegateId:     s.Delegate.ID(),
		Nonce:          s.Nonce,
		Task:           s.Task,
		PrincipalValid: s.Principal.Validate() == nil,
		DelegateValid:  s.Delegate.Validate() == nil,
		DistinctKeys:   !bytes.Equal(s.Principal.Signing, s.Delegate.Signing),
	}
}

func (s Spec) valid() bool {
	ok, err := delegationcore.TryValidateSpec(s.toCore())
	return err == nil && ok
}

// ID commits to both roles, the task and the unique assignment nonce.
func (s Spec) ID() string {
	return nex.Hash([]string{domain, s.Principal.ID(), s.Delegate.ID(), s.Nonce, s.Task})
}

// Step opens the action and evidence commitment inside a signed decision.
// Only completion actions carry an evidence digest.
type Step struct {
	Node     decision.Node `json:"node"`
	Action   string        `json:"action"`
	Evidence string        `json:"evidence,omitempty"`
}

func (s Step) ID() string { return s.Node.ID() }

// State is derived from a verified prefix. At genesis Liable reflects only
// the supplied assignment. A nonempty Last indicates a signed decision.
type State struct {
	Head        string `json:"head"`
	Last        string `json:"last"`
	Liable      string `json:"liable,omitempty"`
	CompletedBy string `json:"completed_by,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
}

func (s State) Closed() bool { return s.CompletedBy != "" }

func recordView(r decision.Record) delegationcore.DecisionRecordView {
	var p0 string
	if len(r.Parents) > 0 {
		p0 = r.Parents[0]
	}
	return delegationcore.DecisionRecordView{
		Ledger: r.Ledger, Author: r.Author, Scope: r.Scope,
		Content: r.Content, Previous: r.Previous,
		ParentsLen: int64(len(r.Parents)), Parent0: p0,
	}
}

func buildRecord(exp delegationcore.RecordExpectation, content string) decision.Record {
	var parents []string
	if exp.HasParent {
		parents = []string{exp.Parent}
	}
	return decision.Record{
		Ledger: exp.Ledger, Author: exp.Author, Scope: exp.Scope,
		Content: content, Previous: exp.Previous, Parents: parents,
	}
}

type cursor struct {
	core delegationcore.DelegationCursor
}

func (c cursor) state() State {
	return State{
		Head: c.core.Head, Last: c.core.Last, Liable: c.core.Liable,
		CompletedBy: c.core.CompletedBy, Evidence: c.core.Evidence,
	}
}

func (c cursor) record(s Spec, action, evidence string) (decision.Record, delegationcore.RecordExpectation, nex.Public, error) {
	res, err := delegationcore.TryPlanDelegationRecord(
		c.core, s.Principal.ID(), s.Delegate.ID(), s.ID(), s.Task, action, evidence,
	)
	if err != nil || !res.Ok {
		return decision.Record{}, delegationcore.RecordExpectation{}, nex.Public{}, ErrInvalid
	}
	author := s.Principal
	if res.Val.IsDelegate {
		author = s.Delegate
	}
	content := nex.Hash([]string{domain + "/step", action, evidence})
	return buildRecord(res.Val, content), res.Val, author, nil
}

func (c *cursor) apply(s Spec, step Step) error {
	want, exp, author, err := c.record(s, step.Action, step.Evidence)
	if err != nil {
		return err
	}
	sigOK := step.Node.Verify(author) == nil
	res, err := delegationcore.TryApplyDelegationStep(
		c.core, exp, recordView(step.Node.Record), want.Content, sigOK, step.ID(), step.Action, step.Evidence,
	)
	if err != nil {
		return ErrInvalid
	}
	if !res.Ok {
		return mapErr(res.Err)
	}
	c.core = res.Val
	return nil
}

func replay(s Spec, steps []Step, head string) (cursor, error) {
	startRes, err := delegationcore.TryStartDelegation(s.toCore(), int64(len(steps)))
	if err != nil {
		return cursor{}, ErrInvalid
	}
	if !startRes.Ok {
		return cursor{}, mapErr(startRes.Err)
	}
	c := cursor{core: startRes.Val}
	for _, step := range steps {
		if err := c.apply(s, step); err != nil {
			return cursor{}, err
		}
	}
	finRes, err := delegationcore.TryFinalizeDelegation(c.core, safeHead(head))
	if err != nil {
		return cursor{}, ErrInvalid
	}
	if !finRes.Ok {
		return cursor{}, mapErr(finRes.Err)
	}
	c.core = finRes.Val
	return c, nil
}

// Verify checks a canonical, ordered history against a trusted assignment and
// expected head. An empty head means an empty history. Check the evidence
// against the application's requirements before accepting a completion.
func Verify(s Spec, steps []Step, head string) (State, error) {
	c, err := replay(s, steps, head)
	if err != nil {
		return State{}, err
	}
	return c.state(), nil
}

// Sign authenticates a single transition after checking the entire pinned
// prefix. Commit under an exclusive lock or compare-and-swap before sending.
func Sign(s Spec, steps []Step, head string, actor nex.Identity, action, evidence string) (Step, error) {
	c, err := replay(s, steps, head)
	if err != nil {
		return Step{}, err
	}
	record, _, _, err := c.record(s, action, evidence)
	if err != nil {
		return Step{}, err
	}
	node, err := decision.Sign(actor, record)
	if err != nil {
		return Step{}, ErrInvalid
	}
	return Step{Node: node, Action: action, Evidence: evidence}, nil
}

func recordsEqual(a, b decision.Record) bool {
	return a.Ledger == b.Ledger && a.Author == b.Author && a.Scope == b.Scope &&
		a.Content == b.Content && a.Previous == b.Previous && slices.Equal(a.Parents, b.Parents)
}

// Receive checks one incoming step against a locally pinned history. Exact
// redelivery of any previous step leaves the head unchanged. If the returned
// Head differs from localHead, persist the step and new head atomically.
func Receive(s Spec, steps []Step, localHead string, incoming Step) (State, error) {
	c, err := replay(s, steps, localHead)
	if err != nil {
		return State{}, err
	}
	oldActions := make([]string, len(steps))
	oldEvidences := make([]string, len(steps))
	oldSigEqs := make([]bool, len(steps))
	oldRecEqs := make([]bool, len(steps))
	for i, old := range steps {
		oldActions[i] = old.Action
		oldEvidences[i] = old.Evidence
		oldSigEqs[i] = bytes.Equal(incoming.Node.Signature, old.Node.Signature)
		oldRecEqs[i] = recordsEqual(incoming.Node.Record, old.Node.Record)
	}
	dupRes, err := delegationcore.TryCheckReceiveDuplicate(
		oldActions, oldEvidences, oldSigEqs, oldRecEqs, incoming.Action, incoming.Evidence,
	)
	if err != nil {
		return State{}, ErrInvalid
	}
	if !dupRes.Ok {
		return State{}, mapErr(dupRes.Err)
	}
	if dupRes.Val {
		return c.state(), nil
	}
	if err := c.apply(s, incoming); err != nil {
		return State{}, err
	}
	return c.state(), nil
}
