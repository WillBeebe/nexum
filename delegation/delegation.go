// Package delegation tracks one principal's responsibility across an optional
// request for help. Only signed delivery or personal fulfillment closes it.
package delegation

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"

	"github.com/WillBeebe/nexum/v3/decision"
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
	digest     = regexp.MustCompile("^[0-9a-f]{64}$")
)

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
	rand.Read(nonce[:])
	s := Spec{principal, delegate, hex.EncodeToString(nonce[:]), task}
	if !s.valid() {
		return Spec{}, ErrInvalid
	}
	return s, nil
}

func (s Spec) valid() bool {
	return digest.MatchString(s.Nonce) && digest.MatchString(s.Task) &&
		s.Principal.Validate() == nil && s.Delegate.Validate() == nil &&
		!bytes.Equal(s.Principal.Signing, s.Delegate.Signing)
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

type cursor struct {
	State
	ask string
}

// record prescribes every edge. A principal who fulfills after a refusal
// references both their own request and the delegate's decision.
func (c cursor) record(s Spec, action, evidence string) (decision.Record, nex.Public, error) {
	var r decision.Record
	author := s.Principal
	complete := false
	switch {
	case c.Last == "" && action == Direct:
		complete = true
	case c.Last == "" && action == Ask:
	case c.Last == Ask && (action == Deliver || action == Decline):
		author = s.Delegate
		r.Parents = []string{c.Head}
		complete = action == Deliver
	case (c.Last == Ask || c.Last == Decline) && action == Fulfill:
		r.Previous = c.ask
		if c.Last == Decline {
			r.Parents = []string{c.Head}
		}
		complete = true
	default:
		return decision.Record{}, nex.Public{}, ErrInvalid
	}
	if complete && !digest.MatchString(evidence) || !complete && evidence != "" {
		return decision.Record{}, nex.Public{}, ErrInvalid
	}
	r.Ledger, r.Author, r.Scope = s.ID(), author.ID(), s.Task
	r.Content = nex.Hash([]string{domain + "/step", action, evidence})
	return r, author, nil
}

func matches(r, want decision.Record) bool {
	return r.Ledger == want.Ledger && r.Author == want.Author && r.Scope == want.Scope &&
		r.Content == want.Content && r.Previous == want.Previous &&
		slices.Equal(r.Parents, want.Parents)
}

func (c *cursor) apply(s Spec, step Step) error {
	want, author, err := c.record(s, step.Action, step.Evidence)
	if err != nil {
		return err
	}
	r := step.Node.Record
	if !matches(r, want) || step.Node.Verify(author) != nil {
		return ErrInvalid
	}
	c.Last, c.Head = step.Action, step.ID()
	if c.Last == Ask {
		c.ask = c.Head
	}
	if step.Evidence != "" {
		c.Liable, c.CompletedBy, c.Evidence = "", r.Author, step.Evidence
	}
	return nil
}

func replay(s Spec, steps []Step, head string) (cursor, error) {
	if len(steps) > 3 || !s.valid() {
		return cursor{}, ErrInvalid
	}
	c := cursor{State: State{Liable: s.Principal.ID()}}
	for _, step := range steps {
		if err := c.apply(s, step); err != nil {
			return cursor{}, err
		}
	}
	if head != c.Head {
		return cursor{}, ErrStale
	}
	return c, nil
}

// Verify checks a canonical, ordered history against a trusted assignment and
// expected head. An empty head means an empty history. Check the evidence
// against the application's requirements before accepting a completion.
func Verify(s Spec, steps []Step, head string) (State, error) {
	c, err := replay(s, steps, head)
	return c.State, err
}

// Sign authenticates a single transition after checking the entire pinned
// prefix. Commit under an exclusive lock or compare-and-swap before sending.
func Sign(s Spec, steps []Step, head string, actor nex.Identity, action, evidence string) (Step, error) {
	c, err := replay(s, steps, head)
	if err != nil {
		return Step{}, err
	}
	record, _, err := c.record(s, action, evidence)
	if err != nil {
		return Step{}, err
	}
	node, err := decision.Sign(actor, record)
	if err != nil {
		return Step{}, ErrInvalid
	}
	return Step{Node: node, Action: action, Evidence: evidence}, nil
}

// Receive checks one incoming step against a locally pinned history. Exact
// redelivery of any previous step leaves the head unchanged. If the returned
// Head differs from localHead, persist the step and new head atomically.
func Receive(s Spec, steps []Step, localHead string, incoming Step) (State, error) {
	c, err := replay(s, steps, localHead)
	if err != nil {
		return State{}, err
	}
	for _, old := range steps {
		if incoming.Action == old.Action {
			if incoming.Evidence != old.Evidence || !bytes.Equal(incoming.Node.Signature, old.Node.Signature) ||
				!matches(incoming.Node.Record, old.Node.Record) {
				return State{}, ErrInvalid
			}
			return c.State, nil
		}
	}
	if err := c.apply(s, incoming); err != nil {
		return State{}, err
	}
	return c.State, nil
}
