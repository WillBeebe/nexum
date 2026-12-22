// Package consequence links signed decisions to encrypted evidence and a
// replayable state transition. The caller supplies the policy and persistence.
package consequence

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	MaxSteps   = 4096
	MaxPayload = 1 << 20
	MaxSealed  = 64 << 20
	domain     = "nex.consequence/v1"
	overhead   = 12 + 16 // GCM random nonce followed by the authenticated ciphertext.
	saltSize   = 32
)

var (
	ErrInvalid = errors.New("consequence: invalid proof, key or transition")
	ErrStale   = errors.New("consequence: history does not match the pinned head")
	ErrLimit   = errors.New("consequence: history or payload exceeds limit")
	digest     = regexp.MustCompile("^[0-9a-f]{64}$")
)

// Spec is pinned independently of the steps. Policy commits to the versioned
// application rules. Initial is nex.Hash(initial), where initial is a []byte.
type Spec struct {
	Actor    nex.Public `json:"actor"`
	Observer nex.Public `json:"observer"`
	Policy   string     `json:"policy"`
	Initial  string     `json:"initial"`
}

func (s Spec) ID() string {
	return nex.Hash([]string{domain, s.Actor.ID(), s.Observer.ID(), s.Policy, s.Initial})
}

// Intent records only the actor's authorization. An intent cannot advance state.
type Intent struct {
	Action    decision.Node `json:"action"`
	Before    string        `json:"before"`
	ActionBox []byte        `json:"action_box"`
}

// Step is an atomic pair of signed decision nodes. Both bodies are sealed.
// After commits to a salted state, with the salt inside EvidenceBox.
type Step struct {
	Action      decision.Node `json:"action"`
	Outcome     decision.Node `json:"outcome"`
	Before      string        `json:"before"`
	After       string        `json:"after"`
	ActionBox   []byte        `json:"action_box"`
	EvidenceBox []byte        `json:"evidence_box"`
}

// Reduce is trusted application code. It must be deterministic, validate each
// input and perform no external actions. It can run repeatedly on a prefix.
type Reduce func(before, action, evidence []byte) ([]byte, error)

type frontier struct {
	ledger, actor, observer string
	action, outcome, state  string
	count, size             int
}

func (f frontier) actionRecord(box []byte) decision.Record {
	r := decision.Record{Ledger: f.ledger, Author: f.actor, Previous: f.action,
		Scope:   nex.Hash([]string{domain + "/action", f.ledger, strconv.Itoa(f.count), f.state, f.action, f.outcome}),
		Content: nex.Hash(box)}
	if f.outcome != "" {
		r.Parents = []string{f.outcome}
	}
	return r
}

func (f frontier) outcomeRecord(id, after string, box []byte) decision.Record {
	return decision.Record{Ledger: f.ledger, Author: f.observer, Previous: f.outcome, Parents: []string{id},
		Scope:   nex.Hash([]string{domain + "/outcome", f.ledger, strconv.Itoa(f.count), f.state, id, after}),
		Content: nex.Hash(box)}
}

// Each edge is prescribed, including each author's predecessor and the other
// author's immediately preceding node. A generic decision.Graph can also merge
// these records, but would not by itself enforce this alternating order.
func matches(n decision.Node, p nex.Public, want decision.Record) bool {
	r := n.Record
	return r.Ledger == want.Ledger && r.Author == want.Author && r.Previous == want.Previous &&
		slices.Equal(r.Parents, want.Parents) && r.Scope == want.Scope && r.Content == want.Content &&
		n.Verify(p) == nil
}

func (f frontier) checkAction(p nex.Public, i Intent) bool {
	return i.Before == f.state && len(i.ActionBox) > overhead && len(i.ActionBox) <= MaxPayload+overhead &&
		matches(i.Action, p, f.actionRecord(i.ActionBox))
}

func verify(s Spec, steps []Step, head string) (frontier, error) {
	if len(steps) > MaxSteps {
		return frontier{}, ErrLimit
	}
	if !digest.MatchString(s.Policy) || !digest.MatchString(s.Initial) || s.Actor.Validate() != nil || s.Observer.Validate() != nil || bytes.Equal(s.Actor.Signing, s.Observer.Signing) {
		return frontier{}, ErrInvalid
	}
	f := frontier{ledger: s.ID(), actor: s.Actor.ID(), observer: s.Observer.ID(), state: s.Initial}
	for _, st := range steps {
		if !f.checkAction(s.Actor, Intent{st.Action, st.Before, st.ActionBox}) || !digest.MatchString(st.After) ||
			len(st.EvidenceBox) <= overhead+saltSize || len(st.EvidenceBox) > MaxPayload+overhead+saltSize {
			return frontier{}, ErrInvalid
		}
		f.size += len(st.ActionBox) + len(st.EvidenceBox)
		if f.size > MaxSealed {
			return frontier{}, ErrLimit
		}
		id := st.Action.ID()
		if !matches(st.Outcome, s.Observer, f.outcomeRecord(id, st.After, st.EvidenceBox)) {
			return frontier{}, ErrInvalid
		}
		f.action, f.outcome, f.state = id, st.Outcome.ID(), st.After
		f.count++
	}
	if f.outcome != head {
		return frontier{}, ErrStale
	}
	return f, nil
}

// Verify checks the pinned history and signed boxes. Only Replay checks the
// hidden evidence against the policy. An empty head pins an empty history.
func Verify(s Spec, steps []Step, head string) error {
	_, err := verify(s, steps, head)
	return err
}

func stateCommit(salt, state []byte) string {
	return nex.Hash(struct {
		Domain      string
		Salt, State []byte
	}{domain + "/state", salt, state})
}

func apply(reduce Reduce, before, action, evidence []byte) ([]byte, error) {
	// Reducers may reuse their input buffers. Keep authenticated bytes and
	// returned state independent of both caller and reducer memory.
	next, err := reduce(bytes.Clone(before), bytes.Clone(action), bytes.Clone(evidence))
	if err != nil {
		return nil, err
	}
	if len(next) == 0 {
		return nil, ErrInvalid
	}
	if len(next) > MaxPayload {
		return nil, ErrLimit
	}
	return bytes.Clone(next), nil
}

type session struct {
	frontier
	aead       cipher.AEAD
	stateBytes []byte
	reduce     Reduce
}

func restore(s Spec, steps []Step, head string, initial, key []byte, reduce Reduce) (session, error) {
	if len(key) != 32 || len(initial) == 0 || reduce == nil {
		return session{}, ErrInvalid
	}
	if len(initial) > MaxPayload {
		return session{}, ErrLimit
	}
	if nex.Hash(initial) != s.Initial {
		return session{}, ErrInvalid
	}
	f, err := verify(s, steps, head)
	if err != nil {
		return session{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return session{}, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return session{}, err
	}
	state := bytes.Clone(initial)
	for _, st := range steps {
		action, err := box.Open(nil, nil, st.ActionBox, []byte(st.Action.Record.Scope))
		if err != nil {
			return session{}, ErrInvalid
		}
		raw, err := box.Open(nil, nil, st.EvidenceBox, []byte(st.Outcome.Record.Scope))
		if err != nil || len(raw) <= saltSize {
			return session{}, ErrInvalid
		}
		state, err = apply(reduce, state, action, raw[saltSize:])
		if err != nil {
			return session{}, err
		}
		if stateCommit(raw[:saltSize], state) != st.After {
			return session{}, ErrInvalid
		}
	}
	return session{f, box, state, reduce}, nil
}

// Replay checks every public proof first, then opens and recomputes each
// transition using a 32-byte AES key. No partial state is returned on error.
func Replay(s Spec, steps []Step, head string, initial, key []byte, reduce Reduce) ([]byte, error) {
	r, err := restore(s, steps, head, initial, key, reduce)
	return r.stateBytes, err
}

func (r session) authorize(actor nex.Identity, action []byte) (Intent, error) {
	if len(action) == 0 {
		return Intent{}, ErrInvalid
	}
	pub, err := actor.Public()
	if err != nil || pub.ID() != r.actor {
		return Intent{}, fmt.Errorf("%w: %w", ErrInvalid, decision.ErrInvalid)
	}
	if r.count == MaxSteps || len(action) > MaxPayload || r.size+len(action)+overhead*2+saltSize+1 > MaxSealed {
		return Intent{}, ErrLimit
	}
	record := r.actionRecord(nil)
	box := r.aead.Seal(nil, nil, action, []byte(record.Scope))
	record.Content = nex.Hash(box)
	n, err := decision.Sign(actor, record)
	if err != nil {
		return Intent{}, err
	}
	return Intent{n, r.state, box}, nil
}

// Authorize signs a pending action after replaying the pinned prefix.
func Authorize(s Spec, previous []Step, head string, initial, key []byte, actor nex.Identity, action []byte, reduce Reduce) (Intent, error) {
	r, err := restore(s, previous, head, initial, key, reduce)
	if err != nil {
		return Intent{}, err
	}
	return r.authorize(actor, action)
}

func (r session) openIntent(s Spec, i Intent) ([]byte, error) {
	if !r.checkAction(s.Actor, i) {
		return nil, ErrInvalid
	}
	if r.count == MaxSteps || r.size+len(i.ActionBox)+overhead+saltSize+1 > MaxSealed {
		return nil, ErrLimit
	}
	action, err := r.aead.Open(nil, nil, i.ActionBox, []byte(i.Action.Record.Scope))
	if err != nil {
		return nil, ErrInvalid
	}
	return action, nil
}

// OpenIntent lets the observer inspect the proposed action after verifying
// the actor and the exact replayed frontier, without signing an outcome.
func OpenIntent(s Spec, previous []Step, head string, initial, key []byte, i Intent, reduce Reduce) ([]byte, error) {
	r, err := restore(s, previous, head, initial, key, reduce)
	if err != nil {
		return nil, err
	}
	return r.openIntent(s, i)
}

func (r session) observe(s Spec, observer nex.Identity, i Intent, evidence []byte) (Step, []byte, error) {
	pub, err := observer.Public()
	if err != nil || pub.ID() != r.observer || len(evidence) == 0 {
		return Step{}, nil, ErrInvalid
	}
	if len(evidence) > MaxPayload || r.size+len(i.ActionBox)+len(evidence)+saltSize+overhead > MaxSealed {
		return Step{}, nil, ErrLimit
	}
	action, err := r.openIntent(s, i)
	if err != nil {
		return Step{}, nil, err
	}
	state, err := apply(r.reduce, r.stateBytes, action, evidence)
	if err != nil {
		return Step{}, nil, err
	}
	raw := make([]byte, saltSize+len(evidence))
	rand.Read(raw[:saltSize])
	copy(raw[saltSize:], evidence)
	after := stateCommit(raw[:saltSize], state)
	record := r.outcomeRecord(i.Action.ID(), after, nil)
	box := r.aead.Seal(nil, nil, raw, []byte(record.Scope))
	record.Content = nex.Hash(box)
	n, err := decision.Sign(observer, record)
	if err != nil {
		return Step{}, nil, err
	}
	a := i.Action
	a.Signature = slices.Clone(a.Signature)
	a.Record.Parents = slices.Clone(a.Record.Parents)
	return Step{a, n, i.Before, after, bytes.Clone(i.ActionBox), box}, state, nil
}

// Observe replays the prefix, checks the actor's signed intent against that
// exact frontier and signs the resulting state and evidence. Persist atomically.
func Observe(s Spec, previous []Step, head string, initial, key []byte, observer nex.Identity, intent Intent, evidence []byte, reduce Reduce) (Step, []byte, error) {
	r, err := restore(s, previous, head, initial, key, reduce)
	if err != nil {
		return Step{}, nil, err
	}
	return r.observe(s, observer, intent, evidence)
}

// Append combines Authorize and Observe with one replay for a simulation host
// that controls both identities. It does not write storage or enforce a lock.
func Append(s Spec, previous []Step, head string, initial, key []byte, actor, observer nex.Identity, action, evidence []byte, reduce Reduce) (Step, []byte, error) {
	r, err := restore(s, previous, head, initial, key, reduce)
	if err != nil {
		return Step{}, nil, err
	}
	i, err := r.authorize(actor, action)
	if err != nil {
		return Step{}, nil, err
	}
	return r.observe(s, observer, i, evidence)
}
