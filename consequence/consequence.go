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
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/consequence/internal/consequencecore"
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
)

func mapErr(code string) error {
	switch code {
	case "ErrLimit":
		return ErrLimit
	case "ErrStale":
		return ErrStale
	case "ErrInvalidActor":
		return fmt.Errorf("%w: %w", ErrInvalid, decision.ErrInvalid)
	default:
		return ErrInvalid
	}
}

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

func (f frontier) toCore() consequencecore.FrontierState {
	return consequencecore.FrontierState{
		Ledger: f.ledger, ActorId: f.actor, Observer: f.observer,
		Action: f.action, Outcome: f.outcome, State: f.state,
		Count: int64(f.count), Size: int64(f.size),
	}
}

func fromCore(c consequencecore.FrontierState) frontier {
	return frontier{
		ledger: c.Ledger, actor: c.ActorId, observer: c.Observer,
		action: c.Action, outcome: c.Outcome, state: c.State,
		count: int(c.Count), size: int(c.Size),
	}
}

func recView(r decision.Record) consequencecore.DecisionRecView {
	var p0 string
	if len(r.Parents) > 0 {
		p0 = r.Parents[0]
	}
	return consequencecore.DecisionRecView{
		Ledger: r.Ledger, Author: r.Author, Previous: r.Previous,
		Scope: r.Scope, Content: r.Content,
		ParentsLen: int64(len(r.Parents)), Parent0: p0,
	}
}

func (f frontier) actionScope() string {
	return nex.Hash([]string{domain + "/action", f.ledger, strconv.Itoa(f.count), f.state, f.action, f.outcome})
}

func (f frontier) actionRecord(box []byte) decision.Record {
	r := decision.Record{
		Ledger: f.ledger, Author: f.actor, Previous: f.action,
		Scope: f.actionScope(), Content: nex.Hash(box),
	}
	if f.outcome != "" {
		r.Parents = []string{f.outcome}
	}
	return r
}

func (f frontier) outcomeScope(id, after string) string {
	return nex.Hash([]string{domain + "/outcome", f.ledger, strconv.Itoa(f.count), f.state, id, after})
}

func (f frontier) outcomeRecord(id, after string, box []byte) decision.Record {
	return decision.Record{
		Ledger: f.ledger, Author: f.observer, Previous: f.outcome, Parents: []string{id},
		Scope: f.outcomeScope(id, after), Content: nex.Hash(box),
	}
}

func (f frontier) checkAction(p nex.Public, i Intent) bool {
	ok, err := consequencecore.TryCheckActionIntent(
		f.toCore(), i.Before, int64(len(i.ActionBox)),
		recView(i.Action.Record), f.actionScope(), nex.Hash(i.ActionBox),
		i.Action.Verify(p) == nil,
	)
	return err == nil && ok
}

func verify(s Spec, steps []Step, head string) (frontier, error) {
	startRes, err := consequencecore.TryStartVerify(
		int64(len(steps)), s.Policy, s.Initial,
		s.Actor.Validate() == nil, s.Observer.Validate() == nil,
		!bytes.Equal(s.Actor.Signing, s.Observer.Signing),
		s.ID(), s.Actor.ID(), s.Observer.ID(),
	)
	if err != nil {
		return frontier{}, ErrInvalid
	}
	if !startRes.Ok {
		return frontier{}, mapErr(startRes.Err)
	}
	cur := startRes.Val
	for _, st := range steps {
		f := fromCore(cur)
		actionID := st.Action.ID()
		stepRes, err := consequencecore.TryStepVerify(
			cur, st.Before, st.After, int64(len(st.ActionBox)), int64(len(st.EvidenceBox)),
			recView(st.Action.Record), f.actionScope(), nex.Hash(st.ActionBox), st.Action.Verify(s.Actor) == nil, actionID,
			recView(st.Outcome.Record), f.outcomeScope(actionID, st.After), nex.Hash(st.EvidenceBox), st.Outcome.Verify(s.Observer) == nil, st.Outcome.ID(),
		)
		if err != nil {
			return frontier{}, ErrInvalid
		}
		if !stepRes.Ok {
			return frontier{}, mapErr(stepRes.Err)
		}
		cur = stepRes.Val
	}
	safeHead := head
	if len(safeHead) > 128 || !utf8.ValidString(safeHead) {
		safeHead = "__invalid_head__"
	}
	finRes, err := consequencecore.TryFinalizeVerify(cur, safeHead)
	if err != nil {
		return frontier{}, ErrInvalid
	}
	if !finRes.Ok {
		return frontier{}, mapErr(finRes.Err)
	}
	return fromCore(finRes.Val), nil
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
	res, ferr := consequencecore.TryCheckApplyOutput(int64(len(next)))
	if ferr != nil {
		return nil, ErrInvalid
	}
	if !res.Ok {
		return nil, mapErr(res.Err)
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
	res, err := consequencecore.TryCheckRestorePre(
		int64(len(key)), int64(len(initial)), reduce != nil, nex.Hash(initial) == s.Initial,
	)
	if err != nil {
		return session{}, ErrInvalid
	}
	if !res.Ok {
		return session{}, mapErr(res.Err)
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
	pub, err := actor.Public()
	res, ferr := consequencecore.TryCheckAuthorizeBounds(
		int64(r.count), int64(r.size), int64(len(action)), err == nil && pub.ID() == r.actor,
	)
	if ferr != nil {
		return Intent{}, ErrInvalid
	}
	if !res.Ok {
		return Intent{}, mapErr(res.Err)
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
	res, err := consequencecore.TryCheckOpenIntentBounds(
		r.checkAction(s.Actor, i), int64(r.count), int64(r.size), int64(len(i.ActionBox)),
	)
	if err != nil {
		return nil, ErrInvalid
	}
	if !res.Ok {
		return nil, mapErr(res.Err)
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
	res, ferr := consequencecore.TryCheckObserveBounds(
		err == nil && pub.ID() == r.observer, int64(len(evidence)), int64(r.size), int64(len(i.ActionBox)),
	)
	if ferr != nil {
		return Step{}, nil, ErrInvalid
	}
	if !res.Ok {
		return Step{}, nil, mapErr(res.Err)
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
	if _, err := rand.Read(raw[:saltSize]); err != nil {
		return Step{}, nil, err
	}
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
