package trust

import (
	"bytes"
	"slices"
	"strconv"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	eventStreamPrefix      = "key-event/v1/"
	checkpointStreamPrefix = "key-checkpoint/v1/"
	maxEvents              = 4096
	maxBundleBytes         = 8 << 20
)

// Window is descriptive only. Until is exclusive. A compromise invalidates
// the entire history of the key, even if recorded after routine retirement.
type Window struct {
	Key                    nex.Public
	From, Until            time.Time
	Compromised            bool
	first, stop            int
	tombstoned             bool
	principal, role, scope string
}

type Ledger struct {
	rootID           string
	head             Head
	domain           string
	entries          map[string]*Window
	hashes           []string
	times            []time.Time
	checked, expires time.Time
	signing          map[string]bool
}

func (l *Ledger) Head() Head                   { return l.head }
func (l *Ledger) Domain() string               { return l.domain }
func (l *Ledger) RootID() string               { return l.rootID }
func (l *Ledger) CheckpointAt() time.Time      { return l.checked }
func (l *Ledger) UsesSigningKey(k []byte) bool { return l.signing[string(k)] }
func (l *Ledger) Fresh(now time.Time) bool     { return !now.Before(l.checked) && now.Before(l.expires) }

// HasAncestor reports whether h is an exact authenticated prefix head in l.
func (l *Ledger) HasAncestor(h Head) bool {
	if l == nil {
		return false
	}
	idx, ok := wire.Number(h.Sequence)
	if !ok || idx == 0 || idx >= uint64(len(l.hashes)) {
		return false
	}
	return l.hashes[idx] == h.Hash
}

// ReplayPinned requires the exact current durable head, never just a head
// supplied by the archive. Advancing the durable floor is a separate operation.
func ReplayPinned(raw []byte, a Anchor, now time.Time) (*Ledger, error) {
	return replay(raw, a, now, false)
}

// ReplayAdvance verifies a trust bundle whose head equals or strictly extends
// a.Floor, rejecting shorter logs (rollback) and conflicting prefixes (fork).
// Callers must persist the newer head via KeyLog.Advance before relying on it.
func ReplayAdvance(raw []byte, a Anchor, now time.Time) (*Ledger, error) {
	return replay(raw, a, now, true)
}

func validateAnchor(a Anchor) (uint64, error) {
	n, ok := wire.Number(a.Floor.Sequence)
	if !ok || n == 0 || n > maxEvents || a.Root.Validate() != nil || !wire.Identifier.MatchString(a.Domain) || !wire.Digest.MatchString(a.Floor.Hash) || a.MaxAge <= 0 {
		return 0, wire.Fail(contract.CodeUntrusted, "anchor")
	}
	return n, nil
}

func replay(raw []byte, a Anchor, now time.Time, allowAdvance bool) (*Ledger, error) {
	n, err := validateAnchor(a)
	if err != nil || now.IsZero() {
		return nil, wire.Fail(contract.CodeUntrusted, "anchor")
	}
	var b TrustBundle
	if err := wire.Decode(raw, maxBundleBytes, &b); err != nil {
		return nil, err
	}
	if b.Schema != BundleSchema || len(b.Events) > maxEvents || len(b.Events) == 0 {
		return nil, wire.Fail(contract.CodeMalformed, "bundle")
	}
	if uint64(len(b.Events)) < n {
		return nil, wire.Fail(contract.CodeRollback, "floor")
	}
	l := &Ledger{
		rootID:  a.Root.ID(),
		domain:  a.Domain,
		head:    a.Floor,
		entries: map[string]*Window{},
		signing: map[string]bool{string(a.Root.Signing): true},
		hashes:  []string{wire.Hash(nil)},
		times:   []time.Time{{}},
	}
	active := map[[3]string]*Window{}
	for i, p := range b.Events {
		at, err := wire.Packet(p, a.Root, nex.PacketKindAudit, eventStreamPrefix)
		if err != nil {
			return nil, err
		}
		var e Event
		if err := wire.Decode(p.PayloadBytes, wire.BodyLimit, &e); err != nil {
			return nil, err
		}
		seq := i + 1
		if e.Schema != EventSchema || e.Domain != a.Domain || e.Sequence != strconv.Itoa(seq) || e.Previous != l.hashes[i] || at.Before(l.times[i]) || at.After(now) {
			return nil, wire.Fail(contract.CodeFork, "event")
		}
		id, err := p.TryPacketHash()
		if err != nil {
			return nil, wire.Fail(contract.CodeBadPacket, "event")
		}
		if uint64(seq) == n && a.Floor.Hash != id {
			return nil, wire.Fail(contract.CodeFork, "floor")
		}
		l.times = append(l.times, at)
		l.hashes = append(l.hashes, id)
		target := l.entries[e.Target]
		bad := wire.Fail(contract.CodeMalformed, "transition")
		switch e.Op {
		case "delegate":
			if e.Target != "" || e.Next == nil || e.Reason != "" {
				return nil, bad
			}
		case "rotate":
			if target == nil || e.Next == nil || e.Reason != "" || !at.Before(target.Until) || target.principal != e.Next.Principal || target.role != e.Next.Role || target.scope != e.Next.Scope {
				return nil, bad
			}
			target.Until = at
			target.stop = seq
		case "revoke":
			if target == nil || e.Next != nil || !slices.Contains([]string{"compromise", "withdrawn", "superseded"}, e.Reason) || target.tombstoned {
				return nil, bad
			}
			target.Compromised = e.Reason == "compromise"
			if at.Before(target.Until) {
				target.Until = at
			}
			if target.stop == 0 {
				target.stop = seq
			}
			target.tombstoned = true
			continue
		default:
			return nil, bad
		}
		d := e.Next
		from, ok := wire.Time(d.NotBefore)
		until, valid := wire.Time(d.NotAfter)
		tuple := [3]string{d.Principal, d.Role, d.Scope}
		for _, s := range tuple {
			if !wire.Identifier.MatchString(s) {
				return nil, bad
			}
		}
		if !ok || !valid || !from.Equal(at) || !until.After(at) || d.Key.Validate() != nil || l.signing[string(d.Key.Signing)] || l.entries[d.Key.ID()] != nil {
			return nil, bad
		}
		if prior := active[tuple]; prior != nil && at.Before(prior.Until) {
			return nil, bad
		}
		w := &Window{Key: d.Key, From: at, Until: until, first: seq, principal: d.Principal, role: d.Role, scope: d.Scope}
		l.entries[d.Key.ID()] = w
		l.signing[string(d.Key.Signing)] = true
		active[tuple] = w
	}
	tip := len(b.Events)
	if !allowAdvance && tip != int(n) {
		return nil, wire.Fail(contract.CodeStaleHead, "advance_required")
	}
	l.head = Head{Sequence: strconv.Itoa(tip), Hash: l.hashes[tip]}
	t, err := wire.Packet(b.Checkpoint, a.Root, nex.PacketKindAudit, checkpointStreamPrefix)
	if err != nil {
		return nil, err
	}
	var cp Checkpoint
	if err := wire.Decode(b.Checkpoint.PayloadBytes, wire.BodyLimit, &cp); err != nil {
		return nil, err
	}
	exp, ok := wire.Time(cp.Expires)
	if !ok || cp.Schema != CheckpointSchema || cp.Domain != a.Domain || cp.Head != l.head || t.Before(l.times[tip]) {
		return nil, wire.Fail(contract.CodeFork, "checkpoint")
	}
	l.checked = t
	l.expires = exp
	if t.Add(a.MaxAge).Before(exp) {
		l.expires = t.Add(a.MaxAge)
	}
	if !l.Fresh(now) {
		return nil, wire.Fail(contract.CodeStaleHead, "checkpoint")
	}
	return l, nil
}

// HistoryWindow requires an authenticated prefix and the correct tuple. It
// is not a current key resolution: the caller must prove an independent interval.
func (l *Ledger) HistoryWindow(q Query) (Window, error) {
	idx, ok := wire.Number(q.At.Sequence)
	w := l.entries[q.KeyID]
	if !l.Fresh(q.Now) || !ok || idx == 0 || idx >= uint64(len(l.hashes)) || l.hashes[idx] != q.At.Hash || w == nil || w.principal != q.Principal || w.role != q.Role || w.scope != q.Scope || int(idx) < w.first {
		return Window{}, wire.Fail(contract.CodeUntrusted, "delegation")
	}
	stop := w.stop
	if stop != 0 && int(idx) >= stop {
		return Window{}, wire.Fail(contract.CodeInactiveKey, "head")
	}
	out := *w
	out.Key = nex.Public{Signing: bytes.Clone(w.Key.Signing), Encryption: bytes.Clone(w.Key.Encryption)}
	out.From = l.times[idx]
	return out, nil
}

func (l *Ledger) Resolve(q Query) (nex.Public, error) {
	w, err := l.HistoryWindow(q)
	if err != nil {
		return nex.Public{}, err
	}
	if w.Compromised || q.SignedAt.Before(w.From) || q.SignedAt.After(q.Now) || !q.Now.Before(w.Until) {
		return nex.Public{}, wire.Fail(contract.CodeInactiveKey, "current")
	}
	return w.Key, nil
}
