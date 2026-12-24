package trust

import (
	"bytes"
	"strconv"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/internal/trustw5"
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

func mapTrustErr(dec trustw5.TrustDecision, ferr error, fallbackCode, fallbackField string) error {
	if ferr != nil {
		return wire.Fail(fallbackCode, fallbackField)
	}
	if dec.Ok {
		return nil
	}
	return wire.Fail(dec.Code, dec.Field)
}

func boundedTrustStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return ""
}

func (l *Ledger) Head() Head                   { return l.head }
func (l *Ledger) Domain() string               { return l.domain }
func (l *Ledger) RootID() string               { return l.rootID }
func (l *Ledger) CheckpointAt() time.Time      { return l.checked }
func (l *Ledger) UsesSigningKey(k []byte) bool { return l.signing[string(k)] }
func (l *Ledger) Fresh(now time.Time) bool {
	ok, err := trustw5.TryLedgerFresh(now.Unix(), int64(now.Nanosecond()), l.checked.Unix(), int64(l.checked.Nanosecond()), l.expires.Unix(), int64(l.expires.Nanosecond()))
	return err == nil && ok
}

// HasAncestor reports whether h is an exact authenticated prefix head in l.
func (l *Ledger) HasAncestor(h Head) bool {
	var hashesLen int64
	var hashEq bool
	idx, ok := wire.Number(h.Sequence)
	if l != nil {
		hashesLen = int64(len(l.hashes))
		if ok && idx > 0 && idx < uint64(len(l.hashes)) {
			hashEq = l.hashes[idx] == h.Hash
		}
	}
	res, err := trustw5.TryHasAncestorCheck(l != nil, ok, idx, hashesLen, hashEq)
	return err == nil && res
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
	dec, err := trustw5.TryValidateAnchor(ok, n, a.Root.Validate() == nil, wire.Identifier.MatchString(a.Domain), wire.Digest.MatchString(a.Floor.Hash), int64(a.MaxAge))
	if terr := mapTrustErr(dec, err, contract.CodeUntrusted, "anchor"); terr != nil {
		return 0, terr
	}
	return n, nil
}

func replay(raw []byte, a Anchor, now time.Time, allowAdvance bool) (*Ledger, error) {
	n, ancErr := validateAnchor(a)
	if ancErr != nil || now.IsZero() {
		return nil, wire.Fail(contract.CodeUntrusted, "anchor")
	}
	var b TrustBundle
	if err := wire.Decode(raw, maxBundleBytes, &b); err != nil {
		return nil, err
	}
	preDec, preErr := trustw5.TryReplayPrecheck(true, false, b.Schema == BundleSchema, int64(len(b.Events)), n)
	if terr := mapTrustErr(preDec, preErr, contract.CodeMalformed, "bundle"); terr != nil {
		return nil, terr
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
		id, err := p.TryPacketHash()
		if err != nil {
			return nil, wire.Fail(contract.CodeBadPacket, "event")
		}
		target := l.entries[e.Target]
		var tUntilSec, tUntilNsec int64
		var tTombstoned, tupleEqTarget bool
		if target != nil {
			tUntilSec, tUntilNsec = target.Until.Unix(), int64(target.Until.Nanosecond())
			tTombstoned = target.tombstoned
			if e.Next != nil {
				tupleEqTarget = target.principal == e.Next.Principal && target.role == e.Next.Role && target.scope == e.Next.Scope
			}
		}
		var tupleValid, fromOK, untilOK, dKeyValid, dSigningReused, dIDReused, hasPriorActive bool
		var fromSec, fromNsec, untilSec, untilNsec, priorUntilSec, priorUntilNsec int64
		if e.Next != nil {
			d := e.Next
			var from, until time.Time
			from, fromOK = wire.Time(d.NotBefore)
			until, untilOK = wire.Time(d.NotAfter)
			fromSec, fromNsec = from.Unix(), int64(from.Nanosecond())
			untilSec, untilNsec = until.Unix(), int64(until.Nanosecond())
			tuple := [3]string{d.Principal, d.Role, d.Scope}
			tupleValid = wire.Identifier.MatchString(tuple[0]) && wire.Identifier.MatchString(tuple[1]) && wire.Identifier.MatchString(tuple[2])
			dKeyValid = d.Key.Validate() == nil
			dSigningReused = l.signing[string(d.Key.Signing)]
			dIDReused = l.entries[d.Key.ID()] != nil
			if prior := active[tuple]; prior != nil && prior != target {
				hasPriorActive = true
				priorUntilSec, priorUntilNsec = prior.Until.Unix(), int64(prior.Until.Nanosecond())
			}
		}
		stepDec, stepErr := trustw5.TryReplayEventStep(trustw5.ReplayEventStepSpec{
			SchemaEq:         e.Schema == EventSchema,
			DomainEq:         e.Domain == a.Domain,
			SeqEq:            e.Sequence == strconv.Itoa(seq),
			PrevHashEq:       e.Previous == l.hashes[i],
			AtSec:            at.Unix(),
			AtNsec:           int64(at.Nanosecond()),
			PrevAtSec:        l.times[i].Unix(),
			PrevAtNsec:       int64(l.times[i].Nanosecond()),
			NowSec:           now.Unix(),
			NowNsec:          int64(now.Nanosecond()),
			Seq:              uint64(seq),
			AnchorSeq:        n,
			FloorHashEq:      a.Floor.Hash == id,
			Op:               boundedTrustStr(e.Op, 32),
			TargetEmpty:      e.Target == "",
			HasTarget:        target != nil,
			HasNext:          e.Next != nil,
			ReasonEmpty:      e.Reason == "",
			Reason:           boundedTrustStr(e.Reason, 32),
			TargetUntilSec:   tUntilSec,
			TargetUntilNsec:  tUntilNsec,
			TargetTombstoned: tTombstoned,
			TupleEqTarget:    tupleEqTarget,
			TupleValid:       tupleValid,
			FromOk:           fromOK,
			UntilOk:          untilOK,
			FromSec:          fromSec,
			FromNsec:         fromNsec,
			UntilSec:         untilSec,
			UntilNsec:        untilNsec,
			DKeyValid:        dKeyValid,
			DSigningReused:   dSigningReused,
			DIdReused:        dIDReused,
			HasPriorActive:   hasPriorActive,
			PriorUntilSec:    priorUntilSec,
			PriorUntilNsec:   priorUntilNsec,
		})
		if terr := mapTrustErr(stepDec, stepErr, contract.CodeMalformed, "transition"); terr != nil {
			return nil, terr
		}
		l.times = append(l.times, at)
		l.hashes = append(l.hashes, id)
		if stepDec.Action == "rotate" {
			target.Until = at
			target.stop = seq
		} else if stepDec.Action == "revoke" {
			target.Compromised = e.Reason == "compromise"
			if at.Before(target.Until) {
				target.Until = at
			}
			if target.stop == 0 {
				target.stop = seq
			}
			target.tombstoned = true
			continue
		}
		d := e.Next
		until, _ := wire.Time(d.NotAfter)
		tuple := [3]string{d.Principal, d.Role, d.Scope}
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
	cpDec, cpErr := trustw5.TryReplayCheckpointCheck(allowAdvance, int64(tip), n, ok, cp.Schema == CheckpointSchema, cp.Domain == a.Domain, cp.Head == l.head, t.Before(l.times[tip]))
	if terr := mapTrustErr(cpDec, cpErr, contract.CodeFork, "checkpoint"); terr != nil {
		return nil, terr
	}
	l.checked = t
	l.expires = exp
	if t.Add(a.MaxAge).Before(exp) {
		l.expires = t.Add(a.MaxAge)
	}
	if fDec, fErr := trustw5.TryReplayFreshnessCheck(l.Fresh(now)); fErr != nil || !fDec.Ok {
		return nil, mapTrustErr(fDec, fErr, contract.CodeStaleHead, "checkpoint")
	}
	return l, nil
}

// HistoryWindow requires an authenticated prefix and the correct tuple. It
// is not a current key resolution: the caller must prove an independent interval.
func (l *Ledger) HistoryWindow(q Query) (Window, error) {
	idx, ok := wire.Number(q.At.Sequence)
	w := l.entries[q.KeyID]
	var hashEq, tupleEq bool
	var first, stop int64
	if ok && idx > 0 && idx < uint64(len(l.hashes)) {
		hashEq = l.hashes[idx] == q.At.Hash
	}
	if w != nil {
		tupleEq = w.principal == q.Principal && w.role == q.Role && w.scope == q.Scope
		first = int64(w.first)
		stop = int64(w.stop)
	}
	dec, err := trustw5.TryHistoryWindowCheck(l.Fresh(q.Now), ok, idx, int64(len(l.hashes)), hashEq, w != nil, tupleEq, first, stop)
	if terr := mapTrustErr(dec, err, contract.CodeUntrusted, "delegation"); terr != nil {
		return Window{}, terr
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
	dec, rerr := trustw5.TryResolveCheck(
		w.Compromised,
		q.SignedAt.Unix(), int64(q.SignedAt.Nanosecond()),
		w.From.Unix(), int64(w.From.Nanosecond()),
		q.Now.Unix(), int64(q.Now.Nanosecond()),
		w.Until.Unix(), int64(w.Until.Nanosecond()),
	)
	if terr := mapTrustErr(dec, rerr, contract.CodeInactiveKey, "current"); terr != nil {
		return nex.Public{}, terr
	}
	return w.Key, nil
}
