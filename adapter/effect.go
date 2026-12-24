package adapter

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/WillBeebe/mater/effect"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adaptercore"
	"github.com/WillBeebe/nexum/v3/adapter/internal/adapterw5"
)

const (
	EffectPending   = "pending"
	EffectConfirmed = "confirmed"
	EffectUnknown   = "effect_unknown"
)

const (
	EffectPhaseIntended    = "intended"
	EffectPhaseDispatching = "dispatching"
	EffectPhaseUnknown     = "unknown"
	EffectPhaseConfirmed   = "confirmed"
	EffectPhaseQuarantined = "quarantined"
)

const EffectRecordVersion = 1

type DestinationOutcome string

const (
	OutcomeConfirmed     DestinationOutcome = "confirmed"
	OutcomeNotDispatched DestinationOutcome = "not_dispatched"
	OutcomeUnknown       DestinationOutcome = "unknown"
)

var ErrEffectRejected = errors.New("adapter: effect rejected")

type EffectIntent struct {
	Tenant      string
	EffectID    string
	AgreementID string
	Evidence    string
}

type EffectRef struct {
	Tenant      string
	EffectID    string
	AgreementID string
	Digest      string
	Namespace   string
}

func (r EffectRef) slot() string {
	return fmt.Sprintf("%d:%s|%d:%s|%d:%s", len(r.Tenant), r.Tenant, len(r.Namespace), r.Namespace, len(r.EffectID), r.EffectID)
}

type EffectRecord struct {
	Version         int
	Intent          EffectIntent
	Digest          string
	Namespace       string
	Phase           string
	Status          string
	Attempts        int
	Confirmed       bool
	ConfirmEvidence string
	Legacy          bool
	Reconcile       bool
}

type EffectDestination interface {
	Namespace() string
	DurableIdempotent() bool
	Execute(intent EffectIntent, ref EffectRef, fence Fence) (DestinationOutcome, error)
	Query(ref EffectRef, fence Fence) (DestinationOutcome, error)
}

type EffectAdapter struct {
	vault         *vault
	beforeExecute func() error
}

func OpenEffects(dir string, key []byte) (*EffectAdapter, error) {
	v, err := openVault(dir, key)
	if err != nil {
		return nil, err
	}
	return &EffectAdapter{vault: v}, nil
}

const effectLockFile = "effect.lock"

func effectFilename(id string) string { return id + ".effect" }
func effectAAD(id string) string      { return vaultHeader + "/effect/" + id }

func (e *EffectAdapter) withLock(fn func() error) error {
	if e == nil || e.vault == nil {
		return ErrItem
	}
	return e.vault.withNamedLock(effectLockFile, fn)
}

func (e *EffectAdapter) writeEffect(id string, rec EffectRecord) error {
	return e.vault.writeNamed(effectFilename(id), effectAAD(id), rec)
}

func (e *EffectAdapter) Intend(intent EffectIntent) error {
	if err := validateEffectIntent(intent); err != nil {
		return err
	}
	id := recordID(intent.Tenant, intent.EffectID)
	return e.withLock(func() error {
		existing, err := e.readEffect(id, intent.Tenant, intent.EffectID)
		dec, fErr := adapterw5.TryEffectIntendDecision(
			errors.Is(err, ErrNotFound), err != nil,
			boundOrSentinel(existing.Phase, 32, ""), existing.Intent == intent, existing.Digest == effectDigest(intent),
		)
		if fErr != nil {
			return ErrCorrupt
		}
		switch dec {
		case "write_new":
			return e.writeEffect(id, newIntentRecord(intent))
		case "passthrough_err":
			return err
		case "noop":
			return nil
		default:
			return mapAdapterErr(dec, ErrCorrupt)
		}
	})
}

func (e *EffectAdapter) Get(tenant, effectID string) (EffectRecord, error) {
	var rec EffectRecord
	if err := validateID(tenant); err != nil {
		return rec, err
	}
	if err := validateID(effectID); err != nil {
		return rec, err
	}
	err := e.withLock(func() error {
		loaded, err := e.readEffect(recordID(tenant, effectID), tenant, effectID)
		if err != nil {
			return err
		}
		rec = loaded
		return nil
	})
	return rec, err
}

func (e *EffectAdapter) Apply(tenant, effectID string, dest EffectDestination, fence Fence) error {
	if dest == nil || dest.Namespace() == "" {
		return ErrItem
	}
	if err := validateID(tenant); err != nil {
		return err
	}
	if err := validateID(effectID); err != nil {
		return err
	}
	id := recordID(tenant, effectID)
	return e.withLock(func() error {
		rec, err := e.readEffect(id, tenant, effectID)
		if err != nil {
			return err
		}
		pre, fErr := adapterw5.TryEffectApplyPreReconcile(
			boundOrSentinel(rec.Phase, 32, ""), rec.Namespace != "", rec.Namespace == dest.Namespace(), rec.Legacy,
		)
		if fErr != nil {
			return ErrCorrupt
		}
		ref := EffectRef{
			Tenant: rec.Intent.Tenant, EffectID: rec.Intent.EffectID,
			AgreementID: rec.Intent.AgreementID, Digest: rec.Digest, Namespace: dest.Namespace(),
		}
		var dispatch bool
		switch pre {
		case "done":
			return nil
		case "reconcile":
			again, err := e.reconcile(&rec, id, ref, dest, fence)
			if err != nil {
				return err
			}
			if rec.Phase == EffectPhaseConfirmed {
				return nil
			}
			dispatch = again
		case "dispatch_direct":
			dispatch = true
		default:
			return mapAdapterErr(pre, ErrCorrupt)
		}
		sRes, fErr := adapterw5.TryEffectApplyDispatchStep(boundOrSentinel(rec.Phase, 32, ""), dispatch, int64(rec.Attempts))
		step, err := unwrapW5(sRes, fErr, ErrCorrupt)
		if err != nil {
			return err
		}
		priorUncertain := step.F0
		rec.Phase = EffectPhaseDispatching
		rec.Attempts = int(step.F1)
		rec.Namespace = dest.Namespace()
		rec.ConfirmEvidence = ""
		rec.Legacy = false
		sealEffect(&rec)
		if err = e.writeEffect(id, rec); err != nil {
			return err
		}
		if e.beforeExecute != nil {
			if err = e.beforeExecute(); err != nil {
				return err
			}
		}
		outcome, execErr := dest.Execute(rec.Intent, ref, fence)
		return e.persistOutcome(&rec, id, outcome, execErr, priorUncertain)
	})
}

func ClassifyEffectRecovery(lookup effect.Lookup, replay effect.Replay) effect.Disposition {
	return effect.Recover(lookup, replay)
}

func classifyEffectQueryCore(outcome DestinationOutcome, qerr error, legacy, durableIdempotent bool) adaptercore.EffectQueryClass {
	oc, ok := boundUTF8(string(outcome), 32)
	if !ok {
		oc = "unknown"
	}
	fenced := errors.Is(qerr, ErrFenced) || errors.Is(qerr, ErrAdmissionStopped)
	res, err := adaptercore.TryEffectClassifyQuery(oc, qerr != nil, fenced, legacy, durableIdempotent)
	if err != nil {
		return adaptercore.EffectQueryClass{Lookup: "uncertain", GateCurrent: false, HostDisposition: "hold"}
	}
	return res
}

func mapMaterLookup(s string) effect.Lookup {
	switch s {
	case "applied":
		return effect.Applied
	case "proven_absent":
		return effect.ProvenAbsent
	default:
		return effect.Uncertain
	}
}

func mapMaterDisp(s string) effect.Disposition {
	switch s {
	case "record_applied":
		return effect.RecordApplied
	case "retry_same":
		return effect.RetrySame
	default:
		return effect.Hold
	}
}

func materDispName(d effect.Disposition) string {
	switch d {
	case effect.RecordApplied:
		return "record_applied"
	case effect.RetrySame:
		return "retry_same"
	default:
		return "hold"
	}
}

func CompareEffectQueryParity(outcome DestinationOutcome, qerr error, legacy, durableIdempotent bool, reason string) effect.Comparison {
	cls := classifyEffectQueryCore(outcome, qerr, legacy, durableIdempotent)
	replay := effect.Replay{GateCurrent: cls.GateCurrent, DurableDeduplication: !legacy && durableIdempotent}
	return effect.CompareRecovery(mapMaterDisp(cls.HostDisposition), mapMaterLookup(cls.Lookup), replay, reason)
}

func (e *EffectAdapter) reconcile(rec *EffectRecord, id string, ref EffectRef, dest EffectDestination, fence Fence) (bool, error) {
	outcome, qerr := dest.Query(ref, fence)
	durableIdempotent := dest.DurableIdempotent()
	cls := classifyEffectQueryCore(outcome, qerr, rec.Legacy, durableIdempotent)
	replay := effect.Replay{GateCurrent: cls.GateCurrent, DurableDeduplication: !rec.Legacy && durableIdempotent}
	disposition := ClassifyEffectRecovery(mapMaterLookup(cls.Lookup), replay)
	if cmp := effect.Compare(mapMaterDisp(cls.HostDisposition), disposition, "nexum_effect_reconcile"); !cmp.Match {
		disposition = effect.Hold
	}
	dig, ok := boundUTF8(rec.Digest, 128)
	if !ok {
		return false, ErrCorrupt
	}
	act, err := adaptercore.TryEffectReconcileAction(materDispName(disposition), cls.Lookup, qerr != nil, dig)
	if err != nil {
		if mErr := e.markUnknown(rec, id); mErr != nil {
			return false, mErr
		}
		return false, ErrEffectReexecute
	}
	if err := e.applyEffectAction(rec, id, act); err != nil {
		return false, err
	}
	if act.ErrCode == "qerr" {
		return false, qerr
	}
	if act.ErrCode != "" {
		return false, mapAdapterErr(act.ErrCode, ErrEffectReexecute)
	}
	return act.RetryDispatch, nil
}

func (e *EffectAdapter) persistOutcome(rec *EffectRecord, id string, outcome DestinationOutcome, execErr error, priorUncertain bool) error {
	oc, ok1 := boundUTF8(string(outcome), 32)
	dig, ok2 := boundUTF8(rec.Digest, 128)
	if !ok1 {
		oc = "unknown"
	}
	if !ok2 {
		return ErrCorrupt
	}
	fenced := errors.Is(execErr, ErrFenced) || errors.Is(execErr, ErrAdmissionStopped)
	act, err := adaptercore.TryEffectPersistOutcome(oc, execErr != nil, fenced, errors.Is(execErr, ErrLostResponse), priorUncertain, dig)
	if err != nil {
		if mErr := e.markUnknown(rec, id); mErr != nil {
			return mErr
		}
		return ErrEffectUnknown
	}
	if err := e.applyEffectAction(rec, id, act); err != nil {
		return err
	}
	if act.ErrCode == "exec_err" {
		return execErr
	}
	if act.ErrCode != "" {
		return mapAdapterErr(act.ErrCode, ErrEffectUnknown)
	}
	return nil
}

func (e *EffectAdapter) applyEffectAction(rec *EffectRecord, id string, act adaptercore.EffectActionOut) error {
	switch act.Action {
	case "mark_unknown":
		return e.markUnknown(rec, id)
	case "mark_intended":
		return e.markIntended(rec, id)
	case "mark_confirmed":
		return e.markConfirmed(rec, id, act.Evidence)
	default:
		return nil
	}
}

func (e *EffectAdapter) markUnknown(rec *EffectRecord, id string) error {
	need, fErr := adapterw5.TryEffectMarkUnknownNeeded(boundOrSentinel(rec.Phase, 32, ""), rec.Confirmed, rec.ConfirmEvidence != "", rec.Reconcile)
	if fErr == nil && !need {
		return nil
	}
	rec.Phase = EffectPhaseUnknown
	rec.ConfirmEvidence = ""
	sealEffect(rec)
	return e.writeEffect(id, *rec)
}

func (e *EffectAdapter) markIntended(rec *EffectRecord, id string) error {
	rec.Phase = EffectPhaseIntended
	rec.ConfirmEvidence = ""
	rec.Legacy = false
	sealEffect(rec)
	return e.writeEffect(id, *rec)
}

func (e *EffectAdapter) markConfirmed(rec *EffectRecord, id string, evidence string) error {
	if err := w5(ErrCorrupt).unit(adapterw5.TryEffectMarkConfirmedCheck(evidence != "")); err != nil {
		return err
	}
	rec.Phase = EffectPhaseConfirmed
	rec.ConfirmEvidence = evidence
	sealEffect(rec)
	return e.writeEffect(id, *rec)
}

func newIntentRecord(intent EffectIntent) EffectRecord {
	rec := EffectRecord{Version: EffectRecordVersion, Intent: intent, Digest: effectDigest(intent), Phase: EffectPhaseIntended}
	sealEffect(&rec)
	return rec
}

func toEffectMeta(rec EffectRecord) adaptercore.EffectMeta {
	boundOrBad := func(s string, max int) string {
		if v, ok := boundUTF8(s, max); ok {
			return v
		}
		return "/"
	}
	ph, _ := boundUTF8(rec.Phase, 32)
	st, _ := boundUTF8(rec.Status, 32)
	dig, _ := boundUTF8(rec.Digest, 128)
	return adaptercore.EffectMeta{
		Version: int64(rec.Version), Tenant: boundOrBad(rec.Intent.Tenant, 256),
		EffectId: boundOrBad(rec.Intent.EffectID, 256), AgreementId: boundOrBad(rec.Intent.AgreementID, 256),
		Digest: dig, Phase: ph, Status: st, Attempts: int64(rec.Attempts),
		Confirmed: rec.Confirmed, HasConfirmEvidence: rec.ConfirmEvidence != "",
		Legacy: rec.Legacy, Reconcile: rec.Reconcile,
	}
}

func applyEffectMeta(rec *EffectRecord, m adaptercore.EffectMeta) {
	rec.Version = int(m.Version)
	rec.Digest = m.Digest
	rec.Phase = m.Phase
	rec.Status = m.Status
	rec.Confirmed = m.Confirmed
	rec.Legacy = m.Legacy
	rec.Reconcile = m.Reconcile
	if m.SetLegacyEvidence {
		rec.ConfirmEvidence = "legacy-confirmed"
	} else if m.ClearConfirmEvidence {
		rec.ConfirmEvidence = ""
	}
}

func sealEffect(rec *EffectRecord) {
	m, err := adaptercore.TryEffectSeal(toEffectMeta(*rec))
	if err != nil {
		rec.Version = EffectRecordVersion
		rec.Phase = EffectPhaseQuarantined
		rec.Status = EffectPhaseQuarantined
		rec.Confirmed = false
		rec.ConfirmEvidence = ""
		rec.Reconcile = true
		return
	}
	applyEffectMeta(rec, m)
}

func isOutboxRecordJSON(plain []byte) bool {
	var probe struct {
		Item   json.RawMessage `json:"Item"`
		Intent json.RawMessage `json:"Intent"`
	}
	if json.Unmarshal(plain, &probe) != nil {
		return false
	}
	shape, fErr := adapterw5.TryEffectIsOutboxRecordShape(
		len(probe.Item) > 0, string(probe.Item) == "null",
		len(probe.Intent) > 0, string(probe.Intent) == "null",
	)
	return fErr == nil && shape
}

func (e *EffectAdapter) readEffect(id, tenant, effectID string) (EffectRecord, error) {
	var stored EffectRecord
	fromLegacyBox := false
	err := e.vault.readNamed(effectFilename(id), effectAAD(id), &stored)
	if errors.Is(err, ErrNotFound) {
		plain, lerr := e.vault.readNamedBytes(id+".box", vaultHeader+"/"+id)
		if lerr != nil {
			return EffectRecord{}, lerr
		}
		defer clear(plain)
		if isOutboxRecordJSON(plain) {
			return EffectRecord{}, ErrNotFound
		}
		if json.Unmarshal(plain, &stored) != nil {
			return EffectRecord{}, ErrCorrupt
		}
		fromLegacyBox = true
	} else if err != nil {
		return EffectRecord{}, err
	}
	rec, rewrite, err := normalizeEffect(stored, tenant, effectID)
	if err != nil {
		return EffectRecord{}, err
	}
	if rewrite || fromLegacyBox {
		if err = e.writeEffect(id, rec); err != nil {
			return EffectRecord{}, err
		}
	}
	return rec, nil
}

func normalizeEffect(stored EffectRecord, tenant, effectID string) (EffectRecord, bool, error) {
	tStr, ok1 := boundUTF8(tenant, 256)
	eStr, ok2 := boundUTF8(effectID, 256)
	if !ok1 || !ok2 {
		return EffectRecord{}, false, ErrItem
	}
	digest := effectDigest(stored.Intent)
	res, err := adaptercore.TryEffectNormalize(toEffectMeta(stored), tStr, eStr, digest)
	if err != nil {
		return EffectRecord{}, false, ErrCorrupt
	}
	if !res.Ok {
		return EffectRecord{}, false, mapAdapterErr(res.Err, ErrCorrupt)
	}
	out := stored
	applyEffectMeta(&out, res.Val.Rec)
	return out, res.Val.Rewrite, nil
}

func validateEffectIntent(intent EffectIntent) error {
	tStr, ok1 := boundUTF8(intent.Tenant, 256)
	eStr, ok2 := boundUTF8(intent.EffectID, 256)
	aStr, ok3 := boundUTF8(intent.AgreementID, 256)
	if !ok1 || !ok2 || !ok3 {
		return ErrItem
	}
	res, err := adaptercore.TryEffectValidateIntent(tStr, eStr, aStr)
	if err != nil || !res.Ok {
		return ErrItem
	}
	return nil
}

func effectDigest(intent EffectIntent) string {
	mac := sha256.New()
	for _, part := range []string{intent.Tenant, intent.EffectID, intent.AgreementID, intent.Evidence} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part)))
		mac.Write(n[:])
		mac.Write([]byte(part))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

type MemoryDestination struct {
	mu         sync.Mutex
	Guard      AuthorityGuard
	Fence      Fence
	Idempotent bool
	LoseNext   bool
	Restarted  bool
	Space      string
	exec       map[string]memEffect
	entered    chan struct{}
	hold       <-chan struct{}
}

type memEffect struct {
	count     int
	confirmed bool
	known     bool
	ref       EffectRef
}

func NewMemoryDestination() *MemoryDestination {
	return &MemoryDestination{exec: map[string]memEffect{}}
}

func (d *MemoryDestination) Namespace() string {
	if d != nil && d.Space != "" {
		return d.Space
	}
	return "memory"
}

func (d *MemoryDestination) DurableIdempotent() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.Idempotent
}

func (d *MemoryDestination) check(fence Fence) error {
	return w5(ErrFenced).unit(adapterw5.TryEffectMemDestFenceCheck(d.Fence.Generation, int64(len(d.Fence.Token)), fence.Generation, bytes.Equal(fence.Token, d.Fence.Token)))
}

func (d *MemoryDestination) Execute(intent EffectIntent, ref EffectRef, fence Fence) (DestinationOutcome, error) {
	if d.Guard != nil {
		var outcome DestinationOutcome
		var merr error
		err := d.Guard.Authorize(fence, func() error {
			d.mu.Lock()
			defer d.mu.Unlock()
			outcome, merr = d.mutate(intent, ref)
			return nil
		})
		if err != nil {
			res, fErr := adapterw5.TryEffectMemDestAuthErr(errors.Is(err, ErrFenced) || errors.Is(err, ErrAdmissionStopped))
			if fErr != nil {
				return OutcomeUnknown, err
			}
			if res.F1 {
				return DestinationOutcome(res.F0), err
			}
			return DestinationOutcome(res.F0), nil
		}
		return outcome, merr
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.check(fence); err != nil {
		return OutcomeNotDispatched, nil
	}
	return d.mutate(intent, ref)
}

func (d *MemoryDestination) Query(ref EffectRef, fence Fence) (DestinationOutcome, error) {
	if d.Guard != nil {
		var outcome DestinationOutcome
		var qerr error
		err := d.Guard.Authorize(fence, func() error {
			d.mu.Lock()
			defer d.mu.Unlock()
			outcome, qerr = d.queryLocked(ref)
			return nil
		})
		if err != nil {
			return OutcomeUnknown, err
		}
		return outcome, qerr
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.check(fence); err != nil {
		return OutcomeUnknown, err
	}
	return d.queryLocked(ref)
}

func (d *MemoryDestination) mutate(_ EffectIntent, ref EffectRef) (DestinationOutcome, error) {
	if d.exec == nil {
		d.exec = map[string]memEffect{}
	}
	cur, ok := d.exec[ref.slot()]
	step, err := adaptercore.TryMemDestMutateStep(ok, ok && sameEffect(cur.ref, ref), d.Idempotent, cur.confirmed, int64(cur.count), cur.known, d.LoseNext)
	if err != nil {
		return OutcomeUnknown, ErrCorrupt
	}
	if step.Arm {
		d.arm()
	}
	if step.ClearLoseNext {
		d.LoseNext = false
	}
	if step.StoreEntry {
		cur.count = int(step.NextCount)
		cur.ref = ref
		cur.confirmed = step.NextConfirmed
		cur.known = step.NextKnown
		d.exec[ref.slot()] = cur
	}
	if step.ErrCode != "" {
		return DestinationOutcome(step.Outcome), mapAdapterErr(step.ErrCode, ErrEffectUnknown)
	}
	return DestinationOutcome(step.Outcome), nil
}

func (d *MemoryDestination) arm() {
	if d.entered != nil {
		ch := d.entered
		d.entered = nil
		close(ch)
	}
	if d.hold != nil {
		<-d.hold
	}
}

func (d *MemoryDestination) queryLocked(ref EffectRef) (DestinationOutcome, error) {
	var cur memEffect
	var ok bool
	if d.exec != nil {
		cur, ok = d.exec[ref.slot()]
	}
	res, err := adaptercore.TryMemDestQueryStep(d.Restarted, d.Idempotent, ok, ok && sameEffect(cur.ref, ref), cur.confirmed, cur.known)
	if err != nil {
		return OutcomeUnknown, ErrCorrupt
	}
	if res.F1 != "" {
		return DestinationOutcome(res.F0), mapAdapterErr(res.F1, ErrConflict)
	}
	return DestinationOutcome(res.F0), nil
}

func sameEffect(a, b EffectRef) bool {
	ok, err := adapterw5.TryEffectSameRef(a.Tenant == b.Tenant, a.Namespace == b.Namespace, a.EffectID == b.EffectID, a.AgreementID == b.AgreementID, a.Digest == b.Digest)
	return err == nil && ok
}

func (d *MemoryDestination) Executions(effectID string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, cur := range d.exec {
		if cur.ref.EffectID == effectID {
			n += cur.count
		}
	}
	return n
}

func (d *MemoryDestination) Count(ref EffectRef) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.exec == nil {
		return 0
	}
	return d.exec[ref.slot()].count
}
