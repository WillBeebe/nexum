package trust

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
	"github.com/WillBeebe/nexum/v3/contract/internal/trustw5"
	"github.com/WillBeebe/nexum/v3/contract/internal/wire"
	"github.com/WillBeebe/nexum/v3/nex"
)

const floorRecordSchema = "nexum/trust-floor/v1"

type floorRecord struct {
	Schema string `json:"schema"`
	Domain string `json:"domain"`
	RootID string `json:"root_id"`
	Floor  Head   `json:"floor"`
}

// FileKeyLog implements KeyLog with durable monotonic floor storage keyed by
// (domain, root ID). Floors are never silently reset after a restart.
type FileKeyLog struct {
	dir string
	mu  sync.Mutex
}

var _ KeyLog = (*FileKeyLog)(nil)

// NewFileKeyLog opens or creates a directory dedicated to durable floor files.
func NewFileKeyLog(dir string) (*FileKeyLog, error) {
	if dir == "" {
		return nil, wire.Fail(contract.CodeUntrusted, "floor_dir")
	}
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(clean, 0700); err != nil {
		return nil, err
	}
	return &FileKeyLog{dir: clean}, nil
}

func (f *FileKeyLog) keyHash(domain, rootID string) string {
	return wire.Hash([]byte(domain + "\x00" + rootID))
}

func (f *FileKeyLog) floorPath(domain, rootID string) string {
	return filepath.Join(f.dir, "floor-"+f.keyHash(domain, rootID)+".json")
}

func (f *FileKeyLog) lockPath(domain, rootID string) string {
	return filepath.Join(f.dir, "floor-"+f.keyHash(domain, rootID)+".lock")
}

func (f *FileKeyLog) withLock(domain, rootID string, fn func() error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	lf, err := os.OpenFile(f.lockPath(domain, rootID), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := lockFile(lf); err != nil {
		return err
	}
	defer unlockFile(lf)
	return fn()
}

func (f *FileKeyLog) readFloorLocked(domain, rootID string) (Head, bool, error) {
	b, err := os.ReadFile(f.floorPath(domain, rootID))
	if errors.Is(err, os.ErrNotExist) {
		return Head{}, false, nil
	}
	if err != nil {
		return Head{}, false, err
	}
	var rec floorRecord
	if err := wire.Decode(b, 4096, &rec); err != nil {
		return Head{}, false, wire.Fail(contract.CodeMalformed, "floor_store")
	}
	seq, ok := wire.Number(rec.Floor.Sequence)
	dec, derr := trustw5.TryStoreReadFloorCheck(rec.Schema == floorRecordSchema, rec.Domain == domain, rec.RootID == rootID, ok, seq, wire.Digest.MatchString(rec.Floor.Hash))
	if terr := mapTrustErr(dec, derr, contract.CodeFork, "floor_store"); terr != nil {
		return Head{}, false, terr
	}
	return rec.Floor, true, nil
}

func (f *FileKeyLog) writeFloorLocked(domain, rootID string, head Head) error {
	rec := floorRecord{
		Schema: floorRecordSchema,
		Domain: domain,
		RootID: rootID,
		Floor:  head,
	}
	b, err := wire.Encode(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(f.dir, ".floor-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, f.floorPath(domain, rootID)); err != nil {
		return err
	}
	ok = true
	return syncDir(f.dir)
}

// SeedFloor durably enrolls the initial out-of-band provisioned floor for
// (anchor.Domain, anchor.Root.ID()). Repeating the exact same head is
// idempotent; attempting to overwrite a different persisted floor fails with conflict.
func (f *FileKeyLog) SeedFloor(ctx context.Context, anchor Anchor) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if _, err := validateAnchor(anchor); err != nil {
		return err
	}
	rootID := anchor.Root.ID()
	return f.withLock(anchor.Domain, rootID, func() error {
		if cur, exists, err := f.readFloorLocked(anchor.Domain, rootID); err != nil {
			return err
		} else {
			dec, derr := trustw5.TryStoreSeedFloorCheck(exists, exists && cur == anchor.Floor)
			if terr := mapTrustErr(dec, derr, contract.CodeConflict, "floor"); terr != nil {
				return terr
			}
			if dec.Action == "noop" {
				return nil
			}
		}
		return f.writeFloorLocked(anchor.Domain, rootID, anchor.Floor)
	})
}

// Floor returns the durably persisted floor for (domain, root.ID()), if seeded.
func (f *FileKeyLog) Floor(domain string, root nex.Public) (Head, bool, error) {
	if !wire.Identifier.MatchString(domain) || root.Validate() != nil {
		return Head{}, false, wire.Fail(contract.CodeUntrusted, "anchor")
	}
	rootID := root.ID()
	var head Head
	var exists bool
	err := f.withLock(domain, rootID, func() error {
		var rerr error
		head, exists, rerr = f.readFloorLocked(domain, rootID)
		return rerr
	})
	return head, exists, err
}

// LoadAnchor reconstructs a local Anchor from the durably persisted floor.
func (f *FileKeyLog) LoadAnchor(domain string, root nex.Public, maxAge time.Duration) (Anchor, error) {
	if maxAge <= 0 {
		return Anchor{}, wire.Fail(contract.CodeUntrusted, "anchor")
	}
	head, exists, err := f.Floor(domain, root)
	if err != nil {
		return Anchor{}, err
	}
	if !exists {
		return Anchor{}, wire.Fail(contract.CodeUntrusted, "floor_unseeded")
	}
	return Anchor{
		Root:   nex.Public{Signing: bytes.Clone(root.Signing), Encryption: bytes.Clone(root.Encryption)},
		Domain: domain,
		Floor:  head,
		MaxAge: maxAge,
	}, nil
}

// Append validates an event against the key-event wire profile and signs it
// with the root signer at now.
func (f *FileKeyLog) Append(ctx context.Context, signer contract.Signer, e Event, now time.Time) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
	}
	var pub nex.Public
	var pubErr error
	if signer != nil {
		pub, pubErr = signer.Public()
	}
	seq, ok := wire.Number(e.Sequence)
	var tupleOK, fromOK, untilOK, fromEqNow, untilGtNow, dKeyValid, dSigningEqPub, dIDEqPub bool
	if e.Next != nil {
		d := e.Next
		tupleOK = wire.Identifier.MatchString(d.Principal) && wire.Identifier.MatchString(d.Role) && wire.Identifier.MatchString(d.Scope)
		from, fok := wire.Time(d.NotBefore)
		until, uok := wire.Time(d.NotAfter)
		fromOK, untilOK = fok, uok
		fromEqNow = fok && from.Equal(now)
		untilGtNow = uok && until.After(now)
		dKeyValid = d.Key.Validate() == nil
		dSigningEqPub = bytes.Equal(d.Key.Signing, pub.Signing)
		dIDEqPub = d.Key.ID() == pub.ID()
	}
	dec, aerr := trustw5.TryStoreAppendCheck(trustw5.AppendEventSpec{
		HasSigner:       signer != nil,
		NowZero:         now.IsZero(),
		PubOk:           signer != nil && pubErr == nil && pub.Validate() == nil,
		SchemaEq:        e.Schema == EventSchema,
		DomainOk:        wire.Identifier.MatchString(e.Domain),
		SeqOk:           ok,
		Seq:             seq,
		PrevOk:          wire.Digest.MatchString(e.Previous),
		PrevEqEmptySha:  e.Previous == wire.Hash(nil),
		Op:              boundedTrustStr(e.Op, 32),
		TargetEmpty:     e.Target == "",
		TargetOk:        wire.Digest.MatchString(e.Target),
		HasNext:         e.Next != nil,
		ReasonEmpty:     e.Reason == "",
		Reason:          boundedTrustStr(e.Reason, 32),
		TupleOk:         tupleOK,
		FromOk:          fromOK,
		UntilOk:         untilOK,
		FromEqNow:       fromEqNow,
		UntilGtNow:      untilGtNow,
		DKeyValid:       dKeyValid,
		DSigningEqPub:   dSigningEqPub,
		DIdEqPub:        dIDEqPub,
	})
	if terr := mapTrustErr(dec, aerr, contract.CodeMalformed, "transition"); terr != nil {
		return zero, terr
	}
	body, err := wire.Encode(e)
	if err != nil {
		return zero, err
	}
	req, err := wire.PreparePacket(pub, nex.PacketKindAudit, eventStreamPrefix, now, body)
	if err != nil {
		return zero, err
	}
	p, err := signer.SignPacket(ctx, req)
	if err != nil {
		return zero, err
	}
	if err := wire.CheckSigned(p, pub, nex.PacketKindAudit, eventStreamPrefix, now, body); err != nil {
		return zero, err
	}
	return p, nil
}

// Seal validates and signs a root key-checkpoint at now.
func (f *FileKeyLog) Seal(ctx context.Context, signer contract.Signer, cp Checkpoint, now time.Time) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
	}
	var pub nex.Public
	var pubErr error
	if signer != nil {
		pub, pubErr = signer.Public()
	}
	seq, ok := wire.Number(cp.Head.Sequence)
	exp, expOK := wire.Time(cp.Expires)
	dec, serr := trustw5.TryStoreSealCheck(
		signer != nil,
		now.IsZero(),
		signer != nil && pubErr == nil && pub.Validate() == nil,
		cp.Schema == CheckpointSchema,
		wire.Identifier.MatchString(cp.Domain),
		ok,
		seq,
		wire.Digest.MatchString(cp.Head.Hash),
		expOK,
		expOK && now.Before(exp),
	)
	if terr := mapTrustErr(dec, serr, contract.CodeMalformed, "checkpoint"); terr != nil {
		return zero, terr
	}
	body, err := wire.Encode(cp)
	if err != nil {
		return zero, err
	}
	req, err := wire.PreparePacket(pub, nex.PacketKindAudit, checkpointStreamPrefix, now, body)
	if err != nil {
		return zero, err
	}
	p, err := signer.SignPacket(ctx, req)
	if err != nil {
		return zero, err
	}
	if err := wire.CheckSigned(p, pub, nex.PacketKindAudit, checkpointStreamPrefix, now, body); err != nil {
		return zero, err
	}
	return p, nil
}

// Verify checks raw against anchor (and any durably persisted floor on disk)
// and returns a verified immutable Snapshot. Callers must call Advance before
// treating a newer head as the durable local floor.
func (f *FileKeyLog) Verify(raw []byte, anchor Anchor, now time.Time) (Snapshot, error) {
	anchorSeq, err := validateAnchor(anchor)
	if err != nil || now.IsZero() {
		return nil, wire.Fail(contract.CodeUntrusted, "anchor")
	}
	var persisted Head
	var hasPersisted bool
	if f != nil && f.dir != "" {
		persisted, hasPersisted, err = f.Floor(anchor.Domain, anchor.Root)
		if err != nil {
			return nil, err
		}
		pSeq, _ := wire.Number(persisted.Sequence)
		pDec, pErr := trustw5.TryStoreVerifyPersistedCheck(hasPersisted, pSeq, anchorSeq, persisted.Hash == anchor.Floor.Hash)
		if terr := mapTrustErr(pDec, pErr, contract.CodeFork, "persisted_floor"); terr != nil {
			return nil, terr
		}
	}
	l, err := ReplayAdvance(raw, anchor, now)
	if err != nil {
		return nil, err
	}
	if hasPersisted && !l.HasAncestor(persisted) {
		return nil, wire.Fail(contract.CodeFork, "persisted_floor")
	}
	return l, nil
}

// Advance atomically compare-and-swaps the durable floor for
// (anchor.Domain, anchor.Root.ID()) from anchor.Floor to next.Head().
// The floor must be seeded first via SeedFloor, and next must be a verified
// *Ledger from this package whose ancestry includes anchor.Floor.
func (f *FileKeyLog) Advance(ctx context.Context, anchor Anchor, next Snapshot) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	anchorSeq, ancErr := validateAnchor(anchor)
	l, ok := next.(*Ledger)
	rootID := anchor.Root.ID()
	var domainEq, rootEq, hasAnc, nextSeqOK bool
	var nextHead Head
	var nextSeq uint64
	if ok && l != nil {
		domainEq = l.domain == anchor.Domain
		rootEq = l.rootID == rootID
		hasAnc = l.HasAncestor(anchor.Floor)
		nextHead = l.Head()
		nextSeq, nextSeqOK = wire.Number(nextHead.Sequence)
	}
	preDec, preErr := trustw5.TryStoreAdvancePreCheck(f != nil && f.dir != "", ancErr == nil, ok && l != nil, domainEq, rootEq, hasAnc, nextSeqOK, nextSeq, anchorSeq)
	if terr := mapTrustErr(preDec, preErr, contract.CodeUntrusted, "advance"); terr != nil {
		return terr
	}
	return f.withLock(anchor.Domain, rootID, func() error {
		cur, exists, err := f.readFloorLocked(anchor.Domain, rootID)
		if err != nil {
			return err
		}
		casDec, casErr := trustw5.TryStoreAdvanceCasCheck(exists, exists && cur == nextHead, anchor.Floor == nextHead, exists && cur == anchor.Floor)
		if terr := mapTrustErr(casDec, casErr, contract.CodeConflict, "floor"); terr != nil {
			return terr
		}
		if casDec.Action == "noop" {
			return nil
		}
		return f.writeFloorLocked(anchor.Domain, rootID, nextHead)
	})
}

// BuildBundle canonically encodes a TrustBundle from signed events and checkpoint.
func BuildBundle(events []nex.SignedPacket, checkpoint nex.SignedPacket) ([]byte, error) {
	if preDec, preErr := trustw5.TryBuildBundleCheck(int64(len(events)), 0); preErr != nil || !preDec.Ok {
		return nil, mapTrustErr(preDec, preErr, contract.CodeMalformed, "bundle")
	}
	b, err := wire.Encode(TrustBundle{
		Schema:     BundleSchema,
		Events:     events,
		Checkpoint: checkpoint,
	})
	if err != nil {
		return nil, err
	}
	if postDec, postErr := trustw5.TryBuildBundleCheck(int64(len(events)), int64(len(b))); postErr != nil || !postDec.Ok {
		return nil, mapTrustErr(postDec, postErr, contract.CodeLimit, "bundle")
	}
	return b, nil
}
