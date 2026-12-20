package trust

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/WillBeebe/nexum/v3/contract"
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
	if rec.Schema != floorRecordSchema || rec.Domain != domain || rec.RootID != rootID || !ok || seq == 0 || seq > maxEvents || !wire.Digest.MatchString(rec.Floor.Hash) {
		return Head{}, false, wire.Fail(contract.CodeFork, "floor_store")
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
		cur, exists, err := f.readFloorLocked(anchor.Domain, rootID)
		if err != nil {
			return err
		}
		if exists {
			if cur == anchor.Floor {
				return nil
			}
			return wire.Fail(contract.CodeConflict, "floor")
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
	if signer == nil || now.IsZero() {
		return zero, wire.Fail(contract.CodeUntrusted, "signer")
	}
	pub, err := signer.Public()
	if err != nil || pub.Validate() != nil {
		return zero, wire.Fail(contract.CodeUntrusted, "signer")
	}
	seq, ok := wire.Number(e.Sequence)
	if e.Schema != EventSchema || !wire.Identifier.MatchString(e.Domain) || !ok || seq == 0 || seq > maxEvents || !wire.Digest.MatchString(e.Previous) {
		return zero, wire.Fail(contract.CodeMalformed, "event")
	}
	if seq == 1 && e.Previous != wire.Hash(nil) {
		return zero, wire.Fail(contract.CodeMalformed, "previous")
	}
	bad := wire.Fail(contract.CodeMalformed, "transition")
	switch e.Op {
	case "delegate":
		if e.Target != "" || e.Next == nil || e.Reason != "" {
			return zero, bad
		}
	case "rotate":
		if !wire.Digest.MatchString(e.Target) || e.Next == nil || e.Reason != "" {
			return zero, bad
		}
	case "revoke":
		if !wire.Digest.MatchString(e.Target) || e.Next != nil || !slices.Contains([]string{"compromise", "withdrawn", "superseded"}, e.Reason) {
			return zero, bad
		}
	default:
		return zero, bad
	}
	if d := e.Next; d != nil {
		for _, s := range []string{d.Principal, d.Role, d.Scope} {
			if !wire.Identifier.MatchString(s) {
				return zero, bad
			}
		}
		from, ok := wire.Time(d.NotBefore)
		until, valid := wire.Time(d.NotAfter)
		if !ok || !valid || !from.Equal(now) || !until.After(now) || d.Key.Validate() != nil || bytes.Equal(d.Key.Signing, pub.Signing) || d.Key.ID() == pub.ID() {
			return zero, bad
		}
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
	if signer == nil || now.IsZero() {
		return zero, wire.Fail(contract.CodeUntrusted, "signer")
	}
	pub, err := signer.Public()
	if err != nil || pub.Validate() != nil {
		return zero, wire.Fail(contract.CodeUntrusted, "signer")
	}
	seq, ok := wire.Number(cp.Head.Sequence)
	exp, expOK := wire.Time(cp.Expires)
	if cp.Schema != CheckpointSchema || !wire.Identifier.MatchString(cp.Domain) || !ok || seq == 0 || seq > maxEvents || !wire.Digest.MatchString(cp.Head.Hash) || !expOK || !now.Before(exp) {
		return zero, wire.Fail(contract.CodeMalformed, "checkpoint")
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
		if hasPersisted {
			pSeq, _ := wire.Number(persisted.Sequence)
			if pSeq > anchorSeq {
				return nil, wire.Fail(contract.CodeRollback, "persisted_floor")
			}
			if pSeq == anchorSeq && persisted.Hash != anchor.Floor.Hash {
				return nil, wire.Fail(contract.CodeFork, "persisted_floor")
			}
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
	if f == nil || f.dir == "" {
		return wire.Fail(contract.CodeUntrusted, "floor_dir")
	}
	anchorSeq, err := validateAnchor(anchor)
	if err != nil {
		return err
	}
	l, ok := next.(*Ledger)
	if !ok || l == nil {
		return wire.Fail(contract.CodeUntrusted, "snapshot")
	}
	rootID := anchor.Root.ID()
	if l.domain != anchor.Domain || l.rootID != rootID || !l.HasAncestor(anchor.Floor) {
		return wire.Fail(contract.CodeFork, "advance")
	}
	nextHead := l.Head()
	nextSeq, ok := wire.Number(nextHead.Sequence)
	if !ok || nextSeq < anchorSeq {
		return wire.Fail(contract.CodeRollback, "advance")
	}
	return f.withLock(anchor.Domain, rootID, func() error {
		cur, exists, err := f.readFloorLocked(anchor.Domain, rootID)
		if err != nil {
			return err
		}
		if !exists {
			return wire.Fail(contract.CodeUntrusted, "floor_unseeded")
		}
		if cur == nextHead && anchor.Floor == nextHead {
			return nil
		}
		if cur != anchor.Floor {
			return wire.Fail(contract.CodeConflict, "floor")
		}
		return f.writeFloorLocked(anchor.Domain, rootID, nextHead)
	})
}

// BuildBundle canonically encodes a TrustBundle from signed events and checkpoint.
func BuildBundle(events []nex.SignedPacket, checkpoint nex.SignedPacket) ([]byte, error) {
	if len(events) == 0 || len(events) > maxEvents {
		return nil, wire.Fail(contract.CodeMalformed, "bundle")
	}
	b, err := wire.Encode(TrustBundle{
		Schema:     BundleSchema,
		Events:     events,
		Checkpoint: checkpoint,
	})
	if err != nil {
		return nil, err
	}
	if len(b) > maxBundleBytes {
		return nil, wire.Fail(contract.CodeLimit, "bundle")
	}
	return b, nil
}
