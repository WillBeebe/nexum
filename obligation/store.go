package obligation

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/nexum/v3/obligation/internal/obligationcore"
)

// Store is a single local writer shared by cooperating processes. Only
// commitments, public IDs and signatures are stored. Keep the directory
// private, on a local filesystem with atomic rename and advisory locks.
// Independent checkpoints remain necessary to detect wholesale rollback.
type Store struct {
	dir  string
	spec Spec
}

type snapshot struct {
	Ledger  string  `json:"ledger"`
	Entries []Entry `json:"entries"`
	Head    string  `json:"head"`
}

const (
	snapshotName = "obligations.json"
	maxSnapshot  = 128 << 20
)

// Open initializes a private directory under an existing durable parent or
// verifies an existing journal. It rejects a symlink as the final component.
// Pin the spec independently. Opening never switches policy or membership.
func Open(dir string, s Spec) (*Store, error) {
	if _, err := begin(s); err != nil {
		return nil, err
	}
	dir, err := storeDir(dir, true)
	if err != nil {
		return nil, err
	}
	// Flush even on a retry after an uncertain mkdir.
	parent, err := os.Open(filepath.Dir(dir))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	if err = parent.Sync(); err != nil {
		return nil, err
	}
	// An application may reuse its public key buffers after Open.
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	st := &Store{dir: dir}
	if err = json.Unmarshal(b, &st.spec); err != nil {
		return nil, err
	}
	err = st.locked(func(d *os.File) error {
		_, err := os.Lstat(st.path())
		if err == nil {
			_, err = st.read()
			return err
		}
		if !os.IsNotExist(err) {
			return err
		}
		if _, err = d.Readdirnames(1); err != io.EOF {
			return ErrInvalid
		}
		return st.write(d, snapshot{Ledger: st.spec.ID()})
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

func storeDir(dir string, create bool) (string, error) {
	if dir == "" {
		return "", ErrInvalid
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if create {
		if err = os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return "", err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", ErrInvalid
	}
	return dir, nil
}

// ReadSnapshot verifies an existing journal against the caller's pinned spec
// and head in one locked replay. It never initializes a store. The caller owns
// both results and must verify again after changing or reloading the entries.
func (s Spec) ReadSnapshot(dir, head string) ([]Entry, State, error) {
	dir, err := storeDir(dir, false)
	if err != nil {
		return nil, State{}, err
	}
	st := &Store{dir: dir, spec: s}
	var entries []Entry
	var state State
	err = st.locked(func(_ *os.File) error {
		v, r, err := st.verified()
		if err != nil {
			return err
		}
		if v.Head != head {
			return ErrStale
		}
		entries, state = v.Entries, r.State
		return nil
	})
	return entries, state, err
}

func (st *Store) path() string { return filepath.Join(st.dir, snapshotName) }
func (st *Store) locked(fn func(*os.File) error) error {
	d, err := os.Open(st.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = lockDirectory(d); err != nil {
		return err
	}
	return fn(d)
}
func (st *Store) verified() (snapshot, *replay, error) {
	var v snapshot
	info, err := os.Lstat(st.path())
	if err != nil {
		return snapshot{}, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxSnapshot {
		return snapshot{}, nil, ErrInvalid
	}
	f, err := os.Open(st.path())
	if err != nil {
		return snapshot{}, nil, err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxSnapshot+1))
	if err != nil {
		return snapshot{}, nil, err
	}
	if len(buf) > maxSnapshot || json.Unmarshal(buf, &v) != nil || v.Ledger != st.spec.ID() {
		return snapshot{}, nil, ErrInvalid
	}
	// Require the exact encoding we wrote, including field and key order.
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(canonical, buf) {
		return snapshot{}, nil, ErrInvalid
	}
	r, err := verify(st.spec, v.Entries, v.Head)
	if err != nil {
		return snapshot{}, nil, err
	}
	return v, r, nil
}
func (st *Store) read() (snapshot, error) { v, _, err := st.verified(); return v, err }
func (st *Store) write(d *os.File, v snapshot) error {
	buf, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(buf) > maxSnapshot {
		return decision.ErrLimit
	}
	f, err := os.CreateTemp(st.dir, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(buf)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), st.path()); err != nil {
		return err
	}
	return d.Sync()
}

// Load returns an independent, fully verified journal. Check the head against
// the operator's own pin before taking any external action.
func (st *Store) Load() ([]Entry, string, error) {
	var v snapshot
	err := st.locked(func(_ *os.File) error { var err error; v, err = st.read(); return err })
	if err != nil {
		return nil, "", err
	}
	return v.Entries, v.Head, nil
}

// ApplySuffix admits the signed range (base, head] against an independently
// approved Spec.ID(). An empty base denotes genesis. A retry may overlap the
// local tail exactly. The directory lock spans verification and durable commit.
func (st *Store) ApplySuffix(ledger, base, head string, entries []Entry) error {
	preRes, err := obligationcore.TryCheckApplySuffixPre(int64(len(entries)), base == head, ledger == st.spec.ID())
	if err != nil {
		return ErrInvalid
	}
	if !preRes.Ok {
		return mapOblErr(preRes.Err)
	}
	return st.locked(func(d *os.File) error {
		v, r, err := st.verified()
		if err != nil {
			return err
		}
		start := len(v.Entries)
		if base == "" {
			start = 0
		} else if base != v.Head {
			// Only a base within the incoming range can cover the local tail.
			for start > 0 && v.Entries[start-1].ID() != base {
				start--
				if len(v.Entries)-start > len(entries) {
					return ErrStale
				}
			}
			if start == 0 {
				return ErrStale
			}
		}
		ovRes, err := obligationcore.TryCheckApplySuffixOverlap(int64(len(v.Entries)), int64(start), int64(len(entries)), decision.MaxNodes)
		if err != nil {
			return ErrInvalid
		}
		if !ovRes.Ok {
			return mapOblErr(ovRes.Err)
		}
		overlap := int(ovRes.Val)
		for i, local := range v.Entries[start:] {
			if local.ID() != entries[i].ID() {
				return ErrStale
			}
			// ID covers the signed node. The action is supplied separately.
			if local.Action != entries[i].Action {
				return ErrInvalid
			}
		}
		for _, e := range entries[overlap:] {
			if err := r.add(e); err != nil {
				return err
			}
		}
		if r.Head != head {
			return ErrStale
		}
		if overlap == len(entries) {
			return d.Sync()
		}
		v.Entries = append(v.Entries, entries[overlap:]...)
		v.Head = head
		return st.write(d, v)
	})
}

// CompareAndSwap admits a full extension, or an exact duplicate. A different
// branch cannot replace a valid prefix even if both are independently signed.
func (st *Store) CompareAndSwap(previous string, entries []Entry, head string) error {
	return st.locked(func(d *os.File) error {
		v, err := st.read()
		if err != nil {
			return err
		}
		preRes, err := obligationcore.TryCheckCasPre(v.Head == previous, int64(len(entries)), int64(len(v.Entries)))
		if err != nil {
			return ErrInvalid
		}
		if !preRes.Ok {
			return mapOblErr(preRes.Err)
		}
		if _, err = Verify(st.spec, entries, head); err != nil {
			return err
		}
		// Each entry transitively commits to the preceding global head.
		if n := len(v.Entries); n > 0 && entries[n-1].ID() != previous {
			return ErrStale
		}
		if head == previous {
			return d.Sync()
		}
		return st.write(d, snapshot{st.spec.ID(), entries, head})
	})
}

// Append checks the caller's pin, signs while holding the admission lock,
// then publishes the entry only after flushing the file and directory.
// After any I/O error, reload and reconcile before retrying.
func (st *Store) Append(previous string, actor nex.Identity, a Action) (Entry, error) {
	var entry Entry
	err := st.locked(func(d *os.File) error {
		v, r, err := st.verified()
		if err != nil {
			return err
		}
		if v.Head != previous {
			return ErrStale
		}
		if len(v.Entries) >= decision.MaxNodes {
			return decision.ErrLimit
		}
		entry, err = r.sign(actor, a)
		if err != nil {
			return err
		}
		v.Entries = append(v.Entries, entry)
		v.Head = entry.ID()
		return st.write(d, v)
	})
	if err != nil {
		return Entry{}, err
	}
	return entry, nil
}
