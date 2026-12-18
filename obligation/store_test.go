//go:build linux || darwin

package obligation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/decision"
	"github.com/WillBeebe/nexum/v3/nex"
)

func TestReadSnapshotPinsAndIsolation(t *testing.T) {
	j := newJournal(t)
	head := j.add(0, start(4))
	dir := filepath.Join(t.TempDir(), "replica")
	reject := func(spec Spec, path, pin string, want error) {
		t.Helper()
		entries, s, err := spec.ReadSnapshot(path, pin)
		if !errors.Is(err, want) || entries != nil || !reflect.DeepEqual(s, State{}) {
			t.Fatalf("snapshot returned data or wrong error: %v", err)
		}
	}
	reject(j.spec, dir, head, os.ErrNotExist)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("read created a missing directory")
	}
	st, err := Open(dir, j.spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CompareAndSwap("", j.entries, head); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	reject(j.spec, link, head, ErrInvalid)
	other := j.spec
	other.Policy = nex.Hash("other")
	reject(other, dir, head, ErrInvalid)
	reject(j.spec, dir, "", ErrStale)
	for range 2 {
		entries, s, err := j.spec.ReadSnapshot(dir, head)
		if err != nil || !reflect.DeepEqual(entries, j.entries) || !reflect.DeepEqual(s, j.state()) {
			t.Fatalf("snapshot inconsistent with full replay: %v", err)
		}
		entries[0].Node.Signature[0] ^= 1
		delete(s.Duties, head)
	}
}

func TestApplySuffixRetriesAndAtomicFailure(t *testing.T) {
	j := newJournal(t)
	first := j.add(0, start(4))
	second := j.add(0, peer(Delegate, first, j.ids[1]))
	third := j.add(1, act(Accept, first))
	last := j.add(1, proof(Deliver, first, "result"))
	st, err := Open(t.TempDir(), j.spec)
	if err != nil {
		t.Fatal(err)
	}
	ledger := j.spec.ID()
	if err := st.ApplySuffix(ledger, "", second, j.entries[:2]); err != nil {
		t.Fatal(err)
	}
	bad := slices.Clone(j.entries[1:])
	bad[0].Action.Peer = j.ids[2] // Same node ID, different action.
	tail := slices.Clone(j.entries[2:])
	tail[1].Action.Evidence = nex.Hash("wrong")
	for _, tc := range []struct {
		ledger, base, head string
		entries            []Entry
		want               error
	}{
		{nex.Hash("other"), second, last, j.entries[2:], ErrInvalid},
		{ledger, second, last, nil, ErrInvalid},
		{ledger, third, last, j.entries[3:], ErrStale},
		{ledger, "", first, j.entries[:1], ErrStale},
		{ledger, first, last, j.entries[2:], ErrStale},
		{ledger, second, third, j.entries[2:], ErrStale},
		{ledger, first, last, bad, ErrInvalid},
		{ledger, second, last, tail, ErrInvalid},
		{ledger, second, last, make([]Entry, decision.MaxNodes), decision.ErrLimit},
	} {
		if err := st.ApplySuffix(tc.ledger, tc.base, tc.head, tc.entries); !errors.Is(err, tc.want) {
			t.Fatalf("got %v, want %v", err, tc.want)
		}
	}
	if entries, h, err := st.Load(); err != nil || h != second || !reflect.DeepEqual(entries, j.entries[:2]) {
		t.Fatal("partial failure advanced journal", err)
	}
	for range 2 {
		if err := st.ApplySuffix(ledger, first, last, j.entries[1:]); err != nil {
			t.Fatal(err)
		}
	}
	if entries, s, err := j.spec.ReadSnapshot(st.dir, last); err != nil || !reflect.DeepEqual(entries, j.entries) || !reflect.DeepEqual(s, j.state()) {
		t.Fatal("overlap or retry changed replay", err)
	}
}

func TestApplySuffixCompetingBranches(t *testing.T) {
	j := newJournal(t)
	st, err := Open(t.TempDir(), j.spec)
	if err != nil {
		t.Fatal(err)
	}
	var branches [2]Entry
	for i := range branches {
		branches[i], err = Sign(j.spec, nil, "", j.keys[i], start(i+1))
		if err != nil {
			t.Fatal(err)
		}
	}
	results := make(chan error, 2)
	for _, e := range branches {
		go func() { results <- st.ApplySuffix(j.spec.ID(), "", e.ID(), []Entry{e}) }()
	}
	a, b := <-results, <-results
	if !(a == nil && errors.Is(b, ErrStale) || b == nil && errors.Is(a, ErrStale)) {
		t.Fatalf("expected one winner: %v, %v", a, b)
	}
}

func TestStoreRestartAndFork(t *testing.T) {
	j := newJournal(t)
	dir := filepath.Join(t.TempDir(), "replica")
	open := func() *Store {
		t.Helper()
		store, err := Open(dir, j.spec)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	one, two := open(), open()
	first, err := one.Append("", j.keys[0], start(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = two.Append("", j.keys[1], start(3)); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	j.add(1, start(2))
	j.add(1, start(3))
	if err = two.CompareAndSwap(first.ID(), j.entries, j.head); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	entries, h, err := two.Load()
	if err != nil || h != first.ID() || len(entries) != 1 {
		t.Fatal(h, err)
	}
	if err = two.CompareAndSwap(h, entries, h); err != nil {
		t.Fatal(err)
	}
	second, err := Sign(j.spec, entries, h, j.keys[0], peer(Delegate, h, j.ids[1]))
	if err != nil {
		t.Fatal(err)
	}
	updated := append(entries, second)
	if err = one.CompareAndSwap(h, updated, second.ID()); err != nil {
		t.Fatal(err)
	}
	if err = two.CompareAndSwap(second.ID(), entries, h); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	updated[0].Node.Signature[0] ^= 1
	if err = two.CompareAndSwap(second.ID(), updated, second.ID()); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, head, err := open().Load(); err != nil || head != second.ID() {
		t.Fatal(head, err)
	}
	other := j.spec
	other.Policy = nex.Hash("changed")
	if _, err = Open(dir, other); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err = os.WriteFile(one.path(), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, j.spec); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err = one.Append(second.ID(), j.keys[1], act(Accept, h)); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestOnlyOneLocalWriterWins(t *testing.T) {
	j := newJournal(t)
	dir := t.TempDir()
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := range cap(results) {
		wg.Go(func() {
			st, err := Open(dir, j.spec)
			if err == nil {
				_, err = st.Append("", j.keys[0], start(i+1))
			}
			results <- err
		})
	}
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		} else if !errors.Is(err, ErrStale) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("%d concurrent writers won", wins)
	}
}

func TestStoreRejectsForeignDirectoryAndLinks(t *testing.T) {
	j := newJournal(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "foreign"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, j.spec); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link, j.spec); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

// Compare one pinned read with the former Open + Load + Verify sequence.
// Build a signed history once, outside the measurements.
func BenchmarkPinnedSnapshot(b *testing.B) {
	key, err := nex.NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	pub, err := key.Public()
	if err != nil {
		b.Fatal(err)
	}
	spec := Spec{Policy: nex.Hash("policy"), Nonce: nex.Hash("benchmark"), Members: []nex.Public{pub}}
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			dir := b.TempDir()
			st, err := Open(dir, spec)
			if err != nil {
				b.Fatal(err)
			}
			r, err := begin(spec)
			if err != nil {
				b.Fatal(err)
			}
			entries := make([]Entry, n)
			for i := range entries {
				a := Action{Kind: Originate, Priority: 1, Terms: nex.Hash(i)}
				node, err := decision.Sign(key, r.record(pub.ID(), a))
				if err != nil {
					b.Fatal(err)
				}
				entries[i] = Entry{Action: a, Node: node}
				if err := r.add(entries[i]); err != nil {
					b.Fatal(err)
				}
			}
			if err := st.CompareAndSwap("", entries, r.Head); err != nil {
				b.Fatal(err)
			}
			b.Run("OpenLoadVerify", func(b *testing.B) {
				for b.Loop() {
					src, err := Open(dir, spec)
					if err != nil {
						b.Fatal(err)
					}
					got, head, err := src.Load()
					if err != nil || head != r.Head {
						b.Fatal("load", err)
					}
					if _, err := Verify(spec, got, head); err != nil {
						b.Fatal(err)
					}
				}
			})
			b.Run("ReadSnapshot", func(b *testing.B) {
				for b.Loop() {
					if _, _, err := spec.ReadSnapshot(dir, r.Head); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
