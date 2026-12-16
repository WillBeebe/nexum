//go:build linux || darwin

package obligation

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/WillBeebe/nexum/v3/nex"
)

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
