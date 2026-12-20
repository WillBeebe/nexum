//go:build darwin || linux

package portus

import (
	"errors"
	"os"
	"syscall"
)

// The lock belongs to the descriptor and drops automatically after a crash.
func lockPartial(root *os.Root, name string) (*os.File, error) {
	var f *os.File
	var err error
	for range 4 {
		f, err = root.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
		if !errors.Is(err, os.ErrNotExist) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	locked := false
	defer func() {
		if !locked {
			f.Close()
		}
	}()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st := info.Sys().(*syscall.Stat_t)
	entry, err := root.Lstat(name)
	if err != nil || !os.SameFile(info, entry) || info.Mode() != 0600 || st.Nlink != 1 || int(st.Uid) != geteuid() {
		return nil, errors.New("portus: unsafe partial file")
	}
	locked = true
	return f, nil
}

func openNoFollowNonBlock(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func statMeta(info os.FileInfo) (uid int, nlink uint64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return int(st.Uid), uint64(st.Nlink), true
}

// cleanStalePartial removes a distinct-inode stale partial file only after
// acquiring a non-blocking exclusive flock and re-verifying ownership, mode,
// link count, and identity. If another transfer holds the lock, it is left
// untouched.
func cleanStalePartial(root *os.Root, part string, destInfo os.FileInfo) {
	entry, err := root.Lstat(part)
	if err != nil || !entry.Mode().IsRegular() || os.SameFile(destInfo, entry) {
		return
	}
	pf, err := root.OpenFile(part, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer pf.Close()
	if err := syscall.Flock(int(pf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return
	}
	pfInfo, err := pf.Stat()
	if err != nil {
		return
	}
	uid, nlink, ok := statMeta(pfInfo)
	if !ok || !pfInfo.Mode().IsRegular() || pfInfo.Mode().Perm() != 0600 || nlink != 1 || uid != geteuid() {
		return
	}
	curEntry, err := root.Lstat(part)
	if err != nil || !os.SameFile(pfInfo, curEntry) || os.SameFile(destInfo, pfInfo) {
		return
	}
	_ = root.Remove(part)
}
