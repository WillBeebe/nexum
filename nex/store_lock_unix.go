//go:build darwin || linux

package nex

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockStoreFile(f *os.File) error {
	return flockStoreFile(f, unix.LOCK_EX)
}

func lockStoreFileShared(f *os.File) error {
	return flockStoreFile(f, unix.LOCK_SH)
}

func flockStoreFile(f *os.File, how int) error {
	for {
		err := unix.Flock(int(f.Fd()), how)
		if err != unix.EINTR {
			return err
		}
	}
}
