//go:build darwin || linux

package nex

import (
	"os"
	"syscall"
)

func lockStoreFile(f *os.File) error {
	return flockStoreFile(f, syscall.LOCK_EX)
}

func lockStoreFileShared(f *os.File) error {
	return flockStoreFile(f, syscall.LOCK_SH)
}

func flockStoreFile(f *os.File, how int) error {
	for {
		err := syscall.Flock(int(f.Fd()), how)
		if err != syscall.EINTR {
			return err
		}
	}
}
