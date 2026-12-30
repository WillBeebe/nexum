//go:build darwin || linux

package obligation

import (
	"os"
	"syscall"
)

func lockDirectory(d *os.File) error {
	for {
		err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			return err
		}
	}
}
