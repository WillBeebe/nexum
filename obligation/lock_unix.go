//go:build darwin || linux

package obligation

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockDirectory(d *os.File) error {
	for {
		err := unix.Flock(int(d.Fd()), unix.LOCK_EX)
		if err != unix.EINTR {
			return err
		}
	}
}
