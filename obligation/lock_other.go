//go:build !darwin && !linux

package obligation

import (
	"errors"
	"os"
)

func lockDirectory(_ *os.File) error {
	return errors.New("obligation: durable store requires Linux or macOS")
}
