//go:build !darwin && !linux

package portus

import (
	"errors"
	"os"
)

func lockPartial(*os.Root, string) (*os.File, error) {
	return nil, errors.New("portus: transfer requires Linux or macOS")
}

func openNoFollowNonBlock(*os.Root, string) (*os.File, error) {
	return nil, errors.New("portus: transfer requires Linux or macOS")
}

func statMeta(os.FileInfo) (int, uint64, bool) {
	return 0, 0, false
}

func cleanStalePartial(*os.Root, string, os.FileInfo) {}
