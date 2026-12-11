//go:build !darwin && !linux

package nex

import (
	"errors"
	"os"
)

var errStoreLockUnsupported = errors.New("nex: local durable store currently requires macOS/iOS or Linux")

func lockStoreFile(_ *os.File) error {
	return errStoreLockUnsupported
}

func lockStoreFileShared(_ *os.File) error {
	return errStoreLockUnsupported
}
