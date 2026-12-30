//go:build !windows

package conn

import (
	"errors"
	"syscall"
)

const errAddrInUse = syscall.EADDRINUSE

func isFamilyUnavailable(err error) bool {
	return errors.Is(err, syscall.EAFNOSUPPORT)
}
