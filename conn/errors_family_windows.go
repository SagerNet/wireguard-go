package conn

import (
	"errors"

	"golang.org/x/sys/windows"
)

const errAddrInUse = windows.WSAEADDRINUSE

// IP_UNICAST_IF and IPV6_UNICAST_IF fail with WSAEINVAL when the address family is disabled on the interface.
func isFamilyUnavailable(err error) bool {
	return errors.Is(err, windows.WSAEAFNOSUPPORT) || errors.Is(err, windows.WSAEINVAL)
}
