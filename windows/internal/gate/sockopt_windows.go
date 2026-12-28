//go:build windows

package gate

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// SO_EXCLUSIVEADDRUSE = ^SO_REUSEADDR = -5 on Windows, preventing local port hijacking on 127.0.0.1:17897.
const soExclusiveAddrUse = ^windows.SO_REUSEADDR

func applyExclusiveBindControl(network, address string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, soExclusiveAddrUse, 1)
	})
	if err != nil {
		return err
	}
	return sockErr
}
