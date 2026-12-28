//go:build !windows

package gate

import "syscall"

func applyExclusiveBindControl(network, address string, c syscall.RawConn) error {
	// Intentionally leave SO_REUSEADDR=0 / SO_REUSEPORT=0 for strict exclusive loopback bind.
	return nil
}
