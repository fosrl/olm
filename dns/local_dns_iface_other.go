//go:build !linux && !darwin && !windows

package dns

import "syscall"

// bindToInterface leaves the socket unbound on this platform.
func bindToInterface(c syscall.RawConn, iface, address string) error {
	return nil
}
