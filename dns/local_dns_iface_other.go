//go:build !linux

package dns

import "syscall"

// bindToInterface leaves the socket unbound on this platform.
func bindToInterface(c syscall.RawConn, iface string) error {
	return nil
}
