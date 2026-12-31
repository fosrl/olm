//go:build !windows && !linux

package olm

import "syscall"

// physicalBindSupported is false here: the shared socket follows the
// routing table. macOS/iOS NetworkExtension keeps the provider's own
// sockets out of the tunnel by itself.
const physicalBindSupported = false

func physicalDefaultInterfaces(tunnelIface string) interfacePin {
	return interfacePin{}
}

func bindSocketToInterface(rc syscall.RawConn, ipv6 bool, pin interfacePin) error {
	return nil
}
