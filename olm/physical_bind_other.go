//go:build !windows && !linux

package olm

import "net"

// physicalBindSupported is false here: the shared socket follows the
// routing table. macOS/iOS NetworkExtension keeps the provider's own
// sockets out of the tunnel by itself.
const physicalBindSupported = false

func physicalDefaultInterfaces(tunnelIface string) interfacePin {
	return interfacePin{}
}

func bindSocketToInterface(conn *net.UDPConn, pin interfacePin) error {
	return nil
}
