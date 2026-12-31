package monitor

import (
	"net"
	"net/netip"

	"github.com/fosrl/newt/util"
)

// IsLocalNetworkEndpoint reports whether a site's local endpoint is on this
// device's own network. The list of local endpoints also has public IPv6
// addresses and router mapped ports, and those are usually somewhere else on
// the internet. It is only for showing the type of connection.
func IsLocalNetworkEndpoint(endpoint string) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		// Android can refuse this. Public endpoints then count as not local.
		addrs = nil
	}
	return isLocalNetworkEndpoint(endpoint, addrs)
}

func isLocalNetworkEndpoint(endpoint string, ifaceAddrs []net.Addr) bool {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return false
	}
	addr := ap.Addr().Unmap().WithZone("")
	if !util.IsPublicIPv6(addr) && !util.IsPublicIPv4(addr) {
		return true
	}
	// Devices on the same network can have public addresses from one subnet,
	// which is normal with IPv6.
	for _, a := range ifaceAddrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.Contains(addr.AsSlice()) {
			return true
		}
	}
	return false
}
