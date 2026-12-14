package olm

import (
	"net"
	"runtime"

	"github.com/fosrl/newt/logger"
)

// Probe destinations for hasRoute. Connecting a UDP socket only looks up a
// route; nothing is sent.
var (
	routeProbeIPv4 = &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	routeProbeIPv6 = &net.UDPAddr{IP: net.ParseIP("2606:4700:4700::1111"), Port: 53}
)

// hasRoute reports whether this process can currently send to addr's address
// family, by connecting (not sending on) a UDP socket of that family.
func hasRoute(network string, addr *net.UDPAddr) bool {
	conn, err := net.DialUDP(network, nil, addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// sharedBindNetwork returns the network family to use for the shared UDP
// socket (WireGuard + hole punch traffic). Everywhere but Windows this is
// normally a real dual-stack "udp" wildcard bind, which is what lets the
// socket reach an exit node/site over IPv6 when that's the only family the
// network path has a route for (the tunnel payload itself is always IPv4 -
// see network.ConfigureInterface - but the transport reaching the
// server/site endpoint isn't restricted to IPv4).
//
// On Windows, a dual-stack wildcard bind is unreliable when another VPN's
// virtual adapter is also active: Windows can select that adapter's IPv6
// address as the implicit local address for a send to an IPv4 destination,
// which the OS then rejects outright (WSAEINVAL, "The requested address is
// not valid in its context"). RebindSocket already worked around this for
// its own bind by using "udp4" explicitly; do the same here for the initial
// bind so olm doesn't need a second VPN active to hit it. This does mean
// Windows can't reach an IPv6-only exit node/site, same trade-off
// RebindSocket already made. See https://github.com/fosrl/olm/issues/134.
//
// On macOS and iOS, inside a NetworkExtension packet tunnel provider, a
// dual-stack socket can't send to IPv4(-mapped) destinations at all when
// the network has no IPv6 route: every send fails with "no route to host",
// though the same socket works in a normal process (the CLI). So when the
// network has IPv4 but no IPv6, bind IPv4-only there. A dual-stack bind is
// kept whenever IPv6 is routable, which also covers IPv6-only networks.
// The family is re-checked on every
// RebindSocket, which the apps call on network changes.
// See https://github.com/fosrl/apple/issues/77.
func sharedBindNetwork() string {
	switch runtime.GOOS {
	case "windows":
		return "udp4"
	case "darwin", "ios":
		if hasRoute("udp4", routeProbeIPv4) && !hasRoute("udp6", routeProbeIPv6) {
			logger.Info("Network has IPv4 but no IPv6 route, binding the shared UDP socket IPv4-only")
			return "udp4"
		}
	}
	return "udp"
}
