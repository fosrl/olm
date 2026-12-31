package olm

import (
	"net"
	"net/netip"
	"runtime"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/nat64"
	"github.com/fosrl/newt/util"
)

// Probe destinations for util.HasRoute, which only looks up a route; nothing
// is sent.
var (
	routeProbeIPv4 = net.IPv4(1, 1, 1, 1)
	routeProbeIPv6 = net.ParseIP("2606:4700:4700::1111")
)

// sharedBindNetwork returns the network family to use for the shared UDP
// socket (WireGuard + hole punch traffic). Everywhere but Windows this is
// normally a real dual-stack "udp" wildcard bind, which is what lets the
// socket reach an exit node/site over IPv6 when that's the only family the
// network path has a route for (the tunnel payload itself is always IPv4 -
// see network.ConfigureInterface - but the transport reaching the
// server/site endpoint isn't restricted to IPv4).
//
// On Windows it is IPv4-only, and IPv6 has a socket of its own (addIPv6Socket).
// With another VPN's adapter active, Windows can pick that adapter's IPv6
// address as the source of a packet a dual-stack socket sends to an IPv4
// address, and then reject it. See bind.SeparateIPv6Socket and
// https://github.com/fosrl/olm/issues/134.
//
// On macOS and iOS, inside a NetworkExtension packet tunnel provider, a
// dual-stack socket can't send to IPv4(-mapped) destinations at all when
// the network has no IPv6 route: every send fails with "no route to host",
// though the same socket works in a normal process (the CLI). So when the
// network has IPv4 but no IPv6, bind IPv4-only there. A dual-stack bind is
// kept whenever IPv6 is routable, which also covers IPv6-only networks
// (NAT64, see package nat64). The family is re-checked on every
// RebindSocket, which the apps call on network changes.
// See https://github.com/fosrl/apple/issues/77.
func sharedBindNetwork() string {
	if bind.SeparateIPv6Socket {
		return "udp4"
	}
	switch runtime.GOOS {
	case "darwin", "ios":
		if util.HasRoute(routeProbeIPv4) && !util.HasRoute(routeProbeIPv6) {
			logger.Info("Network has IPv4 but no IPv6 route, binding the shared UDP socket IPv4-only")
			return "udp4"
		}
	}
	return "udp"
}

// addIPv6Socket gives sharedBind its IPv6 socket on Windows and does nothing
// elsewhere. It is also opened while the network has no IPv6, so that nothing
// has to happen when that changes.
func (o *Olm) addIPv6Socket(sharedBind *bind.SharedBind) {
	sharedBind.AddIPv6Socket(func(conn *net.UDPConn) {
		o.pinToPhysicalInterface(o.tunnelConfig.InterfaceName, conn)
	})
}

// SetNAT64Address tells olm the network's NAT64 prefix, given as the address
// the OS synthesized for 192.0.0.170 (RFC 7050), e.g. "64:ff9b::c000:aa". An
// empty string or a non-synthesized address (an IPv4 result on a network
// with IPv4) clears the prefix.
//
// With a prefix set, the shared UDP socket and the connection to the
// Pangolin server reach IPv4 addresses through their synthesized IPv6 form.
// Go's sockets never go through the OS's own synthesis (getaddrinfo), so on
// an IPv6-only network without this, every IPv4 destination - the server,
// exit nodes and sites - fails with "network is unreachable". Only Apple
// platforms call this, from the network extension, which runs getaddrinfo
// on every network change. See https://github.com/fosrl/apple/issues/88.
func SetNAT64Address(synthesized string) {
	var prefix netip.Prefix
	if synthesized != "" {
		if addr, err := netip.ParseAddr(synthesized); err == nil {
			prefix, _ = nat64.PrefixFromSynthesized(addr)
		} else {
			logger.Warn("Ignoring unparseable NAT64 address %q: %v", synthesized, err)
		}
	}

	if prefix == nat64.Current() {
		return
	}
	nat64.Set(prefix)
	if prefix.IsValid() {
		logger.Info("NAT64 prefix %s detected, IPv4 destinations will be reached through it", prefix)
	} else {
		logger.Info("No NAT64 prefix on this network")
	}
}
