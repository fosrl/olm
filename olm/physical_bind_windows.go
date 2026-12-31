//go:build windows

package olm

import (
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const physicalBindSupported = true

// From ws2ipdef.h.
const (
	ipUnicastIf   = 31 // IP_UNICAST_IF
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF
)

// physicalDefaultInterfaces returns the physical default-route interface for
// IPv4 and for IPv6.
func physicalDefaultInterfaces(tunnelIface string) interfacePin {
	var pin interfacePin
	pin.v4, _ = physicalDefaultInterfaceIndex(windows.AF_INET, tunnelIface)
	pin.v6, _ = physicalDefaultInterfaceIndex(windows.AF_INET6, tunnelIface)
	return pin
}

// physicalDefaultInterfaceIndex returns the index of the interface Windows
// would send internet traffic of family through without the tunnel: the
// default route with the lowest effective metric (route + interface metric) on a
// connected interface other than tunnelIface. The tunnel never installs a
// literal default route (gateway mode uses two /1 routes per family), so
// skipping it is only a safeguard.
func physicalDefaultInterfaceIndex(family winipcfg.AddressFamily, tunnelIface string) (uint32, bool) {
	routes, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return 0, false
	}

	var tunnelIndex uint32
	if tunnelIface != "" {
		if ifi, err := net.InterfaceByName(tunnelIface); err == nil {
			tunnelIndex = uint32(ifi.Index)
		}
	}

	var best uint32
	var bestMetric uint32
	found := false
	for i := range routes {
		route := &routes[i]
		if route.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		if tunnelIndex != 0 && route.InterfaceIndex == tunnelIndex {
			continue
		}
		iface, err := route.InterfaceLUID.IPInterface(family)
		if err != nil || !iface.Connected {
			continue
		}
		metric := route.Metric + iface.Metric
		if !found || metric < bestMetric {
			best, bestMetric, found = route.InterfaceIndex, metric, true
		}
	}
	return best, found
}

// bindSocketToInterface makes a socket's packets leave through the interface
// in pin for its family, using only that interface's routes. Index 0 clears
// that. Sockets have one family on Windows, ipv6 says which.
func bindSocketToInterface(rc syscall.RawConn, ipv6 bool, pin interfacePin) error {
	level, option, value := windows.IPPROTO_IPV6, ipv6UnicastIf, int(pin.v6)
	if !ipv6 {
		// Unlike IPV6_UNICAST_IF, IP_UNICAST_IF takes the index in network
		// byte order.
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], pin.v4)
		level, option, value = windows.IPPROTO_IP, ipUnicastIf, int(binary.NativeEndian.Uint32(b[:]))
	}

	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), level, option, value)
	}); err != nil {
		return err
	}
	return sockErr
}
