//go:build windows

package olm

import (
	"encoding/binary"
	"net"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const physicalBindSupported = true

const physicalBindChecksExitNodes = false

func followExitNodeRoutes(pin interfacePin, _ string, _ []net.IP) interfacePin {
	return pin
}

// IP_UNICAST_IF from ws2ipdef.h.
const ipUnicastIf = 31

// physicalDefaultInterfaces returns the IPv4 physical default-route
// interface. The shared socket is IPv4-only on Windows (see
// sharedBindNetwork), so IPv6 is never pinned.
func physicalDefaultInterfaces(tunnelIface string) interfacePin {
	index, _ := physicalDefaultInterfaceIndex(tunnelIface)
	return interfacePin{v4: index}
}

// physicalDefaultInterfaceIndex returns the index of the interface Windows
// would send internet traffic through without the tunnel: the 0.0.0.0/0
// route with the lowest effective metric (route + interface metric) on a
// connected interface other than tunnelIface. The tunnel never installs a
// literal 0.0.0.0/0 route (gateway mode uses 0.0.0.0/1 + 128.0.0.0/1), so
// skipping it is only a safeguard.
func physicalDefaultInterfaceIndex(tunnelIface string) (uint32, bool) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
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
		iface, err := route.InterfaceLUID.IPInterface(windows.AF_INET)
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

// bindSocketToInterface sets IP_UNICAST_IF on conn so its packets leave
// through the interface pin.v4, using only that interface's routes. Index 0
// clears it.
func bindSocketToInterface(conn *net.UDPConn, pin interfacePin) error {
	index := pin.v4
	rc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	// IP_UNICAST_IF takes the interface index in network byte order.
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], index)
	value := int(binary.NativeEndian.Uint32(b[:]))

	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, value)
	}); err != nil {
		return err
	}
	return sockErr
}
