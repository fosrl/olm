//go:build linux

package olm

import (
	"encoding/binary"
	"net"
	"runtime"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Android hosts olm in a VpnService, which keeps the app's own sockets out
// of the tunnel by itself (protect()), and netlink route dumps are blocked
// for apps there, so only pin on desktop Linux.
var physicalBindSupported = runtime.GOOS != "android"

// physicalDefaultInterfaces returns, per address family, the interface the
// main routing table would send internet traffic through without the
// tunnel: the lowest-priority default route on an up interface other than
// tunnelIface. olm's gateway mode uses 0.0.0.0/1 + 128.0.0.0/1 rather than
// a literal default route, so skipping the tunnel is only a safeguard.
func physicalDefaultInterfaces(tunnelIface string) interfacePin {
	tunnelIndex := 0
	if tunnelIface != "" {
		if link, err := netlink.LinkByName(tunnelIface); err == nil {
			tunnelIndex = link.Attrs().Index
		}
	}
	return interfacePin{
		v4: defaultRouteInterface(netlink.FAMILY_V4, tunnelIndex),
		v6: defaultRouteInterface(netlink.FAMILY_V6, tunnelIndex),
	}
}

func defaultRouteInterface(family, tunnelIndex int) uint32 {
	routes, err := netlink.RouteList(nil, family)
	if err != nil {
		return 0
	}

	best := 0
	bestPriority := 0
	for _, r := range routes {
		if r.Type != unix.RTN_UNICAST {
			continue
		}
		if r.Dst != nil {
			if ones, _ := r.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		linkIndex := r.LinkIndex
		if linkIndex == 0 && len(r.MultiPath) > 0 {
			linkIndex = r.MultiPath[0].LinkIndex
		}
		if linkIndex == 0 || linkIndex == tunnelIndex {
			continue
		}
		link, err := netlink.LinkByIndex(linkIndex)
		if err != nil || link.Attrs().Flags&net.FlagUp == 0 {
			continue
		}
		if best == 0 || r.Priority < bestPriority {
			best, bestPriority = linkIndex, r.Priority
		}
	}
	return uint32(best)
}

// bindSocketToInterface sets IP_UNICAST_IF and IPV6_UNICAST_IF on conn so
// its packets leave through the given interfaces, using only their routes.
// Unlike SO_BINDTODEVICE this only affects sending (replies arriving on
// another interface are still received) and needs no capability. Index 0
// clears the pin for that family. The shared socket is dual-stack, and
// IPv4-mapped destinations use the IPv4 setting.
func bindSocketToInterface(conn *net.UDPConn, pin interfacePin) error {
	rc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		// Both options take the index in network byte order.
		if e := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_UNICAST_IF, networkOrder(pin.v4)); e != nil {
			sockErr = e
		}
		if e := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_IF, networkOrder(pin.v6)); e != nil && sockErr == nil {
			// An IPv4-only socket (IPv6 disabled) rejects IPV6_UNICAST_IF.
			if pin.v6 != 0 {
				sockErr = e
			}
		}
	}); err != nil {
		return err
	}
	return sockErr
}

func networkOrder(index uint32) int {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], index)
	return int(binary.NativeEndian.Uint32(b[:]))
}
