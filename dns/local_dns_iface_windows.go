package dns

import (
	"encoding/binary"
	"net"
	"syscall"

	"github.com/fosrl/newt/logger"
	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF from ws2ipdef.h.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

// bindToInterface binds the socket to iface with IP_UNICAST_IF
// (IPV6_UNICAST_IF for IPv6), so Windows sends through iface regardless of
// more specific routes. A failure is logged and leaves the socket unbound.
func bindToInterface(c syscall.RawConn, iface, address string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		logger.Debug("Could not bind local DNS query to %s, sending unbound: %v", iface, err)
		return nil
	}
	level, opt, value := windows.IPPROTO_IPV6, ipv6UnicastIf, ifi.Index
	if !isIPv6Address(address) {
		// IP_UNICAST_IF takes the IPv4 interface index in network byte order.
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(ifi.Index))
		level, opt, value = windows.IPPROTO_IP, ipUnicastIf, int(binary.NativeEndian.Uint32(b[:]))
	}
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), level, opt, value)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		logger.Debug("Could not bind local DNS query to %s, sending unbound: %v", iface, sockErr)
	}
	return nil
}
