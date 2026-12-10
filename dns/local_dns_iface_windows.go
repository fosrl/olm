package dns

import (
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF from ws2ipdef.h.
const (
	ipUnicastIf   = 31
	ipv6UnicastIf = 31
)

var interfaceBindings = []interfaceBinding{
	{name: "IP_UNICAST_IF", bind: bindUnicastIf},
}

// bindUnicastIf sets IP_UNICAST_IF (IPV6_UNICAST_IF for IPv6) to iface, so
// Windows sends through iface regardless of more specific routes.
func bindUnicastIf(c syscall.RawConn, iface, address string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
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
	return sockErr
}
