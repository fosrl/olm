package dns

import (
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// interfaceBindings tries IP_UNICAST_IF first: it steers egress through
// iface but, unlike SO_BINDTODEVICE, still accepts replies that arrive on
// another interface in the same subnet. Connected sockets honour it from
// Linux 6.1 (IPv4) and 6.2 (IPv6); older kernels ignore it, and
// dialLocalDNS then falls back to SO_BINDTODEVICE.
var interfaceBindings = []interfaceBinding{
	{name: "IP_UNICAST_IF", bind: bindUnicastIf},
	{name: "SO_BINDTODEVICE", bind: bindToDevice},
}

// bindUnicastIf sets IP_UNICAST_IF (IPV6_UNICAST_IF for IPv6) to iface.
func bindUnicastIf(c syscall.RawConn, iface, address string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	level, opt := unix.IPPROTO_IP, unix.IP_UNICAST_IF
	if isIPv6Address(address) {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_IF
	}
	// Linux takes the interface index in network byte order for both options.
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(ifi.Index))
	value := int(int32(binary.NativeEndian.Uint32(b[:])))
	return setsockopt(c, func(fd int) error {
		return unix.SetsockoptInt(fd, level, opt, value)
	})
}

// bindToDevice sets SO_BINDTODEVICE to iface, which needs CAP_NET_RAW
// before Linux 5.7.
func bindToDevice(c syscall.RawConn, iface, _ string) error {
	return setsockopt(c, func(fd int) error {
		return unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
	})
}

func setsockopt(c syscall.RawConn, set func(fd int) error) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) { sockErr = set(int(fd)) }); err != nil {
		return err
	}
	return sockErr
}
