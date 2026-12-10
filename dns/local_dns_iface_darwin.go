package dns

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

var interfaceBindings = []interfaceBinding{
	{name: "IP_BOUND_IF", bind: bindBoundIf},
}

// bindBoundIf sets IP_BOUND_IF (IPV6_BOUND_IF for IPv6) to iface, so the
// kernel only considers routes through iface.
func bindBoundIf(c syscall.RawConn, iface, address string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	level, opt := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if isIPv6Address(address) {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), level, opt, ifi.Index)
	}); err != nil {
		return err
	}
	return sockErr
}
