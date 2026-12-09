package dns

import (
	"net"
	"syscall"

	"github.com/fosrl/newt/logger"
	"golang.org/x/sys/unix"
)

// bindToInterface binds the socket to iface with IP_BOUND_IF (IPV6_BOUND_IF
// for IPv6), so the kernel only considers routes through iface. A failure is
// logged and leaves the socket unbound.
func bindToInterface(c syscall.RawConn, iface, address string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		logger.Debug("Could not bind local DNS query to %s, sending unbound: %v", iface, err)
		return nil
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
	if sockErr != nil {
		logger.Debug("Could not bind local DNS query to %s, sending unbound: %v", iface, sockErr)
	}
	return nil
}
