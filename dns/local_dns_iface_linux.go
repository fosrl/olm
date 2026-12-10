package dns

import (
	"encoding/binary"
	"net"
	"syscall"

	"github.com/fosrl/newt/logger"
	"golang.org/x/sys/unix"
)

// bindToInterface binds the socket to iface with IP_UNICAST_IF
// (IPV6_UNICAST_IF for IPv6), so the kernel sends through iface regardless
// of more specific routes. Unlike SO_BINDTODEVICE it does not filter
// received packets, so a reply arriving on another interface in the same
// subnet still reaches the socket. A failure is logged and leaves the
// socket unbound. Connected sockets honour it from Linux 6.1 (IPv4) and
// 6.2 (IPv6); older kernels ignore it and follow the routing table.
func bindToInterface(c syscall.RawConn, iface, address string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		logger.Debug("Could not bind local DNS query to %s, sending unbound: %v", iface, err)
		return nil
	}
	level, opt := unix.IPPROTO_IP, unix.IP_UNICAST_IF
	if isIPv6Address(address) {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_UNICAST_IF
	}
	// Linux takes the interface index in network byte order for both options.
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(ifi.Index))
	value := int(int32(binary.NativeEndian.Uint32(b[:])))

	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), level, opt, value)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		logger.Debug("Could not bind local DNS query to %s, sending unbound: %v", iface, sockErr)
	}
	return nil
}
