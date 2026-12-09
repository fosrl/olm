package dns

import (
	"syscall"

	"github.com/fosrl/newt/logger"
	"golang.org/x/sys/unix"
)

// bindToInterface binds the socket to iface with SO_BINDTODEVICE, so the
// kernel only considers routes through iface. A failure (missing
// CAP_NET_RAW) is logged and leaves the socket unbound.
func bindToInterface(c syscall.RawConn, iface, _ string) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
	}); err != nil {
		return err
	}
	if sockErr != nil {
		logger.Debug("Could not bind local DNS query to %s, sending unbound: %v", iface, sockErr)
	}
	return nil
}
