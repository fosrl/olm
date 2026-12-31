package olm

import (
	"context"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/network"
	"github.com/fosrl/newt/tcprelay"
)

// physicalBindReconcileInterval is how often the socket's interface pin is
// re-checked when no route change notification arrives, as a fallback.
const physicalBindReconcileInterval = 30 * time.Second

// The shared UDP socket carries the tunnel's own traffic: WireGuard
// packets, hole punches and local endpoint probes. None of it may be routed
// into the tunnel, but a resource CIDR routed through the tunnel can contain
// a site's local or public endpoint (e.g. a 172.16.0.0/16 resource with Newt
// at 172.16.2.118), and the OS would then send the probes into the tunnel
// they are trying to establish, so the site never connects locally.
//
// Where the platform supports it (physicalBindSupported), the socket is
// pinned to the interface carrying the physical default route, so its
// packets ignore routes on the tunnel interface. This only affects the
// socket: other traffic to those addresses still follows the tunnel routes.
// macOS/iOS NetworkExtension providers get this behaviour from the OS, and
// wireguard-windows does the same thing for its own socket.

// pinToPhysicalInterface pins conns to the current physical default-route
// interface(s). Errors are logged; the socket is left as it was. nil conns are
// skipped.
func (o *Olm) pinToPhysicalInterface(tunnelIface string, conns ...*net.UDPConn) {
	if !physicalBindSupported {
		return
	}

	// A zero index (no physical default route for that family, e.g.
	// offline) clears the pin so the routing table decides; the next route
	// change re-pins.
	pin := physicalDefaultInterfaces(tunnelIface)

	for _, conn := range conns {
		if conn == nil {
			continue
		}
		local, _ := conn.LocalAddr().(*net.UDPAddr)
		rc, err := conn.SyscallConn()
		if err == nil {
			err = bindSocketToInterface(rc, local != nil && local.IP.To4() == nil, pin)
		}
		if err != nil {
			logger.Warn("Failed to pin UDP socket %v to physical interface (IPv4 index %d, IPv6 index %d): %v", local, pin.v4, pin.v6, err)
			return
		}
	}

	o.physicalBindMu.Lock()
	changed := o.physicalBindPin != pin
	o.physicalBindPin = pin
	o.physicalBindMu.Unlock()

	if changed {
		logger.Info("Pinned UDP socket to physical interface (IPv4 index %d, IPv6 index %d; 0 = follow routing table)", pin.v4, pin.v6)
	}
}

// tcpRelayDialer opens the connections that replace the shared socket when UDP is
// blocked. Like that socket, they must stay out of the tunnel.
func (o *Olm) tcpRelayDialer(tunnelIface string) tcprelay.Dialer {
	if !physicalBindSupported {
		return tcprelay.Dialer{}
	}
	return tcprelay.Dialer{Control: func(network, _ string, rc syscall.RawConn) error {
		pin := physicalDefaultInterfaces(tunnelIface)
		ipv6 := strings.HasSuffix(network, "6")
		if ipv6 {
			pin.v4 = 0
		} else {
			pin.v6 = 0
		}
		if pin == (interfacePin{}) {
			return nil
		}
		if err := bindSocketToInterface(rc, ipv6, pin); err != nil {
			logger.Debug("Failed to pin %s socket to physical interface: %v", network, err)
		}
		return nil
	}}
}

// startPhysicalBindWatcher re-pins sb's sockets whenever the routing table
// changes (and periodically), so the pin follows network switches such as
// Wi-Fi to Ethernet. Stopped by stopPhysicalBindWatcher.
func (o *Olm) startPhysicalBindWatcher(sb *bind.SharedBind, tunnelIface string) {
	if !physicalBindSupported || sb == nil {
		return
	}

	o.physicalBindMu.Lock()
	if o.physicalBindCancel != nil {
		o.physicalBindCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.physicalBindCancel = cancel
	o.physicalBindMu.Unlock()

	reconcile := func() {
		if ctx.Err() != nil || sb.IsClosed() {
			return
		}
		o.pinToPhysicalInterface(tunnelIface, sb.GetUDPConn(), sb.GetIPv6Conn())
	}

	if err := network.WatchRouteChanges(ctx, reconcile); err != nil {
		logger.Warn("Failed to watch for route changes, UDP socket pin will only be re-checked every %v: %v", physicalBindReconcileInterval, err)
	}

	go func() {
		ticker := time.NewTicker(physicalBindReconcileInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				reconcile()
			}
		}
	}()
}

// stopPhysicalBindWatcher reverses startPhysicalBindWatcher.
func (o *Olm) stopPhysicalBindWatcher() {
	o.physicalBindMu.Lock()
	defer o.physicalBindMu.Unlock()
	if o.physicalBindCancel != nil {
		o.physicalBindCancel()
		o.physicalBindCancel = nil
	}
	o.physicalBindPin = interfacePin{}
}

// interfacePin is the interface index the socket sends IPv4 and IPv6
// packets through. 0 means unpinned for that family.
type interfacePin struct {
	v4, v6 uint32
}
