package olm

import (
	"context"
	"net"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/network"
	"github.com/fosrl/newt/util"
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
//
// The physical default route is not always the way to an exit node: another
// VPN can take that traffic with a policy rule or a more specific route, and
// the pin would then cut the client off. On Linux it is dropped in that case
// (see followExitNodeRoutes) and the routing table decides.

// pinToPhysicalInterface pins conn to the current physical default-route
// interface(s). Errors are logged; the socket is left as it was.
func (o *Olm) pinToPhysicalInterface(conn *net.UDPConn, tunnelIface string) {
	if !physicalBindSupported || conn == nil {
		return
	}

	// A zero index (no physical default route for that family, e.g.
	// offline) clears the pin so the routing table decides; the next route
	// change re-pins.
	pin := physicalDefaultInterfaces(tunnelIface)

	o.physicalBindMu.Lock()
	var exitNodes []net.IP
	for _, addrs := range o.physicalBindExitNodes {
		exitNodes = append(exitNodes, addrs...)
	}
	o.physicalBindMu.Unlock()
	pin = followExitNodeRoutes(pin, tunnelIface, exitNodes)

	if err := bindSocketToInterface(conn, pin); err != nil {
		logger.Warn("Failed to pin UDP socket to physical interface (IPv4 index %d, IPv6 index %d): %v", pin.v4, pin.v6, err)
		return
	}

	o.physicalBindMu.Lock()
	changed := o.physicalBindPin != pin
	o.physicalBindPin = pin
	o.physicalBindMu.Unlock()

	if changed {
		logger.Info("Pinned UDP socket to physical interface (IPv4 index %d, IPv6 index %d; 0 = follow routing table)", pin.v4, pin.v6)
	}
}

// pinForExitNodes tells the pin which exit nodes the socket has to reach, and
// checks it again. Call it before anything is sent to them. The addresses are
// kept for the watcher, so that a route change needs no DNS lookup.
func (o *Olm) pinForExitNodes(endpoints []string) {
	if !physicalBindChecksExitNodes || o.sharedBind == nil {
		return
	}

	o.physicalBindMu.Lock()
	known := o.physicalBindExitNodes
	o.physicalBindMu.Unlock()

	exitNodes := make(map[string][]net.IP, len(endpoints))
	for _, endpoint := range endpoints {
		hosts, err := util.ResolveDomainAllUpstream(endpoint, o.tunnelConfig.PublicDNS)
		if err != nil {
			// Keep what is known, e.g. while the network is down.
			logger.Debug("Failed to resolve exit node %s for the UDP socket pin: %v", endpoint, err)
			exitNodes[endpoint] = known[endpoint]
			continue
		}
		for _, host := range hosts {
			if ip := net.ParseIP(host); ip != nil {
				exitNodes[endpoint] = append(exitNodes[endpoint], ip)
			}
		}
	}

	o.physicalBindMu.Lock()
	o.physicalBindExitNodes = exitNodes
	o.physicalBindMu.Unlock()

	o.pinToPhysicalInterface(o.sharedBind.GetUDPConn(), o.tunnelConfig.InterfaceName)
}

// startPhysicalBindWatcher re-pins sb's socket whenever the routing table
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
		o.pinToPhysicalInterface(sb.GetUDPConn(), tunnelIface)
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
	o.physicalBindExitNodes = nil
}

// interfacePin is the interface index the socket sends IPv4 and IPv6
// packets through. 0 means unpinned for that family.
type interfacePin struct {
	v4, v6 uint32
}
