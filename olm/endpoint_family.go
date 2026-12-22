package olm

import (
	"bufio"
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/util"
	"github.com/fosrl/olm/peers"
)

// endpointFamilyCheckInterval is how often the endpoint family watcher checks
// whether the host's address families changed. Each check is two route
// lookups (no packets).
const endpointFamilyCheckInterval = 10 * time.Second

// Exit node addresses are picked by route (util.ResolveDomain): native IPv4
// when the host has it, otherwise IPv6, with IPv4 through a carrier's CLAT
// ranked below native IPv6. Once a network change takes the picked family
// away (e.g. a phone that connected over IPv6-only cellular joins an
// IPv4-only Wi-Fi network), the WireGuard endpoint and hole punches would
// keep using an address that can no longer be reached. The watcher and
// RebindSocket call refreshEndpointFamilies to pick again.

// startEndpointFamilyWatcher polls util.RouteFamilies and refreshes endpoint
// addresses when it changes. Not on iOS: the app calls RebindSocket on every
// change of interface or address family (which refreshes too), and a timer
// there costs battery. Stopped by stopEndpointFamilyWatcher.
func (o *Olm) startEndpointFamilyWatcher() {
	if runtime.GOOS == "ios" {
		return
	}

	o.endpointFamilyMu.Lock()
	if o.endpointFamilyCancel != nil {
		o.endpointFamilyCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.endpointFamilyCancel = cancel
	o.lastFamilies = util.RouteFamilies()
	o.endpointFamilyMu.Unlock()

	go func() {
		ticker := time.NewTicker(endpointFamilyCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				o.refreshEndpointFamiliesIfChanged()
			}
		}
	}()
}

// stopEndpointFamilyWatcher reverses startEndpointFamilyWatcher.
func (o *Olm) stopEndpointFamilyWatcher() {
	o.endpointFamilyMu.Lock()
	defer o.endpointFamilyMu.Unlock()
	if o.endpointFamilyCancel != nil {
		o.endpointFamilyCancel()
		o.endpointFamilyCancel = nil
	}
}

// refreshEndpointFamiliesIfChanged refreshes endpoint addresses if the host's
// address families changed since the last check or refresh.
func (o *Olm) refreshEndpointFamiliesIfChanged() {
	families := util.RouteFamilies()

	o.endpointFamilyMu.Lock()
	changed := families != o.lastFamilies
	previous := o.lastFamilies
	o.endpointFamilyMu.Unlock()

	if !changed {
		return
	}
	logger.Info("Network address families changed (%+v -> %+v), picking exit node addresses again", previous, families)
	o.refreshEndpointFamilies()
}

// refreshEndpointFamilies resolves every exit node again and moves anything
// using one of its addresses to the address the host should use now: the
// hole punches, the exit node peer, and site peers relayed through it. An
// endpoint that isn't one of an exit node's addresses (a direct or local
// site endpoint) is left alone, and nothing changes for an exit node that
// has addresses in only one family.
func (o *Olm) refreshEndpointFamilies() {
	o.endpointFamilyMu.Lock()
	o.lastFamilies = util.RouteFamilies()
	o.endpointFamilyMu.Unlock()

	o.endpointRefreshMu.Lock()
	defer o.endpointRefreshMu.Unlock()

	if !o.tunnelRunning {
		return
	}

	if hpm := o.holePunchManager; hpm != nil {
		hpm.RefreshAddresses()
	}

	o.refreshExitNodePeerEndpoint()
	o.refreshRelayedPeerEndpoints()
}

// refreshExitNodePeerEndpoint moves the exit node peer to the address
// util.ResolveDomain picks now, if that changed since connectExitNode.
func (o *Olm) refreshExitNodePeerEndpoint() {
	o.exitNodeMu.Lock()
	defer o.exitNodeMu.Unlock()

	dev := o.dev
	if o.exitNode == nil || o.exitNodeResolvedEndpoint == "" || dev == nil {
		return
	}

	relayPort := o.exitNode.RelayPort
	if relayPort == 0 {
		relayPort = 21820
	}
	resolved, err := util.ResolveDomain(util.WithDefaultPort(o.exitNode.Endpoint, int(relayPort)))
	if err != nil {
		logger.Warn("Failed to resolve exit node endpoint %s again: %v", o.exitNode.Endpoint, err)
		return
	}
	previous := o.exitNodeResolvedEndpoint
	if resolved == previous {
		return
	}

	publicKeyHex, err := peers.KeyToHex(o.exitNode.PublicKey)
	if err != nil {
		logger.Warn("Cannot move exit node peer: %v", err)
		return
	}

	pm := o.getPeerManager()
	// Bypass the new address before using it, then drop the old one.
	if pm != nil {
		pm.AddGatewayBypassEndpoint(resolved)
	}
	if err := dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", publicKeyHex, resolved)); err != nil {
		logger.Error("Failed to move exit node peer to %s: %v", resolved, err)
		return
	}
	if pm != nil {
		pm.RemoveGatewayBypassEndpoint(previous)
	}
	o.exitNodeResolvedEndpoint = resolved
	logger.Info("Moved exit node peer from %s to %s", previous, resolved)
}

// refreshRelayedPeerEndpoints moves each relayed site peer whose WireGuard
// endpoint is one of an exit node's addresses to the address the host should
// use for that exit node now.
func (o *Olm) refreshRelayedPeerEndpoints() {
	pm := o.getPeerManager()
	hpm := o.holePunchManager
	dev := o.dev
	if pm == nil || hpm == nil || dev == nil {
		return
	}
	monitor := pm.GetPeerMonitor()
	if monitor == nil {
		return
	}

	// Relays are the exit nodes the client hole punches to. Map each of an
	// exit node's addresses to the one to use now.
	preferred := make(map[netip.Addr]netip.Addr)
	for _, exitNode := range hpm.GetExitNodes() {
		addrs, err := util.ResolveDomainAllUpstream(exitNode.Endpoint, o.tunnelConfig.PublicDNS)
		if err != nil || len(addrs) < 2 {
			continue
		}
		first, err := parseEndpointAddr(addrs[0])
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if addr, err := parseEndpointAddr(a); err == nil {
				preferred[addr] = first
			}
		}
	}
	if len(preferred) == 0 {
		return
	}

	ipc, err := dev.IpcGet()
	if err != nil {
		logger.Warn("Failed to read WireGuard peers: %v", err)
		return
	}
	endpoints := parseIpcEndpoints(ipc)

	for _, peer := range pm.GetAllPeers() {
		if peer.ActiveLocalEndpoint != "" || !monitor.IsPeerRelayed(peer.SiteId) {
			continue
		}
		keyHex, err := peers.KeyToHex(peer.PublicKey)
		if err != nil {
			continue
		}
		current, ok := endpoints[keyHex]
		if !ok {
			continue
		}
		want, ok := preferred[current.Addr()]
		if !ok || want == current.Addr() {
			continue
		}
		logger.Info("Moving relayed site %d from %s to %s", peer.SiteId, current, netip.AddrPortFrom(want, current.Port()))
		pm.RelayPeer(peer.SiteId, want.String(), current.Port())
	}
}

// parseEndpointAddr parses "ip", "ip:port" or "[ip]:port" to its address.
func parseEndpointAddr(s string) (netip.Addr, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), nil
	}
	addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

// parseIpcEndpoints maps each peer's public key (hex, as the UAPI writes it)
// to its endpoint, from the output of a WireGuard device's IpcGet.
func parseIpcEndpoints(ipc string) map[string]netip.AddrPort {
	endpoints := make(map[string]netip.AddrPort)
	var key string
	scanner := bufio.NewScanner(strings.NewReader(ipc))
	for scanner.Scan() {
		name, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch name {
		case "public_key":
			key = value
		case "endpoint":
			if key == "" {
				continue
			}
			if ap, err := netip.ParseAddrPort(value); err == nil {
				endpoints[key] = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			}
		}
	}
	return endpoints
}
