# Direct IPv6 for Windows clients

Status: not started. It builds on direct IPv6 for the other platforms, see `direct-connections.md`.

## Problem

olm finds its public IPv6 endpoint, asks the site to punch it, and connects over IPv6. On Windows none of that runs, because the shared UDP socket is opened as `udp4` (`sharedBindNetwork` in `olm/olm/address_family.go`). `SharedBind.SupportsIPv6()` is false there, so `PublicIPv6Endpoint` returns nothing and olm sends no IPv6 endpoint.

It is `udp4` because of olm#134. With another VPN's adapter active, a dual-stack socket sending to an IPv4 destination can be given that adapter's IPv6 address as its source, and Windows rejects the send with WSAEINVAL. The fix has to keep IPv4 traffic on a socket that is IPv4 only.

Newt opens a dual-stack socket on Windows, so this is only about olm.

## Design

Keep the `udp4` socket as it is and add an optional second one that is `udp6` with IPV6_V6ONLY. Go sets V6ONLY itself for `net.ListenUDP("udp6", ...)`.

### newt/bind/shared_bind.go

1. Add `udpConn6 *net.UDPConn` and `SetIPv6Conn(conn *net.UDPConn) error`. nil means no second socket, which is the case on every other platform, so nothing changes for them.
2. Sending: `WriteToUDP`, `Send` and the test reply in `handleMagicPacket` pick the socket by destination. IPv6 that isn't IPv4-mapped goes to `udpConn6` if it is set, everything else to `udpConn`. Put this in one helper, `connFor(addr netip.Addr)`. `physicalDest` (NAT64) must run first, because it turns an IPv4 destination into an IPv6 one.
3. Receiving: `Open` returns one more ReceiveFunc that reads `udpConn6`. It has to be returned even when no second socket is set yet, and wait for one, since WireGuard only asks for the functions once.
4. `SupportsIPv6` returns true if `udpConn6` is set.
5. `GetPort` stays the IPv4 port. Add `IPv6Port()` and use it in `PublicIPv6Endpoint`, whose fallback uses `GetPort()` now. Try to bind both sockets to the same port number, but don't depend on it.
6. `CloseSocket`, `Rebind`, `closeConnection` and the `rebinding` flag have to cover both sockets. A failure to open the IPv6 socket is logged and must never fail the IPv4 one.

### olm

1. `initTunnelInfo` and `RebindSocket` (`olm/olm.go`): on Windows, also open the `udp6` socket if the host has an IPv6 route (`util.HasRoute(routeProbeIPv6)`), then call `SetIPv6Conn`. When a network change adds or removes IPv6, open or close it. `refreshEndpointFamiliesIfChanged` already notices that change.
2. Pinning (`olm/physical_bind_windows.go`):
   - `physicalDefaultInterfaces` returns only a `v4` index. Fill in `v6` from `GetIPForwardTable2(AF_INET6)`, using the same lowest metric rule and skipping the tunnel.
   - `bindSocketToInterface` sets IP_UNICAST_IF. Set IPV6_UNICAST_IF (option 31, level IPPROTO_IPV6) on the second socket. IP_UNICAST_IF takes the index in network byte order, IPV6_UNICAST_IF in host byte order.
   - Without the pin, IPv6 packets loop into the tunnel in gateway mode.
3. If `physicalDefaultInterfaces` finds no IPv6 route outside the tunnel, don't open the socket.

### Address preference

`demoteTranslatedIPv4` in `newt/util/route.go` is off on Windows because olm couldn't send IPv6. Leave it off in the first version, so exit node and relay traffic stays on IPv4 as now. Turning it on would let IPv6-only Windows hosts use an exit node's AAAA record. Do that as a separate change once this has been in use for a while.

## Compatibility

No protocol or server changes. A Windows client starts sending the `endpoints` field in `olm/wg/punch`, as the others do.

## Tests

Unit tests on any OS, by giving a SharedBind a `udp4` and a `udp6` socket:
- an IPv4 destination never uses the IPv6 socket, and the other way around
- packets and test replies arrive on both, and replies leave from the socket the request came in on
- a rebind keeps both receive functions alive, also when the new network has no IPv6
- closing with a rebind in progress doesn't hang

On a Windows machine:
- the olm#134 setup: another VPN connected, IPv4 punching and relaying still work
- direct IPv6 to a site whose firewall is stateful
- gateway mode with IPv6: WireGuard packets leave through the physical adapter
- Wi-Fi to Ethernet, and to a network without IPv6
- the service running the client can open both sockets, and Windows Firewall lets the replies in
