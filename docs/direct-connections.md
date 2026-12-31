# Direct connections

How olm finds a direct path to a site and keeps looking for one while relayed. The
protocol, the server's part and the reasons for the design are in
`docs/direct-connections.md` in the pangolin repo. Read that first.

## Where the code is

| File | What it does |
| --- | --- |
| `peers/monitor/monitor.go` | Probes local endpoints (`checkLocalEndpoints`) and the hole punched one (`checkHolepunchEndpoints`), and decides on relaying |
| `peers/monitor/direct_upgrade.go` | Asks for punches, and probes sites while they punch |
| `peers/manager.go` | Changes the WireGuard peers and the gateway bypass routes |
| `olm/peer.go` | Handles `olm/wg/peer/punch` and `olm/wg/peer/local-endpoints` |
| `olm/connect.go` | Gives the monitor its IPv6 source, `PublicIPv6Endpoint` in newt's `holepunch/ipv6.go` |
| `olm/address_family.go` | Picks the address family of the shared socket, and opens the second one on Windows |
| `olm/physical_bind*.go` | Keeps the sockets' packets out of the tunnel |
| `websocket/version.go` | `SupportsPunch`: the server is 1.29.0 or later |

Public IPv6 addresses and router mapped ports are "local endpoints" in this code.
The name comes from when the list only had LAN addresses. The status API only sets
`isLocal` for the ones on the device's own network (`peers/monitor/local_network.go`),
so the apps show the others as direct.

## Punch schedule

Each site has a `directUpgrade`:

- The first punch comes 30s after the site was relayed. The wait doubles up to 5
  minutes, plus up to 20% so clients spread out.
- 3 probes in a row have to succeed before olm switches.
- If a direct connection is relayed again within 2 minutes, it counts as flapping.
  olm then stays on the relay for the current wait, and the wait doubles.
- A network change clears the history and punches again after 5s, which gives the
  server time to learn the new endpoint.
- Nothing is sent in low power mode or with hole punching turned off.
- At most `probeConcurrency` sites are punched per 5s tick, so that each can be
  probed while its site is still punching.

## IPv6

- Sites with a public IPv6 address in their list are punched even if they aren't
  relayed, because IPv6 is preferred to hole punched IPv4.
- olm's own IPv6 endpoint is looked up at most every 2 minutes, and only if a site
  could use it.
- `wakeDirectUpgrades` runs the check right after a site is added or gets a new
  address. Without it the first try would wait for the next tick.
- At most 4 IPv6 addresses per site are probed. The site lists its preferred
  source address first: it replies from that one, so a stateful firewall on this
  side drops the replies to probes sent to another.

## Windows

Windows has two sockets on the same port, one per address family. With another VPN's
adapter active, a dual-stack socket could send to an IPv4 address from that adapter's
IPv6 address, which Windows rejects (olm#134). newt does the same on Windows.

- `SharedBind` picks the socket by destination, see `bind/shared_bind.go` in newt.
- The IPv6 socket is also opened on a network without IPv6, so nothing has to happen
  when that changes. If it can't be opened, olm logs that and uses IPv4 only.
- Each socket is pinned to the interface with the default route of its family. Without
  that, IPv6 packets would go back into the tunnel in gateway mode. `IP_UNICAST_IF`
  takes the interface index in network byte order, `IPV6_UNICAST_IF` in host order.

Tested on Windows Server 2025, 2026-12-31: dual-stack and IPv6-only hosts as client and
as site, gateway mode, relaying over IPv6, a rebind, IPv6 going away and coming back,
and WireGuard for Windows as a second VPN. olm#134 itself could not be reproduced there.

## Losing an active local endpoint

After the first failed probe the interval goes back to the minimum, and after 3
olm falls back and tests the public endpoint at once. If the site's new list no
longer has the active endpoint, it is checked right away. In tests this took 7 to
10 seconds in total.

`RequestRelay` does nothing while a local endpoint is active. IPv6 can come up
while the first hole punch test is still failing, and that failure would
otherwise relay a working connection.

## Gateway mode

In gateway mode the default route points into the tunnel, so the endpoint in use
needs a bypass route. LAN addresses don't, public IPv6 and mapped addresses do.
Every change of the active local endpoint has to go through
`setActiveLocalEndpointLocked`, which moves the routes along.

## Tests

`peers/monitor/direct_upgrade_test.go` covers the schedule, flapping, which sites
are punched and the switch to IPv6.
