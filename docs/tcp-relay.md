# TCP relay

When the network blocks UDP, olm reaches exit nodes over TCP port 443. Hole punches
and all relayed WireGuard traffic go that way. The code is in newt's `holepunch`,
`bind` and `tcprelay` packages (`docs/tcp-relay.md` there), and the design in the
same file in the pangolin repo. Peers and the monitor don't notice: a relayed peer
keeps the exit node's relay port as its endpoint.

What olm adds:

- `tcpRelayDialer` in `olm/physical_bind.go` pins the connections to the physical
  interface, like the shared UDP socket.
- `udpBlocked` in the status API is true while any exit node is reached over TCP.
  Host apps should show a warning then. olm logs one.
- `--disable-tcp-relay`, `DISABLE_TCP_RELAY=true` or `"disableTcpRelay": true` turns
  it off.
