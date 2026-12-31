# olm - agent guide

olm is the Pangolin client. It shares packages with newt (`holepunch`, `bind`,
`util`, `network`), and talks to the Pangolin server over a websocket.

| Topic | File |
| --- | --- |
| Local endpoints, IPv6, hole punching, moving from relay to direct | `docs/direct-connections.md` |
| TCP to exit nodes when the network blocks UDP | `docs/tcp-relay.md` |
| Direct IPv6 on Windows (spec, not built yet) | `docs/windows-ipv6.md` |

New websocket messages have to be ignorable by older servers and sites, or gated on
the server version in `websocket/version.go`.
