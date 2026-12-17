package dns

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/fosrl/newt/logger"
	"github.com/miekg/dns"
)

// MatchDomain is one entry in the DNS proxy's match domains list: a wildcard
// pattern (see matchWildcard) and where to resolve the names it matches.
//
// Servers and Tunnel are optional. An entry without Servers sends its
// queries to the proxy's upstream servers (the primary and secondary
// upstream DNS servers). A nil Tunnel uses the proxy's tunnel DNS setting;
// true sends the queries through the WireGuard tunnel, false sends them over
// the host's network.
//
// In JSON an entry is either a string holding the pattern alone, the format
// older clients and servers use, or an object:
//
//	{"domain": "*.corp.internal", "servers": ["10.0.0.53"], "tunnel": true}
//
// Both forms can be mixed in one list.
type MatchDomain struct {
	Domain  string   `json:"domain"`
	Servers []string `json:"servers,omitempty"`
	Tunnel  *bool    `json:"tunnel,omitempty"`
}

// UnmarshalJSON accepts a bare pattern string as well as an object.
func (m *MatchDomain) UnmarshalJSON(data []byte) error {
	var domain string
	if err := json.Unmarshal(data, &domain); err == nil {
		*m = MatchDomain{Domain: domain}
		return nil
	}
	type object MatchDomain
	var o object
	if err := json.Unmarshal(data, &o); err != nil {
		return fmt.Errorf("a match domain must be a string or an object with a domain: %w", err)
	}
	*m = MatchDomain(o)
	return nil
}

// MarshalJSON writes an entry with no servers or tunnel setting as a bare
// string, so lists that don't route anywhere stay readable by older
// versions.
func (m MatchDomain) MarshalJSON() ([]byte, error) {
	if m.IsPlain() {
		return json.Marshal(m.Domain)
	}
	type object MatchDomain
	return json.Marshal(object(m))
}

// IsPlain reports whether the entry only names a pattern, as entries in the
// older string-only format do.
func (m MatchDomain) IsPlain() bool {
	return len(m.Servers) == 0 && m.Tunnel == nil
}

// String formats the entry for logs and olm's --show-config output.
func (m MatchDomain) String() string {
	if m.IsPlain() {
		return m.Domain
	}
	var b strings.Builder
	b.WriteString(m.Domain)
	if len(m.Servers) > 0 {
		b.WriteString(" -> ")
		b.WriteString(strings.Join(m.Servers, ","))
	} else {
		b.WriteString(" -> upstream")
	}
	if m.Tunnel != nil {
		if *m.Tunnel {
			b.WriteString(" (tunnel)")
		} else {
			b.WriteString(" (local)")
		}
	}
	return b.String()
}

// MatchDomainsFromStrings turns patterns in the older string-only format
// into entries that use the upstream servers and tunnel DNS setting.
func MatchDomainsFromStrings(patterns []string) []MatchDomain {
	if patterns == nil {
		return nil
	}
	out := make([]MatchDomain, 0, len(patterns))
	for _, p := range patterns {
		out = append(out, MatchDomain{Domain: p})
	}
	return out
}

// ParseMatchDomains parses match domains given as text, as in olm's
// --match-domains-dns flag and MATCH_DOMAINS_DNS environment variable: a JSON
// array (of strings, objects or both) when it starts with "[", otherwise
// comma-separated patterns.
func ParseMatchDomains(s string) ([]MatchDomain, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if strings.HasPrefix(s, "[") {
		var entries []MatchDomain
		if err := json.Unmarshal([]byte(s), &entries); err != nil {
			return nil, fmt.Errorf("invalid match domains JSON: %w", err)
		}
		return entries, nil
	}
	var entries []MatchDomain
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			entries = append(entries, MatchDomain{Domain: p})
		}
	}
	return entries, nil
}

// NormalizeDNSServer turns a DNS server given as an IP address, with or
// without a port, into "host:port" form, adding port 53 when none is given.
// Hostnames are refused: resolving them would need the DNS being configured.
func NormalizeDNSServer(server string) (string, error) {
	server = strings.TrimSpace(server)
	if addr, err := netip.ParseAddr(strings.Trim(server, "[]")); err == nil {
		return net.JoinHostPort(addr.String(), "53"), nil
	}
	if ap, err := netip.ParseAddrPort(server); err == nil {
		return ap.String(), nil
	}
	return "", fmt.Errorf("%q is not an IP address or IP:port", server)
}

// matchRoute is a MatchDomain prepared for lookups: the pattern lowercased
// and fully qualified, and the servers in "host:port" form.
type matchRoute struct {
	pattern string
	servers []string
	tunnel  *bool
}

// compileMatchDomains prepares entries for the proxy. Invalid servers are
// dropped with a warning. An entry whose servers are all invalid is dropped
// too, rather than sending names meant for a private server to the upstream
// servers.
func compileMatchDomains(entries []MatchDomain) []matchRoute {
	routes := make([]matchRoute, 0, len(entries))
	for _, e := range entries {
		domain := strings.TrimSpace(e.Domain)
		if domain == "" {
			continue
		}
		route := matchRoute{
			pattern: strings.ToLower(dns.Fqdn(domain)),
			tunnel:  e.Tunnel,
		}
		for _, s := range e.Servers {
			server, err := NormalizeDNSServer(s)
			if err != nil {
				logger.Warn("Ignoring DNS server for match domain %s: %v", domain, err)
				continue
			}
			route.servers = append(route.servers, server)
		}
		if len(e.Servers) > 0 && len(route.servers) == 0 {
			logger.Error("Ignoring match domain %s: none of its DNS servers is valid", domain)
			continue
		}
		routes = append(routes, route)
	}
	return routes
}

// DirectMatchDomainServers lists the servers of the entries that are queried
// over the host's network instead of the tunnel, in "host:port" form.
// tunnelDNS is the tunnel DNS setting that entries without their own use.
// Entries without servers are left out: they use the upstream servers.
func DirectMatchDomainServers(entries []MatchDomain, tunnelDNS bool) []string {
	var servers []string
	for _, e := range entries {
		tunnel := tunnelDNS
		if e.Tunnel != nil {
			tunnel = *e.Tunnel
		}
		if tunnel {
			continue
		}
		for _, s := range e.Servers {
			// Invalid servers are reported when the proxy loads the list.
			if server, err := NormalizeDNSServer(s); err == nil {
				servers = append(servers, server)
			}
		}
	}
	return servers
}

// routesUseTunnel reports whether any route sends its queries through the
// tunnel on its own setting, whatever the proxy's tunnel DNS setting is.
func routesUseTunnel(routes []matchRoute) bool {
	for _, r := range routes {
		if r.tunnel != nil && *r.tunnel {
			return true
		}
	}
	return false
}
