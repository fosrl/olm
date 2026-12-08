package dns

import (
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/miekg/dns"
)

// hostInterface is an up, non-loopback host interface and the subnets
// directly attached to it.
type hostInterface struct {
	name     string
	prefixes []netip.Prefix
}

// localDNSTarget is a local DNS server and, when the server sits on a
// directly attached subnet, the interface to send its queries out of.
type localDNSTarget struct {
	server string
	iface  string
}

// hostInterfaces lists the host's up, non-loopback interfaces with their
// attached subnets.
func hostInterfaces() []hostInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		logger.Debug("Could not list host interfaces: %v", err)
		return nil
	}

	var result []hostInterface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		hi := hostInterface{name: iface.Name}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			hi.prefixes = append(hi.prefixes, netip.PrefixFrom(ip.Unmap(), ones))
		}
		result = append(result, hi)
	}
	return result
}

// attachedInterface returns the interface whose attached subnet contains
// addr, preferring the longest prefix. The interface holding tunnelIP is
// skipped, so a server reached only through the tunnel is never treated as
// local.
func attachedInterface(ifaces []hostInterface, addr, tunnelIP netip.Addr) (string, bool) {
	best, bestBits := "", -1
	for _, iface := range ifaces {
		if slices.ContainsFunc(iface.prefixes, func(p netip.Prefix) bool { return p.Addr() == tunnelIP }) {
			continue
		}
		for _, prefix := range iface.prefixes {
			if prefix.Contains(addr) && prefix.Bits() > bestBits {
				best, bestBits = iface.name, prefix.Bits()
			}
		}
	}
	return best, bestBits >= 0
}

// localDNSTargets pairs each server ("host:port") with its attached
// interface and puts servers on an attached subnet first, keeping the order
// within each group, so a stale server from a previous network does not
// delay every query by a timeout.
func localDNSTargets(servers []string, ifaces []hostInterface, tunnelIP netip.Addr) []localDNSTarget {
	var attached, other []localDNSTarget
	for _, server := range servers {
		addrPort, err := netip.ParseAddrPort(server)
		if err != nil {
			other = append(other, localDNSTarget{server: server})
			continue
		}
		if iface, ok := attachedInterface(ifaces, addrPort.Addr().Unmap(), tunnelIP); ok {
			attached = append(attached, localDNSTarget{server: server, iface: iface})
		} else {
			other = append(other, localDNSTarget{server: server})
		}
	}
	return append(attached, other...)
}

// queryLocalDNS sends a query to a local DNS server. With iface set, the
// socket is bound to that interface, so the query leaves through the
// directly attached network even when a more specific route (such as a
// tunnel host route to the same address) would capture it.
func queryLocalDNS(target localDNSTarget, query *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	client := &dns.Client{Timeout: timeout}
	if target.iface != "" {
		iface := target.iface
		client.Dialer = &net.Dialer{
			Timeout: timeout,
			Control: func(network, address string, c syscall.RawConn) error {
				return bindToInterface(c, iface, address)
			},
		}
	}

	response, _, err := client.Exchange(query, target.server)
	return response, err
}

// isIPv6Address reports whether address ("host:port") is an IPv6 address,
// for platforms that bind IPv4 and IPv6 sockets with different options.
func isIPv6Address(address string) bool {
	addrPort, err := netip.ParseAddrPort(address)
	return err == nil && addrPort.Addr().Unmap().Is6()
}
