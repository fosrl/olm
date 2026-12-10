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
// directly attached subnet, the interface to send its queries out of and the
// host's own addresses on that subnet.
type localDNSTarget struct {
	server  string
	iface   string
	sources []netip.Addr
}

// interfaceBinding is a way to pin a socket to an interface. bind returns
// an error when the platform refuses it.
type interfaceBinding struct {
	name string
	bind func(c syscall.RawConn, iface, address string) error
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
// addr, preferring the longest prefix, and the host's addresses on every
// attached subnet that contains addr. The interface holding tunnelIP is
// skipped, so a server reached only through the tunnel is never treated as
// local.
func attachedInterface(ifaces []hostInterface, addr, tunnelIP netip.Addr) (string, []netip.Addr) {
	best, bestBits := "", -1
	var sources []netip.Addr
	for _, iface := range ifaces {
		if slices.ContainsFunc(iface.prefixes, func(p netip.Prefix) bool { return p.Addr() == tunnelIP }) {
			continue
		}
		for _, prefix := range iface.prefixes {
			if !prefix.Contains(addr) {
				continue
			}
			sources = append(sources, prefix.Addr())
			if prefix.Bits() > bestBits {
				best, bestBits = iface.name, prefix.Bits()
			}
		}
	}
	return best, sources
}

// localDNSTargets pairs each server ("host:port") with its attached
// interface, keeping the system order.
func localDNSTargets(servers []string, ifaces []hostInterface, tunnelIP netip.Addr) []localDNSTarget {
	targets := make([]localDNSTarget, len(servers))
	for i, server := range servers {
		targets[i].server = server
		if addrPort, err := netip.ParseAddrPort(server); err == nil {
			targets[i].iface, targets[i].sources = attachedInterface(ifaces, addrPort.Addr().Unmap(), tunnelIP)
		}
	}
	return targets
}

// queryLocalDNS sends a query to a local DNS server over a socket from
// dialLocalDNS.
func queryLocalDNS(target localDNSTarget, query *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	conn, err := dialLocalDNS(target, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	client := &dns.Client{Timeout: timeout}
	response, _, err := client.ExchangeWithConn(query, conn)
	return response, err
}

// dialLocalDNS connects a UDP socket to target.server. When the server is on
// an attached subnet, the query should leave from one of the host's own
// addresses on it, even if a more specific route (such as a tunnel host route
// to the same address) would capture it.
//
// The unbound socket is tried first and kept when the routing table already
// picks an attached source address. Binding has costs: SO_BINDTODEVICE on
// Linux also drops replies that arrive on another interface, which happens
// on hosts with two NICs in the same subnet. Only when the unbound socket
// would leave through another interface are the platform's bindings tried,
// in order, and one is kept only if the kernel then picks an attached source
// address. Linux before 6.1 accepts IP_UNICAST_IF on a connected socket but
// ignores it, so this check is what moves those kernels on to
// SO_BINDTODEVICE. If no binding helps, the unbound socket is used.
func dialLocalDNS(target localDNSTarget, timeout time.Duration) (*dns.Conn, error) {
	unbound, err := dialUDP(target.server, timeout, nil)
	if target.iface == "" || (err == nil && target.leavesAttached(unbound)) {
		return unbound, err
	}

	for _, b := range interfaceBindings {
		control := func(_, address string, c syscall.RawConn) error {
			return b.bind(c, target.iface, address)
		}
		conn, bindErr := dialUDP(target.server, timeout, control)
		if bindErr != nil {
			logger.Debug("Could not bind local DNS query for %s to %s with %s: %v", target.server, target.iface, b.name, bindErr)
			continue
		}
		if target.leavesAttached(conn) {
			if unbound != nil {
				unbound.Close()
			}
			return conn, nil
		}
		logger.Debug("%s did not move local DNS query for %s to %s (source %s)", b.name, target.server, target.iface, conn.LocalAddr())
		conn.Close()
	}

	if err == nil {
		logger.Debug("Sending local DNS query for %s unbound from %s", target.server, unbound.LocalAddr())
	}
	return unbound, err
}

// dialUDP connects a UDP socket to address, running control on it before
// the connect when set.
func dialUDP(address string, timeout time.Duration, control func(network, address string, c syscall.RawConn) error) (*dns.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: control}
	conn, err := d.Dial("udp", address)
	if err != nil {
		return nil, err
	}
	return &dns.Conn{Conn: conn}, nil
}

// leavesAttached reports whether conn's source address is one of the host's
// addresses on the server's attached subnet.
func (t localDNSTarget) leavesAttached(conn *dns.Conn) bool {
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	return ok && slices.Contains(t.sources, ip.Unmap())
}

// isIPv6Address reports whether address ("host:port") is an IPv6 address,
// for platforms that bind IPv4 and IPv6 sockets with different options.
func isIPv6Address(address string) bool {
	addrPort, err := netip.ParseAddrPort(address)
	return err == nil && addrPort.Addr().Unmap().Is6()
}
