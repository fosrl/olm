package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/util"
	"github.com/fosrl/olm/device"
	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	DNSPort = 53

	// blockPageTTL is the TTL of the answer that points a blocked domain at
	// the proxy's own address for the block page. Short, so lifting a block
	// or losing certificate trust takes effect soon.
	blockPageTTL = 30
)

// DNSProxy implements a DNS proxy using gvisor netstack
type DNSProxy struct {
	stack        *stack.Stack
	ep           *channel.Endpoint
	proxyIP      netip.Addr
	upstreamDNS  []string
	tunnelDNS    bool // Whether to tunnel DNS queries over WireGuard or to spit them out locally
	mtu          int
	middleDevice *device.MiddleDevice // Reference to MiddleDevice for packet filtering and TUN writes
	recordStore  *DNSRecordStore      // Local DNS records

	// matchDomains lists the domains this proxy is responsible for, as FQDN
	// wildcard patterns (using * and ? wildcards, see matchWildcard), each
	// with where to send the names it matches (see MatchDomain). A query whose
	// name matches an entry is checked against local records and, failing
	// that, forwarded to the first matching entry's servers, or to upstreamDNS
	// when that entry has none. Queries that match no entry are sent directly
	// to localDNS instead, bypassing local records and upstreamDNS entirely.
	// An empty matchDomains means "match everything" (i.e. behave as if this
	// feature were not configured).
	matchDomains []matchRoute
	// localDNS holds the host's own system DNS servers (as reported by
	// SystemDNSMonitor / PublicDNS), used to resolve queries that don't match
	// matchDomains rather than sending them upstream or through the tunnel.
	localDNS []string
	matchMu  sync.RWMutex

	// exitNodeActive reports whether an exit node carries all traffic, see
	// SetExitNodeCheck. Guarded by matchMu.
	exitNodeActive func() bool

	// Tunnel DNS fields - for sending queries over WireGuard
	tunnelIP          netip.Addr   // WireGuard interface IP (source for tunneled queries)
	tunnelStack       *stack.Stack // Separate netstack for outbound tunnel queries
	tunnelEp          *channel.Endpoint
	tunnelActivePorts map[uint16]bool
	tunnelPortsLock   sync.Mutex
	// tunnelInitMu guards creating the tunnel netstack, which happens on
	// first use: when tunnel DNS is turned on, or when a match domain sends
	// its queries through the tunnel. started records that Start has run, so
	// the netstack's packet sender is started with it or right after.
	tunnelInitMu        sync.Mutex
	started             bool
	tunnelSenderRunning bool

	// jitHandler is called when a local record is resolved for a site that may not be
	// connected yet, giving the caller a chance to initiate a JIT connection.
	// It is invoked asynchronously so it never blocks DNS resolution.
	jitHandler func(siteId int)

	// blocklist holds the domains this proxy refuses to resolve. It is swapped
	// whole by SetBlocklist so queries read it without locking. A nil pointer
	// (the default) blocks nothing.
	blocklist atomic.Pointer[Blocklist]
	// queryLog aggregates queries (allowed and blocked) for reporting to the
	// server. Nil when the server did not ask for queries to be reported.
	queryLog atomic.Pointer[QueryLog]
	// blockedCount is every query blocked since the proxy started, whether or
	// not blocks are reported.
	blockedCount atomic.Uint64
	// pageList holds blocked domains that browsers are sent to the block page
	// for. While blockPageActive is set, lookups of them answer with proxyIP,
	// where the block page server listens; otherwise they fail like the
	// domains in blocklist. Swapped whole like blocklist.
	pageList        atomic.Pointer[Blocklist]
	blockPageActive atomic.Bool
	// allowList holds domains the server allows even though a parent domain
	// is on blocklist or pageList, such as music.example.com allowed while
	// example.com is blocked. A name it matches is never blocked. Swapped
	// whole like blocklist.
	allowList atomic.Pointer[Blocklist]
	// intercept reports hosts whose traffic olm's AI governance proxy
	// handles. While interceptActive is set, lookups of them answer with
	// proxyIP like block page names. Nil intercepts nothing.
	intercept       atomic.Pointer[func(host string) bool]
	interceptActive atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewDNSProxy creates a new DNS proxy.
//
// matchDomains, if non-empty, restricts local-record lookup and forwarding to
// queries whose name matches one of the entries' wildcard patterns (see
// matchWildcard), and says where each entry's queries go (see MatchDomain).
// Queries that match no entry are instead forwarded directly to localDNS (the
// host's own system DNS servers). Pass an empty matchDomains to match every
// query, preserving prior behavior.
func NewDNSProxy(middleDevice *device.MiddleDevice, mtu int, utilitySubnet string, upstreamDns []string, tunnelDns bool, tunnelIP string, matchDomains []MatchDomain, localDNS []string) (*DNSProxy, error) {
	proxyIP, err := PickIPFromSubnet(utilitySubnet)
	if err != nil {
		return nil, fmt.Errorf("failed to pick DNS proxy IP from subnet: %v", err)
	}

	if len(upstreamDns) == 0 {
		return nil, fmt.Errorf("at least one upstream DNS server must be specified")
	}

	ctx, cancel := context.WithCancel(context.Background())

	proxy := &DNSProxy{
		proxyIP:           proxyIP,
		mtu:               mtu,
		middleDevice:      middleDevice,
		upstreamDNS:       upstreamDns,
		tunnelDNS:         tunnelDns,
		recordStore:       NewDNSRecordStore(),
		tunnelActivePorts: make(map[uint16]bool),
		matchDomains:      compileMatchDomains(matchDomains),
		localDNS:          localDNS,
		ctx:               ctx,
		cancel:            cancel,
	}

	// Parse tunnel IP if provided (needed for tunneled DNS)
	if tunnelIP != "" {
		addr, err := netip.ParseAddr(tunnelIP)
		if err != nil {
			return nil, fmt.Errorf("failed to parse tunnel IP: %v", err)
		}
		proxy.tunnelIP = addr
	}

	// Create gvisor netstack for receiving DNS queries. TCP is for DNS over
	// TCP and the block page server (see ListenTCP).
	stackOpts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol, tcp.NewProtocol},
		HandleLocal:        true,
	}

	proxy.ep = channel.New(256, uint32(mtu), "")
	proxy.stack = stack.New(stackOpts)

	// Create NIC
	if err := proxy.stack.CreateNIC(1, proxy.ep); err != nil {
		return nil, fmt.Errorf("failed to create NIC: %v", err)
	}

	// Add IP address
	// Parse the proxy IP to get the octets
	ipBytes := proxyIP.As4()
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(ipBytes).WithPrefix(),
	}

	if err := proxy.stack.AddProtocolAddress(1, protoAddr, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("failed to add protocol address: %v", err)
	}

	// Add default route
	proxy.stack.AddRoute(tcpip.Route{
		Destination: header.IPv4EmptySubnet,
		NIC:         1,
	})

	// Initialize tunnel netstack if tunnel DNS is enabled
	if tunnelDns {
		if !proxy.tunnelIP.IsValid() {
			return nil, fmt.Errorf("tunnel IP is required when tunnelDNS is enabled")
		}

		// TODO: DO WE NEED TO ESTABLISH ANOTHER NETSTACK HERE OR CAN WE COMBINE WITH WGTESTER?
		if err := proxy.ensureTunnelNetstack(); err != nil {
			return nil, fmt.Errorf("failed to initialize tunnel netstack: %v", err)
		}
	} else if routesUseTunnel(proxy.matchDomains) {
		// A match domain sends its queries through the tunnel even though
		// tunnel DNS is off. Failing here would take down all DNS, so those
		// queries fail instead.
		if err := proxy.ensureTunnelNetstack(); err != nil {
			logger.Error("Failed to set up DNS through the tunnel for match domains: %v", err)
		}
	}

	return proxy, nil
}

// ensureTunnelNetstack creates the netstack that sends queries through the
// tunnel, if it doesn't exist yet, and starts its packet sender once the
// proxy has started.
func (p *DNSProxy) ensureTunnelNetstack() error {
	p.tunnelInitMu.Lock()
	defer p.tunnelInitMu.Unlock()

	if p.ctx.Err() != nil {
		return fmt.Errorf("DNS proxy is stopped")
	}
	if p.tunnelStack == nil {
		if !p.tunnelIP.IsValid() {
			return fmt.Errorf("tunnel IP not set")
		}
		if err := p.initTunnelNetstack(); err != nil {
			return err
		}
	}
	if p.started && !p.tunnelSenderRunning {
		p.tunnelSenderRunning = true
		p.wg.Add(1)
		go p.runTunnelPacketSender()
	}
	return nil
}

// getTunnelStack returns the tunnel netstack, or nil if it hasn't been
// created.
func (p *DNSProxy) getTunnelStack() *stack.Stack {
	p.tunnelInitMu.Lock()
	defer p.tunnelInitMu.Unlock()
	return p.tunnelStack
}

// initTunnelNetstack creates a separate netstack for outbound DNS queries through the tunnel
func (p *DNSProxy) initTunnelNetstack() error {
	// Create gvisor netstack for outbound tunnel queries
	stackOpts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
		HandleLocal:        true,
	}

	p.tunnelEp = channel.New(256, uint32(p.mtu), "")
	p.tunnelStack = stack.New(stackOpts)

	// Create NIC
	if err := p.tunnelStack.CreateNIC(1, p.tunnelEp); err != nil {
		return fmt.Errorf("failed to create tunnel NIC: %v", err)
	}

	// Add tunnel IP address (WireGuard interface IP)
	ipBytes := p.tunnelIP.As4()
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4(ipBytes).WithPrefix(),
	}

	if err := p.tunnelStack.AddProtocolAddress(1, protoAddr, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("failed to add tunnel protocol address: %v", err)
	}

	// Add default route
	p.tunnelStack.AddRoute(tcpip.Route{
		Destination: header.IPv4EmptySubnet,
		NIC:         1,
	})

	// Register filter rule on MiddleDevice to intercept responses
	p.middleDevice.AddRule(p.tunnelIP, p.handleTunnelResponse)

	return nil
}

// handleTunnelResponse handles packets coming back from the tunnel destined for the tunnel IP
func (p *DNSProxy) handleTunnelResponse(packet []byte) bool {
	// Check if it's UDP
	proto, ok := util.GetProtocol(packet)
	if !ok || proto != 17 { // UDP
		return false
	}

	// Check destination port - should be one of our active outbound ports
	port, ok := util.GetDestPort(packet)
	if !ok {
		return false
	}

	// Check if we are expecting a response on this port
	p.tunnelPortsLock.Lock()
	active := p.tunnelActivePorts[uint16(port)]
	p.tunnelPortsLock.Unlock()

	if !active {
		return false
	}

	// Inject into tunnel netstack
	version := packet[0] >> 4
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(packet),
	})

	switch version {
	case 4:
		p.tunnelEp.InjectInbound(ipv4.ProtocolNumber, pkb)
	case 6:
		p.tunnelEp.InjectInbound(ipv6.ProtocolNumber, pkb)
	default:
		pkb.DecRef()
		return false
	}

	pkb.DecRef()
	return true // Handled
}

// Start starts the DNS proxy and registers with the filter
func (p *DNSProxy) Start() error {
	// Install packet filter rule
	p.middleDevice.AddRule(p.proxyIP, p.handlePacket)

	// Start DNS listeners
	p.wg.Add(3)
	go p.runDNSListener()
	go p.runTCPDNSListener()
	go p.runPacketSender()

	// Start the tunnel packet sender if the tunnel netstack exists already
	// (tunnel DNS is on, or a match domain uses the tunnel). If it is created
	// later, ensureTunnelNetstack starts the sender then.
	p.tunnelInitMu.Lock()
	p.started = true
	if p.tunnelStack != nil && !p.tunnelSenderRunning {
		p.tunnelSenderRunning = true
		p.wg.Add(1)
		go p.runTunnelPacketSender()
	}
	p.tunnelInitMu.Unlock()

	logger.Info("DNS proxy started on %s:%d (tunnelDNS=%v)", p.proxyIP.String(), DNSPort, p.tunnelDNS)
	return nil
}

// Stop stops the DNS proxy
func (p *DNSProxy) Stop() {
	// Cancel under tunnelInitMu so ensureTunnelNetstack can't create the
	// tunnel netstack, or start its sender, after this point.
	p.tunnelInitMu.Lock()
	p.cancel()
	p.tunnelInitMu.Unlock()

	if p.middleDevice != nil {
		p.middleDevice.RemoveRule(p.proxyIP)
		if p.tunnelStack != nil && p.tunnelIP.IsValid() {
			p.middleDevice.RemoveRule(p.tunnelIP)
		}
	}

	// Flush any pending query log entries while the websocket is still up.
	p.SetQueryLogSender(nil)

	// Close the endpoint first to unblock any pending Read() calls in runPacketSender
	if p.ep != nil {
		p.ep.Close()
	}

	// Close tunnel endpoint if it exists
	if p.tunnelEp != nil {
		p.tunnelEp.Close()
	}

	p.wg.Wait()

	if p.stack != nil {
		p.stack.Close()
	}

	if p.tunnelStack != nil {
		p.tunnelStack.Close()
	}

	logger.Info("DNS proxy stopped")
}

func (p *DNSProxy) GetProxyIP() netip.Addr {
	return p.proxyIP
}

// Stopped reports whether Stop has been called.
func (p *DNSProxy) Stopped() bool {
	return p.ctx.Err() != nil
}

// handlePacket is called by the filter for packets destined to DNS proxy IP
func (p *DNSProxy) handlePacket(packet []byte) bool {
	if len(packet) < 20 {
		return false // Don't drop, malformed
	}

	// UDP 53 is DNS. All TCP goes to the netstack: DNS over TCP and the block
	// page server listen there (see ListenTCP), and closed ports get a reset
	// right away instead of the connection hanging.
	proto, ok := util.GetProtocol(packet)
	if !ok || (proto != 17 && proto != 6) { // 17 = UDP, 6 = TCP
		return false
	}
	if proto == 17 {
		port, ok := util.GetDestPort(packet)
		if !ok || port != DNSPort {
			return false // Not DNS port
		}
	}

	// Inject packet into our netstack
	version := packet[0] >> 4
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(packet),
	})

	switch version {
	case 4:
		p.ep.InjectInbound(ipv4.ProtocolNumber, pkb)
	case 6:
		p.ep.InjectInbound(ipv6.ProtocolNumber, pkb)
	default:
		pkb.DecRef()
		return false
	}

	pkb.DecRef()
	return true // Drop packet from normal path
}

// runDNSListener listens for DNS queries on the netstack
func (p *DNSProxy) runDNSListener() {
	defer p.wg.Done()

	// Create UDP listener using gonet
	// Parse the proxy IP to get the octets
	ipBytes := p.proxyIP.As4()
	laddr := &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(ipBytes),
		Port: DNSPort,
	}

	udpConn, err := gonet.DialUDP(p.stack, laddr, nil, ipv4.ProtocolNumber)
	if err != nil {
		logger.Error("Failed to create DNS listener: %v", err)
		return
	}
	defer udpConn.Close()

	logger.Debug("DNS proxy listening on netstack")

	// Handle DNS queries
	buf := make([]byte, 4096)
	for {
		select {
		case <-p.ctx.Done():
			return
		default:
		}

		udpConn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, remoteAddr, err := udpConn.ReadFrom(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			if p.ctx.Err() != nil {
				return
			}
			logger.Error("DNS read error: %v", err)
			continue
		}

		query := make([]byte, n)
		copy(query, buf[:n])

		// Handle query in background
		go p.handleDNSQuery(udpConn, query, remoteAddr)
	}
}

// tcpIdleTimeout is how long a DNS over TCP connection may stay open
// without a query, and how long writing an answer may take.
const tcpIdleTimeout = 10 * time.Second

// runTCPDNSListener answers DNS over TCP on port 53, which is where clients
// retry when an answer over UDP comes back truncated.
func (p *DNSProxy) runTCPDNSListener() {
	defer p.wg.Done()

	ln, err := p.ListenTCP(DNSPort)
	if err != nil {
		logger.Error("Failed to create DNS TCP listener: %v", err)
		return
	}
	defer ln.Close()
	stop := context.AfterFunc(p.ctx, func() { ln.Close() })
	defer stop()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if p.ctx.Err() == nil {
				logger.Error("DNS TCP accept error: %v", err)
			}
			return
		}
		p.wg.Add(1)
		go p.serveDNSOverTCP(conn)
	}
}

// serveDNSOverTCP answers the queries on one TCP connection in turn. An
// answer is sent whole, compressed, unless it exceeds the 65535 bytes a DNS
// message can hold.
func (p *DNSProxy) serveDNSOverTCP(conn net.Conn) {
	defer p.wg.Done()
	defer conn.Close()
	stop := context.AfterFunc(p.ctx, func() { conn.Close() })
	defer stop()

	co := &dns.Conn{Conn: conn}
	for {
		conn.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		msg, err := co.ReadMsg()
		if err != nil {
			return
		}
		response := p.resolve(msg)
		if response == nil {
			return
		}
		response.Truncate(dns.MaxMsgSize)
		response.Compress = true
		conn.SetWriteDeadline(time.Now().Add(tcpIdleTimeout))
		if err := co.WriteMsg(response); err != nil {
			logger.Debug("Failed to send DNS response over TCP: %v", err)
			return
		}
	}
}

// handleDNSQuery answers a query received over UDP.
func (p *DNSProxy) handleDNSQuery(udpConn *gonet.UDPConn, queryData []byte, clientAddr net.Addr) {
	msg := new(dns.Msg)
	if err := msg.Unpack(queryData); err != nil {
		logger.Error("Failed to parse DNS query: %v", err)
		return
	}
	if response := p.resolve(msg); response != nil {
		p.writeResponse(udpConn, clientAddr, msg, response)
	}
}

// resolve answers a query, whichever transport it arrived on: blocked names
// first, then the host's own DNS servers for names outside matchDomains,
// then local records, then the matching entry's own servers or else the
// upstream servers. When no server answers it
// returns SERVFAIL, so the client can move on instead of waiting for its
// own timeout. It returns nil only for a query with no question.
func (p *DNSProxy) resolve(msg *dns.Msg) *dns.Msg {
	if len(msg.Question) == 0 {
		logger.Debug("DNS query has no questions")
		return nil
	}

	question := msg.Question[0]
	logger.Debug("DNS query for %s (type %s)", question.Name, dns.TypeToString[question.Qtype])

	// Firefox turns off its default DNS over HTTPS when this name does not
	// resolve. Otherwise it can send queries straight to a DoH provider, past
	// both the blocklists and Pangolin aliases.
	if isDoHCanary(question.Name) {
		logger.Debug("Answering NXDOMAIN for the Firefox DoH canary %s", question.Name)
		return blockedResponse(msg)
	}

	// Blocked names are refused before anything else, including names that
	// matchDomains would otherwise send straight to the host's own DNS servers.
	if decision := p.blockDecision(question.Name); decision != notBlocked {
		p.blockedCount.Add(1)
		p.logQuery(question.Name, QueryActionBlocked)
		if decision == blockWithPage {
			logger.Debug("Sending DNS query for %s to the block page", question.Name)
			return p.blockPageResponse(msg, question)
		}
		logger.Debug("Blocking DNS query for %s", question.Name)
		return blockedResponse(msg)
	}

	p.logQuery(question.Name, QueryActionAllowed)

	// Hosts of governed AI apps go to the proxy on proxyIP, which forwards
	// what it lets through to the real host.
	if p.Intercepted(question.Name) {
		logger.Debug("Sending DNS query for %s to the AI governance proxy", question.Name)
		return p.blockPageResponse(msg, question)
	}

	// If matchDomains is configured and this query's name doesn't match any of
	// the configured patterns, skip local records and upstream entirely and
	// send it straight to the host's own system DNS servers.
	route, matched := p.routeFor(question.Name)
	if !matched {
		logger.Debug("Query for %s does not match configured domains, forwarding to local DNS %v", question.Name, p.getLocalDNS())
		response := forwardWithEDNS(msg, p.forwardToLocalDNS)
		if response == nil {
			logger.Error("Failed to get DNS response for %s from local DNS", question.Name)
			return serverFailure(msg)
		}
		return response
	}

	// Check if we have local records for this query
	var response *dns.Msg
	if question.Qtype == dns.TypeA || question.Qtype == dns.TypeAAAA || question.Qtype == dns.TypePTR {
		response = p.checkLocalRecords(msg, question)
	}

	// If a local A/AAAA record was found, notify the JIT handler so that the owning
	// site can be connected on-demand if it is not yet active.
	if response != nil && p.jitHandler != nil &&
		(question.Qtype == dns.TypeA || question.Qtype == dns.TypeAAAA) {
		if siteId, ok := p.recordStore.GetSiteIdForDomain(question.Name); ok && siteId != 0 {
			handler := p.jitHandler
			go handler(siteId)
		}
	}

	// If no local records, forward to the matching entry's servers, or to
	// the upstream servers when it has none.
	if response == nil {
		servers, tunnel := p.routeTarget(route)
		logger.Debug("No local record for %s, forwarding to %v (tunnel=%v)", question.Name, servers, tunnel)
		response = forwardWithEDNS(msg, func(query *dns.Msg) *dns.Msg {
			return p.forwardToServers(servers, tunnel, query)
		})
	}

	if response == nil {
		logger.Error("Failed to get DNS response for %s", question.Name)
		return serverFailure(msg)
	}
	return response
}

// forwardedUDPSize is the EDNS0 UDP payload size advertised to the servers
// queries are forwarded to, the size DNS Flag Day 2020 recommends to avoid
// IP fragmentation.
const forwardedUDPSize = 1232

// forwardWithEDNS forwards query with forward. A query without an EDNS0 OPT
// record is sent with one, so a server does not truncate its answer to 512
// bytes for the proxy (which reads larger replies, and truncates for the
// client itself); the OPT record is then removed from the answer, because
// the client did not ask for EDNS0.
func forwardWithEDNS(query *dns.Msg, forward func(*dns.Msg) *dns.Msg) *dns.Msg {
	if query.IsEdns0() != nil {
		return forward(query)
	}
	withOPT := query.Copy()
	withOPT.SetEdns0(forwardedUDPSize, false)
	response := forward(withOPT)
	if response != nil {
		response.Extra = slices.DeleteFunc(response.Extra, func(rr dns.RR) bool {
			return rr.Header().Rrtype == dns.TypeOPT
		})
		// An extended RCODE needs the OPT record to be sent.
		if response.Rcode > 0xF {
			response.Rcode = dns.RcodeServerFailure
		}
	}
	return response
}

// serverFailure answers query with SERVFAIL.
func serverFailure(query *dns.Msg) *dns.Msg {
	response := new(dns.Msg)
	response.SetRcode(query, dns.RcodeServerFailure)
	return response
}

// firefoxDoHCanary is the domain Firefox looks up to decide whether the
// network wants its own resolver used. NXDOMAIN keeps Firefox on the system
// resolver unless the user turned DoH on explicitly.
const firefoxDoHCanary = "use-application-dns.net."

func isDoHCanary(name string) bool {
	return strings.EqualFold(name, firefoxDoHCanary)
}

// writeResponse sends response to the client over UDP. The reply is compressed
// and kept within the size the client can receive: 512 bytes, or the larger
// size advertised with EDNS0. Records that do not fit are dropped and the TC
// bit is set.
func (p *DNSProxy) writeResponse(udpConn *gonet.UDPConn, clientAddr net.Addr, query, response *dns.Msg) {
	size := dns.MinMsgSize
	if opt := query.IsEdns0(); opt != nil {
		size = int(opt.UDPSize())
	}
	response.Truncate(size)
	// Truncate turns compression off when the message fits without it.
	response.Compress = true

	responseData, err := response.Pack()
	if err != nil {
		logger.Error("Failed to pack DNS response: %v", err)
		return
	}
	if _, err := udpConn.WriteTo(responseData, clientAddr); err != nil {
		logger.Error("Failed to send DNS response: %v", err)
	}
}

type blockDecisionKind int

const (
	notBlocked blockDecisionKind = iota
	// blockFail answers NXDOMAIN.
	blockFail
	// blockWithPage points the name at the block page server.
	blockWithPage
)

// blockDecision decides how to answer a query for name. Names on the allow
// list, and names that have a local record (Pangolin aliases), are never
// blocked, so a bad blocklist entry cannot break access to private resources. A name on the page list fails
// like any other blocked name while the block page is not active, for example
// because the system does not trust its certificate.
func (p *DNSProxy) blockDecision(name string) blockDecisionKind {
	page := p.pageList.Load().Blocked(name)
	if !page && !p.blocklist.Load().Blocked(name) {
		return notBlocked
	}
	if p.allowList.Load().Blocked(name) || p.hasLocalAddressRecord(name) {
		return notBlocked
	}
	if page && p.blockPageActive.Load() {
		return blockWithPage
	}
	return blockFail
}

// shouldBlock reports whether a query for name must not be resolved normally.
func (p *DNSProxy) shouldBlock(name string) bool {
	return p.blockDecision(name) != notBlocked
}

func (p *DNSProxy) hasLocalAddressRecord(name string) bool {
	if _, exists := p.recordStore.GetRecords(name, RecordTypeA); exists {
		return true
	}
	_, exists := p.recordStore.GetRecords(name, RecordTypeAAAA)
	return exists
}

// PageBlocked reports whether host currently gets the block page. The block
// page server uses it to decide which names it answers for.
func (p *DNSProxy) PageBlocked(host string) bool {
	return p.blockDecision(host) == blockWithPage
}

// Intercepted reports whether lookups of name answer with the proxy's own
// address for the AI governance proxy. Names with a local record (Pangolin
// aliases) are never intercepted.
func (p *DNSProxy) Intercepted(name string) bool {
	if !p.interceptActive.Load() {
		return false
	}
	fn := p.intercept.Load()
	if fn == nil || !(*fn)(strings.TrimSuffix(name, ".")) {
		return false
	}
	return !p.hasLocalAddressRecord(name)
}

// SetInterceptor sets the function that picks the hosts sent to the AI
// governance proxy. Pass nil to intercept nothing.
func (p *DNSProxy) SetInterceptor(fn func(host string) bool) {
	if fn == nil {
		p.intercept.Store(nil)
		return
	}
	p.intercept.Store(&fn)
}

// SetInterceptActive sets whether intercepted hosts resolve to the proxy. Only
// set it while the server on ports 80 and 443 (see ListenTCP) runs.
func (p *DNSProxy) SetInterceptActive(active bool) {
	p.interceptActive.Store(active)
}

// ResolveUpstream looks up host's addresses the way the proxy resolves names
// it does not answer itself (local records, then upstream or local DNS),
// skipping blocking and interception. The AI governance proxy uses it to reach
// the real host: the system resolver points back at this proxy.
func (p *DNSProxy) ResolveUpstream(ctx context.Context, host string) ([]netip.Addr, error) {
	name := dns.Fqdn(strings.ToLower(host))
	var addrs []netip.Addr
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		query := new(dns.Msg)
		query.SetQuestion(name, qtype)
		question := query.Question[0]
		var response *dns.Msg
		if route, matched := p.routeFor(name); matched {
			response = p.checkLocalRecords(query, question)
			if response == nil {
				servers, tunnel := p.routeTarget(route)
				response = forwardWithEDNS(query, func(q *dns.Msg) *dns.Msg {
					return p.forwardToServers(servers, tunnel, q)
				})
			}
		} else {
			response = forwardWithEDNS(query, p.forwardToLocalDNS)
		}
		if response == nil {
			continue
		}
		for _, rr := range response.Answer {
			switch r := rr.(type) {
			case *dns.A:
				if a, ok := netip.AddrFromSlice(r.A.To4()); ok {
					addrs = append(addrs, a)
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(r.AAAA); ok {
					addrs = append(addrs, a)
				}
			}
		}
		if len(addrs) > 0 {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("could not resolve %s", host)
	}
	return addrs, nil
}

// blockPageResponse answers a query for a domain that gets the block page: an
// A record for the proxy's own address, and no records of any other type, so
// browsers do not try IPv6, HTTPS records or ECH and connect to the proxy.
func (p *DNSProxy) blockPageResponse(query *dns.Msg, question dns.Question) *dns.Msg {
	response := new(dns.Msg)
	response.SetReply(query)
	response.Authoritative = true
	response.RecursionAvailable = true
	if question.Qtype == dns.TypeA && question.Qclass == dns.ClassINET {
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   question.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    blockPageTTL,
			},
			A: net.IP(p.proxyIP.AsSlice()),
		})
	}
	return response
}

// blockedResponse builds the reply for a blocked query: NXDOMAIN, so clients
// fail fast instead of waiting on a timeout.
func blockedResponse(query *dns.Msg) *dns.Msg {
	response := new(dns.Msg)
	response.SetRcode(query, dns.RcodeNameError)
	response.RecursionAvailable = true
	return response
}

// SetBlocklist replaces the set of blocked domains. Pass nil to stop blocking.
func (p *DNSProxy) SetBlocklist(bl *Blocklist) {
	p.blocklist.Store(bl)
}

// SetPageBlocklist replaces the set of blocked domains that get the block
// page. They are blocked whether or not the block page is active. Pass nil to
// clear it.
func (p *DNSProxy) SetPageBlocklist(bl *Blocklist) {
	p.pageList.Store(bl)
}

// SetAllowlist replaces the set of domains (with their subdomains) that are
// never blocked, whatever the block lists say. Pass nil to clear it.
func (p *DNSProxy) SetAllowlist(bl *Blocklist) {
	p.allowList.Store(bl)
}

// SetBlockPageActive sets whether domains on the page list resolve to the
// block page server (true) or fail (false). Only set it while a block page
// server is listening on ports 80 and 443 (see ListenTCP).
func (p *DNSProxy) SetBlockPageActive(active bool) {
	p.blockPageActive.Store(active)
}

// ListenTCP listens on port of the proxy's address inside its netstack. The
// port can be listened on again right after the listener closes, even while
// connections it accepted are still in TIME_WAIT.
func (p *DNSProxy) ListenTCP(port uint16) (net.Listener, error) {
	var wq waiter.Queue
	ep, tcpErr := p.stack.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if tcpErr != nil {
		return nil, fmt.Errorf("create TCP endpoint: %v", tcpErr)
	}
	ep.SocketOptions().SetReuseAddress(true)
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(p.proxyIP.As4()), Port: port}
	if tcpErr := ep.Bind(addr); tcpErr != nil {
		ep.Close()
		return nil, fmt.Errorf("bind %s:%d: %v", p.proxyIP, port, tcpErr)
	}
	if tcpErr := ep.Listen(64); tcpErr != nil {
		ep.Close()
		return nil, fmt.Errorf("listen on %s:%d: %v", p.proxyIP, port, tcpErr)
	}
	return gonet.NewTCPListener(p.stack, &wq, ep), nil
}

// SetQueryLogSender enables reporting of queries, allowed and blocked. Queries
// are aggregated and handed to send in batches. Passing nil stops reporting and
// flushes what is pending.
func (p *DNSProxy) SetQueryLogSender(send QueryLogSendFunc) {
	var next *QueryLog
	if send != nil {
		next = NewQueryLog(send)
	}
	if old := p.queryLog.Swap(next); old != nil {
		old.Stop()
	}
}

// logQuery records a query in the query log when reporting is on.
func (p *DNSProxy) logQuery(name, action string) {
	if ql := p.queryLog.Load(); ql != nil {
		ql.Record(strings.ToLower(strings.TrimSuffix(name, ".")), action)
	}
}

// BlockedCount returns how many queries this proxy has blocked.
func (p *DNSProxy) BlockedCount() uint64 {
	return p.blockedCount.Load()
}

// checkLocalRecords checks if we have local records for the query
func (p *DNSProxy) checkLocalRecords(query *dns.Msg, question dns.Question) *dns.Msg {
	// Handle PTR queries
	if question.Qtype == dns.TypePTR {
		if ptrDomain, ok := p.recordStore.GetPTRRecord(question.Name); ok {
			logger.Debug("Found local PTR record for %s -> %s", question.Name, ptrDomain)

			// Create response message
			response := new(dns.Msg)
			response.SetReply(query)
			response.Authoritative = true

			// Add PTR answer record
			rr := &dns.PTR{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypePTR,
					Class:  dns.ClassINET,
					Ttl:    300, // 5 minutes
				},
				Ptr: ptrDomain,
			}
			response.Answer = append(response.Answer, rr)

			return response
		}
		return nil
	}

	// Handle A and AAAA queries
	var recordType RecordType
	if question.Qtype == dns.TypeA {
		recordType = RecordTypeA
	} else if question.Qtype == dns.TypeAAAA {
		recordType = RecordTypeAAAA
	} else {
		return nil
	}

	ips, exists := p.recordStore.GetRecords(question.Name, recordType)
	if !exists {
		// Domain not found in local records, forward to upstream
		return nil
	}

	logger.Debug("Found %d local record(s) for %s", len(ips), question.Name)

	// Create response message (NODATA if no records, otherwise with answers)
	response := new(dns.Msg)
	response.SetReply(query)
	response.Authoritative = true

	// Add answer records (loop is a no-op if ips is empty)
	for _, ip := range ips {
		var rr dns.RR
		if question.Qtype == dns.TypeA {
			rr = &dns.A{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    300, // 5 minutes
				},
				A: ip.To4(),
			}
		} else { // TypeAAAA
			rr = &dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   question.Name,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    300, // 5 minutes
				},
				AAAA: ip.To16(),
			}
		}
		response.Answer = append(response.Answer, rr)
	}

	return response
}

// routeFor finds the matchDomains entry that handles name: the first one,
// in list order, whose pattern matches. matched is false when matchDomains is
// configured and no entry matches. If matchDomains is empty, every name is
// matched (i.e. the feature is disabled) with a zero route, which uses the
// upstream servers and the tunnel DNS setting.
func (p *DNSProxy) routeFor(name string) (route matchRoute, matched bool) {
	p.matchMu.RLock()
	routes := p.matchDomains
	p.matchMu.RUnlock()

	if len(routes) == 0 {
		return matchRoute{}, true
	}

	name = strings.ToLower(dns.Fqdn(name))
	for _, r := range routes {
		if matchWildcard(r.pattern, name) {
			return r, true
		}
	}
	return matchRoute{}, false
}

// routeTarget returns the servers a matched query goes to, and whether they
// are queried through the tunnel. A route without servers uses the first two
// upstream servers (primary and secondary); one without a tunnel setting uses
// the proxy's.
func (p *DNSProxy) routeTarget(route matchRoute) (servers []string, tunnel bool) {
	servers = route.servers
	if len(servers) == 0 {
		servers = p.upstreamDNS
		if len(servers) > 2 {
			servers = servers[:2]
		}
	}
	tunnel = p.tunnelDNS
	if route.tunnel != nil {
		tunnel = *route.tunnel
	} else if tunnel && p.hostDNSOutsideTunnel(servers) {
		tunnel = false
	}
	return servers, tunnel
}

// hostDNSOutsideTunnel reports whether servers are the host network's own DNS
// servers (the upstream when none is configured) while no exit node carries
// all traffic. Through the tunnel such servers would only time out, so they
// are queried over the host's network even when tunnelDNS is on.
func (p *DNSProxy) hostDNSOutsideTunnel(servers []string) bool {
	p.matchMu.RLock()
	localDNS, exitNodeActive := p.localDNS, p.exitNodeActive
	p.matchMu.RUnlock()
	for _, server := range servers {
		if !slices.Contains(localDNS, server) {
			return false
		}
	}
	return len(servers) > 0 && (exitNodeActive == nil || !exitNodeActive())
}

// SetExitNodeCheck sets how the proxy learns whether an exit node carries
// all traffic, see hostDNSOutsideTunnel.
func (p *DNSProxy) SetExitNodeCheck(check func() bool) {
	p.matchMu.Lock()
	p.exitNodeActive = check
	p.matchMu.Unlock()
}

// getLocalDNS returns the currently configured local (system) DNS servers.
func (p *DNSProxy) getLocalDNS() []string {
	p.matchMu.RLock()
	defer p.matchMu.RUnlock()
	return p.localDNS
}

// forwardToLocalDNS forwards a DNS query directly to the host's own system DNS
// servers (localDNS), always using host networking regardless of tunnelDNS -
// these queries are for domains the caller has explicitly excluded from
// Pangolin resolution, so they should never traverse the tunnel.
func (p *DNSProxy) forwardToLocalDNS(query *dns.Msg) *dns.Msg {
	servers := p.getLocalDNS()
	if len(servers) == 0 {
		logger.Warn("No local DNS servers configured, dropping query for %s", query.Question[0].Name)
		return nil
	}

	var lastErr error
	for _, target := range localDNSTargets(servers, hostInterfaces(), p.tunnelIP) {
		response, err := queryLocalDNS(target, query, 2*time.Second)
		if err == nil {
			return response
		}
		lastErr = err
	}
	logger.Error("All local DNS servers failed: %v", lastErr)
	return nil
}

// SetMatchDomains replaces the match domains: the wildcard patterns (see
// matchWildcard) this proxy checks against local records and forwards, each
// with where its queries go (see MatchDomain). Queries not matching any entry
// are sent to localDNS instead. Pass an empty slice to match every query
// (i.e. disable filtering).
func (p *DNSProxy) SetMatchDomains(entries []MatchDomain) {
	routes := compileMatchDomains(entries)
	if routesUseTunnel(routes) {
		if err := p.ensureTunnelNetstack(); err != nil {
			logger.Error("Failed to set up DNS through the tunnel for match domains: %v", err)
		}
	}

	p.matchMu.Lock()
	defer p.matchMu.Unlock()
	p.matchDomains = routes
}

// SetLocalDNS replaces the list of local (host system) DNS servers used to
// resolve queries that don't match matchDomains. Servers must be in
// "host:port" format (e.g. "192.168.1.1:53").
func (p *DNSProxy) SetLocalDNS(servers []string) {
	p.matchMu.Lock()
	defer p.matchMu.Unlock()
	p.localDNS = servers
}

// forwardToServers forwards a DNS query to servers, trying each in order
// until one answers, through the tunnel or over the host's network. It
// returns nil when none answers.
func (p *DNSProxy) forwardToServers(servers []string, tunnel bool, query *dns.Msg) *dns.Msg {
	var lastErr error
	for i, server := range servers {
		if i > 0 {
			logger.Debug("DNS server %s failed, trying %s: %v", servers[i-1], server, lastErr)
		}
		response, err := p.queryServer(server, tunnel, query, 2*time.Second)
		if err == nil {
			return response
		}
		lastErr = err
	}
	if lastErr != nil {
		logger.Error("All DNS servers %v failed: %v", servers, lastErr)
	}
	return nil
}

// queryServer sends a DNS query to server, through the tunnel or over the
// host's network.
func (p *DNSProxy) queryServer(server string, tunnel bool, query *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	if tunnel {
		return p.queryUpstreamTunnel(server, query, timeout)
	}
	return p.queryUpstreamDirect(server, query, timeout)
}

// queryUpstreamDirect sends a DNS query to upstream server using miekg/dns
// directly (host networking). Replies are read up to dns.DefaultMsgSize
// bytes even for a query without EDNS0, since some servers send more than
// 512 bytes without setting TC. A truncated answer is retried over TCP; if
// that fails, the truncated answer is returned.
func (p *DNSProxy) queryUpstreamDirect(server string, query *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	client := &dns.Client{
		Timeout: timeout,
		UDPSize: dns.DefaultMsgSize,
	}

	response, _, err := client.Exchange(query, server)
	if err != nil {
		return nil, err
	}

	if response.Truncated {
		client.Net = "tcp"
		tcpResponse, _, err := client.Exchange(query, server)
		if err != nil {
			logger.Debug("TCP retry of truncated answer from %s failed: %v", server, err)
			return response, nil
		}
		return tcpResponse, nil
	}

	return response, nil
}

// queryUpstreamTunnel sends a DNS query through the WireGuard tunnel
func (p *DNSProxy) queryUpstreamTunnel(server string, query *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	// Dial through the tunnel netstack
	conn, port, err := p.dialTunnel("udp", server)
	if err != nil {
		return nil, fmt.Errorf("failed to dial tunnel: %v", err)
	}
	defer func() {
		conn.Close()
		p.removeTunnelPort(port)
	}()

	// Pack the query
	queryData, err := query.Pack()
	if err != nil {
		return nil, fmt.Errorf("failed to pack query: %v", err)
	}

	// Set deadline
	conn.SetDeadline(time.Now().Add(timeout))

	// Send the query
	_, err = conn.Write(queryData)
	if err != nil {
		return nil, fmt.Errorf("failed to send query: %v", err)
	}

	// Read the response
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	// Parse the response
	response := new(dns.Msg)
	if err := response.Unpack(buf[:n]); err != nil {
		return nil, fmt.Errorf("failed to unpack response: %v", err)
	}

	return response, nil
}

// dialTunnel creates a UDP connection through the tunnel netstack
func (p *DNSProxy) dialTunnel(network, addr string) (net.Conn, uint16, error) {
	tunnelStack := p.getTunnelStack()
	if tunnelStack == nil {
		return nil, 0, fmt.Errorf("tunnel netstack not initialized")
	}

	// Parse remote address
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, 0, err
	}

	// The tunnel netstack only has an IPv4 address and route (the WireGuard
	// interface IP), so an IPv6 upstream server can't be reached through it.
	// To4() is nil for those, and converting that to a [4]byte below would panic.
	raddrIP := raddr.IP.To4()
	if raddrIP == nil {
		return nil, 0, fmt.Errorf("upstream DNS server %s is not an IPv4 address, only IPv4 is supported over the tunnel", addr)
	}

	// Use tunnel IP as source
	ipBytes := p.tunnelIP.As4()

	// Create UDP connection with ephemeral port
	laddr := &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4(ipBytes),
		Port: 0,
	}

	raddrTcpip := &tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4([4]byte(raddrIP)),
		Port: uint16(raddr.Port),
	}

	conn, err := gonet.DialUDP(tunnelStack, laddr, raddrTcpip, ipv4.ProtocolNumber)
	if err != nil {
		return nil, 0, err
	}

	// Get local port
	localAddr := conn.LocalAddr().(*net.UDPAddr)
	port := uint16(localAddr.Port)

	// Register port so we can receive responses
	p.tunnelPortsLock.Lock()
	p.tunnelActivePorts[port] = true
	p.tunnelPortsLock.Unlock()

	return conn, port, nil
}

// removeTunnelPort removes a port from the active ports map
func (p *DNSProxy) removeTunnelPort(port uint16) {
	p.tunnelPortsLock.Lock()
	delete(p.tunnelActivePorts, port)
	p.tunnelPortsLock.Unlock()
}

// runTunnelPacketSender reads packets from tunnel netstack and injects them into WireGuard
func (p *DNSProxy) runTunnelPacketSender() {
	defer p.wg.Done()
	logger.Debug("DNS tunnel packet sender goroutine started")

	for {
		// Use blocking ReadContext instead of polling - much more CPU efficient
		// This will block until a packet is available or context is cancelled
		pkt := p.tunnelEp.ReadContext(p.ctx)
		if pkt == nil {
			// Context was cancelled or endpoint closed
			logger.Debug("DNS tunnel packet sender exiting")
			// Drain any remaining packets
			for {
				pkt := p.tunnelEp.Read()
				if pkt == nil {
					break
				}
				pkt.DecRef()
			}
			return
		}

		// Extract packet data
		slices := pkt.AsSlices()
		if len(slices) > 0 {
			var totalSize int
			for _, slice := range slices {
				totalSize += len(slice)
			}

			buf := make([]byte, totalSize)
			pos := 0
			for _, slice := range slices {
				copy(buf[pos:], slice)
				pos += len(slice)
			}

			// Inject into MiddleDevice (outbound to WG)
			p.middleDevice.InjectOutbound(buf)
		}

		pkt.DecRef()
	}
}

// runPacketSender sends packets from netstack back to TUN
func (p *DNSProxy) runPacketSender() {
	defer p.wg.Done()

	// MessageTransportHeaderSize is the offset used by WireGuard device
	// for reading/writing packets to the TUN interface
	const offset = 16

	for {
		// Use blocking ReadContext instead of polling - much more CPU efficient
		// This will block until a packet is available or context is cancelled
		pkt := p.ep.ReadContext(p.ctx)
		if pkt == nil {
			// Context was cancelled or endpoint closed
			return
		}

		// Extract packet data as slices
		slices := pkt.AsSlices()
		if len(slices) > 0 {
			// Flatten all slices into a single packet buffer
			var totalSize int
			for _, slice := range slices {
				totalSize += len(slice)
			}

			// Allocate buffer with offset space for WireGuard transport header
			// The first 'offset' bytes are reserved for the transport header
			buf := make([]byte, offset+totalSize)

			// Copy packet data after the offset
			pos := offset
			for _, slice := range slices {
				copy(buf[pos:], slice)
				pos += len(slice)
			}

			// Write packet to TUN device via MiddleDevice
			// offset=16 indicates packet data starts at position 16 in the buffer
			_, err := p.middleDevice.WriteToTun([][]byte{buf}, offset)
			if err != nil {
				logger.Error("Failed to write DNS response to TUN: %v", err)
			}
		}

		pkt.DecRef()
	}
}

// SetJITHandler registers a callback that is invoked whenever a local DNS record is
// resolved for an A or AAAA query. The siteId identifies which site owns the record.
// The handler is called in its own goroutine so it must be safe to call concurrently.
// Pass nil to disable JIT notifications.
func (p *DNSProxy) SetJITHandler(handler func(siteId int)) {
	p.jitHandler = handler
}

// SetUpstreamDNS replaces the list of upstream DNS servers used to forward
// queries that are not served by local records.  The servers must be in
// "host:port" format (e.g. "8.8.8.8:53").
func (p *DNSProxy) SetUpstreamDNS(servers []string) {
	if len(servers) == 0 {
		return
	}
	p.upstreamDNS = servers
}

// SetTunnelDNS changes whether upstream DNS queries are sent over the
// WireGuard tunnel (true) or directly via host networking (false), for
// match domains that don't set this themselves. Only takes effect for
// queries issued after the call; in-flight queries keep using whichever path
// they already started on. Switching to true lazily brings up the tunnel
// netstack and its packet-forwarding goroutine if they weren't already
// running.
func (p *DNSProxy) SetTunnelDNS(tunnelDNS bool) {
	if tunnelDNS {
		if err := p.ensureTunnelNetstack(); err != nil {
			logger.Error("Failed to initialize tunnel netstack for tunnel DNS: %v", err)
			return
		}
	}
	p.tunnelDNS = tunnelDNS
}

// AddDNSRecord adds a DNS record to the local store
// domain should be a domain name (e.g., "example.com" or "example.com.")
// ip should be a valid IPv4 or IPv6 address
func (p *DNSProxy) AddDNSRecord(domain string, ip net.IP, siteId int) error {
	logger.Debug("Adding dns record for domain %s with IP %s (siteId=%d)", domain, ip.String(), siteId)
	return p.recordStore.AddRecord(domain, ip, siteId)
}

// RemoveDNSRecord removes a DNS record from the local store
// If ip is nil, removes all records for the domain
func (p *DNSProxy) RemoveDNSRecord(domain string, ip net.IP) {
	p.recordStore.RemoveRecord(domain, ip)
}

// RemoveDNSRecordForSite removes DNS records for a domain that are owned by a specific site.
// If ip is nil, removes all records for the domain that are owned by that site.
func (p *DNSProxy) RemoveDNSRecordForSite(domain string, ip net.IP, siteId int) {
	p.recordStore.RemoveRecordForSite(domain, ip, siteId)
}

// GetDNSRecords returns all IP addresses for a domain and record type.
// The second return value indicates whether the domain exists.
func (p *DNSProxy) GetDNSRecords(domain string, recordType RecordType) ([]net.IP, bool) {
	return p.recordStore.GetRecords(domain, recordType)
}

// ClearDNSRecords removes all DNS records from the local store
func (p *DNSProxy) ClearDNSRecords() {
	p.recordStore.Clear()
}

func PickIPFromSubnet(subnet string) (netip.Addr, error) {
	// given a subnet in CIDR notation, pick the first usable IP
	prefix, err := netip.ParsePrefix(subnet)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid subnet: %w", err)
	}

	// Pick the first usable IP address from the subnet
	ip := prefix.Addr().Next()
	if !ip.IsValid() {
		return netip.Addr{}, fmt.Errorf("no valid IP address found in subnet: %s", subnet)
	}

	return ip, nil
}
