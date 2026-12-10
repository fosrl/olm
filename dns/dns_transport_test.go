package dns

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// fakeUpstream serves name with count A records over UDP and TCP on one
// loopback port. A compliant server truncates UDP answers to the size the
// query allows and sets TC; otherwise it sends them whole, like routers
// that ignore the 512-byte limit.
func fakeUpstream(t *testing.T, name string, count int, compliant bool) string {
	t.Helper()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Name == name {
			for i := range count {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(10, 1, byte(i/256), byte(i%256)),
				})
			}
		}
		if opt := r.IsEdns0(); opt != nil {
			m.SetEdns0(opt.UDPSize(), false)
		}
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp && compliant {
			size := dns.MinMsgSize
			if opt := r.IsEdns0(); opt != nil {
				size = int(opt.UDPSize())
			}
			m.Truncate(size)
		}
		m.Compress = true
		w.WriteMsg(m)
	})

	for range 10 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp4", pc.LocalAddr().String())
		if err != nil {
			pc.Close()
			continue
		}
		udpServer := &dns.Server{PacketConn: pc, Handler: handler}
		tcpServer := &dns.Server{Listener: ln, Handler: handler}
		go udpServer.ActivateAndServe()
		go tcpServer.ActivateAndServe()
		t.Cleanup(func() {
			udpServer.Shutdown()
			tcpServer.Shutdown()
		})
		return pc.LocalAddr().String()
	}
	t.Fatal("no loopback port free for both UDP and TCP")
	return ""
}

// startProxy runs the proxy's UDP and TCP listeners with upstream as its
// only upstream server and returns a client netstack connected to it.
func startProxy(t *testing.T, upstream string) (*DNSProxy, func(network string) net.Conn) {
	t.Helper()
	proxy, err := NewDNSProxy(nil, 1280, "100.96.128.0/24", []string{upstream}, false, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Stop)
	proxy.wg.Add(2)
	go proxy.runDNSListener()
	go proxy.runTCPDNSListener()

	client := newClientStack(t, proxy)
	proxyAddr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(proxy.GetProxyIP().As4()), Port: DNSPort}
	dial := func(network string) net.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var conn net.Conn
		var err error
		if network == "tcp" {
			conn, err = gonet.DialContextTCP(ctx, client, proxyAddr, ipv4.ProtocolNumber)
		} else {
			conn, err = gonet.DialUDP(client, nil, &proxyAddr, ipv4.ProtocolNumber)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	return proxy, dial
}

// exchange sends a query for name without EDNS0 over conn.
func exchange(t *testing.T, conn net.Conn, name string) *dns.Msg {
	t.Helper()
	query := new(dns.Msg)
	query.SetQuestion(name, dns.TypeA)
	co := &dns.Conn{Conn: conn, UDPSize: dns.MaxMsgSize}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := co.WriteMsg(query); err != nil {
		t.Fatal(err)
	}
	response, err := co.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	if response.Id != query.Id {
		t.Fatalf("response ID %d, want %d", response.Id, query.Id)
	}
	return response
}

func TestProxyAnswersOverTCP(t *testing.T) {
	// 100 A records are over 1232 bytes even compressed, so a compliant
	// upstream truncates them over UDP and the proxy has to retry over TCP.
	const name = "big.example."
	_, dial := startProxy(t, fakeUpstream(t, name, 100, true))

	udpResponse := exchange(t, dial("udp"), name)
	if !udpResponse.Truncated {
		t.Errorf("UDP answer without EDNS0: TC not set (%d answers)", len(udpResponse.Answer))
	}

	conn := dial("tcp")
	for i := range 2 { // two queries on one connection
		response := exchange(t, conn, name)
		if response.Truncated || len(response.Answer) != 100 {
			t.Errorf("TCP query %d: TC=%v with %d answers, want all 100", i, response.Truncated, len(response.Answer))
		}
	}
}

// TestProxyReadsOversizedUDPAnswers covers upstreams that send more than 512
// bytes over UDP without setting TC. Read with a 512-byte buffer, the reply
// was cut and the query went unanswered.
func TestProxyReadsOversizedUDPAnswers(t *testing.T) {
	const name = "mid.example."
	_, dial := startProxy(t, fakeUpstream(t, name, 40, false))

	udpResponse := exchange(t, dial("udp"), name)
	if !udpResponse.Truncated {
		t.Errorf("UDP answer without EDNS0: TC not set (%d answers)", len(udpResponse.Answer))
	}
	if udpResponse.IsEdns0() != nil {
		t.Error("UDP answer has an OPT record the client did not ask for")
	}
	response := exchange(t, dial("tcp"), name)
	if len(response.Answer) != 40 || response.IsEdns0() != nil {
		t.Errorf("TCP answer: %d answers, OPT %v; want 40 and no OPT", len(response.Answer), response.IsEdns0())
	}
}

func TestProxyAnswersServfailWithoutUpstream(t *testing.T) {
	// Nothing listens here, so the upstream query fails at once.
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := pc.LocalAddr().String()
	pc.Close()

	_, dial := startProxy(t, dead)
	for _, network := range []string{"udp", "tcp"} {
		response := exchange(t, dial(network), "any.example.")
		if response.Rcode != dns.RcodeServerFailure {
			t.Errorf("%s: rcode %s, want SERVFAIL", network, dns.RcodeToString[response.Rcode])
		}
	}
}

func TestForwardWithEDNSKeepsClientOPT(t *testing.T) {
	query := new(dns.Msg)
	query.SetQuestion("x.example.", dns.TypeA)
	query.SetEdns0(4096, true)
	var sent *dns.Msg
	forwardWithEDNS(query, func(m *dns.Msg) *dns.Msg {
		sent = m
		r := new(dns.Msg)
		r.SetReply(m)
		return r
	})
	if sent != query {
		t.Error("a query with EDNS0 must be forwarded unchanged")
	}

	query = new(dns.Msg)
	query.SetQuestion("x.example.", dns.TypeA)
	response := forwardWithEDNS(query, func(m *dns.Msg) *dns.Msg {
		sent = m
		r := new(dns.Msg)
		r.SetReply(m)
		r.SetEdns0(1232, false)
		return r
	})
	if opt := sent.IsEdns0(); opt == nil || opt.UDPSize() != forwardedUDPSize {
		t.Errorf("forwarded OPT = %v, want UDP size %d", opt, forwardedUDPSize)
	}
	if query.IsEdns0() != nil {
		t.Error("the client's query must not be modified")
	}
	if response.IsEdns0() != nil {
		t.Error("OPT record not removed from the answer")
	}
}
