package dns

import (
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// startLoopbackDNS serves A queries on 127.0.0.1 and returns its address.
func startLoopbackDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		w.WriteMsg(m)
	})}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })
	return pc.LocalAddr().String()
}

// fakeBindings replaces interfaceBindings for one test and records which
// bindings were tried.
func fakeBindings(t *testing.T, bindings ...interfaceBinding) *[]string {
	t.Helper()
	var tried []string
	saved := interfaceBindings
	interfaceBindings = nil
	for _, b := range bindings {
		interfaceBindings = append(interfaceBindings, interfaceBinding{name: b.name, bind: func(c syscall.RawConn, iface, address string) error {
			tried = append(tried, b.name)
			return b.bind(c, iface, address)
		}})
	}
	t.Cleanup(func() { interfaceBindings = saved })
	return &tried
}

// Stand-ins for the real bindings: one the kernel ignores (IP_UNICAST_IF
// on a connected socket before Linux 6.1), one that fails, and one that
// moves the source to 127.0.0.2, the "attached" address in these tests.
var (
	ignoredBinding = interfaceBinding{name: "ignored", bind: func(syscall.RawConn, string, string) error { return nil }}
	failingBinding = interfaceBinding{name: "failing", bind: func(syscall.RawConn, string, string) error { return unix.EPERM }}
	workingBinding = interfaceBinding{name: "working", bind: func(c syscall.RawConn, _, _ string) error {
		return setsockopt(c, func(fd int) error {
			return unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 2}})
		})
	}}
)

func TestDialLocalDNS(t *testing.T) {
	server := startLoopbackDNS(t)
	attached := netip.MustParseAddr("127.0.0.2")

	for _, tc := range []struct {
		name       string
		sources    []netip.Addr
		bindings   []interfaceBinding
		wantTried  []string
		wantSource string
	}{
		{
			// The routing table already picks an attached address, so
			// nothing is bound (and no reply can be filtered out).
			name:       "unbound already attached",
			sources:    []netip.Addr{netip.MustParseAddr("127.0.0.1"), attached},
			bindings:   []interfaceBinding{workingBinding},
			wantSource: "127.0.0.1",
		},
		{
			name:       "first binding honoured",
			sources:    []netip.Addr{attached},
			bindings:   []interfaceBinding{workingBinding, failingBinding},
			wantTried:  []string{"working"},
			wantSource: "127.0.0.2",
		},
		{
			// An old kernel accepts IP_UNICAST_IF but ignores it.
			name:       "ignored binding falls through",
			sources:    []netip.Addr{attached},
			bindings:   []interfaceBinding{ignoredBinding, workingBinding},
			wantTried:  []string{"ignored", "working"},
			wantSource: "127.0.0.2",
		},
		{
			name:       "failing binding falls through",
			sources:    []netip.Addr{attached},
			bindings:   []interfaceBinding{failingBinding, workingBinding},
			wantTried:  []string{"failing", "working"},
			wantSource: "127.0.0.2",
		},
		{
			name:       "nothing helps, send unbound",
			sources:    []netip.Addr{attached},
			bindings:   []interfaceBinding{ignoredBinding, failingBinding},
			wantTried:  []string{"ignored", "failing"},
			wantSource: "127.0.0.1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tried := fakeBindings(t, tc.bindings...)
			target := localDNSTarget{server: server, iface: "lo", sources: tc.sources}

			conn, err := dialLocalDNS(target, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			source := conn.LocalAddr().(*net.UDPAddr).IP.String()
			conn.Close()
			if source != tc.wantSource {
				t.Errorf("source = %s, want %s", source, tc.wantSource)
			}
			if !slices.Equal(*tried, tc.wantTried) {
				t.Errorf("tried %v, want %v", *tried, tc.wantTried)
			}

			query := new(dns.Msg)
			query.SetQuestion("example.com.", dns.TypeA)
			if _, err := queryLocalDNS(target, query, time.Second); err != nil {
				t.Errorf("queryLocalDNS: %v", err)
			}
		})
	}
}

func TestDialLocalDNSWithoutInterface(t *testing.T) {
	tried := fakeBindings(t, workingBinding)
	conn, err := dialLocalDNS(localDNSTarget{server: startLoopbackDNS(t)}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(*tried) != 0 {
		t.Errorf("tried %v, want no binding", *tried)
	}
}
