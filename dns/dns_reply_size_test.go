package dns

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/loopback"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

func TestHandleDNSQueryReplySize(t *testing.T) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{udp.NewProtocol},
	})
	defer s.Close()
	if err := s.CreateNIC(1, loopback.New()); err != nil {
		t.Fatal(err)
	}
	addr := tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: addr.WithPrefix(),
	}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	dial := func(port uint16) *gonet.UDPConn {
		conn, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: 1, Addr: addr, Port: port}, nil, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	server, client := dial(DNSPort), dial(5000)

	proxy := &DNSProxy{recordStore: NewDNSRecordStore()}
	addRecords := func(name string, count int) {
		for i := range count {
			if err := proxy.recordStore.AddRecord(name, net.ParseIP(fmt.Sprintf("10.1.0.%d", i+1)), 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Over 512 bytes without name compression, under it with.
	addRecords("medium.service.example.internal", 20)
	// Over 512 bytes even with name compression.
	addRecords("large.service.example.internal", 60)

	tests := []struct {
		name      string
		domain    string
		edns      uint16
		maxSize   int
		answers   int // 0 means some, but not all
		truncated bool
	}{
		{"compressed answer fits", "medium.service.example.internal.", 0, dns.MinMsgSize, 20, false},
		{"truncated without EDNS0", "large.service.example.internal.", 0, dns.MinMsgSize, 0, true},
		{"advertised size is used", "large.service.example.internal.", 4096, 4096, 60, false},
		{"small advertised size", "large.service.example.internal.", 100, dns.MinMsgSize, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			query := new(dns.Msg)
			query.SetQuestion(tt.domain, dns.TypeA)
			if tt.edns != 0 {
				query.SetEdns0(tt.edns, false)
			}
			data, err := query.Pack()
			if err != nil {
				t.Fatal(err)
			}

			proxy.handleDNSQuery(server, data, client.LocalAddr())

			buf := make([]byte, 8192)
			client.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := client.ReadFrom(buf)
			if err != nil {
				t.Fatal(err)
			}
			response := new(dns.Msg)
			if err := response.Unpack(buf[:n]); err != nil {
				t.Fatal(err)
			}

			if n > tt.maxSize {
				t.Errorf("reply is %d bytes, want at most %d", n, tt.maxSize)
			}
			if response.Truncated != tt.truncated {
				t.Errorf("TC = %v, want %v", response.Truncated, tt.truncated)
			}
			got := len(response.Answer)
			if tt.answers != 0 && got != tt.answers || tt.answers == 0 && (got == 0 || got >= 60) {
				t.Errorf("got %d answers", got)
			}
		})
	}
}
