package dns

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

// An alias usually has no public DNS entry, so upstream answers NXDOMAIN for
// it. Passing that on would tell the client that the alias doesn't exist.
func TestAliasQueriesOfOtherTypes(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		if r.Question[0].Name == "public.example." {
			m.SetReply(r)
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{"hello"},
			})
		} else {
			m.SetRcode(r, dns.RcodeNameError)
		}
		w.WriteMsg(m)
	})}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })

	proxy, err := NewDNSProxy(nil, 1280, "100.96.128.0/24", []string{pc.LocalAddr().String()}, false, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Stop)

	for _, name := range []string{"private.example", "public.example", "*.wild.example"} {
		if err := proxy.recordStore.AddRecord(name, net.ParseIP("10.0.0.1"), 0); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name    string
		qtype   uint16
		rcode   int
		answers int
	}{
		{"private.example.", dns.TypeAAAA, dns.RcodeSuccess, 0},
		{"private.example.", dns.TypeHTTPS, dns.RcodeSuccess, 0},
		{"private.example.", dns.TypeSVCB, dns.RcodeSuccess, 0},
		{"private.example.", dns.TypeMX, dns.RcodeSuccess, 0},
		{"host.wild.example.", dns.TypeTXT, dns.RcodeSuccess, 0},
		// Records that do exist upstream still come through.
		{"public.example.", dns.TypeTXT, dns.RcodeSuccess, 1},
		// But not ones that would lead the client around the alias.
		{"public.example.", dns.TypeHTTPS, dns.RcodeSuccess, 0},
		{"unknown.example.", dns.TypeHTTPS, dns.RcodeNameError, 0},
		{"unknown.example.", dns.TypeA, dns.RcodeNameError, 0},
	}
	for _, tt := range tests {
		query := new(dns.Msg)
		query.SetQuestion(tt.name, tt.qtype)
		response := proxy.resolve(query)
		if response.Rcode != tt.rcode || len(response.Answer) != tt.answers {
			t.Errorf("%s %s: rcode %s with %d answers, want %s with %d",
				tt.name, dns.TypeToString[tt.qtype],
				dns.RcodeToString[response.Rcode], len(response.Answer),
				dns.RcodeToString[tt.rcode], tt.answers)
		}
	}
}
