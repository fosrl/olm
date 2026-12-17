package dns

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/miekg/dns"
)

func boolPtr(b bool) *bool { return &b }

func TestMatchDomainJSONAcceptsStringsAndObjects(t *testing.T) {
	var entries []MatchDomain
	data := `["*.proxy.internal", {"domain": "*.corp.internal", "servers": ["10.0.0.53", "10.0.0.54"], "tunnel": true}, {"domain": "*.lan"}]`
	if err := json.Unmarshal([]byte(data), &entries); err != nil {
		t.Fatal(err)
	}
	want := []MatchDomain{
		{Domain: "*.proxy.internal"},
		{Domain: "*.corp.internal", Servers: []string{"10.0.0.53", "10.0.0.54"}, Tunnel: boolPtr(true)},
		{Domain: "*.lan"},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("got %+v, want %+v", entries, want)
	}

	// Entries that only name a pattern are written back as strings, so older
	// versions can still read the list.
	out, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	const wantJSON = `["*.proxy.internal",{"domain":"*.corp.internal","servers":["10.0.0.53","10.0.0.54"],"tunnel":true},"*.lan"]`
	if string(out) != wantJSON {
		t.Errorf("marshal: got %s, want %s", out, wantJSON)
	}
}

func TestMatchDomainJSONRejectsOtherTypes(t *testing.T) {
	var entries []MatchDomain
	if err := json.Unmarshal([]byte(`[42]`), &entries); err == nil {
		t.Error("a number was accepted as a match domain")
	}
}

func TestParseMatchDomains(t *testing.T) {
	entries, err := ParseMatchDomains(" *.a.internal, *.b.internal ,,")
	if err != nil {
		t.Fatal(err)
	}
	if want := MatchDomainsFromStrings([]string{"*.a.internal", "*.b.internal"}); !reflect.DeepEqual(entries, want) {
		t.Errorf("comma-separated: got %+v, want %+v", entries, want)
	}

	entries, err = ParseMatchDomains(`[{"domain":"*.corp.internal","servers":["10.0.0.53"],"tunnel":false},"*.a.internal"]`)
	if err != nil {
		t.Fatal(err)
	}
	want := []MatchDomain{
		{Domain: "*.corp.internal", Servers: []string{"10.0.0.53"}, Tunnel: boolPtr(false)},
		{Domain: "*.a.internal"},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Errorf("JSON: got %+v, want %+v", entries, want)
	}

	if _, err := ParseMatchDomains(`[{"domain":`); err == nil {
		t.Error("invalid JSON was accepted")
	}
}

func TestNormalizeDNSServer(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.53":          "10.0.0.53:53",
		" 10.0.0.53:5353 ":   "10.0.0.53:5353",
		"2001:db8::1":        "[2001:db8::1]:53",
		"[2001:db8::1]":      "[2001:db8::1]:53",
		"[2001:db8::1]:5353": "[2001:db8::1]:5353",
	} {
		got, err := NormalizeDNSServer(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDNSServer(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"dns.example.com", "dns.example.com:53", ""} {
		if got, err := NormalizeDNSServer(in); err == nil {
			t.Errorf("NormalizeDNSServer(%q) = %q, want an error", in, got)
		}
	}
}

func TestRouteForPicksFirstMatchingEntry(t *testing.T) {
	proxy, err := NewDNSProxy(nil, 1280, "100.96.128.0/24", []string{"127.0.0.1:53"}, false, "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Stop)

	// No match domains: every name is handled with the default route.
	if route, matched := proxy.routeFor("anything.example."); !matched || route.servers != nil || route.tunnel != nil {
		t.Errorf("no match domains: got %+v, %v", route, matched)
	}

	proxy.SetMatchDomains([]MatchDomain{
		{Domain: "db.corp.internal", Servers: []string{"10.0.0.99"}},
		{Domain: "*.Corp.Internal", Servers: []string{"10.0.0.53", "not-an-ip"}, Tunnel: boolPtr(false)},
		{Domain: "*.broken.internal", Servers: []string{"not-an-ip"}},
		{Domain: "*.internal"},
	})

	cases := []struct {
		name    string
		matched bool
		servers []string
	}{
		{"db.corp.internal.", true, []string{"10.0.0.99:53"}},
		{"WEB.corp.internal", true, []string{"10.0.0.53:53"}},
		// The entry whose servers are all invalid is dropped, so the name
		// falls through to the next entry.
		{"x.broken.internal.", true, nil},
		{"proxy.internal.", true, nil},
		{"example.com.", false, nil},
	}
	for _, c := range cases {
		route, matched := proxy.routeFor(c.name)
		if matched != c.matched || !reflect.DeepEqual(route.servers, c.servers) {
			t.Errorf("routeFor(%q) = %+v, %v; want servers %v, matched %v", c.name, route, matched, c.servers, c.matched)
		}
	}
}

func TestRouteTargetFallsBackToUpstreamAndTunnelSetting(t *testing.T) {
	proxy := &DNSProxy{upstreamDNS: []string{"1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53"}, tunnelDNS: true}

	servers, tunnel := proxy.routeTarget(matchRoute{})
	if !reflect.DeepEqual(servers, []string{"1.1.1.1:53", "1.0.0.1:53"}) || !tunnel {
		t.Errorf("default route: got %v, tunnel=%v", servers, tunnel)
	}

	servers, tunnel = proxy.routeTarget(matchRoute{servers: []string{"10.0.0.53:53"}, tunnel: boolPtr(false)})
	if !reflect.DeepEqual(servers, []string{"10.0.0.53:53"}) || tunnel {
		t.Errorf("own servers: got %v, tunnel=%v", servers, tunnel)
	}
}

func TestResolveSendsMatchDomainsToTheirServers(t *testing.T) {
	// Each fake server answers its own name only, with a different number of
	// records, so the answer shows which server the proxy asked.
	upstream := fakeUpstream(t, "www.example.internal.", 2, true)
	corp := fakeUpstream(t, "db.corp.internal.", 1, true)

	proxy, err := NewDNSProxy(nil, 1280, "100.96.128.0/24", []string{upstream}, false, "", []MatchDomain{
		{Domain: "*.corp.internal", Servers: []string{corp}},
		{Domain: "*.example.internal"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Stop)

	for name, wantAnswers := range map[string]int{
		"db.corp.internal.":     1, // the entry's own server
		"www.example.internal.": 2, // no servers on the entry: the upstream
	} {
		query := new(dns.Msg)
		query.SetQuestion(name, dns.TypeA)
		response := proxy.resolve(query)
		if response == nil || response.Rcode != dns.RcodeSuccess || len(response.Answer) != wantAnswers {
			t.Errorf("%s: got %v, want %d answers", name, response, wantAnswers)
		}
	}
}

func TestDirectMatchDomainServers(t *testing.T) {
	entries := []MatchDomain{
		{Domain: "*.a.internal", Servers: []string{"10.0.0.1"}},
		{Domain: "*.b.internal", Servers: []string{"10.0.0.2"}, Tunnel: boolPtr(true)},
		{Domain: "*.c.internal", Servers: []string{"10.0.0.3", "bad"}, Tunnel: boolPtr(false)},
		{Domain: "*.d.internal"},
	}
	if got, want := DirectMatchDomainServers(entries, false), []string{"10.0.0.1:53", "10.0.0.3:53"}; !reflect.DeepEqual(got, want) {
		t.Errorf("tunnel DNS off: got %v, want %v", got, want)
	}
	// With tunnel DNS on, only the entry that turns the tunnel off is direct.
	if got, want := DirectMatchDomainServers(entries, true), []string{"10.0.0.3:53"}; !reflect.DeepEqual(got, want) {
		t.Errorf("tunnel DNS on: got %v, want %v", got, want)
	}
}
