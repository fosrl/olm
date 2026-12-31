package monitor

import (
	"net"
	"testing"
)

func TestIsLocalNetworkEndpoint(t *testing.T) {
	var addrs []net.Addr
	for _, cidr := range []string{"192.168.1.5/24", "2001:db8:1:2::5/64", "2001:db8:9::7/128", "203.0.113.5/28"} {
		ip, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		addrs = append(addrs, &net.IPNet{IP: ip, Mask: ipNet.Mask})
	}

	for endpoint, want := range map[string]bool{
		"192.168.1.20:51820":          true,
		"10.4.0.2:51820":              true, // private, in a subnet behind a router
		"[::ffff:192.168.1.20]:51820": true,
		"[fd12::1]:51820":             true,
		"[2001:db8:1:2::99]:51820":    true, // same /64
		"[2001:db8:1:3::99]:51820":    false,
		"[2001:db8:9::8]:51820":       false,
		"203.0.113.6:51820":           true,  // same public subnet
		"198.51.100.7:40000":          false, // port mapped on a router
		"not an endpoint":             false,
	} {
		if got := isLocalNetworkEndpoint(endpoint, addrs); got != want {
			t.Errorf("isLocalNetworkEndpoint(%q) = %v, want %v", endpoint, got, want)
		}
	}

	if isLocalNetworkEndpoint("[2001:db8:1:2::99]:51820", nil) {
		t.Error("a public endpoint is local without interface addresses")
	}
}
