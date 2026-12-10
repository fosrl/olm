package dns

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestLocalDNSTargets(t *testing.T) {
	tunnelIP := netip.MustParseAddr("100.64.0.2")
	ifaces := []hostInterface{
		{name: "eth0", prefixes: []netip.Prefix{netip.MustParsePrefix("10.20.40.15/19")}},
		{name: "wlan0", prefixes: []netip.Prefix{netip.MustParsePrefix("10.20.33.20/16")}},
		{name: "eth1", prefixes: []netip.Prefix{netip.MustParsePrefix("10.20.40.16/19")}},
		{name: "tun0", prefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/17")}},
	}

	got := localDNSTargets([]string{
		"192.168.1.1:53",  // stale server from a previous network
		"100.64.128.1:53", // only reachable through the tunnel
		"10.20.32.1:53",   // on eth0's /19, the longest attached prefix
		"not-an-address",
	}, ifaces, tunnelIP)

	want := []localDNSTarget{
		{server: "192.168.1.1:53"},
		{server: "100.64.128.1:53"},
		{server: "10.20.32.1:53", iface: "eth0", sources: []netip.Addr{
			netip.MustParseAddr("10.20.40.15"),
			netip.MustParseAddr("10.20.33.20"),
			netip.MustParseAddr("10.20.40.16"),
		}},
		{server: "not-an-address"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("localDNSTargets() = %+v, want %+v", got, want)
	}
}

func TestIsIPv6Address(t *testing.T) {
	for address, want := range map[string]bool{
		"10.20.32.1:53":          false,
		"[::ffff:10.20.32.1]:53": false,
		"[fd00::1]:53":           true,
		"not-an-address":         false,
	} {
		if got := isIPv6Address(address); got != want {
			t.Errorf("isIPv6Address(%q) = %v, want %v", address, got, want)
		}
	}
}
