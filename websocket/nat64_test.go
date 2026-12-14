package websocket

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/fosrl/newt/nat64"
)

func TestWithNAT64(t *testing.T) {
	t.Cleanup(func() { nat64.Set(netip.Prefix{}) })

	ips := []string{"203.0.113.7", "2001:db8::1", "10.0.0.1"}
	if got := withNAT64(ips); !slices.Equal(got, ips) {
		t.Fatalf("without a prefix: got %v, want %v", got, ips)
	}

	nat64.Set(netip.MustParsePrefix("64:ff9b::/96"))
	want := []string{"203.0.113.7", "2001:db8::1", "10.0.0.1", "64:ff9b::cb00:7107"}
	if got := withNAT64(ips); !slices.Equal(got, want) {
		t.Fatalf("with a prefix: got %v, want %v", got, want)
	}
	if !slices.Equal(ips, []string{"203.0.113.7", "2001:db8::1", "10.0.0.1"}) {
		t.Fatalf("input was modified: %v", ips)
	}
}
