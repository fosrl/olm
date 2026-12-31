//go:build linux

package olm

import (
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fosrl/newt/bind"
	"github.com/fosrl/newt/holepunch"
	"github.com/vishvananda/netlink"
)

func ipCmd(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v %s", args, err, strings.TrimSpace(string(out)))
	}
}

func txPackets(t *testing.T, name string) uint64 {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("link %s: %v", name, err)
	}
	return link.Attrs().Statistics.TxPackets
}

// sendsVia sends one packet from conn to dst and returns the interface it
// left through.
func sendsVia(t *testing.T, conn *net.UDPConn, dst string, ifaces ...string) string {
	t.Helper()
	before := make(map[string]uint64, len(ifaces))
	for _, name := range ifaces {
		before[name] = txPackets(t, name)
	}
	if _, err := conn.WriteToUDP([]byte("x"), &net.UDPAddr{IP: net.ParseIP(dst), Port: 9}); err != nil {
		t.Fatalf("send to %s: %v", dst, err)
	}
	for _, name := range ifaces {
		if txPackets(t, name) > before[name] {
			return name
		}
	}
	return ""
}

// TestPhysicalBindNetns checks that the shared socket's packets to a site
// endpoint inside a CIDR routed through the tunnel leave through the
// physical interface (fosrl/windows-linux#102), that the pin follows the
// default route to another interface, and that it is cleared when there is
// no default route. It modifies the routing table, so it only runs inside a
// throwaway network namespace:
//
//	NETNS_TEST=1 unshare -rn go test ./olm -run TestPhysicalBindNetns -v
func TestPhysicalBindNetns(t *testing.T) {
	if os.Getenv("NETNS_TEST") == "" {
		t.Skip()
	}
	ipCmd(t, "link", "set", "lo", "up")
	for _, l := range []struct{ name, addr string }{
		{"phys0", "10.0.0.2/24"},
		{"phys1", "10.1.0.2/24"},
		{"olm", "100.89.0.2/32"},
	} {
		ipCmd(t, "link", "add", l.name, "type", "dummy")
		ipCmd(t, "link", "set", l.name, "up")
		ipCmd(t, "addr", "add", l.addr, "dev", l.name)
	}
	ipCmd(t, "route", "add", "default", "via", "10.0.0.1", "dev", "phys0")
	ipCmd(t, "route", "add", "172.16.0.0/16", "dev", "olm")
	ifaces := []string{"phys0", "phys1", "olm"}
	const endpoint = "172.16.2.118"

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	if got := sendsVia(t, conn, endpoint, ifaces...); got != "olm" {
		t.Fatalf("unpinned socket sent via %q, want olm (test setup)", got)
	}

	o := &Olm{}
	o.pinToPhysicalInterface(conn, "olm")
	if got := sendsVia(t, conn, endpoint, ifaces...); got != "phys0" {
		t.Fatalf("pinned socket sent via %q, want phys0", got)
	}
	// IPv4-mapped destinations on the dual-stack socket use the IPv4 pin.
	if got := sendsVia(t, conn, "::ffff:"+endpoint, ifaces...); got != "phys0" {
		t.Fatalf("pinned socket sent v4-mapped via %q, want phys0", got)
	}

	sb, err := bind.New(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer sb.Close()
	o.startPhysicalBindWatcher(sb, "olm")
	defer o.stopPhysicalBindWatcher()

	waitUntil := func(what, want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if sendsVia(t, conn, endpoint, ifaces...) == want {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}

	// The default route moves to phys1: the watcher re-pins.
	ipCmd(t, "route", "del", "default", "dev", "phys0")
	ipCmd(t, "route", "add", "default", "via", "10.1.0.1", "dev", "phys1")
	waitUntil("pin to follow the default route to phys1", "phys1")

	// No default route at all: the pin is cleared and the routing table
	// decides again.
	ipCmd(t, "route", "del", "default", "dev", "phys1")
	waitUntil("pin to be cleared", "olm")
}

// TestPhysicalBindExitNodeRoutesNetns checks that the socket only stays
// pinned while the pinned interface leads to the exit node (#239). Like
// TestPhysicalBindNetns, it only runs inside a throwaway network namespace:
//
//	NETNS_TEST=1 unshare -rn go test ./olm -run TestPhysicalBindExitNodeRoutesNetns -v
func TestPhysicalBindExitNodeRoutesNetns(t *testing.T) {
	if os.Getenv("NETNS_TEST") == "" {
		t.Skip()
	}
	const exitNode = "203.0.113.7"
	const exitNodeV6 = "2001:db8:7::7"
	ifaces := []string{"lo", "wan0", "wan1", "vpn0", "tun0"}

	tests := []struct {
		name     string
		routes   []string
		exitNode string
		others   []string // more exit nodes
		want     string   // interface the packet to exitNode leaves through
		pinned   bool
	}{
		{
			name:     "default route",
			exitNode: exitNode,
			want:     "wan0",
			pinned:   true,
		},
		{
			name:     "a policy rule sends everything into another VPN",
			routes:   []string{"route add default dev vpn0 table 100", "rule add pref 100 lookup 100"},
			exitNode: exitNode,
			want:     "vpn0",
		},
		{
			name:     "a policy rule sends only the exit node into another VPN",
			routes:   []string{"route add default dev vpn0 table 100", "rule add pref 100 to " + exitNode + " lookup 100"},
			exitNode: exitNode,
			want:     "vpn0",
		},
		{
			name:     "a policy rule for IPv6",
			routes:   []string{"-6 route add default dev vpn0 table 100", "-6 rule add pref 100 lookup 100"},
			exitNode: exitNodeV6,
			want:     "vpn0",
		},
		{
			name:     "a more specific route leads through another interface",
			routes:   []string{"route add 203.0.113.0/24 dev wan1"},
			exitNode: exitNode,
			want:     "wan1",
		},
		{
			name:     "the exit node runs on this host",
			exitNode: "10.0.0.2",
			want:     "lo",
		},
		{
			name:     "a resource route takes the exit node into the tunnel",
			routes:   []string{"route add 203.0.113.0/24 dev tun0"},
			exitNode: exitNode,
			want:     "wan0",
			pinned:   true,
		},
		{
			name: "the default route has two next hops",
			routes: []string{
				"route del default dev wan0",
				"route add default nexthop via 10.0.0.1 dev wan0 nexthop via 10.1.0.1 dev wan1",
			},
			exitNode: exitNode,
			// The kernel picks a next hop per address: some of these get wan1.
			others: []string{
				"203.0.113.8", "203.0.113.9", "203.0.113.10", "203.0.113.11", "203.0.113.12",
				"203.0.113.13", "203.0.113.14", "203.0.113.15", "203.0.113.16", "203.0.113.17",
			},
			want:   "wan0",
			pinned: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, l := range []struct{ name, addr, addr6 string }{
				{"wan0", "10.0.0.2/24", "2001:db8:a::2/64"},
				{"wan1", "10.1.0.2/24", "2001:db8:b::2/64"},
				{"vpn0", "10.2.0.2/24", "2001:db8:c::2/64"},
				{"tun0", "100.89.0.2/32", "2001:db8:d::2/128"},
			} {
				ipCmd(t, "link", "add", l.name, "type", "dummy")
				t.Cleanup(func() { ipCmd(t, "link", "del", l.name) })
				ipCmd(t, "link", "set", l.name, "up")
				ipCmd(t, "addr", "add", l.addr, "dev", l.name)
				ipCmd(t, "addr", "add", l.addr6, "dev", l.name, "nodad")
			}
			ipCmd(t, "link", "set", "lo", "up")
			ipCmd(t, "route", "add", "default", "via", "10.0.0.1", "dev", "wan0")
			ipCmd(t, "-6", "route", "add", "default", "via", "2001:db8:a::1", "dev", "wan0")
			for _, cmd := range tt.routes {
				args := strings.Fields(cmd)
				ipCmd(t, args...)
				if i := slices.Index(args, "rule"); i >= 0 {
					args[i+1] = "del"
					t.Cleanup(func() { ipCmd(t, args...) })
				}
			}

			conn, err := net.ListenUDP("udp", nil)
			if err != nil {
				t.Fatal(err)
			}
			sb, err := bind.New(conn)
			if err != nil {
				t.Fatal(err)
			}
			defer sb.Close()

			o := &Olm{sharedBind: sb, tunnelConfig: TunnelConfig{InterfaceName: "tun0"}}
			o.holePunchManager = holepunch.NewManager(sb, "id", "olm", "key", nil)
			o.holePunchManager.SetEnabled(false)   // sendsVia sends the packet
			o.pinToPhysicalInterface(conn, "tun0") // as initTunnelInfo does
			exitNodes := []SyncExitNode{{Endpoint: tt.exitNode}}
			for _, endpoint := range tt.others {
				exitNodes = append(exitNodes, SyncExitNode{Endpoint: endpoint})
			}
			o.syncExitNodes(exitNodes)

			if got := sendsVia(t, conn, tt.exitNode, ifaces...); got != tt.want {
				t.Errorf("sent via %q, want %q", got, tt.want)
			}
			index := o.physicalBindPin.v4
			if strings.Contains(tt.exitNode, ":") {
				index = o.physicalBindPin.v6
			}
			if pinned := index != 0; pinned != tt.pinned {
				t.Errorf("pinned = %v, want %v", pinned, tt.pinned)
			}
		})
	}
}
