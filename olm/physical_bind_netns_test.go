//go:build linux

package olm

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/fosrl/newt/bind"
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
