package dns

import "testing"

// With tunnelDNS on, the host network's own DNS servers (the upstream when
// none is configured) can only answer through the tunnel via an exit node.
func TestRouteTargetHostDNSOutsideTunnel(t *testing.T) {
	hostDNS := []string{"10.0.2.3:53"}
	yes := true
	tests := []struct {
		name       string
		upstream   []string
		route      matchRoute
		exitNode   bool
		wantTunnel bool
	}{
		{name: "host DNS as upstream", upstream: hostDNS, wantTunnel: false},
		{name: "host DNS with exit node", upstream: hostDNS, exitNode: true, wantTunnel: true},
		{name: "configured upstream", upstream: []string{"192.168.200.24:53"}, wantTunnel: true},
		{name: "route tunnels explicitly", upstream: hostDNS, route: matchRoute{tunnel: &yes}, wantTunnel: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxy, err := NewDNSProxy(nil, 1280, "100.96.128.0/24", tt.upstream, false, "", nil, hostDNS)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(proxy.Stop)
			proxy.tunnelDNS = true
			proxy.SetExitNodeCheck(func() bool { return tt.exitNode })

			if _, tunnel := proxy.routeTarget(tt.route); tunnel != tt.wantTunnel {
				t.Fatalf("tunnel = %v, want %v", tunnel, tt.wantTunnel)
			}
		})
	}
}
