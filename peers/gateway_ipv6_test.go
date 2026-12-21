package peers

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fosrl/newt/network"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestGatewayCIDRsFollowTunnelIPv6(t *testing.T) {
	pm := &PeerManager{}
	if got := pm.gatewayCIDRsLocked(); !slices.Equal(got, []string{gatewayCIDR}) {
		t.Errorf("IPv4-only tunnel: gateway CIDRs = %v, want only %s", got, gatewayCIDR)
	}
	pm.localIPv6 = "fd50:616e:676f::6464:8005"
	if got := pm.gatewayCIDRsLocked(); !slices.Equal(got, []string{gatewayCIDR, gatewayCIDRv6}) {
		t.Errorf("dual-stack tunnel: gateway CIDRs = %v, want %s and %s", got, gatewayCIDR, gatewayCIDRv6)
	}
}

// The gateway site gets ::/0 in WireGuard alongside 0.0.0.0/0 when the
// tunnel has an IPv6 address, and loses both when it stops being the
// gateway; ::/0 stays pushable while resource routes are suppressed.
func TestGatewayClaimsIPv6DefaultRoute(t *testing.T) {
	network.ClearNetworkSettings()
	defer network.ClearNetworkSettings()

	dev, _ := newTestDevice(t)
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	peerPubKey := peerKey.PublicKey()

	pm := &PeerManager{
		device:             dev,
		peers:              make(map[int]SiteConfig),
		allowedIPOwners:    make(map[string]int),
		allowedIPClaims:    make(map[string]map[int]bool),
		lastOwnerChange:    make(map[string]time.Time),
		gatewaySiteIds:     make(map[int]bool),
		gatewayExcludedIPs: make(map[string]int),
		localIPv6:          "fd50:616e:676f::6464:8005",
	}
	pm.peers[5] = SiteConfig{SiteId: 5, PublicKey: peerPubKey.String(), ServerIP: "100.90.128.1/20"}
	if err := dev.IpcSet("public_key=" + hexKey(peerPubKey) + "\nallowed_ip=100.90.128.1/32\n"); err != nil {
		t.Fatalf("IpcSet: %v", err)
	}

	allowedIPs := func() []string {
		t.Helper()
		cfg, err := dev.IpcGet()
		if err != nil {
			t.Fatalf("IpcGet: %v", err)
		}
		var ips []string
		for _, line := range strings.Split(cfg, "\n") {
			if v, ok := strings.CutPrefix(line, "allowed_ip="); ok {
				ips = append(ips, v)
			}
		}
		return ips
	}

	pm.claimGatewayClaimLocked(5)
	got := allowedIPs()
	for _, want := range []string{"0.0.0.0/0", "::/0", "100.90.128.1/32"} {
		if !slices.Contains(got, want) {
			t.Errorf("after claim, allowed IPs %v missing %s", got, want)
		}
	}

	pm.resourceRoutesSuppressed = true
	if !pm.shouldPushAllowedIPLocked(gatewayCIDRv6) {
		t.Error("::/0 must stay pushable while resource routes are suppressed")
	}
	pm.resourceRoutesSuppressed = false

	pm.releaseGatewayClaimLocked(5)
	got = allowedIPs()
	if slices.Contains(got, "0.0.0.0/0") || slices.Contains(got, "::/0") {
		t.Errorf("after release, allowed IPs still hold a default route: %v", got)
	}
	if !slices.Contains(got, "100.90.128.1/32") {
		t.Errorf("after release, server IP was removed: %v", got)
	}
}
