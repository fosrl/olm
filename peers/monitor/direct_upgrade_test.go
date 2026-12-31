package monitor

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/fosrl/olm/websocket"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestDirectUpgradePunchDelayDoublesUpToMax(t *testing.T) {
	var u directUpgrade
	u.relayed(start)
	now := start
	for _, want := range []time.Duration{30, 60, 120, 240, 300, 300} {
		want *= time.Second
		if wait := u.nextPunch.Sub(now); wait < want || wait > want+want/5 {
			t.Fatalf("next punch in %v, want %v plus up to 20%%", wait, want)
		}
		now = u.nextPunch
		u.punched(now)
	}
}

func TestDirectUpgradeNeedsConsecutiveSuccesses(t *testing.T) {
	var u directUpgrade
	u.relayed(start)
	var got []bool
	for _, success := range []bool{true, true, false, true, true, true} {
		got = append(got, u.probed(start, success))
	}
	if want := []bool{false, false, false, false, false, true}; !slices.Equal(got, want) {
		t.Fatalf("probed = %v, want %v", got, want)
	}
}

func TestDirectUpgradeHoldsAfterShortDirectConnection(t *testing.T) {
	var u directUpgrade
	u.relayed(start)
	u.directAt = start
	failedAt := start.Add(10 * time.Second)
	u.relayed(failedAt)

	for i := 0; i < 5; i++ {
		if u.probed(failedAt.Add(59*time.Second), true) {
			t.Fatal("switched to direct again while on hold")
		}
	}
	if !u.probed(failedAt.Add(time.Minute), true) {
		t.Fatal("still on hold after the doubled delay")
	}

	// A network change ends the hold: the old failure says nothing about the new network.
	u.relayed(failedAt)
	u.networkChanged(failedAt)
	if u.probed(failedAt, true); !u.holdUntil.IsZero() {
		t.Fatal("still on hold after a network change")
	}

	// One that lasted is not a flap.
	u.directAt = start
	u.relayed(start.Add(time.Hour))
	if !u.holdUntil.IsZero() || u.delay != directUpgradeMinDelay {
		t.Fatalf("holdUntil=%v delay=%v after a lasting direct connection", u.holdUntil, u.delay)
	}
}

func TestNewSiteEndpointEndsHold(t *testing.T) {
	pm := newTestPeerMonitor(t)
	pm.holepunchEndpoints[1] = "192.0.2.1:1000"
	pm.MarkPeerRelayed(1, true)
	pm.MarkPeerRelayed(1, false)
	pm.MarkPeerRelayed(1, true)

	pm.UpdateHolepunchEndpoint(1, "192.0.2.1:1000")
	if pm.directUpgrades[1].holdUntil.IsZero() {
		t.Fatal("not on hold after a short direct connection")
	}
	pm.UpdateHolepunchEndpoint(1, "192.0.2.2:1000")
	if !pm.directUpgrades[1].holdUntil.IsZero() {
		t.Fatal("still on hold after the site moved")
	}
}

func TestTakeDuePunches(t *testing.T) {
	pm := newTestPeerMonitor(t)
	pm.running = true
	pm.monitors = map[int]*Client{1: nil, 2: nil, 3: nil}
	pm.relayedPeers = map[int]bool{1: true, 2: false, 3: true}
	pm.localActiveEndpoint[3] = "192.168.1.2:51820"

	if got := pm.takeDuePunches(start); !slices.Equal(got, []int{1}) {
		t.Fatalf("due = %v, want only the relayed site without a local connection", got)
	}
	if got := pm.takeDuePunches(start.Add(time.Second)); len(got) != 0 {
		t.Fatalf("due = %v right after a punch, want none", got)
	}

	later := start.Add(time.Hour)
	pm.SetPeerHolepunchInterval(10*time.Minute, 10*time.Minute)
	if got := pm.takeDuePunches(later); len(got) != 0 {
		t.Fatalf("due = %v in low power mode, want none", got)
	}
	pm.ResetPeerHolepunchInterval()
	pm.SetDirectUpgradeDisabled(true)
	if got := pm.takeDuePunches(later); len(got) != 0 {
		t.Fatalf("due = %v with hole punching disabled, want none", got)
	}
}

func TestProbePunchedSitesRequestsUnrelayOnce(t *testing.T) {
	pm := newTestPeerMonitor(t)
	pm.running = true
	// Queues requests without sending them: the client was never connected
	pm.wsClient = &websocket.Client{}
	t.Cleanup(func() { pm.relayBatch.close(); pm.unrelayBatch.close() })
	reachable := startReachableEndpoint(t)
	pm.MarkPeerRelayed(1, true)
	pm.MarkPeerRelayed(2, true)
	_ = pm.sendRelay(1)

	pm.ProbePunchedSites(map[int]string{1: reachable, 2: startUnreachableEndpoint(t), 3: reachable})
	pm.ProbePunchedSites(map[int]string{1: reachable})

	pending := func(b *batchSender) (sites []int) {
		b.mu.Lock()
		defer b.mu.Unlock()
		for _, item := range b.items {
			sites = append(sites, item.siteID)
		}
		return sites
	}
	if got := pending(pm.unrelayBatch); !slices.Equal(got, []int{1}) {
		t.Errorf("pending unrelay requests = %v, want one for site 1", got)
	}
	if got := pending(pm.relayBatch); len(got) != 0 {
		t.Errorf("pending relay requests = %v, want the older one replaced", got)
	}
}

const siteIPv6 = "[2606:4700::1]:1000"

func TestSitesWithIPv6ArePunchedWithoutBeingRelayed(t *testing.T) {
	pm := newTestPeerMonitor(t)
	pm.running = true
	pm.monitors = map[int]*Client{1: nil, 2: nil, 3: nil}
	pm.localEndpoints = map[int][]string{1: {"192.168.1.2:1000", siteIPv6}, 2: {"192.168.1.3:1000", "[fd00::1]:1000"}, 3: {siteIPv6}}
	pm.localActiveEndpoint[3] = siteIPv6

	if got := pm.takeDuePunches(start); len(got) != 0 {
		t.Fatalf("due = %v without an IPv6 endpoint of our own, want none", got)
	}

	own := netip.MustParseAddrPort("[2606:4700::9]:2000")
	lookups := 0
	pm.SetIPv6EndpointSource(func(context.Context) (netip.AddrPort, bool) { lookups++; return own, true })
	pm.refreshOwnIPv6(context.Background(), start)
	if got := pm.takeDuePunches(start); !slices.Equal(got, []int{1}) {
		t.Fatalf("due = %v, want only the site with public IPv6 that isn't using it yet", got)
	}

	// The endpoint is looked up again only once it is old, and the backoff is kept if it
	// is still the same.
	pm.refreshOwnIPv6(context.Background(), start.Add(ownIPv6TTL-time.Second))
	pm.refreshOwnIPv6(context.Background(), start.Add(ownIPv6TTL))
	if lookups != 2 {
		t.Fatalf("looked up our endpoint %d times, want 2", lookups)
	}
	nextPunch := pm.directUpgrades[1].nextPunch
	if !nextPunch.After(start) {
		t.Fatal("no wait before the next punch")
	}

	// New addresses at either end are tried right away.
	own = netip.MustParseAddrPort("[2606:4700::a]:2000")
	pm.refreshOwnIPv6(context.Background(), start.Add(3*ownIPv6TTL))
	if got := pm.takeDuePunches(start.Add(3 * ownIPv6TTL)); !slices.Equal(got, []int{1}) {
		t.Fatalf("due = %v after our endpoint changed, want site 1", got)
	}
	pm.UpdateLocalEndpoints(1, []string{"[2606:4700::2]:1000"})
	if got := pm.takeDuePunches(start.Add(3 * ownIPv6TTL)); !slices.Equal(got, []int{1}) {
		t.Fatalf("due = %v after the site's address changed, want site 1", got)
	}
}

func TestIPv6EndpointIsNotLookedUpWithoutUse(t *testing.T) {
	pm := newTestPeerMonitor(t)
	pm.running = true
	pm.monitors = map[int]*Client{1: nil}
	pm.localEndpoints = map[int][]string{1: {"192.168.1.2:1000"}}
	pm.SetIPv6EndpointSource(func(context.Context) (netip.AddrPort, bool) {
		t.Error("looked up our IPv6 endpoint though no site has one")
		return netip.AddrPort{}, false
	})
	pm.refreshOwnIPv6(context.Background(), start)

	pm.localEndpoints[1] = []string{siteIPv6}
	pm.SetDirectUpgradeDisabled(true)
	pm.refreshOwnIPv6(context.Background(), start)
}

func TestSwitchToIPv6DropsPendingRelay(t *testing.T) {
	pm := newTestPeerMonitor(t)
	pm.running = true
	pm.wsClient = &websocket.Client{}
	pm.monitors = map[int]*Client{1: nil}
	t.Cleanup(func() { pm.relayBatch.close(); pm.localBatch.close() })
	var switched []string
	pm.SetLocalConnectionCallbacks(func(_ int, endpoint string) { switched = append(switched, endpoint) }, func(int) {})
	_ = pm.RequestRelay(1)

	pm.switchToIPv6(1, siteIPv6, time.Millisecond)
	pm.switchToIPv6(1, "[2606:4700::2]:1000", time.Millisecond)
	_ = pm.RequestRelay(1)

	if !slices.Equal(switched, []string{siteIPv6}) {
		t.Errorf("switched to %v, want only the first endpoint", switched)
	}
	pm.relayBatch.mu.Lock()
	defer pm.relayBatch.mu.Unlock()
	if len(pm.relayBatch.items) != 0 {
		t.Errorf("%d relay requests pending after switching to IPv6", len(pm.relayBatch.items))
	}
}

// After a network change, a direct address that stopped working is left within a few quick
// probes, and one that still works is kept.
func TestNetworkChangedRechecksDirectEndpoints(t *testing.T) {
	const deadSite, liveSite = 1, 2

	pm := newTestPeerMonitor(t)
	pm.running = true
	t.Cleanup(func() { pm.unlocalBatch.close(); pm.relayBatch.close() })

	endpoints := map[int]string{deadSite: startUnreachableEndpoint(t), liveSite: startReachableEndpoint(t)}
	for siteID, endpoint := range endpoints {
		pm.localEndpoints[siteID] = []string{endpoint}
		pm.localActiveEndpoint[siteID] = endpoint
	}
	fellBack := make(chan int, 2)
	pm.SetLocalConnectionCallbacks(func(int, string) {}, func(siteID int) { fellBack <- siteID })

	pm.NetworkChanged()

	select {
	case siteID := <-fellBack:
		if siteID != deadSite {
			t.Fatalf("site %d fell back, want %d", siteID, deadSite)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the unreachable site did not fall back")
	}
	select {
	case siteID := <-fellBack:
		t.Fatalf("site %d fell back too", siteID)
	case <-time.After(700 * time.Millisecond):
	}

	pm.mutex.Lock()
	defer pm.mutex.Unlock()
	if got := pm.localActiveEndpoint[liveSite]; got != endpoints[liveSite] {
		t.Errorf("active endpoint of the reachable site = %q, want %q", got, endpoints[liveSite])
	}
}
