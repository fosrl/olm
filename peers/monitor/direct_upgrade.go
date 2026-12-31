package monitor

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/newt/util"
)

// While a site is relayed, its side sends nothing to this client's own endpoint, so the
// site's NAT drops the holepunch monitor's probes and the monitor alone rarely notices that
// a direct connection has become possible. To find out, olm asks the server now and then
// for a punch: the server tells the site to send packets to this client, and answers olm
// with the site's current endpoint, at the same moment. olm probes that endpoint for a few
// seconds and asks to be unrelayed if the probes get through. Traffic stays on the relay
// until the server has answered that.
//
// Punches are also used to connect over IPv6. A site's public IPv6 addresses are among its
// local endpoints, so they are probed like the others, but a firewall at the site drops those
// probes until the site has sent something to this client's IPv6 address. The endpoints the
// server knows are often IPv4 on both sides, so olm finds out its own IPv6 endpoint and sends
// it along. IPv6 is preferred to a working IPv4 connection, so sites that aren't relayed are
// punched for it too.
const (
	// directUpgradeMinDelay is how long after being relayed a site is first punched. The
	// wait doubles after each punch, up to directUpgradeMaxDelay.
	directUpgradeMinDelay = 30 * time.Second
	directUpgradeMaxDelay = 5 * time.Minute
	// directUpgradeResetDelay is the wait after this client changed networks: long enough
	// for the server to learn the new endpoint from the hole punch sent on a rebind.
	directUpgradeResetDelay = 5 * time.Second
	// directUpgradeFlapWindow is how long a direct connection has to last to count as
	// working. One that is relayed again sooner is left on the relay for the current wait,
	// and that wait doubles.
	directUpgradeFlapWindow = 2 * time.Minute
	// directUpgradeSuccesses is how many probes in a row must succeed before switching.
	directUpgradeSuccesses = 3

	directUpgradeTick = 5 * time.Second
	// directUpgradeBatch is how many sites are punched per tick, so that a client with
	// thousands of relayed sites can probe each one while its site is still punching.
	directUpgradeBatch = probeConcurrency

	// ownIPv6TTL is how long this client's IPv6 endpoint is used before looking it up again,
	// which also notices that it changed.
	ownIPv6TTL = 2 * time.Minute
	// wakeDelay lets sites that are added together be punched together
	wakeDelay = 300 * time.Millisecond

	punchProbeDuration = 3 * time.Second
	punchProbeInterval = 200 * time.Millisecond
	punchProbeTimeout  = 400 * time.Millisecond
	// maxIPv6Probes bounds how many of a site's IPv6 endpoints are probed at once. The
	// server lists the best ones first.
	maxIPv6Probes = 4
)

// directUpgrade tracks the attempts to move one relayed site to a direct connection.
type directUpgrade struct {
	delay     time.Duration // wait before the next punch
	nextPunch time.Time
	holdUntil time.Time // don't switch to direct before this, after a short-lived one
	directAt  time.Time // when the site was last switched from relay to direct
	successes int       // probes in a row that succeeded while relayed
	probing   bool      // a probePunchedSite is running

	probingIPv6 bool // a probePunchedIPv6 is running
}

// relayed records that the site was just relayed and schedules its first punch.
func (u *directUpgrade) relayed(now time.Time) {
	u.successes = 0
	if !u.directAt.IsZero() && now.Sub(u.directAt) < directUpgradeFlapWindow {
		u.delay = min(max(u.delay, directUpgradeMinDelay)*2, directUpgradeMaxDelay)
		u.holdUntil = now.Add(u.delay)
	} else {
		u.delay = directUpgradeMinDelay
		u.holdUntil = time.Time{}
	}
	u.nextPunch = now.Add(jitter(u.delay))
}

// punched records that a punch was requested and schedules the one after it.
func (u *directUpgrade) punched(now time.Time) {
	u.delay = min(max(u.delay, directUpgradeMinDelay)*2, directUpgradeMaxDelay)
	u.nextPunch = now.Add(jitter(u.delay))
}

// networkChanged forgets past failures, since they say nothing about the new network.
func (u *directUpgrade) networkChanged(now time.Time) {
	u.delay = directUpgradeMinDelay
	u.nextPunch = now.Add(directUpgradeResetDelay)
	u.holdUntil = time.Time{}
	u.directAt = time.Time{}
	u.successes = 0
}

// probed records a probe result and reports whether to switch to a direct connection now.
func (u *directUpgrade) probed(now time.Time, success bool) bool {
	if !success {
		u.successes = 0
		return false
	}
	u.successes++
	return u.successes >= directUpgradeSuccesses && !now.Before(u.holdUntil)
}

// jitter returns d plus up to 20%, so clients relayed by the same event spread out.
func jitter(d time.Duration) time.Duration {
	return d + rand.N(d/5)
}

// upgradeLocked returns the upgrade state for siteID, creating it if needed. Must be called
// with pm.mutex held.
func (pm *PeerMonitor) upgradeLocked(siteID int) *directUpgrade {
	u, ok := pm.directUpgrades[siteID]
	if !ok {
		u = &directUpgrade{}
		pm.directUpgrades[siteID] = u
	}
	return u
}

// SetIPv6EndpointSource sets the function that looks up the public IPv6 endpoint sites can
// reach this client at. Without one, sites are not punched over IPv6.
func (pm *PeerMonitor) SetIPv6EndpointSource(source func(ctx context.Context) (netip.AddrPort, bool)) {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()
	pm.ipv6EndpointSource = source
}

// SetDirectUpgradeDisabled stops the monitor from asking for punches, for clients that have
// hole punching turned off.
func (pm *PeerMonitor) SetDirectUpgradeDisabled(disabled bool) {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()
	pm.directUpgradeDisabled = disabled
}

// NetworkChanged checks soon whether sites with a direct connection can still be reached, and
// makes relayed ones try for a direct connection again. Call it when this client's network
// changes.
func (pm *PeerMonitor) NetworkChanged() {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()
	now := time.Now()
	pm.ownIPv6 = netip.AddrPort{}
	pm.ownIPv6At = time.Time{}
	for siteID := range pm.monitors {
		if pm.relayedPeers[siteID] || pm.hasPublicIPv6Locked(siteID) {
			pm.upgradeLocked(siteID).networkChanged(now)
		}
	}

	if !pm.running || pm.holepunchTester == nil || pm.lowPowerLocked() {
		return
	}
	for siteID, endpoint := range pm.localActiveEndpoint {
		if endpoint != "" {
			go pm.recheckLocalEndpoint(siteID, endpoint)
		}
	}
	// Hole punched sites are found out by the regular checks, so run those often again
	select {
	case pm.holepunchUpdateChan <- struct{}{}:
	default:
	}
}

// ServerReconnected sends requests the server hasn't answered again soon, rather than when
// their backed off retry is due. Call it when the connection to the server is replaced.
func (pm *PeerMonitor) ServerReconnected() {
	for _, batch := range []*batchSender{pm.relayBatch, pm.unrelayBatch, pm.localBatch, pm.unlocalBatch} {
		batch.resendSoon()
	}
}

// hasPublicIPv6Locked reports whether the site can be tried over IPv6. Must be called with
// pm.mutex held.
func (pm *PeerMonitor) hasPublicIPv6Locked(siteID int) bool {
	return len(publicIPv6Endpoints(pm.localEndpoints[siteID])) > 0
}

// publicIPv6Endpoints returns the public IPv6 ones of a site's local endpoints, in order.
func publicIPv6Endpoints(endpoints []string) []string {
	var public []string
	for _, endpoint := range endpoints {
		if ap, err := netip.ParseAddrPort(endpoint); err == nil && util.IsPublicIPv6(ap.Addr()) {
			public = append(public, endpoint)
		}
	}
	return public
}

// wakeDirectUpgrades checks for due punches soon instead of at the next tick.
func (pm *PeerMonitor) wakeDirectUpgrades() {
	select {
	case pm.upgradeWake <- struct{}{}:
	default:
	}
}

// refreshOwnIPv6 looks up this client's IPv6 endpoint if a site could use it and the last
// answer is old. If it changed, sites are punched again right away.
func (pm *PeerMonitor) refreshOwnIPv6(ctx context.Context, now time.Time) {
	pm.mutex.Lock()
	source := pm.ipv6EndpointSource
	needed := false
	for siteID := range pm.monitors {
		if pm.localActiveEndpoint[siteID] == "" && pm.hasPublicIPv6Locked(siteID) {
			needed = true
			break
		}
	}
	fresh := !pm.ownIPv6At.IsZero() && now.Sub(pm.ownIPv6At) < ownIPv6TTL
	paused := !pm.running || pm.directUpgradeDisabled || pm.lowPowerLocked()
	pm.mutex.Unlock()
	if source == nil || !needed || fresh || paused {
		return
	}

	endpoint, ok := source(ctx)
	if ctx.Err() != nil {
		return
	}

	pm.mutex.Lock()
	defer pm.mutex.Unlock()
	pm.ownIPv6At = now
	if endpoint == pm.ownIPv6 {
		return
	}
	pm.ownIPv6 = endpoint
	if !ok {
		logger.Debug("This network has no public IPv6 address")
		return
	}
	logger.Info("Sites can try to reach this client over IPv6 at %s", endpoint)
	for siteID := range pm.monitors {
		if pm.hasPublicIPv6Locked(siteID) {
			u := pm.upgradeLocked(siteID)
			u.delay = 0
			u.nextPunch = now
		}
	}
}

// lowPowerLocked reports whether the client is in low power mode, which raises the holepunch
// interval past its usual maximum. Must be called with pm.mutex held.
func (pm *PeerMonitor) lowPowerLocked() bool {
	return pm.holepunchMinInterval > pm.defaultHolepunchMaxInterval
}

// runDirectUpgrades asks for punches as they come due, until stop is closed.
func (pm *PeerMonitor) runDirectUpgrades(stop <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()

	ticker := time.NewTicker(directUpgradeTick)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-pm.upgradeWake:
			select {
			case <-stop:
				return
			case <-time.After(wakeDelay):
			}
		case <-ticker.C:
		}

		// Older servers don't know the message
		if pm.wsClient == nil || !pm.wsClient.SupportsPunch() {
			continue
		}
		pm.refreshOwnIPv6(ctx, time.Now())
		siteIDs := pm.takeDuePunches(time.Now())
		if len(siteIDs) == 0 {
			continue
		}
		request := map[string]interface{}{"siteIds": siteIDs}
		pm.mutex.Lock()
		if pm.ownIPv6.IsValid() {
			request["endpoints"] = []string{pm.ownIPv6.String()}
		}
		pm.mutex.Unlock()
		// A lost request is not retried: the site comes due again anyway.
		if err := pm.wsClient.SendMessage("olm/wg/punch", request); err != nil {
			logger.Debug("Failed to request punches: %v", err)
		}
	}
}

// takeDuePunches returns the sites to ask a punch for now, and schedules their next one.
func (pm *PeerMonitor) takeDuePunches(now time.Time) []int {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()

	if !pm.running || pm.directUpgradeDisabled || pm.lowPowerLocked() {
		return nil
	}

	var due []int
	for siteID := range pm.monitors {
		tryIPv6 := pm.ownIPv6.IsValid() && pm.hasPublicIPv6Locked(siteID)
		if !pm.relayedPeers[siteID] && !tryIPv6 || pm.localActiveEndpoint[siteID] != "" {
			continue
		}
		u := pm.upgradeLocked(siteID)
		if now.Before(u.nextPunch) {
			continue
		}
		u.punched(now)
		if due = append(due, siteID); len(due) == directUpgradeBatch {
			break
		}
	}
	return due
}

// ProbePunchedSites probes the given sites, which are punching this client right now, over
// IPv6 and at their endpoint in endpoints if they are relayed. It switches to IPv6 if that
// answers, and otherwise asks to be unrelayed if the endpoint does. It blocks for a few
// seconds.
func (pm *PeerMonitor) ProbePunchedSites(endpoints map[int]string) {
	if pm.holepunchTester == nil {
		return
	}
	forEachSiteConcurrently(endpoints, func(siteID int, endpoint string) bool {
		var wg sync.WaitGroup
		wg.Go(func() { pm.probePunchedIPv6(siteID) })
		if endpoint != "" {
			pm.probePunchedSite(siteID, endpoint)
		}
		wg.Wait()
		return false
	})
}

// probePunchedIPv6 probes a site's public IPv6 endpoints for a few seconds and switches to the
// first that keeps answering.
func (pm *PeerMonitor) probePunchedIPv6(siteID int) {
	pm.mutex.Lock()
	endpoints := publicIPv6Endpoints(pm.localEndpoints[siteID])
	u := pm.upgradeLocked(siteID)
	if !pm.canUseIPv6Locked(siteID) || len(endpoints) == 0 || u.probingIPv6 {
		pm.mutex.Unlock()
		return
	}
	u.probingIPv6 = true
	pm.mutex.Unlock()

	defer func() {
		pm.mutex.Lock()
		u.probingIPv6 = false
		pm.mutex.Unlock()
	}()

	var wg sync.WaitGroup
	for _, endpoint := range endpoints[:min(len(endpoints), maxIPv6Probes)] {
		wg.Go(func() {
			successes := 0
			for deadline := time.Now().Add(punchProbeDuration); time.Now().Before(deadline); time.Sleep(punchProbeInterval) {
				result := pm.holepunchTester.TestEndpoint(endpoint, punchProbeTimeout)
				pm.mutex.Lock()
				canUse := pm.canUseIPv6Locked(siteID)
				pm.mutex.Unlock()
				if !canUse {
					return
				}
				if !result.Success {
					successes = 0
					continue
				}
				if successes++; successes == directUpgradeSuccesses {
					pm.switchToIPv6(siteID, endpoint, result.RTT)
					return
				}
			}
		})
	}
	wg.Wait()
}

// canUseIPv6Locked reports whether siteID could be moved to an IPv6 connection. Must be called
// with pm.mutex held.
func (pm *PeerMonitor) canUseIPv6Locked(siteID int) bool {
	_, tracked := pm.monitors[siteID]
	return tracked && pm.running && !pm.directUpgradeDisabled && pm.localActiveEndpoint[siteID] == ""
}

func (pm *PeerMonitor) switchToIPv6(siteID int, endpoint string, rtt time.Duration) {
	pm.mutex.Lock()
	if !pm.canUseIPv6Locked(siteID) {
		pm.mutex.Unlock()
		return
	}
	pm.localActiveEndpoint[siteID] = endpoint
	pm.localFailures[siteID] = 0
	pm.mutex.Unlock()

	logger.Info("Site %d can be reached over IPv6 at %s (RTT: %v), switching to it", siteID, endpoint, rtt)
	pm.relayBatch.cancelSite(siteID)
	pm.unrelayBatch.cancelSite(siteID)
	pm.activateLocalEndpoint(siteID, endpoint)
}

func (pm *PeerMonitor) probePunchedSite(siteID int, endpoint string) {
	pm.mutex.Lock()
	if !pm.canUpgradeLocked(siteID) || pm.upgradeLocked(siteID).probing {
		pm.mutex.Unlock()
		return
	}
	u := pm.upgradeLocked(siteID)
	u.probing = true
	pm.mutex.Unlock()

	defer func() {
		pm.mutex.Lock()
		u.probing = false
		pm.mutex.Unlock()
	}()

	for deadline := time.Now().Add(punchProbeDuration); time.Now().Before(deadline); time.Sleep(punchProbeInterval) {
		result := pm.holepunchTester.TestEndpoint(endpoint, punchProbeTimeout)
		pm.mutex.Lock()
		canUpgrade := pm.canUpgradeLocked(siteID)
		pm.mutex.Unlock()
		if !canUpgrade {
			return
		}
		if pm.recordRelayedProbe(siteID, result.Success) {
			return
		}
	}
	logger.Debug("No direct connection to relayed site %d at %s yet", siteID, endpoint)
}

// canUpgradeLocked reports whether siteID is relayed and could be moved to a direct
// connection. Must be called with pm.mutex held.
func (pm *PeerMonitor) canUpgradeLocked(siteID int) bool {
	return pm.running && !pm.directUpgradeDisabled && pm.relayedPeers[siteID] && pm.localActiveEndpoint[siteID] == ""
}

// recordRelayedProbe records a probe of a relayed site's direct endpoint, and asks the
// server to unrelay the site once enough of them have succeeded. Returns true if it asked.
func (pm *PeerMonitor) recordRelayedProbe(siteID int, success bool) bool {
	pm.mutex.Lock()
	upgrade := pm.upgradeLocked(siteID).probed(time.Now(), success)
	pm.mutex.Unlock()

	if !upgrade || pm.wsClient == nil {
		return false
	}
	logger.Info("Site %d can be reached directly while relayed, switching to direct connection", siteID)
	_ = pm.sendUnRelay(siteID)
	return true
}
