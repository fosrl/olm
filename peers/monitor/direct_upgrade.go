package monitor

import (
	"math/rand/v2"
	"time"

	"github.com/fosrl/newt/logger"
)

// While a site is relayed, its side sends nothing to this client's own endpoint, so the
// site's NAT drops the holepunch monitor's probes and the monitor alone rarely notices that
// a direct connection has become possible. To find out, olm asks the server now and then
// for a punch: the server tells the site to send packets to this client, and answers olm
// with the site's current endpoint, at the same moment. olm probes that endpoint for a few
// seconds and asks to be unrelayed if the probes get through. Traffic stays on the relay
// until the server has answered that.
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

	punchProbeDuration = 3 * time.Second
	punchProbeInterval = 200 * time.Millisecond
	punchProbeTimeout  = 400 * time.Millisecond
)

// directUpgrade tracks the attempts to move one relayed site to a direct connection.
type directUpgrade struct {
	delay     time.Duration // wait before the next punch
	nextPunch time.Time
	holdUntil time.Time // don't switch to direct before this, after a short-lived one
	directAt  time.Time // when the site was last switched from relay to direct
	successes int       // probes in a row that succeeded while relayed
	probing   bool      // a probePunchedSite is running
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

// SetDirectUpgradeDisabled stops the monitor from asking for punches, for clients that have
// hole punching turned off.
func (pm *PeerMonitor) SetDirectUpgradeDisabled(disabled bool) {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()
	pm.directUpgradeDisabled = disabled
}

// NetworkChanged makes every relayed site try for a direct connection again soon. Call it
// when this client's network changes.
func (pm *PeerMonitor) NetworkChanged() {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()
	now := time.Now()
	for siteID, relayed := range pm.relayedPeers {
		if relayed {
			pm.upgradeLocked(siteID).networkChanged(now)
		}
	}
}

// runDirectUpgrades asks for punches as they come due, until stop is closed.
func (pm *PeerMonitor) runDirectUpgrades(stop <-chan struct{}) {
	ticker := time.NewTicker(directUpgradeTick)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			siteIDs := pm.duePunches(now)
			if len(siteIDs) == 0 {
				continue
			}
			// A lost request is not retried: the site comes due again anyway.
			if err := pm.wsClient.SendMessage("olm/wg/punch", map[string]interface{}{"siteIds": siteIDs}); err != nil {
				logger.Debug("Failed to request punches for relayed sites: %v", err)
			}
		}
	}
}

// duePunches returns the relayed sites to ask a punch for now, and schedules their next one.
func (pm *PeerMonitor) duePunches(now time.Time) []int {
	// Older servers don't know the message
	if pm.wsClient == nil || !pm.wsClient.SupportsPunch() {
		return nil
	}
	return pm.takeDuePunches(now)
}

func (pm *PeerMonitor) takeDuePunches(now time.Time) []int {
	pm.mutex.Lock()
	defer pm.mutex.Unlock()

	// In low power mode the holepunch interval is raised past its usual maximum
	lowPower := pm.holepunchMinInterval > pm.defaultHolepunchMaxInterval
	if !pm.running || pm.directUpgradeDisabled || lowPower {
		return nil
	}

	var due []int
	for siteID, relayed := range pm.relayedPeers {
		if !relayed || pm.localActiveEndpoint[siteID] != "" {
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

// ProbePunchedSites probes the given site endpoints, whose sites are punching this client
// right now, and asks to be unrelayed from the ones that answer. It blocks for a few seconds.
func (pm *PeerMonitor) ProbePunchedSites(endpoints map[int]string) {
	if pm.holepunchTester == nil {
		return
	}
	forEachSiteConcurrently(endpoints, func(siteID int, endpoint string) bool {
		pm.probePunchedSite(siteID, endpoint)
		return false
	})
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
