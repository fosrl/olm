package peers

import (
	"sync"
	"time"

	"github.com/fosrl/newt/logger"
)

// When the server sends thousands of sites at once (JIT mode disabled), every
// site queues for a rapid test slot. A test that fails takes ~3 seconds, so
// on a network where holepunching never works (hard NAT on the client side)
// 3000 sites take over two minutes to all reach relay, and most of them sit
// disconnected until then. rapidTestHistory keeps the outcomes of the most
// recent tests so that once they show almost nothing is reachable directly,
// the sites still waiting are relayed without being tested. The holepunch
// monitor keeps probing relayed sites and moves any that answer back to a
// direct connection, so a site relayed this way is not stuck on relay.
const (
	// rapidTestHistorySize is how many recent outcomes are kept.
	rapidTestHistorySize = rapidTestConcurrency
	// rapidTestMinSamples is how many outcomes are needed before skipping.
	// Half a wave of slots, so the decision lands while the first wave is
	// still finishing rather than after a second wave has started.
	rapidTestMinSamples = rapidTestConcurrency / 2
	// rapidTestHistoryTTL drops old outcomes, so a later burst on a
	// different network is judged on its own tests.
	rapidTestHistoryTTL = 30 * time.Second
	// rapidTestSkipRatio: skip when at most 1 in rapidTestSkipRatio recent
	// tests reached the site, directly or over a local endpoint.
	rapidTestSkipRatio = 16
	// rapidTestSampleEvery: while skipping, every rapidTestSampleEvery-th
	// site is still tested, so the history keeps up if the network changes
	// in the middle of a burst.
	rapidTestSampleEvery = 16
)

type rapidTestOutcome struct {
	at        time.Time
	reachable bool
}

type rapidTestDecision int

const (
	// rapidTestWait: not skipping, wait for a slot and test the site.
	rapidTestWait rapidTestDecision = iota
	// rapidTestSkip: relay the site without testing it.
	rapidTestSkip
	// rapidTestSample: skipping, but test this site anyway to keep the
	// history current.
	rapidTestSample
)

type rapidTestHistory struct {
	mu       sync.Mutex
	outcomes []rapidTestOutcome // oldest first
	skipping bool
	skips    int // sites seen since skipping started, for sampling
	// skipStarted is closed when skipping starts, to wake the sites waiting
	// for a test slot so they can be relayed without one.
	skipStarted chan struct{}
}

// record adds the outcome of one rapid test.
func (h *rapidTestHistory) record(reachable bool, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.outcomes = append(h.outcomes, rapidTestOutcome{at: now, reachable: reachable})
	if over := len(h.outcomes) - rapidTestHistorySize; over > 0 {
		h.outcomes = append(h.outcomes[:0], h.outcomes[over:]...)
	}
	h.updateLocked(now)
}

// decide says what to do with the next site. With rapidTestWait it also
// returns a channel that is closed if skipping starts while the site waits
// for a slot, so the caller can decide again.
func (h *rapidTestHistory) decide(now time.Time) (rapidTestDecision, <-chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.updateLocked(now)
	if !h.skipping {
		if h.skipStarted == nil {
			h.skipStarted = make(chan struct{})
		}
		return rapidTestWait, h.skipStarted
	}

	h.skips++
	if h.skips%rapidTestSampleEvery == 0 {
		return rapidTestSample, nil
	}
	return rapidTestSkip, nil
}

// updateLocked drops expired outcomes and starts or stops skipping based on
// the ones left.
func (h *rapidTestHistory) updateLocked(now time.Time) {
	cutoff := now.Add(-rapidTestHistoryTTL)
	expired := 0
	for expired < len(h.outcomes) && h.outcomes[expired].at.Before(cutoff) {
		expired++
	}
	if expired > 0 {
		h.outcomes = append(h.outcomes[:0], h.outcomes[expired:]...)
	}

	reachable := 0
	for _, o := range h.outcomes {
		if o.reachable {
			reachable++
		}
	}
	skip := len(h.outcomes) >= rapidTestMinSamples && reachable*rapidTestSkipRatio <= len(h.outcomes)

	switch {
	case skip && !h.skipping:
		logger.Info("Rapid test: only %d of the last %d sites were reachable without relay, relaying new sites without testing them (the holepunch monitor moves any that answer back to direct)", reachable, len(h.outcomes))
		h.skipping = true
		h.skips = 0
		if h.skipStarted != nil {
			close(h.skipStarted)
			h.skipStarted = nil
		}
	case !skip && h.skipping:
		logger.Info("Rapid test: %d of the last %d sites were reachable, testing new sites again", reachable, len(h.outcomes))
		h.skipping = false
	}
}
