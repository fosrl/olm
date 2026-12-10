package peers

import (
	"testing"
	"time"
)

func (h *rapidTestHistory) shouldSkip(now time.Time) bool {
	d, _ := h.decide(now)
	return d == rapidTestSkip
}

func fill(h *rapidTestHistory, n, reachable int, at time.Time) {
	for i := 0; i < n; i++ {
		h.record(i < reachable, at)
	}
}

func TestRapidHistoryNeedsSamples(t *testing.T) {
	var h rapidTestHistory
	now := time.Now()
	fill(&h, rapidTestMinSamples-1, 0, now)
	if h.shouldSkip(now) {
		t.Fatal("skipped with fewer than rapidTestMinSamples outcomes")
	}
	h.record(false, now)
	if !h.shouldSkip(now) {
		t.Fatal("did not skip after rapidTestMinSamples failures")
	}
}

func TestRapidHistoryReachableSitesKeepTesting(t *testing.T) {
	var h rapidTestHistory
	now := time.Now()
	// One more reachable site than the skip ratio allows.
	fill(&h, rapidTestHistorySize, rapidTestHistorySize/rapidTestSkipRatio+1, now)
	if h.shouldSkip(now) {
		t.Fatal("skipped although enough sites were reachable")
	}

	var all rapidTestHistory
	fill(&all, rapidTestHistorySize, rapidTestHistorySize, now)
	if all.shouldSkip(now) {
		t.Fatal("skipped with every site reachable")
	}
}

func TestRapidHistorySamplesWhileSkipping(t *testing.T) {
	var h rapidTestHistory
	now := time.Now()
	fill(&h, rapidTestHistorySize, rapidTestHistorySize/rapidTestSkipRatio, now)

	tested := 0
	for i := 0; i < rapidTestSampleEvery*4; i++ {
		if !h.shouldSkip(now) {
			tested++
		}
	}
	if tested != 4 {
		t.Fatalf("tested %d of %d sites while skipping, want 4", tested, rapidTestSampleEvery*4)
	}
}

func TestRapidHistoryRecoversWhenSamplesSucceed(t *testing.T) {
	var h rapidTestHistory
	now := time.Now()
	fill(&h, rapidTestHistorySize, 0, now)
	if !h.shouldSkip(now) {
		t.Fatal("did not skip after all failures")
	}
	// The network got better: sampled tests start reaching sites, pushing
	// the old failures out of the window.
	fill(&h, rapidTestHistorySize/rapidTestSkipRatio+1, rapidTestHistorySize, now)
	if h.shouldSkip(now) {
		t.Fatal("still skipping after sampled tests started reaching sites")
	}
}

func TestRapidHistoryExpires(t *testing.T) {
	var h rapidTestHistory
	start := time.Now()
	fill(&h, rapidTestHistorySize, 0, start)
	if !h.shouldSkip(start) {
		t.Fatal("did not skip after all failures")
	}
	if h.shouldSkip(start.Add(rapidTestHistoryTTL + time.Second)) {
		t.Fatal("skipped on outcomes older than rapidTestHistoryTTL")
	}
	if len(h.outcomes) != 0 {
		t.Fatalf("kept %d expired outcomes", len(h.outcomes))
	}
}

func TestRapidHistoryKeepsLatest(t *testing.T) {
	var h rapidTestHistory
	now := time.Now()
	fill(&h, rapidTestHistorySize*3, 0, now)
	if len(h.outcomes) != rapidTestHistorySize {
		t.Fatalf("kept %d outcomes, want %d", len(h.outcomes), rapidTestHistorySize)
	}
}

func TestRapidHistoryWakesWaiters(t *testing.T) {
	var h rapidTestHistory
	now := time.Now()
	d, wake := h.decide(now)
	if d != rapidTestWait || wake == nil {
		t.Fatalf("decide on empty history = %v, %v; want rapidTestWait with a channel", d, wake)
	}
	fill(&h, rapidTestMinSamples-1, 0, now)
	select {
	case <-wake:
		t.Fatal("woken before skipping started")
	default:
	}
	h.record(false, now)
	select {
	case <-wake:
	default:
		t.Fatal("not woken when skipping started")
	}
}

// A burst of sites waiting for slots, as when the server sends every site at
// connect, relays almost all of them as soon as the first results come back
// failing, instead of each waiting out a test.
func TestRapidTestSlotBurstOnHardNAT(t *testing.T) {
	pm := &PeerManager{rapidTestSem: make(chan struct{}, rapidTestConcurrency)}
	const sites = 3000

	type result struct{ tested bool }
	results := make(chan result, sites)
	release := make(chan struct{})
	for i := 0; i < sites; i++ {
		go func() {
			tested := pm.acquireRapidTestSlot()
			results <- result{tested}
			if tested {
				<-release // test in progress
				pm.rapidTests.record(false, time.Now())
				<-pm.rapidTestSem
			}
		}()
	}

	// The first wave holds every slot.
	tested, skipped := 0, 0
	for i := 0; i < rapidTestConcurrency; i++ {
		if r := <-results; r.tested {
			tested++
		} else {
			skipped++
		}
	}
	if tested != rapidTestConcurrency {
		t.Fatalf("first wave tested %d, want %d", tested, rapidTestConcurrency)
	}

	// Finish just enough of the first wave to start skipping.
	for i := 0; i < rapidTestMinSamples; i++ {
		release <- struct{}{}
	}

	// Everyone else should now be relayed without more tests finishing,
	// except samples, which wait for a slot to test. The slots freed before
	// skipping started went to sites that are tested normally.
	maxTested := rapidTestConcurrency + rapidTestMinSamples + sites/rapidTestSampleEvery + 1
	deadline := time.After(5 * time.Second)
	for skipped < sites-maxTested {
		select {
		case r := <-results:
			if r.tested {
				tested++
			} else {
				skipped++
			}
		case <-deadline:
			t.Fatalf("burst stalled: %d tested, %d skipped of %d", tested, skipped, sites)
		}
	}

	// Let every test finish and collect the samples.
	close(release)
	for tested+skipped < sites {
		if r := <-results; r.tested {
			tested++
		} else {
			skipped++
		}
	}
	if tested > maxTested {
		t.Fatalf("tested %d sites, want at most %d", tested, maxTested)
	}
	t.Logf("%d of %d sites tested, %d relayed without a test", tested, sites, skipped)
}
