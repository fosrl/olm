package monitor

import (
	"testing"
	"time"
)

func TestSiteBatchSenderCancelSite(t *testing.T) {
	s := NewSiteBatchSender(nil, "olm/wg/server/peer/add", func() bool { return true })
	defer s.Close()

	first := s.Add(1)
	second := s.Add(1)
	other := s.Add(2)

	if !s.CancelSite(1) {
		t.Fatal("CancelSite(1) found nothing pending")
	}
	if s.Cancel(first) || s.Cancel(second) {
		t.Error("site 1 items still pending after CancelSite(1)")
	}
	if !s.Cancel(other) {
		t.Error("CancelSite(1) dropped site 2's item")
	}
	if s.CancelSite(1) {
		t.Error("CancelSite(1) reported pending items twice")
	}
}

func TestSiteBatchSenderNil(t *testing.T) {
	var s *SiteBatchSender
	if s.Add(1) != "" || s.Cancel("x") || s.CancelSite(1) {
		t.Error("nil SiteBatchSender should be a no-op")
	}
	s.Close()
}

type sentBatch struct {
	siteIds  []int
	chainIds []string
}

// testBatchSender returns a batchSender that records what it sends instead of
// using a websocket, with n never-sent items queued. It has no debounce timer
// or retry loop running, so tests drive flush with their own clock.
func testBatchSender(n int) (*batchSender, *[]sentBatch) {
	var sent []sentBatch
	b := newBatchSender(nil, "olm/wg/relay")
	b.supportsBatch = func() bool { return true }
	b.send = func(_ string, data interface{}) error {
		m := data.(map[string]interface{})
		sent = append(sent, sentBatch{siteIds: m["siteIds"].([]int), chainIds: m["chainIds"].([]string)})
		return nil
	}
	for i := 0; i < n; i++ {
		b.items[generateChainId()] = &batchSendItem{siteID: i}
	}
	return b, &sent
}

func sentSites(sent []sentBatch) int {
	n := 0
	for _, s := range sent {
		n += len(s.siteIds)
	}
	return n
}

func TestBatchSenderSplitsLargeFlush(t *testing.T) {
	b, sent := testBatchSender(batchMaxSites*2 + 10)
	b.flush(time.Now(), true)

	if len(*sent) != 3 {
		t.Fatalf("sent %d messages, want 3", len(*sent))
	}
	for i, s := range *sent {
		if len(s.siteIds) > batchMaxSites {
			t.Errorf("message %d has %d sites, more than %d", i, len(s.siteIds), batchMaxSites)
		}
	}
	if got := sentSites(*sent); got != batchMaxSites*2+10 {
		t.Errorf("sent %d sites, want %d", got, batchMaxSites*2+10)
	}
}

func TestBatchSenderRetryTickLeavesNewItems(t *testing.T) {
	b, sent := testBatchSender(5)
	b.flush(time.Now(), false)
	if len(*sent) != 0 {
		t.Fatalf("retry tick sent %d messages of never-sent items, want 0", len(*sent))
	}
}

func TestBatchSenderRetryBackoff(t *testing.T) {
	b, sent := testBatchSender(1)
	t0 := time.Now()
	b.flush(t0, true)

	// Each retry comes no sooner than retryDelay after the previous send.
	at := t0
	for attempt := 1; attempt < 4; attempt++ {
		delay := retryDelay(attempt)
		before := len(*sent)
		b.flush(at.Add(delay-time.Millisecond), false)
		if len(*sent) != before {
			t.Fatalf("attempt %d: resent %v after the last send, before its %v delay", attempt, delay-time.Millisecond, delay)
		}
		at = at.Add(delay)
		b.flush(at, false)
		if len(*sent) != before+1 {
			t.Fatalf("attempt %d: not resent %v after the last send", attempt, delay)
		}
	}
	if retryDelay(100) != batchMaxRetryDelay {
		t.Errorf("retryDelay(100) = %v, want the %v cap", retryDelay(100), batchMaxRetryDelay)
	}
}

func TestBatchSenderHoldsRetriesWhileAcksArrive(t *testing.T) {
	b, sent := testBatchSender(4)
	t0 := time.Now()
	b.flush(t0, true)
	first := (*sent)[0]

	// The server acknowledges one item just before the others are due, so it
	// is still working: nothing is sent again.
	due := t0.Add(retryDelay(1))
	b.lastAck = due.Add(-time.Second)
	if !b.cancel(first.chainIds[0]) {
		t.Fatal("cancel found nothing pending")
	}
	b.lastAck = due.Add(-time.Second)
	b.flush(due, false)
	if len(*sent) != 1 {
		t.Fatalf("resent while acknowledgements were arriving: %d messages", len(*sent))
	}

	// Once acknowledgements stop for batchInterval, the rest are resent.
	b.flush(b.lastAck.Add(batchInterval), false)
	if len(*sent) != 2 || len((*sent)[1].siteIds) != 3 {
		t.Fatalf("after acknowledgements stopped, sent %v, want the 3 unacknowledged sites", *sent)
	}
}

func TestBatchSenderGivesUp(t *testing.T) {
	b, sent := testBatchSender(1)
	at := time.Now()
	b.flush(at, true)
	for i := 0; i < batchMaxAttempts*2; i++ {
		at = at.Add(batchMaxRetryDelay)
		b.flush(at, false)
	}
	if len(*sent) != batchMaxAttempts {
		t.Fatalf("sent %d times, want %d", len(*sent), batchMaxAttempts)
	}
	if len(b.items) != 0 {
		t.Fatal("item still pending after batchMaxAttempts sends")
	}
}

func TestBatchSenderResendsSoonAfterReconnect(t *testing.T) {
	b, sent := testBatchSender(1)
	now := time.Now()
	b.flush(now, true)
	b.flush(now.Add(batchInterval), false)
	if len(*sent) != 2 {
		t.Fatalf("sent %d messages, want 2", len(*sent))
	}

	// The next retry isn't due for another 4 seconds
	now = now.Add(batchInterval + batchRetryCheckTick)
	b.flush(now, false)
	if len(*sent) != 2 {
		t.Fatalf("sent %d messages before the retry was due, want 2", len(*sent))
	}
	b.resendSoon()
	b.flush(now, false)
	if len(*sent) != 3 {
		t.Fatalf("sent %d messages after a reconnect, want 3", len(*sent))
	}
}
