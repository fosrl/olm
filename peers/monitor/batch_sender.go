package monitor

import (
	"sync"
	"time"

	"github.com/fosrl/newt/logger"
	"github.com/fosrl/olm/websocket"
)

// Batch tuning: each new item added resets a batchDebounce trailing window, so a burst of
// decisions that trickle in over a few hundred ms (e.g. 100 sites each independently
// finishing their own rapid holepunch test after a network-wide blip) still collapses into
// one flush instead of splitting across several. batchMaxWait bounds how long a steady
// trickle of arrivals can keep postponing that flush, so an item is never held back more
// than batchMaxWait past its own arrival.
//
// An item the server hasn't acknowledged is sent again batchInterval after it was last
// sent, then after twice that, and so on up to batchMaxRetryDelay, for batchMaxAttempts
// sends in all. Retries wait while acknowledgements for this sender are still arriving:
// a server working through a few thousand sites (or a client slow to read the replies)
// would otherwise be sent the whole set again every interval, and each copy makes the
// server repeat the work for every site and push every newt again.
//
// A flush is split into messages of at most batchMaxSites sites, so the server answers
// in pieces and acknowledgements start arriving before it has handled the whole burst.
const (
	batchDebounce       = 200 * time.Millisecond
	batchMaxWait        = 750 * time.Millisecond
	batchInterval       = 2 * time.Second
	batchMaxRetryDelay  = 30 * time.Second
	batchMaxAttempts    = 10
	batchMaxSites       = 256
	batchRetryCheckTick = 500 * time.Millisecond
)

// batchSendItem is a single queued site decision awaiting acknowledgement.
type batchSendItem struct {
	siteID   int
	endpoint string // only populated for the local batcher; ignored otherwise
	attempts int    // how many times it has been sent
	lastSent time.Time
}

// retryDelay is how long after its last send an item that has been sent attempts times
// is sent again.
func retryDelay(attempts int) time.Duration {
	delay := batchInterval
	for i := 1; i < attempts && delay < batchMaxRetryDelay; i++ {
		delay *= 2
	}
	if delay > batchMaxRetryDelay {
		delay = batchMaxRetryDelay
	}
	return delay
}

// batchSender coalesces per-site "olm/wg/*" notifications of a single message type into
// batched websocket messages, retrying items the server hasn't acknowledged (via cancel)
// until they succeed or exhaust batchMaxAttempts. When the connected server doesn't
// understand the batched wire format (see websocket.Client.SupportsBatchedSiteMessages),
// it falls back to sending each item as its own message in the pre-batching singular form.
type batchSender struct {
	mu            sync.Mutex
	items         map[string]*batchSendItem // chainId -> item
	messageType   string
	wsClient      *websocket.Client
	debounceTimer *time.Timer
	burstStarted  time.Time
	lastAck       time.Time // when cancel last removed a pending item
	runOnce       sync.Once
	stopChan      chan struct{}
	// supportsBatch reports whether the server understands the batched wire format for
	// messageType. nil means wsClient.SupportsBatchedSiteMessages.
	supportsBatch func() bool
	// send sends one message. nil means wsClient.SendMessage; set by tests.
	send func(messageType string, data interface{}) error
}

func newBatchSender(wsClient *websocket.Client, messageType string) *batchSender {
	return &batchSender{
		items:       make(map[string]*batchSendItem),
		messageType: messageType,
		wsClient:    wsClient,
		stopChan:    make(chan struct{}),
	}
}

// add queues siteID for the next flush and returns the chainId that identifies it for
// cancel/ack purposes. endpoint is only meaningful for the local batcher.
func (b *batchSender) add(siteID int, endpoint string) string {
	chainId := generateChainId()

	b.mu.Lock()
	b.items[chainId] = &batchSendItem{siteID: siteID, endpoint: endpoint}

	now := time.Now()
	if b.debounceTimer == nil {
		// First item of a new burst: start the trailing window.
		b.burstStarted = now
		b.debounceTimer = time.AfterFunc(batchDebounce, b.flushNew)
	} else {
		// Extend the window for this new arrival, capped so a burst that keeps trickling
		// in still flushes within batchMaxWait of its first item.
		delay := batchDebounce
		if remaining := batchMaxWait - now.Sub(b.burstStarted); remaining < delay {
			if remaining < 0 {
				remaining = 0
			}
			delay = remaining
		}
		b.debounceTimer.Reset(delay)
	}
	b.mu.Unlock()

	b.runOnce.Do(func() { go b.run() })

	return chainId
}

// addOnce is add for a siteID that may already be pending: then nothing is queued, and it
// returns the pending item's chainId and false.
func (b *batchSender) addOnce(siteID int) (chainId string, added bool) {
	b.mu.Lock()
	for chainId, item := range b.items {
		if item.siteID == siteID {
			b.mu.Unlock()
			return chainId, false
		}
	}
	b.mu.Unlock()
	return b.add(siteID, ""), true
}

// cancel removes chainId from the pending set, e.g. once the server has acknowledged it.
// Returns true if it was pending.
func (b *batchSender) cancel(chainId string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.items[chainId]; !ok {
		return false
	}
	delete(b.items, chainId)
	b.lastAck = time.Now()
	return true
}

// cancelSite removes every pending item for siteID, e.g. when the server answers without
// a chainId or a newer request for the same site replaces it. Returns true if any was
// pending.
func (b *batchSender) cancelSite(siteID int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	found := false
	for chainId, item := range b.items {
		if item.siteID == siteID {
			delete(b.items, chainId)
			found = true
		}
	}
	if found {
		b.lastAck = time.Now()
	}
	return found
}

// cancelAll clears all pending items, e.g. on shutdown.
func (b *batchSender) cancelAll() {
	b.mu.Lock()
	b.items = make(map[string]*batchSendItem)
	b.mu.Unlock()
}

type readySend struct {
	chainId  string
	siteID   int
	endpoint string
}

// flushNew runs when a burst's debounce window closes: it sends the burst, along with any
// retries that are due.
func (b *batchSender) flushNew() {
	b.mu.Lock()
	b.debounceTimer = nil
	b.mu.Unlock()
	b.flush(time.Now(), true)
}

// flush sends the items that are due: never-sent items if includeNew (new items wait for
// their burst's debounce window), and items whose retry delay has passed, unless an
// acknowledgement arrived within the last batchInterval. Items that have used up
// batchMaxAttempts are dropped.
func (b *batchSender) flush(now time.Time, includeNew bool) {
	b.mu.Lock()
	retrying := now.Sub(b.lastAck) >= batchInterval

	ready := make([]readySend, 0, len(b.items))
	for chainId, item := range b.items {
		if item.attempts == 0 {
			if !includeNew {
				continue
			}
		} else if !retrying || now.Sub(item.lastSent) < retryDelay(item.attempts) {
			continue
		}
		if item.attempts >= batchMaxAttempts {
			logger.Warn("olm: giving up on %s for site %d (chain %s) after %d attempts", b.messageType, item.siteID, chainId, batchMaxAttempts)
			delete(b.items, chainId)
			continue
		}
		item.attempts++
		item.lastSent = now
		ready = append(ready, readySend{chainId: chainId, siteID: item.siteID, endpoint: item.endpoint})
	}
	wsClient := b.wsClient
	messageType := b.messageType
	supportsBatch := b.supportsBatch
	send := b.send
	b.mu.Unlock()

	if len(ready) == 0 {
		return
	}
	if send == nil {
		if wsClient == nil {
			return
		}
		send = wsClient.SendMessage
	}

	if supportsBatch == nil {
		if wsClient == nil {
			return
		}
		supportsBatch = wsClient.SupportsBatchedSiteMessages
	}
	if !supportsBatch() {
		sendIndividually(send, messageType, ready)
		return
	}

	for start := 0; start < len(ready); start += batchMaxSites {
		sendBatch(send, messageType, ready[start:min(start+batchMaxSites, len(ready))])
	}
}

// sendBatch sends items as one message in the batched siteIds/chainIds form.
func sendBatch(send func(string, interface{}) error, messageType string, items []readySend) {
	siteIds := make([]int, len(items))
	chainIds := make([]string, len(items))
	endpoints := make([]string, len(items))
	hasEndpoints := false
	for i, item := range items {
		siteIds[i] = item.siteID
		chainIds[i] = item.chainId
		endpoints[i] = item.endpoint
		if item.endpoint != "" {
			hasEndpoints = true
		}
	}

	data := map[string]interface{}{
		"siteIds":  siteIds,
		"chainIds": chainIds,
	}
	if hasEndpoints {
		data["endpoints"] = endpoints
	}

	if err := send(messageType, data); err != nil {
		logger.Error("olm: failed to send batched %s: %v", messageType, err)
	} else {
		logger.Info("olm: sent batched %s for %d site(s)", messageType, len(siteIds))
	}
}

// sendIndividually sends each item as its own message in the singular siteId/chainId form,
// for servers that predate the batched wire format.
func sendIndividually(send func(string, interface{}) error, messageType string, ready []readySend) {
	for _, item := range ready {
		data := map[string]interface{}{
			"siteId":  item.siteID,
			"chainId": item.chainId,
		}
		if item.endpoint != "" {
			data["endpoint"] = item.endpoint
		}
		if err := send(messageType, data); err != nil {
			logger.Error("olm: failed to send %s for site %d: %v", messageType, item.siteID, err)
		}
	}
}

// run periodically resends items still awaiting acknowledgement once they are due.
func (b *batchSender) run() {
	ticker := time.NewTicker(batchRetryCheckTick)
	defer ticker.Stop()
	for {
		select {
		case <-b.stopChan:
			return
		case <-ticker.C:
			b.flush(time.Now(), false)
		}
	}
}

// resendSoon makes every item that is awaiting acknowledgement due again at the next retry
// check, with a fresh set of attempts. Messages sent over a connection that was just replaced
// may never have reached the server.
func (b *batchSender) resendSoon() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, item := range b.items {
		if item.attempts > 0 {
			item.attempts = 1
			item.lastSent = time.Time{}
		}
	}
	b.lastAck = time.Time{}
}

// close stops the background retry loop. The sender must not be used again afterwards.
func (b *batchSender) close() {
	select {
	case <-b.stopChan:
		// already closed
	default:
		close(b.stopChan)
	}
}

// SiteBatchSender is batchSender for site messages sent from outside the peer monitor,
// such as the olm/wg/server/peer/add requests a sync makes for every new site. Sites
// added in a burst go out as one message, and unacknowledged ones are retried together.
type SiteBatchSender struct {
	b *batchSender
}

// NewSiteBatchSender creates a SiteBatchSender for messageType. supportsBatch reports
// whether the connected server understands the batched siteIds/chainIds form; when it
// doesn't, each site is sent as its own singular siteId/chainId message instead.
func NewSiteBatchSender(wsClient *websocket.Client, messageType string, supportsBatch func() bool) *SiteBatchSender {
	b := newBatchSender(wsClient, messageType)
	b.supportsBatch = supportsBatch
	return &SiteBatchSender{b: b}
}

// Add queues siteID and returns the chainId the server will echo back for it.
func (s *SiteBatchSender) Add(siteID int) string {
	if s == nil {
		return ""
	}
	return s.b.add(siteID, "")
}

// Cancel stops retrying chainId. Returns true if it was pending.
func (s *SiteBatchSender) Cancel(chainId string) bool {
	if s == nil || chainId == "" {
		return false
	}
	return s.b.cancel(chainId)
}

// CancelSite stops retrying every pending item for siteID. Returns true if any was
// pending.
func (s *SiteBatchSender) CancelSite(siteID int) bool {
	if s == nil {
		return false
	}
	return s.b.cancelSite(siteID)
}

// Close drops everything pending and stops the retry loop. The sender must not be used
// again afterwards.
func (s *SiteBatchSender) Close() {
	if s == nil {
		return
	}
	s.b.cancelAll()
	s.b.close()
}
