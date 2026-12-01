package dns

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"sync"
	"time"

	"github.com/fosrl/newt/logger"
)

const (
	queryLogFlushInterval = 60 * time.Second
	// Flush early once this many distinct (domain, action) pairs are waiting.
	queryLogFlushDistinct = 500
	// Hard cap on distinct pairs held while sends are failing. New pairs
	// beyond it are dropped (counts for known pairs keep accumulating).
	queryLogMaxDistinct = 5000
	maxQueryLogDomain   = 253
)

// Actions recorded in the query log.
const (
	QueryActionAllowed = "allowed"
	QueryActionBlocked = "blocked"
)

// QueryLogEntry is one aggregated row in a query log batch sent to the server.
type QueryLogEntry struct {
	Domain    string `json:"domain"`
	Action    string `json:"action"` // QueryActionAllowed or QueryActionBlocked
	Count     int    `json:"count"`
	FirstSeen int64  `json:"firstSeen"` // unix seconds
}

// QueryLogSendFunc delivers a batch. data is base64(zlib(JSON array of QueryLogEntry)).
type QueryLogSendFunc func(data string) error

type queryLogKey struct {
	domain string
	action string
}

// QueryLog aggregates DNS queries into per-domain, per-action counts and sends
// them to the server in batches.
type QueryLog struct {
	send QueryLogSendFunc

	mu      sync.Mutex
	entries map[queryLogKey]*QueryLogEntry

	flushNow chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewQueryLog creates a QueryLog and starts its flush loop. Call Stop to flush
// what is left and release the goroutine.
func NewQueryLog(send QueryLogSendFunc) *QueryLog {
	ctx, cancel := context.WithCancel(context.Background())
	q := &QueryLog{
		send:     send,
		entries:  make(map[queryLogKey]*QueryLogEntry),
		flushNow: make(chan struct{}, 1),
		ctx:      ctx,
		cancel:   cancel,
	}
	q.wg.Add(1)
	go q.run()
	return q
}

// Record counts one query for domain with the given action.
func (q *QueryLog) Record(domain, action string) {
	if q == nil {
		return
	}
	if len(domain) > maxQueryLogDomain {
		domain = domain[:maxQueryLogDomain]
	}
	key := queryLogKey{domain: domain, action: action}

	q.mu.Lock()
	if e, ok := q.entries[key]; ok {
		e.Count++
	} else if len(q.entries) < queryLogMaxDistinct {
		q.entries[key] = &QueryLogEntry{Domain: domain, Action: action, Count: 1, FirstSeen: time.Now().Unix()}
	}
	full := len(q.entries) >= queryLogFlushDistinct
	q.mu.Unlock()

	if full {
		select {
		case q.flushNow <- struct{}{}:
		default:
		}
	}
}

// Stop stops the flush loop and makes a final attempt to send what is pending.
func (q *QueryLog) Stop() {
	if q == nil {
		return
	}
	q.cancel()
	q.wg.Wait()
	q.flush()
}

func (q *QueryLog) run() {
	defer q.wg.Done()
	ticker := time.NewTicker(queryLogFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-q.ctx.Done():
			return
		case <-ticker.C:
			q.flush()
		case <-q.flushNow:
			q.flush()
		}
	}
}

func (q *QueryLog) flush() {
	q.mu.Lock()
	if len(q.entries) == 0 {
		q.mu.Unlock()
		return
	}
	batch := make([]QueryLogEntry, 0, len(q.entries))
	for _, e := range q.entries {
		batch = append(batch, *e)
	}
	q.entries = make(map[queryLogKey]*QueryLogEntry)
	q.mu.Unlock()

	data, err := encodeQueryLog(batch)
	if err == nil {
		err = q.send(data)
	}
	if err != nil {
		logger.Debug("Failed to send DNS query log, will retry: %v", err)
		q.requeue(batch)
	}
}

// requeue merges a batch that failed to send back into the pending entries.
func (q *QueryLog) requeue(batch []QueryLogEntry) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, old := range batch {
		key := queryLogKey{domain: old.Domain, action: old.Action}
		if e, ok := q.entries[key]; ok {
			e.Count += old.Count
			if old.FirstSeen < e.FirstSeen {
				e.FirstSeen = old.FirstSeen
			}
		} else if len(q.entries) < queryLogMaxDistinct {
			entry := old
			q.entries[key] = &entry
		}
	}
}

func encodeQueryLog(batch []QueryLogEntry) (string, error) {
	raw, err := json.Marshal(batch)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	zw, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := zw.Write(raw); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}
