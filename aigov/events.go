package aigov

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fosrl/newt/logger"
)

// Event actions, as the server's AI governance log stores them.
const (
	EventAllowed  = "allowed"
	EventBlocked  = "blocked"
	EventRedacted = "redacted"
	EventDetected = "detected"
	EventPending  = "pending"
	EventUpstream = "upstream"
)

const (
	eventFlushInterval = 60 * time.Second
	eventFlushDistinct = 200
	eventMaxDistinct   = 2000
)

// EventEntry is one aggregated row sent to the server. Only rule names are
// reported, never the text they matched.
type EventEntry struct {
	AppID     string   `json:"appId"`
	Action    string   `json:"action"`
	Rules     []string `json:"rules,omitempty"`
	Host      string   `json:"host,omitempty"`
	Count     int      `json:"count"`
	FirstSeen int64    `json:"firstSeen"`
}

// EventSendFunc delivers a batch: base64(zlib(JSON array of EventEntry)).
type EventSendFunc func(data string) error

type eventKey struct {
	app, action, rules, host string
}

// EventLog aggregates governance events and sends them in batches, like the
// DNS query log.
type EventLog struct {
	send EventSendFunc

	mu      sync.Mutex
	entries map[eventKey]*EventEntry

	flushNow chan struct{}
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// NewEventLog starts an EventLog. Stop flushes it and ends its goroutine.
func NewEventLog(send EventSendFunc) *EventLog {
	ctx, cancel := context.WithCancel(context.Background())
	l := &EventLog{
		send:     send,
		entries:  map[eventKey]*EventEntry{},
		flushNow: make(chan struct{}, 1),
		cancel:   cancel,
	}
	l.wg.Add(1)
	go l.run(ctx)
	return l
}

// Record counts one event.
func (l *EventLog) Record(appID, action string, rules []string, host string) {
	if l == nil {
		return
	}
	sorted := append([]string(nil), rules...)
	sort.Strings(sorted)
	key := eventKey{app: appID, action: action, rules: strings.Join(sorted, "\x00"), host: host}

	l.mu.Lock()
	if e, ok := l.entries[key]; ok {
		e.Count++
	} else if len(l.entries) < eventMaxDistinct {
		l.entries[key] = &EventEntry{
			AppID: appID, Action: action, Rules: sorted, Host: host,
			Count: 1, FirstSeen: time.Now().Unix(),
		}
	}
	full := len(l.entries) >= eventFlushDistinct
	l.mu.Unlock()

	if full {
		select {
		case l.flushNow <- struct{}{}:
		default:
		}
	}
}

// Stop ends the flush loop and makes a last attempt to send what is pending.
func (l *EventLog) Stop() {
	if l == nil {
		return
	}
	l.cancel()
	l.wg.Wait()
	l.flush()
}

func (l *EventLog) run(ctx context.Context) {
	defer l.wg.Done()
	t := time.NewTicker(eventFlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.flush()
		case <-l.flushNow:
			l.flush()
		}
	}
}

func (l *EventLog) flush() {
	l.mu.Lock()
	if len(l.entries) == 0 {
		l.mu.Unlock()
		return
	}
	batch := make([]EventEntry, 0, len(l.entries))
	for _, e := range l.entries {
		batch = append(batch, *e)
	}
	l.entries = map[eventKey]*EventEntry{}
	l.mu.Unlock()

	data, err := encodeEvents(batch)
	if err == nil {
		err = l.send(data)
	}
	if err != nil {
		logger.Debug("Failed to send AI governance events, will retry: %v", err)
		l.requeue(batch)
	}
}

func (l *EventLog) requeue(batch []EventEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, old := range batch {
		key := eventKey{app: old.AppID, action: old.Action, rules: strings.Join(old.Rules, "\x00"), host: old.Host}
		if e, ok := l.entries[key]; ok {
			e.Count += old.Count
			if old.FirstSeen < e.FirstSeen {
				e.FirstSeen = old.FirstSeen
			}
		} else if len(l.entries) < eventMaxDistinct {
			entry := old
			l.entries[key] = &entry
		}
	}
}

func encodeEvents(batch []EventEntry) (string, error) {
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
