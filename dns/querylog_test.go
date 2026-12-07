package dns

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"
)

func decodeQueryLog(t *testing.T, data string) []QueryLogEntry {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("zlib: %v", err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("inflate: %v", err)
	}
	var entries []QueryLogEntry
	if err := json.Unmarshal(plain, &entries); err != nil {
		t.Fatalf("json: %v", err)
	}
	return entries
}

type sink struct {
	mu      sync.Mutex
	batches []string
	fail    bool
}

func (s *sink) send(data string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("offline")
	}
	s.batches = append(s.batches, data)
	return nil
}

func TestQueryLogAggregatesByDomainAndAction(t *testing.T) {
	s := &sink{}
	ql := NewQueryLog(s.send)

	ql.Record("ads.example.com", QueryActionBlocked)
	ql.Record("ads.example.com", QueryActionBlocked)
	ql.Record("example.com", QueryActionAllowed)
	ql.Record("example.com", QueryActionAllowed)
	ql.Record("example.com", QueryActionAllowed)
	// The same domain can be both, e.g. after the blocklist changes.
	ql.Record("example.com", QueryActionBlocked)

	ql.Stop() // final flush

	if len(s.batches) != 1 {
		t.Fatalf("got %d batches, want 1", len(s.batches))
	}
	counts := map[string]int{}
	for _, e := range decodeQueryLog(t, s.batches[0]) {
		counts[e.Domain+"/"+e.Action] = e.Count
		if e.FirstSeen == 0 {
			t.Errorf("%s/%s: firstSeen not set", e.Domain, e.Action)
		}
	}
	want := map[string]int{
		"ads.example.com/blocked": 2,
		"example.com/allowed":     3,
		"example.com/blocked":     1,
	}
	if len(counts) != len(want) {
		t.Errorf("unexpected entries: %v", counts)
	}
	for k, v := range want {
		if counts[k] != v {
			t.Errorf("%s: count %d, want %d", k, counts[k], v)
		}
	}
}

func TestQueryLogNothingToSend(t *testing.T) {
	s := &sink{}
	NewQueryLog(s.send).Stop()
	if len(s.batches) != 0 {
		t.Error("an empty log must not send anything")
	}
}

func TestQueryLogRequeuesOnFailure(t *testing.T) {
	s := &sink{fail: true}
	ql := &QueryLog{send: s.send, entries: map[queryLogKey]*QueryLogEntry{}}

	ql.Record("ads.example.com", QueryActionBlocked)
	ql.flush() // fails, entries go back
	ql.Record("ads.example.com", QueryActionBlocked)

	s.fail = false
	ql.flush()

	if len(s.batches) != 1 {
		t.Fatalf("got %d batches, want 1", len(s.batches))
	}
	entries := decodeQueryLog(t, s.batches[0])
	if len(entries) != 1 || entries[0].Count != 2 || entries[0].Action != QueryActionBlocked {
		t.Errorf("expected one blocked entry with count 2 after retry, got %+v", entries)
	}
}

func TestQueryLogCapsDistinctEntries(t *testing.T) {
	ql := &QueryLog{send: func(string) error { return nil }, entries: map[queryLogKey]*QueryLogEntry{}}
	for i := 0; i < queryLogMaxDistinct+100; i++ {
		ql.Record(fmt.Sprintf("host%d.example.com", i), QueryActionAllowed)
	}
	if len(ql.entries) != queryLogMaxDistinct {
		t.Errorf("held %d distinct entries, want cap of %d", len(ql.entries), queryLogMaxDistinct)
	}
}
