package dns

import (
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// stubReachable overrides dnsServerReachable for the duration of the test so
// tests don't depend on real network access, restoring the original on
// cleanup.
func stubReachable(t *testing.T, fn func(server string) bool) {
	t.Helper()
	orig := dnsServerReachable
	dnsServerReachable = func(server string) (bool, error) { return fn(server), nil }
	t.Cleanup(func() { dnsServerReachable = orig })
}

func allReachable(t *testing.T) {
	stubReachable(t, func(string) bool { return true })
}

func TestReportExternalFiltersExcludedIP(t *testing.T) {
	allReachable(t)

	var got []string
	m := &SystemDNSMonitor{
		excludeIPs: make(map[netip.Addr]bool),
		onChange: func(servers []string) {
			got = servers
		},
	}
	m.SetExcludeIP(netip.MustParseAddr("10.0.0.1"))

	m.ReportExternal([]string{"10.0.0.1:53", "8.8.8.8:53"})

	want := []string{"8.8.8.8:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("onChange servers = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(m.Current(), want) {
		t.Fatalf("Current() = %v, want %v", m.Current(), want)
	}
}

func TestReportExternalAllExcludedIsNoop(t *testing.T) {
	allReachable(t)

	called := false
	m := &SystemDNSMonitor{
		excludeIPs: make(map[netip.Addr]bool),
		current:    []string{"1.1.1.1:53"},
		onChange: func(servers []string) {
			called = true
		},
	}
	m.SetExcludeIP(netip.MustParseAddr("10.0.0.1"))

	m.ReportExternal([]string{"10.0.0.1:53"})

	if called {
		t.Fatal("onChange should not fire when all reported servers are excluded")
	}
	want := []string{"1.1.1.1:53"}
	if !reflect.DeepEqual(m.Current(), want) {
		t.Fatalf("Current() = %v, want unchanged %v", m.Current(), want)
	}
}

func TestReportExternalOnlyFiresOnChange(t *testing.T) {
	allReachable(t)

	calls := 0
	m := &SystemDNSMonitor{
		excludeIPs: make(map[netip.Addr]bool),
		onChange: func(servers []string) {
			calls++
		},
	}

	m.ReportExternal([]string{"8.8.8.8:53"})
	m.ReportExternal([]string{"8.8.8.8:53"})

	if calls != 1 {
		t.Fatalf("onChange fired %d times, want 1", calls)
	}
}

func TestReportExternalDropsUnreachableServer(t *testing.T) {
	// Simulates e.g. T-Mobile's private ULA DNS64 resolver: technically "the
	// system DNS" per the OS, but doesn't actually answer queries.
	stubReachable(t, func(server string) bool {
		return server != "[fd00:976a::9]:53"
	})

	var got []string
	m := &SystemDNSMonitor{
		excludeIPs: make(map[netip.Addr]bool),
		onChange: func(servers []string) {
			got = servers
		},
	}

	m.ReportExternal([]string{"[fd00:976a::9]:53", "8.8.8.8:53"})

	want := []string{"8.8.8.8:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("onChange servers = %v, want %v", got, want)
	}
}

func TestReportExternalKeepsPreviousValueWhenAllUnreachable(t *testing.T) {
	stubReachable(t, func(string) bool { return true })

	called := false
	m := &SystemDNSMonitor{
		excludeIPs: make(map[netip.Addr]bool),
		current:    []string{"1.1.1.1:53"},
		stopCh:     make(chan struct{}),
		onChange: func(servers []string) {
			called = true
		},
	}
	m.Stop() // only the first check matters here, so don't keep retrying

	// Now simulate every candidate failing the health check (e.g. moved to a
	// network where none of the reported servers actually respond).
	stubReachable(t, func(string) bool { return false })

	m.ReportExternal([]string{"[fd00:976a::9]:53", "[fd00:976a::10]:53"})

	if called {
		t.Fatal("onChange should not fire when no candidate passes the health check")
	}
	want := []string{"1.1.1.1:53"}
	if !reflect.DeepEqual(m.Current(), want) {
		t.Fatalf("Current() = %v, want unchanged %v", m.Current(), want)
	}
}

func TestFilterUnreachable(t *testing.T) {
	stubReachable(t, func(server string) bool {
		return server == "8.8.8.8:53"
	})

	got := filterUnreachable([]string{"10.0.0.1:53", "8.8.8.8:53", "9.9.9.9:53"})
	want := []string{"8.8.8.8:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filterUnreachable() = %v, want %v", got, want)
	}
}

// A new network's DNS server may not answer the first health check. It must be
// picked up once it does, without the platform reporting it again.
func TestReportExternalRetriesUnreachableServer(t *testing.T) {
	origProbe, origDelay := dnsServerReachable, dnsRetryDelay
	dnsRetryDelay = 5 * time.Millisecond

	var ready atomic.Bool
	var probes atomic.Int32
	dnsServerReachable = func(server string) (bool, error) {
		if server == "10.0.0.1:53" {
			probes.Add(1)
			return ready.Load(), nil
		}
		return true, nil
	}

	applied := make(chan []string, 4)
	m := NewSystemDNSMonitor(0, func(servers []string) { applied <- servers })
	t.Cleanup(func() {
		m.Stop()
		time.Sleep(50 * time.Millisecond) // let the retry goroutine exit
		dnsServerReachable, dnsRetryDelay = origProbe, origDelay
	})

	m.ReportExternal([]string{"192.168.1.1:53"})
	<-applied

	m.ReportExternal([]string{"10.0.0.1:53"})
	if got := m.Current(); got[0] != "192.168.1.1:53" {
		t.Fatalf("expected previous server while new one is unreachable, got %v", got)
	}

	ready.Store(true)
	select {
	case got := <-applied:
		if len(got) != 1 || got[0] != "10.0.0.1:53" {
			t.Fatalf("unexpected servers applied: %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new DNS server was never applied after it became reachable")
	}

	// Going to another network must end retries for the old one.
	ready.Store(false)
	m.ReportExternal([]string{"192.168.1.1:53"})
	<-applied
	m.ReportExternal([]string{"10.0.0.1:53"})
	m.ReportExternal([]string{"192.168.1.1:53"})
	time.Sleep(50 * time.Millisecond)
	before := probes.Load()
	time.Sleep(100 * time.Millisecond)
	if after := probes.Load(); after != before {
		t.Fatalf("still probing a replaced DNS server: %d -> %d", before, after)
	}
}
