package dns

import (
	"net/netip"
	"reflect"
	"testing"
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
		onChange: func(servers []string) {
			called = true
		},
	}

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

// A network's DNS server may not answer yet right after the switch. The same
// list has to be checked again on later polls instead of being skipped as
// unchanged.
func TestRecoversAfterFailedHealthCheck(t *testing.T) {
	newUp := false
	probes := 0
	stubReachable(t, func(server string) bool {
		probes++
		return server == "192.0.2.1:53" || newUp
	})

	m := NewSystemDNSMonitor(0, nil)
	m.applyCandidates([]string{"192.0.2.1:53"})
	m.applyCandidates([]string{"198.51.100.1:53"})
	newUp = true
	m.applyCandidates([]string{"198.51.100.1:53"})

	want := []string{"198.51.100.1:53"}
	if !reflect.DeepEqual(m.Current(), want) {
		t.Fatalf("Current() = %v, want %v", m.Current(), want)
	}

	// Once it has passed, an unchanged list is not probed again.
	before := probes
	m.applyCandidates([]string{"198.51.100.1:53"})
	if probes != before {
		t.Fatal("unchanged list was health-checked again after passing")
	}
}

// On Android and iOS the app reports each list once and readSystemDNS returns
// nothing, so the poll loop has to retry the reported list itself.
func TestPollRetriesFailedExternalReport(t *testing.T) {
	newUp := false
	stubReachable(t, func(server string) bool {
		return server == "192.0.2.1:53" || newUp
	})

	m := NewSystemDNSMonitor(0, nil)
	m.ReportExternal([]string{"192.0.2.1:53"})
	m.ReportExternal([]string{"198.51.100.1:53"})

	m.poll(nil)
	if want := []string{"192.0.2.1:53"}; !reflect.DeepEqual(m.Current(), want) {
		t.Fatalf("Current() = %v, want %v while the new server is down", m.Current(), want)
	}

	newUp = true
	m.poll(nil)
	if want := []string{"198.51.100.1:53"}; !reflect.DeepEqual(m.Current(), want) {
		t.Fatalf("Current() = %v, want %v", m.Current(), want)
	}
}

// A slow health check of an old list must not overwrite a newer one.
func TestSupersededHealthCheckIsDropped(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	stubReachable(t, func(server string) bool {
		if server == "192.0.2.1:53" {
			close(started)
			<-release
		}
		return true
	})

	m := NewSystemDNSMonitor(0, nil)
	done := make(chan struct{})
	go func() {
		m.applyCandidates([]string{"192.0.2.1:53"})
		close(done)
	}()
	<-started
	m.applyCandidates([]string{"198.51.100.1:53"})
	close(release)
	<-done

	if want := []string{"198.51.100.1:53"}; !reflect.DeepEqual(m.Current(), want) {
		t.Fatalf("Current() = %v, want %v", m.Current(), want)
	}
}
