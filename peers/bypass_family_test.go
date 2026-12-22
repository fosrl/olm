package peers

import "testing"

func TestNeedsBypassRoute(t *testing.T) {
	for ip, want := range map[string]bool{
		"192.0.2.1":        true,
		"::ffff:192.0.2.1": true,
		"2001:db8::1":      false,
		"":                 false,
		"not-an-ip":        false,
	} {
		if got := needsBypassRoute(ip); got != want {
			t.Errorf("needsBypassRoute(%q) = %v, want %v", ip, got, want)
		}
	}
}
