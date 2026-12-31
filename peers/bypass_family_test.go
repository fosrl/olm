package peers

import "testing"

func TestNeedsBypassRoute(t *testing.T) {
	for _, tc := range []struct {
		ip          string
		ipv6Gateway bool
		want        bool
	}{
		{"192.0.2.1", false, true},
		{"::ffff:192.0.2.1", false, true},
		{"2001:db8::1", false, false},
		{"2001:db8::1", true, true},
		{"192.0.2.1", true, true},
		{"", true, false},
		{"not-an-ip", true, false},
	} {
		if got := needsBypassRoute(tc.ip, tc.ipv6Gateway); got != tc.want {
			t.Errorf("needsBypassRoute(%q, %v) = %v, want %v", tc.ip, tc.ipv6Gateway, got, tc.want)
		}
	}
}
