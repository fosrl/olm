package olm

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestParseIpcEndpoints(t *testing.T) {
	ipc := "private_key=aa\nlisten_port=51820\n" +
		"public_key=k1\nendpoint=192.0.2.1:21820\nallowed_ip=100.90.0.1/32\n" +
		"public_key=k2\nendpoint=[2001:db8::1]:21820\n" +
		"public_key=k3\nallowed_ip=100.90.0.3/32\n" +
		"public_key=k4\nendpoint=[::ffff:192.0.2.4]:51820\n"
	got := parseIpcEndpoints(ipc)
	want := map[string]netip.AddrPort{
		"k1": netip.MustParseAddrPort("192.0.2.1:21820"),
		"k2": netip.MustParseAddrPort("[2001:db8::1]:21820"),
		"k4": netip.MustParseAddrPort("192.0.2.4:51820"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseIpcEndpoints = %v, want %v", got, want)
	}
}

func TestParseEndpointAddr(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":           "192.0.2.1",
		"192.0.2.1:21820":     "192.0.2.1",
		"[2001:db8::1]:21820": "2001:db8::1",
		"2001:db8::1":         "2001:db8::1",
		"[2001:db8::1]":       "2001:db8::1",
	} {
		got, err := parseEndpointAddr(in)
		if err != nil || got.String() != want {
			t.Errorf("parseEndpointAddr(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	if _, err := parseEndpointAddr("exit.example.com:21820"); err == nil {
		t.Error("parseEndpointAddr accepted a hostname")
	}
}
