package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestTunnelDNSOption checks that each way of turning tunnel DNS on ends up in
// the settings the tunnel is started with.
func TestTunnelDNSOption(t *testing.T) {
	cases := []struct {
		name string
		file string
		env  string
		args []string
		want bool
	}{
		{name: "default", file: `{}`, want: false},
		{name: "flag", file: `{}`, args: []string{"--tunnel-dns"}, want: true},
		{name: "environment variable", file: `{}`, env: "true", want: true},
		{name: "config file", file: `{"tunnelDNS": true}`, want: true},
		{name: "flag turns off the config file", file: `{"tunnelDNS": true}`, args: []string{"--tunnel-dns=false"}, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.file), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("CONFIG_FILE", path)
			t.Setenv("TUNNEL_DNS", tc.env)

			config, _, _, err := LoadConfig(tc.args)
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if got := newTunnelConfig(config).TunnelDNS; got != tc.want {
				t.Errorf("tunnel started with TunnelDNS = %v, want %v", got, tc.want)
			}
		})
	}
}
