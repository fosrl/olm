package peers

import (
	"fmt"
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	data := map[string]interface{}{
		"presharedKey": "top-secret",
		"publicKey":    "pub",
		"exitNode":     map[string]interface{}{"presharedKey": "exit-secret", "endpoint": "e"},
		"sites": []interface{}{
			map[string]interface{}{"siteId": float64(1), "presharedKey": "site-secret"},
		},
	}

	got := fmt.Sprintf("%v", RedactSecrets(data))
	for _, secret := range []string{"top-secret", "exit-secret", "site-secret"} {
		if strings.Contains(got, secret) {
			t.Fatalf("redacted output %q still contains %q", got, secret)
		}
	}
	for _, kept := range []string{"pub", "siteId:1", "endpoint:e"} {
		if !strings.Contains(got, kept) {
			t.Fatalf("redacted output %q lost %q", got, kept)
		}
	}

	// The original must be left untouched: it is decoded again after being logged.
	if data["presharedKey"] != "top-secret" {
		t.Fatal("RedactSecrets changed its input")
	}
}

func TestRedactUAPIConfig(t *testing.T) {
	config := "private_key=aaaa\npublic_key=bbbb\npreshared_key=cccc\nallowed_ip=100.90.128.1/32\n"
	got := redactUAPIConfig(config)
	want := "private_key=<redacted>\npublic_key=bbbb\npreshared_key=<redacted>\nallowed_ip=100.90.128.1/32\n"
	if got != want {
		t.Fatalf("redactUAPIConfig = %q, want %q", got, want)
	}
}
