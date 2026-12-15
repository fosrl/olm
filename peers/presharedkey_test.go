package peers

import (
	"strings"
	"testing"

	"github.com/fosrl/newt/util"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPresharedKeyHex(t *testing.T) {
	noKey := strings.Repeat("0", 64)
	if got, err := PresharedKeyHex(""); err != nil || got != noKey {
		t.Fatalf("PresharedKeyHex(\"\") = %q, %v; want the all-zero key", got, err)
	}

	key, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	if got, err := PresharedKeyHex(key.String()); err != nil || got != util.FixKey(key.String()) {
		t.Fatalf("PresharedKeyHex(valid) = %q, %v; want %q", got, err, util.FixKey(key.String()))
	}

	for _, bad := range []string{"not base64", "c2hvcnQ="} {
		if _, err := PresharedKeyHex(bad); err == nil {
			t.Fatalf("PresharedKeyHex(%q) succeeded, want an error", bad)
		}
	}
}

// devicePresharedKey returns the preshared key (hex) the device holds for a peer.
func devicePresharedKey(t *testing.T, dev *device.Device, publicKey string) string {
	t.Helper()
	config, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	inPeer := false
	for _, line := range strings.Split(config, "\n") {
		if pub, ok := strings.CutPrefix(line, "public_key="); ok {
			inPeer = pub == util.FixKey(publicKey)
		} else if psk, ok := strings.CutPrefix(line, "preshared_key="); ok && inPeer {
			return psk
		}
	}
	return strings.Repeat("0", 64)
}

func TestConfigurePeerPresharedKey(t *testing.T) {
	dev, privateKey := newTestDevice(t)
	sitePrivateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	site := SiteConfig{
		SiteId:    1,
		PublicKey: sitePrivateKey.PublicKey().String(),
		ServerIP:  "100.90.128.1",
		// A local endpoint is a literal ip:port, so no DNS lookup happens.
		ActiveLocalEndpoint: "127.0.0.1:51820",
	}
	noKey := strings.Repeat("0", 64)

	for _, step := range []struct{ psk, want string }{
		{"", noKey},
		{psk.String(), util.FixKey(psk.String())},
		{"", noKey},
	} {
		site.PresharedKey = step.psk
		if err := ConfigurePeer(dev, site, privateKey, false, 5, nil); err != nil {
			t.Fatalf("ConfigurePeer with key %q: %v", step.psk, err)
		}
		if got := devicePresharedKey(t, dev, site.PublicKey); got != step.want {
			t.Fatalf("after ConfigurePeer with key %q: preshared key = %q, want %q", step.psk, got, step.want)
		}
	}

	site.PresharedKey = "not-a-key"
	if err := ConfigurePeer(dev, site, privateKey, false, 5, nil); err == nil {
		t.Fatal("ConfigurePeer with an invalid preshared key succeeded, want an error")
	}
}

func TestMergePresharedKey(t *testing.T) {
	existing := SiteConfig{PublicKey: "pub1", PresharedKey: "psk1"}
	for _, tc := range []struct {
		name   string
		update SiteConfig
		want   string
	}{
		{"endpoint only", SiteConfig{Endpoint: "1.2.3.4:5"}, "psk1"},
		{"same public key, no preshared key", SiteConfig{PublicKey: "pub1"}, "psk1"},
		{"new preshared key", SiteConfig{PublicKey: "pub1", PresharedKey: "psk2"}, "psk2"},
		{"new public key with preshared key", SiteConfig{PublicKey: "pub2", PresharedKey: "psk2"}, "psk2"},
		{"new public key without preshared key", SiteConfig{PublicKey: "pub2"}, ""},
	} {
		if got := MergePresharedKey(existing, tc.update); got != tc.want {
			t.Errorf("%s: MergePresharedKey = %q, want %q", tc.name, got, tc.want)
		}
	}
}
