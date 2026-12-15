package olm

import (
	"encoding/hex"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A connect message for the exit node olm is already connected to must still apply a
// preshared key that was added, changed or removed, instead of being dropped as a duplicate.
func TestConnectExitNodeUpdatesPresharedKey(t *testing.T) {
	newKey := func() wgtypes.Key {
		t.Helper()
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return k
	}
	hexKey := func(k wgtypes.Key) string { return hex.EncodeToString(k[:]) }
	noKey := strings.Repeat("0", 64)

	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)

	exitNodeKey := newKey().PublicKey()
	if err := dev.IpcSet("private_key=" + hexKey(newKey()) + "\npublic_key=" + hexKey(exitNodeKey) + "\nallowed_ip=100.89.128.1/32\n"); err != nil {
		t.Fatalf("configure device: %v", err)
	}

	cfg := ExitNodeConfig{
		Connect:   true,
		Endpoint:  "127.0.0.1:51820",
		PublicKey: exitNodeKey.String(),
		ServerIP:  "100.89.128.1",
		TunnelIP:  "100.89.128.5/24",
	}
	connected := cfg
	o := &Olm{tunnelRunning: true, dev: dev, exitNode: &connected}

	devicePresharedKey := func() string {
		t.Helper()
		config, err := dev.IpcGet()
		if err != nil {
			t.Fatalf("IpcGet: %v", err)
		}
		for _, line := range strings.Split(config, "\n") {
			if psk, ok := strings.CutPrefix(line, "preshared_key="); ok {
				return psk
			}
		}
		return noKey
	}

	first, second := newKey(), newKey()
	for _, step := range []struct{ psk, want string }{
		{first.String(), hexKey(first)},
		{second.String(), hexKey(second)},
		{"", noKey},
	} {
		cfg.PresharedKey = step.psk
		if err := o.connectExitNode(cfg); err != nil {
			t.Fatalf("connectExitNode with key %q: %v", step.psk, err)
		}
		if got := devicePresharedKey(); got != step.want {
			t.Fatalf("after connect with key %q: device preshared key = %q, want %q", step.psk, got, step.want)
		}
		if o.exitNode.PresharedKey != step.psk {
			t.Fatalf("tracked preshared key = %q, want %q", o.exitNode.PresharedKey, step.psk)
		}
	}

	cfg.PresharedKey = "not-a-key"
	if err := o.connectExitNode(cfg); err == nil {
		t.Fatal("connectExitNode with an invalid preshared key succeeded, want an error")
	}
}
