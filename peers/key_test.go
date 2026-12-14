package peers

import (
	"encoding/hex"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestKeyToHex(t *testing.T) {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := KeyToHex(k.String())
	if err != nil {
		t.Fatalf("KeyToHex: %v", err)
	}
	if want := hex.EncodeToString(k[:]); got != want {
		t.Fatalf("KeyToHex = %q, want %q", got, want)
	}
}

func TestKeyToHexInvalid(t *testing.T) {
	for _, in := range []string{"", "not-a-valid-key!", "AAAA"} {
		if _, err := KeyToHex(in); err == nil {
			t.Errorf("KeyToHex(%q) returned no error", in)
		}
	}
}
