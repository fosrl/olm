package peers

import (
	"encoding/hex"
	"fmt"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// KeyToHex converts a base64 WireGuard key to the hex form used by the UAPI.
// Unlike newt's util.FixKey in older releases, it returns an error for an
// invalid key instead of exiting the process.
func KeyToHex(key string) (string, error) {
	k, err := wgtypes.ParseKey(key)
	if err != nil {
		return "", fmt.Errorf("invalid WireGuard key: %w", err)
	}
	return hex.EncodeToString(k[:]), nil
}
