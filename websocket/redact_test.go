package websocket

import (
	"fmt"
	"strings"
	"testing"
)

func TestRedactSecrets(t *testing.T) {
	data := map[string]any{"userToken": "t0ken", "publicKey": "key"}

	out := fmt.Sprintf("%+v", redactSecrets(data))
	if strings.Contains(out, "t0ken") || !strings.Contains(out, "publicKey:key") {
		t.Errorf("redacted message is %s", out)
	}
	if data["userToken"] != "t0ken" {
		t.Error("the message that is sent was changed")
	}
}
