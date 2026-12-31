package olm

import (
	"fmt"
	"strings"
	"testing"
)

func TestTunnelConfigHidesCredentials(t *testing.T) {
	config := TunnelConfig{Endpoint: "https://example.com", ID: "olm-id", Secret: "s3cret", UserToken: "t0ken"}

	for _, format := range []string{"%v", "%+v", "%s"} {
		for _, out := range []string{fmt.Sprintf(format, config), fmt.Sprintf(format, &config)} {
			if strings.Contains(out, "s3cret") || strings.Contains(out, "t0ken") {
				t.Errorf("%s shows credentials: %s", format, out)
			}
			if !strings.Contains(out, "olm-id") {
				t.Errorf("%s lost the other fields: %s", format, out)
			}
		}
	}
	if config.Secret != "s3cret" || config.UserToken != "t0ken" {
		t.Error("formatting changed the config")
	}
}
