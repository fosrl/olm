package api

import (
	"encoding/json"
	"testing"
)

func TestOlmErrorChecks(t *testing.T) {
	s := NewAPIStub()

	s.SetOlmError("CLIENT_BLOCKED", "blocked")
	data, err := json.Marshal(s.GetStatus().OlmError)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(data), `{"code":"CLIENT_BLOCKED","message":"blocked"}`; got != want {
		t.Errorf("without checks: %s, want %s", got, want)
	}

	s.SetOlmError("ORG_ACCESS_POLICY_DEVICE_POSTURE", "posture", PostureCheck{
		ID: "firewallEnabled", Label: "Firewall", Status: "fail", Message: "Firewall is off.",
	})
	checks := s.GetStatus().OlmError.Checks
	if len(checks) != 1 || checks[0].ID != "firewallEnabled" {
		t.Errorf("checks = %+v, want the firewall check", checks)
	}
}
