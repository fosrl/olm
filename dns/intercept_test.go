package dns

import (
	"net"
	"testing"
)

func TestInterceptDecision(t *testing.T) {
	proxy := &DNSProxy{recordStore: NewDNSRecordStore()}
	proxy.SetInterceptor(func(host string) bool { return host == "api.anthropic.com" || host == "ai.corp.example" })

	if proxy.Intercepted("api.anthropic.com.") {
		t.Error("hosts must not be intercepted until the proxy server runs")
	}
	proxy.SetInterceptActive(true)
	if !proxy.Intercepted("api.anthropic.com.") {
		t.Error("expected api.anthropic.com to be intercepted")
	}
	if proxy.Intercepted("example.com.") {
		t.Error("unlisted host must not be intercepted")
	}

	// A Pangolin alias is never intercepted.
	if err := proxy.recordStore.AddRecord("ai.corp.example", net.ParseIP("10.0.0.5"), 1); err != nil {
		t.Fatal(err)
	}
	if proxy.Intercepted("ai.corp.example.") {
		t.Error("aliased host must not be intercepted")
	}

	proxy.SetInterceptor(nil)
	if proxy.Intercepted("api.anthropic.com.") {
		t.Error("no interceptor intercepts nothing")
	}
}
