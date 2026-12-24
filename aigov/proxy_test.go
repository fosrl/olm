package aigov

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// origin records what reached a fake provider or gateway.
type origin struct {
	srv  *httptest.Server
	mu   sync.Mutex
	got  []*http.Request
	body []string
}

func newOrigin(t *testing.T) *origin {
	o := &origin{}
	o.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		o.mu.Lock()
		o.got = append(o.got, r)
		o.body = append(o.body, string(b))
		o.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: ok\n\n")
	}))
	t.Cleanup(o.srv.Close)
	return o
}

func (o *origin) port() string {
	_, port, _ := net.SplitHostPort(o.srv.Listener.Addr().String())
	return port
}

func (o *origin) last() (*http.Request, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.got) == 0 {
		return nil, ""
	}
	return o.got[len(o.got)-1], o.body[len(o.body)-1]
}

// newTestHandler returns a handler that resolves every host to 127.0.0.1 and
// trusts the test origins' certificate.
func newTestHandler(t *testing.T, p *Policy) *Handler {
	h := NewHandler(func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	})
	h.transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	h.SetPolicy(p)
	t.Cleanup(h.Close)
	return h
}

func serve(h *Handler, method, target, ua string, body string, headers map[string]string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, r)
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("User-Agent", ua)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func governedPolicy() *Policy {
	apps := testApps()
	apps[0].Guardrails = &Guardrails{
		Secrets: &SecretsConfig{Action: GuardrailBlock},
		Regex:   piiRules(),
	}
	return &Policy{Version: "v1", Apps: apps, PageURL: "https://pangolin.example/blocked/org_1"}
}

func TestRegulatedRequestIsRedactedBeforeTheProvider(t *testing.T) {
	o := newOrigin(t)
	h := newTestHandler(t, governedPolicy())

	rec := serve(h, http.MethodPost, "https://api.anthropic.com:"+o.port()+"/v1/messages", "claude-cli/2.1.0",
		`{"messages":[{"role":"user","content":"email bob@example.com"}]}`,
		map[string]string{"Content-Type": "application/json", "Authorization": "Bearer user"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "data: ok") {
		t.Fatalf("status %d body %q", rec.Code, rec.Body.String())
	}
	req, body := o.last()
	if req == nil {
		t.Fatal("request did not reach the provider")
	}
	if body != `{"messages":[{"role":"user","content":"email [EMAIL]"}]}` {
		t.Errorf("provider got %s", body)
	}
	if req.Header.Get("Authorization") != "Bearer user" {
		t.Error("requests to the provider keep the user's credentials")
	}
}

func TestSecretBlocksWithProviderError(t *testing.T) {
	o := newOrigin(t)
	h := newTestHandler(t, governedPolicy())
	rec := serve(h, http.MethodPost, "https://api.anthropic.com:"+o.port()+"/v1/messages", "claude-cli/2.1.0",
		`{"messages":[{"role":"user","content":"key AKIAZ3MQTR4XW7PNB2QD"}]}`,
		map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	var body struct {
		Type  string `json:"type"`
		Error struct{ Type, Message string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Type != "error" || body.Error.Type != "guardrail_intervention" || !strings.Contains(body.Error.Message, "aws-access-token") {
		t.Errorf("body = %s", rec.Body.String())
	}
	if req, _ := o.last(); req != nil {
		t.Error("a blocked request must not reach the provider")
	}
}

func TestGuardrailsOnlyRunOnInspectPaths(t *testing.T) {
	o := newOrigin(t)
	p := governedPolicy()
	p.Apps[0].InspectPaths = []string{"^/v1/messages(/|$)"}
	h := newTestHandler(t, p)
	base := "https://api.anthropic.com:" + o.port()
	json := map[string]string{"Content-Type": "application/json"}

	// Telemetry with the user's email and a key-shaped value goes through as is.
	telemetry := `{"user":"jane@acme.io","id":"AKIAZ3MQTR4XW7PNB2QD"}`
	rec := serve(h, http.MethodPost, base+"/api/event_logging/batch", "claude-cli/2.1.0", telemetry, json)
	if rec.Code != http.StatusOK {
		t.Fatalf("telemetry status = %d", rec.Code)
	}
	if _, body := o.last(); body != telemetry {
		t.Errorf("telemetry reached the provider as %s", body)
	}

	rec = serve(h, http.MethodPost, base+"/V1/Messages", "claude-cli/2.1.0", `{"content":"mail jane@acme.io"}`, json)
	if rec.Code != http.StatusOK {
		t.Fatalf("messages status = %d", rec.Code)
	}
	if _, body := o.last(); strings.Contains(body, "jane@acme.io") {
		t.Errorf("model request was not redacted: %s", body)
	}
}

func TestBadInspectPathsInspectEverything(t *testing.T) {
	re, problems := compileInspectPaths([]string{"(unclosed"})
	if re != nil || len(problems) != 1 {
		t.Fatalf("re = %v, problems = %v", re, problems)
	}
	re, problems = compileInspectPaths([]string{"(unclosed", "^/v1/messages$"})
	if re == nil || !re.MatchString("/v1/messages") || re.MatchString("/v1/models") || len(problems) != 1 {
		t.Fatalf("re = %v, problems = %v", re, problems)
	}
}

func TestBlockedBrowserAppGoesToBlockPage(t *testing.T) {
	h := newTestHandler(t, governedPolicy())
	rec := serve(h, http.MethodGet, "https://claude.ai/new", "Mozilla/5.0 Chrome/140", "",
		map[string]string{"Sec-Fetch-Mode": "navigate"})
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	if loc.Host != "pangolin.example" || q.Get("app") != "claude-web" || q.Get("reason") != "blocked" {
		t.Errorf("Location = %s", loc)
	}

	// The same app's API calls get a JSON error instead.
	rec = serve(h, http.MethodPost, "https://claude.ai/api/x", "Mozilla/5.0 Chrome/140", "{}",
		map[string]string{"Sec-Fetch-Mode": "cors"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "permission_error") {
		t.Errorf("status %d body %s", rec.Code, rec.Body.String())
	}
}

func TestUngovernedRequestsPassThrough(t *testing.T) {
	o := newOrigin(t)
	h := newTestHandler(t, governedPolicy())
	// Claude Desktop is "allow"; its request on the shared host is untouched.
	body := `{"content":"key AKIAZ3MQTR4XW7PNB2QD"}`
	rec := serve(h, http.MethodPost, "https://claude.ai:"+o.port()+"/api/chat", "Mozilla/5.0 Claude/1.0.2 Electron/37", body, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if _, got := o.last(); got != body {
		t.Errorf("origin got %q", got)
	}
}

func TestApprovalRequestedOnce(t *testing.T) {
	p := governedPolicy()
	p.Apps[0].Action = ActionRequest
	h := newTestHandler(t, p)
	var asked atomic.Int32
	done := make(chan struct{}, 4)
	h.SetApprovalRequester(func(appID string) {
		if appID == "claude-code" {
			asked.Add(1)
		}
		done <- struct{}{}
	})
	for i := 0; i < 3; i++ {
		rec := serve(h, http.MethodPost, "https://api.anthropic.com/v1/messages", "claude-cli/2", "{}", nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "needs approval") {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
		}
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("approval was never requested")
	}
	time.Sleep(50 * time.Millisecond)
	if asked.Load() != 1 {
		t.Errorf("approval requested %d times, want once per policy version", asked.Load())
	}
}

func TestUpstreamGoesToGatewayWithoutUserKey(t *testing.T) {
	provider := newOrigin(t)
	gateway := newOrigin(t)
	p := governedPolicy()
	p.Apps[0].Upstream = &Upstream{
		URL:    "https://ai.corp.example:" + gateway.port(),
		Routes: []Route{{Host: "api.anthropic.com", Path: "/v1/messages", GatewayPath: "/v1/messages"}},
	}
	h := newTestHandler(t, p)
	rec := serve(h, http.MethodPost, "https://api.anthropic.com:"+provider.port()+"/v1/messages?beta=true", "claude-cli/2",
		`{"content":"hi bob@example.com"}`,
		map[string]string{"X-Api-Key": "sk-user", "X-Goog-Api-Key": "user", "Authorization": "Bearer user", "Content-Type": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", rec.Code, rec.Body.String())
	}
	if req, _ := provider.last(); req != nil {
		t.Error("request went to the provider instead of the gateway")
	}
	req, body := gateway.last()
	if req == nil {
		t.Fatal("request did not reach the gateway")
	}
	if req.URL.Path != "/v1/messages" || req.URL.RawQuery != "beta=true" {
		t.Errorf("gateway got %s", req.URL)
	}
	if req.Header.Get("X-Api-Key") != "" || req.Header.Get("X-Goog-Api-Key") != "" || req.Header.Get("Authorization") != "" {
		t.Error("the user's API key must not reach the gateway")
	}
	if body != `{"content":"hi [EMAIL]"}` {
		t.Errorf("guardrails must run before the gateway; got %s", body)
	}
}

func TestPlainHTTPRedirectsToHTTPS(t *testing.T) {
	h := newTestHandler(t, governedPolicy())
	req := httptest.NewRequest(http.MethodGet, "http://claude.ai/x?y=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "https://claude.ai/x?y=1" {
		t.Errorf("status %d Location %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestServesHostsOfEarlierPolicies(t *testing.T) {
	h := newTestHandler(t, governedPolicy())
	h.SetPolicy(&Policy{Version: "v2", Apps: []App{{ID: "cursor", Action: ActionBlock, Matchers: []Matcher{{Hosts: []string{"*.cursor.sh"}}}}}})
	if h.Intercepts("claude.ai") {
		t.Error("claude.ai is no longer intercepted")
	}
	if !h.Serves("claude.ai") || !h.Serves("api2.cursor.sh") {
		t.Error("hosts of this and earlier policies must still be served")
	}
	if h.Serves("example.com") {
		t.Error("other hosts must not be served")
	}
}

// wsSink records what the inspector forwards to the origin.
type wsSink struct{ strings.Builder }

func (s *wsSink) Read([]byte) (int, error) { return 0, io.EOF }
func (s *wsSink) Close() error             { return nil }

func unmaskFrame(t *testing.T, f []byte) (byte, string) {
	t.Helper()
	n := int(f[1] & 0x7f)
	off := 2
	if n == 126 {
		n = int(f[2])<<8 | int(f[3])
		off = 4
	}
	mask := f[off : off+4]
	p := append([]byte(nil), f[off+4:off+4+n]...)
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return f[0] & 0x0f, string(p)
}

func TestWebSocketInspection(t *testing.T) {
	g, _ := compileGuardrails(&Guardrails{Secrets: &SecretsConfig{Action: GuardrailBlock}, Regex: piiRules()})
	var verdicts []*Verdict
	sink := &wsSink{}
	w := &wsInspector{ReadWriteCloser: sink, guard: &wsGuard{g: g, onVerdict: func(v *Verdict) { verdicts = append(verdicts, v) }}}

	// A text message split over two frames and two writes, with a ping in
	// between.
	msg := `{"input":"mail bob@example.com please"}`
	f1 := encodeClientFrame(1, []byte(msg[:10]))
	f1[0] &^= 0x80 // not final
	f2 := encodeClientFrame(0, []byte(msg[10:]))
	ping := encodeClientFrame(9, []byte("p"))
	stream := append(append(append([]byte{}, f1...), ping...), f2...)
	if _, err := w.Write(stream[:7]); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(stream[7:]); err != nil {
		t.Fatal(err)
	}

	out := []byte(sink.String())
	if op, p := unmaskFrame(t, out); op != 9 || p != "p" {
		t.Fatalf("first forwarded frame = op %d %q, want the ping", op, p)
	}
	rest := out[len(ping):]
	if op, p := unmaskFrame(t, rest); op != 1 || p != `{"input":"mail [EMAIL] please"}` {
		t.Errorf("forwarded message = op %d %q", op, p)
	}
	if len(verdicts) != 1 || len(verdicts[0].Redacted) != 1 {
		t.Errorf("verdicts = %+v", verdicts)
	}

	// A message with a secret ends the connection.
	if _, err := w.Write(encodeClientFrame(1, []byte(`{"input":"AKIAZ3MQTR4XW7PNB2QD"}`))); err != errWSBlocked {
		t.Errorf("err = %v, want errWSBlocked", err)
	}
}
