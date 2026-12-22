package aigov

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fosrl/newt/logger"
)

// Resolver looks up a host without going through the system resolver, which
// points at olm's DNS proxy and would answer with the proxy's own address for
// intercepted hosts.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// Handler serves requests for intercepted hosts. The block page server hands
// it every request whose host it Serves.
type Handler struct {
	engine atomic.Pointer[Engine]
	// known is every host pattern any policy intercepted. Their requests keep
	// being proxied (untouched) after a policy drops them, for clients that
	// still have the proxy's address cached.
	known   sync.Mutex
	knownHs hostSet

	events  atomic.Pointer[EventLog]
	approve atomic.Pointer[func(appID string)]
	// asked holds "version/appID" for approvals already requested.
	asked sync.Map

	transport *http.Transport
	proxy     *httputil.ReverseProxy
}

// NewHandler returns a Handler that reaches origins through resolve.
func NewHandler(resolve Resolver) *Handler {
	h := &Handler{}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	h.transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip, err := netip.ParseAddr(host); err == nil {
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			addrs, err := resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("no addresses for %s", host)
			}
			var lastErr error
			for _, a := range addrs {
				c, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		ForceAttemptHTTP2:   true,
		DisableCompression:  true, // pass the client's Accept-Encoding through
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	h.proxy = &httputil.ReverseProxy{
		Rewrite:       h.rewrite,
		Transport:     &wsTransport{base: h.transport},
		FlushInterval: -1, // stream responses (SSE, gRPC) as they arrive
		// Its errors are mostly clients cancelling a stream (stop generating).
		ErrorLog:     log.New(debugWriter{}, "AI governance: ", 0),
		ErrorHandler: h.proxyError,
	}
	return h
}

// debugWriter sends the reverse proxy's log lines to the debug log.
type debugWriter struct{}

func (debugWriter) Write(p []byte) (int, error) {
	logger.Debug("%s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// SetPolicy compiles and applies a policy (nil clears it) and returns the
// compiled engine.
func (h *Handler) SetPolicy(p *Policy) *Engine {
	if p == nil {
		h.engine.Store(nil)
		return nil
	}
	e := Compile(p)
	h.known.Lock()
	for _, app := range p.Apps {
		for _, m := range app.Matchers {
			for _, host := range m.Hosts {
				h.knownHs.add(host)
			}
		}
	}
	h.known.Unlock()
	h.engine.Store(e)
	return e
}

// Engine returns the current engine, or nil.
func (h *Handler) Engine() *Engine {
	return h.engine.Load()
}

// Intercepts reports whether DNS should send host to the proxy.
func (h *Handler) Intercepts(host string) bool {
	return h.engine.Load().Intercepts(host)
}

// Serves reports whether the handler answers for host: hosts the current
// policy intercepts and hosts an earlier one did.
func (h *Handler) Serves(host string) bool {
	if h.Intercepts(host) {
		return true
	}
	h.known.Lock()
	defer h.known.Unlock()
	return h.knownHs.contains(host)
}

// SetEventLog sets where events are recorded; nil stops recording.
func (h *Handler) SetEventLog(l *EventLog) {
	if old := h.events.Swap(l); old != nil && old != l {
		old.Stop()
	}
}

// SetApprovalRequester sets the function that asks the server to approve an
// app. It is called once per app and policy version.
func (h *Handler) SetApprovalRequester(fn func(appID string)) {
	if fn == nil {
		h.approve.Store(nil)
		return
	}
	h.approve.Store(&fn)
}

// Close drops idle connections to origins.
func (h *Handler) Close() {
	h.transport.CloseIdleConnections()
}

func (h *Handler) record(app *compiledApp, action string, rules []string, host string) {
	if l := h.events.Load(); l != nil {
		l.Record(app.ID, action, rules, host)
	}
}

type ctxKey int

const (
	ctxTarget ctxKey = iota
	ctxWSGuard
	ctxStreamScan
)

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := NormalizeHost(r.Host)
	if r.TLS == nil {
		// Plain HTTP to an AI host: send it to HTTPS, where it is governed.
		target := "https://" + host + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
		return
	}

	eng := h.engine.Load()
	var app *compiledApp
	if eng != nil && eng.Intercepts(host) {
		app = eng.identify(RequestInfo{
			Host:      host,
			Path:      r.URL.Path,
			UserAgent: r.UserAgent(),
			Header:    r.Header.Get,
		})
	}
	logRequest(r, host, app)
	if app == nil || app.Action == ActionAllow {
		h.proxy.ServeHTTP(w, r)
		return
	}

	switch app.Action {
	case ActionRegulate:
		h.regulate(w, r, eng, app, host)
	case ActionRequest:
		h.requestApproval(eng, app)
		h.record(app, EventPending, nil, host)
		h.deny(w, r, eng, app, "pending", nil)
	case ActionPending:
		h.record(app, EventPending, nil, host)
		h.deny(w, r, eng, app, "pending", nil)
	case ActionDenied:
		h.record(app, EventBlocked, nil, host)
		h.deny(w, r, eng, app, "denied", nil)
	default:
		// ActionBlock, and any action from a newer server this build does
		// not know.
		h.record(app, EventBlocked, nil, host)
		h.deny(w, r, eng, app, "blocked", nil)
	}
}

// logRequest writes one debug line per proxied request, for checking an app's
// fingerprint and inspect paths against its real traffic. The query string is
// left out because it can carry tokens.
func logRequest(r *http.Request, host string, app *compiledApp) {
	id, action, inspect := "-", "-", false
	if app != nil {
		id, action, inspect = app.ID, app.Action, app.Action == ActionRegulate && app.inspects(r.URL.Path)
	}
	ws := ""
	if isWebSocket(r) {
		ws = " websocket"
	}
	logger.Debug("AI governance: %s %s%s %s%s app=%s action=%s inspect=%v ua=%q originator=%q",
		r.Proto, r.Method, ws, host, r.URL.Path, id, action, inspect, r.UserAgent(), r.Header.Get("Originator"))
}

func (h *Handler) requestApproval(eng *Engine, app *compiledApp) {
	fn := h.approve.Load()
	if fn == nil {
		return
	}
	key := eng.policy.Version + "/" + app.ID
	if _, loaded := h.asked.LoadOrStore(key, struct{}{}); loaded {
		return
	}
	go (*fn)(app.ID)
}

func (h *Handler) regulate(w http.ResponseWriter, r *http.Request, eng *Engine, app *compiledApp, host string) {
	target := app.upstreamFor(host, r.URL.Path, r.URL.RawQuery)
	ctx := r.Context()
	if target != nil {
		ctx = context.WithValue(ctx, ctxTarget, target)
	}

	if !app.inspects(r.URL.Path) {
		// Not a request to a model (a page load, sign-in, telemetry): the
		// guardrails would only get in its way, and it is not worth logging.
		h.proxy.ServeHTTP(w, r.WithContext(ctx))
		if target != nil {
			h.record(app, EventUpstream, nil, host)
		}
		return
	}

	g := app.guardrails
	var v Verdict
	streamed := false

	switch {
	case !g.active():
	case isWebSocket(r):
		// Compression would hide the messages from the guardrails.
		r.Header.Del("Sec-WebSocket-Extensions")
		ctx = context.WithValue(ctx, ctxWSGuard, &wsGuard{
			g: g,
			onVerdict: func(v *Verdict) {
				h.recordVerdict(app, v, host, false)
			},
		})
	case r.Body != nil && r.Body != http.NoBody:
		enc := r.Header.Get("Content-Encoding")
		if streamingContentType(r.Header.Get("Content-Type")) || r.ContentLength > maxBufferedBody {
			if !isIdentity(enc) {
				h.blockGuardrail(w, r, eng, app, host, []string{"unreadable-body"})
				return
			}
			streamed = true
			scan := &scanReader{r: r.Body, g: g, verdict: &v}
			r.Body = scan
			ctx = context.WithValue(ctx, ctxStreamScan, scan)
			break
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxBufferedBody+1))
		if err != nil {
			http.Error(w, "failed to read request", http.StatusBadRequest)
			return
		}
		if len(raw) > maxBufferedBody {
			if !isIdentity(enc) {
				h.blockGuardrail(w, r, eng, app, host, []string{"unreadable-body"})
				return
			}
			streamed = true
			scan := &scanReader{r: io.MultiReader(bytes.NewReader(raw), r.Body), g: g, verdict: &v}
			r.Body = scan
			ctx = context.WithValue(ctx, ctxStreamScan, scan)
			break
		}
		decoded, err := decodeBody(enc, raw)
		if err != nil {
			logger.Debug("AI governance: cannot read %s request body: %v", app.ID, err)
			h.blockGuardrail(w, r, eng, app, host, []string{"unreadable-body"})
			return
		}
		out := g.inspectRequestBody(r.Header.Get("Content-Type"), decoded, &v)
		logger.Debug("AI governance: inspected %s %s (%s, %d bytes, encoding %q): blocked=%v redacted=%v detected=%v",
			app.ID, r.URL.Path, r.Header.Get("Content-Type"), len(decoded), enc, v.Blocking, v.Redacted, v.Detected)
		if v.Blocked {
			h.blockGuardrail(w, r, eng, app, host, v.Blocking)
			return
		}
		body := raw
		if len(v.Redacted) > 0 {
			body = out
			r.Header.Del("Content-Encoding")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}

	h.proxy.ServeHTTP(w, r.WithContext(ctx))

	if streamed && v.Blocked {
		h.record(app, EventBlocked, v.Blocking, host)
	} else {
		h.recordVerdict(app, &v, host, target != nil)
	}
}

func (h *Handler) recordVerdict(app *compiledApp, v *Verdict, host string, upstream bool) {
	switch {
	case v.Blocked:
		h.record(app, EventBlocked, v.Blocking, host)
	case len(v.Redacted) > 0:
		h.record(app, EventRedacted, v.Rules(), host)
	case len(v.Detected) > 0:
		h.record(app, EventDetected, v.Detected, host)
	case !upstream:
		h.record(app, EventAllowed, nil, host)
	}
	if upstream {
		h.record(app, EventUpstream, nil, host)
	}
}

func (h *Handler) blockGuardrail(w http.ResponseWriter, r *http.Request, eng *Engine, app *compiledApp, host string, rules []string) {
	h.record(app, EventBlocked, rules, host)
	h.deny(w, r, eng, app, "guardrail", rules)
}

func isIdentity(enc string) bool {
	enc = strings.ToLower(strings.TrimSpace(enc))
	return enc == "" || enc == "identity"
}

func isWebSocket(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

// rewrite points an outgoing request at the provider, or at the gateway for
// requests sent upstream.
func (h *Handler) rewrite(pr *httputil.ProxyRequest) {
	if target, ok := pr.In.Context().Value(ctxTarget).(*url.URL); ok && target != nil {
		pr.Out.URL = target
		pr.Out.Host = target.Host
		// The gateway uses the org's provider keys and knows the user from
		// the tunnel; the user's own key must not reach it.
		pr.Out.Header.Del("Authorization")
		pr.Out.Header.Del("X-Api-Key")
		pr.Out.Header.Del("X-Goog-Api-Key")
		return
	}
	pr.Out.URL.Scheme = "https"
	pr.Out.URL.Host = pr.In.Host
	pr.Out.Host = pr.In.Host
}

func (h *Handler) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	if scan, ok := r.Context().Value(ctxStreamScan).(*scanReader); ok && scan.blocked {
		eng := h.engine.Load()
		host := NormalizeHost(r.Host)
		if eng != nil {
			if app := eng.identify(RequestInfo{Host: host, Path: r.URL.Path, UserAgent: r.UserAgent(), Header: r.Header.Get}); app != nil {
				h.deny(w, r, eng, app, "guardrail", scan.verdict.Blocking)
				return
			}
		}
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	logger.Debug("AI governance: proxying to %s failed: %v", r.Host, err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]string{"type": "api_error", "message": "Pangolin could not reach " + NormalizeHost(r.Host)},
	})
}

// deny answers a request that is not let through. Browsers navigating to a
// page are sent to the block page; API clients get an error in their
// provider's format so the app shows the message.
func (h *Handler) deny(w http.ResponseWriter, r *http.Request, eng *Engine, app *compiledApp, reason string, rules []string) {
	w.Header().Set("Cache-Control", "no-store")
	if isNavigation(r) {
		if target := blockPageURL(eng.policy.PageURL, app.ID, reason, NormalizeHost(r.Host)); target != "" {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
	}

	msg, errType, status := denyMessage(app.Name, reason, rules)
	var body interface{}
	if isConnect(r) {
		// Connect RPC clients (claude.ai) read the error code; one they do
		// not know, from a plain 400, is retried.
		code := "permission_denied"
		if status == http.StatusBadRequest {
			code = "invalid_argument"
		}
		body = map[string]string{"code": code, "message": msg}
	} else if isAnthropicHost(NormalizeHost(r.Host)) {
		body = map[string]interface{}{
			"type":  "error",
			"error": map[string]string{"type": errType, "message": msg},
		}
	} else {
		body = map[string]interface{}{
			"error": map[string]interface{}{"type": errType, "code": errType, "message": msg, "param": nil},
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func denyMessage(appName, reason string, rules []string) (msg, errType string, status int) {
	switch reason {
	case "pending":
		return appName + " needs approval from your organization's administrator. An approval request has been sent; try again once it is approved.",
			"permission_error", http.StatusForbidden
	case "denied":
		return "Your organization's administrator denied access to " + appName + ".",
			"permission_error", http.StatusForbidden
	case "guardrail":
		m := "This request was blocked by your organization's AI policy"
		if len(rules) > 0 {
			m += " (" + strings.Join(rules, ", ") + ")"
		}
		return m + ".", "guardrail_intervention", http.StatusBadRequest
	default:
		return appName + " is blocked by your organization.", "permission_error", http.StatusForbidden
	}
}

// isConnect reports whether a request uses the Connect RPC protocol, whose
// errors are JSON {"code", "message"} whatever the request's encoding.
func isConnect(r *http.Request) bool {
	if r.Header.Get("Connect-Protocol-Version") != "" {
		return true
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.HasPrefix(ct, "application/proto") || strings.HasPrefix(ct, "application/connect+")
}

func isAnthropicHost(host string) bool {
	return host == "anthropic.com" || strings.HasSuffix(host, ".anthropic.com") ||
		host == "claude.ai" || strings.HasSuffix(host, ".claude.ai")
}

func isNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// blockPageURL is the block page for an app, or "" when there is none or it
// is on host itself, which would loop.
func blockPageURL(page, appID, reason, host string) string {
	if page == "" {
		return ""
	}
	u, err := url.Parse(page)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	if NormalizeHost(u.Host) == host {
		return ""
	}
	q := u.Query()
	q.Set("app", appID)
	q.Set("reason", reason)
	q.Set("domain", host)
	u.RawQuery = q.Encode()
	return u.String()
}
