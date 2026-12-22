// Package aigov governs AI apps on the device. The server sends a policy
// ("olm/ai/policy") naming the apps to block or regulate; their hosts resolve
// to the DNS proxy, whose TLS server hands the requests to Handler. Handler
// identifies the app, blocks it or runs the guardrails on what it sends, and
// forwards the rest to the provider or to the org's AI gateway.
package aigov

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// App actions, as resolved by the server.
const (
	// ActionAllow passes requests through untouched. Sent for apps that share
	// a host with a governed app, so their requests can be told apart.
	ActionAllow = "allow"
	// ActionBlock blocks the app.
	ActionBlock = "block"
	// ActionRegulate runs the guardrails and may send requests upstream.
	ActionRegulate = "regulate"
	// ActionRequest blocks the app until an admin approves it, and asks for
	// approval on first use.
	ActionRequest = "request"
	// ActionPending blocks the app while approval is pending.
	ActionPending = "pending"
	// ActionDenied blocks the app because approval was denied.
	ActionDenied = "denied"
)

// Guardrail actions, strictest first.
const (
	GuardrailBlock  = "block"
	GuardrailRedact = "redact"
	GuardrailDetect = "detect"
)

// Policy is the "olm/ai/policy" message.
type Policy struct {
	// Version changes whenever the policy does; "" for an empty policy.
	Version string `json:"version"`
	// Apps in the order they are tried when identifying a request.
	Apps []App `json:"apps"`
	// PageURL is the block page browsers are sent to, without parameters.
	PageURL string `json:"pageUrl"`
	// LogEvents is whether the server keeps an AI governance log.
	LogEvents bool `json:"logEvents"`
}

// App is one governed app.
type App struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Matchers   []Matcher   `json:"matchers"`
	Action     string      `json:"action"`
	Guardrails *Guardrails `json:"guardrails,omitempty"`
	// InspectPaths are RE2 patterns (case-insensitive) for the URL paths the
	// guardrails run on: the endpoints that carry prompts to a model. The
	// app's other requests pass through. Empty means every request.
	InspectPaths []string  `json:"inspectPaths,omitempty"`
	Upstream     *Upstream `json:"upstream,omitempty"`
}

// Matcher recognises an app's requests. Every field that is set must match.
// Patterns are RE2 and case-insensitive.
type Matcher struct {
	// Hosts are exact names, or "*.example.com" for any subdomain.
	Hosts        []string          `json:"hosts"`
	PathPrefixes []string          `json:"pathPrefixes,omitempty"`
	UserAgent    string            `json:"userAgent,omitempty"`
	NotUserAgent string            `json:"notUserAgent,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

// Guardrails run on the requests a regulated app sends to a model (see
// App.InspectPaths).
type Guardrails struct {
	// Secrets is nil when secrets detection is off.
	Secrets *SecretsConfig `json:"secrets"`
	Regex   []RegexRule    `json:"regex"`
}

// SecretsConfig turns on detection of credentials with gitleaks' rules.
type SecretsConfig struct {
	Action string `json:"action"`
}

// RegexRule is an admin-written pattern.
type RegexRule struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	// Flags is any of "i", "m" and "s".
	Flags  string `json:"flags"`
	Action string `json:"action"`
	// RedactionStrategy is "replace", "mask" or "hash".
	RedactionStrategy string `json:"redactionStrategy"`
	// EntityType names the redaction, e.g. EMAIL gives [EMAIL].
	EntityType string `json:"entityType"`
	// AllowedValues are whole matches (case-insensitive) that are let through.
	AllowedValues []string `json:"allowedValues"`
	// Validate is an extra check on each match: "card" keeps only numbers
	// that could be a payment card (see isCardNumber).
	Validate string `json:"validate,omitempty"`
}

// Upstream sends some of an app's provider API requests to the org's AI
// gateway instead of the provider.
type Upstream struct {
	// URL is the gateway's base URL, e.g. https://ai.example.internal.
	URL    string  `json:"url"`
	Routes []Route `json:"routes"`
}

// Route maps a provider endpoint to the gateway's equivalent. Path may have one
// "*", which matches part of a single path segment (Gemini has the model name
// in the path). A "*" in GatewayPath stands for what it matched.
type Route struct {
	Host        string `json:"host"`
	Path        string `json:"path"`
	GatewayPath string `json:"gatewayPath"`
}

// DecodePolicy decodes a policy message's data, as received from the
// websocket (a decoded JSON object).
func DecodePolicy(data interface{}) (*Policy, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// Engine is a compiled policy. It is immutable, so requests use it without
// locking; a new policy builds a new Engine.
type Engine struct {
	policy *Policy
	apps   []*compiledApp
	hosts  hostSet
	// Problems are rules or matchers that could not be compiled and were
	// skipped, for logging.
	Problems []string
}

type compiledApp struct {
	App
	matchers   []compiledMatcher
	guardrails *compiledGuardrails
	// inspect matches the paths the guardrails run on; nil means all.
	inspect  *regexp.Regexp
	upstream *compiledUpstream
}

// inspects reports whether the guardrails run on a request for path.
func (a *compiledApp) inspects(path string) bool {
	return a.inspect == nil || a.inspect.MatchString(path)
}

type compiledMatcher struct {
	hosts        hostSet
	pathPrefixes []string
	userAgent    *regexp.Regexp
	notUserAgent *regexp.Regexp
	headers      map[string]*regexp.Regexp
}

type compiledUpstream struct {
	base   *url.URL
	routes []Route
}

// Compile builds an Engine. Parts that do not compile are skipped and listed
// in Engine.Problems; a matcher that does not compile matches nothing, so a
// bad pattern never widens what an app covers.
func Compile(p *Policy) *Engine {
	e := &Engine{policy: p, hosts: hostSet{}}
	for _, app := range p.Apps {
		ca := &compiledApp{App: app}
		for i, m := range app.Matchers {
			cm, err := compileMatcher(m)
			if err != nil {
				e.Problems = append(e.Problems, fmt.Sprintf("%s matcher %d: %v", app.ID, i, err))
				continue
			}
			ca.matchers = append(ca.matchers, cm)
			for _, h := range m.Hosts {
				e.hosts.add(h)
			}
		}
		if app.Action == ActionRegulate && app.Guardrails != nil {
			g, problems := compileGuardrails(app.Guardrails)
			ca.guardrails = g
			for _, pr := range problems {
				e.Problems = append(e.Problems, app.ID+": "+pr)
			}
			re, problems := compileInspectPaths(app.InspectPaths)
			ca.inspect = re
			for _, pr := range problems {
				e.Problems = append(e.Problems, app.ID+": "+pr)
			}
		}
		if app.Action == ActionRegulate && app.Upstream != nil {
			u, err := url.Parse(app.Upstream.URL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				e.Problems = append(e.Problems, fmt.Sprintf("%s: bad gateway URL %q", app.ID, app.Upstream.URL))
			} else {
				ca.upstream = &compiledUpstream{base: u, routes: app.Upstream.Routes}
			}
		}
		e.apps = append(e.apps, ca)
	}
	return e
}

// compileInspectPaths joins the patterns into one. A pattern that does not
// compile is skipped; if none compile the result is nil, so the guardrails run
// on every request rather than on none.
func compileInspectPaths(patterns []string) (*regexp.Regexp, []string) {
	var parts, problems []string
	for _, p := range patterns {
		if _, err := regexp.Compile(p); err != nil {
			problems = append(problems, fmt.Sprintf("inspect path %q: %v", p, err))
			continue
		}
		parts = append(parts, "(?:"+p+")")
	}
	if len(parts) == 0 {
		return nil, problems
	}
	return regexp.MustCompile("(?i)" + strings.Join(parts, "|")), problems
}

func compileMatcher(m Matcher) (compiledMatcher, error) {
	cm := compiledMatcher{hosts: hostSet{}, pathPrefixes: m.PathPrefixes}
	for _, h := range m.Hosts {
		cm.hosts.add(h)
	}
	var err error
	if m.UserAgent != "" {
		if cm.userAgent, err = regexp.Compile("(?i)" + m.UserAgent); err != nil {
			return cm, err
		}
	}
	if m.NotUserAgent != "" {
		if cm.notUserAgent, err = regexp.Compile("(?i)" + m.NotUserAgent); err != nil {
			return cm, err
		}
	}
	if len(m.Headers) > 0 {
		cm.headers = make(map[string]*regexp.Regexp, len(m.Headers))
		for name, pattern := range m.Headers {
			re, err := regexp.Compile("(?i)" + pattern)
			if err != nil {
				return cm, err
			}
			cm.headers[strings.ToLower(name)] = re
		}
	}
	return cm, nil
}

// Policy returns the policy the engine was compiled from.
func (e *Engine) Policy() *Policy {
	return e.policy
}

// Intercepts reports whether requests for host go through the proxy.
func (e *Engine) Intercepts(host string) bool {
	return e != nil && e.hosts.contains(host)
}

// HostCount is the number of host patterns the engine intercepts.
func (e *Engine) HostCount() int {
	if e == nil {
		return 0
	}
	return len(e.hosts.exact) + len(e.hosts.suffixes) + len(e.hosts.globs)
}

// RequestInfo is what an app is identified by.
type RequestInfo struct {
	Host      string
	Path      string
	UserAgent string
	// Header returns a request header's value.
	Header func(name string) string
}

// identify returns the first app with a matcher that matches, or nil.
func (e *Engine) identify(info RequestInfo) *compiledApp {
	for _, app := range e.apps {
		for i := range app.matchers {
			if app.matchers[i].matches(info) {
				return app
			}
		}
	}
	return nil
}

func (m *compiledMatcher) matches(info RequestInfo) bool {
	if !m.hosts.contains(info.Host) {
		return false
	}
	if len(m.pathPrefixes) > 0 {
		ok := false
		for _, p := range m.pathPrefixes {
			if strings.HasPrefix(info.Path, p) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if m.userAgent != nil && !m.userAgent.MatchString(info.UserAgent) {
		return false
	}
	if m.notUserAgent != nil && m.notUserAgent.MatchString(info.UserAgent) {
		return false
	}
	for name, re := range m.headers {
		if info.Header == nil || !re.MatchString(info.Header(name)) {
			return false
		}
	}
	return true
}

// upstreamFor returns the gateway URL for a request, or nil when it goes to
// the provider.
func (a *compiledApp) upstreamFor(host, path, rawQuery string) *url.URL {
	if a.upstream == nil {
		return nil
	}
	for _, r := range a.upstream.routes {
		if !strings.EqualFold(r.Host, host) {
			continue
		}
		gatewayPath, ok := r.gatewayPathFor(path)
		if !ok {
			continue
		}
		u := *a.upstream.base
		u.Path = strings.TrimSuffix(u.Path, "/") + gatewayPath
		u.RawPath = ""
		u.RawQuery = withoutKeyParam(rawQuery)
		return &u
	}
	return nil
}

// gatewayPathFor returns the gateway path for a request path, and whether the
// route matches it.
func (r Route) gatewayPathFor(path string) (string, bool) {
	prefix, suffix, wildcard := strings.Cut(r.Path, "*")
	if !wildcard {
		return r.GatewayPath, r.Path == path
	}
	rest, ok := strings.CutPrefix(path, prefix)
	if !ok {
		return "", false
	}
	match, ok := strings.CutSuffix(rest, suffix)
	if !ok || match == "" || strings.Contains(match, "/") {
		return "", false
	}
	return strings.Replace(r.GatewayPath, "*", match, 1), true
}

// withoutKeyParam drops the "key" query parameter, where Google's APIs accept
// the user's API key. The rest of the query is left exactly as it was.
func withoutKeyParam(rawQuery string) string {
	if !strings.Contains(rawQuery, "key=") {
		return rawQuery
	}
	kept := make([]string, 0, 4)
	for _, param := range strings.Split(rawQuery, "&") {
		if !strings.HasPrefix(param, "key=") {
			kept = append(kept, param)
		}
	}
	return strings.Join(kept, "&")
}

// hostSet matches exact names, "*.example.com" patterns (any subdomain, at any
// depth) and patterns with one "*" elsewhere, which stands for part of a single
// label: "bedrock-runtime.*.amazonaws.com", "*-aiplatform.googleapis.com".
type hostSet struct {
	exact    map[string]struct{}
	suffixes []string // ".example.com"
	globs    []hostGlob
}

// hostGlob is the text around a pattern's "*".
type hostGlob struct{ prefix, suffix string }

func (g hostGlob) matches(host string) bool {
	if len(host) <= len(g.prefix)+len(g.suffix) ||
		!strings.HasPrefix(host, g.prefix) || !strings.HasSuffix(host, g.suffix) {
		return false
	}
	return !strings.Contains(host[len(g.prefix):len(host)-len(g.suffix)], ".")
}

func (s *hostSet) add(pattern string) {
	p := NormalizeHost(pattern)
	if p == "" {
		return
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:]
		for _, existing := range s.suffixes {
			if existing == suffix {
				return
			}
		}
		s.suffixes = append(s.suffixes, suffix)
		return
	}
	if prefix, suffix, ok := strings.Cut(p, "*"); ok {
		glob := hostGlob{prefix: prefix, suffix: suffix}
		for _, existing := range s.globs {
			if existing == glob {
				return
			}
		}
		s.globs = append(s.globs, glob)
		return
	}
	if s.exact == nil {
		s.exact = map[string]struct{}{}
	}
	s.exact[p] = struct{}{}
}

func (s *hostSet) contains(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	if _, ok := s.exact[h]; ok {
		return true
	}
	for _, suffix := range s.suffixes {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	for _, glob := range s.globs {
		if glob.matches(h) {
			return true
		}
	}
	return false
}

// NormalizeHost lowercases a host name and strips a port and trailing dot.
func NormalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(h, "[") {
		return "" // IP literals are never intercepted
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}
