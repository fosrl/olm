package aigov

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// A slice of the server's catalog: three apps that share hosts.
func testApps() []App {
	return []App{
		{
			ID: "claude-code", Name: "Claude Code", Action: ActionRegulate,
			Matchers: []Matcher{
				{Hosts: []string{"api.anthropic.com"}, UserAgent: "^claude-cli/"},
				{Hosts: []string{"api.anthropic.com"}, Headers: map[string]string{"x-app": "^cli$"}},
			},
		},
		{
			ID: "claude-desktop", Name: "Claude Desktop", Action: ActionAllow,
			Matchers: []Matcher{{Hosts: []string{"claude.ai", "*.claude.ai", "api.anthropic.com"}, UserAgent: `\bclaude/\d`}},
		},
		{
			ID: "claude-web", Name: "Claude web", Action: ActionBlock,
			Matchers: []Matcher{{
				Hosts: []string{"claude.ai", "*.claude.ai"}, UserAgent: "^mozilla/",
				NotUserAgent: `electron/|\bclaude/\d`,
			}},
		},
	}
}

func identifyID(e *Engine, host, ua string, headers map[string]string) string {
	app := e.identify(RequestInfo{
		Host: host, Path: "/", UserAgent: ua,
		Header: func(n string) string { return headers[strings.ToLower(n)] },
	})
	if app == nil {
		return ""
	}
	return app.ID
}

func TestIdentifyAppsOnSharedHosts(t *testing.T) {
	e := Compile(&Policy{Apps: testApps()})
	if len(e.Problems) > 0 {
		t.Fatalf("problems: %v", e.Problems)
	}
	cases := []struct {
		host, ua string
		headers  map[string]string
		want     string
	}{
		{"api.anthropic.com", "claude-cli/2.1.3 (external, cli)", nil, "claude-code"},
		{"api.anthropic.com", "Bun/1.2", map[string]string{"x-app": "cli"}, "claude-code"},
		{"claude.ai", "Mozilla/5.0 (Macintosh) Chrome/140 Safari/537.36", nil, "claude-web"},
		{"claude.ai", "Mozilla/5.0 (Macintosh) Claude/1.0.211 Chrome/138 Electron/37 Safari/537.36", nil, "claude-desktop"},
		{"a.claude.ai:443", "Mozilla/5.0 Firefox/141", nil, "claude-web"},
		{"api.anthropic.com", "python-httpx/0.27", nil, ""},
	}
	for _, c := range cases {
		if got := identifyID(e, c.host, c.ua, c.headers); got != c.want {
			t.Errorf("%s with %q: got %q, want %q", c.host, c.ua, got, c.want)
		}
	}
	for host, want := range map[string]bool{
		"api.anthropic.com": true, "claude.ai": true, "x.claude.ai": true,
		"CLAUDE.AI.": true, "notclaude.ai": false, "anthropic.com": false,
	} {
		if got := e.Intercepts(host); got != want {
			t.Errorf("Intercepts(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestBadMatcherMatchesNothing(t *testing.T) {
	e := Compile(&Policy{Apps: []App{{
		ID: "x", Action: ActionBlock,
		Matchers: []Matcher{{Hosts: []string{"x.example"}, UserAgent: "(unclosed"}},
	}}})
	if len(e.Problems) != 1 {
		t.Fatalf("problems = %v, want one", e.Problems)
	}
	if e.Intercepts("x.example") || identifyID(e, "x.example", "", nil) != "" {
		t.Error("a matcher that does not compile must not intercept or match")
	}
}

func TestUpstreamRoutes(t *testing.T) {
	apps := testApps()
	apps[0].Upstream = &Upstream{
		URL:    "https://ai.corp.example/base/",
		Routes: []Route{{Host: "api.anthropic.com", Path: "/v1/messages", GatewayPath: "/v1/messages"}},
	}
	e := Compile(&Policy{Apps: apps})
	app := e.apps[0]
	u := app.upstreamFor("api.anthropic.com", "/v1/messages", "beta=true")
	if u == nil || u.String() != "https://ai.corp.example/base/v1/messages?beta=true" {
		t.Fatalf("upstream = %v", u)
	}
	if app.upstreamFor("api.anthropic.com", "/v1/models", "") != nil {
		t.Error("paths without a route stay with the provider")
	}
}

func TestHostPatterns(t *testing.T) {
	var s hostSet
	for _, p := range []string{"api.example.com", "*.example.org", "bedrock-runtime.*.amazonaws.com", "*-aiplatform.googleapis.com"} {
		s.add(p)
	}
	for host, want := range map[string]bool{
		"api.example.com": true,
		"x.example.com":   false,
		"a.b.example.org": true,
		"bedrock-runtime.us-east-1.amazonaws.com": true,
		"Bedrock-Runtime.EU-West-1.amazonaws.com": true,
		"bedrock-runtime.amazonaws.com":           false,
		"bedrock-runtime..amazonaws.com":          false,
		"bedrock-runtime.a.b.amazonaws.com":       false,
		"s3.us-east-1.amazonaws.com":              false,
		"us-central1-aiplatform.googleapis.com":   true,
		"storage.googleapis.com":                  false,
	} {
		if got := s.contains(host); got != want {
			t.Errorf("contains(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestUpstreamRouteWithModelInPath(t *testing.T) {
	const host = "generativelanguage.googleapis.com"
	const path = "/v1beta/models/*:streamGenerateContent"
	apps := testApps()
	apps[0].Upstream = &Upstream{
		URL:    "https://ai.corp.example",
		Routes: []Route{{Host: host, Path: path, GatewayPath: path}},
	}
	app := Compile(&Policy{Apps: apps}).apps[0]

	u := app.upstreamFor(host, "/v1beta/models/gemini-3.6-flash:streamGenerateContent", "key=user-key&alt=sse")
	if u == nil || u.String() != "https://ai.corp.example/v1beta/models/gemini-3.6-flash:streamGenerateContent?alt=sse" {
		t.Fatalf("upstream = %v", u)
	}
	for _, other := range []string{
		"/v1beta/models/:streamGenerateContent",
		"/v1beta/models/a/b:streamGenerateContent",
		"/v1beta/models/gemini-3.6-flash:countTokens",
		"/v1beta/models/gemini-3.6-flash",
	} {
		if u := app.upstreamFor(host, other, ""); u != nil {
			t.Errorf("%s went to %v, want the provider", other, u)
		}
	}
}

// piiRules mirrors two of the server's PII template rules.
func piiRules() []RegexRule {
	return []RegexRule{
		{Name: "Email address", EntityType: "EMAIL", Flags: "i", Action: GuardrailRedact, RedactionStrategy: "replace",
			Pattern: `\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b`},
		{Name: "US Social Security Number", EntityType: "US_SSN", Action: GuardrailRedact, RedactionStrategy: "mask",
			Pattern: `\b\d{3}-\d{2}-\d{4}\b`},
	}
}

func TestRedactionInJSONKeepsEverythingElse(t *testing.T) {
	g, problems := compileGuardrails(&Guardrails{Regex: piiRules()})
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	body := []byte(`{"model":"claude","stream":true,"messages":[{"role":"user","content":"mail bob@example.com re 123-45-6789 <ok>"}],"email@x.io":1}`)
	var v Verdict
	out := g.inspectBody(body, &v)
	want := `{"model":"claude","stream":true,"messages":[{"role":"user","content":"mail [EMAIL] re [US_SSN:***********] <ok>"}],"email@x.io":1}`
	if string(out) != want {
		t.Errorf("redacted body:\n got %s\nwant %s", out, want)
	}
	if v.Blocked || len(v.Redacted) != 2 {
		t.Errorf("verdict = %+v", v)
	}
	if !json.Valid(out) {
		t.Error("redacted body must stay valid JSON")
	}
}

func TestAllowedValuesAndStrategies(t *testing.T) {
	rules := piiRules()
	rules[0].AllowedValues = []string{"Support@Example.com"}
	rules[0].RedactionStrategy = "hash"
	g, _ := compileGuardrails(&Guardrails{Regex: rules})
	var v Verdict
	got, _ := g.inspect("support@example.com and alice@example.com", &v, true)
	if !regexp.MustCompile(`^support@example\.com and \[EMAIL:[0-9a-f]{8}\]$`).MatchString(got) {
		t.Errorf("got %q", got)
	}
}

func TestRedactBlocksWhereItCannotRedact(t *testing.T) {
	g, _ := compileGuardrails(&Guardrails{Regex: piiRules()})
	var v Verdict
	g.inspectBody([]byte("plain text from bob@example.com"), &v)
	if !v.Blocked || v.Blocking[0] != "Email address" {
		t.Errorf("verdict = %+v, want a block for a non-JSON body", v)
	}
}

func TestDetectOnlyRecords(t *testing.T) {
	rules := piiRules()
	rules[0].Action = GuardrailDetect
	g, _ := compileGuardrails(&Guardrails{Regex: rules})
	var v Verdict
	body := []byte(`{"q":"bob@example.com"}`)
	out := g.inspectBody(body, &v)
	if !bytes.Equal(out, body) || v.Blocked || len(v.Detected) != 1 {
		t.Errorf("out = %s, verdict = %+v", out, v)
	}
}

func TestSecretRulesCompile(t *testing.T) {
	for _, r := range loadSecretRules() {
		if !r.compile() {
			t.Errorf("rule %s does not compile", r.def.ID)
		}
	}
	if len(secretRuleDefs) < 200 {
		t.Errorf("only %d secret rules", len(secretRuleDefs))
	}
}

func TestSecretsDetection(t *testing.T) {
	anthropicKey := "sk-ant-api03-" + strings.Repeat("aB3dE5fG7h", 9) + "xYz" + "AA"
	cases := map[string]string{
		"key AKIAZ3MQTR4XW7PNB2QD here":                  "aws-access-token",
		"token ghp_R7kTq2LmXz9WvB4nC8pD1sF6gH3jK5aY0eQw": "github-pat",
		`{"k":"` + anthropicKey + `"}`:                   "anthropic-api-key",
		"-----BEGIN RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun", 2) + "\n-----END RSA PRIVATE KEY-----": "private-key",
	}
	for text, want := range cases {
		fs := detectSecrets(text)
		if len(fs) == 0 || fs[0].ruleID != want {
			t.Errorf("%.40q: findings %+v, want %s", text, fs, want)
		}
	}
	for _, text := range []string{
		"AKIAIOSFODNN7EXAMPLE",                     // AWS's documented example key
		"ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // too little entropy
		"just some prose about api keys",
	} {
		if fs := detectSecrets(text); len(fs) > 0 {
			t.Errorf("%q: unexpected findings %+v", text, fs)
		}
	}
}

func TestKubernetesSecretRedactsEveryEntry(t *testing.T) {
	g, _ := compileGuardrails(&Guardrails{Secrets: &SecretsConfig{Action: GuardrailRedact}})
	const entries = "  username: YWRtaW51c2Vy\n  password: c3VwZXJzZWNyZXRwYXNz\n  pin: MTIz"
	const redacted = "  [SECRET:kubernetes-secret-yaml]"
	for text, want := range map[string]string{
		"kind: Secret\ndata:\n" + entries:                      "kind: Secret\ndata:\n" + redacted,
		"data:\n" + entries + "\nkind: Secret\n":               "data:\n" + redacted + "\nkind: Secret\n",
		"kind: Secret\ndata:\n" + entries + "\ntype: Opaque\n": "kind: Secret\ndata:\n" + redacted + "\ntype: Opaque\n",
	} {
		var v Verdict
		if out, _ := g.inspect(text, &v, true); out != want {
			t.Errorf("got %q, want %q", out, want)
		}
	}
}

func TestSecretsRedactAndBlock(t *testing.T) {
	g, _ := compileGuardrails(&Guardrails{Secrets: &SecretsConfig{Action: GuardrailRedact}})
	var v Verdict
	out := g.inspectBody([]byte(`{"content":"use AKIAZ3MQTR4XW7PNB2QD"}`), &v)
	if string(out) != `{"content":"use [SECRET:aws-access-token]"}` {
		t.Errorf("out = %s", out)
	}

	g, _ = compileGuardrails(&Guardrails{Secrets: &SecretsConfig{Action: GuardrailBlock}})
	v = Verdict{}
	g.inspectBody([]byte(`{"content":"use AKIAZ3MQTR4XW7PNB2QD"}`), &v)
	if !v.Blocked || v.Blocking[0] != "aws-access-token" {
		t.Errorf("verdict = %+v", v)
	}
}

func TestDecodeBody(t *testing.T) {
	plain := []byte(`{"a":"b"}`)
	var gz, zl bytes.Buffer
	gw := gzip.NewWriter(&gz)
	gw.Write(plain)
	gw.Close()
	zw := zlib.NewWriter(&zl)
	zw.Write(plain)
	zw.Close()
	enc, _ := zstd.NewWriter(nil)
	zs := enc.EncodeAll(plain, nil)

	for name, in := range map[string][]byte{"gzip": gz.Bytes(), "deflate": zl.Bytes(), "zstd": zs, "": plain} {
		out, err := decodeBody(name, in)
		if err != nil || !bytes.Equal(out, plain) {
			t.Errorf("%q: %q, %v", name, out, err)
		}
	}
	if _, err := decodeBody("br", []byte("x")); err == nil {
		t.Error("brotli bodies cannot be read and must fail")
	}
}

func TestScanReaderBlocksAcrossReads(t *testing.T) {
	g, _ := compileGuardrails(&Guardrails{Secrets: &SecretsConfig{Action: GuardrailBlock}})
	stream := strings.Repeat("x", 5000) + " AKIAZ3MQTR4XW7PNB2QD " + strings.Repeat("y", 5000)
	var v Verdict
	blocked := false
	r := &scanReader{r: &chunkReader{s: stream, n: 4999}, g: g, verdict: &v, onBlock: func() { blocked = true }}
	_, err := io.ReadAll(r)
	if err != errBlockedByGuardrail || !blocked || !v.Blocked {
		t.Fatalf("err = %v, blocked = %v, verdict = %+v", err, blocked, v)
	}
}

// chunkReader returns s n bytes at a time, splitting the key across reads.
type chunkReader struct {
	s string
	n int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if c.s == "" {
		return 0, io.EOF
	}
	n := min(c.n, len(p), len(c.s))
	copy(p, c.s[:n])
	c.s = c.s[n:]
	return n, nil
}

func TestEventLogBatches(t *testing.T) {
	var sent []string
	l := NewEventLog(func(data string) error { sent = append(sent, data); return nil })
	l.Record("claude-code", EventRedacted, []string{"b", "a"}, "api.anthropic.com")
	l.Record("claude-code", EventRedacted, []string{"a", "b"}, "api.anthropic.com")
	l.Record("claude-web", EventBlocked, nil, "claude.ai")
	l.Stop()
	if len(sent) != 1 {
		t.Fatalf("sent %d batches, want 1", len(sent))
	}
	raw, _ := base64.StdEncoding.DecodeString(sent[0])
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var entries []EventEntry
	if err := json.NewDecoder(zr).Decode(&entries); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, e := range entries {
		counts[e.AppID+"/"+e.Action+"/"+strings.Join(e.Rules, ",")] = e.Count
	}
	if counts["claude-code/redacted/a,b"] != 2 || counts["claude-web/blocked/"] != 1 {
		t.Errorf("entries = %+v", entries)
	}
}
