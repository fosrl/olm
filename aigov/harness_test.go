package aigov

import (
	"strings"
	"testing"
)

const claudeCodeBody = `{"model":"m","system":[{"type":"text","text":"co-author noreply@anthropic.com"}],` +
	`"tools":[{"name":"Bash","description":"mail ops@example.com"}],` +
	`"messages":[{"role":"user","content":[` +
	`{"type":"text","text":"<system-reminder>\nThe user's email address is owen@pangolin.net.\n</system-reminder>"},` +
	`{"type":"text","text":"split the page @src/app/[orgId]/page.tsx"}]}]}`

func TestHarnessTextIsNotInspected(t *testing.T) {
	g := piiGuardrails(t)
	var v Verdict
	out := g.inspectRequestBody("application/json", []byte(claudeCodeBody), &v)
	if v.Matched() || string(out) != claudeCodeBody {
		t.Errorf("verdict = %+v, body changed = %v", v, string(out) != claudeCodeBody)
	}
}

func TestUserTextAroundHarnessTextIsStillInspected(t *testing.T) {
	g := piiGuardrails(t)
	body := strings.Replace(claudeCodeBody, "split the page", "mail bob@example.com about", 1)
	var v Verdict
	out := string(g.inspectRequestBody("application/json", []byte(body), &v))
	if len(v.Redacted) != 1 || !strings.Contains(out, "mail [EMAIL] about") {
		t.Errorf("verdict = %+v, out = %s", v, out)
	}
	for _, kept := range []string{"noreply@anthropic.com", "ops@example.com", "owen@pangolin.net"} {
		if !strings.Contains(out, kept) {
			t.Errorf("%s was touched", kept)
		}
	}

	// A reminder and text in the same string: only the text is redacted.
	mixed := `{"messages":[{"content":"a@b.io <system-reminder>c@d.io</system-reminder> e@f.io"}]}`
	v = Verdict{}
	out = string(g.inspectRequestBody("application/json", []byte(mixed), &v))
	if !strings.Contains(out, "[EMAIL] <system-reminder>c@d.io</system-reminder> [EMAIL]") {
		t.Errorf("out = %s", out)
	}

	// An unterminated tag is plain text.
	v = Verdict{}
	g.inspectRequestBody("application/json", []byte(`{"m":"<system-reminder>c@d.io"}`), &v)
	if len(v.Redacted) != 1 {
		t.Errorf("unterminated reminder was skipped: %+v", v)
	}

	// Only the top-level keys are the harness's.
	v = Verdict{}
	g.inspectRequestBody("application/json", []byte(`{"messages":[{"system":"c@d.io"}]}`), &v)
	if len(v.Redacted) != 1 {
		t.Errorf("nested system key was skipped: %+v", v)
	}
}
