package aigov

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func piiGuardrails(t *testing.T) *compiledGuardrails {
	t.Helper()
	g, problems := compileGuardrails(&Guardrails{Regex: piiRules()})
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	return g
}

// ChatGPT's logged-out web client sends the prompt as a form, so "@" arrives
// as "%40".
func TestFormBodiesAreDecodedAndRedacted(t *testing.T) {
	g := piiGuardrails(t)
	data := url.QueryEscape(`{"text":"ping bob@example.com","n":1}`)
	body := "action=next&message=hello+bob%40example.com%21&data=" + data + "&flag"
	var v Verdict
	out := g.inspectRequestBody("application/x-www-form-urlencoded;charset=UTF-8", []byte(body), &v)

	form, err := url.ParseQuery(string(out))
	if err != nil {
		t.Fatal(err)
	}
	if got := form.Get("message"); got != "hello [EMAIL]!" {
		t.Errorf("message = %q", got)
	}
	if got := form.Get("data"); got != `{"text":"ping [EMAIL]","n":1}` {
		t.Errorf("data = %q", got)
	}
	if !strings.HasPrefix(string(out), "action=next&") || !strings.HasSuffix(string(out), "&flag") {
		t.Errorf("untouched pairs changed: %s", out)
	}
	if v.Blocked || len(v.Redacted) != 1 {
		t.Errorf("verdict = %+v", v)
	}

	v = Verdict{}
	same := []byte("a=1&b=two")
	if out := g.inspectRequestBody("application/x-www-form-urlencoded", same, &v); !bytes.Equal(out, same) || v.Matched() {
		t.Errorf("clean form: out %s, verdict %+v", out, v)
	}
}

// pb builds protobuf wire format for the tests.
type pb []byte

func (b pb) str(field int, s string) pb { return b.bytes(field, []byte(s)) }

func (b pb) bytes(field int, p []byte) pb {
	b = binary.AppendUvarint(b, uint64(field)<<3|2)
	b = binary.AppendUvarint(b, uint64(len(p)))
	return append(b, p...)
}

func (b pb) varint(field int, n uint64) pb {
	b = binary.AppendUvarint(b, uint64(field)<<3)
	return binary.AppendUvarint(b, n)
}

// claude.ai sends messages as Connect RPCs with protobuf bodies.
func TestProtobufStringsAreRedacted(t *testing.T) {
	g := piiGuardrails(t)
	inner := pb{}.str(3, "mail bob@example.com please").varint(4, 7)
	body := pb{}.str(1, "8f0e2a6c-conversation").bytes(2, inner).varint(5, 1700000000000)

	var v Verdict
	out := g.inspectRequestBody("application/proto", body, &v)

	wantInner := pb{}.str(3, "mail [EMAIL] please").varint(4, 7)
	want := pb{}.str(1, "8f0e2a6c-conversation").bytes(2, wantInner).varint(5, 1700000000000)
	if !bytes.Equal(out, want) {
		t.Errorf("redacted message:\n got %q\nwant %q", out, want)
	}
	if v.Blocked || len(v.Redacted) != 1 || v.Redacted[0] != "Email address" {
		t.Errorf("verdict = %+v", v)
	}
}

func TestProtobufThatCannotBeRedactedSafelyIsBlocked(t *testing.T) {
	g := piiGuardrails(t)
	cases := map[string]pb{
		// Printable bytes that also parse as a message ({1: <32 bytes>}):
		// redacting would break the inner length.
		"ambiguous": pb{}.str(1, "\n "+strings.Repeat("x", 13)+"bob@example.com"+"yyyy"),
		// Not UTF-8, so not a string, and not a message either.
		"bytes field": pb{}.bytes(1, append([]byte{0xff, 0xfe}, "bob@example.com"...)),
	}
	for name, body := range cases {
		var v Verdict
		out := g.inspectRequestBody("application/proto", body, &v)
		if !v.Blocked || len(v.Blocking) != 1 || v.Blocking[0] != "Email address" {
			t.Errorf("%s: verdict = %+v, want a block", name, v)
		}
		if !bytes.Equal(out, body) {
			t.Errorf("%s: body changed to %q", name, out)
		}
	}
}

func TestInvalidProtobufFallsBackToText(t *testing.T) {
	g := piiGuardrails(t)
	var v Verdict
	g.inspectRequestBody("application/proto", []byte("not protobuf: bob@example.com"), &v)
	if !v.Blocked {
		t.Errorf("verdict = %+v, want a block", v)
	}
}

func TestConnectClientsGetConnectErrors(t *testing.T) {
	o := newOrigin(t)
	p := governedPolicy()
	h := newTestHandler(t, p)
	rec := serve(h, http.MethodPost, "https://api.anthropic.com:"+o.port()+"/v1/messages", "claude-cli/2.1.0",
		string(pb{}.str(1, "key AKIAZ3MQTR4XW7PNB2QD")),
		map[string]string{"Content-Type": "application/proto", "Connect-Protocol-Version": "1"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rec.Code)
	}
	var body struct{ Code, Message string }
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Code != "invalid_argument" ||
		!strings.Contains(body.Message, "aws-access-token") {
		t.Errorf("body = %s", rec.Body.String())
	}
}

func TestCardRuleOnlyMatchesCardNumbers(t *testing.T) {
	card := RegexRule{Name: "Credit card number", EntityType: "CREDIT_CARD", Action: GuardrailRedact,
		RedactionStrategy: "replace", Pattern: `\b\d(?:[ -]?\d){12,18}\b`, Validate: "card"}
	g, problems := compileGuardrails(&Guardrails{Regex: []RegexRule{card}})
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	for _, number := range []string{
		"4111 1111 1111 1111", "4111-1111-1111-1111", "5555555555554444",
		"378282246310005", "6011111111111117",
	} {
		var v Verdict
		out, _ := g.inspect("card "+number+" please", &v, true)
		if out != "card [CREDIT_CARD] please" {
			t.Errorf("%s: got %q", number, out)
		}
	}
	for _, notCard := range []string{
		"1796241732000",       // millisecond timestamp
		"4111 1111 1111 1112", // fails Luhn
		"9999999999999995",    // passes Luhn, no network starts with 9
		"0000000000000000",
	} {
		var v Verdict
		if out, _ := g.inspect("id "+notCard, &v, true); out != "id "+notCard || v.Matched() {
			t.Errorf("%s: got %q, verdict %+v", notCard, out, v)
		}
	}
}

// Without validate the same pattern matches any long number, as a custom rule
// should.
func TestCardCheckOnlyAppliesWhenAsked(t *testing.T) {
	g, _ := compileGuardrails(&Guardrails{Regex: []RegexRule{{Name: "digits", Action: GuardrailDetect,
		Pattern: `\b(?:\d[ -]?){13,19}\b`, EntityType: "CREDIT_CARD"}}})
	var v Verdict
	g.inspect("id 1796241732000", &v, true)
	if len(v.Detected) != 1 {
		t.Errorf("verdict = %+v, want the timestamp detected", v)
	}
}
