package aigov

import (
	"encoding/binary"
	"encoding/json"
	"mime"
	"net/url"
	"strings"
	"unicode/utf8"
)

// inspectRequestBody runs the guardrails over a request body, using its
// Content-Type to find the text in it. Form and protobuf bodies are decoded
// so their values can be redacted like JSON strings; anything else falls back
// to inspectBody.
func (g *compiledGuardrails) inspectRequestBody(contentType string, body []byte, v *Verdict) []byte {
	mt, _, _ := mime.ParseMediaType(contentType)
	switch mt {
	case "application/x-www-form-urlencoded":
		if out, ok := g.inspectForm(body, v); ok {
			return out
		}
	case "application/proto", "application/protobuf", "application/x-protobuf",
		"application/vnd.google.protobuf":
		if out, ok := g.inspectProto(body, v); ok {
			return out
		}
	}
	return g.inspectBody(body, v)
}

// inspectValue checks one decoded value: JSON string by string when it is a
// JSON document, otherwise as text.
func (g *compiledGuardrails) inspectValue(s string, v *Verdict, canRedact bool) (string, bool) {
	if looksLikeJSON([]byte(s)) && json.Valid([]byte(s)) {
		out, changed := rewriteJSONStrings([]byte(s), func(str string) (string, bool) {
			return g.inspectUserText(str, v, canRedact)
		})
		return string(out), changed
	}
	return g.inspectUserText(s, v, canRedact)
}

// inspectForm checks each value of a URL-encoded form (where "@" arrives as
// "%40"). Pairs that are not redacted keep their original bytes. It returns
// false, having changed nothing, when the body is not a valid form.
func (g *compiledGuardrails) inspectForm(body []byte, v *Verdict) ([]byte, bool) {
	pairs := strings.Split(string(body), "&")
	values := make([]string, len(pairs))
	for i, pair := range pairs {
		_, raw, _ := strings.Cut(pair, "=")
		val, err := url.QueryUnescape(raw)
		if err != nil {
			return nil, false
		}
		values[i] = val
	}
	var local Verdict
	changed := false
	for i, pair := range pairs {
		key, _, hasValue := strings.Cut(pair, "=")
		out, redacted := g.inspectValue(values[i], &local, true)
		if redacted && hasValue {
			pairs[i] = key + "=" + url.QueryEscape(out)
			changed = true
		}
	}
	mergeVerdict(v, &local)
	if !changed {
		return body, true
	}
	return []byte(strings.Join(pairs, "&")), true
}

// maxProtoDepth bounds how deep inspectProto looks into nested messages.
const maxProtoDepth = 32

// inspectProto checks the strings of a protobuf message without its schema.
// A length-delimited field is taken as a string when it is printable UTF-8,
// and as a nested message when it parses as one. Where it could be either,
// a match in it blocks the request rather than risk corrupting the message
// with a redaction. A final pass over the rewritten bytes catches anything
// left in fields that are neither (bytes, packed numbers): a redact rule that
// matches there blocks too. It returns false, having changed nothing, when
// the body is not a valid message.
func (g *compiledGuardrails) inspectProto(body []byte, v *Verdict) ([]byte, bool) {
	if _, ok := walkProto(body, 0, nil); !ok {
		return nil, false
	}
	var local Verdict
	out, _ := walkProto(body, 0, func(s string, ambiguous bool) (string, bool) {
		return g.inspectValue(s, &local, !ambiguous)
	})
	// Rules that matched a string were recorded above. Scan what is left for
	// matches outside the strings, recording only rules not seen yet.
	var rest Verdict
	g.inspect(string(out), &rest, false)
	seen := local.Rules()
	for _, r := range rest.Blocking {
		if !contains(seen, r) {
			local.Blocked = true
			local.Blocking = appendUnique(local.Blocking, r)
		}
	}
	for _, r := range rest.Detected {
		local.Detected = appendUnique(local.Detected, r)
	}
	mergeVerdict(v, &local)
	return out, true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// walkProto parses a protobuf message and, when fn is set, rebuilds it with
// the strings fn changes (fixing the length prefixes on the way up). With fn
// nil it only validates. ambiguous tells fn that the field could also be a
// nested message, so it must not be changed.
func walkProto(b []byte, depth int, fn func(s string, ambiguous bool) (string, bool)) ([]byte, bool) {
	if depth > maxProtoDepth {
		return nil, false
	}
	var out []byte
	if fn != nil {
		out = make([]byte, 0, len(b))
	}
	for i := 0; i < len(b); {
		start := i
		tag, tagLen := binary.Uvarint(b[i:])
		if tagLen <= 0 || tag>>3 == 0 {
			return nil, false
		}
		i += tagLen
		switch tag & 7 {
		case 0: // varint
			_, n := binary.Uvarint(b[i:])
			if n <= 0 {
				return nil, false
			}
			i += n
		case 1: // fixed64
			i += 8
		case 5: // fixed32
			i += 4
		case 2: // length-delimited
			l, n := binary.Uvarint(b[i:])
			if n <= 0 || l > uint64(len(b)-i-n) {
				return nil, false
			}
			payload := b[i+n : i+n+int(l)]
			i += n + int(l)
			if fn == nil {
				continue
			}
			text := isProtoText(payload)
			_, isMsg := walkProto(payload, depth+1, nil)
			var repl []byte
			changed := false
			switch {
			case text:
				s, c := fn(string(payload), isMsg)
				repl, changed = []byte(s), c && !isMsg
			case isMsg:
				repl, _ = walkProto(payload, depth+1, fn)
				changed = string(repl) != string(payload)
			}
			if changed {
				out = append(out, b[start:start+tagLen]...)
				out = binary.AppendUvarint(out, uint64(len(repl)))
				out = append(out, repl...)
				continue
			}
		default: // groups (3, 4) are long deprecated
			return nil, false
		}
		if i > len(b) {
			return nil, false
		}
		if fn != nil {
			out = append(out, b[start:i]...)
		}
	}
	return out, true
}

// isProtoText reports whether a field's bytes look like a string: valid
// UTF-8 with no control characters other than tab and newlines.
func isProtoText(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0x7f {
			return false
		}
	}
	return true
}
