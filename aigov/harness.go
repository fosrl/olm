package aigov

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Coding agents wrap their own text around what the user typed: a system
// prompt, tool definitions and <system-reminder> blocks that carry session
// context such as the signed-in account's email address. Scanning that text
// blocks every request of a user who has PII rules on, so it is left out.
// What the user types and what tools return (file contents, command output)
// is still inspected.

// harnessKeys are the top-level keys of a chat request that hold the agent's
// own prompt and tool schemas (Anthropic Messages API).
var harnessKeys = []string{"system", "tools"}

const (
	reminderOpen  = "<system-reminder>"
	reminderClose = "</system-reminder>"
)

// harnessRanges returns the byte ranges [start, end) of the values of
// harnessKeys at the top level of a JSON object, in document order.
func harnessRanges(doc []byte) [][2]int {
	dec := json.NewDecoder(bytes.NewReader(doc))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var ranges [][2]int
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil
		}
		key, _ := kt.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil
		}
		for _, k := range harnessKeys {
			if key == k {
				end := int(dec.InputOffset())
				ranges = append(ranges, [2]int{end - len(raw), end})
			}
		}
	}
	return ranges
}

// inspectUserText inspects one JSON string, leaving <system-reminder> blocks
// out. Text around the blocks is inspected (and redacted) as usual; an
// unterminated block is not a block.
func (g *compiledGuardrails) inspectUserText(s string, v *Verdict, canRedact bool) (string, bool) {
	if !strings.Contains(s, reminderOpen) {
		return g.inspect(s, v, canRedact)
	}
	var b strings.Builder
	changed := false
	rest := s
	scan := func(seg string) {
		out, ok := g.inspect(seg, v, canRedact)
		b.WriteString(out)
		changed = changed || ok
	}
	for {
		i := strings.Index(rest, reminderOpen)
		if i < 0 {
			break
		}
		j := strings.Index(rest[i:], reminderClose)
		if j < 0 {
			break
		}
		end := i + j + len(reminderClose)
		scan(rest[:i])
		b.WriteString(rest[i:end])
		rest = rest[end:]
	}
	scan(rest)
	if !changed {
		return s, false
	}
	return b.String(), true
}
