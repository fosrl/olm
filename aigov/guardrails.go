package aigov

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type compiledGuardrails struct {
	// secretsAction is "" when secrets detection is off.
	secretsAction string
	rules         []compiledRule
}

type compiledRule struct {
	RegexRule
	re      *regexp.Regexp
	allowed map[string]struct{}
}

func compileGuardrails(g *Guardrails) (*compiledGuardrails, []string) {
	var problems []string
	cg := &compiledGuardrails{}
	if g.Secrets != nil && validAction(g.Secrets.Action) {
		cg.secretsAction = g.Secrets.Action
	}
	for _, r := range g.Regex {
		if !validAction(r.Action) {
			problems = append(problems, fmt.Sprintf("rule %q: unknown action %q", r.Name, r.Action))
			continue
		}
		flags := ""
		for _, f := range r.Flags {
			if strings.ContainsRune("ims", f) && !strings.ContainsRune(flags, f) {
				flags += string(f)
			}
		}
		pattern := r.Pattern
		if flags != "" {
			pattern = "(?" + flags + ")" + pattern
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			problems = append(problems, fmt.Sprintf("rule %q: %v", r.Name, err))
			continue
		}
		cr := compiledRule{RegexRule: r, re: re}
		if len(r.AllowedValues) > 0 {
			cr.allowed = make(map[string]struct{}, len(r.AllowedValues))
			for _, v := range r.AllowedValues {
				cr.allowed[strings.ToLower(v)] = struct{}{}
			}
		}
		cg.rules = append(cg.rules, cr)
	}
	return cg, problems
}

func validAction(a string) bool {
	return a == GuardrailBlock || a == GuardrailRedact || a == GuardrailDetect
}

// active reports whether there is anything to check.
func (g *compiledGuardrails) active() bool {
	return g != nil && (g.secretsAction != "" || len(g.rules) > 0)
}

// finding is one match in a piece of text.
type finding struct {
	rule        string
	action      string
	start, end  int
	replacement string
}

// Verdict collects what the guardrails found in a request.
type Verdict struct {
	// Blocked is set when a rule with the block action matched (or a redact
	// rule matched where redaction is not possible).
	Blocked  bool
	Blocking []string // rules that blocked
	Redacted []string // rules whose matches were redacted
	Detected []string // rules that matched with the detect action
}

func (v *Verdict) add(f finding, canRedact bool) {
	switch {
	case f.action == GuardrailBlock || (f.action == GuardrailRedact && !canRedact):
		v.Blocked = true
		v.Blocking = appendUnique(v.Blocking, f.rule)
	case f.action == GuardrailRedact:
		v.Redacted = appendUnique(v.Redacted, f.rule)
	default:
		v.Detected = appendUnique(v.Detected, f.rule)
	}
}

// Rules returns every rule that matched, for logging.
func (v *Verdict) Rules() []string {
	var out []string
	for _, list := range [][]string{v.Blocking, v.Redacted, v.Detected} {
		for _, r := range list {
			out = appendUnique(out, r)
		}
	}
	return out
}

// Matched reports whether anything matched.
func (v *Verdict) Matched() bool {
	return v.Blocked || len(v.Redacted) > 0 || len(v.Detected) > 0
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// findings returns every match of the guardrails in s.
func (g *compiledGuardrails) findings(s string) []finding {
	var out []finding
	for i := range g.rules {
		r := &g.rules[i]
		for _, loc := range r.re.FindAllStringIndex(s, -1) {
			if loc[0] == loc[1] {
				continue
			}
			m := s[loc[0]:loc[1]]
			if _, ok := r.allowed[strings.ToLower(m)]; ok {
				continue
			}
			if r.Validate == validateCard && !isCardNumber(m) {
				continue
			}
			out = append(out, finding{
				rule:        r.Name,
				action:      r.Action,
				start:       loc[0],
				end:         loc[1],
				replacement: redaction(r.EntityType, r.RedactionStrategy, m),
			})
		}
	}
	if g.secretsAction != "" {
		for _, sf := range detectSecrets(s) {
			out = append(out, finding{
				rule:        sf.ruleID,
				action:      g.secretsAction,
				start:       sf.start,
				end:         sf.end,
				replacement: "[SECRET:" + sf.ruleID + "]",
			})
		}
	}
	return out
}

// inspect checks s, adds what it finds to v and returns s with redactions
// applied. With canRedact false, redact rules block instead.
func (g *compiledGuardrails) inspect(s string, v *Verdict, canRedact bool) (string, bool) {
	fs := g.findings(s)
	if len(fs) == 0 {
		return s, false
	}
	var redact []finding
	for _, f := range fs {
		v.add(f, canRedact)
		if f.action == GuardrailRedact && canRedact {
			redact = append(redact, f)
		}
	}
	if len(redact) == 0 {
		return s, false
	}
	return applyRedactions(s, redact), true
}

// applyRedactions replaces each finding's span. Where spans overlap, the one
// that starts first (then the longest) wins.
func applyRedactions(s string, fs []finding) string {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].start != fs[j].start {
			return fs[i].start < fs[j].start
		}
		return fs[i].end > fs[j].end
	})
	var b strings.Builder
	pos := 0
	for _, f := range fs {
		if f.start < pos {
			if f.end > pos {
				// Overlaps the previous redaction: cover the rest of it too.
				pos = f.end
			}
			continue
		}
		b.WriteString(s[pos:f.start])
		b.WriteString(f.replacement)
		pos = f.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

func redaction(entityType, strategy, match string) string {
	label := entityType
	if label == "" {
		label = "REDACTED"
	}
	switch strategy {
	case "mask":
		n := utf8.RuneCountInString(match)
		if n > 16 {
			n = 16
		}
		return "[" + label + ":" + strings.Repeat("*", n) + "]"
	case "hash":
		sum := sha256.Sum256([]byte(match))
		return "[" + label + ":" + hex.EncodeToString(sum[:4]) + "]"
	default:
		return "[" + label + "]"
	}
}

// validateCard marks card number rules (Pangolin's credit card detector).
// Their matches only count when they could be a real card number, so long
// IDs and timestamps that the pattern also matches are left alone.
const validateCard = "card"

// isCardNumber reports whether s, ignoring spaces and dashes, is 13 to 19
// digits that start like a card network's numbers (2 to 6: Mastercard, Amex,
// Diners, JCB, Visa, Discover, UnionPay) and pass the Luhn checksum.
// Millisecond timestamps start with 1, so the prefix check rules them out.
func isCardNumber(s string) bool {
	digits := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits = append(digits, c-'0')
		case c == ' ' || c == '-':
		default:
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 || digits[0] < 2 || digits[0] > 6 {
		return false
	}
	sum := 0
	for i := range digits {
		d := int(digits[len(digits)-1-i])
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}
