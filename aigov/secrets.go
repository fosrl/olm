package aigov

import (
	"math"
	"regexp"
	"strings"
	"sync"
)

// Secrets detection with gitleaks' default rules (secret_rules_gen.go),
// applied the way gitleaks applies them: a keyword prefilter, the rule's
// regex, its secret group, an entropy threshold and the allowlists. Each
// regex is compiled the first time one of its keywords shows up, so memory
// only goes to rules that can match what this device sends.

type secretRuleDef struct {
	ID          string
	Regex       string
	SecretGroup int
	Entropy     float64
	Keywords    []string // lower case
	Allowlists  []secretAllowlistDef
}

type secretAllowlistDef struct {
	// Target is what the regexes are matched against: "secret" (default),
	// "match" or "line".
	Target    string
	And       bool
	Regexes   []string
	Stopwords []string
}

type secretRule struct {
	def        *secretRuleDef
	once       sync.Once
	re         *regexp.Regexp
	allowlists []secretAllowlist
}

type secretAllowlist struct {
	target    string
	and       bool
	regexes   []*regexp.Regexp
	stopwords []string
}

var (
	secretRulesOnce sync.Once
	secretRules     []*secretRule
	globalAllowOnce sync.Once
	globalAllow     []secretAllowlist
)

func loadSecretRules() []*secretRule {
	secretRulesOnce.Do(func() {
		secretRules = make([]*secretRule, len(secretRuleDefs))
		for i := range secretRuleDefs {
			secretRules[i] = &secretRule{def: &secretRuleDefs[i]}
		}
	})
	return secretRules
}

func (r *secretRule) compile() bool {
	r.once.Do(func() {
		re, err := regexp.Compile(r.def.Regex)
		if err != nil {
			return
		}
		r.allowlists = compileAllowlists(r.def.Allowlists)
		r.re = re
	})
	return r.re != nil
}

func compileAllowlists(defs []secretAllowlistDef) []secretAllowlist {
	out := make([]secretAllowlist, 0, len(defs))
	for _, d := range defs {
		a := secretAllowlist{target: d.Target, and: d.And}
		if a.target == "" {
			a.target = "secret"
		}
		for _, p := range d.Regexes {
			if re, err := regexp.Compile(p); err == nil {
				a.regexes = append(a.regexes, re)
			}
		}
		for _, w := range d.Stopwords {
			a.stopwords = append(a.stopwords, strings.ToLower(w))
		}
		out = append(out, a)
	}
	return out
}

func globalAllowlists() []secretAllowlist {
	globalAllowOnce.Do(func() {
		globalAllow = compileAllowlists(secretGlobalAllowlists)
	})
	return globalAllow
}

// allows reports whether the allowlist exempts a finding, like gitleaks'
// checkFindingAllowed without the path and commit conditions.
func (a *secretAllowlist) allows(secret, match, line string) bool {
	target := secret
	switch a.target {
	case "match":
		target = match
	case "line":
		target = line
	}
	regexHit := false
	for _, re := range a.regexes {
		if re.MatchString(target) {
			regexHit = true
			break
		}
	}
	stopHit := false
	if len(a.stopwords) > 0 {
		lower := strings.ToLower(secret)
		for _, w := range a.stopwords {
			if strings.Contains(lower, w) {
				stopHit = true
				break
			}
		}
	}
	if a.and {
		return (len(a.regexes) == 0 || regexHit) && (len(a.stopwords) == 0 || stopHit)
	}
	return regexHit || stopHit
}

type secretFinding struct {
	ruleID     string
	start, end int // span of the secret in the text
}

// maxSecretScan bounds how much of one string is scanned for secrets.
const maxSecretScan = 8 << 20

// detectSecrets returns the secrets gitleaks' rules find in s.
func detectSecrets(s string) []secretFinding {
	if len(s) < 8 {
		return nil
	}
	if len(s) > maxSecretScan {
		s = s[:maxSecretScan]
	}
	lower := strings.ToLower(s)
	var out []secretFinding
	for _, r := range loadSecretRules() {
		if len(r.def.Keywords) > 0 {
			hit := false
			for _, k := range r.def.Keywords {
				if strings.Contains(lower, k) {
					hit = true
					break
				}
			}
			if !hit {
				continue
			}
		}
		if !r.compile() {
			continue
		}
		for _, loc := range r.re.FindAllStringSubmatchIndex(s, -1) {
			start, end := secretSpan(r, s, loc)
			if start < 0 || start == end {
				continue
			}
			secret := s[start:end]
			if r.def.Entropy != 0 && shannonEntropy(secret) <= r.def.Entropy {
				continue
			}
			match := s[loc[0]:loc[1]]
			line := lineAround(s, loc[0], loc[1])
			if allowedBy(globalAllowlists(), secret, match, line) || allowedBy(r.allowlists, secret, match, line) {
				continue
			}
			if r.def.ID == kubernetesSecretRule {
				end = endOfYAMLBlock(s, start, end)
			}
			out = append(out, secretFinding{ruleID: r.def.ID, start: start, end: end})
		}
	}
	return out
}

// kubernetesSecretRule reports only the first entry of a Secret's data, which
// is enough to flag a file but would leave the other entries unredacted.
const kubernetesSecretRule = "kubernetes-secret-yaml"

// endOfYAMLBlock extends an entry that ends at end over the lines after it
// that are indented at least as much: its siblings and their values.
func endOfYAMLBlock(s string, start, end int) int {
	indent := indentOf(s[strings.LastIndexByte(s[:start], '\n')+1:])
	if indent == 0 {
		return end
	}
	for {
		nl := strings.IndexByte(s[end:], '\n')
		if nl < 0 {
			return len(s)
		}
		next := s[end+nl+1:]
		if indentOf(next) < indent {
			return end
		}
		lineLen := strings.IndexByte(next, '\n')
		if lineLen < 0 {
			lineLen = len(next)
		}
		end += nl + 1 + lineLen
	}
}

func indentOf(line string) int {
	return len(line) - len(strings.TrimLeft(line, " \t"))
}

// secretSpan picks the secret out of a match the way gitleaks does: the
// rule's secret group, else the first non-empty group, else the whole match.
func secretSpan(r *secretRule, s string, loc []int) (int, int) {
	groups := len(loc)/2 - 1
	if groups >= 1 {
		if r.def.SecretGroup > 0 {
			if r.def.SecretGroup > groups {
				return -1, -1
			}
			i := r.def.SecretGroup * 2
			return loc[i], loc[i+1]
		}
		for g := 1; g <= groups; g++ {
			if loc[g*2] >= 0 && loc[g*2+1] > loc[g*2] {
				return loc[g*2], loc[g*2+1]
			}
		}
	}
	// gitleaks trims newlines from the match.
	start, end := loc[0], loc[1]
	for start < end && s[start] == '\n' {
		start++
	}
	for end > start && s[end-1] == '\n' {
		end--
	}
	return start, end
}

func allowedBy(lists []secretAllowlist, secret, match, line string) bool {
	for i := range lists {
		if lists[i].allows(secret, match, line) {
			return true
		}
	}
	return false
}

func lineAround(s string, start, end int) string {
	ls := strings.LastIndexByte(s[:start], '\n') + 1
	le := strings.IndexByte(s[end:], '\n')
	if le < 0 {
		return s[ls:]
	}
	return s[ls : end+le]
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	n := 0
	for _, c := range s {
		counts[c]++
		n++
	}
	var e float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		e -= p * math.Log2(p)
	}
	return e
}
