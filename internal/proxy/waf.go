package proxy

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

const defaultWAFScoreThreshold = 5

type wafTarget uint8

const (
	wafTargetURI wafTarget = 1 << iota
	wafTargetHeaders
	wafTargetBody
	wafTargetAll = wafTargetURI | wafTargetHeaders | wafTargetBody
)

type compiledWAFRule struct {
	id      string
	targets wafTarget
	score   int
	re      *regexp.Regexp
}

var builtinWAFRules = []compiledWAFRule{
	{
		id:      "waf-null-byte",
		targets: wafTargetAll,
		score:   5,
		re:      regexp.MustCompile(`(?:\x00|%00)`),
	},
	{
		id:      "waf-path-traversal",
		targets: wafTargetAll,
		score:   5,
		re:      regexp.MustCompile(`(?i)(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e[%2f%5c/\\]`),
	},
	{
		id:      "waf-sensitive-path",
		targets: wafTargetURI | wafTargetHeaders,
		score:   5,
		re:      regexp.MustCompile(`(?i)/(?:etc/(?:passwd|shadow|hosts)|\.git/(?:config|head|index)|\.aws/credentials|\.env(?:\?|$)|wp-config\.php)`),
	},
	{
		id:      "waf-xss",
		targets: wafTargetAll,
		score:   5,
		re:      regexp.MustCompile(`(?i)(?:<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover|focus|click|mouseenter|submit)\s*=|<\s*(?:iframe|object|embed)\b|<\s*svg\s*/?\s*onload\b)`),
	},
	{
		id:      "waf-sqli",
		targets: wafTargetAll,
		score:   5,
		re:      regexp.MustCompile(`(?i)(?:\bunion\b\s+(?:all\s+)?\bselect\b|['"]\s*or\s+['"]?1['"]?\s*=\s*['"]?1|\b(?:benchmark|sleep|pg_sleep|extractvalue|updatexml)\s*\(|\bwaitfor\s+delay\b|;\s*(?:drop|truncate|alter)\s+\b(?:table|database)\b|\bhaving\s+1\s*=\s*1\b)`),
	},
	{
		id:      "waf-rce",
		targets: wafTargetAll,
		score:   5,
		re:      regexp.MustCompile("(?i)(?:[;|&]\\s*(?:cat|id|whoami|uname|curl|wget|nc|bash|sh|python3?|perl)(?:\\s|$|[;|&])|\\$\\([^)]*(?:cat|id|whoami|curl|wget|bash|sh)\\b|`[^`]*(?:cat|id|whoami|curl|wget|bash|sh)\\b|\\bphp://(?:filter|input)\\b|\\bjndi:(?:ldap|rmi|dns|iiop)://)"),
	},
	{
		id:      "waf-ssti",
		targets: wafTargetAll,
		score:   5,
		re:      regexp.MustCompile(`(?:\{\{[^}]{0,120}(?:\.__class__|__mro__|__subclasses__|config\.items|lipsum|cycler|joiner|7\*7)\b|\$\{[^}]{0,120}(?:T\(|Runtime\.getRuntime|getRuntime|7\*7)\})`),
	},
	{
		id:      "waf-sqli-probe",
		targets: wafTargetAll,
		score:   3,
		re:      regexp.MustCompile(`(?i)(?:\bselect\b.{1,40}\bfrom\b|\bconcat\s*\([^)]*,|\border\s+by\s+[0-9]{1,3}\b)`),
	},
	{
		id:      "waf-scanner",
		targets: wafTargetHeaders,
		score:   3,
		re:      regexp.MustCompile(`(?i)\b(?:sqlmap|nikto|acunetix|nessus|nuclei|masscan|dirbuster|gobuster|ffuf|wfuzz|wpscan)\b`),
	},
}

var (
	customWAFCacheMu sync.RWMutex
	customWAFCache   = make(map[string]*regexp.Regexp)
)

func compileCachedRegex(pattern string) (*regexp.Regexp, bool) {
	customWAFCacheMu.RLock()
	re, ok := customWAFCache[pattern]
	customWAFCacheMu.RUnlock()
	if ok {
		return re, re != nil
	}
	compiled, err := regexp.Compile(pattern)
	customWAFCacheMu.Lock()
	if len(customWAFCache) >= 1024 {
		clear(customWAFCache)
	}
	if err == nil {
		customWAFCache[pattern] = compiled
	}
	customWAFCacheMu.Unlock()
	return compiled, err == nil
}

func parseWAFTargets(targets []string) wafTarget {
	if len(targets) == 0 {
		return wafTargetAll
	}
	var out wafTarget
	for _, t := range targets {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "uri", "url", "path", "query":
			out |= wafTargetURI
		case "header", "headers":
			out |= wafTargetHeaders
		case "body":
			out |= wafTargetBody
		}
	}
	if out == 0 {
		return wafTargetAll
	}
	return out
}

func buildCustomWAFRules(rules []protocol.WAFRule) []compiledWAFRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]compiledWAFRule, 0, len(rules))
	for _, r := range rules {
		id := strings.ToLower(strings.TrimSpace(r.ID))
		if id == "" || r.Pattern == "" {
			continue
		}
		re, ok := compileCachedRegex(r.Pattern)
		if !ok {
			continue
		}
		score := r.Score
		if score <= 0 {
			score = defaultWAFScoreThreshold
		}
		out = append(out, compiledWAFRule{
			id:      id,
			targets: parseWAFTargets(r.Targets),
			score:   score,
			re:      re,
		})
	}
	return out
}

var wafInspectedHeaders = []string{
	"User-Agent",
	"Referer",
	"Cookie",
	"X-Forwarded-Host",
}

func (g *SecurityGuard) inspectWAF(
	r *http.Request,
	rule *protocol.OriginRule,
	inspectBody bool,
	disabled map[string]struct{},
	maxURILen int,
	blockedUAs []string,
) (string, int, bool) {
	isDisabled := func(ruleID string) bool {
		if len(disabled) == 0 {
			return false
		}
		_, ok := disabled[ruleID]
		return ok
	}

	rawURI := r.RequestURI
	if rawURI == "" && r.URL != nil {
		rawURI = r.URL.RequestURI()
	}
	if !isDisabled("waf-uri-too-long") && len(rawURI) > maxURILen {
		return "waf-uri-too-long", http.StatusRequestURITooLong, false
	}

	if !isDisabled("waf-blocked-ua") {
		ua := strings.ToLower(r.UserAgent())
		for _, blockedUA := range blockedUAs {
			b := strings.ToLower(strings.TrimSpace(blockedUA))
			if b != "" && strings.Contains(ua, b) {
				return "waf-blocked-ua", http.StatusForbidden, false
			}
		}
	}

	threshold := defaultWAFScoreThreshold
	var customRules []compiledWAFRule
	if rule != nil {
		if rule.WAFScoreThreshold > 0 {
			threshold = rule.WAFScoreThreshold
		}
		customRules = buildCustomWAFRules(rule.CustomWAFRules)
	}

	uriSamples := buildWAFSamples(rawURI)
	for _, s := range uriSamples {
		if !isDisabled("waf-crlf") && (strings.ContainsRune(s, '\r') || strings.ContainsRune(s, '\n')) {
			return "waf-crlf", http.StatusForbidden, false
		}
	}

	var headerSamples []string
	for _, hName := range wafInspectedHeaders {
		for _, val := range r.Header.Values(hName) {
			if !isDisabled("waf-crlf") && (strings.ContainsRune(val, '\r') || strings.ContainsRune(val, '\n')) {
				return "waf-crlf", http.StatusForbidden, false
			}
			headerSamples = append(headerSamples, buildWAFSamples(val)...)
		}
	}

	var bodySamples []string
	if inspectBody && r.Body != nil && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
		origBody := r.Body
		peek, err := io.ReadAll(io.LimitReader(origBody, maxInspectBodyBytes))
		if err == nil && len(peek) > 0 {
			r.Body = struct {
				io.Reader
				io.Closer
			}{
				Reader: io.MultiReader(bytes.NewReader(peek), origBody),
				Closer: origBody,
			}
			bodySamples = buildWAFSamples(string(peek))
		}
	}

	totalScore := 0
	matched := make(map[string]struct{})
	topRule := ""
	topScore := -1

	evalSet := func(rules []compiledWAFRule) (string, bool) {
		for _, wr := range rules {
			if isDisabled(wr.id) {
				continue
			}
			if _, seen := matched[wr.id]; seen {
				continue
			}
			if !matchWAFSamples(wr, uriSamples, headerSamples, bodySamples) {
				continue
			}
			matched[wr.id] = struct{}{}
			totalScore += wr.score
			if wr.score > topScore {
				topScore = wr.score
				topRule = wr.id
			}
			if totalScore >= threshold {
				return topRule, false
			}
		}
		return "", true
	}

	if id, ok := evalSet(customRules); !ok {
		return id, http.StatusForbidden, false
	}
	if id, ok := evalSet(builtinWAFRules); !ok {
		return id, http.StatusForbidden, false
	}
	return "", 0, true
}

func matchWAFSamples(wr compiledWAFRule, uriSamples, headerSamples, bodySamples []string) bool {
	if wr.targets&wafTargetURI != 0 {
		for _, s := range uriSamples {
			if wr.re.MatchString(s) {
				return true
			}
		}
	}
	if wr.targets&wafTargetHeaders != 0 {
		for _, s := range headerSamples {
			if wr.re.MatchString(s) {
				return true
			}
		}
	}
	if wr.targets&wafTargetBody != 0 {
		for _, s := range bodySamples {
			if wr.re.MatchString(s) {
				return true
			}
		}
	}
	return false
}
