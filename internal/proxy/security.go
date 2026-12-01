package proxy

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"golang.org/x/time/rate"
)

const maxInspectBodyBytes = 64 << 10

// SecurityConfig tunes per-IP rate limiting, cluster IP blocklists, and Edge WAF rules.
type SecurityConfig struct {
	RateLimitRPS      float64
	RateLimitBurst    int
	BlockedIPs        []string
	BlockedUserAgents []string
	TrustProxyHeaders bool
	TrustedProxyCIDRs []string
	EnableWAF         bool
	MaxURILength      int
}

type ipLimiterEntry struct {
	limiter  *rate.Limiter
	rps      float64
	burst    int
	lastSeen time.Time
}

// InspectionResult describes the outcome of SecurityGuard evaluation.
type InspectionResult struct {
	Allowed    bool
	DetectOnly bool
	RuleID     string
	StatusCode int
}

// SecurityGuard enforces cluster-scaled rate limiting, IP/CIDR blocklists, and
// per-origin configurable WAF inspection (URL, query, headers, and request body).
type SecurityGuard struct {
	cfg          SecurityConfig
	blockedNets  []*net.IPNet
	blockedExact []net.IP
	trustedNets  []*net.IPNet
	trustedExact []net.IP

	dynMu           sync.RWMutex
	dynBlockedNets  []*net.IPNet
	dynBlockedExact []net.IP

	activeEdges atomic.Int64

	mu        sync.Mutex
	limiters  map[string]*ipLimiterEntry
	lastSweep time.Time
}

func NewSecurityGuard(cfg SecurityConfig) *SecurityGuard {
	if cfg.MaxURILength <= 0 {
		cfg.MaxURILength = 8192
	}
	if cfg.RateLimitRPS > 0 && cfg.RateLimitBurst <= 0 {
		cfg.RateLimitBurst = int(cfg.RateLimitRPS) * 2
		if cfg.RateLimitBurst < 1 {
			cfg.RateLimitBurst = 1
		}
	}
	g := &SecurityGuard{
		cfg:       cfg,
		limiters:  make(map[string]*ipLimiterEntry),
		lastSweep: time.Now(),
	}
	g.activeEdges.Store(1)
	g.blockedExact, g.blockedNets = parseIPList(cfg.BlockedIPs)
	g.trustedExact, g.trustedNets = parseIPList(cfg.TrustedProxyCIDRs)
	return g
}

// SetClusterBlockedIPs updates dynamically synced IP/CIDR bans from Control Plane.
func (g *SecurityGuard) SetClusterBlockedIPs(ips []string) {
	if g == nil {
		return
	}
	exact, nets := parseIPList(ips)
	g.dynMu.Lock()
	g.dynBlockedExact = exact
	g.dynBlockedNets = nets
	g.dynMu.Unlock()
}

// SetActiveEdges informs cluster-rate-limit calculations of active edge count.
func (g *SecurityGuard) SetActiveEdges(n int) {
	if g == nil {
		return
	}
	if n < 1 {
		n = 1
	}
	g.activeEdges.Store(int64(n))
}

// Inspect evaluates global Edge security rules (without an OriginRule override).
func (g *SecurityGuard) Inspect(r *http.Request) (string, int, bool) {
	res := g.InspectWithRule(r, nil)
	return res.RuleID, res.StatusCode, res.Allowed
}

// InspectWithRule evaluates IP blocklists, per-origin WAF overrides, request body
// inspection, and cluster-scaled rate limiting.
func (g *SecurityGuard) InspectWithRule(r *http.Request, rule *protocol.OriginRule) InspectionResult {
	if g == nil {
		return InspectionResult{Allowed: true}
	}
	clientIPStr := g.extractClientIP(r)
	if ip := net.ParseIP(clientIPStr); ip != nil && g.isBlockedIP(ip) {
		return InspectionResult{Allowed: false, RuleID: "ip-blocklist", StatusCode: http.StatusForbidden}
	}

	wafEnabled := g.cfg.EnableWAF
	detectOnly := false
	inspectBody := false
	var disabled map[string]struct{}
	if rule != nil {
		switch strings.ToLower(strings.TrimSpace(rule.WAFMode)) {
		case "off":
			wafEnabled = false
		case "on":
			wafEnabled = true
		case "detect":
			wafEnabled = true
			detectOnly = true
		}
		inspectBody = rule.WAFInspectBody
		if len(rule.DisabledWAFRules) > 0 {
			disabled = make(map[string]struct{}, len(rule.DisabledWAFRules))
			for _, id := range rule.DisabledWAFRules {
				disabled[strings.ToLower(strings.TrimSpace(id))] = struct{}{}
			}
		}
	}

	var detectedRule string
	if wafEnabled {
		if ruleID, code, ok := g.inspectWAF(r, inspectBody, disabled); !ok {
			if !detectOnly {
				return InspectionResult{Allowed: false, RuleID: ruleID, StatusCode: code}
			}
			detectedRule = ruleID
		}
	}

	rps, burst, bucketScope := g.effectiveRateLimit(rule)
	if rps > 0 && clientIPStr != "" {
		limiterKey := bucketScope + "|" + clientIPStr
		if !g.allowIP(limiterKey, rps, burst) {
			return InspectionResult{Allowed: false, RuleID: "rate-limit", StatusCode: http.StatusTooManyRequests}
		}
	}
	return InspectionResult{
		Allowed:    true,
		DetectOnly: detectedRule != "",
		RuleID:     detectedRule,
	}
}

func (g *SecurityGuard) effectiveRateLimit(rule *protocol.OriginRule) (rps float64, burst int, scope string) {
	if rule != nil && rule.ClusterRateLimitRPS > 0 {
		edges := float64(g.activeEdges.Load())
		if edges < 1 {
			edges = 1
		}
		rps = rule.ClusterRateLimitRPS / edges
		burst = rule.RateLimitBurst
		if burst <= 0 {
			burst = int(rps) * 2
			if burst < 1 {
				burst = 1
			}
		}
		return rps, burst, "host:" + rule.Host
	}
	return g.cfg.RateLimitRPS, g.cfg.RateLimitBurst, "global"
}

func (g *SecurityGuard) isBlockedIP(ip net.IP) bool {
	if ipMatchesList(ip, g.blockedExact, g.blockedNets) {
		return true
	}
	g.dynMu.RLock()
	defer g.dynMu.RUnlock()
	return ipMatchesList(ip, g.dynBlockedExact, g.dynBlockedNets)
}

func (g *SecurityGuard) allowIP(key string, rps float64, burst int) bool {
	now := time.Now()
	g.mu.Lock()
	if now.Sub(g.lastSweep) > 2*time.Minute && len(g.limiters) > 0 {
		for k, v := range g.limiters {
			if now.Sub(v.lastSeen) > 5*time.Minute {
				delete(g.limiters, k)
			}
		}
		g.lastSweep = now
	}
	entry, ok := g.limiters[key]
	if !ok || entry.rps != rps || entry.burst != burst {
		entry = &ipLimiterEntry{
			limiter: rate.NewLimiter(rate.Limit(rps), burst),
			rps:     rps,
			burst:   burst,
		}
		g.limiters[key] = entry
	}
	entry.lastSeen = now
	g.mu.Unlock()
	return entry.limiter.Allow()
}

func (g *SecurityGuard) inspectWAF(r *http.Request, inspectBody bool, disabled map[string]struct{}) (string, int, bool) {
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
	if !isDisabled("waf-uri-too-long") && len(rawURI) > g.cfg.MaxURILength {
		return "waf-uri-too-long", http.StatusRequestURITooLong, false
	}

	if !isDisabled("waf-blocked-ua") {
		ua := strings.ToLower(r.UserAgent())
		for _, blockedUA := range g.cfg.BlockedUserAgents {
			b := strings.ToLower(strings.TrimSpace(blockedUA))
			if b != "" && strings.Contains(ua, b) {
				return "waf-blocked-ua", http.StatusForbidden, false
			}
		}
	}

	uriSamples := buildWAFSamples(rawURI)
	for _, s := range uriSamples {
		if !isDisabled("waf-crlf") && (strings.ContainsRune(s, '\r') || strings.ContainsRune(s, '\n')) {
			return "waf-crlf", http.StatusForbidden, false
		}
	}
	if ruleID, ok := matchPayloadPatterns(uriSamples, isDisabled); !ok {
		return ruleID, http.StatusForbidden, false
	}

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
			if ruleID, ok := matchPayloadPatterns(buildWAFSamples(string(peek)), isDisabled); !ok {
				return ruleID, http.StatusForbidden, false
			}
		}
	}
	return "", 0, true
}

var wafEscapeReplacer = strings.NewReplacer(
	`\u003c`, "<",
	`\u003e`, ">",
	`\u0027`, "'",
	`\u0022`, `"`,
	`\u002f`, "/",
	`\u005c`, `\`,
	`\x3c`, "<",
	`\x3e`, ">",
	`\x27`, "'",
	`\x22`, `"`,
	`\x00`, "\x00",
)

func buildWAFSamples(raw string) []string {
	rawLower := strings.ToLower(raw)
	decoded := rawLower
	for i := 0; i < 2; i++ {
		next := decoded
		if u, err := url.PathUnescape(next); err == nil {
			next = u
		}
		if q, err := url.QueryUnescape(next); err == nil {
			next = q
		}
		if next == decoded {
			break
		}
		decoded = next
	}
	norm := normalizeWAFText(wafEscapeReplacer.Replace(decoded))
	if norm == decoded && decoded == rawLower {
		return []string{rawLower}
	}
	return []string{rawLower, decoded, norm}
}

func normalizeWAFText(s string) string {
	// Strip inline SQL comments (e.g. UNION/**/SELECT) and collapse whitespace to a single space.
	var b strings.Builder
	b.Grow(len(s))
	inSpace := false
	for i := 0; i < len(s); i++ {
		if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end >= 0 {
				i += 2 + end + 1
				if !inSpace {
					b.WriteByte(' ')
					inSpace = true
				}
				continue
			}
		}
		switch s[i] {
		case ' ', '\t', '\r', '\n', '\v', '\f':
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
		default:
			b.WriteByte(s[i])
			inSpace = false
		}
	}
	return b.String()
}

func matchPayloadPatterns(samples []string, isDisabled func(string) bool) (string, bool) {
	for _, s := range samples {
		if !isDisabled("waf-null-byte") && (strings.Contains(s, "\x00") || strings.Contains(s, "%00")) {
			return "waf-null-byte", false
		}
		if !isDisabled("waf-path-traversal") && (strings.Contains(s, "../") || strings.Contains(s, `..\`) ||
			strings.HasSuffix(s, "/..") || strings.Contains(s, "%2e%2e/") ||
			strings.Contains(s, "%2e%2e%2f") || strings.Contains(s, "%2e%2e%5c")) {
			return "waf-path-traversal", false
		}
		if !isDisabled("waf-sensitive-path") && (strings.Contains(s, "/etc/passwd") || strings.Contains(s, "/etc/shadow") ||
			strings.Contains(s, "/.git/config") || strings.Contains(s, "/.git/head") ||
			strings.Contains(s, "/.aws/credentials") ||
			strings.HasSuffix(s, "/.env") || strings.Contains(s, "/.env?")) {
			return "waf-sensitive-path", false
		}
		if !isDisabled("waf-xss") && (strings.Contains(s, "<script") || strings.Contains(s, "javascript:") ||
			strings.Contains(s, "onerror=") || strings.Contains(s, "onload=") ||
			strings.Contains(s, "onmouseover=") || strings.Contains(s, "<iframe") ||
			strings.Contains(s, "<svg/onload")) {
			return "waf-xss", false
		}
		if !isDisabled("waf-sqli") && (strings.Contains(s, "union select") || strings.Contains(s, "union all select") ||
			strings.Contains(s, "' or '1'='1") || strings.Contains(s, "' or 1=1") ||
			strings.Contains(s, `" or "1"="1`) || strings.Contains(s, `" or 1=1`) ||
			strings.Contains(s, "benchmark(") || strings.Contains(s, "sleep(") ||
			strings.Contains(s, "pg_sleep(") || strings.Contains(s, "waitfor delay")) {
			return "waf-sqli", false
		}
	}
	return "", true
}

func parseIPList(ips []string) ([]net.IP, []*net.IPNet) {
	var exact []net.IP
	var nets []*net.IPNet
	for _, entry := range ips {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(entry); err == nil {
			nets = append(nets, ipNet)
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			exact = append(exact, ip)
		}
	}
	return exact, nets
}

func ipMatchesList(ip net.IP, exact []net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, b := range exact {
		if b.Equal(ip) {
			return true
		}
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *SecurityGuard) isTrustedProxy(ip net.IP) bool {
	return ipMatchesList(ip, g.trustedExact, g.trustedNets)
}

func (g *SecurityGuard) extractClientIP(r *http.Request) string {
	remoteStr := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remoteStr); err == nil {
		remoteStr = host
	}
	if !g.cfg.TrustProxyHeaders {
		return remoteStr
	}

	hasTrustedList := len(g.trustedExact) > 0 || len(g.trustedNets) > 0
	if hasTrustedList {
		remoteIP := net.ParseIP(remoteStr)
		if !g.isTrustedProxy(remoteIP) {
			return remoteStr
		}
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		// Walk right-to-left so spoofed leftmost client entries are never trusted.
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			ip := net.ParseIP(candidate)
			if ip == nil {
				continue
			}
			if hasTrustedList && g.isTrustedProxy(ip) {
				continue
			}
			return ip.String()
		}
	}
	if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
		if ip := net.ParseIP(xrip); ip != nil {
			return ip.String()
		}
	}
	return remoteStr
}
