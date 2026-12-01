package cache

import (
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

// Directives captures relevant HTTP Cache-Control directives.
type Directives struct {
	NoStore              bool
	NoCache              bool
	Private              bool
	Public               bool
	HasMaxAge            bool
	MaxAge               time.Duration
	HasSMaxAge           bool
	SMaxAge              time.Duration
	StaleWhileRevalidate time.Duration
}

// ParseCacheControl parses an HTTP Cache-Control header value.
func ParseCacheControl(headerVal string) Directives {
	var d Directives
	for _, raw := range strings.Split(headerVal, ",") {
		part := strings.TrimSpace(strings.ToLower(raw))
		if part == "" {
			continue
		}
		key, val, hasVal := strings.Cut(part, "=")
		key = strings.TrimSpace(key)
		val = strings.Trim(strings.TrimSpace(val), `"`)

		switch key {
		case "no-store":
			d.NoStore = true
		case "no-cache":
			d.NoCache = true
		case "private":
			d.Private = true
		case "public":
			d.Public = true
		case "max-age":
			if hasVal {
				if sec, err := strconv.Atoi(val); err == nil && sec >= 0 {
					d.HasMaxAge = true
					d.MaxAge = time.Duration(sec) * time.Second
				}
			}
		case "s-maxage":
			if hasVal {
				if sec, err := strconv.Atoi(val); err == nil && sec >= 0 {
					d.HasSMaxAge = true
					d.SMaxAge = time.Duration(sec) * time.Second
				}
			}
		case "stale-while-revalidate":
			if hasVal {
				if sec, err := strconv.Atoi(val); err == nil && sec >= 0 {
					d.StaleWhileRevalidate = time.Duration(sec) * time.Second
				}
			}
		}
	}
	return d
}

// BuildKey returns a canonical cache key for a request/encoding tuple.
func BuildKey(method, host, pathAndQuery, encoding string) string {
	return BuildKeyWithVary(method, host, pathAndQuery, encoding, "")
}

// BuildKeyWithVary builds a deterministic cache key including optional Vary header signature.
func BuildKeyWithVary(method, host, pathAndQuery, encoding, varySig string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	host = strings.ToLower(strings.TrimSpace(host))
	if encoding == "" {
		encoding = "identity"
	}
	if pathAndQuery == "" {
		pathAndQuery = "/"
	}
	base := method + "|" + host + "|" + pathAndQuery + "|" + encoding
	if varySig != "" {
		return base + "|vary:" + varySig
	}
	return base
}

// NormalizePathAndQuery removes ignored query parameters (or all params when
// ignoreParams contains "*") and sorts the remaining query keys deterministically.
func NormalizePathAndQuery(rawURI string, ignoreParams []string) string {
	if rawURI == "" {
		return "/"
	}
	u, err := url.ParseRequestURI(rawURI)
	if err != nil {
		return rawURI
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery == "" {
		return path
	}
	ignoreAll := false
	ignored := make(map[string]struct{}, len(ignoreParams))
	for _, p := range ignoreParams {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "*" {
			ignoreAll = true
			break
		}
		if p != "" {
			ignored[p] = struct{}{}
		}
	}
	if ignoreAll {
		return path
	}
	q := u.Query()
	for k := range q {
		if _, drop := ignored[strings.ToLower(k)]; drop {
			q.Del(k)
		}
	}
	encoded := q.Encode()
	if encoded == "" {
		return path
	}
	return path + "?" + encoded
}

// BuildVarySignature produces a canonical key suffix from configured Vary header names.
func BuildVarySignature(reqHeaders http.Header, headerNames ...string) string {
	if len(headerNames) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(headerNames))
	names := make([]string, 0, len(headerNames))
	for _, raw := range headerNames {
		for _, part := range strings.Split(raw, ",") {
			name := http.CanonicalHeaderKey(strings.TrimSpace(part))
			if name == "" || name == "Accept-Encoding" || name == "*" {
				continue
			}
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	var b strings.Builder
	for i, name := range names {
		if i > 0 {
			b.WriteByte(';')
		}
		b.WriteString(strings.ToLower(name))
		b.WriteByte('=')
		b.WriteString(strings.Join(reqHeaders.Values(name), ","))
	}
	return b.String()
}

// ShouldBypassRequest checks OriginRule bypass paths, bypass cookies, and request Cache-Control.
func ShouldBypassRequest(r *http.Request, rule protocol.OriginRule) (string, bool) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return "method", true
	}
	reqCC := ParseCacheControl(r.Header.Get("Cache-Control"))
	if reqCC.NoStore {
		return "no-store", true
	}
	for _, prefix := range rule.BypassPathPrefixes {
		if prefix != "" && strings.HasPrefix(r.URL.Path, prefix) {
			return "path-prefix", true
		}
	}
	for _, cookieName := range rule.BypassCookies {
		cookieName = strings.TrimSpace(cookieName)
		if cookieName == "" {
			continue
		}
		if _, err := r.Cookie(cookieName); err == nil {
			return "cookie", true
		}
	}
	return "", false
}

// IsCacheable determines whether a response may be stored and computes its TTL and SWR window.
func IsCacheable(method string, statusCode int, reqHeaders, respHeaders http.Header, rule protocol.OriginRule) (ttl, swr time.Duration, cacheable bool) {
	if !methodAllowed(method, rule.CacheableMethods) {
		return 0, 0, false
	}
	if !statusCacheable(statusCode) {
		return 0, 0, false
	}
	reqCC := ParseCacheControl(reqHeaders.Get("Cache-Control"))
	if reqCC.NoStore {
		return 0, 0, false
	}
	respCC := ParseCacheControl(respHeaders.Get("Cache-Control"))
	if respCC.NoStore || respCC.Private {
		return 0, 0, false
	}
	if reqHeaders.Get("Authorization") != "" && !respCC.Public && !respCC.HasSMaxAge {
		return 0, 0, false
	}
	if len(respHeaders.Values("Set-Cookie")) > 0 && !rule.StripResponseCookies {
		return 0, 0, false
	}
	if strings.Contains(respHeaders.Get("Vary"), "*") {
		return 0, 0, false
	}

	switch {
	case respCC.NoCache:
		ttl = 0
	case respCC.HasSMaxAge:
		ttl = respCC.SMaxAge
	case respCC.HasMaxAge:
		ttl = respCC.MaxAge
	case rule.DefaultTTLSeconds > 0:
		ttl = time.Duration(rule.DefaultTTLSeconds) * time.Second
	default:
		ttl = 60 * time.Second
	}

	swr = respCC.StaleWhileRevalidate
	if swr == 0 && rule.StaleWhileRevalidateSeconds > 0 {
		swr = time.Duration(rule.StaleWhileRevalidateSeconds) * time.Second
	}
	return ttl, swr, true
}

func methodAllowed(method string, allowed []string) bool {
	method = strings.ToUpper(strings.TrimSpace(method))
	if len(allowed) == 0 {
		return method == http.MethodGet || method == http.MethodHead
	}
	for _, m := range allowed {
		if strings.EqualFold(strings.TrimSpace(m), method) {
			return true
		}
	}
	return false
}

func statusCacheable(code int) bool {
	switch code {
	case http.StatusOK,
		http.StatusNonAuthoritativeInfo,
		http.StatusNoContent,
		http.StatusMultipleChoices,
		http.StatusMovedPermanently,
		http.StatusNotFound,
		http.StatusGone:
		return true
	default:
		return false
	}
}
