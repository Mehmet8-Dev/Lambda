package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

type fetchedObject struct {
	entry         cache.Entry
	body          []byte
	open          func() (io.ReadSeekCloser, error)
	streamedDisk  bool
	alreadyServed bool
	cacheable     bool
	notModified   bool
	headers       http.Header
	ttl           time.Duration
	swr           time.Duration
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

type countingReader struct {
	r       io.Reader
	counter *atomic.Uint64
}

func (cr *countingReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	if n > 0 && cr.counter != nil {
		cr.counter.Add(uint64(n))
	}
	return n, err
}

func resolveOriginTarget(originURL, pathAndQuery string) (*url.URL, error) {
	base, err := url.Parse(strings.TrimSpace(originURL))
	if err != nil {
		return nil, fmt.Errorf("invalid origin url %q: %w", originURL, err)
	}
	if (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("invalid origin url %q: scheme and host required", originURL)
	}
	rel, err := url.ParseRequestURI(pathAndQuery)
	if err != nil {
		return nil, fmt.Errorf("invalid request uri %q: %w", pathAndQuery, err)
	}
	return joinOriginURL(base, rel), nil
}

func joinOriginURL(base, rel *url.URL) *url.URL {
	if rel == nil {
		rel = &url.URL{Path: "/"}
	}
	out := &url.URL{
		Scheme:   base.Scheme,
		Host:     base.Host,
		RawQuery: rel.RawQuery,
	}
	basePath := strings.TrimRight(base.EscapedPath(), "/")
	relPath := rel.EscapedPath()
	if relPath == "" {
		relPath = "/"
	} else if !strings.HasPrefix(relPath, "/") {
		relPath = "/" + relPath
	}
	joined := basePath + relPath
	if joined == "" {
		joined = "/"
	}
	if decoded, err := url.PathUnescape(joined); err == nil {
		out.Path = decoded
		if out.EscapedPath() != joined {
			out.RawPath = joined
		}
	} else {
		out.Path = joined
	}
	return out
}

func (e *EdgeServer) fetchFromOrigin(
	ctx context.Context,
	rule protocol.OriginRule,
	method, host, pathAndQuery, targetEncoding, varySig, ifNoneMatch string,
	clientHeaders http.Header,
	teeWriter http.ResponseWriter,
	edgeHeaders http.Header,
) (fetchedObject, error) {
	targetURL, err := resolveOriginTarget(rule.OriginURL, pathAndQuery)
	if err != nil {
		return fetchedObject{}, err
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), nil)
	if err != nil {
		return fetchedObject{}, err
	}
	req.Host = host
	// Forward configured Vary headers so Origin renders the requested variant.
	for _, hName := range rule.VaryHeaders {
		for _, part := range strings.Split(hName, ",") {
			part = http.CanonicalHeaderKey(strings.TrimSpace(part))
			if part == "" || part == "Accept-Encoding" {
				continue
			}
			for _, v := range clientHeaders.Values(part) {
				req.Header.Add(part, v)
			}
		}
	}
	// Request uncompressed from origin so the edge can control encoding variants consistently.
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("Via", "1.1 lambda-edge-"+e.cfg.ID)
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}

	if err := e.breakers.Allow(rule.OriginURL); err != nil {
		return fetchedObject{}, err
	}

	resp, err := e.originClient.Do(req)
	if err != nil {
		e.breakers.RecordFailure(rule.OriginURL)
		return fetchedObject{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusInternalServerError {
		e.breakers.RecordFailure(rule.OriginURL)
	} else {
		e.breakers.RecordSuccess(rule.OriginURL)
	}

	if resp.StatusCode == http.StatusNotModified {
		ttl, swr, _ := cache.IsCacheable(method, http.StatusOK, http.Header{}, resp.Header, rule)
		if ttl == 0 && rule.DefaultTTLSeconds > 0 {
			ttl = time.Duration(rule.DefaultTTLSeconds) * time.Second
		}
		return fetchedObject{
			notModified: true,
			headers:     sanitizeHeaders(resp.Header),
			ttl:         ttl,
			swr:         swr,
		}, nil
	}

	limit := e.cfg.MaxFetchBytes
	if rule.MaxObjectBytes > 0 && rule.MaxObjectBytes < limit {
		limit = rule.MaxObjectBytes
	}

	memThreshold := e.cache.MaxMemoryObjectBytes()
	if memThreshold <= 0 {
		memThreshold = 1 << 20
	}

	ttl, swr, cacheable := cache.IsCacheable(method, resp.StatusCode, http.Header{}, resp.Header, rule)
	now := time.Now()
	var staleUntil time.Time
	if swr > 0 {
		staleUntil = now.Add(ttl + swr)
	}

	// Probe up to memThreshold+1 bytes to distinguish small RAM-cacheable objects
	// from large multi-MB/multi-GB streams without buffering large bodies in RAM.
	probeLimit := memThreshold + 1
	if limit < probeLimit {
		probeLimit = limit + 1
	}
	prefix, err := io.ReadAll(io.LimitReader(resp.Body, probeLimit))
	if err != nil {
		return fetchedObject{}, err
	}
	e.originBytes.Add(uint64(len(prefix)))

	if int64(len(prefix)) <= memThreshold {
		if int64(len(prefix)) > limit {
			return fetchedObject{}, cache.ErrObjectTooLarge
		}
		rawEncoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
		rawBody := prefix
		decodedEnc := "identity"
		if rawEncoding != "" && rawEncoding != "identity" {
			decLimit := limit
			if decLimit <= 0 || decLimit > maxDecompressBytes {
				decLimit = maxDecompressBytes
			}
			var decErr error
			rawBody, decodedEnc, decErr = decompressIfNeeded(rawEncoding, rawBody, decLimit)
			if decErr != nil {
				return fetchedObject{}, cache.ErrObjectTooLarge
			}
		}
		headers := sanitizeHeaders(resp.Header)
		if method != http.MethodHead {
			headers.Del("Content-Length")
		}
		if cacheable && rule.StripResponseCookies {
			headers.Del("Set-Cookie")
		}

		outBody := rawBody
		storedEnc := decodedEnc
		if decodedEnc == "identity" {
			headers.Del("Content-Encoding")
			contentType := headers.Get("Content-Type")
			var finalEnc string
			var compressed bool
			outBody, finalEnc, compressed = compressBody(targetEncoding, contentType, rawBody)
			if compressed {
				headers.Set("Content-Encoding", finalEnc)
				appendVary(headers, "Accept-Encoding")
				storedEnc = finalEnc
			}
		} else {
			// Origin returned an unsupported encoding (e.g. zstd); pass through without caching under identity/br/gzip.
			cacheable = false
		}
		entry := cache.Entry{
			Key:        cache.BuildKeyWithVary(method, host, pathAndQuery, storedEnc, varySig),
			Host:       host,
			Path:       pathAndQuery,
			Encoding:   storedEnc,
			StatusCode: resp.StatusCode,
			Headers:    headers,
			ETag:       headers.Get("ETag"),
			Size:       int64(len(outBody)),
			CreatedAt:  now,
			ExpiresAt:  now.Add(ttl),
			StaleUntil: staleUntil,
		}
		return fetchedObject{
			entry:     entry,
			body:      outBody,
			cacheable: cacheable,
			ttl:       ttl,
			swr:       swr,
		}, nil
	}

	// Large object (> memThreshold): stream directly to disk (and optionally tee
	// straight to the caller) using a 32 KiB buffer so RAM stays flat even at GB scale.
	headers := sanitizeHeaders(resp.Header)
	headers.Del("Content-Length")
	if cacheable && rule.StripResponseCookies {
		headers.Del("Set-Cookie")
	}
	if resp.ContentLength > limit {
		return fetchedObject{}, cache.ErrObjectTooLarge
	}

	remainingLimit := limit - int64(len(prefix))
	fullReader := io.MultiReader(
		bytes.NewReader(prefix),
		&countingReader{r: resp.Body, counter: &e.originBytes},
	)

	entry := cache.Entry{
		Key:        cache.BuildKeyWithVary(method, host, pathAndQuery, "identity", varySig),
		Host:       host,
		Path:       pathAndQuery,
		Encoding:   "identity",
		StatusCode: resp.StatusCode,
		Headers:    headers,
		ETag:       headers.Get("ETag"),
		CreatedAt:  now,
		ExpiresAt:  now.Add(ttl),
		StaleUntil: staleUntil,
	}

	var tee io.Writer
	alreadyServed := false
	if teeWriter != nil {
		dst := teeWriter.Header()
		for k, vals := range edgeHeaders {
			dst[k] = append([]string(nil), vals...)
		}
		for k, vals := range headers {
			dst[k] = append([]string(nil), vals...)
		}
		if cacheable {
			dst.Set("X-Cache", "MISS")
		} else {
			dst.Set("X-Cache", "BYPASS")
		}
		dst.Set("X-Cache-Tier", "disk-stream")
		if resp.ContentLength > 0 {
			dst.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
		}
		teeWriter.WriteHeader(resp.StatusCode)
		tee = teeWriter
		alreadyServed = true
	}

	if cacheable && e.cache.HasDiskTier() {
		savedEntry, openFn, err := e.cache.PutStream(entry, fullReader, limit, tee)
		if err != nil {
			return fetchedObject{}, err
		}
		return fetchedObject{
			entry:         savedEntry,
			open:          openFn,
			streamedDisk:  true,
			alreadyServed: alreadyServed,
			cacheable:     true,
			ttl:           ttl,
			swr:           swr,
		}, nil
	}

	// Uncacheable large stream (or no disk tier): stream directly to teeWriter.
	if tee != nil {
		bufPtr := copyBufPool.Get().(*[]byte)
		_, copyErr := io.CopyBuffer(tee, io.LimitReader(fullReader, remainingLimit+int64(len(prefix))+1), *bufPtr)
		copyBufPool.Put(bufPtr)
		if copyErr != nil {
			return fetchedObject{}, copyErr
		}
	}
	return fetchedObject{
		entry:         entry,
		alreadyServed: alreadyServed,
		cacheable:     false,
		ttl:           ttl,
		swr:           swr,
	}, nil
}

func (e *EdgeServer) forwardBypass(w http.ResponseWriter, r *http.Request, rule protocol.OriginRule, reason string) {
	base, err := url.Parse(strings.TrimSpace(rule.OriginURL))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		http.Error(w, "invalid origin url", http.StatusBadGateway)
		return
	}
	targetURL := joinOriginURL(base, r.URL)
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL.String(), r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if host := normalizeHost(r.Host); host != "" {
		outReq.Host = host
	}
	for k, vals := range r.Header {
		if _, hop := hopByHopHeaders[http.CanonicalHeaderKey(k)]; hop {
			continue
		}
		for _, v := range vals {
			outReq.Header.Add(k, v)
		}
	}
	outReq.Header.Set("X-Forwarded-Host", r.Host)
	outReq.Header.Set("Via", "1.1 lambda-edge-"+e.cfg.ID)

	if err := e.breakers.Allow(rule.OriginURL); err != nil {
		w.Header().Set("X-Lambda-Circuit", "open")
		http.Error(w, "origin circuit breaker open", http.StatusServiceUnavailable)
		return
	}

	resp, err := e.originClient.Do(outReq)
	if err != nil {
		e.breakers.RecordFailure(rule.OriginURL)
		http.Error(w, "origin unreachable: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= http.StatusInternalServerError {
		e.breakers.RecordFailure(rule.OriginURL)
	} else {
		e.breakers.RecordSuccess(rule.OriginURL)
	}

	dst := w.Header()
	for k, vals := range sanitizeHeaders(resp.Header) {
		dst[k] = vals
	}
	dst.Set("X-Cache", "BYPASS")
	if reason != "" {
		dst.Set("X-Cache-Bypass-Reason", reason)
	}
	w.WriteHeader(resp.StatusCode)
	bufPtr := copyBufPool.Get().(*[]byte)
	n, _ := io.CopyBuffer(w, resp.Body, *bufPtr)
	copyBufPool.Put(bufPtr)
	e.originBytes.Add(uint64(n))
}

func sanitizeHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, hop := hopByHopHeaders[ck]; hop {
			continue
		}
		dst[ck] = append([]string(nil), vals...)
	}
	return dst
}

func appendVary(h http.Header, val string) {
	existing := h.Values("Vary")
	for _, v := range existing {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), val) {
				return
			}
		}
	}
	h.Add("Vary", val)
}
