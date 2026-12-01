package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func TestResolveOriginTargetPreventsSSRFAndPreservesBasePath(t *testing.T) {
	cases := []struct {
		name      string
		originURL string
		pathQuery string
		wantURL   string
		wantErr   bool
	}{
		{
			name:      "preserves origin base path",
			originURL: "https://backend.internal:8443/v1",
			pathQuery: "/users?active=1",
			wantURL:   "https://backend.internal:8443/v1/users?active=1",
		},
		{
			name:      "keeps origin host on double-slash request path",
			originURL: "http://127.0.0.1:9000",
			pathQuery: "//169.254.169.254/latest/meta-data/",
			wantURL:   "http://127.0.0.1:9000//169.254.169.254/latest/meta-data/",
		},
		{
			name:      "blocks absolute URL host override",
			originURL: "http://127.0.0.1:9000/api",
			pathQuery: "http://evil.example.com/steal?x=1",
			wantURL:   "http://127.0.0.1:9000/api/steal?x=1",
		},
		{
			name:      "rejects non-http origin scheme",
			originURL: "file:///etc/passwd",
			pathQuery: "/",
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveOriginTarget(tc.originURL, tc.pathQuery)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.String() != tc.wantURL {
				t.Fatalf("got %q, want %q", got.String(), tc.wantURL)
			}
		})
	}
}

func TestForwardBypassBlocksAbsoluteURLSSRF(t *testing.T) {
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		_, _ = w.Write([]byte("origin:" + r.URL.RequestURI() + "|host=" + r.Host))
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	edge := NewEdgeServer(EdgeConfig{ID: "edge-ssrf", Security: SecurityConfig{EnableWAF: false}}, cs)
	edge.UpdateOrigins([]protocol.OriginRule{{
		Host:      "cdn.example.local",
		OriginURL: origin.URL + "/prefix",
	}})

	req := httptest.NewRequest(http.MethodPost, "/bypass", strings.NewReader("ok"))
	req.Host = "cdn.example.local"
	// Simulate absolute-form request URI targeting an arbitrary external host.
	req.URL = &url.URL{
		Scheme:   "http",
		Host:     "169.254.169.254",
		Path:     "/latest/meta-data/",
		RawQuery: "a=1",
	}
	rec := httptest.NewRecorder()
	edge.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || originHits.Load() != 1 {
		t.Fatalf("expected bypass to hit configured origin once, code=%d hits=%d body=%s", rec.Code, originHits.Load(), rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "origin:/prefix/latest/meta-data/?a=1|host=cdn.example.local") {
		t.Fatalf("unexpected origin request URI/host: %s", rec.Body.String())
	}
}

func TestDecompressLimitAndUnknownEncodingPreserved(t *testing.T) {
	// 1. Gzip bomb exceeding maxBytes is rejected cleanly.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(bytes.Repeat([]byte("A"), 4096))
	_ = gw.Close()
	if _, _, err := decompressIfNeeded("gzip", gzBuf.Bytes(), 1024); err == nil {
		t.Fatal("expected gzip bomb exceeding maxBytes to return error")
	}

	// 2. Unsupported Content-Encoding from origin (e.g. zstd) is preserved, not stripped.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "zstd")
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = w.Write([]byte("raw-zstd-bytes"))
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	edge := NewEdgeServer(EdgeConfig{ID: "edge-enc"}, cs)
	edge.UpdateOrigins([]protocol.OriginRule{{
		Host:      "cdn.example.local",
		OriginURL: origin.URL,
	}})

	req := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/file.txt", nil)
	req.Host = "cdn.example.local"
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	edge.ServeHTTP(rec, req)

	body, _ := io.ReadAll(rec.Result().Body)
	if rec.Header().Get("Content-Encoding") != "zstd" || string(body) != "raw-zstd-bytes" {
		t.Fatalf("expected Content-Encoding: zstd preserved with raw bytes, got enc=%q body=%q", rec.Header().Get("Content-Encoding"), string(body))
	}
	if rec.Header().Get("X-Cache") != "BYPASS" {
		t.Fatalf("expected unsupported encoding response not cached under gzip/identity, got X-Cache=%q", rec.Header().Get("X-Cache"))
	}
}

func TestHeadRequestPreservesContentLengthAndUsesGetCache(t *testing.T) {
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=60")
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte("hello-world-body"))
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	edge := NewEdgeServer(EdgeConfig{ID: "edge-head"}, cs)
	edge.UpdateOrigins([]protocol.OriginRule{{Host: "cdn.example.local", OriginURL: origin.URL}})

	// 1. Cold HEAD preserves origin Content-Length instead of returning 0.
	hReq := httptest.NewRequest(http.MethodHead, "https://cdn.example.local/asset.bin", nil)
	hReq.Host = "cdn.example.local"
	hRec := httptest.NewRecorder()
	edge.ServeHTTP(hRec, hReq)
	if hRec.Code != http.StatusOK || hRec.Header().Get("Content-Length") != "4096" {
		t.Fatalf("expected HEAD Content-Length=4096, got code=%d cl=%q", hRec.Code, hRec.Header().Get("Content-Length"))
	}

	// 2. Warm GET followed by HEAD serves HEAD from GET cache without hitting origin.
	gReq := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/doc.txt", nil)
	gReq.Host = "cdn.example.local"
	gRec := httptest.NewRecorder()
	edge.ServeHTTP(gRec, gReq)
	hitsAfterGet := originHits.Load()

	h2Req := httptest.NewRequest(http.MethodHead, "https://cdn.example.local/doc.txt", nil)
	h2Req.Host = "cdn.example.local"
	h2Rec := httptest.NewRecorder()
	edge.ServeHTTP(h2Rec, h2Req)
	if originHits.Load() != hitsAfterGet || h2Rec.Header().Get("Content-Length") != "16" || h2Rec.Body.Len() != 0 {
		t.Fatalf("expected HEAD hit from GET cache with cl=16 and empty body, got hits=%d cl=%q body=%d",
			originHits.Load()-hitsAfterGet, h2Rec.Header().Get("Content-Length"), h2Rec.Body.Len())
	}
}

func TestEdgeServerBlocksPrivateOriginAtDial(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	edge := NewEdgeServer(EdgeConfig{
		ID:                  "edge-egress-guard",
		BlockPrivateOrigins: true,
	}, cs)
	edge.UpdateOrigins([]protocol.OriginRule{{
		Host:      "blocked.example.com",
		OriginURL: origin.URL,
	}})

	req := httptest.NewRequest(http.MethodGet, "https://blocked.example.com/secret", nil)
	req.Host = "blocked.example.com"
	rec := httptest.NewRecorder()
	edge.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when private origin dial blocked, got %d (%s)", rec.Code, rec.Body.String())
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 hits on blocked loopback origin, got %d", hits.Load())
	}
}
