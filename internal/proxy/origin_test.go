package proxy

import (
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
