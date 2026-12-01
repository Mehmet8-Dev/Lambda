package benchmark

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/internal/proxy"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func BenchmarkCacheStoreGetMemory(b *testing.B) {
	now := time.Now()
	st, err := cache.NewStore(cache.Config{
		MaxMemoryBytes:       8 << 20,
		MemoryObjectMaxBytes: 1 << 20,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	key := cache.BuildKey("GET", "cdn.example.local", "/static/app.js", "br")
	_ = st.Put(cache.Entry{
		Key:        key,
		Host:       "cdn.example.local",
		Path:       "/static/app.js",
		Encoding:   "br",
		StatusCode: http.StatusOK,
		Headers:    http.Header{"Content-Type": []string{"application/javascript"}},
		ExpiresAt:  now.Add(time.Minute),
	}, bytes.Repeat([]byte("a"), 4096))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, ok := st.Get(key)
		if !ok {
			b.Fatal("expected hit")
		}
		rc, err := res.OpenReader()
		if err != nil {
			b.Fatal(err)
		}
		_ = rc.Close()
	}
}

func BenchmarkCacheStoreGetDisk(b *testing.B) {
	now := time.Now()
	st, err := cache.NewStore(cache.Config{
		MaxMemoryBytes:       1024,
		MemoryObjectMaxBytes: 128,
		MaxDiskBytes:         16 << 20,
		DiskDir:              b.TempDir(),
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	key := cache.BuildKey("GET", "cdn.example.local", "/media/big.bin", "identity")
	_ = st.Put(cache.Entry{
		Key:        key,
		Host:       "cdn.example.local",
		Path:       "/media/big.bin",
		Encoding:   "identity",
		StatusCode: http.StatusOK,
		ExpiresAt:  now.Add(time.Minute),
	}, bytes.Repeat([]byte("b"), 4096))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, ok := st.Get(key)
		if !ok {
			b.Fatal("expected disk hit")
		}
		rc, err := res.OpenReader()
		if err != nil {
			b.Fatal(err)
		}
		_ = rc.Close()
	}
}

func BenchmarkSecurityGuardInspectWAF(b *testing.B) {
	guard := proxy.NewSecurityGuard(proxy.SecurityConfig{
		RateLimitRPS:   100000000,
		RateLimitBurst: 100000000,
		EnableWAF:      true,
	})
	rule := &protocol.OriginRule{Host: "cdn.example.local"}
	req := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/static/app.js?v=42", nil)
	req.RemoteAddr = "192.0.2.10:12345"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := guard.InspectWithRule(req, rule); !res.Allowed {
			b.Fatalf("unexpected block: %+v", res)
		}
	}
}

func BenchmarkEdgeServeHTTPMemoryHit(b *testing.B) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(bytes.Repeat([]byte("console.log(1);"), 256))
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 8 << 20})
	if err != nil {
		b.Fatal(err)
	}
	defer cs.Close()

	edge := proxy.NewEdgeServer(proxy.EdgeConfig{
		ID:       "edge-bench",
		Region:   "eu",
		Security: proxy.SecurityConfig{EnableWAF: true},
	}, cs)
	edge.UpdateOrigins([]protocol.OriginRule{{
		Host:              "cdn.example.local",
		OriginURL:         origin.URL,
		DefaultTTLSeconds: 300,
	}})

	req := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/app.js", nil)
	req.Host = "cdn.example.local"
	req.RemoteAddr = "192.0.2.5:1000"
	req.Header.Set("Accept-Encoding", "br")

	warmRec := httptest.NewRecorder()
	edge.ServeHTTP(warmRec, req)
	if warmRec.Code != http.StatusOK {
		b.Fatalf("warmup failed: %d", warmRec.Code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		edge.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("unexpected code: %d", rec.Code)
		}
	}
}
