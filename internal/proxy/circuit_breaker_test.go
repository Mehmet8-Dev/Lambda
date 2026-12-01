package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func TestCircuitBreakerRegistryTransitions(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cb := NewCircuitBreakerRegistry(CircuitBreakerConfig{
		FailureThreshold: 3,
		Cooldown:         10 * time.Second,
		Now:              func() time.Time { return now },
	})
	origin := "http://origin.example.com"

	if err := cb.Allow(origin); err != nil {
		t.Fatalf("closed circuit should allow request: %v", err)
	}
	cb.RecordFailure(origin)
	cb.RecordFailure(origin)
	if got := cb.OpenOriginsCount(); got != 0 {
		t.Fatalf("expected 0 open origins before threshold, got %d", got)
	}

	cb.RecordFailure(origin)
	if got := cb.OpenOriginsCount(); got != 1 {
		t.Fatalf("expected 1 open origin after threshold, got %d", got)
	}
	if got := cb.Trips(); got != 1 {
		t.Fatalf("expected 1 trip, got %d", got)
	}
	if err := cb.Allow(origin); err != ErrOriginCircuitOpen {
		t.Fatalf("expected ErrOriginCircuitOpen while open, got %v", err)
	}

	// Advance past cooldown -> transitions to half-open, allowing 1 probe.
	now = now.Add(11 * time.Second)
	if err := cb.Allow(origin); err != nil {
		t.Fatalf("expected half-open probe allowed: %v", err)
	}
	if err := cb.Allow(origin); err != ErrOriginCircuitOpen {
		t.Fatalf("expected second concurrent half-open probe rejected, got %v", err)
	}

	// Failed half-open probe re-opens circuit and increments trips.
	cb.RecordFailure(origin)
	if got := cb.Trips(); got != 2 {
		t.Fatalf("expected 2 trips after failed half-open probe, got %d", got)
	}
	if err := cb.Allow(origin); err != ErrOriginCircuitOpen {
		t.Fatalf("expected ErrOriginCircuitOpen after re-open, got %v", err)
	}

	// Cooldown again -> successful probe closes circuit.
	now = now.Add(11 * time.Second)
	if err := cb.Allow(origin); err != nil {
		t.Fatalf("expected half-open probe allowed after second cooldown: %v", err)
	}
	cb.RecordSuccess(origin)
	if got := cb.OpenOriginsCount(); got != 0 {
		t.Fatalf("expected 0 open origins after recovery, got %d", got)
	}
	if err := cb.Allow(origin); err != nil {
		t.Fatalf("expected closed circuit after recovery, got %v", err)
	}
}

func TestEdgeServerCircuitBreakerFailFastAndRecovery(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var clock atomic.Int64
	clock.Store(now.UnixNano())

	var failOrigin atomic.Bool
	failOrigin.Store(true)
	var originCalls atomic.Int64

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		if failOrigin.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("recovered"))
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 4 << 20, DiskDir: t.TempDir()})
	if err != nil {
		t.Fatalf("cache: %v", err)
	}

	srv := NewEdgeServer(EdgeConfig{
		ID:            "edge-cb",
		Region:        "eu-west",
		OriginTimeout: 2 * time.Second,
		MaxFetchBytes: 1 << 20,
		CircuitBreaker: CircuitBreakerConfig{
			FailureThreshold: 2,
			Cooldown:         10 * time.Second,
			Now:              func() time.Time { return time.Unix(0, clock.Load()) },
		},
	}, cs)
	defer func() { _ = srv.Shutdown(context.Background()) }()

	srv.UpdateOrigins([]protocol.OriginRule{{
		Host:              "app.example.com",
		OriginURL:         origin.URL,
		DefaultTTLSeconds: 60,
	}})

	// 2 uncached 503 responses reach the origin and trip the breaker.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.com/miss-"+string(rune('a'+i)), nil)
		req.RemoteAddr = "203.0.113.10:1234"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("trip req %d: expected 503, got %d", i, rec.Code)
		}
	}
	if got := originCalls.Load(); got != 2 {
		t.Fatalf("expected 2 origin calls to trip circuit, got %d", got)
	}

	// Next GET fails fast without hitting origin.
	reqOpen := httptest.NewRequest(http.MethodGet, "http://app.example.com/blocked", nil)
	reqOpen.RemoteAddr = "203.0.113.10:1234"
	recOpen := httptest.NewRecorder()
	srv.ServeHTTP(recOpen, reqOpen)
	if recOpen.Code != http.StatusServiceUnavailable || recOpen.Header().Get("X-Lambda-Circuit") != "open" {
		t.Fatalf("expected 503 with X-Lambda-Circuit=open, got status=%d header=%q", recOpen.Code, recOpen.Header().Get("X-Lambda-Circuit"))
	}
	// Bypass request (POST) should also fail fast while circuit is open.
	reqBypass := httptest.NewRequest(http.MethodPost, "http://app.example.com/submit", nil)
	reqBypass.RemoteAddr = "203.0.113.10:1234"
	recBypass := httptest.NewRecorder()
	srv.ServeHTTP(recBypass, reqBypass)
	if recBypass.Code != http.StatusServiceUnavailable || recBypass.Header().Get("X-Lambda-Circuit") != "open" {
		t.Fatalf("expected bypass 503 with X-Lambda-Circuit=open, got status=%d header=%q", recBypass.Code, recBypass.Header().Get("X-Lambda-Circuit"))
	}
	if got := originCalls.Load(); got != 2 {
		t.Fatalf("open circuit must not hit origin, got %d calls", got)
	}

	metricsRec := httptest.NewRecorder()
	srv.handleEdgeMetrics(metricsRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/metrics", nil))
	body := metricsRec.Body.String()
	if !strings.Contains(body, `lambda_edge_origin_circuit_open{edge="edge-cb",region="eu-west"} 1`) ||
		!strings.Contains(body, `lambda_edge_origin_circuit_trips_total{edge="edge-cb",region="eu-west"} 1`) {
		t.Fatalf("expected open=1 and trips=1 in metrics, got:\n%s", body)
	}

	// Origin recovers and cooldown elapses -> half-open probe succeeds and closes circuit.
	failOrigin.Store(false)
	clock.Store(now.Add(11 * time.Second).UnixNano())

	reqRecover := httptest.NewRequest(http.MethodGet, "http://app.example.com/ok", nil)
	reqRecover.RemoteAddr = "203.0.113.10:1234"
	recRecover := httptest.NewRecorder()
	srv.ServeHTTP(recRecover, reqRecover)
	if recRecover.Code != http.StatusOK || recRecover.Body.String() != "recovered" {
		t.Fatalf("expected recovered 200 body='recovered', got %d %q", recRecover.Code, recRecover.Body.String())
	}
	if got := originCalls.Load(); got != 3 {
		t.Fatalf("expected 3 total origin calls after recovery probe, got %d", got)
	}

	metricsAfter := httptest.NewRecorder()
	srv.handleEdgeMetrics(metricsAfter, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/metrics", nil))
	if !strings.Contains(metricsAfter.Body.String(), `lambda_edge_origin_circuit_open{edge="edge-cb",region="eu-west"} 0`) {
		t.Fatalf("expected open=0 after recovery, got:\n%s", metricsAfter.Body.String())
	}
}

func TestEdgeServerStaleIfErrorFallback(t *testing.T) {
	now := time.Now()
	var clock atomic.Int64
	clock.Store(now.UnixNano())

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=5")
		w.Header().Set("ETag", `"stale-v1"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("cached-payload"))
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{
		MaxMemoryBytes: 4 << 20,
		DiskDir:        t.TempDir(),
		Now:            func() time.Time { return time.Unix(0, clock.Load()) },
	})
	if err != nil {
		t.Fatalf("cache: %v", err)
	}

	srv := NewEdgeServer(EdgeConfig{
		ID:            "edge-stale-err",
		Region:        "eu-west",
		OriginTimeout: 2 * time.Second,
		MaxFetchBytes: 1 << 20,
		CircuitBreaker: CircuitBreakerConfig{
			FailureThreshold: 1,
			Cooldown:         30 * time.Second,
			Now:              func() time.Time { return time.Unix(0, clock.Load()) },
		},
	}, cs)
	defer func() { _ = srv.Shutdown(context.Background()) }()

	srv.UpdateOrigins([]protocol.OriginRule{{
		Host:              "stale.example.com",
		OriginURL:         origin.URL,
		DefaultTTLSeconds: 5,
	}})

	// Prime cache.
	req1 := httptest.NewRequest(http.MethodGet, "http://stale.example.com/item", nil)
	req1.RemoteAddr = "203.0.113.11:1000"
	rec1 := httptest.NewRecorder()
	srv.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK || rec1.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("expected initial 200 MISS, got %d %s", rec1.Code, rec1.Header().Get("X-Cache"))
	}

	// Close origin completely and advance past 5s TTL so entry is expired.
	origin.Close()
	clock.Store(now.Add(10 * time.Second).UnixNano())

	req2 := httptest.NewRequest(http.MethodGet, "http://stale.example.com/item", nil)
	req2.RemoteAddr = "203.0.113.11:1000"
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected stale-if-error 200, got %d (%s)", rec2.Code, rec2.Body.String())
	}
	if rec2.Header().Get("X-Cache") != "STALE-ERROR" || rec2.Body.String() != "cached-payload" {
		t.Fatalf("expected X-Cache=STALE-ERROR with cached payload, got header=%q body=%q", rec2.Header().Get("X-Cache"), rec2.Body.String())
	}
}
