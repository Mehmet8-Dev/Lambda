package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

type cdnMockStore struct {
	storage.Store
	edges   []protocol.EdgeNodeInfo
	queries atomic.Int32
}

func (c *cdnMockStore) QueryPGStats(context.Context) (int, int64, error) {
	c.queries.Add(1)
	return 2, 0, nil
}
func (c *cdnMockStore) UpsertOrigin(context.Context, protocol.OriginRule) error {
	return nil
}
func (c *cdnMockStore) DeleteOrigin(context.Context, string) (bool, error)       { return true, nil }
func (c *cdnMockStore) ListOrigins(context.Context) ([]protocol.OriginRule, error) { return nil, nil }
func (c *cdnMockStore) UpsertEdgePeer(context.Context, string, string, string, string, string, string, string) error {
	return nil
}
func (c *cdnMockStore) UpdateEdgeTelemetry(context.Context, string, protocol.EdgeTelemetry) error {
	return nil
}
func (c *cdnMockStore) ListEdges(context.Context) ([]protocol.EdgeNodeInfo, error) {
	return c.edges, nil
}
func (c *cdnMockStore) ReplaceSecurityBans(context.Context, []string) error { return nil }
func (c *cdnMockStore) ListSecurityBans(context.Context) ([]string, error)  { return nil, nil }

func TestExporterServeHTTP(t *testing.T) {
	exp := NewExporter(&cdnMockStore{
		edges: []protocol.EdgeNodeInfo{{
			ID: "edge-tr",
			Telemetry: protocol.EdgeTelemetry{
				Region:      "tr",
				CacheHits:   90,
				PeerHits:    5,
				CacheMisses: 5,
				RateLimited: 2,
				WAFBlocked:  3,
				BytesServed: 1000,
				OriginBytes: 100,
			},
		}},
	})
	exp.HeartbeatsTotal.Add(42)
	exp.TasksDispatched.Add(7)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	exp.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"lambda_heartbeats_total 42",
		"lambda_tasks_dispatched_total 7",
		"lambda_goroutines ",
		`lambda_cdn_edge_cache_hits_total{edge="edge-tr",region="tr"} 90`,
		`lambda_cdn_edge_rate_limited_total{edge="edge-tr",region="tr"} 2`,
		`lambda_cdn_edge_waf_blocked_total{edge="edge-tr",region="tr"} 3`,
		"lambda_cdn_cache_hit_ratio 0.950000",
		"lambda_cdn_origin_offload_ratio 0.900000",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in body:\n%s", want, body)
		}
	}

	// Second scrape within cache TTL reuses DB snapshot without extra DB query.
	ms := exp.store.(*cdnMockStore)
	before := ms.queries.Load()
	rec2 := httptest.NewRecorder()
	exp.WithCacheTTL(5 * time.Second).ServeHTTP(rec2, req)
	if ms.queries.Load() != before {
		t.Fatalf("expected cached DB snapshot on rapid second scrape, queries=%d->%d", before, ms.queries.Load())
	}
}
