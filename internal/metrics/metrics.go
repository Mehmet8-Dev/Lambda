package metrics

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

type dbMetricsSnapshot struct {
	pgConns   int
	pgLag     int64
	edges     []protocol.EdgeNodeInfo
	fetchedAt time.Time
}

type Exporter struct {
	store             storage.Store
	broker            *connection.Broker
	cacheTTL          time.Duration
	snapMu            sync.Mutex
	snap              dbMetricsSnapshot
	HeartbeatsTotal   atomic.Uint64
	HeartbeatsLimited atomic.Uint64
	TasksDispatched   atomic.Uint64
	TasksCompleted    atomic.Uint64
	TasksFailed       atomic.Uint64
}

func NewExporter(store storage.Store) *Exporter {
	return &Exporter{store: store, cacheTTL: 2 * time.Second}
}

func (e *Exporter) WithCacheTTL(d time.Duration) *Exporter {
	e.cacheTTL = d
	return e
}

func (e *Exporter) WithBroker(broker *connection.Broker) *Exporter {
	e.broker = broker
	return e
}

func (e *Exporter) getDBSnapshot(ctx context.Context) dbMetricsSnapshot {
	if e.store == nil {
		return dbMetricsSnapshot{}
	}
	e.snapMu.Lock()
	defer e.snapMu.Unlock()
	if e.cacheTTL > 0 && !e.snap.fetchedAt.IsZero() && time.Since(e.snap.fetchedAt) < e.cacheTTL {
		return e.snap
	}
	var snap dbMetricsSnapshot
	snap.pgConns, snap.pgLag, _ = e.store.QueryPGStats(ctx)
	if cs, ok := e.store.(storage.CDNStore); ok && cs != nil {
		if edges, err := cs.ListEdges(ctx); err == nil {
			snap.edges = edges
		}
	}
	snap.fetchedAt = time.Now()
	e.snap = snap
	return snap
}

func (e *Exporter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	snap := e.getDBSnapshot(r.Context())
	pgConns := snap.pgConns
	pgLag := snap.pgLag

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# TYPE lambda_goroutines gauge\nlambda_goroutines %d\n", runtime.NumGoroutine())
	fmt.Fprintf(w, "# TYPE lambda_heap_alloc_bytes gauge\nlambda_heap_alloc_bytes %d\n", ms.HeapAlloc)
	fmt.Fprintf(w, "# TYPE lambda_heartbeats_total counter\nlambda_heartbeats_total %d\n", e.HeartbeatsTotal.Load())
	fmt.Fprintf(w, "# TYPE lambda_heartbeats_rate_limited_total counter\nlambda_heartbeats_rate_limited_total %d\n", e.HeartbeatsLimited.Load())
	fmt.Fprintf(w, "# TYPE lambda_tasks_dispatched_total counter\nlambda_tasks_dispatched_total %d\n", e.TasksDispatched.Load())
	fmt.Fprintf(w, "# TYPE lambda_tasks_completed_total counter\nlambda_tasks_completed_total %d\n", e.TasksCompleted.Load())
	fmt.Fprintf(w, "# TYPE lambda_tasks_failed_total counter\nlambda_tasks_failed_total %d\n", e.TasksFailed.Load())
	if e.broker != nil {
		fmt.Fprintf(w, "# TYPE lambda_broker_dropped_messages_total counter\nlambda_broker_dropped_messages_total %d\n", e.broker.DroppedCount())
	}
	fmt.Fprintf(w, "# TYPE lambda_pg_stat_activity_connections gauge\nlambda_pg_stat_activity_connections %d\n", pgConns)
	fmt.Fprintf(w, "# TYPE lambda_pg_replication_lag_bytes gauge\nlambda_pg_replication_lag_bytes %d\n", pgLag)

	if len(snap.edges) > 0 {
		writeCDNEdgeMetrics(w, snap.edges)
	}
}

func writeCDNEdgeMetrics(w http.ResponseWriter, edges []protocol.EdgeNodeInfo) {
	labels := make([]string, len(edges))
	var totalHits, totalMisses, totalPeerHits, totalServed, totalOrigin uint64
	for i, edge := range edges {
		labels[i] = fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
		totalHits += edge.Telemetry.CacheHits
		totalMisses += edge.Telemetry.CacheMisses
		totalPeerHits += edge.Telemetry.PeerHits
		totalServed += edge.Telemetry.BytesServed
		totalOrigin += edge.Telemetry.OriginBytes
	}

	writeUintMetric := func(name, mtype string, val func(protocol.EdgeNodeInfo) uint64) {
		fmt.Fprintf(w, "# TYPE %s %s\n", name, mtype)
		for i, edge := range edges {
			fmt.Fprintf(w, "%s{%s} %d\n", name, labels[i], val(edge))
		}
	}
	writeIntMetric := func(name, mtype string, val func(protocol.EdgeNodeInfo) int64) {
		fmt.Fprintf(w, "# TYPE %s %s\n", name, mtype)
		for i, edge := range edges {
			fmt.Fprintf(w, "%s{%s} %d\n", name, labels[i], val(edge))
		}
	}

	writeUintMetric("lambda_cdn_edge_cache_hits_total", "counter", func(e protocol.EdgeNodeInfo) uint64 { return e.Telemetry.CacheHits })
	writeUintMetric("lambda_cdn_edge_cache_misses_total", "counter", func(e protocol.EdgeNodeInfo) uint64 { return e.Telemetry.CacheMisses })
	writeUintMetric("lambda_cdn_edge_peer_hits_total", "counter", func(e protocol.EdgeNodeInfo) uint64 { return e.Telemetry.PeerHits })
	writeUintMetric("lambda_cdn_edge_bytes_served_total", "counter", func(e protocol.EdgeNodeInfo) uint64 { return e.Telemetry.BytesServed })
	writeUintMetric("lambda_cdn_edge_origin_bytes_total", "counter", func(e protocol.EdgeNodeInfo) uint64 { return e.Telemetry.OriginBytes })
	writeIntMetric("lambda_cdn_edge_active_connections", "gauge", func(e protocol.EdgeNodeInfo) int64 { return e.Telemetry.ActiveConns })
	writeIntMetric("lambda_cdn_edge_cache_bytes", "gauge", func(e protocol.EdgeNodeInfo) int64 { return e.Telemetry.CacheBytes })
	writeUintMetric("lambda_cdn_edge_rate_limited_total", "counter", func(e protocol.EdgeNodeInfo) uint64 { return e.Telemetry.RateLimited })
	writeUintMetric("lambda_cdn_edge_waf_blocked_total", "counter", func(e protocol.EdgeNodeInfo) uint64 { return e.Telemetry.WAFBlocked })

	hitRatio := 0.0
	if totalReqs := totalHits + totalPeerHits + totalMisses; totalReqs > 0 {
		hitRatio = float64(totalHits+totalPeerHits) / float64(totalReqs)
	}
	offloadRatio := 0.0
	if totalServed > 0 && totalServed >= totalOrigin {
		offloadRatio = float64(totalServed-totalOrigin) / float64(totalServed)
	}
	fmt.Fprintf(w, "# TYPE lambda_cdn_cache_hit_ratio gauge\nlambda_cdn_cache_hit_ratio %.6f\n", hitRatio)
	fmt.Fprintf(w, "# TYPE lambda_cdn_origin_offload_ratio gauge\nlambda_cdn_origin_offload_ratio %.6f\n", offloadRatio)
}

func escLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}
