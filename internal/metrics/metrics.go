package metrics

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
)

type Exporter struct {
	store             storage.Store
	broker            *connection.Broker
	HeartbeatsTotal   atomic.Uint64
	HeartbeatsLimited atomic.Uint64
	TasksDispatched   atomic.Uint64
	TasksCompleted    atomic.Uint64
	TasksFailed       atomic.Uint64
}

func NewExporter(store storage.Store) *Exporter {
	return &Exporter{store: store}
}

func (e *Exporter) WithBroker(broker *connection.Broker) *Exporter {
	e.broker = broker
	return e
}

func (e *Exporter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var pgConns int
	var pgLag int64
	if e.store != nil {
		pgConns, pgLag, _ = e.store.QueryPGStats(r.Context())
	}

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

	if cs, ok := e.store.(storage.CDNStore); ok && cs != nil {
		if edges, err := cs.ListEdges(r.Context()); err == nil && len(edges) > 0 {
			var totalHits, totalMisses, totalPeerHits, totalServed, totalOrigin uint64
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_cache_hits_total counter")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_cache_hits_total{%s} %d\n", lbl, edge.Telemetry.CacheHits)
				totalHits += edge.Telemetry.CacheHits
				totalMisses += edge.Telemetry.CacheMisses
				totalPeerHits += edge.Telemetry.PeerHits
				totalServed += edge.Telemetry.BytesServed
				totalOrigin += edge.Telemetry.OriginBytes
			}
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_cache_misses_total counter")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_cache_misses_total{%s} %d\n", lbl, edge.Telemetry.CacheMisses)
			}
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_peer_hits_total counter")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_peer_hits_total{%s} %d\n", lbl, edge.Telemetry.PeerHits)
			}
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_bytes_served_total counter")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_bytes_served_total{%s} %d\n", lbl, edge.Telemetry.BytesServed)
			}
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_origin_bytes_total counter")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_origin_bytes_total{%s} %d\n", lbl, edge.Telemetry.OriginBytes)
			}
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_active_connections gauge")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_active_connections{%s} %d\n", lbl, edge.Telemetry.ActiveConns)
			}
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_cache_bytes gauge")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_cache_bytes{%s} %d\n", lbl, edge.Telemetry.CacheBytes)
			}
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_rate_limited_total counter")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_rate_limited_total{%s} %d\n", lbl, edge.Telemetry.RateLimited)
			}
			fmt.Fprintln(w, "# TYPE lambda_cdn_edge_waf_blocked_total counter")
			for _, edge := range edges {
				lbl := fmt.Sprintf(`edge="%s",region="%s"`, escLabel(edge.ID), escLabel(edge.Telemetry.Region))
				fmt.Fprintf(w, "lambda_cdn_edge_waf_blocked_total{%s} %d\n", lbl, edge.Telemetry.WAFBlocked)
			}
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
	}
}

func escLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}
