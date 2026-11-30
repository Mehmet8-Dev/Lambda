package metrics

import (
	"fmt"
	"net/http"
	"runtime"
	"sync/atomic"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
)

type Exporter struct {
	store             storage.Store
	HeartbeatsTotal   atomic.Uint64
	HeartbeatsLimited atomic.Uint64
	TasksDispatched   atomic.Uint64
}

func NewExporter(store storage.Store) *Exporter {
	return &Exporter{store: store}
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
	fmt.Fprintf(w, "# TYPE lambda_pg_stat_activity_connections gauge\nlambda_pg_stat_activity_connections %d\n", pgConns)
	fmt.Fprintf(w, "# TYPE lambda_pg_replication_lag_bytes gauge\nlambda_pg_replication_lag_bytes %d\n", pgLag)
}
