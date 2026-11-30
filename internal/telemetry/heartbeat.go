package telemetry

import (
	"context"
	"log"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
)

type HeartbeatTracker struct {
	store storage.Store
	ttl   time.Duration
}

func NewHeartbeatTracker(store storage.Store, ttl time.Duration) *HeartbeatTracker {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	return &HeartbeatTracker{store: store, ttl: ttl}
}

func (h *HeartbeatTracker) OnRegister(ctx context.Context, slaveID string) error {
	return h.store.UpsertSlave(ctx, slaveID, "online")
}

func (h *HeartbeatTracker) OnHeartbeat(ctx context.Context, slaveID string) error {
	return h.store.UpdateHeartbeat(ctx, slaveID)
}

// StartSweeper periodically marks slaves offline if their last_seen exceeds TTL.
func (h *HeartbeatTracker) StartSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = h.ttl / 2
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			n, err := h.store.MarkOfflineStale(ctx, h.ttl)
			if err != nil {
				log.Printf("[telemetry] sweep error: %v", err)
				continue
			}
			if n > 0 {
				log.Printf("[telemetry] marked %d stale slave(s) offline", n)
			}
		}
	}
}
