package telemetry

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"golang.org/x/time/rate"
)

var ErrRateLimited = errors.New("heartbeat rate limit exceeded")

type HeartbeatTracker struct {
	store    storage.Store
	ttl      time.Duration
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
	rps      rate.Limit
	burst    int
	OnStale  func()
}

func NewHeartbeatTracker(store storage.Store, ttl time.Duration) *HeartbeatTracker {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	return &HeartbeatTracker{
		store:    store,
		ttl:      ttl,
		limiters: make(map[string]*rate.Limiter),
		rps:      rate.Limit(1), // max 1 heartbeat/sec sustained per slave
		burst:    3,
	}
}

func (h *HeartbeatTracker) allow(slaveID string) bool {
	h.mu.Lock()
	lim, ok := h.limiters[slaveID]
	if !ok {
		lim = rate.NewLimiter(h.rps, h.burst)
		h.limiters[slaveID] = lim
	}
	h.mu.Unlock()
	return lim.Allow()
}

func (h *HeartbeatTracker) OnRegister(ctx context.Context, slaveID string) error {
	return h.store.UpsertSlave(ctx, slaveID, "online")
}

func (h *HeartbeatTracker) OnHeartbeat(ctx context.Context, slaveID string) error {
	if !h.allow(slaveID) {
		return ErrRateLimited
	}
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
				if h.OnStale != nil {
					h.OnStale()
				}
			}
		}
	}
}
