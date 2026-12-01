package telemetry

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
)

type mockStore struct {
	storage.Store
	upserts    atomic.Int32
	heartbeats atomic.Int32
	staleCount int64
}

func (m *mockStore) UpsertSlave(_ context.Context, _, _ string) error {
	m.upserts.Add(1)
	return nil
}

func (m *mockStore) UpdateHeartbeat(_ context.Context, _ string) error {
	m.heartbeats.Add(1)
	return nil
}

func (m *mockStore) MarkOfflineStale(_ context.Context, _ time.Duration) (int64, error) {
	return m.staleCount, nil
}

func TestHeartbeatRateLimit(t *testing.T) {
	ms := &mockStore{}
	tr := NewHeartbeatTracker(ms, 30*time.Second)
	ctx := context.Background()

	if err := tr.OnRegister(ctx, "slave-01"); err != nil {
		t.Fatalf("register: %v", err)
	}
	if ms.upserts.Load() != 1 {
		t.Fatalf("expected 1 upsert, got %d", ms.upserts.Load())
	}

	var limited int
	for i := 0; i < 6; i++ {
		if err := tr.OnHeartbeat(ctx, "slave-01"); errors.Is(err, ErrRateLimited) {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("expected at least one ErrRateLimited on burst")
	}
}

func TestHeartbeatSweeperTriggersOnStale(t *testing.T) {
	ms := &mockStore{staleCount: 2}
	tr := NewHeartbeatTracker(ms, 40*time.Millisecond)
	called := make(chan struct{}, 4)
	tr.OnStale = func() {
		select {
		case called <- struct{}{}:
		default:
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tr.StartSweeper(ctx, 15*time.Millisecond)

	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("expected StartSweeper to invoke OnStale")
	}
}

func TestConfigureLoggerFormats(t *testing.T) {
	if l := ConfigureLogger("json"); l == nil {
		t.Fatal("expected non-nil JSON logger")
	}
	if l := ConfigureLogger("text"); l == nil {
		t.Fatal("expected non-nil text logger")
	}
}
