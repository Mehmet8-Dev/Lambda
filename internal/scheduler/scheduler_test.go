package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
)

func TestSchedulerAuthorizeAndDispatch(t *testing.T) {
	b := connection.NewBroker()
	s1 := connection.NewSession("slave-01", 8)
	b.Register(s1)
	defer b.Unregister(s1)

	p := authorization.NewPolicy("ping")
	sched := NewScheduler(b, p, 16, 2)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sched.Start(ctx)

	// Disallowed task should be dropped
	if err := sched.Enqueue(Task{ID: "t0", SlaveID: "slave-01", Action: "forbidden"}); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	// Allowed task should be delivered
	if err := sched.Enqueue(Task{ID: "t1", SlaveID: "slave-01", Action: "ping", Payload: []byte("hi")}); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	select {
	case env := <-s1.SendCh:
		if env.ID != "t1" {
			t.Fatalf("expected task t1, got %s", env.ID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dispatched task")
	}

	cancel()
	sched.Stop()
}

func TestSchedulerBackpressureQueueFull(t *testing.T) {
	b := connection.NewBroker()
	p := authorization.NewPolicy("ping")
	sched := NewScheduler(b, p, 2, 1)

	if err := sched.Enqueue(Task{ID: "1", SlaveID: "s", Action: "ping"}); err != nil {
		t.Fatal(err)
	}
	if err := sched.Enqueue(Task{ID: "2", SlaveID: "s", Action: "ping"}); err != nil {
		t.Fatal(err)
	}
	if err := sched.Enqueue(Task{ID: "3", SlaveID: "s", Action: "ping"}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}
}

func TestShardForKeyDeterministic(t *testing.T) {
	slaves := []string{"slave-a", "slave-b", "slave-c"}
	first, err := ShardForKey("job-42", slaves)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ShardForKey("job-42", slaves)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("expected deterministic shard, got %s vs %s", first, second)
	}
}

type fakeSchedStore struct {
	mu      sync.Mutex
	peers   []storage.PeerRecord
	slaves  []storage.SlaveRecord
	pending []storage.TaskRecord
	created []storage.TaskRecord
}

func (f *fakeSchedStore) Migrate(context.Context) error                     { return nil }
func (f *fakeSchedStore) UpsertSlave(context.Context, string, string) error { return nil }
func (f *fakeSchedStore) UpdateHeartbeat(context.Context, string) error     { return nil }
func (f *fakeSchedStore) MarkOfflineStale(context.Context, time.Duration) (int64, error) {
	return 0, nil
}
func (f *fakeSchedStore) ListAliveSlaves(context.Context) ([]storage.SlaveRecord, error) {
	return f.slaves, nil
}
func (f *fakeSchedStore) ClaimPendingTasks(context.Context, int) ([]storage.TaskRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]storage.TaskRecord(nil), f.pending...)
	f.pending = nil
	return out, nil
}
func (f *fakeSchedStore) AcknowledgeTask(context.Context, string, string) (bool, error) {
	return true, nil
}
func (f *fakeSchedStore) CompleteTask(context.Context, string, string, string, []byte) (bool, error) {
	return true, nil
}
func (f *fakeSchedStore) ReleaseTask(context.Context, string, string) error       { return nil }
func (f *fakeSchedStore) RequeueExpiredTasks(context.Context, int) (int64, error) { return 0, nil }
func (f *fakeSchedStore) UpsertPeer(context.Context, string, string, string) error {
	return nil
}
func (f *fakeSchedStore) ListPeers(context.Context) ([]storage.PeerRecord, error) {
	return f.peers, nil
}
func (f *fakeSchedStore) LogAudit(context.Context, string, string, string, string) error {
	return nil
}
func (f *fakeSchedStore) QueryPGStats(context.Context) (int, int64, error) { return 1, 0, nil }
func (f *fakeSchedStore) CreateTask(_ context.Context, id, slaveID, action string, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, storage.TaskRecord{ID: id, SlaveID: slaveID, Action: action, Payload: payload})
	return nil
}
func (f *fakeSchedStore) GetTask(context.Context, string) (storage.TaskDetail, error) {
	return storage.TaskDetail{}, sql.ErrNoRows
}
func (f *fakeSchedStore) Close() error { return nil }

func TestSplitAndDispatchCapabilitiesAndDBPoller(t *testing.T) {
	b := connection.NewBroker()
	s1 := connection.NewSession("edge-gpu", 8)
	b.Register(s1)
	defer b.Unregister(s1)

	fs := &fakeSchedStore{
		peers: []storage.PeerRecord{
			{SlaveID: "edge-cpu", Capabilities: "ping"},
			{SlaveID: "edge-gpu", Capabilities: "ping, origin_sync"},
		},
		pending: []storage.TaskRecord{
			{ID: "db-task-1", SlaveID: "edge-gpu", Action: "ping", Payload: []byte("go")},
		},
	}

	p := authorization.NewPolicy("ping")
	sched := NewScheduler(b, p, 16, 1)
	n, err := sched.SplitAndDispatchForCapabilities(context.Background(), fs, "job-1", "ping", "origin_sync", [][]byte{[]byte("c1"), []byte("c2")})
	if err != nil || n != 2 || len(fs.created) != 2 || fs.created[0].SlaveID != "edge-gpu" {
		t.Fatalf("unexpected capability shard dispatch: n=%d err=%v created=%+v", n, err, fs.created)
	}

	ctx, cancel := context.WithCancel(context.Background())
	sched.Start(ctx)
	go sched.StartDBPoller(ctx, fs, 15*time.Millisecond)

	select {
	case env := <-s1.SendCh:
		if env.ID != "db-task-1" {
			t.Fatalf("unexpected polled task: %+v", env)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for DBPoller task delivery")
	}
	cancel()
	sched.Stop()
}
