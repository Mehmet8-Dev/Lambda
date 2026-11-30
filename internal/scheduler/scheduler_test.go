package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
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
