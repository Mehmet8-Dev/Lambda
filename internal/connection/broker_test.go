package connection

import (
	"sync"
	"testing"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func TestBrokerRegisterPublishUnregister(t *testing.T) {
	b := NewBroker()
	s1 := NewSession("slave-1", 8)
	s2 := NewSession("slave-2", 8)

	b.Register(s1)
	b.Register(s2)

	if err := b.Subscribe("slave-1", "metrics"); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	env := *protocol.NewEnvelope(protocol.TypeTask, "master", "slave.slave-1", []byte("ping"))
	if n := b.Publish(env); n != 1 {
		t.Fatalf("expected 1 delivery, got %d", n)
	}

	got := <-s1.SendCh
	if got.ID != env.ID {
		t.Fatalf("expected env ID %s, got %s", env.ID, got.ID)
	}

	allEnv := *protocol.NewEnvelope(protocol.TypePublish, "master", "all", []byte("hi"))
	if n := b.Publish(allEnv); n != 2 {
		t.Fatalf("expected 2 deliveries on 'all', got %d", n)
	}

	b.Unregister(s1)
	b.Unregister(s2)
}

func TestBrokerStaleUnregisterDoesNotRemoveNewSession(t *testing.T) {
	b := NewBroker()
	oldSess := NewSession("slave-1", 4)
	newSess := NewSession("slave-1", 4)

	b.Register(oldSess)
	b.Register(newSess)

	// Stale connection cleanup must not remove newSess.
	b.Unregister(oldSess)

	env := *protocol.NewEnvelope(protocol.TypeTask, "master", "slave.slave-1", []byte("ok"))
	if n := b.Publish(env); n != 1 {
		t.Fatalf("expected new session to still receive message, got %d", n)
	}
	b.Unregister(newSess)
}

func TestBrokerConcurrentPublishAndClose(t *testing.T) {
	b := NewBroker()
	var wg sync.WaitGroup

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			s := NewSession("slave-race", 16)
			b.Register(s)
			for j := 0; j < 50; j++ {
				b.Publish(*protocol.NewEnvelope(protocol.TypeTask, "master", "all", []byte("x")))
			}
			b.Unregister(s)
		}(i)
	}
	wg.Wait()
}

func TestBrokerCountsDroppedMessages(t *testing.T) {
	b := NewBroker()
	s := NewSession("slave-1", 1)
	b.Register(s)
	defer b.Unregister(s)
	// Fill the bounded queue, then verify the next non-blocking delivery is tracked.
	b.Publish(*protocol.NewEnvelope(protocol.TypeTask, "master", "all", nil))
	b.Publish(*protocol.NewEnvelope(protocol.TypeTask, "master", "all", nil))
	if b.DroppedCount() != 1 {
		t.Fatalf("dropped=%d, want 1", b.DroppedCount())
	}
}
