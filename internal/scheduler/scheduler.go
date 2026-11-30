package scheduler

import (
	"context"
	"errors"
	"log"
	"sync"

	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

var ErrQueueFull = errors.New("scheduler task queue is full")

type Task struct {
	ID      string
	SlaveID string
	Action  string
	Payload []byte
}

type Scheduler struct {
	broker  *connection.Broker
	policy  *authorization.Policy
	queue   chan Task
	workers int
	wg      sync.WaitGroup
}

func NewScheduler(broker *connection.Broker, policy *authorization.Policy, queueSize,
	workers int) *Scheduler {
	if queueSize <= 0 {
		queueSize = 256
	}
	if workers <= 0 {
		workers = 4
	}
	return &Scheduler{
		broker:  broker,
		policy:  policy,
		queue:   make(chan Task, queueSize),
		workers: workers,
	}
}

// Start launches the bounded worker pool.
func (s *Scheduler) Start(ctx context.Context) {
	for i := 0; i < s.workers; i++ {
		s.wg.Add(1)
		go s.worker(ctx)
	}
}

// Stop waits for all workers to finish after ctx is cancelled.
func (s *Scheduler) Stop() {
	s.wg.Wait()
}

// Enqueue submits a task without blocking; returns ErrQueueFull on backpressure.
func (s *Scheduler) Enqueue(t Task) error {
	select {
	case s.queue <- t:
		return nil
	default:
		return ErrQueueFull
	}
}

func (s *Scheduler) worker(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case t := <-s.queue:
			if err := s.policy.Authorize(t.SlaveID, t.Action); err != nil {
				log.Printf("[scheduler] rejected: %v", err)
				continue
			}
			env := protocol.NewEnvelope(protocol.TypeTask, "master",
				"slave."+t.SlaveID, t.Payload)
			env.ID = t.ID
			env.Headers = map[string]string{"action": t.Action}
			s.broker.Publish(*env)
		}
	}
}
