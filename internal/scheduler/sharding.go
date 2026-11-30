package scheduler

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

var ErrNoAliveSlaves = errors.New("no alive slaves available for sharding")

// ShardForKey deterministically maps a key to one of the alive slave IDs using FNV-1a.
func ShardForKey(key string, slaveIDs []string) (string, error) {
	if len(slaveIDs) == 0 {
		return "", ErrNoAliveSlaves
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	idx := int(h.Sum32()) % len(slaveIDs)
	return slaveIDs[idx], nil
}

// SplitAndDispatch partitions chunks across all online slaves and enqueues each shard.
func (s *Scheduler) SplitAndDispatch(ctx context.Context, store storage.Store, jobID, action string, chunks [][]byte) (int, error) {
	slaves, err := store.ListAliveSlaves(ctx)
	if err != nil {
		return 0, fmt.Errorf("list alive slaves: %w", err)
	}
	if len(slaves) == 0 {
		return 0, ErrNoAliveSlaves
	}

	dispatched := 0
	for i, chunk := range chunks {
		target := slaves[i%len(slaves)].ID
		t := Task{
			ID:      fmt.Sprintf("%s-shard-%d", jobID, i),
			SlaveID: target,
			Action:  action,
			Payload: chunk,
		}
		if err := s.Enqueue(t); err != nil {
			return dispatched, err
		}
		dispatched++
	}
	return dispatched, nil
}

// Broadcast propagates a task/config envelope to all connected slaves via the "all" topic.
func (s *Scheduler) Broadcast(action string, payload []byte) int {
	env := protocol.NewEnvelope(protocol.TypeTask, "master", "all", payload)
	env.Headers = map[string]string{"action": action, "mode": "broadcast"}
	return s.broker.Publish(*env)
}
