package scheduler

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

var ErrNoAliveSlaves = errors.New("no alive slaves available for sharding")

// HashRing uses virtual nodes to preserve most assignments when membership changes.
type HashRing struct{ points []ringPoint }
type ringPoint struct {
	hash    uint32
	slaveID string
}

func NewHashRing(slaveIDs []string) *HashRing {
	unique := make(map[string]struct{})
	for _, id := range slaveIDs {
		if id != "" {
			unique[id] = struct{}{}
		}
	}
	points := make([]ringPoint, 0, len(unique)*64)
	for id := range unique {
		for replica := 0; replica < 64; replica++ {
			h := fnv.New32a()
			_, _ = h.Write([]byte(fmt.Sprintf("%s#%d", id, replica)))
			points = append(points, ringPoint{h.Sum32(), id})
		}
	}
	sort.Slice(points, func(i, j int) bool {
		if points[i].hash == points[j].hash {
			return points[i].slaveID < points[j].slaveID
		}
		return points[i].hash < points[j].hash
	})
	return &HashRing{points: points}
}

func (r *HashRing) Get(key string) (string, error) {
	if r == nil || len(r.points) == 0 {
		return "", ErrNoAliveSlaves
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	keyHash := h.Sum32()
	i := sort.Search(len(r.points), func(i int) bool { return r.points[i].hash >= keyHash })
	if i == len(r.points) {
		i = 0
	}
	return r.points[i].slaveID, nil
}

// ShardForKey deterministically maps a key with a consistent-hash ring.
func ShardForKey(key string, slaveIDs []string) (string, error) {
	return NewHashRing(slaveIDs).Get(key)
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
		if err := store.CreateTask(ctx, fmt.Sprintf("%s-shard-%d", jobID, i), target, action, chunk); err != nil {
			return dispatched, err
		}
		dispatched++
	}
	return dispatched, nil
}

// SplitAndDispatchForCapabilities persists chunks for peers advertising the
// requested capability. Empty capability accepts every online peer.
func (s *Scheduler) SplitAndDispatchForCapabilities(ctx context.Context, store storage.Store, jobID, action, capability string, chunks [][]byte) (int, error) {
	if capability == "" {
		return s.SplitAndDispatch(ctx, store, jobID, action, chunks)
	}
	peers, err := store.ListPeers(ctx)
	if err != nil {
		return 0, fmt.Errorf("list peers: %w", err)
	}
	ids := make([]string, 0, len(peers))
	for _, peer := range peers {
		for _, cap := range strings.Split(peer.Capabilities, ",") {
			if strings.TrimSpace(cap) == capability {
				ids = append(ids, peer.SlaveID)
				break
			}
		}
	}
	if len(ids) == 0 {
		return 0, ErrNoAliveSlaves
	}
	for i, chunk := range chunks {
		if err := store.CreateTask(ctx, fmt.Sprintf("%s-shard-%d", jobID, i), ids[i%len(ids)], action, chunk); err != nil {
			return i, err
		}
	}
	return len(chunks), nil
}

// Broadcast propagates a task/config envelope to all connected slaves via the "all" topic.
func (s *Scheduler) Broadcast(action string, payload []byte) int {
	env := protocol.NewEnvelope(protocol.TypeTask, "master", "all", payload)
	env.Headers = map[string]string{"action": action, "mode": "broadcast"}
	return s.broker.Publish(*env)
}
