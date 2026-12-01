package cache

import (
	"bytes"
	"container/list"
	"hash/fnv"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const numMemShards = 64

type memItem struct {
	entry Entry
	elem  *list.Element
}

type memShard struct {
	mu    sync.Mutex
	items map[string]*memItem
	lru   *list.List
}

// shardedLRU distributes RAM cache entries across 64 independent lock shards
// while enforcing a global byte budget.
type shardedLRU struct {
	shards    [numMemShards]memShard
	maxBytes  int64
	usedBytes atomic.Int64
	count     atomic.Int64
	evictions atomic.Uint64
}

func newShardedLRU(maxBytes int64) *shardedLRU {
	s := &shardedLRU{maxBytes: maxBytes}
	for i := range s.shards {
		s.shards[i] = memShard{
			items: make(map[string]*memItem),
			lru:   list.New(),
		}
	}
	return s
}

func (s *shardedLRU) shardFor(key string) (*memShard, int) {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	idx := int(h.Sum32() & (numMemShards - 1))
	return &s.shards[idx], idx
}

func (s *shardedLRU) Get(key string, now time.Time) (LookupResult, bool) {
	sh, _ := s.shardFor(key)
	sh.mu.Lock()
	item, ok := sh.items[key]
	if !ok {
		sh.mu.Unlock()
		return LookupResult{}, false
	}

	entry := item.entry
	fresh := !now.After(entry.ExpiresAt)
	swrValid := !fresh && !entry.StaleUntil.IsZero() && !now.After(entry.StaleUntil)
	canRevalidate := entry.ETag != ""
	if fresh || swrValid || canRevalidate {
		if fresh || swrValid {
			sh.lru.MoveToFront(item.elem)
		}
		bodyCopy := entry.Body
		entry.Headers = cloneHeaders(entry.Headers)
		sh.mu.Unlock()
		return LookupResult{
			Entry:   entry,
			Tier:    "memory",
			Stale:   swrValid,
			Expired: !fresh && !swrValid,
			OpenReader: func() (io.ReadSeekCloser, error) {
				return nopReadSeekCloser{bytes.NewReader(bodyCopy)}, nil
			},
		}, true
	}

	s.removeItemLocked(sh, item)
	sh.mu.Unlock()
	return LookupResult{}, false
}

func (s *shardedLRU) Put(entry Entry) {
	sh, startIdx := s.shardFor(entry.Key)
	sh.mu.Lock()
	if existing, ok := sh.items[entry.Key]; ok {
		s.usedBytes.Add(entry.Size - existing.entry.Size)
		existing.entry = entry
		sh.lru.MoveToFront(existing.elem)
	} else {
		item := &memItem{entry: entry}
		item.elem = sh.lru.PushFront(item)
		sh.items[entry.Key] = item
		s.usedBytes.Add(entry.Size)
		s.count.Add(1)
	}
	for s.usedBytes.Load() > s.maxBytes && sh.lru.Len() > 1 {
		back := sh.lru.Back()
		if back == nil {
			break
		}
		evict := back.Value.(*memItem)
		if evict.entry.Key == entry.Key {
			break
		}
		s.removeItemLocked(sh, evict)
		s.evictions.Add(1)
	}
	sh.mu.Unlock()

	if s.usedBytes.Load() > s.maxBytes {
		s.evictGlobal(startIdx, entry.Key)
	}
}

func (s *shardedLRU) evictGlobal(startIdx int, skipKey string) {
	for pass := 0; pass < 2 && s.usedBytes.Load() > s.maxBytes; pass++ {
		for offset := 1; offset <= numMemShards && s.usedBytes.Load() > s.maxBytes; offset++ {
			idx := (startIdx + offset) & (numMemShards - 1)
			sh := &s.shards[idx]
			sh.mu.Lock()
			for s.usedBytes.Load() > s.maxBytes && sh.lru.Len() > 0 {
				back := sh.lru.Back()
				if back == nil {
					break
				}
				evict := back.Value.(*memItem)
				if evict.entry.Key == skipKey && pass == 0 {
					break
				}
				s.removeItemLocked(sh, evict)
				s.evictions.Add(1)
			}
			sh.mu.Unlock()
		}
	}
}

func (s *shardedLRU) RefreshTTL(key string, expiresAt, staleUntil time.Time, updatedHeaders map[string][]string) bool {
	sh, _ := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	item, ok := sh.items[key]
	if !ok {
		return false
	}
	item.entry.ExpiresAt = expiresAt
	item.entry.StaleUntil = staleUntil
	if len(updatedHeaders) > 0 {
		mergeHeaders(item.entry.Headers, updatedHeaders)
	}
	sh.lru.MoveToFront(item.elem)
	return true
}

func (s *shardedLRU) Delete(key string) bool {
	sh, _ := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	item, ok := sh.items[key]
	if !ok {
		return false
	}
	s.removeItemLocked(sh, item)
	return true
}

func (s *shardedLRU) PurgeMatching(match func(Entry) bool) []string {
	var removed []string
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		for k, item := range sh.items {
			if match(item.entry) {
				s.removeItemLocked(sh, item)
				removed = append(removed, k)
			}
		}
		sh.mu.Unlock()
	}
	return removed
}

func (s *shardedLRU) removeItemLocked(sh *memShard, item *memItem) {
	sh.lru.Remove(item.elem)
	delete(sh.items, item.entry.Key)
	s.usedBytes.Add(-item.entry.Size)
	s.count.Add(-1)
}
