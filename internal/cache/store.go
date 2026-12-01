package cache

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
)

var (
	ErrObjectTooLarge    = errors.New("object exceeds max cacheable size")
	ErrDiskCacheDisabled = errors.New("disk cache directory not configured")
)

// Config tunes the sharded RAM LRU + Pebble-indexed disk cache store.
type Config struct {
	MaxMemoryBytes       int64
	MemoryObjectMaxBytes int64
	MaxDiskBytes         int64
	DiskDir              string
	Now                  func() time.Time
}

// Entry represents a cached HTTP object and its metadata.
type Entry struct {
	Key        string      `json:"key"`
	Host       string      `json:"host"`
	Path       string      `json:"path"`
	Encoding   string      `json:"encoding"`
	StatusCode int         `json:"status_code"`
	Headers    http.Header `json:"headers"`
	ETag       string      `json:"etag,omitempty"`
	Size       int64       `json:"size"`
	CreatedAt  time.Time   `json:"created_at"`
	ExpiresAt  time.Time   `json:"expires_at"`
	StaleUntil time.Time   `json:"stale_until"`
	Body       []byte      `json:"-"`
}

// LookupResult describes the outcome of a cache Get operation.
type LookupResult struct {
	Entry      Entry
	Tier       string // "memory" or "disk"
	Stale      bool
	Expired    bool // true when past StaleUntil (only returned when ETag permits revalidation)
	OpenReader func() (io.ReadSeekCloser, error)
}

// Store implements a two-tier cache: 64-shard RAM LRU backed by Pebble metadata + disk blobs.
type Store struct {
	cfg  Config
	sf   singleflight.Group
	mem  *shardedLRU
	disk *diskPebbleStore

	hits   atomic.Uint64
	misses atomic.Uint64
}

type Stats struct {
	MemoryObjects int
	MemoryBytes   int64
	DiskObjects   int
	DiskBytes     int64
	Hits          uint64
	Misses        uint64
	Evictions     uint64
}

func NewStore(cfg Config) (*Store, error) {
	if cfg.MaxMemoryBytes <= 0 {
		cfg.MaxMemoryBytes = 64 << 20
	}
	if cfg.MemoryObjectMaxBytes <= 0 {
		cfg.MemoryObjectMaxBytes = 1 << 20
	}
	if cfg.MemoryObjectMaxBytes > cfg.MaxMemoryBytes {
		cfg.MemoryObjectMaxBytes = cfg.MaxMemoryBytes
	}
	if cfg.MaxDiskBytes <= 0 {
		cfg.MaxDiskBytes = 512 << 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	var disk *diskPebbleStore
	if cfg.DiskDir != "" {
		var err error
		disk, err = openDiskPebbleStore(cfg.DiskDir, cfg.MaxDiskBytes)
		if err != nil {
			return nil, err
		}
	}

	return &Store{
		cfg:  cfg,
		mem:  newShardedLRU(cfg.MaxMemoryBytes),
		disk: disk,
	}, nil
}

func (s *Store) Close() error {
	if s.disk != nil {
		return s.disk.Close()
	}
	return nil
}

func (s *Store) MaxMemoryObjectBytes() int64 { return s.cfg.MemoryObjectMaxBytes }
func (s *Store) MaxDiskBytes() int64         { return s.cfg.MaxDiskBytes }
func (s *Store) HasDiskTier() bool           { return s.disk != nil }

// Do deduplicates concurrent cache-fill operations for the same key.
func (s *Store) Do(key string, fn func() (any, error)) (any, error, bool) {
	return s.sf.Do(key, fn)
}

// Get returns a cached entry from RAM or Disk if fresh, SWR-valid, or ETag-revalidatable.
func (s *Store) Get(key string) (LookupResult, bool) {
	now := s.cfg.Now()

	if res, ok := s.mem.Get(key, now); ok {
		if !res.Expired {
			s.hits.Add(1)
		}
		return res, true
	}
	if s.disk != nil {
		if res, ok := s.disk.Get(key, now); ok {
			if !res.Expired {
				s.hits.Add(1)
			}
			return res, true
		}
	}

	s.misses.Add(1)
	return LookupResult{}, false
}

// Put stores an object into the appropriate cache tier(s).
func (s *Store) Put(entry Entry, body []byte) error {
	entry.Size = int64(len(body))
	entry.Host = strings.ToLower(strings.TrimSpace(entry.Host))
	entry.Headers = cloneHeaders(entry.Headers)
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.cfg.Now()
	}

	storeInMem := entry.Size <= s.cfg.MemoryObjectMaxBytes
	if !storeInMem && s.disk == nil {
		return ErrObjectTooLarge
	}

	if s.disk != nil && (!storeInMem || entry.Size <= s.cfg.MaxDiskBytes) {
		if err := s.disk.PutBytes(entry, body); err != nil && !storeInMem {
			return err
		}
	}

	if storeInMem {
		entryCopy := entry
		entryCopy.Body = append([]byte(nil), body...)
		s.mem.Put(entryCopy)
	} else {
		s.mem.Delete(entry.Key)
	}
	return nil
}

// PutStream streams a potentially multi-gigabyte object directly to the disk
// tier via a 32 KiB buffer without loading the body into RAM.
func (s *Store) PutStream(entry Entry, r io.Reader, maxBytes int64, tee io.Writer) (Entry, func() (io.ReadSeekCloser, error), error) {
	if s.disk == nil {
		return Entry{}, nil, ErrDiskCacheDisabled
	}
	entry.Host = strings.ToLower(strings.TrimSpace(entry.Host))
	entry.Headers = cloneHeaders(entry.Headers)
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = s.cfg.Now()
	}

	limit := s.cfg.MaxDiskBytes
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}

	saved, openFn, err := s.disk.PutStream(entry, r, limit, tee)
	if err != nil {
		return Entry{}, nil, err
	}
	s.mem.Delete(entry.Key)
	return saved, openFn, nil
}

// RefreshTTL updates expiration timestamps after a 304 Not Modified revalidation.
func (s *Store) RefreshTTL(key string, expiresAt, staleUntil time.Time, updatedHeaders http.Header) bool {
	memUpdated := s.mem.RefreshTTL(key, expiresAt, staleUntil, updatedHeaders)
	diskUpdated := false
	if s.disk != nil {
		diskUpdated = s.disk.RefreshTTL(key, expiresAt, staleUntil, updatedHeaders)
	}
	return memUpdated || diskUpdated
}

// PurgeExact invalidates all method/encoding variants for an exact host and path.
func (s *Store) PurgeExact(host, path string) int {
	host = strings.ToLower(strings.TrimSpace(host))
	removed := make(map[string]struct{})
	for _, k := range s.mem.PurgeMatching(func(e Entry) bool {
		return e.Host == host && e.Path == path
	}) {
		removed[k] = struct{}{}
	}
	if s.disk != nil {
		for _, k := range s.disk.PurgeHostPath(host, path, true) {
			removed[k] = struct{}{}
		}
	}
	return len(removed)
}

// PurgePrefix invalidates all entries matching host and path prefix.
func (s *Store) PurgePrefix(host, prefix string) int {
	host = strings.ToLower(strings.TrimSpace(host))
	removed := make(map[string]struct{})
	for _, k := range s.mem.PurgeMatching(func(e Entry) bool {
		return e.Host == host && strings.HasPrefix(e.Path, prefix)
	}) {
		removed[k] = struct{}{}
	}
	if s.disk != nil {
		for _, k := range s.disk.PurgeHostPath(host, prefix, false) {
			removed[k] = struct{}{}
		}
	}
	return len(removed)
}

// Stats returns a point-in-time snapshot of cache utilization and counters.
func (s *Store) Stats() Stats {
	var diskObjs int
	var diskBytes int64
	var diskEvictions uint64
	if s.disk != nil {
		diskObjs, diskBytes, diskEvictions = s.disk.Stats()
	}
	return Stats{
		MemoryObjects: int(s.mem.count.Load()),
		MemoryBytes:   s.mem.usedBytes.Load(),
		DiskObjects:   diskObjs,
		DiskBytes:     diskBytes,
		Hits:          s.hits.Load(),
		Misses:        s.misses.Load(),
		Evictions:     s.mem.evictions.Load() + diskEvictions,
	}
}

type resilientWriter struct {
	w      io.Writer
	broken bool
}

func (rw *resilientWriter) Write(p []byte) (int, error) {
	if rw.broken || rw.w == nil {
		return len(p), nil
	}
	if _, err := rw.w.Write(p); err != nil {
		rw.broken = true
	}
	return len(p), nil
}

func cloneHeaders(h http.Header) http.Header {
	if h == nil {
		return make(http.Header)
	}
	return h.Clone()
}

func mergeHeaders(dst, src http.Header) {
	for k, vals := range src {
		dst[k] = append([]string(nil), vals...)
	}
}

type nopReadSeekCloser struct {
	*bytes.Reader
}

func (nopReadSeekCloser) Close() error { return nil }
