package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/pebble"
)

var diskCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

type diskRecord struct {
	Entry    Entry  `json:"entry"`
	HashName string `json:"hash_name"`
	Seq      uint64 `json:"seq"`
}

// diskPebbleStore persists cache metadata/LRU/prefix indexes in Pebble and raw
// response bodies as flat blob files for zero-copy Range and streaming I/O.
type diskPebbleStore struct {
	db       *pebble.DB
	blobDir  string
	maxBytes int64

	mu         sync.Mutex
	totalBytes int64
	totalObjs  int64
	seq        uint64
	gen        atomic.Uint64
	evictions  atomic.Uint64
}

func openDiskPebbleStore(dir string, maxBytes int64) (*diskPebbleStore, error) {
	indexDir := filepath.Join(dir, "index")
	blobDir := filepath.Join(dir, "blobs")
	if err := os.MkdirAll(indexDir, 0o750); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(blobDir, 0o750); err != nil {
		return nil, err
	}
	db, err := pebble.Open(indexDir, &pebble.Options{
		Logger: pebbleNoopLogger{},
	})
	if err != nil {
		return nil, fmt.Errorf("open pebble index: %w", err)
	}
	ds := &diskPebbleStore{
		db:       db,
		blobDir:  blobDir,
		maxBytes: maxBytes,
	}
	ds.gen.Store(uint64(time.Now().UnixNano()))
	if err := ds.recoverStats(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return ds, nil
}

func (d *diskPebbleStore) Close() error {
	if d == nil || d.db == nil {
		return nil
	}
	return d.db.Close()
}

func (d *diskPebbleStore) recoverStats() error {
	upper := prefixUpper([]byte("m|"))
	iter, err := d.db.NewIter(&pebble.IterOptions{
		LowerBound: []byte("m|"),
		UpperBound: upper,
	})
	if err != nil {
		return err
	}
	defer iter.Close()

	var bytesTotal, objsTotal int64
	var maxSeq uint64
	activeFiles := make(map[string]struct{})
	for iter.First(); iter.Valid(); iter.Next() {
		var rec diskRecord
		if json.Unmarshal(iter.Value(), &rec) != nil {
			continue
		}
		bytesTotal += rec.Entry.Size
		objsTotal++
		if rec.Seq > maxSeq {
			maxSeq = rec.Seq
		}
		if rec.HashName != "" {
			activeFiles[rec.HashName+".body"] = struct{}{}
		}
	}
	if err := iter.Error(); err != nil {
		return err
	}
	d.totalBytes = bytesTotal
	d.totalObjs = objsTotal
	d.seq = maxSeq
	d.cleanupOrphanBlobs(activeFiles)
	return nil
}

func (d *diskPebbleStore) cleanupOrphanBlobs(activeFiles map[string]struct{}) {
	entries, err := os.ReadDir(d.blobDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if _, keep := activeFiles[name]; !keep {
			_ = os.Remove(filepath.Join(d.blobDir, name))
		}
	}
}

func (d *diskPebbleStore) nextBlobName(cacheKey string) string {
	return fmt.Sprintf("%s.%d", hashKey(cacheKey), d.gen.Add(1))
}

func (d *diskPebbleStore) Get(key string, now time.Time) (LookupResult, bool) {
	d.mu.Lock()
	rec, ok, err := d.getRecordLocked(key)
	if err != nil || !ok {
		d.mu.Unlock()
		return LookupResult{}, false
	}
	entry := rec.Entry
	fresh := !now.After(entry.ExpiresAt)
	swrValid := !fresh && !entry.StaleUntil.IsZero() && !now.After(entry.StaleUntil)
	canRevalidate := entry.ETag != ""
	if !fresh && !swrValid && !canRevalidate {
		d.deleteLocked(rec)
		d.mu.Unlock()
		return LookupResult{}, false
	}

	bodyPath := d.blobPath(rec.HashName)
	if fresh || swrValid {
		d.touchLocked(rec)
	}
	entry.Headers = cloneHeaders(entry.Headers)
	d.mu.Unlock()

	if _, err := os.Stat(bodyPath); err != nil {
		d.mu.Lock()
		if cur, still, _ := d.getRecordLocked(key); still && cur.HashName == rec.HashName {
			d.deleteLocked(cur)
		}
		d.mu.Unlock()
		return LookupResult{}, false
	}
	return LookupResult{
		Entry:   entry,
		Tier:    "disk",
		Stale:   swrValid,
		Expired: !fresh && !swrValid,
		OpenReader: func() (io.ReadSeekCloser, error) {
			return os.Open(bodyPath)
		},
	}, true
}

func (d *diskPebbleStore) PutBytes(entry Entry, body []byte) error {
	if int64(len(body)) > d.maxBytes {
		return ErrObjectTooLarge
	}
	blobName := d.nextBlobName(entry.Key)
	tmp, err := os.CreateTemp(d.blobDir, blobName+".tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	bodyPath := d.blobPath(blobName)
	if err := os.Rename(tmpName, bodyPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	entry.Size = int64(len(body))
	if err := d.commitRecord(entry, blobName); err != nil {
		_ = os.Remove(bodyPath)
		return err
	}
	return nil
}

func (d *diskPebbleStore) PutStream(entry Entry, r io.Reader, limit int64, tee io.Writer) (Entry, func() (io.ReadSeekCloser, error), error) {
	blobName := d.nextBlobName(entry.Key)
	tmp, err := os.CreateTemp(d.blobDir, blobName+".tmp.*")
	if err != nil {
		return Entry{}, nil, err
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	var dst io.Writer = tmp
	if tee != nil {
		dst = io.MultiWriter(tmp, &resilientWriter{w: tee})
	}
	bufPtr := diskCopyBufPool.Get().(*[]byte)
	written, copyErr := io.CopyBuffer(dst, io.LimitReader(r, limit+1), *bufPtr)
	diskCopyBufPool.Put(bufPtr)
	if copyErr != nil {
		cleanupTmp()
		return Entry{}, nil, copyErr
	}
	if written > limit {
		cleanupTmp()
		return Entry{}, nil, ErrObjectTooLarge
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return Entry{}, nil, err
	}

	entry.Size = written
	bodyPath := d.blobPath(blobName)
	if err := os.Rename(tmpName, bodyPath); err != nil {
		_ = os.Remove(tmpName)
		return Entry{}, nil, err
	}
	if err := d.commitRecord(entry, blobName); err != nil {
		_ = os.Remove(bodyPath)
		return Entry{}, nil, err
	}
	return entry, func() (io.ReadSeekCloser, error) {
		return os.Open(bodyPath)
	}, nil
}

func (d *diskPebbleStore) RefreshTTL(key string, expiresAt, staleUntil time.Time, updatedHeaders map[string][]string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	rec, ok, err := d.getRecordLocked(key)
	if err != nil || !ok {
		return false
	}
	rec.Entry.ExpiresAt = expiresAt
	rec.Entry.StaleUntil = staleUntil
	if len(updatedHeaders) > 0 {
		if rec.Entry.Headers == nil {
			rec.Entry.Headers = make(http.Header)
		}
		mergeHeaders(rec.Entry.Headers, updatedHeaders)
	}
	d.seq++
	oldLRU := lruKey(rec.Seq, rec.Entry.Key)
	rec.Seq = d.seq
	raw, err := json.Marshal(rec)
	if err != nil {
		return false
	}
	b := d.db.NewBatch()
	defer b.Close()
	_ = b.Delete(oldLRU, nil)
	_ = b.Set(metaKey(rec.Entry.Key), raw, nil)
	_ = b.Set(lruKey(rec.Seq, rec.Entry.Key), nil, nil)
	return b.Commit(pebble.NoSync) == nil
}

func (d *diskPebbleStore) PurgeHostPath(host, pathPrefix string, exact bool) []string {
	d.mu.Lock()
	defer d.mu.Unlock()

	normHost := strings.ToLower(strings.TrimSpace(host))
	prefix := hostIndexPrefix(normHost, pathPrefix)
	iter, err := d.db.NewIter(&pebble.IterOptions{
		LowerBound: prefix,
		UpperBound: prefixUpper(prefix),
	})
	if err != nil {
		return nil
	}
	hostHeaderLen := len("h\x00") + len(normHost) + 1
	var keys []string
	for iter.First(); iter.Valid(); iter.Next() {
		raw := string(iter.Key())
		if len(raw) <= hostHeaderLen+65 {
			continue
		}
		entryPath := raw[hostHeaderLen : len(raw)-65]
		if exact && entryPath != pathPrefix {
			continue
		}
		keys = append(keys, string(iter.Value()))
	}
	_ = iter.Close()

	for _, k := range keys {
		if rec, ok, err := d.getRecordLocked(k); err == nil && ok {
			d.deleteLocked(rec)
		}
	}
	return keys
}

func (d *diskPebbleStore) Stats() (objs int, bytes int64, evictions uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return int(d.totalObjs), d.totalBytes, d.evictions.Load()
}

func (d *diskPebbleStore) commitRecord(entry Entry, hashName string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	entryCopy := entry
	entryCopy.Body = nil
	entryCopy.Headers = cloneHeaders(entry.Headers)

	b := d.db.NewBatch()
	defer b.Close()

	var prevHash string
	var prevSize int64
	var hadPrev bool
	if prev, ok, err := d.getRecordLocked(entry.Key); err == nil && ok {
		hadPrev = true
		prevHash = prev.HashName
		prevSize = prev.Entry.Size
		_ = b.Delete(lruKey(prev.Seq, prev.Entry.Key), nil)
		_ = b.Delete(hostIndexKey(prev.Entry.Host, prev.Entry.Path, prev.Entry.Key), nil)
	}

	d.seq++
	rec := diskRecord{Entry: entryCopy, HashName: hashName, Seq: d.seq}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_ = b.Set(metaKey(entry.Key), raw, nil)
	_ = b.Set(lruKey(rec.Seq, entry.Key), nil, nil)
	_ = b.Set(hostIndexKey(entry.Host, entry.Path, entry.Key), []byte(entry.Key), nil)
	if err := b.Commit(pebble.NoSync); err != nil {
		return err
	}

	if hadPrev {
		d.totalBytes -= prevSize
		d.totalObjs--
		if prevHash != "" && prevHash != hashName {
			_ = os.Remove(d.blobPath(prevHash))
		}
	}
	d.totalBytes += entryCopy.Size
	d.totalObjs++
	d.evictIfNeededLocked(entry.Key)
	return nil
}

func (d *diskPebbleStore) evictIfNeededLocked(skipKey string) {
	if d.totalBytes <= d.maxBytes {
		return
	}
	iter, err := d.db.NewIter(&pebble.IterOptions{
		LowerBound: []byte("l|"),
		UpperBound: prefixUpper([]byte("l|")),
	})
	if err != nil {
		return
	}
	var victimKeys []string
	var projected = d.totalBytes
	for iter.First(); iter.Valid() && projected > d.maxBytes; iter.Next() {
		parts := strings.SplitN(string(iter.Key()), "|", 3)
		if len(parts) != 3 {
			continue
		}
		k := parts[2]
		if k == skipKey {
			continue
		}
		if rec, ok, err := d.getRecordLocked(k); err == nil && ok {
			projected -= rec.Entry.Size
			victimKeys = append(victimKeys, k)
		}
	}
	_ = iter.Close()

	for _, k := range victimKeys {
		if rec, ok, err := d.getRecordLocked(k); err == nil && ok {
			d.deleteLocked(rec)
			d.evictions.Add(1)
		}
	}
}

func (d *diskPebbleStore) getRecordLocked(key string) (diskRecord, bool, error) {
	val, closer, err := d.db.Get(metaKey(key))
	if err != nil {
		if errors.Is(err, pebble.ErrNotFound) {
			return diskRecord{}, false, nil
		}
		return diskRecord{}, false, err
	}
	var rec diskRecord
	uErr := json.Unmarshal(val, &rec)
	_ = closer.Close()
	if uErr != nil {
		return diskRecord{}, false, uErr
	}
	return rec, true, nil
}

func (d *diskPebbleStore) touchLocked(rec diskRecord) {
	d.seq++
	oldLRU := lruKey(rec.Seq, rec.Entry.Key)
	rec.Seq = d.seq
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	b := d.db.NewBatch()
	defer b.Close()
	_ = b.Delete(oldLRU, nil)
	_ = b.Set(metaKey(rec.Entry.Key), raw, nil)
	_ = b.Set(lruKey(rec.Seq, rec.Entry.Key), nil, nil)
	_ = b.Commit(pebble.NoSync)
}

func (d *diskPebbleStore) deleteLocked(rec diskRecord) {
	b := d.db.NewBatch()
	defer b.Close()
	_ = b.Delete(metaKey(rec.Entry.Key), nil)
	_ = b.Delete(lruKey(rec.Seq, rec.Entry.Key), nil)
	_ = b.Delete(hostIndexKey(rec.Entry.Host, rec.Entry.Path, rec.Entry.Key), nil)
	_ = b.Commit(pebble.NoSync)

	d.totalBytes -= rec.Entry.Size
	if d.totalBytes < 0 {
		d.totalBytes = 0
	}
	d.totalObjs--
	if d.totalObjs < 0 {
		d.totalObjs = 0
	}
	_ = os.Remove(d.blobPath(rec.HashName))
}

func (d *diskPebbleStore) blobPath(hashName string) string {
	return filepath.Join(d.blobDir, hashName+".body")
}

func metaKey(cacheKey string) []byte { return []byte("m|" + cacheKey) }
func lruKey(seq uint64, cacheKey string) []byte {
	return []byte(fmt.Sprintf("l|%020d|%s", seq, cacheKey))
}
func hostIndexPrefix(host, pathPrefix string) []byte {
	return []byte("h\x00" + strings.ToLower(strings.TrimSpace(host)) + "\x00" + pathPrefix)
}
func hostIndexKey(host, path, cacheKey string) []byte {
	return []byte("h\x00" + strings.ToLower(strings.TrimSpace(host)) + "\x00" + path + "\x00" + hashKey(cacheKey))
}

func prefixUpper(prefix []byte) []byte {
	upper := make([]byte, len(prefix))
	copy(upper, prefix)
	for i := len(upper) - 1; i >= 0; i-- {
		upper[i]++
		if upper[i] != 0 {
			return upper[:i+1]
		}
	}
	return nil
}

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

type pebbleNoopLogger struct{}

func (pebbleNoopLogger) Infof(string, ...interface{})  {}
func (pebbleNoopLogger) Errorf(string, ...interface{}) {}
func (pebbleNoopLogger) Fatalf(format string, args ...interface{}) {
	panic(fmt.Sprintf(format, args...))
}
