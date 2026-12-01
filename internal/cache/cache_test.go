package cache

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func TestCachePolicyParsingAndCacheability(t *testing.T) {
	rule := protocol.OriginRule{
		Host:                        "cdn.example.local",
		OriginURL:                   "http://127.0.0.1:9000",
		DefaultTTLSeconds:           45,
		StaleWhileRevalidateSeconds: 15,
	}

	reqH := make(http.Header)
	respH := http.Header{"Cache-Control": []string{"public, max-age=30, s-maxage=120, stale-while-revalidate=20"}}
	ttl, swr, ok := IsCacheable(http.MethodGet, http.StatusOK, reqH, respH, rule)
	if !ok || ttl != 120*time.Second || swr != 20*time.Second {
		t.Fatalf("unexpected cacheability: ok=%v ttl=%v swr=%v", ok, ttl, swr)
	}

	// Private / no-store must never cache
	if _, _, ok := IsCacheable(http.MethodGet, http.StatusOK, reqH, http.Header{"Cache-Control": []string{"private, max-age=60"}}, rule); ok {
		t.Fatal("expected private response not cacheable")
	}
	if _, _, ok := IsCacheable(http.MethodGet, http.StatusOK, reqH, http.Header{"Cache-Control": []string{"no-store"}}, rule); ok {
		t.Fatal("expected no-store response not cacheable")
	}

	// Authorization header without public/s-maxage bypasses cache
	if _, _, ok := IsCacheable(http.MethodGet, http.StatusOK, http.Header{"Authorization": []string{"Bearer x"}}, http.Header{}, rule); ok {
		t.Fatal("expected authorized request without public/s-maxage not cacheable")
	}

	// Set-Cookie must prevent caching by default to avoid session leakage
	if _, _, ok := IsCacheable(http.MethodGet, http.StatusOK, reqH, http.Header{"Set-Cookie": []string{"sid=secret"}, "Cache-Control": []string{"public, max-age=60"}}, rule); ok {
		t.Fatal("expected response with Set-Cookie not cacheable when StripResponseCookies=false")
	}
	stripRule := rule
	stripRule.StripResponseCookies = true
	if _, _, ok := IsCacheable(http.MethodGet, http.StatusOK, reqH, http.Header{"Set-Cookie": []string{"sid=secret"}, "Cache-Control": []string{"public, max-age=60"}}, stripRule); !ok {
		t.Fatal("expected response with Set-Cookie cacheable when StripResponseCookies=true")
	}

	// POST not cacheable by default
	if _, _, ok := IsCacheable(http.MethodPost, http.StatusOK, reqH, http.Header{}, rule); ok {
		t.Fatal("expected POST not cacheable")
	}
}

func TestMultiTierLRUAndDiskSpill(t *testing.T) {
	now := time.Now()
	diskDir := t.TempDir()
	st, err := NewStore(Config{
		MaxMemoryBytes:       64,
		MemoryObjectMaxBytes: 40,
		MaxDiskBytes:         1024,
		DiskDir:              diskDir,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Two 35-byte objects: second evicts first from RAM LRU, but first remains on disk!
	k1 := BuildKey("GET", "cdn.test", "/a", "identity")
	k2 := BuildKey("GET", "cdn.test", "/b", "identity")
	b1 := bytes.Repeat([]byte("a"), 35)
	b2 := bytes.Repeat([]byte("b"), 35)

	if err := st.Put(Entry{Key: k1, Host: "cdn.test", Path: "/a", StatusCode: 200, ExpiresAt: now.Add(time.Minute)}, b1); err != nil {
		t.Fatal(err)
	}
	if err := st.Put(Entry{Key: k2, Host: "cdn.test", Path: "/b", StatusCode: 200, ExpiresAt: now.Add(time.Minute)}, b2); err != nil {
		t.Fatal(err)
	}

	res2, ok := st.Get(k2)
	if !ok || res2.Tier != "memory" {
		t.Fatalf("expected k2 in memory, got ok=%v tier=%q", ok, res2.Tier)
	}
	res1, ok := st.Get(k1)
	if !ok || res1.Tier != "disk" {
		t.Fatalf("expected k1 spilled to disk, got ok=%v tier=%q", ok, res1.Tier)
	}
	rc, err := res1.OpenReader()
	if err != nil {
		t.Fatal(err)
	}
	got1, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got1, b1) {
		t.Fatalf("disk body mismatch")
	}

	// 2. Large object (> MemoryObjectMaxBytes) goes straight to disk and supports Seek
	k3 := BuildKey("GET", "cdn.test", "/big.bin", "identity")
	b3 := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") // 62 bytes > 40
	if err := st.Put(Entry{Key: k3, Host: "cdn.test", Path: "/big.bin", StatusCode: 200, ExpiresAt: now.Add(time.Minute)}, b3); err != nil {
		t.Fatal(err)
	}
	res3, ok := st.Get(k3)
	if !ok || res3.Tier != "disk" {
		t.Fatalf("expected large object on disk, got ok=%v tier=%q", ok, res3.Tier)
	}
	rc3, err := res3.OpenReader()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc3.Seek(10, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(rc3, buf); err != nil {
		t.Fatal(err)
	}
	rc3.Close()
	if string(buf) != "abcde" {
		t.Fatalf("expected Seek read 'abcde', got %q", string(buf))
	}

	// 3. Close store before reopening Pebble index from DiskDir
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := NewStore(Config{
		MaxMemoryBytes:       64,
		MemoryObjectMaxBytes: 40,
		MaxDiskBytes:         1024,
		DiskDir:              diskDir,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if _, ok := st2.Get(k3); !ok {
		t.Fatal("expected k3 recovered from Pebble disk index")
	}
}

func TestExpirationSWRRevalidateAndPurge(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	st, err := NewStore(Config{
		MaxMemoryBytes: 1 << 20,
		DiskDir:        t.TempDir(),
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	kBr := BuildKey("GET", "cdn.test", "/assets/app.js", "br")
	kGz := BuildKey("GET", "cdn.test", "/assets/app.js", "gzip")
	kOther := BuildKey("GET", "cdn.test", "/index.html", "identity")

	_ = st.Put(Entry{
		Key: kBr, Host: "cdn.test", Path: "/assets/app.js", Encoding: "br",
		StatusCode: 200, ETag: `"v1"`,
		ExpiresAt:  now.Add(10 * time.Second),
		StaleUntil: now.Add(30 * time.Second),
	}, []byte("br-payload"))
	_ = st.Put(Entry{
		Key: kGz, Host: "cdn.test", Path: "/assets/app.js", Encoding: "gzip",
		StatusCode: 200, ExpiresAt: now.Add(10 * time.Second),
	}, []byte("gz-payload"))
	_ = st.Put(Entry{
		Key: kOther, Host: "cdn.test", Path: "/index.html", Encoding: "identity",
		StatusCode: 200, ExpiresAt: now.Add(60 * time.Second),
	}, []byte("html"))

	// Advance into SWR window
	now = now.Add(15 * time.Second)
	res, ok := st.Get(kBr)
	if !ok || !res.Stale || res.Expired {
		t.Fatalf("expected stale SWR hit, got ok=%v stale=%v expired=%v", ok, res.Stale, res.Expired)
	}

	// Advance past SWR window -> ETag allows Expired=true for revalidation, no-ETag gets evicted
	now = now.Add(25 * time.Second)
	res, ok = st.Get(kBr)
	if !ok || !res.Expired {
		t.Fatalf("expected expired revalidatable entry, got ok=%v expired=%v", ok, res.Expired)
	}
	if _, ok := st.Get(kGz); ok {
		t.Fatal("expected kGz without ETag to be evicted after expiration")
	}

	if !st.RefreshTTL(kBr, now.Add(60*time.Second), now.Add(90*time.Second), nil) {
		t.Fatal("expected RefreshTTL to succeed")
	}
	res, ok = st.Get(kBr)
	if !ok || res.Stale || res.Expired {
		t.Fatalf("expected fresh entry after RefreshTTL, got ok=%v stale=%v expired=%v", ok, res.Stale, res.Expired)
	}

	// Prefix purge removes /assets/app.js but preserves /index.html
	if n := st.PurgePrefix("cdn.test", "/assets/"); n != 1 {
		t.Fatalf("expected 1 purged entry, got %d", n)
	}
	if _, ok := st.Get(kBr); ok {
		t.Fatal("expected kBr purged")
	}
	if _, ok := st.Get(kOther); !ok {
		t.Fatal("expected /index.html to remain cached")
	}
	if n := st.PurgeExact("cdn.test", "/index.html"); n != 1 {
		t.Fatalf("expected 1 exact purged entry, got %d", n)
	}
}

func TestNormalizeQueryVaryAndBypassRules(t *testing.T) {
	got := NormalizePathAndQuery("/items?utm_source=x&b=2&a=1&fbclid=y", []string{"utm_source", "fbclid"})
	if got != "/items?a=1&b=2" {
		t.Fatalf("expected normalized '/items?a=1&b=2', got %q", got)
	}
	if all := NormalizePathAndQuery("/items?foo=1&bar=2", []string{"*"}); all != "/items" {
		t.Fatalf("expected '/items' for wildcard ignore, got %q", all)
	}

	h := http.Header{
		"Accept-Language": []string{"tr-TR"},
		"X-Device":        []string{"mobile"},
		"Accept-Encoding": []string{"br"},
	}
	sig := BuildVarySignature(h, "X-Device", "Accept-Language", "Accept-Encoding")
	if sig != "accept-language=tr-TR;x-device=mobile" {
		t.Fatalf("unexpected vary signature %q", sig)
	}
	key := BuildKeyWithVary("GET", "cdn.test", got, "br", sig)
	if key != "GET|cdn.test|/items?a=1&b=2|br|vary:accept-language=tr-TR;x-device=mobile" {
		t.Fatalf("unexpected key %q", key)
	}

	rule := protocol.OriginRule{
		BypassPathPrefixes: []string{"/admin"},
		BypassCookies:      []string{"session_id"},
	}
	reqAdmin, _ := http.NewRequest(http.MethodGet, "http://cdn.test/admin/users", nil)
	if reason, bypass := ShouldBypassRequest(reqAdmin, rule); !bypass || reason != "path-prefix" {
		t.Fatalf("expected path-prefix bypass, got bypass=%v reason=%q", bypass, reason)
	}
	reqCookie, _ := http.NewRequest(http.MethodGet, "http://cdn.test/home", nil)
	reqCookie.AddCookie(&http.Cookie{Name: "session_id", Value: "abc"})
	if reason, bypass := ShouldBypassRequest(reqCookie, rule); !bypass || reason != "cookie" {
		t.Fatalf("expected cookie bypass, got bypass=%v reason=%q", bypass, reason)
	}
}

func TestPutStreamAndTeeStreaming(t *testing.T) {
	now := time.Now()
	st, err := NewStore(Config{
		MaxMemoryBytes:       64 * 1024,
		MemoryObjectMaxBytes: 16 * 1024,
		MaxDiskBytes:         8 << 20,
		DiskDir:              t.TempDir(),
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a 2 MiB stream without holding full body in memory
	bigPayload := bytes.Repeat([]byte("0123456789ABCDEF"), 128*1024)
	var teeBuf bytes.Buffer
	key := BuildKey("GET", "cdn.test", "/ubuntu.iso", "identity")
	entry, openFn, err := st.PutStream(Entry{
		Key:        key,
		Host:       "cdn.test",
		Path:       "/ubuntu.iso",
		Encoding:   "identity",
		StatusCode: 200,
		ExpiresAt:  now.Add(time.Minute),
	}, bytes.NewReader(bigPayload), 4<<20, &teeBuf)
	if err != nil {
		t.Fatalf("PutStream failed: %v", err)
	}
	if entry.Size != int64(len(bigPayload)) || !bytes.Equal(teeBuf.Bytes(), bigPayload) {
		t.Fatalf("PutStream size/tee mismatch: got size=%d tee=%d", entry.Size, teeBuf.Len())
	}

	rc, err := openFn()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	if _, err := rc.Seek(1024, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	slice := make([]byte, 16)
	if _, err := io.ReadFull(rc, slice); err != nil {
		t.Fatal(err)
	}
	if string(slice) != "0123456789ABCDEF" {
		t.Fatalf("unexpected seek content %q", string(slice))
	}

	// Must be served from disk tier and NOT in RAM
	res, ok := st.Get(key)
	if !ok || res.Tier != "disk" {
		t.Fatalf("expected disk tier hit, got ok=%v tier=%q", ok, res.Tier)
	}
	if st.Stats().MemoryObjects != 0 {
		t.Fatalf("expected 0 RAM objects for large streamed file, got %d", st.Stats().MemoryObjects)
	}
	_ = st.Close()
}

func TestShardedLRUConcurrencyAndDiskEviction(t *testing.T) {
	now := time.Now()
	st, err := NewStore(Config{
		MaxMemoryBytes:       4096,
		MemoryObjectMaxBytes: 512,
		MaxDiskBytes:         2048,
		DiskDir:              t.TempDir(),
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				k := BuildKey("GET", "cdn.test", fmt.Sprintf("/g%d/item-%d", id, i), "identity")
				_ = st.Put(Entry{
					Key: k, Host: "cdn.test", Path: fmt.Sprintf("/g%d/item-%d", id, i),
					StatusCode: 200, ExpiresAt: now.Add(time.Minute),
				}, bytes.Repeat([]byte("x"), 256))
				_, _ = st.Get(k)
			}
		}(g)
	}
	wg.Wait()

	stats := st.Stats()
	if stats.MemoryBytes > 4096 || stats.DiskBytes > 2048 {
		t.Fatalf("cache exceeded budgets: mem=%d disk=%d", stats.MemoryBytes, stats.DiskBytes)
	}
}

func TestPurgeWithPipeDelimiterInPath(t *testing.T) {
	now := time.Now()
	st, err := NewStore(Config{
		MaxMemoryBytes:       1024,
		MemoryObjectMaxBytes: 16, // force disk tier
		MaxDiskBytes:         64 * 1024,
		DiskDir:              t.TempDir(),
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	p := "/search?q=a|b|c"
	k := BuildKey("GET", "cdn.test", p, "identity")
	if err := st.Put(Entry{
		Key:        k,
		Host:       "cdn.test",
		Path:       p,
		StatusCode: 200,
		ExpiresAt:  now.Add(time.Minute),
	}, bytes.Repeat([]byte("z"), 64)); err != nil {
		t.Fatal(err)
	}
	if n := st.PurgeExact("cdn.test", p); n != 1 {
		t.Fatalf("expected 1 purged entry for pipe-containing path, got %d", n)
	}
	if _, ok := st.Get(k); ok {
		t.Fatal("expected pipe-containing entry to be absent after purge")
	}
}

func TestDiskOrphanBlobCleanupAndGenerationSafety(t *testing.T) {
	now := time.Now()
	diskDir := t.TempDir()
	st, err := NewStore(Config{
		MaxMemoryBytes:       1024,
		MemoryObjectMaxBytes: 16,
		MaxDiskBytes:         64 * 1024,
		DiskDir:              diskDir,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	k := BuildKey("GET", "cdn.test", "/gen.bin", "identity")
	_ = st.Put(Entry{Key: k, Host: "cdn.test", Path: "/gen.bin", StatusCode: 200, ExpiresAt: now.Add(time.Minute)}, bytes.Repeat([]byte("A"), 32))
	res1, ok := st.Get(k)
	if !ok {
		t.Fatal("expected first generation present")
	}
	rc1, err := res1.OpenReader()
	if err != nil {
		t.Fatal(err)
	}
	defer rc1.Close()

	// Overwrite with generation 2 while rc1 is still open.
	_ = st.Put(Entry{Key: k, Host: "cdn.test", Path: "/gen.bin", StatusCode: 200, ExpiresAt: now.Add(time.Minute)}, bytes.Repeat([]byte("B"), 32))
	got1, _ := io.ReadAll(rc1)
	if !bytes.Equal(got1, bytes.Repeat([]byte("A"), 32)) {
		t.Fatalf("expected open generation 1 reader to see intact A bytes")
	}

	// Plant orphan temp & stale files before reopen.
	orphan := filepath.Join(diskDir, "blobs", "orphan.tmp.123")
	if err := os.WriteFile(orphan, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	st2, err := NewStore(Config{
		MaxMemoryBytes:       1024,
		MemoryObjectMaxBytes: 16,
		MaxDiskBytes:         64 * 1024,
		DiskDir:              diskDir,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("expected orphan temp file removed on reopen, err=%v", err)
	}
	res2, ok := st2.Get(k)
	if !ok {
		t.Fatal("expected generation 2 entry preserved after reopen")
	}
	rc2, _ := res2.OpenReader()
	got2, _ := io.ReadAll(rc2)
	rc2.Close()
	if !bytes.Equal(got2, bytes.Repeat([]byte("B"), 32)) {
		t.Fatalf("expected generation 2 bytes B")
	}
}
