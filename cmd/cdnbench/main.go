package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func main() {
	serveOrigin := flag.String("serve-origin", "", "run built-in test Origin HTTP server on this address (e.g. 127.0.0.1:9009)")
	targetsRaw := flag.String("targets", "https://127.0.0.1:8444", "comma-separated edge/router base URLs")
	hostHeader := flag.String("host", "cdn.example.local", "Host header sent on requests")
	sni := flag.String("sni", "", "optional TLS ServerName override")
	pathsRaw := flag.String("paths", "/static/app.js,/static/style.css,/api/data.json,/media/blob.bin", "comma-separated request paths")
	proto := flag.String("proto", "h2", "protocol: h1, h2, or h3")
	encoding := flag.String("encoding", "br", "Accept-Encoding header value (br, gzip, identity)")
	caFile := flag.String("ca", "certs/ca.crt", "CA certificate file for TLS verification")
	insecure := flag.Bool("insecure", false, "skip TLS verification")
	concurrency := flag.Int("c", 16, "number of concurrent workers")
	requests := flag.Int("n", 2000, "total number of requests")
	originStatsURL := flag.String("origin-stats-url", "", "optional Origin /_origin/stats URL to verify actual origin hits")
	flag.Parse()

	if *serveOrigin != "" {
		runOriginServer(*serveOrigin)
		return
	}

	targets := splitNonEmpty(*targetsRaw)
	paths := splitNonEmpty(*pathsRaw)
	if len(targets) == 0 || len(paths) == 0 {
		log.Fatal("targets and paths must be non-empty")
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: *insecure,
		ServerName:         *sni,
	}
	if !*insecure && *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			log.Fatalf("read ca: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			log.Fatal("failed to append CA certificate")
		}
		tlsCfg.RootCAs = pool
	}

	var client *http.Client
	switch strings.ToLower(*proto) {
	case "h3":
		h3Tr := &http3.Transport{TLSClientConfig: tlsCfg}
		defer h3Tr.Close()
		client = &http.Client{Transport: h3Tr, Timeout: 10 * time.Second}
	case "h1":
		tr := &http.Transport{
			TLSClientConfig:     tlsCfg,
			TLSNextProto:        make(map[string]func(string, *tls.Conn) http.RoundTripper),
			MaxIdleConnsPerHost: *concurrency * 2,
		}
		client = &http.Client{Transport: tr, Timeout: 10 * time.Second}
	default:
		tr := &http.Transport{
			TLSClientConfig:     tlsCfg,
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: *concurrency * 2,
		}
		client = &http.Client{Transport: tr, Timeout: 10 * time.Second}
	}

	originBefore := fetchOriginHits(*originStatsURL)

	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		latencies  = make([]time.Duration, 0, *requests)
		totalBytes atomic.Int64
		errCount   atomic.Int64
		firstErrMu sync.Mutex
		firstErr   error
		hits       atomic.Int64
		peerHits   atomic.Int64
		misses     atomic.Int64
		otherCache atomic.Int64
		seq        atomic.Int64
	)
	recordErr := func(err error) {
		errCount.Add(1)
		firstErrMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		firstErrMu.Unlock()
	}

	start := time.Now()
	for w := 0; w < *concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			localLat := make([]time.Duration, 0, (*requests / *concurrency)+1)
			for {
				idx := seq.Add(1) - 1
				if int(idx) >= *requests {
					break
				}
				target := targets[int(idx)%len(targets)]
				path := paths[int(idx)%len(paths)]
				req, err := http.NewRequest(http.MethodGet, strings.TrimRight(target, "/")+path, nil)
				if err != nil {
					recordErr(err)
					continue
				}
				req.Host = *hostHeader
				if *encoding != "" {
					req.Header.Set("Accept-Encoding", *encoding)
				}

				t0 := time.Now()
				resp, err := client.Do(req)
				if err != nil {
					recordErr(err)
					continue
				}
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				localLat = append(localLat, time.Since(t0))
				totalBytes.Add(n)

				switch resp.Header.Get("X-Cache") {
				case "HIT", "STALE", "REVALIDATED":
					hits.Add(1)
				case "PEER-HIT":
					peerHits.Add(1)
				case "MISS":
					misses.Add(1)
				default:
					otherCache.Add(1)
				}
			}
			mu.Lock()
			latencies = append(latencies, localLat...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	originAfter := fetchOriginHits(*originStatsURL)

	slices.Sort(latencies)
	okCount := len(latencies)
	rps := float64(okCount) / elapsed.Seconds()
	mbps := float64(totalBytes.Load()) / (1024 * 1024) / elapsed.Seconds()
	hitRatio := 0.0
	if okCount > 0 {
		hitRatio = float64(hits.Load()+peerHits.Load()) / float64(okCount) * 100.0
	}
	offload := 0.0
	if okCount > 0 {
		offload = float64(int64(okCount)-misses.Load()) / float64(okCount) * 100.0
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	fmt.Printf("=== Lambda CDN Benchmark (%s) ===\n", strings.ToUpper(*proto))
	fmt.Printf("Targets:        %s\n", strings.Join(targets, ", "))
	fmt.Printf("Requests:       %d ok, %d errors, elapsed=%v\n", okCount, errCount.Load(), elapsed.Round(time.Millisecond))
	fmt.Printf("Throughput:     %.1f req/s | %.2f MiB/s (%d bytes)\n", rps, mbps, totalBytes.Load())
	fmt.Printf("Cache Breakdown: HIT=%d PEER-HIT=%d MISS=%d OTHER=%d\n", hits.Load(), peerHits.Load(), misses.Load(), otherCache.Load())
	fmt.Printf("Cache Hit Ratio: %.2f%% | Origin Offload: %.2f%%\n", hitRatio, offload)
	if originBefore >= 0 && originAfter >= originBefore {
		fmt.Printf("Actual Origin Requests During Run: %d\n", originAfter-originBefore)
	}
	fmt.Printf("Latency P50/P95/P99: %v / %v / %v\n",
		percentile(latencies, 0.50).Round(time.Microsecond),
		percentile(latencies, 0.95).Round(time.Microsecond),
		percentile(latencies, 0.99).Round(time.Microsecond),
	)
	fmt.Printf("Client Heap/Goroutines: %.2f MiB / %d\n", float64(ms.HeapAlloc)/(1024*1024), runtime.NumGoroutine())
	if firstErr != nil {
		fmt.Printf("Sample Error:   %v\n", firstErr)
	}
	if okCount == 0 {
		os.Exit(1)
	}
}

func runOriginServer(addr string) {
	srv := &http.Server{Addr: addr, Handler: newOriginMux(), ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		log.Printf("[origin] listening on http://%s", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("origin serve: %v", err)
		}
	}()
	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
}

func newOriginMux() http.Handler {
	var totalHits atomic.Uint64
	appJS := []byte(strings.Repeat("console.log('lambda-cdn-edge-asset');\n", 120))
	styleCSS := []byte(strings.Repeat("body{font-family:sans-serif;color:#111;}\n", 100))
	dataJSON := []byte(`{"service":"lambda-cdn","status":"ok","items":[1,2,3,4,5,6,7,8]}`)
	mediaBlob := make([]byte, 256*1024)
	for i := range mediaBlob {
		mediaBlob[i] = byte('A' + (i % 26))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/_origin/stats", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]uint64{"hits": totalHits.Load()})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		totalHits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=60, stale-while-revalidate=15")
		switch r.URL.Path {
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.Header().Set("ETag", `"app-v1"`)
			_, _ = w.Write(appJS)
		case "/static/style.css":
			w.Header().Set("Content-Type", "text/css")
			w.Header().Set("ETag", `"css-v1"`)
			_, _ = w.Write(styleCSS)
		case "/api/data.json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"json-v1"`)
			_, _ = w.Write(dataJSON)
		case "/media/blob.bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("ETag", `"blob-v1"`)
			_, _ = w.Write(mediaBlob)
		default:
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "origin-ok:%s", r.URL.Path)
		}
	})
	return mux
}

func fetchOriginHits(statsURL string) int64 {
	if statsURL == "" {
		return -1
	}
	resp, err := http.Get(statsURL)
	if err != nil {
		return -1
	}
	defer resp.Body.Close()
	var payload struct {
		Hits int64 `json:"hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return -1
	}
	return payload.Hits
}

func splitNonEmpty(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}
