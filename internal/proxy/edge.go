package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/internal/netguard"
	"github.com/Mehmet8-Dev/Lambda/internal/scheduler"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"github.com/quic-go/quic-go/http3"
)

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// EdgeConfig configures the Edge HTTP/1.1, HTTP/2, HTTP/3, ACME, Security, and P2P servers.
type EdgeConfig struct {
	ID                string
	Region            string
	HTTPAddr          string
	QUICAddr          string
	P2PAddr           string
	MetricsAddr       string
	AdvertiseHTTPAddr string
	AdvertiseQUICAddr string
	AdvertiseP2PAddr  string
	EnableHTTP3       bool
	EdgeTLS           *tls.Config
	ACME              *authentication.ACMEManager
	ACMEHTTPAddr      string
	P2PServerTLS      *tls.Config
	P2PClientTLS      *tls.Config
	Security            SecurityConfig
	BlockPrivateOrigins bool
	RegionAwareP2P      bool
	MaxFetchBytes       int64
	OriginTimeout       time.Duration
	PeerTimeout         time.Duration
	CircuitBreaker      CircuitBreakerConfig
}

// EdgeServer serves external client traffic over HTTP/1.1, HTTP/2, and HTTP/3
// backed by a multi-tier cache and consistent-hash P2P cooperative caching.
type EdgeServer struct {
	cfg      EdgeConfig
	cache    *cache.Store
	guard    *SecurityGuard
	breakers *CircuitBreakerRegistry

	originMu sync.RWMutex
	origins  map[string]protocol.OriginRule

	peerMu          sync.RWMutex
	peerMap         map[string]storage.PeerRecord
	hashRing        *scheduler.HashRing
	regionRing      *scheduler.HashRing
	regionPeerCount int

	originClient *http.Client
	p2pClient    *http.Client

	httpSrv    *http.Server
	acmeSrv    *http.Server
	h3Srv      *http3.Server
	p2pSrv     *http.Server
	metricsSrv *http.Server
	httpLn     net.Listener
	acmeLn     net.Listener
	p2pLn      net.Listener
	metricsLn  net.Listener
	udpConn    net.PacketConn
	httpAddr   string
	quicAddr   string
	quicPort   string
	p2pAddr    string
	metricsAddr string

	cacheHits   atomic.Uint64
	cacheMisses atomic.Uint64
	peerHits    atomic.Uint64
	rateLimited atomic.Uint64
	wafBlocked  atomic.Uint64
	bytesServed atomic.Uint64
	originBytes atomic.Uint64
	activeConns atomic.Int64
	draining    atomic.Bool

	blockedIPMu   sync.Mutex
	blockedIPHits map[string]uint64

	// Request duration histogram buckets (<=5ms, <=10ms, <=50ms, <=100ms, <=500ms, <=1s, +Inf)
	latBuckets [7]atomic.Uint64
	latCount   atomic.Uint64
	latSumNs   atomic.Uint64

	bgCtx     context.Context
	bgCancel  context.CancelFunc
	swrActive sync.Map
}

func NewEdgeServer(cfg EdgeConfig, store *cache.Store) *EdgeServer {
	if cfg.MaxFetchBytes <= 0 {
		if store != nil && store.HasDiskTier() {
			cfg.MaxFetchBytes = 4 << 30 // 4 GiB default for disk-backed streaming
		} else {
			cfg.MaxFetchBytes = 64 << 20
		}
	}
	if cfg.OriginTimeout <= 0 {
		cfg.OriginTimeout = 30 * time.Second
	}
	if cfg.PeerTimeout <= 0 {
		cfg.PeerTimeout = 5 * time.Second
	}
	if cfg.EdgeTLS == nil && cfg.ACME != nil {
		cfg.EdgeTLS = cfg.ACME.TLSConfig()
	}
	var p2pClient *http.Client
	if cfg.P2PClientTLS != nil {
		p2pClient = &http.Client{
			Timeout: cfg.PeerTimeout,
			Transport: &http.Transport{
				TLSClientConfig:     cfg.P2PClientTLS,
				ForceAttemptHTTP2:   true,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     60 * time.Second,
			},
		}
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &EdgeServer{
		cfg:      cfg,
		cache:    store,
		guard:    NewSecurityGuard(cfg.Security),
		breakers: NewCircuitBreakerRegistry(cfg.CircuitBreaker),
		origins:  make(map[string]protocol.OriginRule),
		peerMap: make(map[string]storage.PeerRecord),
		originClient: &http.Client{
			Timeout: cfg.OriginTimeout,
			Transport: &http.Transport{
				DialContext:         netguard.NewOriginDialer(10*time.Second, 30*time.Second, cfg.BlockPrivateOrigins).DialContext,
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		p2pClient: p2pClient,
		bgCtx:     bgCtx,
		bgCancel:  bgCancel,
	}
}

func (e *EdgeServer) Start() error {
	var httpTLS, h3BaseTLS *tls.Config
	if e.cfg.EdgeTLS != nil {
		httpTLS = e.cfg.EdgeTLS.Clone()
		h3BaseTLS = e.cfg.EdgeTLS.Clone()
	}

	if e.cfg.HTTPAddr != "" {
		ln, err := net.Listen("tcp", e.cfg.HTTPAddr)
		if err != nil {
			return err
		}
		e.httpLn = ln
		e.httpAddr = ln.Addr().String()
		e.httpSrv = &http.Server{
			Handler:           e,
			TLSConfig:         httpTLS,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			var err error
			if httpTLS != nil {
				err = e.httpSrv.ServeTLS(ln, "", "")
			} else {
				err = e.httpSrv.Serve(ln)
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[edge %s] http serve error: %v", e.cfg.ID, err)
			}
		}()
	}

	if e.cfg.EnableHTTP3 && h3BaseTLS != nil {
		qAddr := e.cfg.QUICAddr
		if qAddr == "" {
			qAddr = e.httpAddr
		}
		if qAddr != "" {
			udpConn, err := net.ListenPacket("udp", qAddr)
			if err != nil {
				_ = e.Shutdown(context.Background())
				return err
			}
			e.udpConn = udpConn
			e.quicAddr = udpConn.LocalAddr().String()
			if _, port, err := net.SplitHostPort(e.QUICAddr()); err == nil && port != "" {
				e.quicPort = port
			}
			h3TLS := http3.ConfigureTLSConfig(h3BaseTLS)
			e.h3Srv = &http3.Server{
				TLSConfig: h3TLS,
				Handler:   e,
			}
			go func() {
				if err := e.h3Srv.Serve(udpConn); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("[edge %s] http3 serve error: %v", e.cfg.ID, err)
				}
			}()
		}
	}

	if e.cfg.ACME != nil && e.cfg.ACMEHTTPAddr != "" {
		ln, err := net.Listen("tcp", e.cfg.ACMEHTTPAddr)
		if err != nil {
			_ = e.Shutdown(context.Background())
			return err
		}
		e.acmeLn = ln
		e.acmeSrv = &http.Server{
			Handler:           e.cfg.ACME.HTTPHandler(nil),
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			if err := e.acmeSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[edge %s] acme http-01 serve error: %v", e.cfg.ID, err)
			}
		}()
	}

	if e.cfg.P2PAddr != "" && e.cfg.P2PServerTLS != nil {
		ln, err := net.Listen("tcp", e.cfg.P2PAddr)
		if err != nil {
			_ = e.Shutdown(context.Background())
			return err
		}
		e.p2pLn = ln
		e.p2pAddr = ln.Addr().String()
		mux := http.NewServeMux()
		mux.HandleFunc("GET /_lambda/peer", e.handlePeerFetch)
		e.p2pSrv = &http.Server{
			Handler:           mux,
			TLSConfig:         e.cfg.P2PServerTLS,
			ReadHeaderTimeout: 5 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			if err := e.p2pSrv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[edge %s] p2p serve error: %v", e.cfg.ID, err)
			}
		}()
	}

	if e.cfg.MetricsAddr != "" {
		ln, err := net.Listen("tcp", e.cfg.MetricsAddr)
		if err != nil {
			_ = e.Shutdown(context.Background())
			return err
		}
		e.metricsLn = ln
		e.metricsAddr = ln.Addr().String()
		mux := http.NewServeMux()
		mux.HandleFunc("GET /metrics", e.handleEdgeMetrics)
		mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		})
		e.metricsSrv = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
		}
		go func() {
			if err := e.metricsSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[edge %s] metrics serve error: %v", e.cfg.ID, err)
			}
		}()
	}
	return nil
}

func (e *EdgeServer) Shutdown(ctx context.Context) error {
	e.bgCancel()
	var firstErr error
	if e.httpSrv != nil {
		if err := e.httpSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.acmeSrv != nil {
		if err := e.acmeSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.h3Srv != nil {
		if err := e.h3Srv.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.udpConn != nil {
		_ = e.udpConn.Close()
	}
	if e.p2pSrv != nil {
		if err := e.p2pSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.metricsSrv != nil {
		if err := e.metricsSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if e.cache != nil {
		if err := e.cache.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (e *EdgeServer) HTTPAddr() string {
	if e.cfg.AdvertiseHTTPAddr != "" {
		return e.cfg.AdvertiseHTTPAddr
	}
	return e.httpAddr
}
func (e *EdgeServer) QUICAddr() string {
	if e.cfg.AdvertiseQUICAddr != "" {
		return e.cfg.AdvertiseQUICAddr
	}
	return e.quicAddr
}
func (e *EdgeServer) P2PAddr() string {
	if e.cfg.AdvertiseP2PAddr != "" {
		return e.cfg.AdvertiseP2PAddr
	}
	return e.p2pAddr
}

func (e *EdgeServer) MetricsAddr() string { return e.metricsAddr }

func (e *EdgeServer) HasOriginHost(host string) bool {
	_, ok := e.lookupOrigin(host)
	return ok
}

func (e *EdgeServer) UpdateOrigins(rules []protocol.OriginRule) {
	next := make(map[string]protocol.OriginRule, len(rules))
	for _, r := range rules {
		host := normalizeHost(r.Host)
		if host != "" {
			r.Host = host
			next[host] = r
		}
	}
	e.originMu.Lock()
	e.origins = next
	e.originMu.Unlock()
}

func (e *EdgeServer) UpdateSecurityBans(payload protocol.SecuritySyncPayload) {
	e.guard.SetClusterBlockedIPs(payload.BlockedIPs)
}

func (e *EdgeServer) UpdateConfig(payload protocol.EdgeConfigPayload) {
	e.guard.UpdateRuntimeConfig(payload)
}

func (e *EdgeServer) HandlePurge(req protocol.PurgeRequest) int {
	host := normalizeHost(req.Host)
	switch strings.ToLower(req.Mode) {
	case "prefix":
		return e.cache.PurgePrefix(host, req.Path)
	default:
		return e.cache.PurgeExact(host, req.Path)
	}
}

// ID returns the Edge node identifier.
func (e *EdgeServer) ID() string {
	return e.cfg.ID
}

// SetDraining places the Edge in or out of graceful drain mode.
func (e *EdgeServer) SetDraining(draining bool) {
	e.draining.Store(draining)
}

// IsDraining reports whether the Edge is currently draining.
func (e *EdgeServer) IsDraining() bool {
	return e.draining.Load()
}

func (e *EdgeServer) recordBlockedIP(ip string) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	e.blockedIPMu.Lock()
	if e.blockedIPHits == nil {
		e.blockedIPHits = make(map[string]uint64, 16)
	}
	if _, ok := e.blockedIPHits[ip]; !ok && len(e.blockedIPHits) >= 64 {
		// Evict lowest-hit entry to keep map strictly bounded.
		var minK string
		var minV uint64
		first := true
		for k, v := range e.blockedIPHits {
			if first || v < minV {
				minK, minV, first = k, v, false
			}
		}
		if minK != "" {
			delete(e.blockedIPHits, minK)
		}
	}
	e.blockedIPHits[ip]++
	e.blockedIPMu.Unlock()
}

func (e *EdgeServer) topBlockedIPs(limit int) []string {
	e.blockedIPMu.Lock()
	if len(e.blockedIPHits) == 0 {
		e.blockedIPMu.Unlock()
		return nil
	}
	type kv struct {
		ip   string
		hits uint64
	}
	items := make([]kv, 0, len(e.blockedIPHits))
	for k, v := range e.blockedIPHits {
		items = append(items, kv{ip: k, hits: v})
	}
	e.blockedIPMu.Unlock()

	sort.Slice(items, func(i, j int) bool {
		if items[i].hits != items[j].hits {
			return items[i].hits > items[j].hits
		}
		return items[i].ip < items[j].ip
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = fmt.Sprintf("%s (%d)", it.ip, it.hits)
	}
	return out
}

func (e *EdgeServer) Telemetry() protocol.EdgeTelemetry {
	st := e.cache.Stats()
	return protocol.EdgeTelemetry{
		Region:        e.cfg.Region,
		HTTPAddr:      e.HTTPAddr(),
		QUICAddr:      e.QUICAddr(),
		P2PAddr:       e.P2PAddr(),
		CacheHits:     e.cacheHits.Load(),
		CacheMisses:   e.cacheMisses.Load(),
		PeerHits:      e.peerHits.Load(),
		RateLimited:   e.rateLimited.Load(),
		WAFBlocked:    e.wafBlocked.Load(),
		BytesServed:   e.bytesServed.Load(),
		OriginBytes:   e.originBytes.Load(),
		ActiveConns:   e.activeConns.Load(),
		CacheObjects:  int64(st.MemoryObjects + st.DiskObjects),
		CacheBytes:    st.MemoryBytes + st.DiskBytes,
		Draining:      e.draining.Load(),
		OpenCircuits:  e.breakers.OpenOriginsCount(),
		CircuitTrips:  e.breakers.Trips(),
		TopBlockedIPs: e.topBlockedIPs(5),
	}
}

func (e *EdgeServer) lookupOrigin(host string) (protocol.OriginRule, bool) {
	host = normalizeHost(host)
	e.originMu.RLock()
	defer e.originMu.RUnlock()

	if r, ok := e.origins[host]; ok {
		return r, true
	}
	if idx := strings.IndexByte(host, '.'); idx > 0 {
		if r, ok := e.origins["*"+host[idx:]]; ok {
			return r, true
		}
	}
	if r, ok := e.origins["*"]; ok {
		return r, true
	}
	return protocol.OriginRule{}, false
}

func (e *EdgeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/_lambda/health" {
		e.originMu.RLock()
		originCount := len(e.origins)
		e.originMu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		status := "ok"
		if e.draining.Load() {
			status = "draining"
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte(`{"status":"` + status + `","edge_id":"` + strings.ReplaceAll(e.cfg.ID, `"`, ``) + `","region":"` + strings.ReplaceAll(e.cfg.Region, `"`, ``) + `","origins":` + strconv.Itoa(originCount) + `}`))
		return
	}

	e.activeConns.Add(1)
	defer e.activeConns.Add(-1)

	reqStart := time.Now()
	cw := &countingResponseWriter{ResponseWriter: w}
	defer func() {
		e.bytesServed.Add(cw.bytes)
		e.observeDuration(time.Since(reqStart))
	}()

	cw.Header().Set("X-Edge-ID", e.cfg.ID)
	if e.cfg.Region != "" {
		cw.Header().Set("X-Edge-Region", e.cfg.Region)
	}
	if e.quicPort != "" && r.ProtoMajor < 3 {
		cw.Header().Set("Alt-Svc", `h3=":`+e.quicPort+`"; ma=86400`)
	}

	host := normalizeHost(r.Host)
	rule, ok := e.lookupOrigin(host)
	var rulePtr *protocol.OriginRule
	if ok {
		rulePtr = &rule
	}

	secRes := e.guard.InspectWithRule(r, rulePtr)
	if !secRes.Allowed {
		e.recordBlockedIP(e.guard.extractClientIP(r))
		if secRes.StatusCode == http.StatusTooManyRequests {
			e.rateLimited.Add(1)
			cw.Header().Set("Retry-After", "1")
			cw.Header().Set("X-Lambda-RateLimit", "exceeded")
			http.Error(cw, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		e.wafBlocked.Add(1)
		cw.Header().Set("X-Lambda-WAF", "blocked")
		cw.Header().Set("X-Lambda-WAF-Rule", secRes.RuleID)
		http.Error(cw, "blocked by edge WAF ("+secRes.RuleID+")", secRes.StatusCode)
		return
	}
	if secRes.DetectOnly {
		cw.Header().Set("X-Lambda-WAF", "detect")
		cw.Header().Set("X-Lambda-WAF-Rule", secRes.RuleID)
	}

	if !ok {
		http.Error(cw, "origin not configured for host", http.StatusBadGateway)
		return
	}

	if reason, bypass := cache.ShouldBypassRequest(r, rule); bypass {
		e.forwardBypass(cw, r, rule, reason)
		return
	}

	enc := NegotiateEncoding(r)
	normPath := cache.NormalizePathAndQuery(r.URL.RequestURI(), rule.IgnoreQueryParams)
	varySig := cache.BuildVarySignature(r.Header, rule.VaryHeaders...)
	cacheKey := cache.BuildKeyWithVary(r.Method, host, normPath, enc, varySig)

	if res, _, hit := e.lookupCache(r.Method, host, normPath, enc, varySig); hit && !res.Expired {
		e.cacheHits.Add(1)
		status := "HIT"
		if res.Stale {
			status = "STALE"
			if _, loaded := e.swrActive.LoadOrStore(res.Entry.Key, struct{}{}); !loaded {
				go e.revalidateAsync(rule, r.Method, host, normPath, enc, varySig, res.Entry.Key, res.Entry.ETag, r.Header.Clone())
			}
		}
		e.serveLookupResult(cw, r, res, status, "")
		return
	}

	var streamTee http.ResponseWriter = cw
	if r.Header.Get("Range") != "" || r.Method == http.MethodHead {
		streamTee = nil
	}

	type fillResult struct {
		entry         cache.Entry
		open          func() (io.ReadSeekCloser, error)
		cacheStatus   string
		peerID        string
		tier          string
		alreadyServed bool
	}

	v, err, shared := e.cache.Do(cacheKey, func() (any, error) {
		if res, _, hit := e.lookupCache(r.Method, host, normPath, enc, varySig); hit && !res.Expired {
			return fillResult{
				entry:       res.Entry,
				open:        res.OpenReader,
				cacheStatus: "HIT",
				tier:        res.Tier,
			}, nil
		}

		fillCtx, fillCancel := context.WithTimeout(e.bgCtx, e.cfg.OriginTimeout)
		defer fillCancel()

		// Conditional revalidation if expired entry with ETag exists.
		var staleFallback *cache.LookupResult
		if res, effectiveKey, hit := e.lookupCache(r.Method, host, normPath, enc, varySig); hit && res.Expired {
			resCopy := res
			staleFallback = &resCopy
			if res.Entry.ETag != "" {
				fetched, err := e.fetchFromOrigin(fillCtx, rule, r.Method, host, normPath, enc, varySig, res.Entry.ETag, r.Header, streamTee, nil)
				if err == nil && fetched.notModified {
					now := time.Now()
					var staleUntil time.Time
					if fetched.swr > 0 {
						staleUntil = now.Add(fetched.ttl + fetched.swr)
					}
					e.cache.RefreshTTL(effectiveKey, now.Add(fetched.ttl), staleUntil, fetched.headers)
					if refreshed, ok := e.cache.Get(effectiveKey); ok {
						e.cacheHits.Add(1)
						return fillResult{
							entry:       refreshed.Entry,
							open:        refreshed.OpenReader,
							cacheStatus: "REVALIDATED",
							tier:        refreshed.Tier,
						}, nil
					}
				} else if err == nil {
					e.cacheMisses.Add(1)
					if fetched.alreadyServed {
						return fillResult{
							entry:         fetched.entry,
							open:          fetched.open,
							cacheStatus:   "MISS",
							tier:          "disk-stream",
							alreadyServed: true,
						}, nil
					}
					status := "BYPASS"
					if fetched.cacheable {
						_ = e.cache.Put(fetched.entry, fetched.body)
						status = "MISS"
					}
					return fillResult{
						entry:       fetched.entry,
						open:        func() (io.ReadSeekCloser, error) { return nopReadSeekCloser{bytes.NewReader(fetched.body)}, nil },
						cacheStatus: status,
					}, nil
				}
			}
		}

		// Cooperative HashRing P2P fetch / Origin Shield.
		if peer, ok := e.selectOwnerPeer(cacheKey); ok {
			if fetched, peerStatus, err := e.fetchFromPeer(fillCtx, peer, rule, r.Header, r.Method, host, normPath, enc, varySig, cacheKey); err == nil {
				openFn := fetched.open
				tier := ""
				if !fetched.streamedDisk {
					_ = e.cache.Put(fetched.entry, fetched.body)
					bodyCopy := fetched.body
					openFn = func() (io.ReadSeekCloser, error) { return nopReadSeekCloser{bytes.NewReader(bodyCopy)}, nil }
				} else {
					tier = "disk"
				}
				cacheStatus := "MISS"
				if peerStatus == "HIT" {
					e.peerHits.Add(1)
					cacheStatus = "PEER-HIT"
				} else {
					e.cacheMisses.Add(1)
				}
				return fillResult{
					entry:       fetched.entry,
					open:        openFn,
					cacheStatus: cacheStatus,
					peerID:      peer.SlaveID,
					tier:        tier,
				}, nil
			}
		}

		// Direct Origin fetch (streams directly to cw + disk when > MemoryObjectMaxBytes).
		fetched, err := e.fetchFromOrigin(fillCtx, rule, r.Method, host, normPath, enc, varySig, "", r.Header, streamTee, nil)
		if err != nil {
			if staleFallback != nil {
				e.cacheHits.Add(1)
				return fillResult{
					entry:       staleFallback.Entry,
					open:        staleFallback.OpenReader,
					cacheStatus: "STALE-ERROR",
					tier:        staleFallback.Tier,
				}, nil
			}
			return nil, err
		}
		e.cacheMisses.Add(1)
		if fetched.alreadyServed {
			status := "BYPASS"
			if fetched.cacheable {
				status = "MISS"
			}
			return fillResult{
				entry:         fetched.entry,
				open:          fetched.open,
				cacheStatus:   status,
				tier:          "disk-stream",
				alreadyServed: true,
			}, nil
		}
		status := "BYPASS"
		openFn := fetched.open
		tier := ""
		if fetched.streamedDisk {
			tier = "disk"
		} else {
			if fetched.cacheable {
				_ = e.cache.Put(fetched.entry, fetched.body)
				status = "MISS"
			}
			bodyCopy := fetched.body
			openFn = func() (io.ReadSeekCloser, error) { return nopReadSeekCloser{bytes.NewReader(bodyCopy)}, nil }
		}
		return fillResult{
			entry:       fetched.entry,
			open:        openFn,
			cacheStatus: status,
			tier:        tier,
		}, nil
	})
	if err != nil {
		if errors.Is(err, ErrOriginCircuitOpen) {
			cw.Header().Set("X-Lambda-Circuit", "open")
			http.Error(cw, "origin circuit breaker open", http.StatusServiceUnavailable)
			return
		}
		http.Error(cw, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}

	fr := v.(fillResult)
	if fr.alreadyServed && !shared {
		return
	}
	if fr.open == nil && shared {
		// Uncacheable streamed response shared on singleflight: fall back directly.
		e.forwardBypass(cw, r, rule, "stream-bypass")
		return
	}
	cacheStatus := fr.cacheStatus
	if shared {
		e.cacheHits.Add(1)
		cacheStatus = "HIT"
	}
	e.serveEntry(cw, r, fr.entry, fr.open, cacheStatus, fr.tier, fr.peerID)
}

func (e *EdgeServer) revalidateAsync(rule protocol.OriginRule, method, host, pathAndQuery, enc, varySig, cacheKey, etag string, reqHeaders http.Header) {
	defer e.swrActive.Delete(cacheKey)
	_, _, _ = e.cache.Do("swr:"+cacheKey, func() (any, error) {
		ctx, cancel := context.WithTimeout(e.bgCtx, e.cfg.OriginTimeout)
		defer cancel()
		fetched, err := e.fetchFromOrigin(ctx, rule, method, host, pathAndQuery, enc, varySig, etag, reqHeaders, nil, nil)
		if err != nil {
			return nil, err
		}
		if fetched.notModified {
			now := time.Now()
			var staleUntil time.Time
			if fetched.swr > 0 {
				staleUntil = now.Add(fetched.ttl + fetched.swr)
			}
			e.cache.RefreshTTL(cacheKey, now.Add(fetched.ttl), staleUntil, fetched.headers)
			return nil, nil
		}
		if fetched.cacheable && !fetched.streamedDisk {
			_ = e.cache.Put(fetched.entry, fetched.body)
		}
		return nil, nil
	})
}

func (e *EdgeServer) lookupCache(method, host, normPath, enc, varySig string) (cache.LookupResult, string, bool) {
	primaryKey := cache.BuildKeyWithVary(method, host, normPath, enc, varySig)
	if res, ok := e.cache.Get(primaryKey); ok {
		return res, primaryKey, true
	}
	if method == http.MethodHead {
		if res, getKey, ok := e.lookupCache(http.MethodGet, host, normPath, enc, varySig); ok {
			return res, getKey, true
		}
	}
	if enc != "identity" {
		idKey := cache.BuildKeyWithVary(method, host, normPath, "identity", varySig)
		if res, ok := e.cache.Get(idKey); ok {
			ct := res.Entry.Headers.Get("Content-Type")
			if !isCompressibleContentType(ct) || res.Entry.Size < minCompressBytes || res.Entry.Size > maxCompressBytes || res.Entry.Size > e.cache.MaxMemoryObjectBytes() {
				return res, idKey, true
			}
		}
	}
	return cache.LookupResult{}, primaryKey, false
}

func (e *EdgeServer) serveLookupResult(w http.ResponseWriter, r *http.Request, res cache.LookupResult, status, peerID string) {
	e.serveEntry(w, r, res.Entry, res.OpenReader, status, res.Tier, peerID)
}

func (e *EdgeServer) serveEntry(
	w http.ResponseWriter,
	r *http.Request,
	entry cache.Entry,
	open func() (io.ReadSeekCloser, error),
	cacheStatus, tier, peerID string,
) {
	dst := w.Header()
	for k, vals := range entry.Headers {
		dst[k] = append([]string(nil), vals...)
	}
	dst.Set("X-Cache", cacheStatus)
	if tier != "" {
		dst.Set("X-Cache-Tier", tier)
	}
	if peerID != "" {
		dst.Set("X-Cache-Peer", peerID)
	}

	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && entry.ETag != "" {
		if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatches(inm, entry.ETag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	rc, err := open()
	if err != nil {
		http.Error(w, "cache read error", http.StatusInternalServerError)
		return
	}
	defer rc.Close()

	if entry.StatusCode == http.StatusOK && r.Header.Get("Range") != "" && r.Method != http.MethodHead {
		dst.Set("Accept-Ranges", "bytes")
		http.ServeContent(w, r, entry.Path, entry.CreatedAt, rc)
		return
	}

	if r.Method == http.MethodHead {
		if entry.Size > 0 || dst.Get("Content-Length") == "" {
			dst.Set("Content-Length", strconv.FormatInt(entry.Size, 10))
		}
		w.WriteHeader(entry.StatusCode)
		return
	}

	dst.Set("Content-Length", strconv.FormatInt(entry.Size, 10))
	w.WriteHeader(entry.StatusCode)
	bufPtr := copyBufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(w, rc, *bufPtr)
	copyBufPool.Put(bufPtr)
}

func etagMatches(headerVal, etag string) bool {
	if strings.TrimSpace(headerVal) == "*" {
		return true
	}
	normETag := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, part := range strings.Split(headerVal, ",") {
		p := strings.TrimPrefix(strings.TrimSpace(part), "W/")
		if p != "" && p == normETag {
			return true
		}
	}
	return false
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

type countingResponseWriter struct {
	http.ResponseWriter
	bytes uint64
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytes += uint64(n)
	return n, err
}

func (w *countingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *countingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

var latBucketBounds = [6]time.Duration{
	5 * time.Millisecond,
	10 * time.Millisecond,
	50 * time.Millisecond,
	100 * time.Millisecond,
	500 * time.Millisecond,
	1 * time.Second,
}

func (e *EdgeServer) observeDuration(d time.Duration) {
	e.latCount.Add(1)
	e.latSumNs.Add(uint64(d.Nanoseconds()))
	for i, bound := range latBucketBounds {
		if d <= bound {
			e.latBuckets[i].Add(1)
		}
	}
	e.latBuckets[6].Add(1) // +Inf
}

func (e *EdgeServer) handleEdgeMetrics(w http.ResponseWriter, _ *http.Request) {
	st := e.cache.Stats()
	lbl := fmt.Sprintf(`edge="%s",region="%s"`, strings.ReplaceAll(e.cfg.ID, `"`, `\"`), strings.ReplaceAll(e.cfg.Region, `"`, `\"`))
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# TYPE lambda_edge_cache_hits_total counter\nlambda_edge_cache_hits_total{%s} %d\n", lbl, e.cacheHits.Load())
	fmt.Fprintf(w, "# TYPE lambda_edge_cache_misses_total counter\nlambda_edge_cache_misses_total{%s} %d\n", lbl, e.cacheMisses.Load())
	fmt.Fprintf(w, "# TYPE lambda_edge_peer_hits_total counter\nlambda_edge_peer_hits_total{%s} %d\n", lbl, e.peerHits.Load())
	fmt.Fprintf(w, "# TYPE lambda_edge_rate_limited_total counter\nlambda_edge_rate_limited_total{%s} %d\n", lbl, e.rateLimited.Load())
	fmt.Fprintf(w, "# TYPE lambda_edge_waf_blocked_total counter\nlambda_edge_waf_blocked_total{%s} %d\n", lbl, e.wafBlocked.Load())
	fmt.Fprintf(w, "# TYPE lambda_edge_bytes_served_total counter\nlambda_edge_bytes_served_total{%s} %d\n", lbl, e.bytesServed.Load())
	fmt.Fprintf(w, "# TYPE lambda_edge_origin_bytes_total counter\nlambda_edge_origin_bytes_total{%s} %d\n", lbl, e.originBytes.Load())
	fmt.Fprintf(w, "# TYPE lambda_edge_active_connections gauge\nlambda_edge_active_connections{%s} %d\n", lbl, e.activeConns.Load())
	fmt.Fprintf(w, "# TYPE lambda_edge_cache_evictions_total counter\nlambda_edge_cache_evictions_total{%s} %d\n", lbl, st.Evictions)
	fmt.Fprintf(w, "# TYPE lambda_edge_cache_objects gauge\nlambda_edge_cache_objects{%s,tier=\"memory\"} %d\nlambda_edge_cache_objects{%s,tier=\"disk\"} %d\n", lbl, st.MemoryObjects, lbl, st.DiskObjects)
	fmt.Fprintf(w, "# TYPE lambda_edge_cache_bytes gauge\nlambda_edge_cache_bytes{%s,tier=\"memory\"} %d\nlambda_edge_cache_bytes{%s,tier=\"disk\"} %d\n", lbl, st.MemoryBytes, lbl, st.DiskBytes)
	fmt.Fprintf(w, "# TYPE lambda_edge_origin_circuit_open gauge\nlambda_edge_origin_circuit_open{%s} %d\n", lbl, e.breakers.OpenOriginsCount())
	fmt.Fprintf(w, "# TYPE lambda_edge_origin_circuit_trips_total counter\nlambda_edge_origin_circuit_trips_total{%s} %d\n", lbl, e.breakers.Trips())
	drainingVal := 0
	if e.draining.Load() {
		drainingVal = 1
	}
	fmt.Fprintf(w, "# TYPE lambda_edge_draining gauge\nlambda_edge_draining{%s} %d\n", lbl, drainingVal)
	fmt.Fprintln(w, "# TYPE lambda_edge_request_duration_seconds histogram")
	bounds := []string{"0.005", "0.01", "0.05", "0.1", "0.5", "1", "+Inf"}
	for i, le := range bounds {
		fmt.Fprintf(w, "lambda_edge_request_duration_seconds_bucket{%s,le=\"%s\"} %d\n", lbl, le, e.latBuckets[i].Load())
	}
	fmt.Fprintf(w, "lambda_edge_request_duration_seconds_sum{%s} %.6f\n", lbl, float64(e.latSumNs.Load())/1e9)
	fmt.Fprintf(w, "lambda_edge_request_duration_seconds_count{%s} %d\n", lbl, e.latCount.Load())
}
