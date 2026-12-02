package routing

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

// EdgeTarget represents a scored, routable Edge Data Plane node.
type EdgeTarget struct {
	ID          string        `json:"id"`
	Region      string        `json:"region"`
	HTTPAddr    string        `json:"http_addr"`
	QUICAddr    string        `json:"quic_addr"`
	Healthy     bool          `json:"healthy"`
	RTT         time.Duration `json:"rtt"`
	ActiveConns int64         `json:"active_conns"`
	Score       float64       `json:"score"`
}

type subnetRule struct {
	netw   *net.IPNet
	ip     net.IP
	region string
}

// Router manages live edge inventory from Control Plane, probes data-plane RTT,
// and implements latency-, load-, and region-aware edge selection.
type Router struct {
	mu            sync.RWMutex
	edges         map[string]protocol.EdgeNodeInfo
	probes        map[string]probeState
	parsedSubnets []subnetRule

	edgeTLS    bool
	edgeClient *http.Client
	ctrlClient *http.Client
	geoip      *GeoIPResolver
	proxiesMu  sync.Mutex
	proxies    map[string]*httputil.ReverseProxy
}

type probeState struct {
	healthy bool
	rtt     time.Duration
	checked time.Time
}

type Config struct {
	EdgeTLS          bool
	EdgeClientTLS    *tls.Config
	ControlClientTLS *tls.Config
	SubnetRegions    map[string]string
	GeoIP            *GeoIPResolver
}

func NewRouter(cfg Config) *Router {
	edgeTransport := &http.Transport{
		TLSClientConfig:     cfg.EdgeClientTLS,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
	}
	ctrlClient := &http.Client{Timeout: 3 * time.Second}
	if cfg.ControlClientTLS != nil {
		ctrlClient.Transport = &http.Transport{
			TLSClientConfig:   cfg.ControlClientTLS,
			ForceAttemptHTTP2: true,
			IdleConnTimeout:   60 * time.Second,
		}
	}
	parsed := make([]subnetRule, 0, len(cfg.SubnetRegions))
	for cidrOrIP, reg := range cfg.SubnetRegions {
		key := strings.TrimSpace(cidrOrIP)
		reg = strings.TrimSpace(reg)
		if key == "" || reg == "" {
			continue
		}
		if _, netw, err := net.ParseCIDR(key); err == nil {
			parsed = append(parsed, subnetRule{netw: netw, region: reg})
		} else if ip := net.ParseIP(key); ip != nil {
			parsed = append(parsed, subnetRule{ip: ip, region: reg})
		}
	}
	return &Router{
		edges:         make(map[string]protocol.EdgeNodeInfo),
		probes:        make(map[string]probeState),
		parsedSubnets: parsed,
		edgeTLS:       cfg.EdgeTLS,
		edgeClient: &http.Client{
			Timeout:   2 * time.Second,
			Transport: edgeTransport,
		},
		ctrlClient: ctrlClient,
		geoip:      cfg.GeoIP,
		proxies:    make(map[string]*httputil.ReverseProxy),
	}
}

// UpdateEdges replaces the known edge node set (typically from Control Plane).
func (r *Router) UpdateEdges(list []protocol.EdgeNodeInfo) {
	next := make(map[string]protocol.EdgeNodeInfo, len(list))
	activeAddrs := make(map[string]struct{}, len(list))
	scheme := "http"
	if r.edgeTLS {
		scheme = "https"
	}
	for _, e := range list {
		if e.ID != "" {
			next[e.ID] = e
			if e.Telemetry.HTTPAddr != "" {
				activeAddrs[scheme+"://"+e.Telemetry.HTTPAddr] = struct{}{}
			}
		}
	}
	r.mu.Lock()
	r.edges = next
	for id := range r.probes {
		if _, ok := next[id]; !ok {
			delete(r.probes, id)
		}
	}
	r.mu.Unlock()

	r.proxiesMu.Lock()
	for k := range r.proxies {
		if _, ok := activeAddrs[k]; !ok {
			delete(r.proxies, k)
		}
	}
	r.proxiesMu.Unlock()
}

// SyncFromControlPlane fetches live edge states from Master's GET /api/v1/edges.
func (r *Router) SyncFromControlPlane(ctx context.Context, controlURL, bearerToken string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(controlURL, "/")+"/api/v1/edges", nil)
	if err != nil {
		return err
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := r.ctrlClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("control edges status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		Edges []protocol.EdgeNodeInfo `json:"edges"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return err
	}
	r.UpdateEdges(payload.Edges)
	return nil
}

// ProbeEdges checks /_lambda/health on each online edge and measures RTT.
func (r *Router) ProbeEdges(ctx context.Context) {
	r.mu.RLock()
	snapshot := make([]protocol.EdgeNodeInfo, 0, len(r.edges))
	for _, e := range r.edges {
		if e.Status == "online" && e.Telemetry.HTTPAddr != "" {
			snapshot = append(snapshot, e)
		}
	}
	r.mu.RUnlock()

	scheme := "http"
	if r.edgeTLS {
		scheme = "https"
	}

	var wg sync.WaitGroup
	for _, edge := range snapshot {
		wg.Add(1)
		go func(e protocol.EdgeNodeInfo) {
			defer wg.Done()
			reqCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cancel()
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, scheme+"://"+e.Telemetry.HTTPAddr+"/_lambda/health", nil)
			if err != nil {
				return
			}
			t0 := time.Now()
			resp, err := r.edgeClient.Do(req)
			rtt := time.Since(t0)
			healthy := err == nil && resp.StatusCode == http.StatusOK
			if resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			r.mu.Lock()
			r.probes[e.ID] = probeState{healthy: healthy, rtt: rtt, checked: time.Now()}
			r.mu.Unlock()
		}(edge)
	}
	wg.Wait()
}

// SelectEdge picks the best healthy edge considering region affinity, RTT, and active connections.
func (r *Router) SelectEdge(preferredRegion string) (EdgeTarget, bool) {
	targets := r.ListTargets()
	var best EdgeTarget
	found := false
	pref := strings.ToLower(strings.TrimSpace(preferredRegion))

	for _, t := range targets {
		if !t.Healthy || t.HTTPAddr == "" {
			continue
		}
		score := float64(t.RTT.Microseconds())/1000.0 + float64(t.ActiveConns)*2.0
		if t.RTT == 0 {
			score += 20.0
		}
		if pref != "" && strings.EqualFold(t.Region, pref) {
			score -= 10000.0
		}
		t.Score = score
		if !found || t.Score < best.Score {
			best = t
			found = true
		}
	}
	return best, found
}

// ListTargets returns all known edges with their health/probe metrics sorted by ID.
func (r *Router) ListTargets() []EdgeTarget {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]EdgeTarget, 0, len(r.edges))
	for _, e := range r.edges {
		healthy := e.Status == "online" && !e.Telemetry.Draining
		var rtt time.Duration
		if p, ok := r.probes[e.ID]; ok {
			healthy = healthy && p.healthy
			rtt = p.rtt
		}
		out = append(out, EdgeTarget{
			ID:          e.ID,
			Region:      e.Telemetry.Region,
			HTTPAddr:    e.Telemetry.HTTPAddr,
			QUICAddr:    e.Telemetry.QUICAddr,
			Healthy:     healthy,
			RTT:         rtt,
			ActiveConns: e.Telemetry.ActiveConns,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// RegionForIP determines a region from pre-parsed CIDR/IP mappings.
func (r *Router) RegionForIP(ipStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	for _, rule := range r.parsedSubnets {
		if rule.netw != nil && rule.netw.Contains(ip) {
			return rule.region
		}
		if rule.ip != nil && rule.ip.Equal(ip) {
			return rule.region
		}
	}
	if r.geoip != nil {
		return r.geoip.LookupRegion(ip)
	}
	return ""
}
