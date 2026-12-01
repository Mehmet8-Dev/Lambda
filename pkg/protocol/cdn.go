package protocol

import "time"

// Built-in CDN control-plane actions sent inside Task envelopes.
const (
	ActionOriginSync   = "origin_sync"
	ActionPurgeCache   = "purge_cache"
	ActionConfigSync   = "config_sync"
	ActionSecuritySync = "security_sync"
	ActionMasterSync   = "master_sync"
	ActionDrainEdge    = "drain_edge"
)

// WAFRule defines a custom RE2-based WAF signature attached to an OriginRule.
type WAFRule struct {
	ID      string   `json:"id"`
	Targets []string `json:"targets,omitempty"` // "uri", "headers", "body" (empty = all inspected targets)
	Pattern string   `json:"pattern"`
	Score   int      `json:"score,omitempty"` // defaults to 5 when <= 0
}

// OriginRule defines a host-based Origin backend and its caching/security policy.
type OriginRule struct {
	Host                        string    `json:"host"`
	OriginURL                   string    `json:"origin_url"`
	DefaultTTLSeconds           int       `json:"default_ttl_seconds"`
	MaxObjectBytes              int64     `json:"max_object_bytes"`
	CacheableMethods            []string  `json:"cacheable_methods,omitempty"`
	StaleWhileRevalidateSeconds int       `json:"stale_while_revalidate_seconds,omitempty"`
	IgnoreQueryParams           []string  `json:"ignore_query_params,omitempty"`
	VaryHeaders                 []string  `json:"vary_headers,omitempty"`
	BypassCookies               []string  `json:"bypass_cookies,omitempty"`
	BypassPathPrefixes          []string  `json:"bypass_path_prefixes,omitempty"`
	StripResponseCookies        bool      `json:"strip_response_cookies,omitempty"`
	ClusterRateLimitRPS         float64   `json:"cluster_rate_limit_rps,omitempty"`
	RateLimitBurst              int       `json:"rate_limit_burst,omitempty"`
	WAFMode                     string    `json:"waf_mode,omitempty"`
	DisabledWAFRules            []string  `json:"disabled_waf_rules,omitempty"`
	WAFInspectBody              bool      `json:"waf_inspect_body,omitempty"`
	WAFScoreThreshold           int       `json:"waf_score_threshold,omitempty"`
	CustomWAFRules              []WAFRule `json:"custom_waf_rules,omitempty"`
	UpdatedAt                   time.Time `json:"updated_at,omitempty"`
}

// SecuritySyncPayload distributes dynamic cluster-wide IP/CIDR bans to Edge nodes.
type SecuritySyncPayload struct {
	BlockedIPs []string `json:"blocked_ips"`
}

// EdgeConfigPayload carries dynamic global Edge runtime policy updates pushed via config_sync.
type EdgeConfigPayload struct {
	EnableWAF         *bool    `json:"enable_waf,omitempty"`
	RateLimitRPS      *float64 `json:"rate_limit_rps,omitempty"`
	RateLimitBurst    *int     `json:"rate_limit_burst,omitempty"`
	MaxURILength      *int     `json:"max_uri_length,omitempty"`
	BlockedUserAgents []string `json:"blocked_user_agents,omitempty"`
}

// PurgeRequest instructs edge nodes to invalidate exact keys or path prefixes.
type PurgeRequest struct {
	Host string `json:"host"`
	Mode string `json:"mode"` // "exact" or "prefix"
	Path string `json:"path"`
}

// EdgeTelemetry carries live edge data-plane stats inside heartbeat envelopes.
type EdgeTelemetry struct {
	Region        string   `json:"region,omitempty"`
	HTTPAddr      string   `json:"http_addr,omitempty"`
	QUICAddr      string   `json:"quic_addr,omitempty"`
	P2PAddr       string   `json:"p2p_addr,omitempty"`
	CacheHits     uint64   `json:"cache_hits"`
	CacheMisses   uint64   `json:"cache_misses"`
	PeerHits      uint64   `json:"peer_hits"`
	RateLimited   uint64   `json:"rate_limited"`
	WAFBlocked    uint64   `json:"waf_blocked"`
	BytesServed   uint64   `json:"bytes_served"`
	OriginBytes   uint64   `json:"origin_bytes"`
	ActiveConns   int64    `json:"active_conns"`
	CacheObjects  int64    `json:"cache_objects"`
	CacheBytes    int64    `json:"cache_bytes"`
	Draining      bool     `json:"draining,omitempty"`
	OpenCircuits  int      `json:"open_circuits,omitempty"`
	CircuitTrips  uint64   `json:"circuit_trips,omitempty"`
	TopBlockedIPs []string `json:"top_blocked_ips,omitempty"`
}

// MasterNodeInfo describes an active Control Plane Master instance.
type MasterNodeInfo struct {
	ID       string    `json:"id"`
	Addr     string    `json:"addr"`
	Status   string    `json:"status"`
	IsLeader bool      `json:"is_leader"`
	LastSeen time.Time `json:"last_seen"`
}

// MasterListPayload pushes the live Master gRPC endpoints to Edge nodes for automatic failover.
type MasterListPayload struct {
	Masters []MasterNodeInfo `json:"masters"`
}

// EdgeDrainPayload instructs an Edge node to enter or leave graceful drain mode.
type EdgeDrainPayload struct {
	SlaveID  string `json:"slave_id"`
	Draining bool   `json:"draining"`
}

// EdgeNodeInfo combines membership and live CDN telemetry for control/routing APIs.
type EdgeNodeInfo struct {
	ID           string        `json:"id"`
	Status       string        `json:"status"`
	PeerAddr     string        `json:"peer_addr,omitempty"`
	Capabilities string        `json:"capabilities,omitempty"`
	LastSeen     time.Time     `json:"last_seen"`
	Telemetry    EdgeTelemetry `json:"telemetry"`
}
