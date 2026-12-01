package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ClientConfig configures how the Lambda MCP server talks to Master's Control REST API.
type ClientConfig struct {
	ControlURL  string
	BearerToken string
	TLSConfig   *tls.Config
	HTTPClient  *http.Client
}

// Server implements a pure-Go stdio JSON-RPC 2.0 MCP server (2024-11-05).
type Server struct {
	controlURL  string
	bearerToken string
	httpClient  *http.Client
	probeClient *http.Client
}

// NewServer creates a Lambda MCP Server wired to the Control Plane REST API.
func NewServer(cfg ClientConfig) *Server {
	controlURL := strings.TrimRight(strings.TrimSpace(cfg.ControlURL), "/")
	if controlURL == "" {
		controlURL = "http://127.0.0.1:9090"
	}
	client := cfg.HTTPClient
	if client == nil {
		tr := &http.Transport{
			TLSClientConfig:   cfg.TLSConfig,
			ForceAttemptHTTP2: true,
		}
		client = &http.Client{Timeout: 10 * time.Second, Transport: tr}
	}
	probeTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLSConfig != nil && cfg.TLSConfig.RootCAs != nil {
		probeTLS.RootCAs = cfg.TLSConfig.RootCAs
	}
	probeClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: probeTLS,
		},
	}
	return &Server{
		controlURL:  controlURL,
		bearerToken: strings.TrimSpace(cfg.BearerToken),
		httpClient:  client,
		probeClient: probeClient,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// ServeStdio reads newline-delimited JSON-RPC 2.0 requests from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		// JSON-RPC notifications have no ID and expect no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := s.handleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "lambda-cdn-mcp",
					"version": "1.0.0",
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolCatalog()},
		}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params: " + err.Error()}}
		}
		text, isErr := s.callTool(ctx, p.Name, p.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func toolCatalog() []toolDefinition {
	return []toolDefinition{
		{Name: "lambda_cluster_status", Description: "Summarize Control Plane Masters, Edge peers by region/status, cache hit ratio, and open circuit breakers", InputSchema: objSchema(map[string]any{})},
		{Name: "lambda_list_masters", Description: "List active and historical Control Plane Master instances and leadership state", InputSchema: objSchema(map[string]any{})},
		{Name: "lambda_list_edges", Description: "List Edge peers with status, region, HTTP/QUIC/P2P addresses, cache telemetry, draining state, and top blocked IPs", InputSchema: objSchema(map[string]any{})},
		{
			Name:        "lambda_create_join_token",
			Description: "Mint a single-use or limited-use enrollment token and return a ready-to-run lambda-edge -join command",
			InputSchema: objSchema(map[string]any{
				"region":       map[string]any{"type": "string", "description": "Target region for the enrolling edge (e.g. tr, de, nl)"},
				"edge_id_hint": map[string]any{"type": "string", "description": "Optional fixed edge ID hint"},
				"max_uses":     map[string]any{"type": "integer", "description": "Maximum uses before token expires (default 1)"},
				"ttl_seconds":  map[string]any{"type": "integer", "description": "Token lifetime in seconds (default 900)"},
			}),
		},
		{
			Name:        "lambda_drain_edge",
			Description: "Place an Edge node into or out of zero-downtime drain mode",
			InputSchema: objSchema(map[string]any{
				"edge_id":  map[string]any{"type": "string", "description": "Target Edge ID"},
				"draining": map[string]any{"type": "boolean", "description": "true to drain, false to undrain"},
			}, "edge_id", "draining"),
		},
		{Name: "lambda_list_origins", Description: "List all configured Origin rules and WAF/caching policies", InputSchema: objSchema(map[string]any{})},
		{
			Name:        "lambda_upsert_origin",
			Description: "Create or update an OriginRule (host, origin_url, TTL, SWR, Vary, query stripping, WAF mode & custom rules)",
			InputSchema: objSchema(map[string]any{
				"host":                           map[string]any{"type": "string"},
				"origin_url":                     map[string]any{"type": "string"},
				"default_ttl_seconds":            map[string]any{"type": "integer"},
				"stale_while_revalidate_seconds": map[string]any{"type": "integer"},
				"vary_headers":                   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"ignore_query_params":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"waf_mode":                       map[string]any{"type": "string", "enum": []string{"on", "off", "detect"}},
				"waf_score_threshold":            map[string]any{"type": "integer"},
			}, "host", "origin_url"),
		},
		{
			Name:        "lambda_delete_origin",
			Description: "Delete an OriginRule by host",
			InputSchema: objSchema(map[string]any{"host": map[string]any{"type": "string"}}, "host"),
		},
		{
			Name:        "lambda_purge_cache",
			Description: "Invalidate cached objects cluster-wide by exact path or prefix",
			InputSchema: objSchema(map[string]any{
				"host": map[string]any{"type": "string"},
				"mode": map[string]any{"type": "string", "enum": []string{"exact", "prefix"}},
				"path": map[string]any{"type": "string"},
			}, "host", "path"),
		},
		{
			Name:        "lambda_ban_ip",
			Description: "Add, remove, or replace cluster-wide persistent IP/CIDR bans",
			InputSchema: objSchema(map[string]any{
				"action": map[string]any{"type": "string", "enum": []string{"add", "remove", "replace"}},
				"ips":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}, "ips"),
		},
		{
			Name:        "lambda_edge_diagnostics",
			Description: "Fetch live Prometheus metrics from Master or a specific Edge metrics URL",
			InputSchema: objSchema(map[string]any{
				"metrics_url": map[string]any{"type": "string", "description": "Optional Edge metrics URL; defaults to Master /metrics"},
			}),
		},
		{
			Name:        "lambda_verify_flow",
			Description: "Send an HTTP(S) probe to an Edge or Router endpoint and inspect cache, routing, circuit breaker, and WAF headers",
			InputSchema: objSchema(map[string]any{
				"url":    map[string]any{"type": "string", "description": "Target Edge or Router URL"},
				"host":   map[string]any{"type": "string", "description": "Optional Host header override"},
				"region": map[string]any{"type": "string", "description": "Optional X-Client-Region header"},
			}, "url"),
		},
	}
}

func (s *Server) doControl(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.controlURL+path, r)
	if err != nil {
		return 0, nil, err
	}
	if s.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.bearerToken)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, data, err
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, bool) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	switch name {
	case "lambda_list_masters":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/masters", nil)
	case "lambda_list_edges":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/edges", nil)
	case "lambda_list_origins":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/origins", nil)
	case "lambda_cluster_status":
		return s.toolClusterStatus(ctx)
	case "lambda_create_join_token":
		var args map[string]any
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return err.Error(), true
		}
		code, data, err := s.doControl(ctx, http.MethodPost, "/api/v1/enrollment-tokens", args)
		if err != nil {
			return err.Error(), true
		}
		if code >= 400 {
			return string(data), true
		}
		var parsed map[string]any
		_ = json.Unmarshal(data, &parsed)
		tok, _ := parsed["token"].(string)
		reg, _ := parsed["region"].(string)
		if reg == "" {
			reg = "default"
		}
		parsed["enroll_command"] = fmt.Sprintf("lambda-edge -id auto -region %s -join %s -join-token %s -edge-addr :443 -edge-p2p-addr :9443", reg, s.controlURL, tok)
		out, _ := json.MarshalIndent(parsed, "", "  ")
		return string(out), false
	case "lambda_drain_edge":
		var args struct {
			EdgeID   string `json:"edge_id"`
			Draining bool   `json:"draining"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.EdgeID) == "" {
			return "edge_id is required", true
		}
		action := "drain"
		if !args.Draining {
			action = "undrain"
		}
		return s.forwardControl(ctx, http.MethodPost, "/api/v1/edges/"+url.PathEscape(args.EdgeID)+"/"+action, nil)
	case "lambda_upsert_origin":
		var args map[string]any
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return err.Error(), true
		}
		return s.forwardControl(ctx, http.MethodPut, "/api/v1/origins", args)
	case "lambda_delete_origin":
		var args struct {
			Host string `json:"host"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Host) == "" {
			return "host is required", true
		}
		return s.forwardControl(ctx, http.MethodDelete, "/api/v1/origins/"+url.PathEscape(args.Host), nil)
	case "lambda_purge_cache":
		var args map[string]any
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return err.Error(), true
		}
		return s.forwardControl(ctx, http.MethodPost, "/api/v1/purge", args)
	case "lambda_ban_ip":
		return s.toolBanIP(ctx, rawArgs)
	case "lambda_edge_diagnostics":
		var args struct {
			MetricsURL string `json:"metrics_url"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		target := strings.TrimSpace(args.MetricsURL)
		if target == "" {
			target = s.controlURL + "/metrics"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err.Error(), true
		}
		resp, err := s.httpClient.Do(req)
		if err != nil {
			return err.Error(), true
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		return string(raw), resp.StatusCode >= 400
	case "lambda_verify_flow":
		return s.toolVerifyFlow(ctx, rawArgs)
	default:
		return "unknown tool: " + name, true
	}
}

func (s *Server) forwardControl(ctx context.Context, method, path string, body any) (string, bool) {
	code, data, err := s.doControl(ctx, method, path, body)
	if err != nil {
		return err.Error(), true
	}
	return string(data), code >= 400
}

func (s *Server) toolClusterStatus(ctx context.Context) (string, bool) {
	_, mData, mErr := s.doControl(ctx, http.MethodGet, "/api/v1/masters", nil)
	eCode, eData, eErr := s.doControl(ctx, http.MethodGet, "/api/v1/edges", nil)
	if eErr != nil {
		return eErr.Error(), true
	}
	if eCode >= 400 {
		return string(eData), true
	}
	var mastersWrap struct {
		Masters []any `json:"masters"`
	}
	if mErr == nil {
		_ = json.Unmarshal(mData, &mastersWrap)
	}
	var edgesWrap struct {
		Edges []struct {
			ID        string `json:"id"`
			Status    string `json:"status"`
			Telemetry struct {
				Region       string `json:"region"`
				CacheHits    uint64 `json:"cache_hits"`
				CacheMisses  uint64 `json:"cache_misses"`
				PeerHits     uint64 `json:"peer_hits"`
				WAFBlocked   uint64 `json:"waf_blocked"`
				Draining     bool   `json:"draining"`
				OpenCircuits int    `json:"open_circuits"`
			} `json:"telemetry"`
		} `json:"edges"`
	}
	_ = json.Unmarshal(eData, &edgesWrap)

	regions := make(map[string]int)
	var online, draining, openCircuits int
	var hits, misses, peerHits, waf uint64
	for _, e := range edgesWrap.Edges {
		if e.Status == "online" {
			online++
		}
		if e.Status == "draining" || e.Telemetry.Draining {
			draining++
		}
		if e.Telemetry.Region != "" {
			regions[e.Telemetry.Region]++
		}
		hits += e.Telemetry.CacheHits
		misses += e.Telemetry.CacheMisses
		peerHits += e.Telemetry.PeerHits
		waf += e.Telemetry.WAFBlocked
		openCircuits += e.Telemetry.OpenCircuits
	}
	summary, _ := json.MarshalIndent(map[string]any{
		"masters":        mastersWrap.Masters,
		"edges_total":    len(edgesWrap.Edges),
		"edges_online":   online,
		"edges_draining": draining,
		"regions":        regions,
		"cache_hits":     hits,
		"peer_hits":      peerHits,
		"cache_misses":   misses,
		"waf_blocked":    waf,
		"open_circuits":  openCircuits,
	}, "", "  ")
	return string(summary), false
}

func (s *Server) toolBanIP(ctx context.Context, rawArgs json.RawMessage) (string, bool) {
	var args struct {
		Action string   `json:"action"`
		IPs    []string `json:"ips"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return err.Error(), true
	}
	action := strings.ToLower(strings.TrimSpace(args.Action))
	if action == "" {
		action = "add"
	}
	next := args.IPs
	if action != "replace" {
		_, curRaw, err := s.doControl(ctx, http.MethodGet, "/api/v1/security/bans", nil)
		if err != nil {
			return err.Error(), true
		}
		var cur struct {
			BlockedIPs []string `json:"blocked_ips"`
		}
		_ = json.Unmarshal(curRaw, &cur)
		set := make(map[string]struct{}, len(cur.BlockedIPs)+len(args.IPs))
		for _, ip := range cur.BlockedIPs {
			set[ip] = struct{}{}
		}
		for _, ip := range args.IPs {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			if action == "remove" {
				delete(set, ip)
			} else {
				set[ip] = struct{}{}
			}
		}
		next = make([]string, 0, len(set))
		for ip := range set {
			next = append(next, ip)
		}
	}
	return s.forwardControl(ctx, http.MethodPost, "/api/v1/security/bans", map[string]any{"blocked_ips": next})
}

func (s *Server) toolVerifyFlow(ctx context.Context, rawArgs json.RawMessage) (string, bool) {
	var args struct {
		URL    string `json:"url"`
		Host   string `json:"host"`
		Region string `json:"region"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.URL) == "" {
		return "url is required", true
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, args.URL, nil)
	if err != nil {
		return err.Error(), true
	}
	if args.Host != "" {
		req.Host = args.Host
	}
	if args.Region != "" {
		req.Header.Set("X-Client-Region", args.Region)
	}
	resp, err := s.probeClient.Do(req)
	if err != nil {
		return err.Error(), true
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

	out, _ := json.MarshalIndent(map[string]any{
		"status":           resp.StatusCode,
		"x_cache":          resp.Header.Get("X-Cache"),
		"x_cache_peer":     resp.Header.Get("X-Cache-Peer"),
		"x_edge_id":        resp.Header.Get("X-Edge-ID"),
		"x_routed_edge":    resp.Header.Get("X-Routed-Edge"),
		"x_lambda_circuit": resp.Header.Get("X-Lambda-Circuit"),
		"x_lambda_waf":     resp.Header.Get("X-Lambda-WAF-Rule"),
	}, "", "  ")
	return string(out), false
}

// ClientSnippet returns a ready-to-paste MCP client configuration snippet.
func ClientSnippet(clientName, binPath, controlURL, tokenFile string) string {
	if binPath == "" {
		binPath = "lambda-mcp"
	}
	if controlURL == "" {
		controlURL = "http://127.0.0.1:9090"
	}
	args := []string{"-control", controlURL}
	if tokenFile != "" {
		args = append(args, "-control-token-file", tokenFile)
	}
	if strings.EqualFold(strings.TrimSpace(clientName), "codex") {
		var quoted []string
		for _, a := range args {
			quoted = append(quoted, fmt.Sprintf("%q", a))
		}
		return fmt.Sprintf("[mcp_servers.lambda-cdn]\ncommand = %q\nargs = [%s]\n", binPath, strings.Join(quoted, ", "))
	}
	payload := map[string]any{
		"mcpServers": map[string]any{
			"lambda-cdn": map[string]any{
				"command": binPath,
				"args":    args,
			},
		},
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return string(b) + "\n"
}

// ReadToken resolves an inline token, token file, or environment variable.
func ReadToken(inline, file string) (string, error) {
	if s := strings.TrimSpace(inline); s != "" {
		return s, nil
	}
	if s := strings.TrimSpace(os.Getenv("LAMBDA_CONTROL_TOKEN")); s != "" {
		return s, nil
	}
	path := strings.TrimSpace(file)
	if path == "" {
		path = strings.TrimSpace(os.Getenv("LAMBDA_CONTROL_TOKEN_FILE"))
	}
	if path == "" {
		return "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}
