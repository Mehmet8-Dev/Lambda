package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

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
		{
			Name:        "lambda_health",
			Description: "Check Master Control Plane and PostgreSQL database health via GET /healthz",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "lambda_cluster_status",
			Description: "Summarize Control Plane Masters, Edge peers by region/status, cache hit ratio, and open circuit breakers",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "lambda_list_masters",
			Description: "List active and historical Control Plane Master instances and leadership state",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "lambda_list_edges",
			Description: "List Edge peers with status, region, HTTP/QUIC/P2P addresses, cache telemetry, draining state, and top blocked IPs",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "lambda_edge_detail",
			Description: "Inspect detailed telemetry and computed cache hit ratio for a specific Edge ID or region",
			InputSchema: objSchema(map[string]any{
				"edge_id": map[string]any{"type": "string", "description": "Filter by exact Edge ID"},
				"region":  map[string]any{"type": "string", "description": "Filter by region (e.g. tr, de, nl)"},
			}),
		},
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
		{
			Name:        "lambda_list_origins",
			Description: "List all configured Origin rules and WAF/caching policies",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "lambda_upsert_origin",
			Description: "Create or update an OriginRule with full caching, bypass, rate-limit, and custom RE2 WAF policies",
			InputSchema: objSchema(map[string]any{
				"host":                           map[string]any{"type": "string"},
				"origin_url":                     map[string]any{"type": "string"},
				"default_ttl_seconds":            map[string]any{"type": "integer"},
				"max_object_bytes":               map[string]any{"type": "integer"},
				"cacheable_methods":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"stale_while_revalidate_seconds": map[string]any{"type": "integer"},
				"ignore_query_params":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"vary_headers":                   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"bypass_cookies":                 map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"bypass_path_prefixes":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"strip_response_cookies":         map[string]any{"type": "boolean"},
				"cluster_rate_limit_rps":         map[string]any{"type": "number"},
				"rate_limit_burst":               map[string]any{"type": "integer"},
				"waf_mode":                       map[string]any{"type": "string", "enum": []string{"on", "off", "detect"}},
				"disabled_waf_rules":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"waf_inspect_body":               map[string]any{"type": "boolean"},
				"waf_score_threshold":            map[string]any{"type": "integer"},
				"custom_waf_rules": map[string]any{
					"type": "array",
					"items": objSchema(map[string]any{
						"id":      map[string]any{"type": "string"},
						"targets": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"pattern": map[string]any{"type": "string"},
						"score":   map[string]any{"type": "integer"},
					}, "id", "pattern"),
				},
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
			Name:        "lambda_get_config",
			Description: "Fetch the global Edge runtime policy (enable_waf, rate_limit_rps, rate_limit_burst, max_uri_length, blocked_user_agents)",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "lambda_update_config",
			Description: "Update and cluster-broadcast the global Edge runtime policy",
			InputSchema: objSchema(map[string]any{
				"enable_waf":          map[string]any{"type": "boolean"},
				"rate_limit_rps":      map[string]any{"type": "number"},
				"rate_limit_burst":    map[string]any{"type": "integer"},
				"max_uri_length":      map[string]any{"type": "integer"},
				"blocked_user_agents": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			}),
		},
		{
			Name:        "lambda_list_bans",
			Description: "List currently active cluster-wide IP and CIDR bans (read-only)",
			InputSchema: objSchema(map[string]any{}),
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
			Name:        "lambda_list_tokens",
			Description: "List RBAC API tokens with role, scopes, creator, and expiration",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "lambda_create_token",
			Description: "Mint a scoped RBAC API token (admin, ops, purge, readonly)",
			InputSchema: objSchema(map[string]any{
				"name":        map[string]any{"type": "string", "description": "Unique token name"},
				"role":        map[string]any{"type": "string", "enum": []string{"admin", "ops", "purge", "readonly"}},
				"scopes":      map[string]any{"type": "string", "description": "Optional comma-separated extra scopes"},
				"ttl_seconds": map[string]any{"type": "integer", "description": "Optional lifetime in seconds (0 = non-expiring)"},
			}, "name", "role"),
		},
		{
			Name:        "lambda_revoke_token",
			Description: "Revoke an RBAC API token by name",
			InputSchema: objSchema(map[string]any{
				"name": map[string]any{"type": "string", "description": "Token name to revoke"},
			}, "name"),
		},
		{
			Name:        "lambda_list_slaves",
			Description: "List alive worker/slave nodes registered with the Control Plane",
			InputSchema: objSchema(map[string]any{}),
		},
		{
			Name:        "lambda_create_task",
			Description: "Dispatch a targeted task to a specific slave node",
			InputSchema: objSchema(map[string]any{
				"slave_id": map[string]any{"type": "string"},
				"action":   map[string]any{"type": "string"},
				"payload":  map[string]any{"type": "object"},
			}, "slave_id", "action"),
		},
		{
			Name:        "lambda_get_task",
			Description: "Fetch task status and result by task ID",
			InputSchema: objSchema(map[string]any{
				"task_id": map[string]any{"type": "string"},
			}, "task_id"),
		},
		{
			Name:        "lambda_create_shards",
			Description: "Split a job into chunks and dispatch across capable slave nodes",
			InputSchema: objSchema(map[string]any{
				"job_id":     map[string]any{"type": "string"},
				"action":     map[string]any{"type": "string"},
				"capability": map[string]any{"type": "string"},
				"chunks":     map[string]any{"type": "array", "items": map[string]any{}},
			}, "job_id", "action", "chunks"),
		},
		{
			Name:        "lambda_edge_diagnostics",
			Description: "Fetch live Prometheus metrics from Master or a specific Edge metrics URL",
			InputSchema: objSchema(map[string]any{
				"metrics_url": map[string]any{"type": "string", "description": "Optional Edge metrics URL; defaults to Master /metrics"},
			}),
		},
		{
			Name:        "lambda_metrics_summary",
			Description: "Fetch and parse Prometheus /metrics into a structured JSON summary (with optional metric name prefix filter)",
			InputSchema: objSchema(map[string]any{
				"metrics_url": map[string]any{"type": "string", "description": "Optional Edge metrics URL; defaults to Master /metrics"},
				"prefix":      map[string]any{"type": "string", "description": "Optional metric name prefix filter (e.g. lambda_)"},
			}),
		},
		{
			Name:        "lambda_verify_flow",
			Description: "Send one or more HTTP(S) probes to an Edge or Router endpoint and inspect cache, routing, circuit breaker, WAF headers, and latency",
			InputSchema: objSchema(map[string]any{
				"url":     map[string]any{"type": "string", "description": "Target Edge or Router URL"},
				"method":  map[string]any{"type": "string", "description": "HTTP method (default GET)"},
				"host":    map[string]any{"type": "string", "description": "Optional Host header override"},
				"region":  map[string]any{"type": "string", "description": "Optional X-Client-Region header"},
				"headers": map[string]any{"type": "object", "description": "Optional additional HTTP headers"},
				"body":    map[string]any{"type": "string", "description": "Optional request body"},
				"repeat":  map[string]any{"type": "integer", "description": "Number of sequential probes (1-10, default 1) to observe MISS->HIT transitions"},
			}, "url"),
		},
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, bool) {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage("{}")
	}
	switch name {
	case "lambda_health":
		return s.forwardControl(ctx, http.MethodGet, "/healthz", nil)
	case "lambda_list_masters":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/masters", nil)
	case "lambda_list_edges":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/edges", nil)
	case "lambda_edge_detail":
		return s.toolEdgeDetail(ctx, rawArgs)
	case "lambda_list_origins":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/origins", nil)
	case "lambda_get_config":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/config", nil)
	case "lambda_update_config":
		return s.forwardJSONBody(ctx, http.MethodPut, "/api/v1/config", rawArgs)
	case "lambda_list_bans":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/security/bans", nil)
	case "lambda_list_tokens":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/tokens", nil)
	case "lambda_create_token":
		return s.forwardJSONBody(ctx, http.MethodPost, "/api/v1/tokens", rawArgs)
	case "lambda_revoke_token":
		var args struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Name) == "" {
			return "name is required", true
		}
		return s.forwardControl(ctx, http.MethodDelete, "/api/v1/tokens/"+url.PathEscape(strings.TrimSpace(args.Name)), nil)
	case "lambda_list_slaves":
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/slaves", nil)
	case "lambda_create_task":
		return s.forwardJSONBody(ctx, http.MethodPost, "/api/v1/tasks", rawArgs)
	case "lambda_get_task":
		var args struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.TaskID) == "" {
			return "task_id is required", true
		}
		return s.forwardControl(ctx, http.MethodGet, "/api/v1/tasks/"+url.PathEscape(strings.TrimSpace(args.TaskID)), nil)
	case "lambda_create_shards":
		return s.forwardJSONBody(ctx, http.MethodPost, "/api/v1/shards", rawArgs)
	case "lambda_cluster_status":
		return s.toolClusterStatus(ctx)
	case "lambda_create_join_token":
		return s.toolCreateJoinToken(ctx, rawArgs)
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
		return s.forwardJSONBody(ctx, http.MethodPut, "/api/v1/origins", rawArgs)
	case "lambda_delete_origin":
		var args struct {
			Host string `json:"host"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Host) == "" {
			return "host is required", true
		}
		return s.forwardControl(ctx, http.MethodDelete, "/api/v1/origins/"+url.PathEscape(args.Host), nil)
	case "lambda_purge_cache":
		return s.forwardJSONBody(ctx, http.MethodPost, "/api/v1/purge", rawArgs)
	case "lambda_ban_ip":
		return s.toolBanIP(ctx, rawArgs)
	case "lambda_edge_diagnostics":
		var args struct {
			MetricsURL string `json:"metrics_url"`
		}
		_ = json.Unmarshal(rawArgs, &args)
		raw, statusErr := s.fetchMetricsRaw(ctx, args.MetricsURL)
		return raw, statusErr
	case "lambda_metrics_summary":
		return s.toolMetricsSummary(ctx, rawArgs)
	case "lambda_verify_flow":
		return s.toolVerifyFlow(ctx, rawArgs)
	default:
		return "unknown tool: " + name, true
	}
}

func (s *Server) forwardJSONBody(ctx context.Context, method, path string, rawArgs json.RawMessage) (string, bool) {
	var args map[string]any
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return err.Error(), true
	}
	return s.forwardControl(ctx, method, path, args)
}

func (s *Server) toolCreateJoinToken(ctx context.Context, rawArgs json.RawMessage) (string, bool) {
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
}

func (s *Server) toolEdgeDetail(ctx context.Context, rawArgs json.RawMessage) (string, bool) {
	var args struct {
		EdgeID string `json:"edge_id"`
		Region string `json:"region"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return err.Error(), true
	}
	code, data, err := s.doControl(ctx, http.MethodGet, "/api/v1/edges", nil)
	if err != nil {
		return err.Error(), true
	}
	if code >= 400 {
		return string(data), true
	}
	var wrap struct {
		Edges []json.RawMessage `json:"edges"`
	}
	if err := json.Unmarshal(data, &wrap); err != nil {
		return err.Error(), true
	}

	wantID := strings.TrimSpace(args.EdgeID)
	wantRegion := strings.TrimSpace(args.Region)
	var matched []map[string]any
	for _, rawEdge := range wrap.Edges {
		var m map[string]any
		if err := json.Unmarshal(rawEdge, &m); err != nil {
			continue
		}
		id, _ := m["id"].(string)
		tel, _ := m["telemetry"].(map[string]any)
		reg, _ := tel["region"].(string)
		if wantID != "" && id != wantID {
			continue
		}
		if wantRegion != "" && !strings.EqualFold(reg, wantRegion) {
			continue
		}
		hits, _ := tel["cache_hits"].(float64)
		misses, _ := tel["cache_misses"].(float64)
		peerHits, _ := tel["peer_hits"].(float64)
		total := hits + misses + peerHits
		hitRatio := 0.0
		if total > 0 {
			hitRatio = (hits + peerHits) / total
		}
		m["cache_hit_ratio"] = hitRatio
		matched = append(matched, m)
	}
	out, _ := json.MarshalIndent(map[string]any{
		"count": len(matched),
		"edges": matched,
	}, "", "  ")
	return string(out), false
}

func (s *Server) fetchMetricsRaw(ctx context.Context, metricsURL string) (string, bool) {
	target := strings.TrimSpace(metricsURL)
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
}

func (s *Server) toolMetricsSummary(ctx context.Context, rawArgs json.RawMessage) (string, bool) {
	var args struct {
		MetricsURL string `json:"metrics_url"`
		Prefix     string `json:"prefix"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return err.Error(), true
	}
	raw, isErr := s.fetchMetricsRaw(ctx, args.MetricsURL)
	if isErr {
		return raw, true
	}

	prefix := strings.TrimSpace(args.Prefix)
	metrics := make(map[string]float64)
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		nameAndLabels := fields[0]
		baseName := nameAndLabels
		if idx := strings.IndexByte(nameAndLabels, '{'); idx >= 0 {
			baseName = nameAndLabels[:idx]
		}
		if prefix != "" && !strings.HasPrefix(baseName, prefix) {
			continue
		}
		val, err := strconv.ParseFloat(fields[len(fields)-1], 64)
		if err != nil {
			continue
		}
		metrics[nameAndLabels] = val
	}

	out, _ := json.MarshalIndent(map[string]any{
		"metric_count": len(metrics),
		"metrics":      metrics,
	}, "", "  ")
	return string(out), false
}

func (s *Server) toolVerifyFlow(ctx context.Context, rawArgs json.RawMessage) (string, bool) {
	var args struct {
		URL     string            `json:"url"`
		Method  string            `json:"method"`
		Host    string            `json:"host"`
		Region  string            `json:"region"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
		Repeat  int               `json:"repeat"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.URL) == "" {
		return "url is required", true
	}
	method := strings.ToUpper(strings.TrimSpace(args.Method))
	if method == "" {
		method = http.MethodGet
	}
	repeat := args.Repeat
	if repeat <= 0 {
		repeat = 1
	}
	if repeat > 10 {
		repeat = 10
	}

	runProbe := func() (map[string]any, error) {
		var bodyReader io.Reader
		if args.Body != "" {
			bodyReader = strings.NewReader(args.Body)
		}
		req, err := http.NewRequestWithContext(ctx, method, args.URL, bodyReader)
		if err != nil {
			return nil, err
		}
		if args.Host != "" {
			req.Host = args.Host
		}
		if args.Region != "" {
			req.Header.Set("X-Client-Region", args.Region)
		}
		for k, v := range args.Headers {
			req.Header.Set(k, v)
		}
		start := time.Now()
		resp, err := s.probeClient.Do(req)
		elapsedMS := float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))

		return map[string]any{
			"status":           resp.StatusCode,
			"latency_ms":       elapsedMS,
			"x_cache":          resp.Header.Get("X-Cache"),
			"x_cache_peer":     resp.Header.Get("X-Cache-Peer"),
			"x_edge_id":        resp.Header.Get("X-Edge-ID"),
			"x_routed_edge":    resp.Header.Get("X-Routed-Edge"),
			"x_lambda_circuit": resp.Header.Get("X-Lambda-Circuit"),
			"x_lambda_waf":     resp.Header.Get("X-Lambda-WAF-Rule"),
		}, nil
	}

	if repeat == 1 {
		res, err := runProbe()
		if err != nil {
			return err.Error(), true
		}
		out, _ := json.MarshalIndent(res, "", "  ")
		return string(out), false
	}

	attempts := make([]map[string]any, 0, repeat)
	for i := 0; i < repeat; i++ {
		res, err := runProbe()
		if err != nil {
			return err.Error(), true
		}
		res["attempt"] = i + 1
		attempts = append(attempts, res)
	}
	out, _ := json.MarshalIndent(map[string]any{
		"repeat":   repeat,
		"attempts": attempts,
	}, "", "  ")
	return string(out), false
}
