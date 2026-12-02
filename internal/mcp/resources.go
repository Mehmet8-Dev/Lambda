package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
)

type resourceDefinition struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

type promptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

type promptDefinition struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Arguments   []promptArgument `json:"arguments,omitempty"`
}

var embeddedResources = []struct {
	Def     resourceDefinition
	Content string
}{
	{
		Def: resourceDefinition{
			URI:         "lambda://skills/lambda-cdn-ops",
			Name:        "Lambda CDN Operations Runbook",
			Description: "Cluster health, Master leadership, zero-touch Edge enrollment, and graceful drain/undrain workflows",
			MimeType:    "text/markdown",
		},
		Content: `# Lambda CDN Operations Runbook
1. Check Master + PostgreSQL health with lambda_health.
2. Summarize cluster state with lambda_cluster_status and inspect Masters with lambda_list_masters.
3. Enroll a new Edge node: call lambda_create_join_token (region, max_uses, ttl_seconds) and run the returned enroll_command.
4. Perform zero-downtime maintenance: call lambda_drain_edge(edge_id, draining=true), verify traffic shifts, then undrain when done.`,
	},
	{
		Def: resourceDefinition{
			URI:         "lambda://skills/lambda-origin-caching",
			Name:        "Lambda Origin & Caching Runbook",
			Description: "OriginRule configuration, TTL/SWR, Vary headers, bypass rules, cache purge, and MISS->HIT verification",
			MimeType:    "text/markdown",
		},
		Content: `# Lambda Origin & Caching Runbook
1. Inspect existing rules with lambda_list_origins.
2. Configure caching with lambda_upsert_origin (default_ttl_seconds, stale_while_revalidate_seconds, vary_headers, ignore_query_params, bypass_cookies, bypass_path_prefixes).
3. Invalidate stale content with lambda_purge_cache (mode: exact or prefix).
4. Verify MISS -> HIT transition using lambda_verify_flow with repeat=2.`,
	},
	{
		Def: resourceDefinition{
			URI:         "lambda://skills/lambda-waf-security",
			Name:        "Lambda WAF & Security Runbook",
			Description: "Origin WAF modes, custom RE2 rules, global Edge config, IP/CIDR bans, and live WAF probing",
			MimeType:    "text/markdown",
		},
		Content: `# Lambda WAF & Security Runbook
1. Read global Edge policy with lambda_get_config and active bans with lambda_list_bans.
2. Update global WAF/rate limits/blocked User-Agents with lambda_update_config.
3. Attach per-origin RE2 custom_waf_rules and waf_mode (on/detect/off) via lambda_upsert_origin.
4. Manage cluster-wide IP/CIDR bans with lambda_ban_ip (add/remove/replace) and verify with lambda_verify_flow.`,
	},
	{
		Def: resourceDefinition{
			URI:         "lambda://skills/lambda-rbac-tokens",
			Name:        "Lambda RBAC Token Management Runbook",
			Description: "Least-privilege API token lifecycle for admin, ops, purge, and readonly roles",
			MimeType:    "text/markdown",
		},
		Content: `# Lambda RBAC Token Management Runbook
1. Audit existing tokens with lambda_list_tokens.
2. Mint scoped tokens with lambda_create_token (prefer purge or readonly for CI/CD, set ttl_seconds).
3. Revoke compromised or unused tokens immediately with lambda_revoke_token.`,
	},
	{
		Def: resourceDefinition{
			URI:         "lambda://skills/lambda-edge-diagnostics",
			Name:        "Lambda Edge Diagnostics Runbook",
			Description: "Prometheus metrics parsing, P2P cache hit ratio analysis, circuit breaker triage, and flow probing",
			MimeType:    "text/markdown",
		},
		Content: `# Lambda Edge Diagnostics Runbook
1. Inspect per-edge telemetry and cache_hit_ratio with lambda_edge_detail.
2. Parse Prometheus metrics into JSON with lambda_metrics_summary (optional prefix filter e.g. lambda_).
3. Probe live Edge/Router endpoints with lambda_verify_flow to inspect X-Cache, X-Cache-Peer, X-Lambda-Circuit, and X-Lambda-WAF-Rule.`,
	},
	{
		Def: resourceDefinition{
			URI:         "lambda://skills/lambda-task-orchestration",
			Name:        "Lambda Worker & Shard Orchestration Runbook",
			Description: "Slave node discovery, targeted task dispatch, polling, and capability-based job sharding",
			MimeType:    "text/markdown",
		},
		Content: `# Lambda Worker & Shard Orchestration Runbook
1. List alive workers and capabilities with lambda_list_slaves.
2. Dispatch a single-node task with lambda_create_task and poll with lambda_get_task.
3. Distribute parallel work across capable slaves with lambda_create_shards.`,
	},
}

func resourceCatalog() []resourceDefinition {
	out := make([]resourceDefinition, len(embeddedResources))
	for i, r := range embeddedResources {
		out[i] = r.Def
	}
	return out
}

func readResource(uri string) (string, string, bool) {
	for _, r := range embeddedResources {
		if r.Def.URI == uri {
			return r.Def.MimeType, r.Content, true
		}
	}
	return "", "", false
}

func promptCatalog() []promptDefinition {
	return []promptDefinition{
		{
			Name:        "troubleshoot-cache-miss",
			Description: "Diagnose unexpected cache MISSes for a host and URL",
			Arguments: []promptArgument{
				{Name: "host", Description: "Origin host name", Required: true},
				{Name: "url", Description: "Edge URL to probe", Required: true},
			},
		},
		{
			Name:        "waf-incident-response",
			Description: "Triage a WAF spike or malicious IP and apply cluster-wide mitigations",
			Arguments: []promptArgument{
				{Name: "ip", Description: "Suspect IP or CIDR to inspect/ban", Required: false},
				{Name: "host", Description: "Affected Origin host", Required: false},
			},
		},
		{
			Name:        "zero-downtime-edge-rollout",
			Description: "Safely drain, verify, and undrain an Edge node during maintenance",
			Arguments: []promptArgument{
				{Name: "edge_id", Description: "Target Edge ID", Required: true},
			},
		},
		{
			Name:        "mint-ci-purge-token",
			Description: "Create a least-privilege purge token for CI/CD pipelines",
			Arguments: []promptArgument{
				{Name: "name", Description: "Token name (e.g. ci-purge)", Required: true},
			},
		},
	}
}

func getPrompt(name string, rawArgs json.RawMessage) (string, string, bool) {
	var args map[string]string
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	switch name {
	case "troubleshoot-cache-miss":
		host := strings.TrimSpace(args["host"])
		u := strings.TrimSpace(args["url"])
		return "Diagnose cache misses", fmt.Sprintf(
			"1. Call lambda_list_origins and inspect the OriginRule for %q (TTL, vary_headers, bypass_cookies, bypass_path_prefixes).\n2. Call lambda_verify_flow with url=%q, host=%q, repeat=2 to observe MISS->HIT behavior.\n3. Check lambda_edge_detail and lambda_metrics_summary for cache_misses and open_circuits.",
			host, u, host,
		), true
	case "waf-incident-response":
		ip := strings.TrimSpace(args["ip"])
		host := strings.TrimSpace(args["host"])
		return "WAF incident response", fmt.Sprintf(
			"1. Call lambda_cluster_status and lambda_list_edges to check waf_blocked and top_blocked_ips.\n2. Call lambda_list_bans and lambda_get_config to review current security posture.\n3. If confirmed malicious, ban %q via lambda_ban_ip(action='add') or tighten custom_waf_rules for host %q via lambda_upsert_origin.",
			ip, host,
		), true
	case "zero-downtime-edge-rollout":
		edgeID := strings.TrimSpace(args["edge_id"])
		return "Zero-downtime Edge maintenance", fmt.Sprintf(
			"1. Call lambda_edge_detail(edge_id=%q) to record baseline state.\n2. Call lambda_drain_edge(edge_id=%q, draining=true) and verify draining=true.\n3. After maintenance, call lambda_drain_edge(edge_id=%q, draining=false) and verify with lambda_verify_flow.",
			edgeID, edgeID, edgeID,
		), true
	case "mint-ci-purge-token":
		tokName := strings.TrimSpace(args["name"])
		if tokName == "" {
			tokName = "ci-purge"
		}
		return "Mint least-privilege CI purge token", fmt.Sprintf(
			"1. Call lambda_list_tokens to verify %q does not already exist.\n2. Call lambda_create_token(name=%q, role='purge') so CI/CD only has read + purge:write scopes.",
			tokName, tokName,
		), true
	default:
		return "", "", false
	}
}
