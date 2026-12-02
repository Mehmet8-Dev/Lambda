package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPStdioInitializeToolsListAndCalls(t *testing.T) {
	var lastDrainPath string
	var lastBanPayload string

	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-mcp" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/masters":
			_, _ = w.Write([]byte(`{"masters":[{"id":"m1","addr":"10.0.0.1:8443","status":"online","is_leader":true}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/edges":
			_, _ = w.Write([]byte(`{"edges":[{"id":"edge-1","status":"online","telemetry":{"region":"tr","cache_hits":90,"cache_misses":10,"open_circuits":1}}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/enrollment-tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"token":"lambda_join_abc","region":"de","max_uses":1}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/edges/"):
			lastDrainPath = r.URL.Path
			_, _ = w.Write([]byte(`{"edge_id":"edge-1","draining":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/security/bans":
			_, _ = w.Write([]byte(`{"blocked_ips":["192.0.2.1"]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/security/bans":
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			lastBanPayload = buf.String()
			_, _ = w.Write([]byte(`{"status":"synced"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ctrl.Close()

	edgeProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Cache", "HIT")
		w.Header().Set("X-Edge-ID", "edge-1")
		w.WriteHeader(http.StatusOK)
	}))
	defer edgeProbe.Close()

	srv := NewServer(ClientConfig{
		ControlURL:  ctrl.URL,
		BearerToken: "tok-mcp",
	})

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lambda_cluster_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lambda_create_join_token","arguments":{"region":"de"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lambda_drain_edge","arguments":{"edge_id":"edge-1","draining":true}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"lambda_ban_ip","arguments":{"action":"add","ips":["203.0.113.5"]}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lambda_verify_flow","arguments":{"url":"` + edgeProbe.URL + `/app.js","host":"cdn.example.local"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 JSON-RPC responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	// Verify initialize + tools/list + tool calls.
	var listResp struct {
		Result struct {
			Tools []toolDefinition `json:"tools"`
		} `json:"result"`
	}
	_ = json.Unmarshal([]byte(lines[1]), &listResp)
	if len(listResp.Result.Tools) != 25 {
		t.Fatalf("expected 25 MCP tools, got %d", len(listResp.Result.Tools))
	}

	unwrapText := func(line string) string {
		var r struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		_ = json.Unmarshal([]byte(line), &r)
		if len(r.Result.Content) == 0 {
			return ""
		}
		return r.Result.Content[0].Text
	}

	if txt := unwrapText(lines[2]); !strings.Contains(txt, `"edges_online": 1`) || !strings.Contains(txt, `"open_circuits": 1`) {
		t.Fatalf("unexpected cluster_status response: %s", txt)
	}
	if txt := unwrapText(lines[3]); !strings.Contains(txt, "lambda_join_abc") || !strings.Contains(txt, "enroll_command") {
		t.Fatalf("unexpected create_join_token response: %s", txt)
	}
	if lastDrainPath != "/api/v1/edges/edge-1/drain" {
		t.Fatalf("expected drain path, got %q", lastDrainPath)
	}
	if !strings.Contains(lastBanPayload, "192.0.2.1") || !strings.Contains(lastBanPayload, "203.0.113.5") {
		t.Fatalf("expected merged ban payload, got %s", lastBanPayload)
	}
	if txt := unwrapText(lines[6]); !strings.Contains(txt, `"x_cache": "HIT"`) {
		t.Fatalf("expected verify_flow HIT, got %s", txt)
	}

	if snip := ClientSnippet("codex", "/usr/local/bin/lambda-mcp", ctrl.URL, "/etc/lambda/token"); !strings.Contains(snip, "[mcp_servers.lambda-cdn]") {
		t.Fatalf("unexpected codex snippet: %s", snip)
	}
}

func TestMCPExtendedToolsResourcesAndPrompts(t *testing.T) {
	var reqCount int
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/config":
			_, _ = w.Write([]byte(`{"enable_waf":true,"rate_limit_rps":100}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/config":
			_, _ = w.Write([]byte(`{"status":"synced","delivered":2}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/security/bans":
			_, _ = w.Write([]byte(`{"blocked_ips":["198.51.100.1"]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tokens":
			_, _ = w.Write([]byte(`{"tokens":[{"name":"ci-purge","role":"purge"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tokens":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"name":"ci-purge","role":"purge","token":"lambda_tok_123"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/tokens/ci-purge":
			_, _ = w.Write([]byte(`{"status":"revoked"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/slaves":
			_, _ = w.Write([]byte(`{"slaves":[{"id":"slave-1","capabilities":"gpu"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tasks":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"task-1","status":"pending"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/tasks/task-1":
			_, _ = w.Write([]byte(`{"id":"task-1","status":"done"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/shards":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"job_id":"job-1","tasks":2,"status":"pending"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/edges":
			_, _ = w.Write([]byte(`{"edges":[{"id":"edge-tr","status":"online","telemetry":{"region":"tr","cache_hits":75,"cache_misses":20,"peer_hits":5}},{"id":"edge-de","status":"online","telemetry":{"region":"de","cache_hits":10,"cache_misses":10}}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/metrics":
			_, _ = w.Write([]byte("# HELP lambda_cache_hits Total hits\nlambda_cache_hits{edge=\"tr\"} 42\ngo_goroutines 12\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ctrl.Close()

	edgeProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount++
		if reqCount == 1 {
			w.Header().Set("X-Cache", "MISS")
		} else {
			w.Header().Set("X-Cache", "HIT")
		}
		w.Header().Set("X-Edge-ID", "edge-tr")
		w.WriteHeader(http.StatusOK)
	}))
	defer edgeProbe.Close()

	srv := NewServer(ClientConfig{ControlURL: ctrl.URL, BearerToken: "tok"})
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lambda_health","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lambda_get_config","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lambda_update_config","arguments":{"enable_waf":true}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lambda_list_bans","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lambda_list_tokens","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"lambda_create_token","arguments":{"name":"ci-purge","role":"purge"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lambda_revoke_token","arguments":{"name":"ci-purge"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"lambda_list_slaves","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"lambda_create_task","arguments":{"slave_id":"slave-1","action":"sys_info"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"lambda_get_task","arguments":{"task_id":"task-1"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"lambda_create_shards","arguments":{"job_id":"job-1","action":"hash","chunks":["a","b"]}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"lambda_edge_detail","arguments":{"region":"tr"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"lambda_metrics_summary","arguments":{"prefix":"lambda_"}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"lambda_verify_flow","arguments":{"url":"` + edgeProbe.URL + `/img.png","method":"GET","repeat":2}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":16,"method":"resources/read","params":{"uri":"lambda://skills/lambda-cdn-ops"}}`,
		`{"jsonrpc":"2.0","id":17,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":18,"method":"prompts/get","params":{"name":"troubleshoot-cache-miss","arguments":{"host":"cdn.example.com","url":"https://edge.example.com/a"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 18 {
		t.Fatalf("expected 18 responses, got %d:\n%s", len(lines), out.String())
	}

	if !strings.Contains(lines[11], `\"cache_hit_ratio\": 0.8`) || strings.Contains(lines[11], "edge-de") {
		t.Fatalf("unexpected edge_detail output: %s", lines[11])
	}
	if !strings.Contains(lines[12], `\"metric_count\": 1`) || strings.Contains(lines[12], "go_goroutines") {
		t.Fatalf("unexpected metrics_summary output: %s", lines[12])
	}
	if !strings.Contains(lines[13], `\"MISS\"`) || !strings.Contains(lines[13], `\"HIT\"`) {
		t.Fatalf("unexpected verify_flow repeat output: %s", lines[13])
	}
	if !strings.Contains(lines[14], "lambda://skills/lambda-cdn-ops") {
		t.Fatalf("unexpected resources/list output: %s", lines[14])
	}
	if !strings.Contains(lines[15], "Lambda CDN Operations Runbook") {
		t.Fatalf("unexpected resources/read output: %s", lines[15])
	}
	if !strings.Contains(lines[16], "troubleshoot-cache-miss") {
		t.Fatalf("unexpected prompts/list output: %s", lines[16])
	}
	if !strings.Contains(lines[17], "cdn.example.com") {
		t.Fatalf("unexpected prompts/get output: %s", lines[17])
	}
}
