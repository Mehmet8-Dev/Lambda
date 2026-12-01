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
	if len(listResp.Result.Tools) != 12 {
		t.Fatalf("expected 12 MCP tools, got %d", len(listResp.Result.Tools))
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
