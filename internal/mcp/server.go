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
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"listChanged": false},
					"prompts":   map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "lambda-cdn-mcp",
					"version": "1.1.0",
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
	case "resources/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"resources": resourceCatalog()},
		}
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.URI) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "uri is required"}}
		}
		mimeType, content, ok := readResource(p.URI)
		if !ok {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32002, Message: "resource not found: " + p.URI}}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"contents": []map[string]any{{
					"uri":      p.URI,
					"mimeType": mimeType,
					"text":     content,
				}},
			},
		}
	case "prompts/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"prompts": promptCatalog()},
		}
	case "prompts/get":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "prompt name is required"}}
		}
		desc, body, ok := getPrompt(p.Name, p.Arguments)
		if !ok {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "prompt not found: " + p.Name}}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"description": desc,
				"messages": []map[string]any{{
					"role":    "user",
					"content": map[string]any{"type": "text", "text": body},
				}},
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
