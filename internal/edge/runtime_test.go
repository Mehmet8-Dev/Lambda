package edge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/internal/proxy"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func TestHandleActionCDNAndBuiltin(t *testing.T) {
	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	srv := proxy.NewEdgeServer(proxy.EdgeConfig{
		ID:     "edge-test",
		Region: "eu",
	}, cs)

	rulesPayload, _ := json.Marshal([]protocol.OriginRule{{
		Host:      "cdn.example.local",
		OriginURL: "http://127.0.0.1:9000",
	}})
	out := HandleAction(protocol.ActionOriginSync, rulesPayload, srv)
	if string(out) != `{"synced_origins":1}` {
		t.Fatalf("unexpected origin sync output: %s", out)
	}
	if !srv.HasOriginHost("cdn.example.local") {
		t.Fatal("expected edge server to register synced origin host")
	}

	bansPayload, _ := json.Marshal(protocol.SecuritySyncPayload{BlockedIPs: []string{"198.51.100.88"}})
	banOut := HandleAction(protocol.ActionSecuritySync, bansPayload, srv)
	if string(banOut) != `{"blocked_ips":1}` {
		t.Fatalf("unexpected security sync output: %s", banOut)
	}
	req := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/hello", nil)
	req.RemoteAddr = "198.51.100.88:5555"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for banned IP, got %d", rec.Code)
	}

	if string(HandleAction("ping", nil, nil)) != "pong" {
		t.Fatal("expected pong")
	}
	if got := SplitCSV(" a, , b ,c "); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("unexpected SplitCSV output: %v", got)
	}
}
