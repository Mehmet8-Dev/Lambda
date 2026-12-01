package storage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func openTestPostgres(t *testing.T) (*PostgresStore, string) {
	t.Helper()
	dsn := os.Getenv("LAMBDA_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("LAMBDA_TEST_PG_DSN not set; skipping PostgreSQL integration test")
	}
	store, err := NewPostgresStore(dsn, "")
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Clean tables for deterministic test runs.
	_, err = store.PrimaryDB().ExecContext(ctx, `TRUNCATE cluster_events, security_bans, cdn_origins, configs, audit_logs, tasks, slave_peers, slaves, masters RESTART IDENTITY CASCADE`)
	if err != nil {
		t.Fatalf("truncate: %v", err)
	}
	return store, dsn
}

func TestPostgresStoreLifecycleTasksLeadershipAndCDN(t *testing.T) {
	store, dsn := openTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Idempotent migrations
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("second migrate failed: %v", err)
	}

	// Missing slave FK maps to ErrSlaveNotFound
	if err := store.CreateTask(ctx, "task-missing", "no-such-slave", "ping", nil); !errors.Is(err, ErrSlaveNotFound) {
		t.Fatalf("expected ErrSlaveNotFound, got %v", err)
	}

	// Register slave + task lease -> ack -> complete
	if err := store.UpsertSlave(ctx, "edge-01", "online"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateTask(ctx, "task-1", "edge-01", "ping", []byte(`{"x":1}`)); err != nil {
		t.Fatal(err)
	}
	claimed, err := store.ClaimPendingTasks(ctx, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ID != "task-1" {
		t.Fatalf("unexpected claimed tasks: %+v err=%v", claimed, err)
	}
	if ok, err := store.AcknowledgeTask(ctx, "task-1", "edge-01"); err != nil || !ok {
		t.Fatalf("ack task failed: ok=%v err=%v", ok, err)
	}
	if ok, err := store.CompleteTask(ctx, "task-1", "edge-01", "completed", []byte("pong")); err != nil || !ok {
		t.Fatalf("complete task failed: ok=%v err=%v", ok, err)
	}
	detail, err := store.GetTask(ctx, "task-1")
	if err != nil || detail.Status != "completed" || string(detail.Result) != "pong" {
		t.Fatalf("unexpected task detail: %+v err=%v", detail, err)
	}

	// ReleaseTask and RequeueExpiredTasks -> dead_letter
	if err := store.CreateTask(ctx, "task-2", "edge-01", "ping", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimPendingTasks(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if err := store.ReleaseTask(ctx, "task-2", "offline"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimPendingTasks(ctx, 10); err != nil {
		t.Fatal(err)
	}
	// Force lease expiry + attempt_count=5 -> dead_letter
	if _, err := store.PrimaryDB().ExecContext(ctx, `UPDATE tasks SET attempt_count = 5, lease_until = NOW() - INTERVAL '1 minute' WHERE id = 'task-2'`); err != nil {
		t.Fatal(err)
	}
	nReq, err := store.RequeueExpiredTasks(ctx, 5)
	if err != nil || nReq != 1 {
		t.Fatalf("expected 1 dead-lettered task, got %d err=%v", nReq, err)
	}
	dlDetail, _ := store.GetTask(ctx, "task-2")
	if dlDetail.Status != "dead_letter" {
		t.Fatalf("expected dead_letter, got %q", dlDetail.Status)
	}

	// Leadership mutual exclusion across two stores
	store2, err := NewPostgresStore(dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()

	_ = store.UpsertMaster(ctx, "master-a", ":8443", "online")
	_ = store2.UpsertMaster(ctx, "master-b", ":8444", "online")
	ok1, err := store.AcquireLeadership(ctx, "master-a")
	if err != nil || !ok1 {
		t.Fatalf("master-a expected leadership, ok=%v err=%v", ok1, err)
	}
	ok2, err := store2.AcquireLeadership(ctx, "master-b")
	if err != nil || ok2 {
		t.Fatalf("master-b must not acquire leadership while master-a holds lock, ok=%v err=%v", ok2, err)
	}
	if err := store.ReleaseLeadership(ctx, "master-a"); err != nil {
		t.Fatal(err)
	}
	ok2After, err := store2.AcquireLeadership(ctx, "master-b")
	if err != nil || !ok2After {
		t.Fatalf("master-b expected leadership after release, ok=%v err=%v", ok2After, err)
	}

	// CDNStore origins, security_bans, configs, edge peers/telemetry
	rule := protocol.OriginRule{
		Host:                 "cdn.example.local",
		OriginURL:            "http://127.0.0.1:9009",
		DefaultTTLSeconds:    90,
		IgnoreQueryParams:    []string{"utm_source"},
		VaryHeaders:          []string{"Accept-Language"},
		StripResponseCookies: true,
		WAFMode:              "detect",
	}
	if err := store.UpsertOrigin(ctx, rule); err != nil {
		t.Fatal(err)
	}
	origins, err := store.ListOrigins(ctx)
	if err != nil || len(origins) != 1 || origins[0].WAFMode != "detect" {
		t.Fatalf("unexpected origins: %+v err=%v", origins, err)
	}

	if err := store.ReplaceSecurityBans(ctx, []string{"203.0.113.0/24", "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	bans, err := store.ListSecurityBans(ctx)
	if err != nil || len(bans) != 2 {
		t.Fatalf("unexpected security bans: %v err=%v", bans, err)
	}

	if err := store.UpsertConfig(ctx, "edge_global_config", `{"enable_waf":false}`); err != nil {
		t.Fatal(err)
	}
	cfgVal, found, err := store.GetConfig(ctx, "edge_global_config")
	if err != nil || !found || cfgVal != `{"enable_waf":false}` {
		t.Fatalf("unexpected config: found=%v val=%q err=%v", found, cfgVal, err)
	}

	if err := store.UpsertEdgePeer(ctx, "edge-01", "127.0.0.1:8444", "origin_sync", "tr", "127.0.0.1:8444", "127.0.0.1:8444", "127.0.0.1:9444"); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateEdgeTelemetry(ctx, "edge-01", protocol.EdgeTelemetry{CacheHits: 12, BytesServed: 4096}); err != nil {
		t.Fatal(err)
	}
	edges, err := store.ListEdges(ctx)
	if err != nil || len(edges) != 1 || edges[0].Telemetry.CacheHits != 12 {
		t.Fatalf("unexpected edges: %+v err=%v", edges, err)
	}

	// ListMasters, EnrollmentToken lifecycle, and SetSlaveDraining preservation across heartbeats
	masters, err := store.ListMasters(ctx)
	if err != nil || len(masters) != 2 || !masters[0].IsLeader || masters[0].ID != "master-b" {
		t.Fatalf("unexpected masters: %+v err=%v", masters, err)
	}
	if err := store.CreateEnrollmentToken(ctx, "hash-tok-1", "edge-new", "de", 1, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.ConsumeEnrollmentToken(ctx, "hash-tok-1", "wrong-edge"); err != nil || ok {
		t.Fatalf("expected hint mismatch rejected, ok=%v err=%v", ok, err)
	}
	if reg, ok, err := store.ConsumeEnrollmentToken(ctx, "hash-tok-1", "edge-new"); err != nil || !ok || reg != "de" {
		t.Fatalf("expected token consumed with region=de, reg=%q ok=%v err=%v", reg, ok, err)
	}
	if _, ok, err := store.ConsumeEnrollmentToken(ctx, "hash-tok-1", "edge-new"); err != nil || ok {
		t.Fatalf("expected single-use token exhausted on second consume, ok=%v err=%v", ok, err)
	}
	if ok, err := store.SetSlaveDraining(ctx, "edge-01", true); err != nil || !ok {
		t.Fatalf("SetSlaveDraining(true) failed: ok=%v err=%v", ok, err)
	}
	if err := store.UpdateHeartbeat(ctx, "edge-01"); err != nil {
		t.Fatal(err)
	}
	edgesAfterHB, err := store.ListEdges(ctx)
	if err != nil || len(edgesAfterHB) != 1 || edgesAfterHB[0].Status != "draining" {
		t.Fatalf("expected edge-01 to remain draining after heartbeat, got %+v err=%v", edgesAfterHB, err)
	}

	// RBAC API tokens lifecycle
	if err := store.CreateAPIToken(ctx, APITokenRecord{
		TokenHash: "api-hash-purge-1",
		Name:      "ci-purge",
		Role:      "purge",
		CreatedBy: "bootstrap-admin",
	}); err != nil {
		t.Fatal(err)
	}
	tok, ok, err := store.LookupAPIToken(ctx, "api-hash-purge-1")
	if err != nil || !ok || tok.Role != "purge" || tok.Name != "ci-purge" {
		t.Fatalf("LookupAPIToken failed: tok=%+v ok=%v err=%v", tok, ok, err)
	}
	if revoked, err := store.RevokeAPIToken(ctx, "ci-purge"); err != nil || !revoked {
		t.Fatalf("RevokeAPIToken failed: revoked=%v err=%v", revoked, err)
	}
	if _, ok, err := store.LookupAPIToken(ctx, "api-hash-purge-1"); err != nil || ok {
		t.Fatalf("expected revoked token rejected, ok=%v err=%v", ok, err)
	}
}

func TestClusterBusNotifyAndReconnectCatchUp(t *testing.T) {
	store, dsn := openTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	b1 := connection.NewBroker()
	b2 := connection.NewBroker()
	s2 := connection.NewSession("edge-follower", 16)
	b2.Register(s2)
	defer b2.Unregister(s2)

	bus1 := NewClusterBus(store.PrimaryDB(), dsn, "master-1", b1)
	bus2 := NewClusterBus(store.PrimaryDB(), dsn, "master-2", b2)

	loopCtx, loopCancel := context.WithCancel(ctx)
	go bus2.ListenLoop(loopCtx)
	time.Sleep(150 * time.Millisecond)

	raw, _ := json.Marshal(protocol.PurgeRequest{Host: "cdn.example.local", Mode: "exact", Path: "/a.js"})
	env := protocol.NewEnvelope(protocol.TypeTask, "master", "all", raw)
	env.Headers = map[string]string{"action": protocol.ActionPurgeCache}
	bus1.BroadcastEnvelope(ctx, *env)

	select {
	case got := <-s2.SendCh:
		if got.Headers["action"] != protocol.ActionPurgeCache {
			t.Fatalf("unexpected action: %+v", got.Headers)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ClusterBus NOTIFY propagation")
	}

	// Simulate follower disconnect -> broadcast missed event -> reconnect catchUp
	loopCancel()
	time.Sleep(100 * time.Millisecond)

	env2 := protocol.NewEnvelope(protocol.TypeTask, "master", "all", []byte(`{"blocked_ips":["192.0.2.5"]}`))
	env2.Headers = map[string]string{"action": protocol.ActionSecuritySync}
	bus1.BroadcastEnvelope(ctx, *env2)

	bus2.catchUp(ctx)
	select {
	case got2 := <-s2.SendCh:
		if got2.Headers["action"] != protocol.ActionSecuritySync {
			t.Fatalf("expected catch-up security_sync, got %+v", got2.Headers)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ClusterBus catchUp replay")
	}
}
