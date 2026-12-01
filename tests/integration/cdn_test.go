package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/Mehmet8-Dev/Lambda/api/control/v1"
	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/controlhttp"
	"github.com/Mehmet8-Dev/Lambda/internal/edge"
	"github.com/Mehmet8-Dev/Lambda/internal/proxy"
	"github.com/Mehmet8-Dev/Lambda/internal/routing"
	"github.com/Mehmet8-Dev/Lambda/internal/scheduler"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

type memoryCDNStore struct {
	mu      sync.RWMutex
	slaves  map[string]storage.SlaveRecord
	peers   map[string]storage.PeerRecord
	tels    map[string]protocol.EdgeTelemetry
	origins map[string]protocol.OriginRule
	bans    []string
}

func newMemoryCDNStore() *memoryCDNStore {
	return &memoryCDNStore{
		slaves:  make(map[string]storage.SlaveRecord),
		peers:   make(map[string]storage.PeerRecord),
		tels:    make(map[string]protocol.EdgeTelemetry),
		origins: make(map[string]protocol.OriginRule),
	}
}

func (m *memoryCDNStore) Migrate(context.Context) error { return nil }
func (m *memoryCDNStore) UpsertSlave(_ context.Context, id, status string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.slaves[id] = storage.SlaveRecord{ID: id, Status: status, LastSeen: time.Now()}
	return nil
}
func (m *memoryCDNStore) UpdateHeartbeat(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.slaves[id]
	s.ID = id
	s.Status = "online"
	s.LastSeen = time.Now()
	m.slaves[id] = s
	return nil
}
func (m *memoryCDNStore) MarkOfflineStale(context.Context, time.Duration) (int64, error) {
	return 0, nil
}
func (m *memoryCDNStore) ListAliveSlaves(context.Context) ([]storage.SlaveRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]storage.SlaveRecord, 0, len(m.slaves))
	for _, s := range m.slaves {
		if s.Status == "online" {
			out = append(out, s)
		}
	}
	return out, nil
}
func (m *memoryCDNStore) ClaimPendingTasks(context.Context, int) ([]storage.TaskRecord, error) {
	return nil, nil
}
func (m *memoryCDNStore) AcknowledgeTask(context.Context, string, string) (bool, error) {
	return true, nil
}
func (m *memoryCDNStore) CompleteTask(context.Context, string, string, string, []byte) (bool, error) {
	return true, nil
}
func (m *memoryCDNStore) ReleaseTask(context.Context, string, string) error       { return nil }
func (m *memoryCDNStore) RequeueExpiredTasks(context.Context, int) (int64, error) { return 0, nil }
func (m *memoryCDNStore) UpsertPeer(_ context.Context, slaveID, addr, capabilities string) error {
	return m.UpsertEdgePeer(context.Background(), slaveID, addr, capabilities, "", "", "", "")
}
func (m *memoryCDNStore) ListPeers(context.Context) ([]storage.PeerRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]storage.PeerRecord, 0, len(m.peers))
	for id, p := range m.peers {
		if s, ok := m.slaves[id]; ok && s.Status == "online" {
			out = append(out, p)
		}
	}
	return out, nil
}
func (m *memoryCDNStore) LogAudit(context.Context, string, string, string, string) error {
	return nil
}
func (m *memoryCDNStore) QueryPGStats(context.Context) (int, int64, error) { return 1, 0, nil }
func (m *memoryCDNStore) CreateTask(context.Context, string, string, string, []byte) error {
	return nil
}
func (m *memoryCDNStore) GetTask(context.Context, string) (storage.TaskDetail, error) {
	return storage.TaskDetail{}, sql.ErrNoRows
}
func (m *memoryCDNStore) Close() error { return nil }

func (m *memoryCDNStore) UpsertOrigin(_ context.Context, rule protocol.OriginRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.origins[rule.Host] = rule
	return nil
}
func (m *memoryCDNStore) DeleteOrigin(_ context.Context, host string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.origins[host]
	delete(m.origins, host)
	return ok, nil
}
func (m *memoryCDNStore) ListOrigins(context.Context) ([]protocol.OriginRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]protocol.OriginRule, 0, len(m.origins))
	for _, r := range m.origins {
		out = append(out, r)
	}
	return out, nil
}
func (m *memoryCDNStore) UpsertEdgePeer(_ context.Context, slaveID, addr, capabilities, region, httpAddr, quicAddr, p2pAddr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers[slaveID] = storage.PeerRecord{
		SlaveID:      slaveID,
		Addr:         addr,
		Capabilities: capabilities,
		Region:       region,
		EdgeHTTPAddr: httpAddr,
		EdgeQUICAddr: quicAddr,
		EdgeP2PAddr:  p2pAddr,
		UpdatedAt:    time.Now(),
	}
	return nil
}
func (m *memoryCDNStore) UpdateEdgeTelemetry(_ context.Context, slaveID string, tel protocol.EdgeTelemetry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tels[slaveID] = tel
	return nil
}
func (m *memoryCDNStore) ListEdges(context.Context) ([]protocol.EdgeNodeInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]protocol.EdgeNodeInfo, 0, len(m.slaves))
	for id, s := range m.slaves {
		p := m.peers[id]
		tel := m.tels[id]
		if tel.Region == "" {
			tel.Region = p.Region
		}
		if tel.HTTPAddr == "" {
			tel.HTTPAddr = p.EdgeHTTPAddr
		}
		if tel.QUICAddr == "" {
			tel.QUICAddr = p.EdgeQUICAddr
		}
		if tel.P2PAddr == "" {
			tel.P2PAddr = p.EdgeP2PAddr
		}
		out = append(out, protocol.EdgeNodeInfo{
			ID:           id,
			Status:       s.Status,
			PeerAddr:     p.Addr,
			Capabilities: p.Capabilities,
			LastSeen:     s.LastSeen,
			Telemetry:    tel,
		})
	}
	return out, nil
}

func (m *memoryCDNStore) ReplaceSecurityBans(_ context.Context, ips []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bans = append([]string(nil), ips...)
	return nil
}

func (m *memoryCDNStore) ListSecurityBans(context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.bans...), nil
}

func genCDNBundleCerts(t *testing.T, edgeIDs ...string) (*x509.CertPool, *tls.Config, map[string]*tls.Config, map[string]*tls.Config) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lambda-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	sign := func(cn string, ips []net.IP) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			DNSNames:    []string{"localhost", cn, "lambda-master", "cdn.example.local"},
			IPAddresses: ips,
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	masterTLS := &tls.Config{
		Certificates: []tls.Certificate{sign("lambda-master", []net.IP{net.ParseIP("127.0.0.1")})},
		ClientCAs:    pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13,
	}
	srv := make(map[string]*tls.Config, len(edgeIDs))
	cli := make(map[string]*tls.Config, len(edgeIDs))
	for _, id := range edgeIDs {
		cert := sign(id, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.2"), net.ParseIP("127.0.0.3"), net.ParseIP("127.0.0.4")})
		srv[id] = &tls.Config{
			Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
			NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS13,
		}
		cli[id] = &tls.Config{
			Certificates: []tls.Certificate{cert}, RootCAs: pool, MinVersion: tls.VersionTLS13,
		}
	}
	return pool, masterTLS, srv, cli
}

func TestEndToEndCDNControlPlane3EdgesOriginAndRouter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Origin server
	var originHits atomic.Int32
	var version atomic.Int32
	version.Store(1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = fmt.Fprintf(w, "v%d:%s", version.Load(), r.URL.Path)
	}))
	defer origin.Close()

	// 2. Control Plane (gRPC + Control HTTP API)
	edgeSpecs := []struct {
		id     string
		region string
		ip     string
	}{
		{"edge-tr", "tr", "127.0.0.2"},
		{"edge-de", "de", "127.0.0.3"},
		{"edge-nl", "nl", "127.0.0.4"},
	}
	pool, masterTLS, edgeSrvTLS, edgeCliTLS := genCDNBundleCerts(t, "edge-tr", "edge-de", "edge-nl")

	store := newMemoryCDNStore()
	broker := connection.NewBroker()
	policy := authorization.NewPolicy("ping", protocol.ActionOriginSync, protocol.ActionPurgeCache)
	sched := scheduler.NewScheduler(broker, policy, 64, 2)
	sched.Start(ctx)
	defer sched.Stop()

	publishPeers := func() {
		peers, _ := store.ListPeers(ctx)
		raw, _ := json.Marshal(peers)
		ack := protocol.NewEnvelope(protocol.TypeAck, "master", "all", raw)
		ack.Headers = map[string]string{"event": "peer_list"}
		broker.Publish(*ack)
	}

	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(masterTLS)))
	transport.RegisterControlService(grpcSrv, &transport.MasterStreamHandler{
		Broker: broker,
		OnRecv: func(slaveID, peerAddr string, env protocol.Envelope) {
			switch env.Type {
			case protocol.TypeRegister:
				_ = store.UpsertSlave(ctx, slaveID, "online")
				_ = store.UpsertEdgePeer(ctx, slaveID, peerAddr, env.Headers["capabilities"], env.Headers["region"], env.Headers["edge_http_addr"], env.Headers["edge_quic_addr"], env.Headers["edge_p2p_addr"])
				publishPeers()
			case protocol.TypeHearthbeat:
				_ = store.UpdateHeartbeat(ctx, slaveID)
				var tel protocol.EdgeTelemetry
				if json.Unmarshal(env.Payload, &tel) == nil {
					_ = store.UpdateEdgeTelemetry(ctx, slaveID, tel)
				}
			}
		},
	})
	go func() { _ = grpcSrv.Serve(grpcLis) }()
	defer func() {
		cancel()
		grpcSrv.GracefulStop()
	}()

	ctrlMux := http.NewServeMux()
	controlhttp.NewServer(store, policy).WithBearerToken("lab-secret").WithScheduler(sched).RegisterRoutes(ctrlMux)
	ctrlSrv := httptest.NewServer(ctrlMux)
	defer ctrlSrv.Close()

	// 3. Start 3 Edge Nodes connected to Master Control Plane
	edges := make(map[string]*proxy.EdgeServer)
	for _, spec := range edgeSpecs {
		cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 2 << 20, DiskDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		pubTLS := edgeSrvTLS[spec.id].Clone()
		pubTLS.ClientAuth = tls.NoClientCert
		e := proxy.NewEdgeServer(proxy.EdgeConfig{
			ID:           spec.id,
			Region:       spec.region,
			HTTPAddr:     spec.ip + ":0",
			QUICAddr:     spec.ip + ":0",
			P2PAddr:      spec.ip + ":0",
			EnableHTTP3:  true,
			EdgeTLS:      pubTLS,
			P2PServerTLS: edgeSrvTLS[spec.id],
			P2PClientTLS: edgeCliTLS[spec.id],
		}, cs)
		if err := e.Start(); err != nil {
			t.Fatal(err)
		}
		defer func(srv *proxy.EdgeServer) { _ = srv.Shutdown(context.Background()) }(e)
		edges[spec.id] = e

		gTLS := edgeCliTLS[spec.id].Clone()
		gTLS.ServerName = "lambda-master"
		conn, err := grpc.NewClient(grpcLis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(gTLS)))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		st, err := v1.NewControlServiceClient(conn).Stream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		reg := protocol.NewEnvelope(protocol.TypeRegister, spec.id, "", nil)
		reg.Headers = map[string]string{
			"capabilities":   "origin_sync,purge_cache",
			"region":         spec.region,
			"edge_http_addr": e.HTTPAddr(),
			"edge_quic_addr": e.QUICAddr(),
			"edge_p2p_addr":  e.P2PAddr(),
		}
		if err := st.Send(transport.ToProto(reg)); err != nil {
			t.Fatal(err)
		}

		go func(edge *proxy.EdgeServer, stream v1.ControlService_StreamClient) {
			for {
				pb, err := stream.Recv()
				if err != nil {
					return
				}
				env := transport.FromProto(pb)
				switch env.Type {
				case protocol.TypeAck:
					if env.Headers["event"] == "peer_list" {
						var peers []storage.PeerRecord
						if json.Unmarshal(env.Payload, &peers) == nil {
							edge.UpdatePeers(peers)
						}
					}
				case protocol.TypeTask:
					switch env.Headers["action"] {
					case protocol.ActionOriginSync:
						var rules []protocol.OriginRule
						if json.Unmarshal(env.Payload, &rules) == nil {
							edge.UpdateOrigins(rules)
						}
					case protocol.ActionPurgeCache:
						var pr protocol.PurgeRequest
						if json.Unmarshal(env.Payload, &pr) == nil {
							edge.HandlePurge(pr)
						}
					}
				}
			}
		}(e, st)
	}

	// Wait for all 3 edges to register
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		list, _ := store.ListAliveSlaves(ctx)
		if len(list) == 3 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 4. Push Origin rule via Control HTTP API
	reqOrigin, _ := http.NewRequest(http.MethodPut, ctrlSrv.URL+"/api/v1/origins", bytes.NewBufferString(
		fmt.Sprintf(`{"host":"cdn.example.local","origin_url":%q,"default_ttl_seconds":60}`, origin.URL),
	))
	reqOrigin.Header.Set("Authorization", "Bearer lab-secret")
	respOrigin, err := http.DefaultClient.Do(reqOrigin)
	if err != nil || respOrigin.StatusCode != http.StatusOK {
		t.Fatalf("origin upsert failed: err=%v resp=%v", err, respOrigin)
	}
	respOrigin.Body.Close()

	// 5. Start Router (DNS + L7) synced from Control Plane
	routerTLS := &tls.Config{RootCAs: pool, ServerName: "cdn.example.local", MinVersion: tls.VersionTLS13}
	rtr := routing.NewRouter(routing.Config{EdgeTLS: true, EdgeClientTLS: routerTLS})
	if err := rtr.SyncFromControlPlane(ctx, ctrlSrv.URL, "lab-secret"); err != nil {
		t.Fatal(err)
	}
	rtr.ProbeEdges(ctx)

	dnsSrv := routing.NewDNSServer(rtr, "cdn.example.local", 10)
	if err := dnsSrv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dnsSrv.Shutdown(context.Background()) }()

	// Verify DNS returns 127.0.0.2 for tr.cdn.example.local
	dnsClient := new(dns.Client)
	qMsg := new(dns.Msg)
	qMsg.SetQuestion("tr.cdn.example.local.", dns.TypeA)
	dResp, _, err := dnsClient.Exchange(qMsg, dnsSrv.Addr())
	if err != nil || len(dResp.Answer) != 1 || dResp.Answer[0].(*dns.A).A.String() != "127.0.0.2" {
		t.Fatalf("expected DNS 127.0.0.2 for tr, err=%v resp=%+v", err, dResp)
	}

	// 6. Client hits L7 Router -> edge-tr -> cold MISS (1 origin hit), then edge-de -> PEER-HIT (still 1 origin hit!)
	l7Srv := httptest.NewServer(rtr.HTTPHandler("proxy"))
	defer l7Srv.Close()

	time.Sleep(50 * time.Millisecond) // allow origin_sync & peer_list to settle

	hitReq, _ := http.NewRequest(http.MethodGet, l7Srv.URL+"/hello.txt", nil)
	hitReq.Host = "cdn.example.local"
	hitReq.Header.Set("X-Client-Region", "tr")
	r1, err := http.DefaultClient.Do(hitReq)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	r1.Body.Close()
	if string(b1) != "v1:/hello.txt" || r1.Header.Get("X-Routed-Edge") != "edge-tr" {
		t.Fatalf("unexpected first response: %q headers=%v", string(b1), r1.Header)
	}

	// Second request routed to edge-de via HTTP/3 directly -> must NOT hit origin!
	h3Tr := &http3.Transport{TLSClientConfig: routerTLS}
	defer h3Tr.Close()
	h3Cli := &http.Client{Transport: h3Tr}
	h3Req, _ := http.NewRequest(http.MethodGet, "https://"+edges["edge-de"].QUICAddr()+"/hello.txt", nil)
	h3Req.Host = "cdn.example.local"
	r2, err := h3Cli.Do(h3Req)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if string(b2) != "v1:/hello.txt" || originHits.Load() != 1 {
		t.Fatalf("expected v1 with 1 origin hit across edges, got %q hits=%d xcache=%s", string(b2), originHits.Load(), r2.Header.Get("X-Cache"))
	}

	// 7. Purge via Control API and verify origin v2 is fetched cleanly!
	version.Store(2)
	purgeReq, _ := http.NewRequest(http.MethodPost, ctrlSrv.URL+"/api/v1/purge", bytes.NewBufferString(`{"host":"cdn.example.local","mode":"exact","path":"/hello.txt"}`))
	purgeReq.Header.Set("Authorization", "Bearer lab-secret")
	purgeResp, err := http.DefaultClient.Do(purgeReq)
	if err != nil || purgeResp.StatusCode != http.StatusAccepted {
		t.Fatalf("purge failed: err=%v resp=%v", err, purgeResp)
	}
	purgeResp.Body.Close()

	time.Sleep(80 * time.Millisecond)

	r3, err := http.DefaultClient.Do(hitReq)
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	if string(b3) != "v2:/hello.txt" {
		t.Fatalf("expected v2 after purge, got %q", string(b3))
	}
}

func (m *memoryCDNStore) UpsertConfig(context.Context, string, string) error { return nil }
func (m *memoryCDNStore) GetConfig(context.Context, string) (string, bool, error) {
	return "", false, nil
}

func TestEndToEndPersistentBansConfigSyncAndLateJoinEdge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	defer origin.Close()

	pool, masterTLS, edgeSrvTLS, edgeCliTLS := genCDNBundleCerts(t, "edge-1", "edge-2")
	store := newMemoryCDNStore()
	broker := connection.NewBroker()
	policy := authorization.NewPolicy(
		protocol.ActionOriginSync, protocol.ActionPurgeCache,
		protocol.ActionSecuritySync, protocol.ActionConfigSync,
	)
	sched := scheduler.NewScheduler(broker, policy, 64, 2)
	sched.Start(ctx)
	defer sched.Stop()

	grpcLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(masterTLS)))
	transport.RegisterControlService(grpcSrv, &transport.MasterStreamHandler{
		Broker:      broker,
		ShutdownCtx: ctx,
		OnRecv: func(slaveID, peerAddr string, env protocol.Envelope) {
			if env.Type == protocol.TypeRegister {
				_ = store.UpsertSlave(ctx, slaveID, "online")
				_ = store.UpsertEdgePeer(ctx, slaveID, peerAddr, "", "eu", env.Headers["edge_http_addr"], "", "")
				if origins, _ := store.ListOrigins(ctx); len(origins) > 0 {
					raw, _ := json.Marshal(origins)
					e := protocol.NewEnvelope(protocol.TypeTask, "master", "slave."+slaveID, raw)
					e.Headers = map[string]string{"action": protocol.ActionOriginSync}
					broker.Publish(*e)
				}
				if bans, _ := store.ListSecurityBans(ctx); len(bans) > 0 {
					raw, _ := json.Marshal(protocol.SecuritySyncPayload{BlockedIPs: bans})
					e := protocol.NewEnvelope(protocol.TypeTask, "master", "slave."+slaveID, raw)
					e.Headers = map[string]string{"action": protocol.ActionSecuritySync}
					broker.Publish(*e)
				}
			}
		},
	})
	go func() { _ = grpcSrv.Serve(grpcLis) }()
	defer grpcSrv.Stop()

	ctrlMux := http.NewServeMux()
	controlhttp.NewServer(store, policy).WithBearerToken("secret").WithScheduler(sched).RegisterRoutes(ctrlMux)
	ctrlSrv := httptest.NewServer(ctrlMux)
	defer ctrlSrv.Close()

	startEdge := func(id string) *proxy.EdgeServer {
		cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		pubTLS := edgeSrvTLS[id].Clone()
		pubTLS.ClientAuth = tls.NoClientCert
		eSrv := proxy.NewEdgeServer(proxy.EdgeConfig{
			ID:       id,
			HTTPAddr: "127.0.0.1:0",
			EdgeTLS:  pubTLS,
			Security: proxy.SecurityConfig{EnableWAF: true, TrustProxyHeaders: true, TrustedProxyCIDRs: []string{"127.0.0.1"}},
		}, cs)
		if err := eSrv.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eSrv.Shutdown(context.Background()) })

		gTLS := edgeCliTLS[id].Clone()
		gTLS.ServerName = "lambda-master"
		conn, err := grpc.NewClient(grpcLis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(gTLS)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		st, err := v1.NewControlServiceClient(conn).Stream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		reg := protocol.NewEnvelope(protocol.TypeRegister, id, "", nil)
		reg.Headers = map[string]string{"edge_http_addr": eSrv.HTTPAddr()}
		_ = st.Send(transport.ToProto(reg))

		go func() {
			for {
				pb, err := st.Recv()
				if err != nil {
					return
				}
				env := transport.FromProto(pb)
				if env.Type == protocol.TypeTask {
					_ = edge.HandleAction(env.Headers["action"], env.Payload, eSrv)
				}
			}
		}()
		return eSrv
	}

	e1 := startEdge("edge-1")
	time.Sleep(50 * time.Millisecond)

	// Push origin + persistent IP ban + config_sync
	reqO, _ := http.NewRequest(http.MethodPut, ctrlSrv.URL+"/api/v1/origins", bytes.NewBufferString(fmt.Sprintf(`{"host":"cdn.example.local","origin_url":%q}`, origin.URL)))
	reqO.Header.Set("Authorization", "Bearer secret")
	respO, _ := http.DefaultClient.Do(reqO)
	respO.Body.Close()

	reqB, _ := http.NewRequest(http.MethodPost, ctrlSrv.URL+"/api/v1/security/bans", bytes.NewBufferString(`{"blocked_ips":["203.0.113.55"]}`))
	reqB.Header.Set("Authorization", "Bearer secret")
	respB, _ := http.DefaultClient.Do(reqB)
	respB.Body.Close()

	time.Sleep(80 * time.Millisecond)

	// Start late-joining edge-2 AFTER ban was created -> must inherit ban on REGISTER!
	e2 := startEdge("edge-2")
	time.Sleep(100 * time.Millisecond)

	cli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "cdn.example.local"}}}
	for _, target := range []*proxy.EdgeServer{e1, e2} {
		req, _ := http.NewRequest(http.MethodGet, "https://"+target.HTTPAddr()+"/hello", nil)
		req.Host = "cdn.example.local"
		req.Header.Set("X-Forwarded-For", "203.0.113.55")
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for banned XFF IP on %s, got %d", target.HTTPAddr(), resp.StatusCode)
		}
	}
}
