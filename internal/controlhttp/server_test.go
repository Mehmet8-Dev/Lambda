package controlhttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/scheduler"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

type mockToken struct {
	edgeHint  string
	region    string
	remaining int
	expiresAt time.Time
}

type mockStore struct {
	slaves    []storage.SlaveRecord
	tasks     map[string]storage.TaskDetail
	origins   map[string]protocol.OriginRule
	edges     []protocol.EdgeNodeInfo
	masters   []storage.MasterRecord
	tokens    map[string]*mockToken
	apiTokens map[string]*storage.APITokenRecord
	audits    []string
	bannedIPs []string
	configs   map[string]string
	pgErr     error
}

func (m *mockStore) Migrate(context.Context) error                     { return nil }
func (m *mockStore) UpsertSlave(context.Context, string, string) error { return nil }
func (m *mockStore) UpdateHeartbeat(context.Context, string) error     { return nil }
func (m *mockStore) MarkOfflineStale(context.Context, time.Duration) (int64, error) {
	return 0, nil
}
func (m *mockStore) ListAliveSlaves(context.Context) ([]storage.SlaveRecord, error) {
	return m.slaves, nil
}
func (m *mockStore) ClaimPendingTasks(context.Context, int) ([]storage.TaskRecord, error) {
	return nil, nil
}
func (m *mockStore) AcknowledgeTask(context.Context, string, string) (bool, error) { return true, nil }
func (m *mockStore) CompleteTask(context.Context, string, string, string, []byte) (bool, error) {
	return true, nil
}
func (m *mockStore) ReleaseTask(context.Context, string, string) error        { return nil }
func (m *mockStore) RequeueExpiredTasks(context.Context, int) (int64, error)  { return 0, nil }
func (m *mockStore) UpsertPeer(context.Context, string, string, string) error { return nil }
func (m *mockStore) ListPeers(context.Context) ([]storage.PeerRecord, error)  { return nil, nil }
func (m *mockStore) LogAudit(_ context.Context, actor, action, status, detail string) error {
	m.audits = append(m.audits, actor+"|"+action+"|"+status+"|"+detail)
	return nil
}
func (m *mockStore) QueryPGStats(context.Context) (int, int64, error) {
	return 1, 0, m.pgErr
}
func (m *mockStore) CreateTask(_ context.Context, id, slaveID, action string, payload []byte) error {
	if slaveID == "missing-slave" {
		return storage.ErrSlaveNotFound
	}
	if m.tasks == nil {
		m.tasks = make(map[string]storage.TaskDetail)
	}
	now := time.Now().UTC()
	m.tasks[id] = storage.TaskDetail{
		ID:        id,
		SlaveID:   slaveID,
		Action:    action,
		Payload:   payload,
		Status:    "pending",
		CreatedAt: now,
		UpdatedAt: now,
	}
	return nil
}
func (m *mockStore) GetTask(_ context.Context, id string) (storage.TaskDetail, error) {
	t, ok := m.tasks[id]
	if !ok {
		return storage.TaskDetail{}, sql.ErrNoRows
	}
	return t, nil
}
func (m *mockStore) Close() error { return nil }

func (m *mockStore) UpsertOrigin(_ context.Context, rule protocol.OriginRule) error {
	if m.origins == nil {
		m.origins = make(map[string]protocol.OriginRule)
	}
	m.origins[rule.Host] = rule
	return nil
}

func (m *mockStore) DeleteOrigin(_ context.Context, host string) (bool, error) {
	if _, ok := m.origins[host]; !ok {
		return false, nil
	}
	delete(m.origins, host)
	return true, nil
}

func (m *mockStore) ListOrigins(_ context.Context) ([]protocol.OriginRule, error) {
	out := make([]protocol.OriginRule, 0, len(m.origins))
	for _, r := range m.origins {
		out = append(out, r)
	}
	return out, nil
}

func (m *mockStore) UpsertEdgePeer(context.Context, string, string, string, string, string, string, string) error {
	return nil
}

func (m *mockStore) UpdateEdgeTelemetry(context.Context, string, protocol.EdgeTelemetry) error {
	return nil
}

func (m *mockStore) ListEdges(context.Context) ([]protocol.EdgeNodeInfo, error) {
	return m.edges, nil
}

func (m *mockStore) ReplaceSecurityBans(_ context.Context, ips []string) error {
	m.bannedIPs = append([]string(nil), ips...)
	return nil
}

func (m *mockStore) ListSecurityBans(context.Context) ([]string, error) {
	return append([]string(nil), m.bannedIPs...), nil
}

func (m *mockStore) UpsertConfig(_ context.Context, key, val string) error {
	if m.configs == nil {
		m.configs = make(map[string]string)
	}
	m.configs[key] = val
	return nil
}

func (m *mockStore) GetConfig(_ context.Context, key string) (string, bool, error) {
	v, ok := m.configs[key]
	return v, ok, nil
}

func newTestMux(store storage.Store) *http.ServeMux {
	mux := http.NewServeMux()
	policy := authorization.NewPolicy("ping", "health_check", "sys_info", protocol.ActionOriginSync, protocol.ActionPurgeCache, protocol.ActionConfigSync)
	NewServer(store, policy).WithBearerToken("test-token").RegisterRoutes(mux)
	return mux
}

func authorize(req *http.Request) { req.Header.Set("Authorization", "Bearer test-token") }

func TestHealthz(t *testing.T) {
	store := &mockStore{}
	mux := newTestMux(store)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	store.pgErr = errors.New("db down")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
}

func TestAPIsRequireBearerToken(t *testing.T) {
	mux := newTestMux(&mockStore{})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/slaves", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

func TestListSlaves(t *testing.T) {
	store := &mockStore{
		slaves: []storage.SlaveRecord{{ID: "slave-01", Status: "online", LastSeen: time.Now().UTC()}},
	}
	mux := newTestMux(store)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/slaves", nil)
	authorize(req)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var body struct {
		Slaves []storage.SlaveRecord `json:"slaves"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Slaves) != 1 || body.Slaves[0].ID != "slave-01" {
		t.Fatalf("unexpected slaves: %+v", body.Slaves)
	}
}

func TestCreateAndGetTask(t *testing.T) {
	store := &mockStore{}
	mux := newTestMux(store)

	// Forbidden action
	req := httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewBufferString(`{"slave_id":"slave-01","action":"rm_rf"}`))
	authorize(req)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	// Missing fields
	req = httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewBufferString(`{"slave_id":"slave-01"}`))
	authorize(req)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}

	// Unknown slave returns 404 instead of 500
	missReq := httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewBufferString(`{"slave_id":"missing-slave","action":"sys_info"}`))
	authorize(missReq)
	missRec := httptest.NewRecorder()
	mux.ServeHTTP(missRec, missReq)
	if missRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown slave, got %d", missRec.Code)
	}

	// Valid task
	req = httptest.NewRequest(http.MethodPost, "/api/v1/tasks", bytes.NewBufferString(`{"slave_id":"slave-01","action":"sys_info"}`))
	authorize(req)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var created map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&created); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	taskID := created["id"]
	if taskID == "" {
		t.Fatalf("expected non-empty task id")
	}

	// Get created task
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/tasks/"+taskID, nil)
	authorize(getReq)
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", getRec.Code)
	}
	var detail storage.TaskDetail
	if err := json.NewDecoder(getRec.Body).Decode(&detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.ID != taskID || detail.Action != "sys_info" || detail.Status != "pending" {
		t.Fatalf("unexpected task detail: %+v", detail)
	}

	// Not found
	notFoundReq := httptest.NewRequest(http.MethodGet, "/api/v1/tasks/task-missing", nil)
	authorize(notFoundReq)
	notFoundRec := httptest.NewRecorder()
	mux.ServeHTTP(notFoundRec, notFoundReq)
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", notFoundRec.Code)
	}
}

func TestCDNOriginPurgeAndEdges(t *testing.T) {
	store := &mockStore{
		edges: []protocol.EdgeNodeInfo{{
			ID:     "edge-tr",
			Status: "online",
			Telemetry: protocol.EdgeTelemetry{
				Region:   "tr",
				HTTPAddr: "127.0.0.1:8081",
				QUICAddr: "127.0.0.1:8081",
			},
		}},
	}
	broker := connection.NewBroker()
	sess := connection.NewSession("edge-tr", 8)
	broker.Register(sess)
	defer broker.Unregister(sess)

	policy := authorization.NewPolicy("ping", protocol.ActionOriginSync, protocol.ActionPurgeCache, protocol.ActionConfigSync)
	sched := scheduler.NewScheduler(broker, policy, 16, 1)
	mux := http.NewServeMux()
	NewServer(store, policy).WithBearerToken("test-token").WithScheduler(sched).RegisterRoutes(mux)

	// Invalid waf_mode rejected with 400
	badWAF := httptest.NewRequest(http.MethodPut, "/api/v1/origins", bytes.NewBufferString(`{"host":"bad.example.local","origin_url":"http://127.0.0.1:9000","waf_mode":"invalid"}`))
	authorize(badWAF)
	badWAFRec := httptest.NewRecorder()
	mux.ServeHTTP(badWAFRec, badWAF)
	if badWAFRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid waf_mode, got %d", badWAFRec.Code)
	}

	// Upsert origin
	req := httptest.NewRequest(http.MethodPut, "/api/v1/origins", bytes.NewBufferString(`{"host":"cdn.example.local","origin_url":"http://127.0.0.1:9000","default_ttl_seconds":120}`))
	authorize(req)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on origin upsert, got %d: %s", rec.Code, rec.Body.String())
	}

	env := <-sess.SendCh
	if env.Headers["action"] != protocol.ActionOriginSync {
		t.Fatalf("expected origin_sync broadcast, got %+v", env.Headers)
	}

	// List origins
	req = httptest.NewRequest(http.MethodGet, "/api/v1/origins", nil)
	authorize(req)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on list origins, got %d", rec.Code)
	}

	// Purge
	req = httptest.NewRequest(http.MethodPost, "/api/v1/purge", bytes.NewBufferString(`{"host":"cdn.example.local","mode":"prefix","path":"/assets/"}`))
	authorize(req)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on purge, got %d: %s", rec.Code, rec.Body.String())
	}
	env = <-sess.SendCh
	if env.Headers["action"] != protocol.ActionPurgeCache {
		t.Fatalf("expected purge_cache broadcast, got %+v", env.Headers)
	}

	// List edges
	req = httptest.NewRequest(http.MethodGet, "/api/v1/edges", nil)
	authorize(req)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on list edges, got %d", rec.Code)
	}
}

type mockBroadcaster struct {
	broker *connection.Broker
}

func (b *mockBroadcaster) BroadcastEnvelope(_ context.Context, env protocol.Envelope) int {
	return b.broker.Publish(env)
}

func TestFollowerBroadcasterPurgeAndSecurityBans(t *testing.T) {
	store := &mockStore{}
	broker := connection.NewBroker()
	sess := connection.NewSession("edge-de", 8)
	broker.Register(sess)
	defer broker.Unregister(sess)

	policy := authorization.NewPolicy(protocol.ActionOriginSync, protocol.ActionPurgeCache, protocol.ActionSecuritySync, protocol.ActionConfigSync)
	mux := http.NewServeMux()
	NewServer(store, policy).
		WithBearerToken("test-token").
		WithBroadcaster(&mockBroadcaster{broker: broker}).
		RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/security/bans", bytes.NewBufferString(`{"blocked_ips":["203.0.113.9"]}`))
	authorize(req)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on security bans, got %d: %s", rec.Code, rec.Body.String())
	}
	env := <-sess.SendCh
	if env.Headers["action"] != protocol.ActionSecuritySync {
		t.Fatalf("expected security_sync action, got %+v", env.Headers)
	}

	// Verify persisted bans via GET and invalid CIDR rejection.
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/security/bans", nil)
	authorize(getReq)
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || len(store.bannedIPs) != 1 || store.bannedIPs[0] != "203.0.113.9" {
		t.Fatalf("expected persisted ban 203.0.113.9, code=%d bans=%v", getRec.Code, store.bannedIPs)
	}

	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/security/bans", bytes.NewBufferString(`{"blocked_ips":["not-an-ip"]}`))
	authorize(badReq)
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid IP/CIDR, got %d", badRec.Code)
	}

	// Verify /api/v1/config persistence + config_sync broadcast.
	cfgPut := httptest.NewRequest(http.MethodPut, "/api/v1/config", bytes.NewBufferString(`{"enable_waf":false,"max_uri_length":4096}`))
	authorize(cfgPut)
	cfgPutRec := httptest.NewRecorder()
	mux.ServeHTTP(cfgPutRec, cfgPut)
	if cfgPutRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 on config put, got %d: %s", cfgPutRec.Code, cfgPutRec.Body.String())
	}
	cfgEnv := <-sess.SendCh
	if cfgEnv.Headers["action"] != protocol.ActionConfigSync {
		t.Fatalf("expected config_sync broadcast, got %+v", cfgEnv.Headers)
	}
	cfgGet := httptest.NewRequest(http.MethodGet, "/api/v1/config", nil)
	authorize(cfgGet)
	cfgGetRec := httptest.NewRecorder()
	mux.ServeHTTP(cfgGetRec, cfgGet)
	if cfgGetRec.Code != http.StatusOK || !bytes.Contains(cfgGetRec.Body.Bytes(), []byte(`"max_uri_length":4096`)) {
		t.Fatalf("expected persisted config, code=%d body=%s", cfgGetRec.Code, cfgGetRec.Body.String())
	}
}

func TestOriginSSRFAndCustomWAFValidation(t *testing.T) {
	store := &mockStore{}
	policy := authorization.NewPolicy(protocol.ActionOriginSync)
	mux := http.NewServeMux()
	NewServer(store, policy).
		WithBearerToken("test-token").
		WithBlockPrivateOrigins(true).
		RegisterRoutes(mux)

	for _, badOrigin := range []string{
		"http://127.0.0.1:9000",
		"http://169.254.169.254/latest/meta-data",
		"https://10.20.30.40/api",
		"http://localhost:8080",
	} {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/origins", bytes.NewBufferString(`{"host":"ssrf.example.com","origin_url":"`+badOrigin+`"}`))
		authorize(req)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 SSRF rejection for %s, got %d (%s)", badOrigin, rec.Code, rec.Body.String())
		}
	}

	// Invalid custom WAF regex rejected with 400.
	badRegexReq := httptest.NewRequest(http.MethodPut, "/api/v1/origins", bytes.NewBufferString(`{"host":"pub.example.com","origin_url":"https://93.184.216.34","custom_waf_rules":[{"id":"bad","pattern":"([unclosed"}]}`))
	authorize(badRegexReq)
	badRegexRec := httptest.NewRecorder()
	mux.ServeHTTP(badRegexRec, badRegexReq)
	if badRegexRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid custom_waf_rules regex, got %d (%s)", badRegexRec.Code, badRegexRec.Body.String())
	}

	// Public IP + valid custom WAF rule accepted.
	okReq := httptest.NewRequest(http.MethodPut, "/api/v1/origins", bytes.NewBufferString(`{"host":"pub.example.com","origin_url":"https://93.184.216.34","waf_score_threshold":7,"custom_waf_rules":[{"id":"custom-block","pattern":"evil-token","score":4}]}`))
	authorize(okReq)
	okRec := httptest.NewRecorder()
	mux.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on public origin, got %d (%s)", okRec.Code, okRec.Body.String())
	}
}

func (m *mockStore) ListMasters(context.Context) ([]storage.MasterRecord, error) {
	return m.masters, nil
}

func (m *mockStore) CreateEnrollmentToken(_ context.Context, tokenHash, edgeIDHint, region string, maxUses int, expiresAt time.Time) error {
	if m.tokens == nil {
		m.tokens = make(map[string]*mockToken)
	}
	m.tokens[tokenHash] = &mockToken{
		edgeHint:  edgeIDHint,
		region:    region,
		remaining: maxUses,
		expiresAt: expiresAt,
	}
	return nil
}

func (m *mockStore) ConsumeEnrollmentToken(_ context.Context, tokenHash, edgeID string) (string, bool, error) {
	t, ok := m.tokens[tokenHash]
	if !ok || t.remaining <= 0 || time.Now().After(t.expiresAt) {
		return "", false, nil
	}
	if t.edgeHint != "" && t.edgeHint != edgeID {
		return "", false, nil
	}
	t.remaining--
	return t.region, true, nil
}

func (m *mockStore) SetSlaveDraining(_ context.Context, slaveID string, draining bool) (bool, error) {
	for i := range m.edges {
		if m.edges[i].ID == slaveID {
			if draining {
				m.edges[i].Status = "draining"
			} else {
				m.edges[i].Status = "online"
			}
			return true, nil
		}
	}
	return false, nil
}

func TestEnrollmentTokensEnrollMastersAndDrain(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lambda-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	store := &mockStore{
		masters: []storage.MasterRecord{
			{ID: "master-01", Addr: "10.0.0.1:8443", Status: "online", IsLeader: true},
			{ID: "master-02", Addr: "10.0.0.2:8443", Status: "online", IsLeader: false},
		},
		edges: []protocol.EdgeNodeInfo{
			{ID: "edge-01", Status: "online"},
		},
	}
	broker := connection.NewBroker()
	sess := connection.NewSession("edge-01", 8)
	broker.Register(sess)
	defer broker.Unregister(sess)

	policy := authorization.NewPolicy(protocol.ActionDrainEdge)
	mux := http.NewServeMux()
	NewServer(store, policy).
		WithBearerToken("test-token").
		WithBroadcaster(&mockBroadcaster{broker: broker}).
		WithEnrollmentCA(caCert, caKey, caPEM).
		RegisterRoutes(mux)

	// 1. GET /api/v1/masters
	mReq := httptest.NewRequest(http.MethodGet, "/api/v1/masters", nil)
	authorize(mReq)
	mRec := httptest.NewRecorder()
	mux.ServeHTTP(mRec, mReq)
	if mRec.Code != http.StatusOK || !bytes.Contains(mRec.Body.Bytes(), []byte("master-02")) {
		t.Fatalf("expected 200 with masters list, code=%d body=%s", mRec.Code, mRec.Body.String())
	}

	// 2. POST /api/v1/enrollment-tokens -> mint single-use join token
	tokReq := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment-tokens", bytes.NewBufferString(`{"region":"nl","max_uses":1,"ttl_seconds":300}`))
	authorize(tokReq)
	tokRec := httptest.NewRecorder()
	mux.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating enrollment token, got %d (%s)", tokRec.Code, tokRec.Body.String())
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokRec.Body).Decode(&tokResp)
	if tokResp.Token == "" {
		t.Fatal("expected non-empty join token")
	}

	// 3. POST /api/v1/enroll with local ECDSA CSR (no Bearer auth needed!)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "edge-nl-01"},
		DNSNames: []string{"edge-nl-01.cdn.internal"},
	}, leafKey)
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	enrollBody, _ := json.Marshal(map[string]string{
		"token":   tokResp.Token,
		"edge_id": "edge-nl-01",
		"csr_pem": csrPEM,
	})
	eReq := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(enrollBody))
	eRec := httptest.NewRecorder()
	mux.ServeHTTP(eRec, eReq)
	if eRec.Code != http.StatusOK {
		t.Fatalf("expected 200 enroll, got %d (%s)", eRec.Code, eRec.Body.String())
	}
	var eResp struct {
		EdgeID  string                    `json:"edge_id"`
		Region  string                    `json:"region"`
		CertPEM string                    `json:"cert_pem"`
		CAPEM   string                    `json:"ca_pem"`
		Masters []protocol.MasterNodeInfo `json:"masters"`
	}
	_ = json.NewDecoder(eRec.Body).Decode(&eResp)
	if eResp.Region != "nl" || len(eResp.Masters) != 2 || eResp.CertPEM == "" || eResp.CAPEM == "" {
		t.Fatalf("unexpected enroll response: %+v", eResp)
	}
	block, _ := pem.Decode([]byte(eResp.CertPEM))
	signedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || signedCert.Subject.CommonName != "edge-nl-01" {
		t.Fatalf("expected valid signed cert for edge-nl-01, err=%v cert=%+v", err, signedCert)
	}

	// Single-use token cannot be reused.
	eReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/enroll", bytes.NewReader(enrollBody))
	eRec2 := httptest.NewRecorder()
	mux.ServeHTTP(eRec2, eReq2)
	if eRec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused single-use join token, got %d", eRec2.Code)
	}

	// 4. POST /api/v1/edges/{id}/drain + undrain
	dReq := httptest.NewRequest(http.MethodPost, "/api/v1/edges/edge-01/drain", nil)
	authorize(dReq)
	dRec := httptest.NewRecorder()
	mux.ServeHTTP(dRec, dReq)
	if dRec.Code != http.StatusOK || store.edges[0].Status != "draining" {
		t.Fatalf("expected edge-01 draining, code=%d status=%s", dRec.Code, store.edges[0].Status)
	}
	env := <-sess.SendCh
	if env.Headers["action"] != protocol.ActionDrainEdge {
		t.Fatalf("expected drain_edge broadcast, got %+v", env.Headers)
	}

	uReq := httptest.NewRequest(http.MethodPost, "/api/v1/edges/edge-01/undrain", nil)
	authorize(uReq)
	uRec := httptest.NewRecorder()
	mux.ServeHTTP(uRec, uReq)
	if uRec.Code != http.StatusOK || store.edges[0].Status != "online" {
		t.Fatalf("expected edge-01 online after undrain, code=%d status=%s", uRec.Code, store.edges[0].Status)
	}
}

func (m *mockStore) CreateAPIToken(_ context.Context, rec storage.APITokenRecord) error {
	if m.apiTokens == nil {
		m.apiTokens = make(map[string]*storage.APITokenRecord)
	}
	r := rec
	m.apiTokens[rec.TokenHash] = &r
	return nil
}

func (m *mockStore) LookupAPIToken(_ context.Context, tokenHash string) (storage.APITokenRecord, bool, error) {
	r, ok := m.apiTokens[tokenHash]
	if !ok || r.RevokedAt != nil {
		return storage.APITokenRecord{}, false, nil
	}
	if r.ExpiresAt != nil && time.Now().After(*r.ExpiresAt) {
		return storage.APITokenRecord{}, false, nil
	}
	return *r, true, nil
}

func (m *mockStore) ListAPITokens(context.Context) ([]storage.APITokenRecord, error) {
	var out []storage.APITokenRecord
	for _, r := range m.apiTokens {
		out = append(out, *r)
	}
	return out, nil
}

func (m *mockStore) RevokeAPIToken(_ context.Context, name string) (bool, error) {
	now := time.Now()
	for _, r := range m.apiTokens {
		if r.Name == name && r.RevokedAt == nil {
			r.RevokedAt = &now
			return true, nil
		}
	}
	return false, nil
}

func TestRBACScopedTokensAndAuditActor(t *testing.T) {
	store := &mockStore{}
	broker := connection.NewBroker()
	policy := authorization.NewPolicy(protocol.ActionPurgeCache, protocol.ActionOriginSync)
	mux := http.NewServeMux()
	NewServer(store, policy).
		WithBearerToken("bootstrap-secret").
		WithBroadcaster(&mockBroadcaster{broker: broker}).
		RegisterRoutes(mux)

	callAs := func(tok, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	// 1. Bootstrap admin creates purge-only and readonly tokens.
	purgeTokRec := callAs("bootstrap-secret", http.MethodPost, "/api/v1/tokens", `{"name":"ci-purge","role":"purge"}`)
	if purgeTokRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating purge token, got %d (%s)", purgeTokRec.Code, purgeTokRec.Body.String())
	}
	var purgeResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(purgeTokRec.Body).Decode(&purgeResp)

	readTokRec := callAs("bootstrap-secret", http.MethodPost, "/api/v1/tokens", `{"name":"viewer","role":"readonly"}`)
	if readTokRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 creating readonly token, got %d", readTokRec.Code)
	}
	var readResp struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(readTokRec.Body).Decode(&readResp)

	// 2. Readonly token can GET origins, cannot POST purge.
	if rec := callAs(readResp.Token, http.MethodGet, "/api/v1/origins", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected readonly GET origins 200, got %d", rec.Code)
	}
	if rec := callAs(readResp.Token, http.MethodPost, "/api/v1/purge", `{"host":"cdn.example.local","mode":"exact","path":"/"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected readonly POST purge 403, got %d", rec.Code)
	}

	// 3. Purge token can POST purge (and logs audit actor!), cannot PUT origins or manage tokens.
	if rec := callAs(purgeResp.Token, http.MethodPost, "/api/v1/purge", `{"host":"cdn.example.local","mode":"prefix","path":"/a"}`); rec.Code != http.StatusAccepted {
		t.Fatalf("expected purge token POST purge 202, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec := callAs(purgeResp.Token, http.MethodPut, "/api/v1/origins", `{"host":"cdn.example.local","origin_url":"https://93.184.216.34"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected purge token PUT origins 403, got %d", rec.Code)
	}
	if rec := callAs(purgeResp.Token, http.MethodPost, "/api/v1/tokens", `{"name":"x","role":"admin"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected purge token POST tokens 403, got %d", rec.Code)
	}
	foundActor := false
	for _, a := range store.audits {
		if bytes.Contains([]byte(a), []byte("token:ci-purge(purge)|purge_cache|ok")) {
			foundActor = true
		}
	}
	if !foundActor {
		t.Fatalf("expected audit log with token:ci-purge(purge), got %v", store.audits)
	}

	// 4. Revoking purge token returns 401 on subsequent calls.
	if rec := callAs("bootstrap-secret", http.MethodDelete, "/api/v1/tokens/ci-purge", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 revoking token, got %d", rec.Code)
	}
	if rec := callAs(purgeResp.Token, http.MethodPost, "/api/v1/purge", `{"host":"cdn.example.local","mode":"prefix","path":"/a"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after token revocation, got %d", rec.Code)
	}
}

func TestRenewCertProofOfPossession(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lambda-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	curKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	curDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "edge-rekey-1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}, caCert, &curKey.PublicKey, caKey)
	curPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: curDER}))

	newKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "edge-rekey-1"},
	}, newKey)
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	ts := time.Now().Unix()
	csrHash := sha256.Sum256([]byte(csrPEM))
	msg := fmt.Sprintf("lambda-renew:%s:%d:%s", "edge-rekey-1", ts, hex.EncodeToString(csrHash[:]))
	digest := sha256.Sum256([]byte(msg))
	sig, _ := ecdsa.SignASN1(rand.Reader, curKey, digest[:])

	mux := http.NewServeMux()
	NewServer(&mockStore{}, authorization.NewPolicy()).
		WithBearerToken("t").
		WithEnrollmentCA(caCert, caKey, caPEM).
		RegisterRoutes(mux)

	body, _ := json.Marshal(map[string]any{
		"edge_id":          "edge-rekey-1",
		"current_cert_pem": curPEM,
		"csr_pem":          csrPEM,
		"timestamp":        ts,
		"signature":        base64.StdEncoding.EncodeToString(sig),
	})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/certs/renew", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 cert renew, got %d (%s)", rec.Code, rec.Body.String())
	}
	var resp struct {
		CertPEM string `json:"cert_pem"`
	}
	_ = json.NewDecoder(rec.Body).Decode(&resp)
	blk, _ := pem.Decode([]byte(resp.CertPEM))
	renewed, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || renewed.Subject.CommonName != "edge-rekey-1" || renewed.SerialNumber.Cmp(big.NewInt(2)) == 0 {
		t.Fatalf("expected freshly signed certificate with new serial, err=%v cert=%+v", err, renewed)
	}

	// Wrong signature must be rejected with 401.
	badBody, _ := json.Marshal(map[string]any{
		"edge_id":          "edge-rekey-1",
		"current_cert_pem": curPEM,
		"csr_pem":          csrPEM,
		"timestamp":        ts,
		"signature":        base64.StdEncoding.EncodeToString([]byte("invalid-sig")),
	})
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, httptest.NewRequest(http.MethodPost, "/api/v1/certs/renew", bytes.NewReader(badBody)))
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad PoP signature, got %d", badRec.Code)
	}
}
