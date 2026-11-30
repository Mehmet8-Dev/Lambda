package controlhttp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
)

type mockStore struct {
	slaves []storage.SlaveRecord
	tasks  map[string]storage.TaskDetail
	pgErr  error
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
func (m *mockStore) LogAudit(context.Context, string, string, string, string) error {
	return nil
}
func (m *mockStore) QueryPGStats(context.Context) (int, int64, error) {
	return 1, 0, m.pgErr
}
func (m *mockStore) CreateTask(_ context.Context, id, slaveID, action string, payload []byte) error {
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

func newTestMux(store storage.Store) *http.ServeMux {
	mux := http.NewServeMux()
	policy := authorization.NewPolicy("ping", "health_check", "sys_info")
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
