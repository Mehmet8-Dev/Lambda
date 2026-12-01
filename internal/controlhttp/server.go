package controlhttp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/scheduler"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

// ClusterBroadcaster delivers control envelopes across all Control Plane instances.
type ClusterBroadcaster interface {
	BroadcastEnvelope(ctx context.Context, env protocol.Envelope) int
}

type Server struct {
	store               storage.Store
	policy              *authorization.Policy
	scheduler           atomic.Pointer[scheduler.Scheduler]
	broadcaster         ClusterBroadcaster
	bearerToken         string
	blockPrivateOrigins bool
}

func (s *Server) WithBlockPrivateOrigins(block bool) *Server {
	s.blockPrivateOrigins = block
	return s
}

func (s *Server) WithBearerToken(token string) *Server {
	s.bearerToken = strings.TrimSpace(token)
	return s
}

func (s *Server) SetScheduler(sched *scheduler.Scheduler) {
	s.scheduler.Store(sched)
}

func (s *Server) WithScheduler(sched *scheduler.Scheduler) *Server {
	s.SetScheduler(sched)
	return s
}

func (s *Server) getScheduler() *scheduler.Scheduler {
	return s.scheduler.Load()
}

func (s *Server) WithBroadcaster(b ClusterBroadcaster) *Server {
	s.broadcaster = b
	return s
}

func NewServer(store storage.Store, policy *authorization.Policy) *Server {
	return &Server{store: store, policy: policy}
}

func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.Handle("GET /api/v1/slaves", s.requireAuth(http.HandlerFunc(s.handleListSlaves)))
	mux.Handle("POST /api/v1/tasks", s.requireAuth(http.HandlerFunc(s.handleCreateTask)))
	mux.Handle("GET /api/v1/tasks/{id}", s.requireAuth(http.HandlerFunc(s.handleGetTask)))
	mux.Handle("POST /api/v1/shards", s.requireAuth(http.HandlerFunc(s.handleCreateShards)))
	mux.Handle("GET /api/v1/origins", s.requireAuth(http.HandlerFunc(s.handleListOrigins)))
	mux.Handle("PUT /api/v1/origins", s.requireAuth(http.HandlerFunc(s.handleUpsertOrigin)))
	mux.Handle("POST /api/v1/origins", s.requireAuth(http.HandlerFunc(s.handleUpsertOrigin)))
	mux.Handle("DELETE /api/v1/origins/{host}", s.requireAuth(http.HandlerFunc(s.handleDeleteOrigin)))
	mux.Handle("POST /api/v1/purge", s.requireAuth(http.HandlerFunc(s.handlePurge)))
	mux.Handle("GET /api/v1/security/bans", s.requireAuth(http.HandlerFunc(s.handleListSecurityBans)))
	mux.Handle("POST /api/v1/security/bans", s.requireAuth(http.HandlerFunc(s.handleSecurityBans)))
	mux.Handle("GET /api/v1/config", s.requireAuth(http.HandlerFunc(s.handleGetConfig)))
	mux.Handle("PUT /api/v1/config", s.requireAuth(http.HandlerFunc(s.handlePutConfig)))
	mux.Handle("GET /api/v1/edges", s.requireAuth(http.HandlerFunc(s.handleListEdges)))
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.bearerToken == "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "control API is not configured"})
			return
		}
		provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.bearerToken)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

type createShardsRequest struct {
	JobID      string            `json:"job_id"`
	Action     string            `json:"action"`
	Capability string            `json:"capability,omitempty"`
	Chunks     []json.RawMessage `json:"chunks"`
}

func (s *Server) handleCreateShards(w http.ResponseWriter, r *http.Request) {
	sched := s.getScheduler()
	if sched == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scheduler unavailable"})
		return
	}
	var req createShardsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	if req.JobID == "" || req.Action == "" || len(req.Chunks) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "job_id, action and non-empty chunks are required"})
		return
	}
	// Authorization is action-based. A synthetic target keeps the same allowlist
	// semantics used for single-slave task creation.
	if err := s.policy.Authorize("shard", req.Action); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	chunks := make([][]byte, len(req.Chunks))
	for i := range req.Chunks {
		chunks[i] = req.Chunks[i]
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	n, err := sched.SplitAndDispatchForCapabilities(ctx, s.store, req.JobID, req.Action, req.Capability, chunks)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"job_id": req.JobID, "tasks": n, "status": "pending"})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	if _, _, err := s.store.QueryPGStats(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "degraded", "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleListSlaves(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	slaves, err := s.store.ListAliveSlaves(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"slaves": slaves})
}

type createTaskRequest struct {
	SlaveID string          `json:"slave_id"`
	Action  string          `json:"action"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

func (s *Server) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	if req.SlaveID == "" || req.Action == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slave_id and action are required"})
		return
	}
	if err := s.policy.Authorize(req.SlaveID, req.Action); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}

	taskID := newTaskID()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.store.CreateTask(ctx, taskID, req.SlaveID, req.Action, req.Payload); err != nil {
		if errors.Is(err, storage.ErrSlaveNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": taskID, "status": "pending"})
}

func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing task id"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	task, err := s.store.GetTask(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "task not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, task)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newTaskID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "task-" + hex.EncodeToString(b[:])
}
