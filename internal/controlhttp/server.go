package controlhttp

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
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
	caCert              *x509.Certificate
	caKey               crypto.Signer
	caPEM               string
}

func (s *Server) WithEnrollmentCA(cert *x509.Certificate, key crypto.Signer, caPEM string) *Server {
	s.caCert = cert
	s.caKey = key
	s.caPEM = caPEM
	return s
}

func (s *Server) WithEnrollmentCAFiles(caCertFile, caKeyFile string) error {
	if strings.TrimSpace(caCertFile) == "" || strings.TrimSpace(caKeyFile) == "" {
		return nil
	}
	certPEM, err := os.ReadFile(caCertFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(caKeyFile)
	if err != nil {
		return err
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return errors.New("invalid CA private key PEM")
	}
	var signer crypto.Signer
	if k, err := x509.ParseECPrivateKey(kBlock.Bytes); err == nil {
		signer = k
	} else if kAny, err := x509.ParsePKCS8PrivateKey(kBlock.Bytes); err == nil {
		if cs, ok := kAny.(crypto.Signer); ok {
			signer = cs
		}
	} else if kRSA, err := x509.ParsePKCS1PrivateKey(kBlock.Bytes); err == nil {
		signer = kRSA
	}
	if signer == nil {
		return errors.New("unsupported CA private key format")
	}
	s.WithEnrollmentCA(cert, signer, string(certPEM))
	return nil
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
	mux.Handle("GET /api/v1/slaves", s.requireScope("read", http.HandlerFunc(s.handleListSlaves)))
	mux.Handle("POST /api/v1/tasks", s.requireScope("tasks:write", http.HandlerFunc(s.handleCreateTask)))
	mux.Handle("GET /api/v1/tasks/{id}", s.requireScope("read", http.HandlerFunc(s.handleGetTask)))
	mux.Handle("POST /api/v1/shards", s.requireScope("tasks:write", http.HandlerFunc(s.handleCreateShards)))
	mux.Handle("GET /api/v1/origins", s.requireScope("read", http.HandlerFunc(s.handleListOrigins)))
	mux.Handle("PUT /api/v1/origins", s.requireScope("origins:write", http.HandlerFunc(s.handleUpsertOrigin)))
	mux.Handle("POST /api/v1/origins", s.requireScope("origins:write", http.HandlerFunc(s.handleUpsertOrigin)))
	mux.Handle("DELETE /api/v1/origins/{host}", s.requireScope("origins:write", http.HandlerFunc(s.handleDeleteOrigin)))
	mux.Handle("POST /api/v1/purge", s.requireScope("purge:write", http.HandlerFunc(s.handlePurge)))
	mux.Handle("GET /api/v1/security/bans", s.requireScope("read", http.HandlerFunc(s.handleListSecurityBans)))
	mux.Handle("POST /api/v1/security/bans", s.requireScope("security:write", http.HandlerFunc(s.handleSecurityBans)))
	mux.Handle("GET /api/v1/config", s.requireScope("read", http.HandlerFunc(s.handleGetConfig)))
	mux.Handle("PUT /api/v1/config", s.requireScope("config:write", http.HandlerFunc(s.handlePutConfig)))
	mux.Handle("GET /api/v1/edges", s.requireScope("read", http.HandlerFunc(s.handleListEdges)))
	mux.Handle("GET /api/v1/masters", s.requireScope("read", http.HandlerFunc(s.handleListMasters)))
	mux.Handle("POST /api/v1/enrollment-tokens", s.requireScope("enroll:write", http.HandlerFunc(s.handleCreateEnrollmentToken)))
	mux.HandleFunc("POST /api/v1/enroll", s.handleEnrollEdge)
	mux.HandleFunc("POST /api/v1/certs/renew", s.handleRenewCert)
	mux.Handle("POST /api/v1/edges/{id}/drain", s.requireScope("edges:drain", http.HandlerFunc(s.handleDrainEdge(true))))
	mux.Handle("POST /api/v1/edges/{id}/undrain", s.requireScope("edges:drain", http.HandlerFunc(s.handleDrainEdge(false))))
	mux.Handle("GET /api/v1/tokens", s.requireScope("tokens:read", http.HandlerFunc(s.handleListAPITokens)))
	mux.Handle("POST /api/v1/tokens", s.requireScope("tokens:write", http.HandlerFunc(s.handleCreateAPIToken)))
	mux.Handle("DELETE /api/v1/tokens/{name}", s.requireScope("tokens:write", http.HandlerFunc(s.handleRevokeAPIToken)))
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
