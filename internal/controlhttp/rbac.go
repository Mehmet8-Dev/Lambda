package controlhttp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
)

type ctxKey string

const ctxActorKey ctxKey = "lambda_audit_actor"

var roleScopes = map[string]map[string]struct{}{
	"admin": {"*": {}},
	"ops": {
		"read":           {},
		"origins:write":  {},
		"purge:write":    {},
		"security:write": {},
		"config:write":   {},
		"edges:drain":    {},
		"tasks:write":    {},
		"enroll:write":   {},
	},
	"purge": {
		"read":        {},
		"purge:write": {},
	},
	"readonly": {
		"read": {},
	},
}

func validRole(role string) bool {
	_, ok := roleScopes[strings.ToLower(strings.TrimSpace(role))]
	return ok
}

func hasScope(role, extraScopesCSV, required string) bool {
	rMap, ok := roleScopes[strings.ToLower(strings.TrimSpace(role))]
	if ok {
		if _, all := rMap["*"]; all {
			return true
		}
		if _, allowed := rMap[required]; allowed {
			return true
		}
	}
	for _, s := range strings.Split(extraScopesCSV, ",") {
		s = strings.TrimSpace(s)
		if s == "*" || s == required {
			return true
		}
	}
	return false
}

func auditActor(r *http.Request) string {
	if r != nil {
		if v, ok := r.Context().Value(ctxActorKey).(string); ok && v != "" {
			return v
		}
	}
	return "master"
}

func (s *Server) tokenStore() (storage.TokenStore, bool) {
	ts, ok := s.store.(storage.TokenStore)
	return ts, ok
}

func (s *Server) requireScope(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.bearerToken == "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "control API is not configured"})
			return
		}
		provided := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if provided == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if subtle.ConstantTimeCompare([]byte(provided), []byte(s.bearerToken)) == 1 {
			ctx := context.WithValue(r.Context(), ctxActorKey, "bootstrap-admin")
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		ts, ok := s.tokenStore()
		if !ok {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		lookupCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		rec, found, err := ts.LookupAPIToken(lookupCtx, hashJoinToken(provided))
		cancel()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token lookup error"})
			return
		}
		if !found {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if !hasScope(rec.Role, rec.Scopes, scope) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden: missing scope " + scope})
			return
		}
		actor := "token:" + rec.Name + "(" + rec.Role + ")"
		ctx := context.WithValue(r.Context(), ctxActorKey, actor)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type createAPITokenReq struct {
	Name       string `json:"name"`
	Role       string `json:"role"`
	Scopes     string `json:"scopes,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

func (s *Server) handleListAPITokens(w http.ResponseWriter, r *http.Request) {
	ts, ok := s.tokenStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "token store not supported"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	tokens, err := ts.ListAPITokens(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	ts, ok := s.tokenStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "token store not supported"})
		return
	}
	var req createAPITokenReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Role = strings.ToLower(strings.TrimSpace(req.Role))
	if req.Name == "" || !validRole(req.Role) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name and valid role (admin, ops, purge, readonly) are required"})
		return
	}

	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "random token generation failed"})
		return
	}
	plain := "lambda_tok_" + hex.EncodeToString(raw)

	var expiresAt *time.Time
	if req.TTLSeconds > 0 {
		t := time.Now().Add(time.Duration(req.TTLSeconds) * time.Second)
		expiresAt = &t
	}
	actor := auditActor(r)
	rec := storage.APITokenRecord{
		TokenHash: hashJoinToken(plain),
		Name:      req.Name,
		Role:      req.Role,
		Scopes:    strings.TrimSpace(req.Scopes),
		CreatedBy: actor,
		ExpiresAt: expiresAt,
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := ts.CreateAPIToken(ctx, rec); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	_ = s.store.LogAudit(ctx, actor, "api_token_create", "ok", req.Name+":"+req.Role)
	writeJSON(w, http.StatusCreated, map[string]any{
		"name":       req.Name,
		"role":       req.Role,
		"scopes":     rec.Scopes,
		"token":      plain,
		"expires_at": expiresAt,
	})
}

func (s *Server) handleRevokeAPIToken(w http.ResponseWriter, r *http.Request) {
	ts, ok := s.tokenStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "token store not supported"})
		return
	}
	name := strings.TrimSpace(r.PathValue("name"))
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token name is required"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	revoked, err := ts.RevokeAPIToken(ctx, name)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !revoked {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "token not found or already revoked"})
		return
	}
	_ = s.store.LogAudit(ctx, auditActor(r), "api_token_revoke", "ok", name)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "name": name})
}
