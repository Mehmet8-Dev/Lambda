package controlhttp

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/netguard"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func (s *Server) cdnStore() (storage.CDNStore, bool) {
	cs, ok := s.store.(storage.CDNStore)
	return cs, ok
}

func (s *Server) handleListOrigins(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.cdnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cdn store not supported"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	origins, err := cs.ListOrigins(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"origins": origins})
}

func (s *Server) handleUpsertOrigin(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.cdnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cdn store not supported"})
		return
	}
	var req protocol.OriginRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	req.Host = strings.ToLower(strings.TrimSpace(req.Host))
	req.OriginURL = strings.TrimSpace(req.OriginURL)
	if req.Host == "" || strings.ContainsAny(req.Host, "/ \t\r\n") || req.OriginURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid host and origin_url are required"})
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.WAFMode)) {
	case "", "off", "on", "detect":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "waf_mode must be empty, off, detect, or on"})
		return
	}
	for _, r := range req.CustomWAFRules {
		if strings.TrimSpace(r.ID) == "" || r.Pattern == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "custom_waf_rules require non-empty id and pattern"})
			return
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid custom_waf_rule pattern for " + r.ID + ": " + err.Error()})
			return
		}
	}
	u, err := url.Parse(req.OriginURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "origin_url must be a valid http or https URL"})
		return
	}
	if s.blockPrivateOrigins {
		vCtx, vCancel := context.WithTimeout(r.Context(), 2*time.Second)
		vErr := netguard.ValidatePublicOriginURL(vCtx, req.OriginURL)
		vCancel()
		if vErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": vErr.Error()})
			return
		}
	}
	if req.DefaultTTLSeconds <= 0 {
		req.DefaultTTLSeconds = 60
	}
	if req.MaxObjectBytes <= 0 {
		req.MaxObjectBytes = 64 << 20
	}
	if len(req.CacheableMethods) == 0 {
		req.CacheableMethods = []string{http.MethodGet, http.MethodHead}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := cs.UpsertOrigin(ctx, req); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	delivered := s.broadcastOrigins(ctx, cs)
	_ = s.store.LogAudit(ctx, auditActor(r), "origin_upsert", "ok", req.Host+" -> "+req.OriginURL)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "synced",
		"host":      req.Host,
		"delivered": delivered,
	})
}

func (s *Server) handleDeleteOrigin(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.cdnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cdn store not supported"})
		return
	}
	host := strings.ToLower(strings.TrimSpace(r.PathValue("host")))
	if host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing host"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	deleted, err := cs.DeleteOrigin(ctx, host)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "origin not found"})
		return
	}
	delivered := s.broadcastOrigins(ctx, cs)
	_ = s.store.LogAudit(ctx, auditActor(r), "origin_delete", "ok", host)
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "host": host, "delivered": delivered})
}

func (s *Server) broadcastAction(ctx context.Context, action string, payload []byte) (int, bool) {
	if s.broadcaster != nil {
		env := protocol.NewEnvelope(protocol.TypeTask, "master", "all", payload)
		env.Headers = map[string]string{"action": action, "mode": "broadcast"}
		return s.broadcaster.BroadcastEnvelope(ctx, *env), true
	}
	if sched := s.getScheduler(); sched != nil {
		return sched.Broadcast(action, payload), true
	}
	return 0, false
}

func (s *Server) broadcastOrigins(ctx context.Context, cs storage.CDNStore) int {
	origins, err := cs.ListOrigins(ctx)
	if err != nil {
		return 0
	}
	raw, err := json.Marshal(origins)
	if err != nil {
		return 0
	}
	n, _ := s.broadcastAction(ctx, protocol.ActionOriginSync, raw)
	return n
}

func (s *Server) handlePurge(w http.ResponseWriter, r *http.Request) {
	if s.broadcaster == nil && s.getScheduler() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "broadcaster unavailable"})
		return
	}
	var req protocol.PurgeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	req.Host = strings.ToLower(strings.TrimSpace(req.Host))
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))
	if req.Mode == "" {
		req.Mode = "exact"
	}
	if req.Mode != "exact" && req.Mode != "prefix" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mode must be exact or prefix"})
		return
	}
	if req.Host == "" || req.Path == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host and path are required"})
		return
	}
	if err := s.policy.Authorize("cdn", protocol.ActionPurgeCache); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	raw, err := json.Marshal(req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	delivered, _ := s.broadcastAction(ctx, protocol.ActionPurgeCache, raw)
	_ = s.store.LogAudit(ctx, auditActor(r), protocol.ActionPurgeCache, "ok", req.Host+req.Path+" ("+req.Mode+")")
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":    "dispatched",
		"host":      req.Host,
		"mode":      req.Mode,
		"path":      req.Path,
		"delivered": delivered,
	})
}

func (s *Server) handleListSecurityBans(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.cdnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cdn store not supported"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	bans, err := cs.ListSecurityBans(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if bans == nil {
		bans = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocked_ips": bans})
}

func (s *Server) handleSecurityBans(w http.ResponseWriter, r *http.Request) {
	if s.broadcaster == nil && s.getScheduler() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "broadcaster unavailable"})
		return
	}
	var req protocol.SecuritySyncPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	cleaned := make([]string, 0, len(req.BlockedIPs))
	for _, rawIP := range req.BlockedIPs {
		entry := strings.TrimSpace(rawIP)
		if entry == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(entry); err != nil && net.ParseIP(entry) == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid IP or CIDR: " + entry})
			return
		}
		cleaned = append(cleaned, entry)
	}
	req.BlockedIPs = cleaned

	if err := s.policy.Authorize("cdn", protocol.ActionSecuritySync); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if cs, ok := s.cdnStore(); ok {
		if err := cs.ReplaceSecurityBans(ctx, req.BlockedIPs); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	raw, err := json.Marshal(req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	delivered, _ := s.broadcastAction(ctx, protocol.ActionSecuritySync, raw)
	_ = s.store.LogAudit(ctx, auditActor(r), protocol.ActionSecuritySync, "ok", strings.Join(req.BlockedIPs, ","))
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":      "synced",
		"blocked_ips": len(req.BlockedIPs),
		"delivered":   delivered,
	})
}

const edgeGlobalConfigKey = "edge_global_config"

func (s *Server) configStore() (storage.ConfigStore, bool) {
	cs, ok := s.store.(storage.ConfigStore)
	return cs, ok
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.configStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "config store not supported"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	raw, found, err := cs.GetConfig(ctx, edgeGlobalConfigKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !found || raw == "" {
		writeJSON(w, http.StatusOK, protocol.EdgeConfigPayload{})
		return
	}
	var cfg protocol.EdgeConfigPayload
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	if s.broadcaster == nil && s.getScheduler() == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "broadcaster unavailable"})
		return
	}
	var req protocol.EdgeConfigPayload
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	if err := s.policy.Authorize("cdn", protocol.ActionConfigSync); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	raw, err := json.Marshal(req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if cs, ok := s.configStore(); ok {
		if err := cs.UpsertConfig(ctx, edgeGlobalConfigKey, string(raw)); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	delivered, _ := s.broadcastAction(ctx, protocol.ActionConfigSync, raw)
	_ = s.store.LogAudit(ctx, auditActor(r), protocol.ActionConfigSync, "ok", string(raw))
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "synced", "delivered": delivered})
}

func (s *Server) handleListEdges(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.cdnStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cdn store not supported"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	edges, err := cs.ListEdges(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"edges": edges})
}
