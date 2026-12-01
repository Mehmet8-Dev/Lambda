package controlhttp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func (s *Server) clusterAdminStore() (storage.ClusterAdminStore, bool) {
	cs, ok := s.store.(storage.ClusterAdminStore)
	return cs, ok
}

func hashJoinToken(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

func (s *Server) handleListMasters(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.clusterAdminStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cluster admin store not supported"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	masters, err := cs.ListMasters(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	out := make([]protocol.MasterNodeInfo, 0, len(masters))
	for _, m := range masters {
		out = append(out, protocol.MasterNodeInfo{
			ID:       m.ID,
			Addr:     m.Addr,
			Status:   m.Status,
			IsLeader: m.IsLeader,
			LastSeen: m.LastSeen,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"masters": out})
}

type createEnrollmentTokenReq struct {
	EdgeIDHint string `json:"edge_id_hint,omitempty"`
	Region     string `json:"region,omitempty"`
	MaxUses    int    `json:"max_uses,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	cs, ok := s.clusterAdminStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cluster admin store not supported"})
		return
	}
	var req createEnrollmentTokenReq
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req)
	}
	if req.MaxUses <= 0 {
		req.MaxUses = 1
	}
	if req.TTLSeconds <= 0 {
		req.TTLSeconds = 900
	}
	if strings.TrimSpace(req.Region) == "" {
		req.Region = "default"
	}

	rawBytes := make([]byte, 24)
	if _, err := rand.Read(rawBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "random token generation failed"})
		return
	}
	plainToken := "lambda_join_" + hex.EncodeToString(rawBytes)
	expiresAt := time.Now().Add(time.Duration(req.TTLSeconds) * time.Second)

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := cs.CreateEnrollmentToken(ctx, hashJoinToken(plainToken), req.EdgeIDHint, req.Region, req.MaxUses, expiresAt); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_ = s.store.LogAudit(ctx, auditActor(r), "enrollment_token_create", "ok", req.Region)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":        plainToken,
		"edge_id_hint": req.EdgeIDHint,
		"region":       req.Region,
		"max_uses":     req.MaxUses,
		"expires_at":   expiresAt.UTC().Format(time.RFC3339),
	})
}

type enrollEdgeReq struct {
	Token  string `json:"token"`
	EdgeID string `json:"edge_id"`
	Region string `json:"region,omitempty"`
	CSRPEM string `json:"csr_pem"`
}

func (s *Server) handleEnrollEdge(w http.ResponseWriter, r *http.Request) {
	if s.caCert == nil || s.caKey == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "enrollment CA not configured on this master"})
		return
	}
	cs, ok := s.clusterAdminStore()
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cluster admin store not supported"})
		return
	}
	var req enrollEdgeReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-Join-Token"))
	}
	edgeID := strings.TrimSpace(req.EdgeID)
	if token == "" || edgeID == "" || strings.ContainsAny(edgeID, " \t\r\n/") || req.CSRPEM == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token, valid edge_id, and csr_pem are required"})
		return
	}

	block, _ := pem.Decode([]byte(req.CSRPEM))
	if block == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid csr_pem"})
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "parse csr: " + err.Error()})
		return
	}
	if err := csr.CheckSignature(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid csr signature: " + err.Error()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	tokenRegion, consumed, err := cs.ConsumeEnrollmentToken(ctx, hashJoinToken(token), edgeID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if !consumed {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid, expired, or exhausted join token"})
		return
	}

	region := strings.TrimSpace(req.Region)
	if region == "" || region == "default" {
		region = tokenRegion
	}
	if region == "" {
		region = "default"
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "serial generation failed"})
		return
	}
	dnsNames := []string{edgeID, "localhost", "*.lambda.local"}
	seenDNS := map[string]struct{}{edgeID: {}, "localhost": {}, "*.lambda.local": {}}
	for _, d := range csr.DNSNames {
		if _, exists := seenDNS[d]; !exists && d != "" {
			seenDNS[d] = struct{}{}
			dnsNames = append(dnsNames, d)
		}
	}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	for _, ip := range csr.IPAddresses {
		if !ip.Equal(net.ParseIP("127.0.0.1")) {
			ips = append(ips, ip)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      csr.Subject,
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	tmpl.Subject.CommonName = edgeID

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, csr.PublicKey, s.caKey)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "sign cert: " + err.Error()})
		return
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}))

	masters, err := cs.ListMasters(ctx)
	if err != nil {
		masters = nil
	}
	masterInfos := make([]protocol.MasterNodeInfo, 0, len(masters))
	for _, m := range masters {
		if m.Status == "online" {
			masterInfos = append(masterInfos, protocol.MasterNodeInfo{
				ID:       m.ID,
				Addr:     m.Addr,
				Status:   m.Status,
				IsLeader: m.IsLeader,
				LastSeen: m.LastSeen,
			})
		}
	}

	_ = s.store.LogAudit(ctx, edgeID, "edge_enroll", "ok", fmt.Sprintf("region=%s", region))
	writeJSON(w, http.StatusOK, map[string]any{
		"edge_id":  edgeID,
		"region":   region,
		"cert_pem": certPEM,
		"ca_pem":   s.caPEM,
		"masters":  masterInfos,
	})
}

func (s *Server) handleDrainEdge(draining bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cs, ok := s.clusterAdminStore()
		if !ok {
			writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "cluster admin store not supported"})
			return
		}
		edgeID := strings.TrimSpace(r.PathValue("id"))
		if edgeID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "edge id is required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		found, err := cs.SetSlaveDraining(ctx, edgeID, draining)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		if !found {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "edge not found"})
			return
		}
		payloadRaw, _ := json.Marshal(protocol.EdgeDrainPayload{SlaveID: edgeID, Draining: draining})
		delivered, _ := s.broadcastAction(ctx, protocol.ActionDrainEdge, payloadRaw)
		action := "edge_drain"
		if !draining {
			action = "edge_undrain"
		}
		_ = s.store.LogAudit(ctx, edgeID, action, "ok", fmt.Sprintf("delivered=%d", delivered))
		writeJSON(w, http.StatusOK, map[string]any{
			"edge_id":   edgeID,
			"draining":  draining,
			"delivered": delivered,
		})
	}
}
