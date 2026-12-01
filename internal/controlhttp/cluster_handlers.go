package controlhttp

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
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
	certPEM, _, err := s.signEdgeCertificate(csr, edgeID, serial)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "sign cert: " + err.Error()})
		return
	}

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

func (s *Server) signEdgeCertificate(csr *x509.CertificateRequest, edgeID string, serial *big.Int) (string, time.Time, error) {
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
	notAfter := time.Now().Add(365 * 24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      csr.Subject,
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	tmpl.Subject.CommonName = edgeID

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, csr.PublicKey, s.caKey)
	if err != nil {
		return "", time.Time{}, err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})), notAfter, nil
}

type renewCertReq struct {
	EdgeID         string `json:"edge_id"`
	CurrentCertPEM string `json:"current_cert_pem"`
	CSRPEM         string `json:"csr_pem"`
	Timestamp      int64  `json:"timestamp"`
	SignatureB64   string `json:"signature"`
}

func (s *Server) handleRenewCert(w http.ResponseWriter, r *http.Request) {
	if s.caCert == nil || s.caKey == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "enrollment CA not configured on this master"})
		return
	}
	var req renewCertReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json body"})
		return
	}
	req.EdgeID = strings.TrimSpace(req.EdgeID)
	if req.EdgeID == "" || req.CurrentCertPEM == "" || req.CSRPEM == "" || req.SignatureB64 == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "edge_id, current_cert_pem, csr_pem, and signature are required"})
		return
	}
	nowUnix := time.Now().Unix()
	if req.Timestamp == 0 || nowUnix-req.Timestamp > 300 || req.Timestamp-nowUnix > 300 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "renew timestamp outside 5m window"})
		return
	}

	certBlock, _ := pem.Decode([]byte(req.CurrentCertPEM))
	if certBlock == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid current_cert_pem"})
		return
	}
	curCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "parse current_cert: " + err.Error()})
		return
	}
	roots := x509.NewCertPool()
	roots.AddCert(s.caCert)
	if _, err := curCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "current certificate not trusted by cluster CA"})
		return
	}
	if curCert.Subject.CommonName != req.EdgeID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "certificate CN does not match edge_id"})
		return
	}

	csrBlock, _ := pem.Decode([]byte(req.CSRPEM))
	if csrBlock == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid csr_pem"})
		return
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid csr signature"})
		return
	}

	sigBytes, err := base64.StdEncoding.DecodeString(req.SignatureB64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid signature base64"})
		return
	}
	csrHash := sha256.Sum256([]byte(req.CSRPEM))
	msg := fmt.Sprintf("lambda-renew:%s:%d:%s", req.EdgeID, req.Timestamp, hex.EncodeToString(csrHash[:]))
	digest := sha256.Sum256([]byte(msg))

	ecPub, ok := curCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(ecPub, digest[:], sigBytes) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid proof-of-possession signature"})
		return
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "serial generation failed"})
		return
	}
	certPEM, notAfter, err := s.signEdgeCertificate(csr, req.EdgeID, serial)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "sign cert: " + err.Error()})
		return
	}
	_ = s.store.LogAudit(r.Context(), req.EdgeID, "edge_cert_renew", "ok", notAfter.UTC().Format(time.RFC3339))
	writeJSON(w, http.StatusOK, map[string]any{
		"edge_id":    req.EdgeID,
		"cert_pem":   certPEM,
		"ca_pem":     s.caPEM,
		"expires_at": notAfter.UTC().Format(time.RFC3339),
	})
}
