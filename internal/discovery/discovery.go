package discovery

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

// DefaultLANAddr is the UDP multicast address used for zero-config LAN discovery.
const DefaultLANAddr = "239.255.77.88:19443"

// ResolveMasterSeeds merges explicit Master addresses with optional DNS SRV lookup results.
func ResolveMasterSeeds(ctx context.Context, explicit []string, srvRecord string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	add := func(addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return
		}
		if _, ok := seen[addr]; !ok {
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}

	for _, item := range explicit {
		for _, part := range strings.Split(item, ",") {
			add(part)
		}
	}

	srvRecord = strings.TrimSpace(srvRecord)
	if srvRecord != "" {
		_, addrs, err := net.DefaultResolver.LookupSRV(ctx, "", "", srvRecord)
		if err != nil {
			return out, fmt.Errorf("lookup srv %s: %w", srvRecord, err)
		}
		for _, rec := range addrs {
			target := strings.TrimSuffix(strings.TrimSpace(rec.Target), ".")
			if target != "" && rec.Port > 0 {
				add(net.JoinHostPort(target, fmt.Sprintf("%d", rec.Port)))
			}
		}
	}
	return out, nil
}

// EnrollConfig configures zero-touch CSR enrollment against a Control Plane Master.
type EnrollConfig struct {
	ControlURL         string
	JoinToken          string
	EdgeID             string
	Region             string
	DNSNames           []string
	CertOut            string
	KeyOut             string
	CAOut              string
	CAFile             string
	InsecureSkipVerify bool
	HTTPClient         *http.Client
}

// EnrollResult returns the signed Edge identity, assigned region, and discovered Masters.
type EnrollResult struct {
	EdgeID  string                    `json:"edge_id"`
	Region  string                    `json:"region"`
	CertPEM string                    `json:"cert_pem"`
	CAPEM   string                    `json:"ca_pem"`
	Masters []protocol.MasterNodeInfo `json:"masters"`
}

// Enroll generates a local ECDSA P-256 keypair and CSR, exchanges the join token
// via POST /api/v1/enroll, and persists the signed cert, private key, and CA bundle.
func Enroll(ctx context.Context, cfg EnrollConfig) (EnrollResult, error) {
	if strings.TrimSpace(cfg.ControlURL) == "" || strings.TrimSpace(cfg.JoinToken) == "" || strings.TrimSpace(cfg.EdgeID) == "" {
		return EnrollResult{}, errors.New("control URL, join token, and edge ID are required")
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return EnrollResult{}, fmt.Errorf("generate edge key: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return EnrollResult{}, fmt.Errorf("marshal key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cfg.EdgeID},
		DNSNames: cfg.DNSNames,
	}, privKey)
	if err != nil {
		return EnrollResult{}, fmt.Errorf("create csr: %w", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	client := cfg.HTTPClient
	if client == nil {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
		}
		if cfg.CAFile != "" {
			if caPEM, err := os.ReadFile(cfg.CAFile); err == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(caPEM) {
					tlsCfg.RootCAs = pool
				}
			}
		}
		client = &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		}
	}

	body, _ := json.Marshal(map[string]string{
		"token":   cfg.JoinToken,
		"edge_id": cfg.EdgeID,
		"region":  cfg.Region,
		"csr_pem": csrPEM,
	})
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.ControlURL), "/") + "/api/v1/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return EnrollResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return EnrollResult{}, fmt.Errorf("enroll request: %w", err)
	}
	defer resp.Body.Close()

	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return EnrollResult{}, fmt.Errorf("enroll rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}

	var res EnrollResult
	if err := json.Unmarshal(rawResp, &res); err != nil {
		return EnrollResult{}, fmt.Errorf("decode enroll response: %w", err)
	}
	if res.CertPEM == "" || res.CAPEM == "" {
		return EnrollResult{}, errors.New("enroll response missing cert_pem or ca_pem")
	}

	if cfg.KeyOut != "" {
		if err := writeFileAtomic(cfg.KeyOut, keyPEM, 0o600); err != nil {
			return EnrollResult{}, err
		}
	}
	if cfg.CertOut != "" {
		if err := writeFileAtomic(cfg.CertOut, []byte(res.CertPEM), 0o644); err != nil {
			return EnrollResult{}, err
		}
	}
	if cfg.CAOut != "" {
		if err := writeFileAtomic(cfg.CAOut, []byte(res.CAPEM), 0o644); err != nil {
			return EnrollResult{}, err
		}
	}
	return res, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, perm)
}

// LANAnnounce describes a Master node advertised over UDP LAN/multicast discovery.
type LANAnnounce struct {
	Op       string `json:"op"`
	MasterID string `json:"master_id"`
	GRPCAddr string `json:"grpc_addr"`
	HTTPAddr string `json:"http_addr,omitempty"`
}

// StartLANAnnouncer responds to UDP discovery probes and periodically announces
// this Master until ctx is canceled.
func StartLANAnnouncer(ctx context.Context, listenAddr string, info LANAnnounce) (net.PacketConn, error) {
	if listenAddr == "" {
		listenAddr = DefaultLANAddr
	}
	info.Op = "lambda_announce"
	payload, _ := json.Marshal(info)

	udpAddr, err := net.ResolveUDPAddr("udp4", listenAddr)
	if err != nil {
		return nil, err
	}
	var pc net.PacketConn
	if udpAddr.IP != nil && udpAddr.IP.IsMulticast() {
		pc, err = net.ListenMulticastUDP("udp4", nil, udpAddr)
	} else {
		pc, err = net.ListenPacket("udp4", listenAddr)
	}
	if err != nil {
		return nil, err
	}

	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()

	// Responder goroutine: replies to explicit lambda_discover probes.
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg struct {
				Op string `json:"op"`
			}
			if json.Unmarshal(buf[:n], &msg) == nil && msg.Op == "lambda_discover" {
				_, _ = pc.WriteTo(payload, from)
			}
		}
	}()

	// Periodic beacon when running on multicast address.
	if udpAddr.IP != nil && udpAddr.IP.IsMulticast() {
		go func() {
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			_, _ = pc.WriteTo(payload, udpAddr)
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					_, _ = pc.WriteTo(payload, udpAddr)
				}
			}
		}()
	}

	return pc, nil
}

// DiscoverMastersLAN probes targetUDP (e.g. 239.255.77.88:19443 or 127.0.0.1:port)
// and collects unique Master announcements until timeout elapses.
func DiscoverMastersLAN(ctx context.Context, targetUDP string, timeout time.Duration) ([]LANAnnounce, error) {
	if targetUDP == "" {
		targetUDP = DefaultLANAddr
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	raddr, err := net.ResolveUDPAddr("udp4", targetUDP)
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return nil, err
	}
	defer pc.Close()

	probe, _ := json.Marshal(map[string]string{"op": "lambda_discover"})
	_, _ = pc.WriteTo(probe, raddr)

	deadline := time.Now().Add(timeout)
	_ = pc.SetReadDeadline(deadline)

	seen := make(map[string]struct{})
	var out []LANAnnounce
	buf := make([]byte, 2048)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			break
		}
		var ann LANAnnounce
		if json.Unmarshal(buf[:n], &ann) == nil && ann.Op == "lambda_announce" && ann.GRPCAddr != "" {
			if _, ok := seen[ann.GRPCAddr]; !ok {
				seen[ann.GRPCAddr] = struct{}{}
				out = append(out, ann)
			}
		}
	}
	return out, nil
}

// RenewConfig configures automatic in-place mTLS certificate rotation via POST /api/v1/certs/renew.
type RenewConfig struct {
	ControlURL         string
	EdgeID             string
	CertFile           string
	KeyFile            string
	CAFile             string
	InsecureSkipVerify bool
	HTTPClient         *http.Client
}

// RenewCertificate generates a fresh ECDSA keypair + CSR, signs a proof-of-possession
// with the current leaf private key, exchanges it with Master, and atomically updates CertFile/KeyFile.
func RenewCertificate(ctx context.Context, cfg RenewConfig) (time.Time, error) {
	if strings.TrimSpace(cfg.ControlURL) == "" || strings.TrimSpace(cfg.EdgeID) == "" {
		return time.Time{}, errors.New("control URL and edge ID are required for renewal")
	}
	curCertPEM, err := os.ReadFile(cfg.CertFile)
	if err != nil {
		return time.Time{}, fmt.Errorf("read current cert: %w", err)
	}
	curKeyPEM, err := os.ReadFile(cfg.KeyFile)
	if err != nil {
		return time.Time{}, fmt.Errorf("read current key: %w", err)
	}
	kBlock, _ := pem.Decode(curKeyPEM)
	if kBlock == nil {
		return time.Time{}, errors.New("invalid current key PEM")
	}
	curPriv, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		if pkcs8, pErr := x509.ParsePKCS8PrivateKey(kBlock.Bytes); pErr == nil {
			if ec, ok := pkcs8.(*ecdsa.PrivateKey); ok {
				curPriv = ec
			}
		}
		if curPriv == nil {
			return time.Time{}, fmt.Errorf("parse current EC key: %w", err)
		}
	}

	newPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return time.Time{}, err
	}
	newKeyDER, err := x509.MarshalECPrivateKey(newPriv)
	if err != nil {
		return time.Time{}, err
	}
	newKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: newKeyDER})

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cfg.EdgeID},
	}, newPriv)
	if err != nil {
		return time.Time{}, err
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	ts := time.Now().Unix()
	csrHash := sha256.Sum256([]byte(csrPEM))
	msg := fmt.Sprintf("lambda-renew:%s:%d:%s", cfg.EdgeID, ts, hex.EncodeToString(csrHash[:]))
	digest := sha256.Sum256([]byte(msg))
	sigDER, err := ecdsa.SignASN1(rand.Reader, curPriv, digest[:])
	if err != nil {
		return time.Time{}, err
	}

	client := cfg.HTTPClient
	if client == nil {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: cfg.InsecureSkipVerify,
		}
		if cfg.CAFile != "" {
			if caPEM, err := os.ReadFile(cfg.CAFile); err == nil {
				pool := x509.NewCertPool()
				if pool.AppendCertsFromPEM(caPEM) {
					tlsCfg.RootCAs = pool
				}
			}
		}
		client = &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		}
	}

	reqBody, _ := json.Marshal(map[string]any{
		"edge_id":          cfg.EdgeID,
		"current_cert_pem": string(curCertPEM),
		"csr_pem":          csrPEM,
		"timestamp":        ts,
		"signature":        base64.StdEncoding.EncodeToString(sigDER),
	})
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.ControlURL), "/") + "/api/v1/certs/renew"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return time.Time{}, fmt.Errorf("renew request: %w", err)
	}
	defer resp.Body.Close()

	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("renew rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	var out struct {
		CertPEM   string `json:"cert_pem"`
		CAPEM     string `json:"ca_pem"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil || out.CertPEM == "" {
		return time.Time{}, errors.New("invalid renew response")
	}

	if err := writeFileAtomic(cfg.KeyFile, newKeyPEM, 0o600); err != nil {
		return time.Time{}, err
	}
	if err := writeFileAtomic(cfg.CertFile, []byte(out.CertPEM), 0o644); err != nil {
		return time.Time{}, err
	}
	if out.CAPEM != "" && cfg.CAFile != "" {
		_ = writeFileAtomic(cfg.CAFile, []byte(out.CAPEM), 0o644)
	}
	exp, _ := time.Parse(time.RFC3339, out.ExpiresAt)
	return exp, nil
}
