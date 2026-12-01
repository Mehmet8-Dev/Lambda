package authentication

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestACMEEndToEndHTTP01Issuance exercises autocert.Manager end-to-end against
// an in-process RFC 8555 ACME CA performing live HTTP-01 token verification.
func TestACMEEndToEndHTTP01Issuance(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-acme-root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	var (
		mu          sync.Mutex
		authStatus  = "pending"
		orderStatus = "pending"
		issuedPEM   []byte
		nonceSeq    atomic.Uint64
		http01Addr  string
	)
	const (
		targetDomain = "edge.example.test"
		chalToken    = "lambda-http01-token-xyz"
	)

	var acmeSrv *httptest.Server
	acmeSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := acmeSrv.URL
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", nonceSeq.Add(1)))

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   base + "/new-nonce",
				"newAccount": base + "/new-account",
				"newOrder":   base + "/new-order",
			})
		case "/new-nonce":
			w.WriteHeader(http.StatusNoContent)
		case "/new-account":
			w.Header().Set("Location", base+"/acct/1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
		case "/new-order":
			w.Header().Set("Location", base+"/order/1")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "pending",
				"identifiers":    []map[string]string{{"type": "dns", "value": targetDomain}},
				"authorizations": []string{base + "/authz/1"},
				"finalize":       base + "/order/1/finalize",
			})
		case "/authz/1":
			mu.Lock()
			st := authStatus
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":     st,
				"identifier": map[string]string{"type": "dns", "value": targetDomain},
				"challenges": []map[string]any{{
					"type":   "http-01",
					"url":    base + "/chal/1",
					"token":  chalToken,
					"status": st,
				}},
			})
		case "/chal/1":
			// Perform live HTTP-01 verification against ACMEManager.HTTPHandler
			req, _ := http.NewRequest(http.MethodGet, "http://"+http01Addr+"/.well-known/acme-challenge/"+chalToken, nil)
			req.Host = targetDomain
			resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), chalToken+".") {
				http.Error(w, fmt.Sprintf("http-01 challenge mismatch: status=%d body=%q", resp.StatusCode, string(body)), http.StatusForbidden)
				return
			}
			mu.Lock()
			authStatus = "valid"
			orderStatus = "ready"
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":   "http-01",
				"url":    base + "/chal/1",
				"token":  chalToken,
				"status": "valid",
			})
		case "/order/1":
			mu.Lock()
			st := orderStatus
			mu.Unlock()
			respMap := map[string]any{
				"status":         st,
				"identifiers":    []map[string]string{{"type": "dns", "value": targetDomain}},
				"authorizations": []string{base + "/authz/1"},
				"finalize":       base + "/order/1/finalize",
			}
			if st == "valid" {
				respMap["certificate"] = base + "/cert/1"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(respMap)
		case "/order/1/finalize":
			rawBody, _ := io.ReadAll(r.Body)
			var jws struct {
				Payload string `json:"payload"`
			}
			if err := json.Unmarshal(rawBody, &jws); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			plBytes, err := base64.RawURLEncoding.DecodeString(jws.Payload)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var fin struct {
				CSR string `json:"csr"`
			}
			if err := json.Unmarshal(plBytes, &fin); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csrDER, err := base64.RawURLEncoding.DecodeString(fin.CSR)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(42),
				Subject:      csr.Subject,
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
			mu.Lock()
			issuedPEM = append(leafPEM, caPEM...)
			orderStatus = "valid"
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":      "valid",
				"certificate": base + "/cert/1",
			})
		case "/cert/1":
			mu.Lock()
			certChain := issuedPEM
			mu.Unlock()
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = w.Write(certChain)
		default:
			http.NotFound(w, r)
		}
	}))
	defer acmeSrv.Close()

	cacheDir := t.TempDir()
	mgr, err := NewACMEManager(ACMEConfig{
		Domains:      []string{targetDomain},
		Email:        "cdn-ops@example.test",
		CacheDir:     cacheDir,
		DirectoryURL: acmeSrv.URL + "/directory",
		HTTPClient:   acmeSrv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Start HTTP-01 challenge listener
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	http01Addr = httpLn.Addr().String()
	http01Srv := &http.Server{Handler: mgr.HTTPHandler(nil)}
	go func() { _ = http01Srv.Serve(httpLn) }()
	defer http01Srv.Close()

	// Start TLS Edge endpoint backed by ACMEManager.TLSConfig()
	tlsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	tlsSrv := &http.Server{
		TLSConfig: mgr.TLSConfig(),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("acme-tls-ok"))
		}),
	}
	go func() { _ = tlsSrv.ServeTLS(tlsLn, "", "") }()
	defer tlsSrv.Close()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    caPool,
				ServerName: targetDomain,
				MinVersion: tls.VersionTLS13,
			},
		},
	}
	resp, err := client.Get("https://" + tlsLn.Addr().String() + "/hello")
	if err != nil {
		t.Fatalf("TLS request with ACME cert failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "acme-tls-ok" {
		t.Fatalf("unexpected body %q", string(body))
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 || resp.TLS.PeerCertificates[0].DNSNames[0] != targetDomain {
		t.Fatalf("expected issued ACME leaf cert for %s, got %+v", targetDomain, resp.TLS)
	}
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatalf("read acme cache dir: %v", err)
	}
	foundCert := false
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), targetDomain) {
			foundCert = true
		}
	}
	if !foundCert {
		t.Fatalf("expected ACME certificate persisted in DirCache for %s, got entries=%v", targetDomain, entries)
	}
}
