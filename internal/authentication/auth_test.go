package authentication

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

func TestBackoffWaitAndCancel(t *testing.T) {
	b := NewBackoff(10*time.Millisecond, 50*time.Millisecond)

	if err := b.Wait(context.Background()); err != nil {
		t.Fatalf("unexpected wait err: %v", err)
	}
	b.Reset()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestExtractSlaveIDNoPeer(t *testing.T) {
	_, err := ExtractSlaveID(context.Background())
	if !errors.Is(err, ErrNoPeerTLS) {
		t.Fatalf("expected ErrNoPeerTLS, got %v", err)
	}
}

func TestACMEManagerHostPolicyAndFallback(t *testing.T) {
	fallback := &tls.Certificate{}
	mgr, err := NewACMEManager(ACMEConfig{
		Domains:  []string{"cdn.example.com"},
		Email:    "ops@example.com",
		CacheDir: t.TempDir(),
		DynamicHostCheck: func(host string) bool {
			return host == "dynamic.example.com"
		},
		FallbackCert: fallback,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := mgr.hostAllowed(context.Background(), "cdn.example.com"); err != nil {
		t.Fatalf("expected static domain allowed: %v", err)
	}
	if err := mgr.hostAllowed(context.Background(), "dynamic.example.com"); err != nil {
		t.Fatalf("expected dynamic domain allowed: %v", err)
	}
	if err := mgr.hostAllowed(context.Background(), "evil.example.com"); err == nil {
		t.Fatal("expected unknown domain rejected")
	}

	got, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: ""})
	if err != nil || got != fallback {
		t.Fatalf("expected fallback cert for empty SNI, got %v err=%v", got, err)
	}
	gotIP, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "127.0.0.1"})
	if err != nil || gotIP != fallback {
		t.Fatalf("expected fallback cert for IP SNI probe, got %v err=%v", gotIP, err)
	}
	if _, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: "evil.example.com"}); err == nil {
		t.Fatal("expected unauthorized SNI to be rejected instead of falling back")
	}

	// HTTP-01 handler redirects regular HTTP requests to HTTPS
	req := httptest.NewRequest(http.MethodGet, "http://cdn.example.com/hello", nil)
	rec := httptest.NewRecorder()
	mgr.HTTPHandler(nil).ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 HTTPS redirect from ACME HTTP handler, got %d", rec.Code)
	}
}

func writeTestCertFiles(t *testing.T, dir string) (caPath, certPath, keyPath string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "slave-01"},
		DNSNames:     []string{"slave-01.lambda.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}

	caPath = filepath.Join(dir, "ca.crt")
	certPath = filepath.Join(dir, "leaf.crt")
	keyPath = filepath.Join(dir, "leaf.key")

	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caPath, certPath, keyPath
}

func TestMTLSConfigLoaders(t *testing.T) {
	dir := t.TempDir()
	caPath, certPath, keyPath := writeTestCertFiles(t, dir)
	badCA := filepath.Join(dir, "bad-ca.crt")
	if err := os.WriteFile(badCA, []byte("not-a-pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	mCfg, err := LoadMasterTLSConfig(certPath, keyPath, caPath)
	if err != nil || mCfg.ClientAuth != tls.RequireAndVerifyClientCert || mCfg.ClientCAs == nil {
		t.Fatalf("LoadMasterTLSConfig failed: cfg=%+v err=%v", mCfg, err)
	}
	if _, err := LoadMasterTLSConfig("missing.crt", keyPath, caPath); err == nil {
		t.Fatal("expected error for missing master cert")
	}
	if _, err := LoadMasterTLSConfig(certPath, keyPath, badCA); err == nil {
		t.Fatal("expected error for corrupt CA PEM")
	}

	sCfg, err := LoadSlaveTLSConfig(certPath, keyPath, caPath, "lambda-master")
	if err != nil || sCfg.ServerName != "lambda-master" || sCfg.RootCAs == nil {
		t.Fatalf("LoadSlaveTLSConfig failed: cfg=%+v err=%v", sCfg, err)
	}
	if _, err := LoadSlaveTLSConfig(certPath, keyPath, badCA, "lambda-master"); err == nil {
		t.Fatal("expected error for bad CA on LoadSlaveTLSConfig")
	}

	eNoMTLS, err := LoadEdgeServerTLSConfig(certPath, keyPath, "", false)
	if err != nil || eNoMTLS.ClientCAs != nil {
		t.Fatalf("LoadEdgeServerTLSConfig(no mtls) failed: cfg=%+v err=%v", eNoMTLS, err)
	}
	eMTLS, err := LoadEdgeServerTLSConfig(certPath, keyPath, caPath, true)
	if err != nil || eMTLS.ClientAuth != tls.RequireAndVerifyClientCert || eMTLS.ClientCAs == nil {
		t.Fatalf("LoadEdgeServerTLSConfig(mtls) failed: cfg=%+v err=%v", eMTLS, err)
	}
	if _, err := LoadEdgeServerTLSConfig(certPath, keyPath, badCA, true); err == nil {
		t.Fatal("expected error for bad CA on LoadEdgeServerTLSConfig")
	}

	pCfg, err := LoadEdgePeerClientTLSConfig(certPath, keyPath, caPath)
	if err != nil || pCfg.RootCAs == nil || len(pCfg.Certificates) != 1 {
		t.Fatalf("LoadEdgePeerClientTLSConfig failed: cfg=%+v err=%v", pCfg, err)
	}
	if _, err := LoadEdgePeerClientTLSConfig(certPath, keyPath, badCA); err == nil {
		t.Fatal("expected error for bad CA on LoadEdgePeerClientTLSConfig")
	}
}

func TestExtractSlaveIDBranches(t *testing.T) {
	// Empty VerifiedChains -> ErrUnverifiedCert
	unverifiedCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{}},
	})
	if _, err := ExtractSlaveID(unverifiedCtx); !errors.Is(err, ErrUnverifiedCert) {
		t.Fatalf("expected ErrUnverifiedCert, got %v", err)
	}

	// CN present -> returns CN
	cnCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{
				{Subject: pkix.Name{CommonName: "edge-cn"}, DNSNames: []string{"edge-san"}},
			}},
		}},
	})
	if id, err := ExtractSlaveID(cnCtx); err != nil || id != "edge-cn" {
		t.Fatalf("expected edge-cn, got id=%q err=%v", id, err)
	}

	// CN empty, DNS SAN present -> returns DNS SAN
	sanCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{
				{DNSNames: []string{"edge-san"}},
			}},
		}},
	})
	if id, err := ExtractSlaveID(sanCtx); err != nil || id != "edge-san" {
		t.Fatalf("expected edge-san, got id=%q err=%v", id, err)
	}

	// Neither CN nor DNS SAN -> ErrMissingSlaveID
	emptyCtx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{{}}},
		}},
	})
	if _, err := ExtractSlaveID(emptyCtx); !errors.Is(err, ErrMissingSlaveID) {
		t.Fatalf("expected ErrMissingSlaveID, got %v", err)
	}
}

func TestReloadableCertAndNeedsRenewal(t *testing.T) {
	dir := t.TempDir()
	caPath, certPath, keyPath := writeTestCertFiles(t, dir)

	rc, err := NewReloadableCert(certPath, keyPath)
	if err != nil || rc.Leaf() == nil || rc.Leaf().Subject.CommonName != "slave-01" {
		t.Fatalf("NewReloadableCert failed: err=%v leaf=%+v", err, rc.Leaf())
	}
	if c, err := rc.GetCertificate(nil); err != nil || c == nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
	if c, err := rc.GetClientCertificate(nil); err != nil || c == nil {
		t.Fatalf("GetClientCertificate failed: %v", err)
	}
	if _, err := LoadReloadableSlaveTLSConfig(rc, caPath, "lambda-master"); err != nil {
		t.Fatalf("LoadReloadableSlaveTLSConfig failed: %v", err)
	}
	if _, err := LoadReloadableEdgeServerTLSConfig(rc, caPath, true); err != nil {
		t.Fatalf("LoadReloadableEdgeServerTLSConfig failed: %v", err)
	}
	if _, err := LoadReloadableEdgePeerClientTLSConfig(rc, caPath); err != nil {
		t.Fatalf("LoadReloadableEdgePeerClientTLSConfig failed: %v", err)
	}

	// writeTestCertFiles creates a 1-hour cert -> NeedsRenewal(2h) is true, NeedsRenewal(5m) is false.
	need2h, _, err := NeedsRenewal(certPath, 2*time.Hour)
	if err != nil || !need2h {
		t.Fatalf("expected NeedsRenewal(2h)=true, got %v err=%v", need2h, err)
	}
	need5m, _, err := NeedsRenewal(certPath, 5*time.Minute)
	if err != nil || need5m {
		t.Fatalf("expected NeedsRenewal(5m)=false, got %v err=%v", need5m, err)
	}
}
