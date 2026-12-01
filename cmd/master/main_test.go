package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveMasterID(t *testing.T) {
	if got := resolveMasterID("  master-eu-1 "); got != "master-eu-1" {
		t.Fatalf("expected explicit master-eu-1, got %q", got)
	}
	if got := resolveMasterID(""); !strings.HasPrefix(got, "master-") || len(got) <= len("master-") {
		t.Fatalf("expected auto master-<host>, got %q", got)
	}
}

func TestReadSecretFileAndPayloadKey(t *testing.T) {
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(emptyPath, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(emptyPath, "empty"); err == nil {
		t.Fatal("expected error for empty secret file")
	}

	keyPath := filepath.Join(dir, "key.hex")
	hexVal := strings.Repeat("ab", 32)
	if err := os.WriteFile(keyPath, []byte(" "+hexVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := resolvePayloadKeyHex(keyPath, "")
	if err != nil || got != hexVal {
		t.Fatalf("expected trimmed key hex, got %q err=%v", got, err)
	}
	if _, err := resolvePayloadKeyHex(keyPath, hexVal); err == nil {
		t.Fatal("expected conflict error when both key file and hex provided")
	}
	if gotInline, err := resolvePayloadKeyHex("", " "+hexVal+" "); err != nil || gotInline != hexVal {
		t.Fatalf("expected inline hex, got %q err=%v", gotInline, err)
	}
}

func TestResolveControlCertKeyAndTLSConfig(t *testing.T) {
	cert, key := resolveControlCertKey("", "", "a.crt", "a.key")
	if cert != "a.crt" || key != "a.key" {
		t.Fatalf("expected fallback to default cert/key, got %s %s", cert, key)
	}
	cert2, key2 := resolveControlCertKey("ctrl.crt", "ctrl.key", "a.crt", "a.key")
	if cert2 != "ctrl.crt" || key2 != "ctrl.key" {
		t.Fatalf("expected explicit cert/key, got %s %s", cert2, key2)
	}

	cfg, err := buildControlServerTLSConfig("", "", "", false, false)
	if err != nil || cfg != nil {
		t.Fatalf("expected nil TLS config when disabled, got cfg=%v err=%v", cfg, err)
	}

	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ctrl"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, caCert, &leafKey.PublicKey, caKey)
	leafKeyDER, _ := x509.MarshalECPrivateKey(leafKey)

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "ctrl.crt")
	keyFile := filepath.Join(dir, "ctrl.key")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}), 0o600)

	mtlsCfg, err := buildControlServerTLSConfig(certFile, keyFile, caFile, false, true)
	if err != nil || mtlsCfg == nil || mtlsCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("expected mTLS RequireAndVerifyClientCert, got cfg=%+v err=%v", mtlsCfg, err)
	}
}
