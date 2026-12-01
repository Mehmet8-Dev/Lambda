package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseSubnets(t *testing.T) {
	got := parseSubnets(" 10.1.0.0/16 = tr , , 10.2.0.0/16=de, invalid ")
	if len(got) != 2 || got["10.1.0.0/16"] != "tr" || got["10.2.0.0/16"] != "de" {
		t.Fatalf("unexpected parseSubnets result: %+v", got)
	}
}

func TestBuildControlClientTLS(t *testing.T) {
	cfgHTTP, err := buildControlClientTLS("http://127.0.0.1:9090", "", "", "", "")
	if err != nil || cfgHTTP != nil {
		t.Fatalf("expected nil TLS config for plain http URL, got %+v err=%v", cfgHTTP, err)
	}

	if _, err := buildControlClientTLS("https://127.0.0.1:9090", "", "only-cert.pem", "", ""); err == nil {
		t.Fatal("expected error when cert is set without key")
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

	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "router"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, caCert, &cliKey.PublicKey, caKey)
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "cli.crt")
	keyFile := filepath.Join(dir, "cli.key")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o600)

	cfg, err := buildControlClientTLS("https://master.internal:9090", caFile, certFile, keyFile, "master.internal")
	if err != nil {
		t.Fatalf("buildControlClientTLS failed: %v", err)
	}
	if cfg == nil || cfg.RootCAs == nil || len(cfg.Certificates) != 1 || cfg.ServerName != "master.internal" {
		t.Fatalf("unexpected HTTPS client TLS config: %+v", cfg)
	}
}
