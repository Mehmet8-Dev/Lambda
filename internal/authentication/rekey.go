package authentication

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"time"
)

// ReloadableCert holds an atomically swappable TLS certificate so long-lived
// Edge nodes can renew mTLS and HTTPS certificates without restarting.
type ReloadableCert struct {
	cur atomic.Pointer[tls.Certificate]
}

// NewReloadableCert loads an initial X509 keypair into a ReloadableCert.
func NewReloadableCert(certFile, keyFile string) (*ReloadableCert, error) {
	rc := &ReloadableCert{}
	if err := rc.ReloadFromFiles(certFile, keyFile); err != nil {
		return nil, err
	}
	return rc, nil
}

// ReloadFromFiles reads certFile and keyFile from disk and atomically swaps the active certificate.
func (r *ReloadableCert) ReloadFromFiles(certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("reload keypair: %w", err)
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
			cert.Leaf = leaf
		}
	}
	r.cur.Store(&cert)
	return nil
}

// GetCertificate satisfies tls.Config.GetCertificate for server listeners.
func (r *ReloadableCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := r.cur.Load()
	if c == nil {
		return nil, errors.New("no active certificate loaded")
	}
	return c, nil
}

// GetClientCertificate satisfies tls.Config.GetClientCertificate for mTLS dialers.
func (r *ReloadableCert) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	c := r.cur.Load()
	if c == nil {
		return nil, errors.New("no active client certificate loaded")
	}
	return c, nil
}

// Leaf returns the parsed X.509 leaf certificate if available.
func (r *ReloadableCert) Leaf() *x509.Certificate {
	c := r.cur.Load()
	if c == nil {
		return nil
	}
	return c.Leaf
}

// NeedsRenewal returns true when the PEM certificate on disk expires within renewBefore.
func NeedsRenewal(certFile string, renewBefore time.Duration) (bool, time.Time, error) {
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return false, time.Time{}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return false, time.Time{}, errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, time.Time{}, err
	}
	return time.Until(cert.NotAfter) <= renewBefore, cert.NotAfter, nil
}

// LoadReloadableSlaveTLSConfig builds a TLS 1.3 client config backed by ReloadableCert.
func LoadReloadableSlaveTLSConfig(rc *ReloadableCert, caFile, serverName string) (*tls.Config, error) {
	pool, err := loadCAPool(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		GetClientCertificate: rc.GetClientCertificate,
		RootCAs:              pool,
		ServerName:           serverName,
		MinVersion:           tls.VersionTLS13,
	}, nil
}

// LoadReloadableEdgeServerTLSConfig builds a server TLS 1.3 config backed by ReloadableCert.
func LoadReloadableEdgeServerTLSConfig(rc *ReloadableCert, caFile string, requireClientCert bool) (*tls.Config, error) {
	cfg := &tls.Config{
		GetCertificate: rc.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
		MinVersion:     tls.VersionTLS13,
	}
	if requireClientCert {
		pool, err := loadCAPool(caFile)
		if err != nil {
			return nil, err
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// LoadReloadableEdgePeerClientTLSConfig builds a P2P client mTLS config backed by ReloadableCert.
func LoadReloadableEdgePeerClientTLSConfig(rc *ReloadableCert, caFile string) (*tls.Config, error) {
	pool, err := loadCAPool(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		GetClientCertificate: rc.GetClientCertificate,
		RootCAs:              pool,
		MinVersion:           tls.VersionTLS13,
	}, nil
}
