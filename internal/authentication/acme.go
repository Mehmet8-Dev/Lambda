package authentication

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// ACMEConfig configures automatic TLS certificate issuance and renewal via ACME (Let's Encrypt).
type ACMEConfig struct {
	Domains          []string
	Email            string
	CacheDir         string
	DirectoryURL     string
	HTTPClient       *http.Client
	DynamicHostCheck func(host string) bool
	FallbackCert     *tls.Certificate
}

// ACMEManager wraps autocert.Manager with dynamic Origin host authorization and optional fallback cert.
type ACMEManager struct {
	mgr          *autocert.Manager
	staticHosts  map[string]struct{}
	dynamicCheck func(string) bool
	fallbackCert *tls.Certificate
}

func NewACMEManager(cfg ACMEConfig) (*ACMEManager, error) {
	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		cacheDir = "certs/acme-cache"
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("create acme cache dir: %w", err)
	}

	staticHosts := make(map[string]struct{}, len(cfg.Domains))
	for _, d := range cfg.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			staticHosts[d] = struct{}{}
		}
	}

	am := &ACMEManager{
		staticHosts:  staticHosts,
		dynamicCheck: cfg.DynamicHostCheck,
		fallbackCert: cfg.FallbackCert,
	}

	var client *acme.Client
	if cfg.DirectoryURL != "" || cfg.HTTPClient != nil {
		client = &acme.Client{
			DirectoryURL: cfg.DirectoryURL,
			HTTPClient:   cfg.HTTPClient,
		}
	}

	am.mgr = &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Email:      strings.TrimSpace(cfg.Email),
		Cache:      autocert.DirCache(cacheDir),
		Client:     client,
		HostPolicy: am.hostAllowed,
	}
	return am, nil
}

func (a *ACMEManager) hostAllowed(_ context.Context, host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return errors.New("acme: empty host")
	}
	if _, ok := a.staticHosts[host]; ok {
		return nil
	}
	if a.dynamicCheck != nil && a.dynamicCheck(host) {
		return nil
	}
	return fmt.Errorf("acme: host %q not authorized", host)
}

// GetCertificate resolves ACME certificates for authorized hosts and optionally
// falls back to a static cert only for IP-based or empty-SNI probes.
func (a *ACMEManager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil || hello.ServerName == "" || net.ParseIP(hello.ServerName) != nil {
		if a.fallbackCert != nil {
			return a.fallbackCert, nil
		}
		if hello == nil {
			return nil, errors.New("acme: nil client hello")
		}
	}
	return a.mgr.GetCertificate(hello)
}

// TLSConfig builds a TLS 1.3 server config supporting HTTP/2, HTTP/1.1, and ACME ALPN.
func (a *ACMEManager) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: a.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1", acme.ALPNProto},
		MinVersion:     tls.VersionTLS13,
	}
}

// HTTPHandler serves ACME HTTP-01 challenges and delegates other requests to fallback
// (or redirects HTTP -> HTTPS when fallback is nil).
func (a *ACMEManager) HTTPHandler(fallback http.Handler) http.Handler {
	return a.mgr.HTTPHandler(fallback)
}
