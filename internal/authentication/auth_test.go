package authentication

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
