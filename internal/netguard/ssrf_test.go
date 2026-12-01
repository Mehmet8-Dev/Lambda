package netguard

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestIsBlockedAddr(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.50",
		"169.254.169.254",
		"100.64.1.2",
		"fd00::1",
		"fe80::1",
		"0.0.0.0",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if !IsBlockedAddr(addr) {
			t.Fatalf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if IsBlockedAddr(addr) {
			t.Fatalf("expected %s to be allowed", s)
		}
	}
}

func TestValidatePublicOriginURL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for _, u := range []string{
		"http://127.0.0.1:8080",
		"http://169.254.169.254/latest/meta-data",
		"http://localhost:3000",
		"https://10.0.0.5/api",
		"http://[::1]:8080",
		"http://metadata.google.internal/computeMetadata/v1/",
	} {
		err := ValidatePublicOriginURL(ctx, u)
		if !errors.Is(err, ErrPrivateOriginBlocked) {
			t.Fatalf("expected ErrPrivateOriginBlocked for %q, got %v", u, err)
		}
	}

	if err := ValidatePublicOriginURL(ctx, "https://93.184.216.34:443"); err != nil {
		t.Fatalf("expected public IP origin allowed, got %v", err)
	}
}

func TestNewOriginDialerBlocksLoopbackAtConnect(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	blockedClient := &http.Client{
		Transport: &http.Transport{
			DialContext: NewOriginDialer(time.Second, 0, true).DialContext,
		},
	}
	if _, err := blockedClient.Get(ts.URL); !errors.Is(err, ErrPrivateOriginBlocked) {
		t.Fatalf("expected ErrPrivateOriginBlocked from dialer Control hook, got %v", err)
	}

	openClient := &http.Client{
		Transport: &http.Transport{
			DialContext: NewOriginDialer(time.Second, 0, false).DialContext,
		},
	}
	resp, err := openClient.Get(ts.URL)
	if err != nil {
		t.Fatalf("expected open dialer to connect, got %v", err)
	}
	resp.Body.Close()
}
