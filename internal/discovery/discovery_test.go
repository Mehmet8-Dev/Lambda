package discovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

func TestResolveMasterSeedsDeduplicates(t *testing.T) {
	got, err := ResolveMasterSeeds(context.Background(), []string{"10.0.0.1:8443, 10.0.0.2:8443", "10.0.0.1:8443"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "10.0.0.1:8443" || got[1] != "10.0.0.2:8443" {
		t.Fatalf("unexpected seeds: %v", got)
	}
}

func TestEnrollPersistsCertKeyAndCA(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}, &caKey.PublicKey, caKey)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/enroll" {
			http.NotFound(w, r)
			return
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["token"] != "lambda_join_test" || req["edge_id"] != "edge-auto-1" || req["csr_pem"] == "" {
			http.Error(w, "bad enroll", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(EnrollResult{
			EdgeID:  "edge-auto-1",
			Region:  "tr",
			CertPEM: caPEM,
			CAPEM:   caPEM,
			Masters: []protocol.MasterNodeInfo{{ID: "master-01", Addr: "10.0.0.1:8443", Status: "online"}},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	res, err := Enroll(context.Background(), EnrollConfig{
		ControlURL: srv.URL,
		JoinToken:  "lambda_join_test",
		EdgeID:     "edge-auto-1",
		Region:     "tr",
		CertOut:    filepath.Join(dir, "edge.crt"),
		KeyOut:     filepath.Join(dir, "edge.key"),
		CAOut:      filepath.Join(dir, "ca.crt"),
	})
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}
	if res.Region != "tr" || len(res.Masters) != 1 {
		t.Fatalf("unexpected EnrollResult: %+v", res)
	}
	for _, f := range []string{"edge.crt", "edge.key", "ca.crt"} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Fatalf("expected non-empty persisted file %s, err=%v", f, err)
		}
	}
}

func TestLANDiscoveryLoopbackProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pc, err := StartLANAnnouncer(ctx, "127.0.0.1:0", LANAnnounce{
		MasterID: "master-lan-1",
		GRPCAddr: "127.0.0.1:28401",
		HTTPAddr: "http://127.0.0.1:29001",
	})
	if err != nil {
		t.Fatalf("StartLANAnnouncer failed: %v", err)
	}
	defer pc.Close()

	found, err := DiscoverMastersLAN(ctx, pc.LocalAddr().String(), 300*time.Millisecond)
	if err != nil {
		t.Fatalf("DiscoverMastersLAN failed: %v", err)
	}
	if len(found) != 1 || found[0].MasterID != "master-lan-1" || found[0].GRPCAddr != "127.0.0.1:28401" {
		t.Fatalf("expected master-lan-1 discovered, got %+v", found)
	}
}
