package routing

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"github.com/miekg/dns"
)

func TestRouterSelectionProbeAndL7Routing(t *testing.T) {
	fastEdge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_lambda/health" {
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		_, _ = w.Write([]byte("hello-from-fast-edge:" + r.Host))
	}))
	defer fastEdge.Close()

	slowEdge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_lambda/health" {
			time.Sleep(35 * time.Millisecond)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		_, _ = w.Write([]byte("hello-from-slow-edge:" + r.Host))
	}))
	defer slowEdge.Close()

	r := NewRouter(Config{
		EdgeTLS:       false,
		SubnetRegions: map[string]string{"10.10.0.0/16": "de"},
	})
	r.UpdateEdges([]protocol.EdgeNodeInfo{
		{
			ID:     "edge-tr",
			Status: "online",
			Telemetry: protocol.EdgeTelemetry{
				Region:   "tr",
				HTTPAddr: fastEdge.Listener.Addr().String(),
			},
		},
		{
			ID:     "edge-de",
			Status: "online",
			Telemetry: protocol.EdgeTelemetry{
				Region:   "de",
				HTTPAddr: slowEdge.Listener.Addr().String(),
			},
		},
	})
	r.ProbeEdges(context.Background())

	// Without region preference, lower RTT edge-tr wins
	best, ok := r.SelectEdge("")
	if !ok || best.ID != "edge-tr" {
		t.Fatalf("expected edge-tr for lowest RTT, got %+v (ok=%v)", best, ok)
	}

	// With region="de", edge-de wins
	bestDE, ok := r.SelectEdge("de")
	if !ok || bestDE.ID != "edge-de" {
		t.Fatalf("expected edge-de for region de, got %+v (ok=%v)", bestDE, ok)
	}

	// L7 proxy mode preserves Host header and sets X-Routed-Edge
	l7 := httptest.NewServer(r.HTTPHandler("proxy"))
	defer l7.Close()

	req, _ := http.NewRequest(http.MethodGet, l7.URL+"/index.html", nil)
	req.Host = "cdn.example.local"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("X-Routed-Edge") != "edge-tr" || string(body) != "hello-from-fast-edge:cdn.example.local" {
		t.Fatalf("unexpected L7 proxy result: headers=%v body=%q", resp.Header, string(body))
	}

	// L7 redirect mode returns 307
	l7Redir := httptest.NewServer(r.HTTPHandler("redirect"))
	defer l7Redir.Close()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	redirResp, err := noFollow.Get(l7Redir.URL + "/asset.js?region=de")
	if err != nil {
		t.Fatal(err)
	}
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusTemporaryRedirect || redirResp.Header.Get("X-Routed-Edge") != "edge-de" {
		t.Fatalf("expected 307 to edge-de, got %d edge=%s", redirResp.StatusCode, redirResp.Header.Get("X-Routed-Edge"))
	}

	// Router /_lambda/health reports ok with healthy_edges
	hResp, err := http.Get(l7Redir.URL + "/_lambda/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on router health, got %v err=%v", hResp, err)
	}
	hResp.Body.Close()
}

func TestDNSGeoAndHealthFailover(t *testing.T) {
	r := NewRouter(Config{
		SubnetRegions: map[string]string{"192.168.50.0/24": "de"},
	})
	r.UpdateEdges([]protocol.EdgeNodeInfo{
		{
			ID:        "edge-tr",
			Status:    "online",
			Telemetry: protocol.EdgeTelemetry{Region: "tr", HTTPAddr: "127.0.0.2:8444"},
		},
		{
			ID:        "edge-de",
			Status:    "online",
			Telemetry: protocol.EdgeTelemetry{Region: "de", HTTPAddr: "127.0.0.3:8445"},
		},
	})

	dnsSrv := NewDNSServer(r, "cdn.example.local", 10)
	if err := dnsSrv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dnsSrv.Shutdown(context.Background()) }()

	c := new(dns.Client)

	// Query tr.cdn.example.local -> 127.0.0.2
	m1 := new(dns.Msg)
	m1.SetQuestion("tr.cdn.example.local.", dns.TypeA)
	resp1, _, err := c.Exchange(m1, dnsSrv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if len(resp1.Answer) != 1 || resp1.Answer[0].(*dns.A).A.String() != "127.0.0.2" {
		t.Fatalf("expected 127.0.0.2 for TR, got %+v", resp1.Answer)
	}

	// Query with EDNS0 subnet 192.168.50.10 -> 127.0.0.3
	m2 := new(dns.Msg)
	m2.SetQuestion("cdn.example.local.", dns.TypeA)
	m2.Extra = append(m2.Extra, &dns.OPT{
		Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT},
		Option: []dns.EDNS0{&dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        1,
			SourceNetmask: 24,
			Address:       []byte{192, 168, 50, 10},
		}},
	})
	resp2, _, err := c.Exchange(m2, dnsSrv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if len(resp2.Answer) != 1 || resp2.Answer[0].(*dns.A).A.String() != "127.0.0.3" {
		t.Fatalf("expected 127.0.0.3 for DE subnet, got %+v", resp2.Answer)
	}

	// Failover: mark edge-de offline -> DE query falls back to healthy edge-tr!
	r.UpdateEdges([]protocol.EdgeNodeInfo{
		{
			ID:        "edge-tr",
			Status:    "online",
			Telemetry: protocol.EdgeTelemetry{Region: "tr", HTTPAddr: "127.0.0.2:8444"},
		},
		{
			ID:        "edge-de",
			Status:    "offline",
			Telemetry: protocol.EdgeTelemetry{Region: "de", HTTPAddr: "127.0.0.3:8445"},
		},
	})
	resp3, _, err := c.Exchange(m2, dnsSrv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if len(resp3.Answer) != 1 || resp3.Answer[0].(*dns.A).A.String() != "127.0.0.2" {
		t.Fatalf("expected failover to 127.0.0.2, got %+v", resp3.Answer)
	}

	// Hostname advertised Edge resolves cleanly as CNAME instead of SERVFAIL
	r.UpdateEdges([]protocol.EdgeNodeInfo{{
		ID:        "edge-host",
		Status:    "online",
		Telemetry: protocol.EdgeTelemetry{Region: "eu", HTTPAddr: "eu-01.edge.example.com:443"},
	}})
	m4 := new(dns.Msg)
	m4.SetQuestion("cdn.example.local.", dns.TypeA)
	resp4, _, err := c.Exchange(m4, dnsSrv.Addr())
	if err != nil || len(resp4.Answer) != 1 {
		t.Fatalf("expected CNAME answer for hostname edge, err=%v resp=%+v", err, resp4)
	}
	cname, ok := resp4.Answer[0].(*dns.CNAME)
	if !ok || cname.Target != "eu-01.edge.example.com." {
		t.Fatalf("expected CNAME eu-01.edge.example.com., got %+v", resp4.Answer[0])
	}
}

func TestRouterSyncFromControlPlaneMTLS(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lambda-ca"},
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
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	makeCert := func(cn string, ips []net.IP, eku x509.ExtKeyUsage) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	srvCert := makeCert("lambda-master-ctrl", []net.IP{net.ParseIP("127.0.0.1")}, x509.ExtKeyUsageServerAuth)
	cliCert := makeCert("lambda-router", nil, x509.ExtKeyUsageClientAuth)

	ctrlSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/edges" || r.Header.Get("Authorization") != "Bearer tok-1" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"edges":[{"id":"edge-mtls","status":"online","telemetry":{"region":"tr","http_addr":"127.0.0.5:8443"}}]}`))
	}))
	ctrlSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	ctrlSrv.StartTLS()
	defer ctrlSrv.Close()

	// Without client cert -> mTLS handshake must fail.
	noCertRouter := NewRouter(Config{
		ControlClientTLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
	})
	if err := noCertRouter.SyncFromControlPlane(context.Background(), ctrlSrv.URL, "tok-1"); err == nil {
		t.Fatal("expected SyncFromControlPlane without client cert to fail against mTLS server")
	}

	// With client cert -> succeeds and populates edges.
	mtlsRouter := NewRouter(Config{
		ControlClientTLS: &tls.Config{
			Certificates: []tls.Certificate{cliCert},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS13,
		},
	})
	if err := mtlsRouter.SyncFromControlPlane(context.Background(), ctrlSrv.URL, "tok-1"); err != nil {
		t.Fatalf("expected SyncFromControlPlane with mTLS client cert to succeed, got %v", err)
	}
	target, ok := mtlsRouter.SelectEdge("")
	if !ok || target.ID != "edge-mtls" {
		t.Fatalf("expected edge-mtls selected after mTLS sync, got ok=%v target=%+v", ok, target)
	}
}

func TestRouterSkipsDrainingEdge(t *testing.T) {
	r := NewRouter(Config{})
	r.UpdateEdges([]protocol.EdgeNodeInfo{
		{ID: "edge-drain", Status: "draining", Telemetry: protocol.EdgeTelemetry{Region: "tr", HTTPAddr: "127.0.0.1:8081", Draining: true}},
		{ID: "edge-live", Status: "online", Telemetry: protocol.EdgeTelemetry{Region: "de", HTTPAddr: "127.0.0.1:8082"}},
	})
	target, ok := r.SelectEdge("tr")
	if !ok || target.ID != "edge-live" {
		t.Fatalf("expected draining tr edge skipped in favor of edge-live, got ok=%v target=%+v", ok, target)
	}
}
