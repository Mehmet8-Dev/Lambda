package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"github.com/andybalholm/brotli"
	"github.com/quic-go/quic-go/http3"
)

func genEdgeTestTLS(t *testing.T, ids ...string) (*x509.CertPool, map[string]*tls.Config, map[string]*tls.Config) {
	t.Helper()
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

	serverTLS := make(map[string]*tls.Config, len(ids))
	clientTLS := make(map[string]*tls.Config, len(ids))
	for i, id := range ids {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 10)),
			Subject:      pkix.Name{CommonName: id},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"localhost", id, "cdn.example.local"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
		serverTLS[id] = &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientCAs:    pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS13,
		}
		clientTLS[id] = &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS13,
		}
	}
	return pool, serverTLS, clientTLS
}

func TestEdgeCacheSingleflightCompressionRangeAndHTTP3(t *testing.T) {
	pool, srvTLS, _ := genEdgeTestTLS(t, "edge-01")
	edgeServerTLS := srvTLS["edge-01"].Clone()
	edgeServerTLS.ClientAuth = tls.NoClientCert

	var originHits atomic.Int32
	payloadText := strings.Repeat("Lambda distributed CDN edge cache test payload. ", 40)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.URL.Path == "/slow" {
			time.Sleep(40 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write([]byte(payloadText))
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 4 << 20, DiskDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	edge := NewEdgeServer(EdgeConfig{
		ID:          "edge-01",
		Region:      "tr",
		HTTPAddr:    "127.0.0.1:0",
		QUICAddr:    "127.0.0.1:0",
		EnableHTTP3: true,
		EdgeTLS:     edgeServerTLS,
	}, cs)
	edge.UpdateOrigins([]protocol.OriginRule{{
		Host:              "cdn.example.local",
		OriginURL:         origin.URL,
		DefaultTTLSeconds: 60,
	}})
	if err := edge.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = edge.Shutdown(context.Background()) }()

	// 1. Singleflight: 20 concurrent requests for /slow -> 1 origin fetch!
	h2Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "cdn.example.local"},
			ForceAttemptHTTP2: true,
		},
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, "https://"+edge.HTTPAddr()+"/slow", nil)
			req.Host = "cdn.example.local"
			resp, err := h2Client.Do(req)
			if err != nil {
				t.Errorf("concurrent req: %v", err)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}()
	}
	wg.Wait()
	if got := originHits.Load(); got != 1 {
		t.Fatalf("expected 1 origin hit under singleflight, got %d", got)
	}

	// 2. Brotli compression negotiation
	reqBr, _ := http.NewRequest(http.MethodGet, "https://"+edge.HTTPAddr()+"/app.txt", nil)
	reqBr.Host = "cdn.example.local"
	reqBr.Header.Set("Accept-Encoding", "br, gzip")
	respBr, err := h2Client.Do(reqBr)
	if err != nil {
		t.Fatal(err)
	}
	brBytes, _ := io.ReadAll(respBr.Body)
	respBr.Body.Close()
	if respBr.Header.Get("Content-Encoding") != "br" {
		t.Fatalf("expected Content-Encoding: br, got %q", respBr.Header.Get("Content-Encoding"))
	}
	if respBr.ProtoMajor != 2 {
		t.Fatalf("expected HTTP/2, got %s", respBr.Proto)
	}
	decodedBr, err := io.ReadAll(brotli.NewReader(bytes.NewReader(brBytes)))
	if err != nil || string(decodedBr) != payloadText {
		t.Fatalf("brotli decode mismatch: err=%v", err)
	}

	// Second request hits brotli cache directly
	reqBr2, _ := http.NewRequest(http.MethodGet, "https://"+edge.HTTPAddr()+"/app.txt", nil)
	reqBr2.Host = "cdn.example.local"
	reqBr2.Header.Set("Accept-Encoding", "br")
	respBr2, err := h2Client.Do(reqBr2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respBr2.Body)
	respBr2.Body.Close()
	if respBr2.Header.Get("X-Cache") != "HIT" {
		t.Fatalf("expected X-Cache: HIT, got %q", respBr2.Header.Get("X-Cache"))
	}

	// 3. Gzip negotiation
	reqGz, _ := http.NewRequest(http.MethodGet, "https://"+edge.HTTPAddr()+"/app.txt", nil)
	reqGz.Host = "cdn.example.local"
	reqGz.Header.Set("Accept-Encoding", "gzip")
	respGz, err := h2Client.Do(reqGz)
	if err != nil {
		t.Fatal(err)
	}
	gzBytes, _ := io.ReadAll(respGz.Body)
	respGz.Body.Close()
	if respGz.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected Content-Encoding: gzip, got %q", respGz.Header.Get("Content-Encoding"))
	}
	gzReader, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		t.Fatal(err)
	}
	decodedGz, _ := io.ReadAll(gzReader)
	gzReader.Close()
	if string(decodedGz) != payloadText {
		t.Fatalf("gzip decode mismatch")
	}

	// 4. Range request on /slow (cached identity) -> 206 Partial Content
	reqRange, _ := http.NewRequest(http.MethodGet, "https://"+edge.HTTPAddr()+"/slow", nil)
	reqRange.Host = "cdn.example.local"
	reqRange.Header.Set("Range", "bytes=0-5")
	respRange, err := h2Client.Do(reqRange)
	if err != nil {
		t.Fatal(err)
	}
	rangeBytes, _ := io.ReadAll(respRange.Body)
	respRange.Body.Close()
	if respRange.StatusCode != http.StatusPartialContent || string(rangeBytes) != "Lambda" {
		t.Fatalf("expected 206 'Lambda', got %d %q", respRange.StatusCode, string(rangeBytes))
	}

	// 5. HTTP/3 (QUIC) request hits same edge cache!
	h3Transport := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "cdn.example.local"},
	}
	defer h3Transport.Close()
	h3Client := &http.Client{Transport: h3Transport}
	reqH3, _ := http.NewRequest(http.MethodGet, "https://"+edge.QUICAddr()+"/slow", nil)
	reqH3.Host = "cdn.example.local"
	respH3, err := h3Client.Do(reqH3)
	if err != nil {
		t.Fatalf("http3 request: %v", err)
	}
	h3Body, _ := io.ReadAll(respH3.Body)
	respH3.Body.Close()
	if respH3.ProtoMajor != 3 || respH3.Header.Get("X-Cache") != "HIT" || string(h3Body) != payloadText {
		t.Fatalf("unexpected HTTP/3 response: proto=%s xcache=%s len=%d", respH3.Proto, respH3.Header.Get("X-Cache"), len(h3Body))
	}

	// 6. Purge removes cached entries
	purged := edge.HandlePurge(protocol.PurgeRequest{Host: "cdn.example.local", Mode: "prefix", Path: "/"})
	if purged < 2 {
		t.Fatalf("expected >=2 purged items, got %d", purged)
	}
}

func TestCooperativeP2PCachingAcrossEdges(t *testing.T) {
	pool, srvTLS, cliTLS := genEdgeTestTLS(t, "edge-tr", "edge-de", "edge-nl")

	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := originHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = fmt.Fprintf(w, "origin-hit-%d:%s", n, r.URL.Path)
	}))
	defer origin.Close()

	edges := make([]*EdgeServer, 0, 3)
	peers := make([]storage.PeerRecord, 0, 3)
	ids := []string{"edge-tr", "edge-de", "edge-nl"}
	rules := []protocol.OriginRule{{Host: "cdn.example.local", OriginURL: origin.URL, DefaultTTLSeconds: 60}}

	for _, id := range ids {
		cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 2 << 20, DiskDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		pubTLS := srvTLS[id].Clone()
		pubTLS.ClientAuth = tls.NoClientCert
		e := NewEdgeServer(EdgeConfig{
			ID:           id,
			Region:       strings.TrimPrefix(id, "edge-"),
			HTTPAddr:     "127.0.0.1:0",
			P2PAddr:      "127.0.0.1:0",
			EdgeTLS:      pubTLS,
			P2PServerTLS: srvTLS[id],
			P2PClientTLS: cliTLS[id],
		}, cs)
		e.UpdateOrigins(rules)
		if err := e.Start(); err != nil {
			t.Fatal(err)
		}
		defer func(srv *EdgeServer) { _ = srv.Shutdown(context.Background()) }(e)
		edges = append(edges, e)
		peers = append(peers, storage.PeerRecord{
			SlaveID:      id,
			EdgeHTTPAddr: e.HTTPAddr(),
			EdgeP2PAddr:  e.P2PAddr(),
		})
	}
	for _, e := range edges {
		e.UpdatePeers(peers)
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "cdn.example.local"},
		},
	}

	// Hit Edge 0 -> Origin is hit at most once across the cluster regardless of which edge owns the shard.
	req1, _ := http.NewRequest(http.MethodGet, "https://"+edges[0].HTTPAddr()+"/bundle.js", nil)
	req1.Host = "cdn.example.local"
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()

	// Hit Edge 1 and Edge 2 for the exact same path -> MUST NOT hit Origin again!
	for idx := 1; idx < len(edges); idx++ {
		req, _ := http.NewRequest(http.MethodGet, "https://"+edges[idx].HTTPAddr()+"/bundle.js", nil)
		req.Host = "cdn.example.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != string(b1) {
			t.Fatalf("edge %d returned %q, expected %q", idx, string(b), string(b1))
		}
		xc := resp.Header.Get("X-Cache")
		if xc != "PEER-HIT" && xc != "HIT" {
			t.Fatalf("expected edge %d to serve via PEER-HIT or HIT, got X-Cache=%q", idx, xc)
		}
	}

	if got := originHits.Load(); got != 1 {
		t.Fatalf("expected origin to be hit only ONCE across 3 edges, got %d", got)
	}
}

func TestCooperativeP2PVaryPropagationAndZeroMaxObjectBytes(t *testing.T) {
	pool, srvTLS, cliTLS := genEdgeTestTLS(t, "edge-a", "edge-b")

	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		lang := r.Header.Get("Accept-Language")
		if lang == "" {
			lang = "default"
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("Vary", "Accept-Language")
		_, _ = fmt.Fprintf(w, "lang=%s:%s", lang, r.URL.Path)
	}))
	defer origin.Close()

	// Intentionally leave MaxObjectBytes=0 (default) and VaryHeaders=["Accept-Language"].
	rules := []protocol.OriginRule{{
		Host:              "cdn.example.local",
		OriginURL:         origin.URL,
		DefaultTTLSeconds: 60,
		VaryHeaders:       []string{"Accept-Language"},
	}}

	ids := []string{"edge-a", "edge-b"}
	edges := make([]*EdgeServer, 0, 2)
	peers := make([]storage.PeerRecord, 0, 2)
	for _, id := range ids {
		cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		pubTLS := srvTLS[id].Clone()
		pubTLS.ClientAuth = tls.NoClientCert
		e := NewEdgeServer(EdgeConfig{
			ID:           id,
			HTTPAddr:     "127.0.0.1:0",
			P2PAddr:      "127.0.0.1:0",
			EdgeTLS:      pubTLS,
			P2PServerTLS: srvTLS[id],
			P2PClientTLS: cliTLS[id],
		}, cs)
		e.UpdateOrigins(rules)
		if err := e.Start(); err != nil {
			t.Fatal(err)
		}
		defer func(srv *EdgeServer) { _ = srv.Shutdown(context.Background()) }(e)
		edges = append(edges, e)
		peers = append(peers, storage.PeerRecord{SlaveID: id, EdgeHTTPAddr: e.HTTPAddr(), EdgeP2PAddr: e.P2PAddr()})
	}
	for _, e := range edges {
		e.UpdatePeers(peers)
	}

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "cdn.example.local"}},
	}

	// Hit both edges for lang=tr; Shield edge must receive Accept-Language=tr and cache it locally too!
	for _, edgeSrv := range edges {
		req, _ := http.NewRequest(http.MethodGet, "https://"+edgeSrv.HTTPAddr()+"/greet", nil)
		req.Host = "cdn.example.local"
		req.Header.Set("Accept-Language", "tr")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(b) != "lang=tr:/greet" {
			t.Fatalf("expected lang=tr:/greet, got %q", string(b))
		}
	}
	// Hit the other edge again with lang=fr -> must get French variant, not Turkish poison.
	reqFR, _ := http.NewRequest(http.MethodGet, "https://"+edges[1].HTTPAddr()+"/greet", nil)
	reqFR.Host = "cdn.example.local"
	reqFR.Header.Set("Accept-Language", "fr")
	respFR, err := client.Do(reqFR)
	if err != nil {
		t.Fatal(err)
	}
	bFR, _ := io.ReadAll(respFR.Body)
	respFR.Body.Close()
	if string(bFR) != "lang=fr:/greet" {
		t.Fatalf("expected lang=fr:/greet, got %q", string(bFR))
	}
	if originHits.Load() != 2 {
		t.Fatalf("expected 2 origin hits (1 tr + 1 fr across cluster), got %d", originHits.Load())
	}
}

func TestEdgeProductionStreamingRulesWAFAndAdvertise(t *testing.T) {
	pool, srvTLS, _ := genEdgeTestTLS(t, "edge-prod")
	edgeServerTLS := srvTLS["edge-prod"].Clone()
	edgeServerTLS.ClientAuth = tls.NoClientCert

	var originHits atomic.Int32
	largeBody := bytes.Repeat([]byte("STREAMING_PAYLOAD_BLOCK_"), 8000) // ~192 KiB > 32 KiB RAM object limit
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=60")
		switch r.URL.Path {
		case "/big.bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(largeBody)
		case "/items":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprintf(w, "lang=%s|uri=%s", r.Header.Get("Accept-Language"), r.URL.RequestURI())
		case "/admin/secret":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("admin-live"))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{
		MaxMemoryBytes:       64 * 1024,
		MemoryObjectMaxBytes: 32 * 1024,
		MaxDiskBytes:         8 << 20,
		DiskDir:              t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}

	edge := NewEdgeServer(EdgeConfig{
		ID:                "edge-prod",
		Region:            "eu",
		HTTPAddr:          "127.0.0.1:0",
		QUICAddr:          "127.0.0.1:0",
		EnableHTTP3:       true,
		AdvertiseHTTPAddr: "203.0.113.10:443",
		AdvertiseQUICAddr: "203.0.113.10:443",
		AdvertiseP2PAddr:  "203.0.113.10:9443",
		EdgeTLS:           edgeServerTLS,
		Security: SecurityConfig{
			RateLimitRPS:   50,
			RateLimitBurst: 50,
			EnableWAF:      true,
		},
	}, cs)
	edge.UpdateOrigins([]protocol.OriginRule{{
		Host:               "cdn.example.local",
		OriginURL:          origin.URL,
		DefaultTTLSeconds:  60,
		IgnoreQueryParams:  []string{"utm_source", "fbclid"},
		VaryHeaders:        []string{"Accept-Language"},
		BypassCookies:      []string{"session_id"},
		BypassPathPrefixes: []string{"/admin"},
	}})
	if err := edge.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = edge.Shutdown(context.Background()) }()

	// 1. Advertise addresses override bound loopback socket
	if edge.HTTPAddr() != "203.0.113.10:443" || edge.QUICAddr() != "203.0.113.10:443" || edge.P2PAddr() != "203.0.113.10:9443" {
		t.Fatalf("unexpected advertised addrs: http=%s quic=%s p2p=%s", edge.HTTPAddr(), edge.QUICAddr(), edge.P2PAddr())
	}

	boundAddr := edge.httpLn.Addr().String()
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "cdn.example.local"},
		},
	}

	// 2. Large object (>32 KiB) streams directly to disk tier (disk-stream) and hits disk on second fetch + Range 206
	reqBig, _ := http.NewRequest(http.MethodGet, "https://"+boundAddr+"/big.bin", nil)
	reqBig.Host = "cdn.example.local"
	respBig1, err := client.Do(reqBig)
	if err != nil {
		t.Fatal(err)
	}
	gotBig1, _ := io.ReadAll(respBig1.Body)
	respBig1.Body.Close()
	if respBig1.Header.Get("X-Cache-Tier") != "disk-stream" || !bytes.Equal(gotBig1, largeBody) {
		t.Fatalf("expected disk-stream full body, tier=%q len=%d", respBig1.Header.Get("X-Cache-Tier"), len(gotBig1))
	}

	respBig2, err := client.Do(reqBig)
	if err != nil {
		t.Fatal(err)
	}
	gotBig2, _ := io.ReadAll(respBig2.Body)
	respBig2.Body.Close()
	if respBig2.Header.Get("X-Cache") != "HIT" || respBig2.Header.Get("X-Cache-Tier") != "disk" || !bytes.Equal(gotBig2, largeBody) {
		t.Fatalf("expected disk HIT on second request, xcache=%q tier=%q", respBig2.Header.Get("X-Cache"), respBig2.Header.Get("X-Cache-Tier"))
	}
	if altSvc := respBig2.Header.Get("Alt-Svc"); altSvc != `h3=":443"; ma=86400` {
		t.Fatalf("expected advertised Alt-Svc port 443, got %q", altSvc)
	}

	reqBigRange, _ := http.NewRequest(http.MethodGet, "https://"+boundAddr+"/big.bin", nil)
	reqBigRange.Host = "cdn.example.local"
	reqBigRange.Header.Set("Range", "bytes=0-15")
	respRange, err := client.Do(reqBigRange)
	if err != nil {
		t.Fatal(err)
	}
	rangeSlice, _ := io.ReadAll(respRange.Body)
	respRange.Body.Close()
	if respRange.StatusCode != http.StatusPartialContent || string(rangeSlice) != "STREAMING_PAYLOA" {
		t.Fatalf("expected 206 partial slice, got %d %q", respRange.StatusCode, string(rangeSlice))
	}

	// 3. IgnoreQueryParams & VaryHeaders: ?utm_source=ads hits same cache; different Accept-Language misses separately
	hitsBeforeItems := originHits.Load()
	reqItem1, _ := http.NewRequest(http.MethodGet, "https://"+boundAddr+"/items?id=42&utm_source=ig", nil)
	reqItem1.Host = "cdn.example.local"
	reqItem1.Header.Set("Accept-Language", "tr")
	rItem1, _ := client.Do(reqItem1)
	bItem1, _ := io.ReadAll(rItem1.Body)
	rItem1.Body.Close()

	reqItem2, _ := http.NewRequest(http.MethodGet, "https://"+boundAddr+"/items?fbclid=xyz&id=42", nil)
	reqItem2.Host = "cdn.example.local"
	reqItem2.Header.Set("Accept-Language", "tr")
	rItem2, _ := client.Do(reqItem2)
	bItem2, _ := io.ReadAll(rItem2.Body)
	rItem2.Body.Close()
	if rItem2.Header.Get("X-Cache") != "HIT" || string(bItem2) != string(bItem1) {
		t.Fatalf("expected query-normalized HIT, got xcache=%q body=%q", rItem2.Header.Get("X-Cache"), string(bItem2))
	}

	reqItemDE, _ := http.NewRequest(http.MethodGet, "https://"+boundAddr+"/items?id=42", nil)
	reqItemDE.Host = "cdn.example.local"
	reqItemDE.Header.Set("Accept-Language", "de")
	rItemDE, _ := client.Do(reqItemDE)
	bItemDE, _ := io.ReadAll(rItemDE.Body)
	rItemDE.Body.Close()
	if rItemDE.Header.Get("X-Cache") != "MISS" || string(bItemDE) != "lang=de|uri=/items?id=42" {
		t.Fatalf("expected separate Vary MISS for de, got xcache=%q body=%q", rItemDE.Header.Get("X-Cache"), string(bItemDE))
	}
	if originHits.Load()-hitsBeforeItems != 2 {
		t.Fatalf("expected 2 origin hits (tr + de), got %d", originHits.Load()-hitsBeforeItems)
	}

	// 4. BypassPathPrefixes & BypassCookies
	reqAdmin, _ := http.NewRequest(http.MethodGet, "https://"+boundAddr+"/admin/secret", nil)
	reqAdmin.Host = "cdn.example.local"
	rAdmin, _ := client.Do(reqAdmin)
	_, _ = io.ReadAll(rAdmin.Body)
	rAdmin.Body.Close()
	if rAdmin.Header.Get("X-Cache") != "BYPASS" || rAdmin.Header.Get("X-Cache-Bypass-Reason") != "path-prefix" {
		t.Fatalf("expected path-prefix BYPASS, got %v", rAdmin.Header)
	}

	reqCookie, _ := http.NewRequest(http.MethodGet, "https://"+boundAddr+"/items?id=42", nil)
	reqCookie.Host = "cdn.example.local"
	reqCookie.AddCookie(&http.Cookie{Name: "session_id", Value: "user1"})
	rCookie, _ := client.Do(reqCookie)
	_, _ = io.ReadAll(rCookie.Body)
	rCookie.Body.Close()
	if rCookie.Header.Get("X-Cache") != "BYPASS" || rCookie.Header.Get("X-Cache-Bypass-Reason") != "cookie" {
		t.Fatalf("expected cookie BYPASS, got %v", rCookie.Header)
	}

	// 5. WAF blocks malicious request and increments WAFBlocked telemetry
	reqWAF, _ := http.NewRequest(http.MethodGet, "https://"+boundAddr+"/items?q=union%20select%201", nil)
	reqWAF.Host = "cdn.example.local"
	rWAF, _ := client.Do(reqWAF)
	_, _ = io.ReadAll(rWAF.Body)
	rWAF.Body.Close()
	if rWAF.StatusCode != http.StatusForbidden || rWAF.Header.Get("X-Lambda-WAF") != "blocked" {
		t.Fatalf("expected WAF 403, got %d headers=%v", rWAF.StatusCode, rWAF.Header)
	}
	if edge.Telemetry().WAFBlocked != 1 {
		t.Fatalf("expected WAFBlocked=1, got %d", edge.Telemetry().WAFBlocked)
	}
}

func TestSingleflightSurvivesFirstCallerCancelAndWeakETag304(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		if r.URL.Path == "/slow-cancel" {
			select {
			case <-started:
			default:
				close(started)
			}
			<-release
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("ETag", `W/"v1"`)
		_, _ = w.Write([]byte("shared-body"))
	}))
	defer origin.Close()

	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	edge := NewEdgeServer(EdgeConfig{ID: "edge-sf", OriginTimeout: 5 * time.Second}, cs)
	edge.UpdateOrigins([]protocol.OriginRule{{Host: "cdn.example.local", OriginURL: origin.URL}})

	ctx1, cancel1 := context.WithCancel(context.Background())
	req1, _ := http.NewRequestWithContext(ctx1, http.MethodGet, "https://cdn.example.local/slow-cancel", nil)
	req1.Host = "cdn.example.local"

	req2 := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/slow-cancel", nil)
	req2.Host = "cdn.example.local"

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		rec1 := httptest.NewRecorder()
		edge.ServeHTTP(rec1, req1)
	}()

	<-started
	rec2 := httptest.NewRecorder()
	go func() {
		defer wg.Done()
		edge.ServeHTTP(rec2, req2)
	}()

	time.Sleep(15 * time.Millisecond)
	cancel1() // Cancel first caller while origin is still blocked!
	close(release)
	wg.Wait()

	if rec2.Code != http.StatusOK || rec2.Body.String() != "shared-body" || originHits.Load() != 1 {
		t.Fatalf("expected second caller to succeed with 1 origin hit, code=%d body=%q hits=%d", rec2.Code, rec2.Body.String(), originHits.Load())
	}

	// Weak ETag conditional request returns 304
	req3 := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/slow-cancel", nil)
	req3.Host = "cdn.example.local"
	req3.Header.Set("If-None-Match", `"v1"`)
	rec3 := httptest.NewRecorder()
	edge.ServeHTTP(rec3, req3)
	if req3.Header.Get("If-None-Match") != "" && rec3.Code != http.StatusNotModified {
		t.Fatalf("expected 304 for weak/strong ETag match, got %d", rec3.Code)
	}
}

func TestEdgeMetricsServerExposition(t *testing.T) {
	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	edge := NewEdgeServer(EdgeConfig{
		ID:          "edge-metrics",
		Region:      "tr",
		HTTPAddr:    "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
	}, cs)
	if err := edge.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = edge.Shutdown(context.Background()) }()

	resp, err := http.Get("http://" + edge.MetricsAddr() + "/metrics")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from edge metrics, resp=%v err=%v", resp, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{
		`lambda_edge_cache_hits_total{edge="edge-metrics",region="tr"}`,
		`lambda_edge_request_duration_seconds_bucket{edge="edge-metrics",region="tr",le="+Inf"}`,
		`lambda_edge_cache_objects{edge="edge-metrics",region="tr",tier="memory"}`,
		`lambda_edge_draining{edge="edge-metrics",region="tr"} 0`,
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("missing metric %q in:\n%s", want, string(body))
		}
	}

	// Draining flips /_lambda/health to 503 and exposes draining=1 telemetry/metric.
	edge.SetDraining(true)
	if !edge.IsDraining() || !edge.Telemetry().Draining {
		t.Fatal("expected edge draining state true")
	}
	hRec := httptest.NewRecorder()
	edge.ServeHTTP(hRec, httptest.NewRequest(http.MethodGet, "/_lambda/health", nil))
	if hRec.Code != http.StatusServiceUnavailable || !strings.Contains(hRec.Body.String(), `"draining"`) {
		t.Fatalf("expected 503 draining health response, got %d %s", hRec.Code, hRec.Body.String())
	}
}

func TestRegionAwareP2PAndTelemetryTopBlockedIPs(t *testing.T) {
	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	edge := NewEdgeServer(EdgeConfig{
		ID:             "edge-tr-1",
		Region:         "tr",
		RegionAwareP2P: true,
		Security:       SecurityConfig{EnableWAF: true},
	}, cs)

	edge.UpdatePeers([]storage.PeerRecord{
		{SlaveID: "edge-tr-1", Region: "tr", EdgeP2PAddr: "127.0.0.1:9401"},
		{SlaveID: "edge-tr-2", Region: "tr", EdgeP2PAddr: "127.0.0.1:9402"},
		{SlaveID: "edge-jp-1", Region: "jp", EdgeP2PAddr: "127.0.0.1:9403"},
		{SlaveID: "edge-us-1", Region: "us", EdgeP2PAddr: "127.0.0.1:9404"},
	})

	// All peer selections must stay inside "tr" (either self=false or edge-tr-2), never jp/us!
	for i := 0; i < 40; i++ {
		key := fmt.Sprintf("GET|cdn.example.local|/obj-%d|identity|", i)
		if peer, ok := edge.selectOwnerPeer(key); ok {
			if peer.Region != "tr" {
				t.Fatalf("expected same-region tr peer, got %+v", peer)
			}
		}
	}

	// WAF blocks populate TopBlockedIPs in Telemetry().
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://cdn.example.local/?q=%3Cscript%3E", nil)
		req.RemoteAddr = "198.51.100.44:1234"
		rec := httptest.NewRecorder()
		edge.ServeHTTP(rec, req)
	}
	tel := edge.Telemetry()
	if len(tel.TopBlockedIPs) == 0 || !strings.Contains(tel.TopBlockedIPs[0], "198.51.100.44 (3)") {
		t.Fatalf("expected TopBlockedIPs to contain 198.51.100.44 (3), got %+v", tel.TopBlockedIPs)
	}
}
