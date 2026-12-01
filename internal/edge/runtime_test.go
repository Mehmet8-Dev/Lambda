package edge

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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	"github.com/Mehmet8-Dev/Lambda/internal/cache"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	codec "github.com/Mehmet8-Dev/Lambda/internal/protocol"
	"github.com/Mehmet8-Dev/Lambda/internal/proxy"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func TestHandleActionCDNAndBuiltin(t *testing.T) {
	cs, err := cache.NewStore(cache.Config{MaxMemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	srv := proxy.NewEdgeServer(proxy.EdgeConfig{
		ID:     "edge-test",
		Region: "eu",
	}, cs)

	rulesPayload, _ := json.Marshal([]protocol.OriginRule{{
		Host:      "cdn.example.local",
		OriginURL: "http://127.0.0.1:9000",
	}})
	out := HandleAction(protocol.ActionOriginSync, rulesPayload, srv)
	if string(out) != `{"synced_origins":1}` {
		t.Fatalf("unexpected origin sync output: %s", out)
	}
	if !srv.HasOriginHost("cdn.example.local") {
		t.Fatal("expected edge server to register synced origin host")
	}

	bansPayload, _ := json.Marshal(protocol.SecuritySyncPayload{BlockedIPs: []string{"198.51.100.88"}})
	banOut := HandleAction(protocol.ActionSecuritySync, bansPayload, srv)
	if string(banOut) != `{"blocked_ips":1}` {
		t.Fatalf("unexpected security sync output: %s", banOut)
	}
	req := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/hello", nil)
	req.RemoteAddr = "198.51.100.88:5555"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for banned IP, got %d", rec.Code)
	}

	if string(HandleAction("ping", nil, nil)) != "pong" {
		t.Fatal("expected pong")
	}
	if got := SplitCSV(" a, , b ,c "); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("unexpected SplitCSV output: %v", got)
	}

	// ActionConfigSync dynamically toggles global Edge WAF off/on at runtime.
	wafOff := false
	cfgOut := HandleAction(protocol.ActionConfigSync, []byte(`{"enable_waf":false}`), srv)
	if string(cfgOut) != `{"config_synced":true}` {
		t.Fatalf("unexpected config sync output: %s", cfgOut)
	}
	_ = wafOff
	wafProbe := httptest.NewRequest(http.MethodGet, "https://cdn.example.local/?q=union%20select%201", nil)
	wafProbe.RemoteAddr = "192.0.2.99:5555"
	wafRec := httptest.NewRecorder()
	srv.ServeHTTP(wafRec, wafProbe)
	if wafRec.Code == http.StatusForbidden {
		t.Fatalf("expected global WAF disabled via config_sync, got 403")
	}
	_ = HandleAction(protocol.ActionConfigSync, []byte(`{"enable_waf":true}`), srv)
	wafRec2 := httptest.NewRecorder()
	srv.ServeHTTP(wafRec2, wafProbe)
	if wafRec2.Code != http.StatusForbidden {
		t.Fatalf("expected global WAF re-enabled via config_sync, got %d", wafRec2.Code)
	}
	if string(HandleAction("health_check", nil, nil)) != `{"status":"healthy"}` {
		t.Fatal("expected healthy status")
	}
	if !strings.Contains(string(HandleAction("sys_info", nil, nil)), "goroutines") {
		t.Fatal("expected goroutines in sys_info")
	}
}

func writeTestCertFiles(t *testing.T, dir string) (caFile, masterCert, masterKey, edgeCert, edgeKey string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lambda-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)

	writeKeyPair := func(prefix, cn string) (string, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			DNSNames:    []string{"lambda-master", "localhost", cn},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		keyDER, _ := x509.MarshalECPrivateKey(k)
		cPath := filepath.Join(dir, prefix+".crt")
		kPath := filepath.Join(dir, prefix+".key")
		_ = os.WriteFile(cPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
		_ = os.WriteFile(kPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
		return cPath, kPath
	}

	caFile = filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	masterCert, masterKey = writeKeyPair("master", "lambda-master")
	edgeCert, edgeKey = writeKeyPair("edge", "edge-rt-01")
	return caFile, masterCert, masterKey, edgeCert, edgeKey
}

func TestRuntimeLifecycleAndEncryptedStreamActions(t *testing.T) {
	caFile, mCert, mKey, eCert, eKey := writeTestCertFiles(t, t.TempDir())
	masterTLS, err := authentication.LoadMasterTLSConfig(mCert, mKey, caFile)
	if err != nil {
		t.Fatal(err)
	}
	const keyHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	pc, err := codec.NewPayloadCodecFromHex(keyHex)
	if err != nil {
		t.Fatal(err)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()

	broker := connection.NewBroker()
	registeredCh := make(chan string, 1)
	resultCh := make(chan protocol.Envelope, 8)
	shutCtx, shutCancel := context.WithCancel(context.Background())
	defer shutCancel()

	grpcSrv := grpc.NewServer(grpc.Creds(credentials.NewTLS(masterTLS)))
	transport.RegisterControlService(grpcSrv, &transport.MasterStreamHandler{
		Broker:      broker,
		Codec:       pc,
		ShutdownCtx: shutCtx,
		OnRecv: func(slaveID, _ string, env protocol.Envelope) {
			switch env.Type {
			case protocol.TypeRegister:
				select {
				case registeredCh <- slaveID:
				default:
				}
			case protocol.TypeResult:
				resultCh <- env
			}
		},
	})
	go func() { _ = grpcSrv.Serve(lis) }()
	defer grpcSrv.Stop()

	rt, err := NewRuntime(Config{
		MasterAddr:    lis.Addr().String(),
		SlaveID:       "edge-rt-01",
		Region:        "eu",
		CertFile:      eCert,
		KeyFile:       eKey,
		CAFile:        caFile,
		ServerName:    "lambda-master",
		PayloadKeyHex: keyHex,
		Subscriptions: []string{"user.events"},
		EdgeHTTPAddr:  "127.0.0.1:0",
		EdgeP2PAddr:   "127.0.0.1:0",
		EnableHTTP3:   true,
		EnableEdgeTLS: true,
		CacheDir:      t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() {
		runDone <- rt.Run(runCtx)
	}()

	select {
	case id := <-registeredCh:
		if id != "edge-rt-01" {
			t.Fatalf("unexpected registered ID %q", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for runtime registration")
	}

	// Send peer_list ACK + origin_sync + ping task
	peersRaw, _ := json.Marshal([]storage.PeerRecord{{SlaveID: "edge-rt-01", EdgeP2PAddr: "127.0.0.1:9999"}})
	peerAck := protocol.NewEnvelope(protocol.TypeAck, "master", "all", peersRaw)
	peerAck.Headers = map[string]string{"event": "peer_list"}
	broker.Publish(*peerAck)

	origRaw, _ := json.Marshal([]protocol.OriginRule{{Host: "cdn.example.local", OriginURL: "http://127.0.0.1:9009"}})
	origTask := protocol.NewEnvelope(protocol.TypeTask, "master", "slave.edge-rt-01", origRaw)
	origTask.Headers = map[string]string{"action": protocol.ActionOriginSync}
	broker.Publish(*origTask)

	select {
	case res := <-resultCh:
		if res.CorrID != origTask.ID || !strings.Contains(string(res.Payload), `"synced_origins":1`) {
			t.Fatalf("unexpected origin_sync result: %+v payload=%s", res, string(res.Payload))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for task result")
	}

	runCancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("runtime run returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for runtime shutdown")
	}
}

func TestRuntimeMultiMasterFailover(t *testing.T) {
	caFile, mCert, mKey, eCert, eKey := writeTestCertFiles(t, t.TempDir())
	masterTLS, err := authentication.LoadMasterTLSConfig(mCert, mKey, caFile)
	if err != nil {
		t.Fatal(err)
	}

	startMockMaster := func() (net.Listener, *grpc.Server, chan string, *connection.Broker) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		broker := connection.NewBroker()
		regCh := make(chan string, 4)
		shutCtx, shutCancel := context.WithCancel(context.Background())
		t.Cleanup(shutCancel)
		srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(masterTLS)))
		transport.RegisterControlService(srv, &transport.MasterStreamHandler{
			Broker:      broker,
			ShutdownCtx: shutCtx,
			OnRecv: func(slaveID, _ string, env protocol.Envelope) {
				if env.Type == protocol.TypeRegister {
					regCh <- slaveID
				}
			},
		})
		go func() { _ = srv.Serve(lis) }()
		return lis, srv, regCh, broker
	}

	lis1, srv1, reg1, _ := startMockMaster()
	lis2, srv2, reg2, _ := startMockMaster()
	defer func() {
		srv2.Stop()
		_ = lis2.Close()
	}()

	rt, err := NewRuntime(Config{
		MasterAddrs: []string{lis1.Addr().String(), lis2.Addr().String()},
		SlaveID:     "edge-rt-01",
		Region:      "tr",
		CertFile:    eCert,
		KeyFile:     eKey,
		CAFile:      caFile,
		ServerName:  "lambda-master",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = rt.Run(ctx) }()

	// Edge registers on Master-1 first.
	select {
	case id := <-reg1:
		if id != "edge-rt-01" {
			t.Fatalf("unexpected slave id on master1: %s", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for registration on master 1")
	}

	// Kill Master-1 -> Edge automatically fails over to Master-2.
	srv1.Stop()
	_ = lis1.Close()

	select {
	case id := <-reg2:
		if id != "edge-rt-01" {
			t.Fatalf("unexpected slave id on master2: %s", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for automatic failover registration on master 2")
	}

	// UpdateMasters dynamically replaces list.
	rt.UpdateMasters([]protocol.MasterNodeInfo{
		{ID: "m2", Addr: lis2.Addr().String(), Status: "online"},
		{ID: "m3", Addr: "127.0.0.1:29999", Status: "online"},
	})
	if got := rt.MasterAddrs(); len(got) != 2 || got[1] != "127.0.0.1:29999" {
		t.Fatalf("unexpected updated master addrs: %v", got)
	}
}
