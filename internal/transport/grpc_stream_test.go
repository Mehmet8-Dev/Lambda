package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	v1 "github.com/Mehmet8-Dev/Lambda/api/control/v1"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/protocol"
	pkgproto "github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func genTransportCerts(t *testing.T, slaveIDs ...string) (*tls.Config, map[string]*tls.Config) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lambda-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	sign := func(cn string) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"lambda-master", "localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	masterTLS := &tls.Config{
		Certificates: []tls.Certificate{sign("lambda-master")},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	clients := make(map[string]*tls.Config, len(slaveIDs))
	for _, id := range slaveIDs {
		clients[id] = &tls.Config{
			Certificates: []tls.Certificate{sign(id)},
			RootCAs:      pool,
			ServerName:   "lambda-master",
			MinVersion:   tls.VersionTLS13,
		}
	}
	return masterTLS, clients
}

func startTestGRPCMaster(t *testing.T, masterTLS *tls.Config, codec *protocol.PayloadCodec, shutdownCtx context.Context, onRecv func(string, string, pkgproto.Envelope)) (string, *connection.Broker, *grpc.Server) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	broker := connection.NewBroker()
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(masterTLS)))
	RegisterControlService(srv, &MasterStreamHandler{
		Broker:      broker,
		Codec:       codec,
		ShutdownCtx: shutdownCtx,
		OnRecv:      onRecv,
	})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})
	return lis.Addr().String(), broker, srv
}

func TestStreamAuthClockSkewTopicACLAndCodec(t *testing.T) {
	masterTLS, cliTLS := genTransportCerts(t, "slave-01")
	codec, err := protocol.NewPayloadCodec(true, bytes.Repeat([]byte{0x5A}, 32))
	if err != nil {
		t.Fatal(err)
	}

	recvCh := make(chan pkgproto.Envelope, 8)
	addr, broker, _ := startTestGRPCMaster(t, masterTLS, codec, context.Background(), func(_, _ string, env pkgproto.Envelope) {
		recvCh <- env
	})

	dial := func() (v1.ControlService_StreamClient, func()) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cliTLS["slave-01"])))
		if err != nil {
			t.Fatal(err)
		}
		st, err := v1.NewControlServiceClient(c).Stream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st, func() { cancel(); _ = c.Close() }
	}

	// 1. First frame must be REGISTER
	st1, cleanup1 := dial()
	_ = st1.Send(ToProto(pkgproto.NewEnvelope(pkgproto.TypeHearthbeat, "slave-01", "", nil)))
	if _, err := st1.Recv(); err == nil {
		t.Fatal("expected error when first frame is not REGISTER")
	}
	cleanup1()

	// 2. Spoofed sender_id vs mTLS CN rejected
	st2, cleanup2 := dial()
	_ = st2.Send(ToProto(pkgproto.NewEnvelope(pkgproto.TypeRegister, "evil-slave", "", nil)))
	if _, err := st2.Recv(); err == nil {
		t.Fatal("expected error when sender_id != mTLS CN")
	}
	cleanup2()

	// 3. Valid register + encrypted user.* subscribe/publish + protected topic rejection
	st3, cleanup3 := dial()
	defer cleanup3()
	if err := st3.Send(ToProto(pkgproto.NewEnvelope(pkgproto.TypeRegister, "slave-01", "", nil))); err != nil {
		t.Fatal(err)
	}
	<-recvCh // register

	// Subscribe to allowed user.metrics topic
	sub := pkgproto.NewEnvelope(pkgproto.TypeSubscribe, "slave-01", "user.metrics", nil)
	if err := st3.Send(ToProto(sub)); err != nil {
		t.Fatal(err)
	}
	pbAck, err := st3.Recv()
	if err != nil {
		t.Fatal(err)
	}
	ack := FromProto(pbAck)
	if ack.Type != pkgproto.TypeAck || ack.Headers["topic"] != "user.metrics" {
		t.Fatalf("expected subscribe ack, got %+v", ack)
	}
	<-recvCh // subscribe

	// Encrypted publish from master -> slave-01
	secret := []byte("classified-task-data")
	task := pkgproto.NewEnvelope(pkgproto.TypeTask, "master", "slave.slave-01", secret)
	broker.Publish(*task)
	pbTask, err := st3.Recv()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := codec.Decrypt(pbTask.Payload, []byte("master:task"))
	if err != nil || !bytes.Equal(dec, secret) {
		t.Fatalf("expected AEAD encrypted task decrypted cleanly, got %q err=%v", string(dec), err)
	}

	// Clock skew > 5 minutes rejected
	stale := pkgproto.NewEnvelope(pkgproto.TypeHearthbeat, "slave-01", "", nil)
	stale.Timestamp = time.Now().Add(-10 * time.Minute).UnixNano()
	_ = st3.Send(ToProto(stale))
	if _, err := st3.Recv(); err == nil {
		t.Fatal("expected stream rejection on >5m clock skew")
	}

	// Unsubscribe from required "all" topic rejected
	st4, cleanup4 := dial()
	defer cleanup4()
	_ = st4.Send(ToProto(pkgproto.NewEnvelope(pkgproto.TypeRegister, "slave-01", "", nil)))
	<-recvCh
	_ = st4.Send(ToProto(pkgproto.NewEnvelope(pkgproto.TypeUnsubscribe, "slave-01", "all", nil)))
	if _, err := st4.Recv(); err == nil {
		t.Fatal("expected rejection when unsubscribing from required topic 'all'")
	}

	// Subscribe to protected topic denied
	st5, cleanup5 := dial()
	defer cleanup5()
	_ = st5.Send(ToProto(pkgproto.NewEnvelope(pkgproto.TypeRegister, "slave-01", "", nil)))
	<-recvCh
	_ = st5.Send(ToProto(pkgproto.NewEnvelope(pkgproto.TypeSubscribe, "slave-01", "slave.other", nil)))
	if _, err := st5.Recv(); err == nil {
		t.Fatal("expected rejection when subscribing to protected topic")
	}
}

func TestStreamExitsCleanlyOnShutdownCtx(t *testing.T) {
	masterTLS, cliTLS := genTransportCerts(t, "slave-01")
	shutCtx, shutCancel := context.WithCancel(context.Background())
	addr, _, srv := startTestGRPCMaster(t, masterTLS, nil, shutCtx, nil)

	c, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cliTLS["slave-01"])))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	st, err := v1.NewControlServiceClient(c).Stream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Send(ToProto(pkgproto.NewEnvelope(pkgproto.TypeRegister, "slave-01", "", nil))); err != nil {
		t.Fatal(err)
	}

	// Cancel shutdown context and ensure GracefulStop finishes promptly instead of hanging.
	shutCancel()
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("GracefulStop hung with active stream after ShutdownCtx cancel")
	}
}
