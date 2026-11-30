package integration

import (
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
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func genCerts(t *testing.T) (*tls.Config, map[string]*tls.Config) {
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

	sign := func(cn string, isServer bool) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		}
		if isServer {
			tmpl.DNSNames = []string{cn}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	masterTLS := &tls.Config{
		Certificates: []tls.Certificate{sign("lambda-master", true)},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}

	slaves := map[string]*tls.Config{}
	for _, id := range []string{"slave-01", "slave-02"} {
		slaves[id] = &tls.Config{
			Certificates: []tls.Certificate{sign(id, false)},
			RootCAs:      pool,
			ServerName:   "lambda-master",
			MinVersion:   tls.VersionTLS13,
		}
	}
	return masterTLS, slaves
}

func TestMasterTwoSlavesMTLS(t *testing.T) {
	masterTLS, slaveTLS := genCerts(t)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()

	broker := connection.NewBroker()
	resultCh := make(chan protocol.Envelope, 4)

	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(masterTLS)))
	transport.RegisterControlService(srv, &transport.MasterStreamHandler{
		Broker: broker,
		OnRecv: func(slaveID, peerAddr string, env protocol.Envelope) {
			if env.Type == protocol.TypeResult {
				resultCh <- env
			}
		},
	})
	go func() { _ = srv.Serve(lis) }()
	defer srv.GracefulStop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dialSlave := func(id string) v1.ControlService_StreamClient {
		conn, err := grpc.NewClient(
			lis.Addr().String(),
			grpc.WithTransportCredentials(credentials.NewTLS(slaveTLS[id])),
		)
		if err != nil {
			t.Fatalf("dial %s: %v", id, err)
		}
		t.Cleanup(func() { _ = conn.Close() })

		st, err := v1.NewControlServiceClient(conn).Stream(ctx)
		if err != nil {
			t.Fatalf("stream %s: %v", id, err)
		}
		if err := st.Send(transport.ToProto(protocol.NewEnvelope(protocol.TypeRegister, id, "", nil))); err != nil {
			t.Fatalf("register %s: %v", id, err)
		}
		return st
	}

	s1 := dialSlave("slave-01")
	s2 := dialSlave("slave-02")

	time.Sleep(50 * time.Millisecond)

	task := protocol.NewEnvelope(protocol.TypeTask, "master", "slave.slave-01", []byte("ping"))
	if n := broker.Publish(*task); n != 1 {
		t.Fatalf("expected 1 delivery, got %d", n)
	}

	pbRecv, err := s1.Recv()
	if err != nil {
		t.Fatalf("s1 recv: %v", err)
	}
	recv := transport.FromProto(pbRecv)
	if recv.ID != task.ID {
		t.Fatalf("expected task ID %s, got %s", task.ID, recv.ID)
	}

	res := protocol.NewEnvelope(protocol.TypeResult, "slave-01", "", []byte("pong"))
	res.CorrID = recv.ID
	if err := s1.Send(transport.ToProto(res)); err != nil {
		t.Fatalf("s1 send result: %v", err)
	}

	select {
	case got := <-resultCh:
		if got.CorrID != task.ID || string(got.Payload) != "pong" {
			t.Fatalf("unexpected result: %+v", got)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for slave-01 result")
	}

	_ = s2
}
