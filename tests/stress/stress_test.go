package stress

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/Mehmet8-Dev/Lambda/api/control/v1"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func setupStressCerts(t *testing.T, count int) (*tls.Config, []*tls.Config) {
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

	sign := func(cn string, isServer bool) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}

	masterTLS := &tls.Config{
		Certificates: []tls.Certificate{sign("lambda-master", true)},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}

	slaveTLS := make([]*tls.Config, count)
	for i := 0; i < count; i++ {
		slaveTLS[i] = &tls.Config{
			Certificates: []tls.Certificate{sign(fmt.Sprintf("slave-%02d", i), false)},
			RootCAs:      pool,
			ServerName:   "lambda-master",
			MinVersion:   tls.VersionTLS13,
		}
	}
	return masterTLS, slaveTLS
}

func TestStressConcurrentSlaves(t *testing.T) {
	const numSlaves = 25
	const msgsPerSlave = 20

	masterTLS, slaveTLS := setupStressCerts(t, numSlaves)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()

	broker := connection.NewBroker()
	var recvTotal atomic.Int64

	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(masterTLS)))
	transport.RegisterControlService(srv, &transport.MasterStreamHandler{
		Broker: broker,
		OnRecv: func(_, _ string, env protocol.Envelope) {
			if env.Type == protocol.TypeHearthbeat {
				recvTotal.Add(1)
			}
		},
	})
	go func() { _ = srv.Serve(lis) }()
	defer srv.GracefulStop()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	for i := 0; i < numSlaves; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("slave-%02d", idx)
			conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(slaveTLS[idx])))
			if err != nil {
				t.Errorf("dial %s: %v", id, err)
				return
			}
			t.Cleanup(func() { _ = conn.Close() })

			st, err := v1.NewControlServiceClient(conn).Stream(ctx)
			if err != nil {
				t.Errorf("stream %s: %v", id, err)
				return
			}
			if err := st.Send(transport.ToProto(protocol.NewEnvelope(protocol.TypeRegister, id, "", nil))); err != nil {
				t.Errorf("register %s: %v", id, err)
				return
			}
			for j := 0; j < msgsPerSlave; j++ {
				if err := st.Send(transport.ToProto(protocol.NewEnvelope(protocol.TypeHearthbeat, id, "", nil))); err != nil {
					t.Errorf("hb %s: %v", id, err)
					return
				}
			}
			_ = st.CloseSend()
		}(i)
	}
	wg.Wait()

	deadline := time.Now().Add(3 * time.Second)
	want := int64(numSlaves * msgsPerSlave)
	for recvTotal.Load() < want && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := recvTotal.Load(); got != want {
		t.Fatalf("expected %d heartbeats, got %d", want, got)
	}
}
