package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	_ "github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const controlStreamMethod = "/lambda.control.v1.ControlService/Stream"

func main() {
	target := flag.String("master", "127.0.0.1:8443", "master address")
	slaveID := flag.String("id", "slave-01", "slave ID")
	cert := flag.String("cert", "certs/slave.crt", "slave cert")
	key := flag.String("key", "certs/slave.key", "slave key")
	ca := flag.String("ca", "certs/ca.crt", "CA cert")
	serverName := flag.String("sni", "lambda-master", "TLS server name")
	flag.Parse()

	tlsCfg, err := authentication.LoadSlaveTLSConfig(*cert, *key, *ca, *serverName)
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	backoff := authentication.NewBackoff(500*time.Millisecond, 30*time.Second)

	for ctx.Err() == nil {
		if err := runSession(ctx, *target, *slaveID, tlsCfg, backoff); err != nil {
			log.Printf("[slave] session ended: %v", err)
		}
		if ctx.Err() != nil {
			break
		}
		if err := backoff.Wait(ctx); err != nil {
			break
		}
	}
}

func runSession(ctx context.Context, target, slaveID string, tlsCfg *tls.Config, backoff *authentication.Backoff) error {
	conn, err := grpc.NewClient(
		target,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithDefaultCallOptions(grpc.CallContentSubtype("Lambda-json")),
	)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stream, err := conn.NewStream(sessCtx, &grpc.StreamDesc{
		StreamName:    "Stream",
		ServerStreams: true,
		ClientStreams: true,
	}, controlStreamMethod)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}

	outCh := make(chan *protocol.Envelope, 64)
	errCh := make(chan error, 1)

	// Single writer goroutine: gRPC-Go does not allow concurrent SendMsg calls.
	go func() {
		for {
			select {
			case <-sessCtx.Done():
				return
			case msg := <-outCh:
				if err := stream.SendMsg(msg); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	// 1. Register with capabilities
	reg := protocol.NewEnvelope(protocol.TypeRegister, slaveID, "", nil)
	reg.Headers = map[string]string{"capabilities": "ping,health_check,sys_info"}
	outCh <- reg
	backoff.Reset()

	// 2. Heartbeat producer
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				return
			case <-ticker.C:
				select {
				case outCh <- protocol.NewEnvelope(protocol.TypeHearthbeat, slaveID, "", nil):
				default:
				}
			}
		}
	}()

	// 3. Receive Tasks & Peer Discovery ACKs
	for {
		var env protocol.Envelope
		if err := stream.RecvMsg(&env); err != nil {
			return err
		}
		switch env.Type {
		case protocol.TypeAck:
			if env.Headers["event"] == "peer_list" {
				log.Printf("[slave] discovered peers: %s", string(env.Payload))
			}
		case protocol.TypeTask:
			action := env.Headers["action"]
			log.Printf("[slave] task received id=%s action=%s", env.ID, action)
			resultPayload := handleAction(action)
			res := protocol.NewEnvelope(protocol.TypeResult, slaveID, env.Topic, resultPayload)
			res.CorrID = env.ID
			select {
			case outCh <- res:
			case <-sessCtx.Done():
				return sessCtx.Err()
			}
		}
		select {
		case err := <-errCh:
			return err
		default:
		}
	}
}

func handleAction(action string) []byte {
	switch action {
	case "ping":
		return []byte("pong")
	case "health_check":
		return []byte(`{"status":"healthy"}`)
	case "sys_info":
		host, _ := os.Hostname()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		b, _ := json.Marshal(map[string]any{
			"host":       host,
			"goroutines": runtime.NumGoroutine(),
			"heap_bytes": ms.HeapAlloc,
			"cpus":       runtime.NumCPU(),
		})
		return b
	default:
		return []byte(`{"status":"ok"}`)
	}
}
