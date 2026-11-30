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
	"strings"
	"sync"
	"syscall"
	"time"

	v1 "github.com/Mehmet8-Dev/Lambda/api/control/v1"
	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	codec "github.com/Mehmet8-Dev/Lambda/internal/protocol"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	target := flag.String("master", "127.0.0.1:8443", "master address")
	slaveID := flag.String("id", "slave-01", "slave ID")
	cert := flag.String("cert", "certs/slave.crt", "slave cert")
	key := flag.String("key", "certs/slave.key", "slave key")
	ca := flag.String("ca", "certs/ca.crt", "CA cert")
	serverName := flag.String("sni", "lambda-master", "TLS server name")
	payloadKeyHex := flag.String("payload-key-hex", "", "optional 64-hex-character ChaCha20-Poly1305 payload key")
	payloadKeyFile := flag.String("payload-key-file", "", "file containing optional 64-hex-character payload key (preferred over command-line key)")
	dnsResolver := flag.String("dns-resolver", "", "custom DNS resolver address (for example 1.1.1.1:53)")
	dnsStatic := flag.String("dns-static", "", "comma-separated static mappings: host=IP,host2=IP")
	subscriptions := flag.String("subscribe", "", "comma-separated additional broker topics to subscribe to")
	flag.Parse()

	tlsCfg, err := authentication.LoadSlaveTLSConfig(*cert, *key, *ca, *serverName)
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}
	if *payloadKeyFile != "" {
		if *payloadKeyHex != "" {
			log.Fatal("use only one of payload-key-file and payload-key-hex")
		}
		raw, readErr := os.ReadFile(*payloadKeyFile)
		if readErr != nil {
			log.Fatalf("read payload key: %v", readErr)
		}
		*payloadKeyHex = strings.TrimSpace(string(raw))
	}
	payloadCodec, err := codec.NewPayloadCodecFromHex(*payloadKeyHex)
	if err != nil {
		log.Fatalf("payload codec: %v", err)
	}
	staticMap, err := transport.ParseStaticMap(*dnsStatic)
	if err != nil {
		log.Fatalf("dns static map: %v", err)
	}
	dnsCfg := transport.DNSConfig{ResolverAddr: *dnsResolver, Timeout: 3 * time.Second, StaticMap: staticMap}
	topics := splitTopics(*subscriptions)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	backoff := authentication.NewBackoff(500*time.Millisecond, 30*time.Second)

	for ctx.Err() == nil {
		if err := runSession(ctx, *target, *slaveID, tlsCfg, payloadCodec, dnsCfg, topics, backoff); err != nil {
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

func runSession(ctx context.Context, target, slaveID string, tlsCfg *tls.Config, payloadCodec *codec.PayloadCodec, dnsCfg transport.DNSConfig, topics []string, backoff *authentication.Backoff) error {
	conn, err := grpc.NewClient(
		target,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithContextDialer(transport.NewDialContext(dnsCfg)),
	)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	client := v1.NewControlServiceClient(conn)
	stream, err := client.Stream(sessCtx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}

	outCh := make(chan protocol.Envelope, 64)
	errCh := make(chan error, 1)

	// Single writer goroutine: gRPC-Go does not allow concurrent Send calls.
	go func() {
		for {
			select {
			case <-sessCtx.Done():
				return
			case env := <-outCh:
				if payloadCodec != nil && payloadCodec.Enabled && env.Type != protocol.TypeRegister && len(env.Payload) > 0 {
					aad := []byte(env.SenderID + ":" + string(env.Type))
					payload, err := payloadCodec.Encrypt(env.Payload, aad)
					if err != nil {
						errCh <- fmt.Errorf("encrypt payload: %w", err)
						return
					}
					env.Payload = payload
				}
				if err := stream.Send(transport.ToProto(&env)); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	// 1. Register with capabilities
	reg := protocol.NewEnvelope(protocol.TypeRegister, slaveID, "", nil)
	reg.Headers = map[string]string{"capabilities": "ping,health_check,sys_info"}
	outCh <- *reg
	for _, topic := range topics {
		outCh <- *protocol.NewEnvelope(protocol.TypeSubscribe, slaveID, topic, nil)
	}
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
				case outCh <- *protocol.NewEnvelope(protocol.TypeHearthbeat, slaveID, "", nil):
				default:
				}
			}
		}
	}()

	// 3. Receive Tasks & Peer Discovery ACKs
	cache := newPeerCache()
	for {
		pbEnv, err := stream.Recv()
		if err != nil {
			return err
		}
		env := transport.FromProto(pbEnv)
		if payloadCodec != nil && payloadCodec.Enabled && len(env.Payload) > 0 {
			aad := []byte(env.SenderID + ":" + string(env.Type))
			payload, err := payloadCodec.Decrypt(env.Payload, aad)
			if err != nil {
				return fmt.Errorf("decrypt payload: %w", err)
			}
			env.Payload = payload
		}
		switch env.Type {
		case protocol.TypeAck:
			if env.Headers["event"] == "peer_list" {
				if err := cache.Replace(env.Payload); err != nil {
					log.Printf("[slave] invalid peer list: %v", err)
				} else {
					log.Printf("[slave] peer cache updated: %d peers", cache.Len())
				}
			}
		case protocol.TypeTask:
			action := env.Headers["action"]
			log.Printf("[slave] task received id=%s action=%s", env.ID, action)
			ack := protocol.NewEnvelope(protocol.TypeAck, slaveID, "", nil)
			ack.CorrID = env.ID
			ack.Headers = map[string]string{"event": "task_received"}
			select {
			case outCh <- *ack:
			case <-sessCtx.Done():
				return sessCtx.Err()
			}
			resultPayload := handleAction(action)
			res := protocol.NewEnvelope(protocol.TypeResult, slaveID, env.Topic, resultPayload)
			res.CorrID = env.ID
			select {
			case outCh <- *res:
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

type peerCache struct {
	mu    sync.RWMutex
	peers map[string]storage.PeerRecord
}

func newPeerCache() *peerCache { return &peerCache{peers: make(map[string]storage.PeerRecord)} }
func (c *peerCache) Replace(raw []byte) error {
	var peers []storage.PeerRecord
	if err := json.Unmarshal(raw, &peers); err != nil {
		return err
	}
	next := make(map[string]storage.PeerRecord, len(peers))
	for _, peer := range peers {
		next[peer.SlaveID] = peer
	}
	c.mu.Lock()
	c.peers = next
	c.mu.Unlock()
	return nil
}
func (c *peerCache) Len() int { c.mu.RLock(); defer c.mu.RUnlock(); return len(c.peers) }
func splitTopics(raw string) []string {
	var out []string
	for _, topic := range strings.Split(raw, ",") {
		if topic = strings.TrimSpace(topic); topic != "" {
			out = append(out, topic)
		}
	}
	return out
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
