package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/controlhttp"
	"github.com/Mehmet8-Dev/Lambda/internal/discovery"
	"github.com/Mehmet8-Dev/Lambda/internal/metrics"
	codec "github.com/Mehmet8-Dev/Lambda/internal/protocol"
	"github.com/Mehmet8-Dev/Lambda/internal/scheduler"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/internal/telemetry"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
)

func main() {
	addr := flag.String("addr", ":8443", "gRPC listen address")
	metricsAddr := flag.String("metrics-addr", "127.0.0.1:9090", "Prometheus/control HTTP listen address")
	cert := flag.String("cert", "certs/master.crt", "master cert")
	key := flag.String("key", "certs/master.key", "master key")
	ca := flag.String("ca", "certs/ca.crt", "CA cert")
	caKey := flag.String("ca-key", "", "optional CA private key for zero-touch Edge CSR enrollment (/api/v1/enroll)")
	advertiseGRPC := flag.String("advertise-grpc", "", "optional advertised gRPC address for Edge failover/discovery (defaults to -addr)")
	lanDiscover := flag.Bool("lan-discover", false, "announce Master over UDP multicast/LAN discovery")
	lanAddr := flag.String("lan-addr", discovery.DefaultLANAddr, "UDP multicast/broadcast address for LAN discovery")
	dbPrimary := flag.String("db-primary", storage.DefaultPostgresDSN, "primary PostgreSQL DSN (port 5099)")
	dbReplica := flag.String("db-replica", "", "read-only replica PostgreSQL DSN")
	hbTTL := flag.Duration("hb-ttl", 30*time.Second, "heartbeat TTL before marking slave offline")
	masterID := flag.String("master-id", "", "unique master instance ID (defaults to hostname)")
	payloadKeyHex := flag.String("payload-key-hex", "", "optional 64-hex-character ChaCha20-Poly1305 payload key")
	payloadKeyFile := flag.String("payload-key-file", "", "file containing optional 64-hex-character payload key (preferred over command-line key)")
	controlTokenFile := flag.String("control-token-file", "", "required file containing bearer token for control API")
	controlTLS := flag.Bool("control-tls", false, "enable HTTPS on Control/Metrics HTTP server")
	controlMTLS := flag.Bool("control-mtls", false, "require mTLS client certificate on Control/Metrics HTTP server (implies -control-tls)")
	controlCert := flag.String("control-cert", "", "TLS certificate for Control HTTP server (defaults to -cert)")
	controlKey := flag.String("control-key", "", "TLS key for Control HTTP server (defaults to -key)")
	blockPrivateOrigins := flag.Bool("block-private-origins", false, "reject OriginURL targets resolving to private, loopback, or metadata IPs")
	logFormat := flag.String("log-format", "text", "log format: text or json")
	flag.Parse()
	telemetry.ConfigureLogger(*logFormat)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := storage.NewPostgresStore(*dbPrimary, *dbReplica)
	if err != nil {
		log.Fatalf("storage init: %v", err)
	}
	defer store.Close()

	if err := store.Migrate(ctx); err != nil {
		log.Fatalf("storage migrate: %v", err)
	}
	*masterID = resolveMasterID(*masterID)
	advAddr := strings.TrimSpace(*advertiseGRPC)
	if advAddr == "" {
		advAddr = *addr
	}
	if err := store.UpsertMaster(ctx, *masterID, advAddr, "online"); err != nil {
		log.Fatalf("master registration: %v", err)
	}
	isLeader, err := store.AcquireLeadership(ctx, *masterID)
	if err != nil {
		log.Fatalf("acquire leadership: %v", err)
	}
	if !isLeader {
		log.Printf("[master] started as follower; task dispatch remains on the current leader")
	}
	defer func() { _ = store.ReleaseLeadership(context.Background(), *masterID) }()
	defer func() { _ = store.SetMasterStatus(context.Background(), *masterID, "offline") }()
	resolvedKey, err := resolvePayloadKeyHex(*payloadKeyFile, *payloadKeyHex)
	if err != nil {
		log.Fatalf("payload key: %v", err)
	}
	payloadCodec, err := codec.NewPayloadCodecFromHex(resolvedKey)
	if err != nil {
		log.Fatalf("payload codec: %v", err)
	}
	if *controlTokenFile == "" {
		log.Fatal("control-token-file is required to enable the control API")
	}
	controlToken, err := readSecretFile(*controlTokenFile, "control token file is empty")
	if err != nil {
		log.Fatalf("control token: %v", err)
	}

	broker := connection.NewBroker()
	clusterBus := storage.NewClusterBus(store.PrimaryDB(), *dbPrimary, *masterID, broker)
	go clusterBus.ListenLoop(ctx)

	policy := authorization.NewPolicy(
		"ping", "health_check", "sys_info",
		protocol.ActionOriginSync, protocol.ActionPurgeCache, protocol.ActionConfigSync, protocol.ActionSecuritySync,
		protocol.ActionMasterSync, protocol.ActionDrainEdge,
	)

	publishMasters := func(targetTopic string) {
		masters, err := store.ListMasters(ctx)
		if err != nil {
			log.Printf("[master] list masters: %v", err)
			return
		}
		var out []protocol.MasterNodeInfo
		for _, m := range masters {
			if m.Status == "online" {
				out = append(out, protocol.MasterNodeInfo{
					ID:       m.ID,
					Addr:     m.Addr,
					Status:   m.Status,
					IsLeader: m.IsLeader,
					LastSeen: m.LastSeen,
				})
			}
		}
		raw, err := json.Marshal(protocol.MasterListPayload{Masters: out})
		if err != nil {
			return
		}
		env := protocol.NewEnvelope(protocol.TypeTask, "master", targetTopic, raw)
		env.Headers = map[string]string{"action": protocol.ActionMasterSync}
		if targetTopic == "all" {
			clusterBus.BroadcastEnvelope(ctx, *env)
		} else {
			broker.Publish(*env)
		}
	}
	publishMasters("all")

	publishPeers := func() {
		peers, err := store.ListPeers(ctx)
		if err != nil {
			log.Printf("[master] list peers for propagation: %v", err)
			return
		}
		raw, err := json.Marshal(peers)
		if err != nil {
			log.Printf("[master] encode peers for propagation: %v", err)
			return
		}
		env := protocol.NewEnvelope(protocol.TypeAck, "master", "all", raw)
		env.Headers = map[string]string{"event": "peer_list"}
		clusterBus.BroadcastEnvelope(ctx, *env)
	}
	tracker := telemetry.NewHeartbeatTracker(store, *hbTTL)
	tracker.OnStale = publishPeers
	go tracker.StartSweeper(ctx, 15*time.Second)
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := store.UpdateMasterHeartbeat(ctx, *masterID); err != nil {
					log.Printf("[master] heartbeat record: %v", err)
				}
			}
		}
	}()

	exporter := metrics.NewExporter(store).WithBroker(broker)
	mux := http.NewServeMux()
	mux.Handle("/metrics", exporter)
	control := controlhttp.NewServer(store, policy).
		WithBearerToken(controlToken).
		WithBroadcaster(clusterBus).
		WithBlockPrivateOrigins(*blockPrivateOrigins)
	if *caKey != "" {
		if err := control.WithEnrollmentCAFiles(*ca, *caKey); err != nil {
			log.Fatalf("enrollment CA init: %v", err)
		}
	}
	control.RegisterRoutes(mux)

	if *lanDiscover {
		if _, err := discovery.StartLANAnnouncer(ctx, *lanAddr, discovery.LANAnnounce{
			MasterID: *masterID,
			GRPCAddr: advAddr,
			HTTPAddr: *metricsAddr,
		}); err != nil {
			log.Printf("[master] LAN discovery disabled (error): %v", err)
		} else {
			log.Printf("[master] LAN discovery beacon active on %s", *lanAddr)
		}
	}

	var (
		leaderMu     sync.Mutex
		leaderCancel context.CancelFunc
		activeSched  *scheduler.Scheduler
	)
	stopActiveLeader := func() {
		leaderMu.Lock()
		defer leaderMu.Unlock()
		control.SetScheduler(nil)
		if leaderCancel != nil {
			leaderCancel()
			leaderCancel = nil
		}
		if activeSched != nil {
			activeSched.Stop()
			activeSched = nil
		}
	}
	startActiveLeader := func() {
		leaderMu.Lock()
		defer leaderMu.Unlock()
		if activeSched != nil || ctx.Err() != nil {
			return
		}
		lCtx, lCancel := context.WithCancel(ctx)
		s := scheduler.NewScheduler(broker, policy, 256, 4)
		s.Start(lCtx)
		go s.StartDBPoller(lCtx, store, 2*time.Second)
		control.SetScheduler(s)
		leaderCancel = lCancel
		activeSched = s
	}
	if isLeader {
		startActiveLeader()
	}
	defer stopActiveLeader()

	// Continuously monitor/acquire leadership so a follower promotes automatically on leader crash.
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		wasLeader := isLeader
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				acquired, acqErr := store.AcquireLeadership(ctx, *masterID)
				if acqErr != nil {
					log.Printf("[master] leadership check error: %v", acqErr)
					continue
				}
				if acquired && !wasLeader {
					log.Printf("[master] promoted to leader id=%s", *masterID)
					startActiveLeader()
					wasLeader = true
				} else if !acquired && wasLeader {
					log.Printf("[master] lost leadership id=%s", *masterID)
					stopActiveLeader()
					wasLeader = false
				}
			}
		}
	}()
	cCert, cKey := resolveControlCertKey(*controlCert, *controlKey, *cert, *key)
	controlTLSCfg, err := buildControlServerTLSConfig(cCert, cKey, *ca, *controlTLS, *controlMTLS)
	if err != nil {
		log.Fatalf("control tls config: %v", err)
	}
	metricsSrv := &http.Server{
		Addr:              *metricsAddr,
		Handler:           mux,
		TLSConfig:         controlTLSCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		var serveErr error
		if controlTLSCfg != nil {
			log.Printf("[master] control/metrics TLS listening on https://%s/metrics (mtls=%v)", *metricsAddr, *controlMTLS)
			serveErr = metricsSrv.ListenAndServeTLS("", "")
		} else {
			log.Printf("[master] metrics listening on %s/metrics", *metricsAddr)
			serveErr = metricsSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("[master] metrics server error: %v", serveErr)
		}
	}()

	tlsCfg, err := authentication.LoadMasterTLSConfig(*cert, *key, *ca)
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}

	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}

	grpcServer := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(tlsCfg)),
		grpc.MaxRecvMsgSize(1<<20), grpc.MaxSendMsgSize(1<<20),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 5 * time.Minute, Time: 30 * time.Second, Timeout: 10 * time.Second}),
	)

	handler := &transport.MasterStreamHandler{
		Broker:      broker,
		Codec:       payloadCodec,
		ShutdownCtx: ctx,
		OnRecv: func(slaveID, peerAddr string, env protocol.Envelope) {
			switch env.Type {
			case protocol.TypeRegister:
				if err := tracker.OnRegister(ctx, slaveID); err != nil {
					log.Printf("[master] register db error slave=%s: %v", slaveID, err)
					return
				}
				if err := store.UpsertEdgePeer(
					ctx,
					slaveID,
					peerAddr,
					env.Headers["capabilities"],
					env.Headers["region"],
					env.Headers["edge_http_addr"],
					env.Headers["edge_quic_addr"],
					env.Headers["edge_p2p_addr"],
				); err != nil {
					log.Printf("[master] upsert edge peer error slave=%s: %v", slaveID, err)
				}
				_ = store.LogAudit(ctx, slaveID, "register", "ok", peerAddr)

				publishPeers()
				publishMasters("slave." + slaveID)
				if origins, err := store.ListOrigins(ctx); err == nil && len(origins) > 0 {
					if raw, err := json.Marshal(origins); err == nil {
						syncEnv := protocol.NewEnvelope(protocol.TypeTask, "master", "slave."+slaveID, raw)
						syncEnv.Headers = map[string]string{"action": protocol.ActionOriginSync}
						broker.Publish(*syncEnv)
					}
				}
				if bans, err := store.ListSecurityBans(ctx); err == nil && len(bans) > 0 {
					if raw, err := json.Marshal(protocol.SecuritySyncPayload{BlockedIPs: bans}); err == nil {
						banEnv := protocol.NewEnvelope(protocol.TypeTask, "master", "slave."+slaveID, raw)
						banEnv.Headers = map[string]string{"action": protocol.ActionSecuritySync}
						broker.Publish(*banEnv)
					}
				}
				if cfgRaw, found, err := store.GetConfig(ctx, "edge_global_config"); err == nil && found && cfgRaw != "" {
					cfgEnv := protocol.NewEnvelope(protocol.TypeTask, "master", "slave."+slaveID, []byte(cfgRaw))
					cfgEnv.Headers = map[string]string{"action": protocol.ActionConfigSync}
					broker.Publish(*cfgEnv)
				}
			case protocol.TypeHearthbeat:
				exporter.HeartbeatsTotal.Add(1)
				if err := tracker.OnHeartbeat(ctx, slaveID); err != nil {
					if errors.Is(err, telemetry.ErrRateLimited) {
						exporter.HeartbeatsLimited.Add(1)
						return
					}
					log.Printf("[master] heartbeat db error slave=%s: %v", slaveID, err)
					return
				}
				if len(env.Payload) > 0 {
					var tel protocol.EdgeTelemetry
					if err := json.Unmarshal(env.Payload, &tel); err == nil {
						if err := store.UpdateEdgeTelemetry(ctx, slaveID, tel); err != nil {
							log.Printf("[master] edge telemetry update slave=%s: %v", slaveID, err)
						}
					}
				}
			case protocol.TypeResult:
				if env.CorrID != "" {
					dbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					ok, err := store.CompleteTask(dbCtx, env.CorrID, slaveID, "completed", env.Payload)
					if err != nil || !ok {
						log.Printf("[master] reject result slave=%s task=%s err=%v", slaveID, env.CorrID, err)
					} else {
						exporter.TasksCompleted.Add(1)
						_ = store.LogAudit(dbCtx, slaveID, "task_result", "completed", env.CorrID)
					}
					cancel()
				}
			case protocol.TypeError:
				if env.CorrID != "" {
					dbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					ok, err := store.CompleteTask(dbCtx, env.CorrID, slaveID, "failed", env.Payload)
					if err != nil || !ok {
						log.Printf("[master] reject error result slave=%s task=%s err=%v", slaveID, env.CorrID, err)
					} else {
						exporter.TasksFailed.Add(1)
						_ = store.LogAudit(dbCtx, slaveID, "task_result", "failed", env.CorrID)
					}
					cancel()
				}
			case protocol.TypeAck:
				if env.Headers["event"] == "task_received" && env.CorrID != "" {
					dbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					ok, err := store.AcknowledgeTask(dbCtx, env.CorrID, slaveID)
					if err != nil || !ok {
						log.Printf("[master] reject task ack slave=%s task=%s err=%v", slaveID, env.CorrID, err)
					} else {
						exporter.TasksDispatched.Add(1)
					}
					cancel()
				}
			default:
				log.Printf("[master] recv from=%s peer=%s type=%s topic=%s", slaveID, peerAddr, env.Type, env.Topic)
			}
		},
	}
	transport.RegisterControlService(grpcServer, handler)

	go func() {
		slog.Info("master gRPC control plane listening", "addr", *addr, "master_id", *masterID)
		if err := grpcServer.Serve(lis); err != nil {
			slog.Error("master gRPC serve error", "err", err)
		}
	}()

	<-ctx.Done()
	slog.Info("master shutting down", "master_id", *masterID)
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = metricsSrv.Shutdown(shutCtx)
	shutCancel()
	stopped := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		grpcServer.Stop()
	}
}

func resolveControlCertKey(controlCert, controlKey, defaultCert, defaultKey string) (string, string) {
	if controlCert == "" {
		controlCert = defaultCert
	}
	if controlKey == "" {
		controlKey = defaultKey
	}
	return controlCert, controlKey
}

func buildControlServerTLSConfig(certFile, keyFile, caFile string, enableTLS, requireMTLS bool) (*tls.Config, error) {
	if !enableTLS && !requireMTLS {
		return nil, nil
	}
	return authentication.LoadEdgeServerTLSConfig(certFile, keyFile, caFile, requireMTLS)
}

func resolveMasterID(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	return "master-" + host
}

func readSecretFile(path, emptyErr string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	val := strings.TrimSpace(string(raw))
	if val == "" {
		return "", errors.New(emptyErr)
	}
	return val, nil
}

func resolvePayloadKeyHex(keyFile, keyHex string) (string, error) {
	if keyFile == "" {
		return strings.TrimSpace(keyHex), nil
	}
	if keyHex != "" {
		return "", errors.New("use only one of payload-key-file and payload-key-hex")
	}
	return readSecretFile(keyFile, "payload key file is empty")
}
