package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	"github.com/Mehmet8-Dev/Lambda/internal/authorization"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/controlhttp"
	"github.com/Mehmet8-Dev/Lambda/internal/metrics"
	"github.com/Mehmet8-Dev/Lambda/internal/scheduler"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/internal/telemetry"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	addr := flag.String("addr", ":8443", "gRPC listen address")
	metricsAddr := flag.String("metrics-addr", ":9090", "Prometheus /metrics listen address")
	cert := flag.String("cert", "certs/master.crt", "master cert")
	key := flag.String("key", "certs/master.key", "master key")
	ca := flag.String("ca", "certs/ca.crt", "CA cert")
	dbPrimary := flag.String("db-primary", storage.DefaultPostgresDSN, "primary PostgreSQL DSN (port 5099)")
	dbReplica := flag.String("db-replica", "", "read-only replica PostgreSQL DSN")
	hbTTL := flag.Duration("hb-ttl", 30*time.Second, "heartbeat TTL before marking slave offline")
	flag.Parse()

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

	broker := connection.NewBroker()
	policy := authorization.NewPolicy("ping", "health_check", "sys_info")
	sched := scheduler.NewScheduler(broker, policy, 256, 4)
	sched.Start(ctx)
	defer sched.Stop()
	go sched.StartDBPoller(ctx, store, 2*time.Second)

	tracker := telemetry.NewHeartbeatTracker(store, *hbTTL)
	go tracker.StartSweeper(ctx, 15*time.Second)

	exporter := metrics.NewExporter(store)
	mux := http.NewServeMux()
	mux.Handle("/metrics", exporter)
	controlhttp.NewServer(store, policy).RegisterRoutes(mux)
	metricsSrv := &http.Server{Addr: *metricsAddr, Handler: mux}
	go func() {
		log.Printf("[master] metrics listening on %s/metrics", *metricsAddr)
		if err := metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[master] metrics server error: %v", err)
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

	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))

	handler := &transport.MasterStreamHandler{
		Broker: broker,
		OnRecv: func(slaveID, peerAddr string, env protocol.Envelope) {
			switch env.Type {
			case protocol.TypeRegister:
				if err := tracker.OnRegister(ctx, slaveID); err != nil {
					log.Printf("[master] register db error slave=%s: %v", slaveID, err)
					return
				}
				_ = store.UpsertPeer(ctx, slaveID, peerAddr, env.Headers["capabilities"])
				_ = store.LogAudit(ctx, slaveID, "register", "ok", peerAddr)

				if peers, err := store.ListPeers(ctx); err == nil {
					if raw, err := json.Marshal(peers); err == nil {
						ack := protocol.NewEnvelope(protocol.TypeAck, "master", "slave."+slaveID, raw)
						ack.Headers = map[string]string{"event": "peer_list"}
						broker.Publish(*ack)
					}
				}
			case protocol.TypeHearthbeat:
				exporter.HeartbeatsTotal.Add(1)
				if err := tracker.OnHeartbeat(ctx, slaveID); err != nil {
					if errors.Is(err, telemetry.ErrRateLimited) {
						exporter.HeartbeatsLimited.Add(1)
						return
					}
					log.Printf("[master] heartbeat db error slave=%s: %v", slaveID, err)
				}
			case protocol.TypeResult:
				exporter.TasksDispatched.Add(1)
				if env.CorrID != "" {
					dbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					_ = store.UpdateTaskResult(dbCtx, env.CorrID, "completed", env.Payload)
					_ = store.LogAudit(dbCtx, slaveID, "task_result", "completed", env.CorrID)
					cancel()
				}
			case protocol.TypeError:
				if env.CorrID != "" {
					dbCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
					_ = store.UpdateTaskResult(dbCtx, env.CorrID, "failed", env.Payload)
					_ = store.LogAudit(dbCtx, slaveID, "task_result", "failed", env.CorrID)
					cancel()
				}
			default:
				log.Printf("[master] recv from=%s peer=%s type=%s topic=%s", slaveID, peerAddr, env.Type, env.Topic)
			}
		},
	}
	transport.RegisterControlService(grpcServer, handler)

	go func() {
		log.Printf("[master] listening on %s (mTLS + Protobuf)", *addr)
		if err := grpcServer.Serve(lis); err != nil {
			log.Printf("[master] serve error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[master] shutting down...")
	_ = metricsSrv.Shutdown(context.Background())
	grpcServer.GracefulStop()
}
