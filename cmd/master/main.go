package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os/signal"
	"syscall"
	"time"

	"github.com/Mehmet8-Dev/Lambda/internal/authentication"
	"github.com/Mehmet8-Dev/Lambda/internal/connection"
	"github.com/Mehmet8-Dev/Lambda/internal/storage"
	"github.com/Mehmet8-Dev/Lambda/internal/telemetry"
	"github.com/Mehmet8-Dev/Lambda/internal/transport"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	addr := flag.String("addr", ":8443", "listen address")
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

	tracker := telemetry.NewHeartbeatTracker(store, *hbTTL)
	go tracker.StartSweeper(ctx, 15*time.Second)

	tlsCfg, err := authentication.LoadMasterTLSConfig(*cert, *key, *ca)
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}

	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}

	broker := connection.NewBroker()
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))

	handler := &transport.MasterStreamHandler{
		Broker: broker,
		OnRecv: func(slaveID string, env protocol.Envelope) {
			switch env.Type {
			case protocol.TypeRegister:
				if err := tracker.OnRegister(ctx, slaveID); err != nil {
					log.Printf("[master] register db error slave=%s: %v", slaveID, err)
				}
			case protocol.TypeHearthbeat:
				if err := tracker.OnHeartbeat(ctx, slaveID); err != nil {
					log.Printf("[master] heartbeat db error slave=%s: %v", slaveID, err)
				}
			default:
				log.Printf("[master] recv from=%s type=%s topic=%s", slaveID, env.Type, env.Topic)
			}
		},
	}
	transport.RegisterControlService(grpcServer, handler)

	go func() {
		log.Printf("[master] listening on %s (mTLS)", *addr)
		if err := grpcServer.Serve(lis); err != nil {
			log.Printf("[master] serve error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[master] shutting down...")
	grpcServer.GracefulStop()
}
