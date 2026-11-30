package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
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
	conns := flag.Int("conns", 100, "concurrent slave connections")
	msgs := flag.Int("msgs", 10, "heartbeat messages per connection")
	cert := flag.String("cert", "certs/slave.crt", "slave cert")
	key := flag.String("key", "certs/slave.key", "slave key")
	ca := flag.String("ca", "certs/ca.crt", "CA cert")
	serverName := flag.String("sni", "lambda-master", "TLS server name")
	slaveID := flag.String("id", "slave-01", "slave ID matching cert CN")
	flag.Parse()

	tlsCfg, err := authentication.LoadSlaveTLSConfig(*cert, *key, *ca, *serverName)
	if err != nil {
		log.Fatalf("tls config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		latencies = make([]time.Duration, 0, (*conns)*(*msgs))
		sentTotal atomic.Int64
		errTotal  atomic.Int64
	)

	start := time.Now()
	for i := 0; i < *conns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := grpc.NewClient(
				*target,
				grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
				grpc.WithDefaultCallOptions(grpc.CallContentSubtype("Lambda-json")),
			)
			if err != nil {
				errTotal.Add(1)
				return
			}
			defer c.Close()

			st, err := c.NewStream(ctx, &grpc.StreamDesc{
				StreamName:    "Stream",
				ServerStreams: true,
				ClientStreams: true,
			}, controlStreamMethod)
			if err != nil {
				errTotal.Add(1)
				return
			}

			if err := st.SendMsg(protocol.NewEnvelope(protocol.TypeRegister, *slaveID, "", nil)); err != nil {
				errTotal.Add(1)
				return
			}

			localLat := make([]time.Duration, 0, *msgs)
			for j := 0; j < *msgs; j++ {
				t0 := time.Now()
				if err := st.SendMsg(protocol.NewEnvelope(protocol.TypeHearthbeat, *slaveID, "", nil)); err != nil {
					errTotal.Add(1)
					break
				}
				localLat = append(localLat, time.Since(t0))
				sentTotal.Add(1)
			}

			mu.Lock()
			latencies = append(latencies, localLat...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	slices.Sort(latencies)
	p50, p95, p99 := percentile(latencies, 0.50), percentile(latencies, 0.95), percentile(latencies, 0.99)

	fmt.Printf("=== Lambda Benchmark Results ===\n")
	fmt.Printf("Connections : %d (errors: %d)\n", *conns, errTotal.Load())
	fmt.Printf("Messages    : %d (%.1f msg/s)\n", sentTotal.Load(), float64(sentTotal.Load())/elapsed.Seconds())
	fmt.Printf("Conn Rate   : %.1f conn/s\n", float64(*conns)/elapsed.Seconds())
	fmt.Printf("Latency     : P50=%v P95=%v P99=%v\n", p50, p95, p99)
	fmt.Printf("Runtime     : HeapAlloc=%d KB Goroutines=%d\n", ms.HeapAlloc/1024, runtime.NumGoroutine())
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}
