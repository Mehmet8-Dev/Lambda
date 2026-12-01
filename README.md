# Lambda — Distributed Self-Hosted CDN & Control Plane

Lambda is a high-performance, modular **Distributed Content Delivery Network (CDN)** and **Master–Edge Control Plane** built from scratch in Go. It separates a strongly consistent, mTLS-secured **Control Plane** (PostgreSQL + gRPC streaming + `LISTEN/NOTIFY` multi-master bus) from a high-throughput **Edge Data Plane** (HTTP/1.1, HTTP/2, HTTP/3 QUIC, Brotli/Gzip, sharded RAM + Pebble disk cache, consistent-hash P2P cooperative caching, Edge WAF, and ACME TLS).

## Repository Layout

```text
Lambda/
├── api/control/v1/        # Protobuf & gRPC ControlService contract
├── cmd/
│   ├── master/            # Control Plane server (gRPC mTLS, Control HTTP API, Prometheus)
│   ├── slave/             # Edge / Slave CLI entrypoint (delegates to internal/edge)
│   ├── router/            # Geo/Latency-aware DNS & L7 HTTP router
│   ├── cdnbench/          # Built-in Origin test server & HTTP/1.1-2-3 CDN benchmark CLI
│   └── benchmark/         # Control Plane gRPC connection & heartbeat benchmark CLI
├── internal/
│   ├── authentication/    # mTLS cert loaders, backoff, RFC 8555 ACME/Let's Encrypt manager
│   ├── authorization/     # Action allowlist policy engine
│   ├── cache/             # 64-shard RAM LRU + Pebble metadata index + streaming disk blobs
│   ├── connection/        # In-memory session broker & bounded backpressure channels
│   ├── controlhttp/       # Bearer-authenticated Control REST API (/origins, /purge, /edges, /security/bans)
│   ├── edge/              # Edge node runtime bootstrap & control-plane action dispatcher
│   ├── metrics/           # Prometheus /metrics exporter (Control Plane + per-Edge CDN metrics)
│   ├── protocol/          # ChaCha20-Poly1305 payload codec
│   ├── proxy/             # Edge HTTP/1.1-2-3 server, Brotli/Gzip, P2P Origin Shield, WAF & rate limiter
│   ├── routing/           # Edge RTT probing, region/load scoring, GeoDNS (miekg/dns), L7 HTTP router
│   ├── scheduler/         # Bounded worker pool, DB poller, FNV-32a consistent HashRing
│   ├── storage/           # PostgreSQL store, embedded SQL migrations, LISTEN/NOTIFY ClusterBus
│   ├── telemetry/         # Rate-limited heartbeat tracker & stale TTL sweeper
│   └── transport/         # Bidirectional gRPC stream handler & custom DNS/TLS dialer
├── pkg/protocol/          # Shared Envelope & CDN contract structs
├── deploy/                # Production Dockerfile, docker-compose, systemd units, sysctl tuning
├── scripts/               # Certificate generator & 1-command local CDN lab harness
├── docs/                  # Architecture, Protocol, and Benchmark documentation
└── tests/                 # Integration, stress, and micro-benchmark suites
```

## Key Capabilities

* **Control Plane (`cmd/master`):**
  * mTLS-authenticated gRPC bidirectional stream with ChaCha20-Poly1305 end-to-end payload encryption.
  * Multi-Master HA via PostgreSQL advisory locks (`masters`) and real-time `LISTEN/NOTIFY` (`cluster_events`) broker synchronization so follower Masters propagate `origin_sync`, `purge_cache`, `security_sync`, and `peer_list` across all connected Edges.
  * Bearer-protected Control HTTP API (`127.0.0.1:9090` by default, requires `-control-token-file`).
* **Edge Data Plane (`cmd/slave` + `internal/edge` + `internal/proxy` + `internal/cache`):**
  * Dual-stack **HTTP/1.1, HTTP/2, and HTTP/3 (QUIC)** with automatic `Alt-Svc` advertisement and dynamic Brotli/Gzip negotiation (`Vary: Accept-Encoding`).
  * **Two-Tier Cache:** 64-shard in-memory LRU for hot objects paired with a **Pebble** metadata/LRU/prefix index and flat disk blobs; `PutStream` streams multi-gigabyte files to disk and the client simultaneously with a 32 KiB buffer.
  * **HTTP Semantics & Safety:** `singleflight` thundering-herd collapse, `ETag` (`304` revalidation), `stale-while-revalidate`, `Range` (`206 Partial Content`), query-parameter stripping (`ignore_query_params`), custom `vary_headers`, cookie/path bypasses, and `Set-Cookie` cache-leak protection (`strip_response_cookies`).
  * **P2P Origin Shield:** Uses [sharding.go](file:///home/mehmet/Lambda/internal/scheduler/sharding.go) `HashRing` + mTLS `/_lambda/peer` to fetch cold cluster objects via their consistent-hash owner (`X-Cache: PEER-HIT`).
  * **Edge Security & Public Production Readiness:** Public `-advertise-*` flags, automatic **ACME / Let's Encrypt** (`-acme-domains`, `-acme-email`, `-acme-http-addr`), per-IP and cluster-scaled rate limiting, dynamic cluster IP bans, and configurable WAF (URL, query, UA, and `POST/PUT` body inspection with per-origin `off`/`detect`/`on` overrides).
* **Routing Engine (`cmd/router`):**
  * Polls `/api/v1/edges`, probes `/_lambda/health` RTT, and routes clients via **Geo/Latency DNS** (EDNS0 Client Subnet + regional subdomain) or **L7 HTTP (`redirect` / `proxy`)**.

## Quick Start (Local Lab & Tests)

```bash
# Run full unit + integration test suite with race detector
make test

# Start Docker PostgreSQL + 1 Master + 3 Edges (TR/DE/NL) + 1 Origin + 1 Router + H2/H3 Benchmarks
make cdn-lab
```

## Control API Examples

```bash
# Upsert an Origin policy with query normalization and WAF tuning
curl -X PUT http://127.0.0.1:9090/api/v1/origins \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "host": "cdn.example.local",
    "origin_url": "http://127.0.0.1:9009",
    "default_ttl_seconds": 60,
    "stale_while_revalidate_seconds": 15,
    "ignore_query_params": ["utm_source", "fbclid"],
    "vary_headers": ["Accept-Language"],
    "bypass_path_prefixes": ["/admin"],
    "cluster_rate_limit_rps": 300,
    "waf_mode": "on"
  }'

# Instant cluster-wide cache purge (exact or prefix)
curl -X POST http://127.0.0.1:9090/api/v1/purge \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"host":"cdn.example.local","mode":"prefix","path":"/static/"}'

# Push cluster-wide IP/CIDR ban list to all Edges
curl -X POST http://127.0.0.1:9090/api/v1/security/bans \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"blocked_ips":["203.0.113.0/24"]}'
```

## Production Deployment

Production container manifests, systemd units, and Linux QUIC/BBR sysctl tuning live under [deploy/](file:///home/mehmet/Lambda/deploy):
* [Dockerfile](file:///home/mehmet/Lambda/deploy/Dockerfile) & [docker-compose.prod.yml](file:///home/mehmet/Lambda/deploy/docker-compose.prod.yml)
* [99-lambda-cdn.conf](file:///home/mehmet/Lambda/deploy/sysctl/99-lambda-cdn.conf) (`net.core.rmem_max = 7500000` for HTTP/3 QUIC + BBR)
* [lambda-master.service](file:///home/mehmet/Lambda/deploy/systemd/lambda-master.service), [lambda-edge.service](file:///home/mehmet/Lambda/deploy/systemd/lambda-edge.service), [lambda-router.service](file:///home/mehmet/Lambda/deploy/systemd/lambda-router.service)

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/PROTOCOL.md](docs/PROTOCOL.md), and [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for deep technical details.
