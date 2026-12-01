# Lambda — Distributed Self-Hosted CDN & mTLS Control Plane

> **Deliver anything at the edge with AI agents — from zero-touch node enrollment to HTTP/3 QUIC, mTLS P2P origin shielding, and multi-master HA.**

## Why Lambda?

Organizations running self-hosted edge infrastructure typically face a tradeoff between vendor-locked SaaS CDNs and fragmented single-node reverse proxies:

- **The Problem:** Public managed CDNs require terminating TLS keys on third-party networks and charge unpredictable per-GB egress bills, while traditional single-instance Nginx/Varnish setups lack PostgreSQL-backed multi-master coordination, instant cluster-wide cache invalidation, mTLS P2P Origin Shielding, HTTP/3 (QUIC), integrated ACME automation, and Geo/Latency DNS + L7 routing in one cohesive system.
- **How Lambda Differs:**
  - **Strict Control / Data Plane Separation:** Master coordination runs over TLS 1.3 mTLS gRPC streams with optional ChaCha20-Poly1305 end-to-end payload encryption (`cmd/master`), while client traffic terminates directly on Edge nodes (`cmd/slave` / `internal/proxy`) over HTTP/1.1, HTTP/2, and HTTP/3 (QUIC) without traversing the Control Plane.
  - **Two-Tier Streaming Cache + P2P Origin Shield:** Combines a 64-shard in-memory LRU with a Pebble metadata index and generation-isolated disk blobs (`PutStream` simultaneous disk+client streaming) alongside consistent-hash FNV-32a mTLS peer shielding (`/_lambda/peer`).
  - **Multi-Master HA & Real-Time State Sync:** Coordinates PostgreSQL advisory-lock leader election with automatic follower promotion, `LISTEN/NOTIFY` cluster event replay (`cluster_events`), and persistent `security_bans` / `configs` across all Masters and Edges.
  - **Defense-in-Depth & Upstream Resilience:** Compiled RE2 multi-target Edge WAF with anomaly scoring (`waf_score_threshold`, `custom_waf_rules`), 64-shard bounded per-IP/cluster rate limiting, trusted-proxy right-to-left `X-Forwarded-For` parsing, per-origin passive circuit breaking (`503` + `STALE-ERROR`), and optional `-block-private-origins` SSRF + DNS-rebinding socket guards (`net.Dialer.Control`).

---

## Quick Start

### 1. Build Natively or Run Local Multi-Node Lab (`Go 1.26+` or `Docker`)

```bash
# Option A: Build all native binaries into bin/ (master, slave, router, cdnbench, benchmark)
make build

# Option B: Spin up the full local 3-Edge CDN Lab (Docker PostgreSQL + 1 Master + 3 Edges TR/DE/NL + Router + Origin + H2/H3 Benchmarks)
make cdn-lab

# Option C: Run full race-detector test suite & live Docker PostgreSQL integration tests
make test
make test-db

# Option D: Build the multi-stage non-root Alpine container image (lambda-master, lambda-edge, lambda-router, lambda-cdnbench)
docker build -f deploy/Dockerfile -t lambda-cdn:local .
```

### 2. Configure Origins, Purge & Security via Control REST API

With `master` running (default HTTP `127.0.0.1:9090`, or HTTPS/mTLS when `-control-tls` / `-control-mtls` are enabled):

```bash
# Register or update an Origin policy (caching rules, query stripping, Vary, cluster rate limit, RE2 WAF & custom rules)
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
    "waf_mode": "on",
    "waf_score_threshold": 5,
    "custom_waf_rules": [
      {"id": "custom-header-guard", "targets": ["headers"], "pattern": "(?i)x-bypass:\\s*true", "score": 5}
    ]
  }'

# Instant cluster-wide cache invalidation (exact or prefix across RAM LRU + Pebble disk)
curl -X POST http://127.0.0.1:9090/api/v1/purge \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"host":"cdn.example.local","mode":"prefix","path":"/static/"}'

# Persist & broadcast cluster-wide IP/CIDR bans to all online and future Edges
curl -X POST http://127.0.0.1:9090/api/v1/security/bans \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"blocked_ips":["203.0.113.0/24"]}'

# Inspect live Edge inventory & telemetry
curl -H "Authorization: Bearer <token>" http://127.0.0.1:9090/api/v1/edges
```

### 3. Choosing the Right Binary

Lambda cleanly separates orchestration, edge delivery, routing, and benchmarking into focused Go binaries:

- **Control Plane (`bin/master`):** Owns PostgreSQL schema migrations (`001`–`010`), gRPC mTLS Edge registration, zero-touch CSR enrollment (`/api/v1/enroll`), task scheduling, advisory-lock leader election, `LISTEN/NOTIFY` cluster fanout, UDP LAN beacon (`-lan-discover`), Prometheus Control metrics, and the Bearer/mTLS REST API.
- **Edge Data Plane (`bin/slave`):** Terminates client HTTP/1.1, HTTP/2, HTTP/3 (QUIC), and optional RFC 8555 ACME TLS; supports zero-touch `-join` enrollment, multi-master failover (`-masters`, `-discovery-srv`, `-lan-discover`), zero-downtime draining, Edge WAF + sharded rate limiting, RAM/Pebble caching, mTLS P2P Origin Shielding (`-region-aware-p2p`), origin circuit breaking, and Prometheus Edge `/metrics`.
- **Native MCP Server (`bin/lambda-mcp`):** Pure-Go `stdio` JSON-RPC 2.0 MCP server (`2024-11-05`) exposing 12 operational tools (`lambda_cluster_status`, `lambda_create_join_token`, `lambda_drain_edge`, `lambda_upsert_origin`, `lambda_purge_cache`, `lambda_ban_ip`, `lambda_verify_flow`, etc.) for AI coding agents and CLI automation.
- **GeoDNS & L7 Router (`bin/router`):** Synchronizes live Edge state from `/api/v1/edges`, continuously probes `/_lambda/health` RTT, and directs client traffic using EDNS0 Client Subnet / Geo / Load scoring (`miekg/dns` + HTTP `redirect`/`proxy`).
- **CDN Load & Origin Tool (`bin/cdnbench`):** Serves a built-in multi-asset mock Origin (`-serve-origin`) and executes HTTP/1.1, HTTP/2, and HTTP/3 (`quic-go`) benchmarks measuring throughput, P50/P95/P99 latency, and Origin offload ratios.

---

## Benchmarks & Performance

- [Performance & Benchmark Report](docs/BENCHMARKS.md) — `106.6 ns/op` (`0 allocs`) `BrokerPublish`, `317.7 ns/op` ChaCha20-Poly1305 encryption, `392.9 ns/op` RAM cache lookup, and live 3-Edge local lab throughput (`8023.0 req/s` HTTP/2 Brotli / `5207.9 req/s` HTTP/3 QUIC Gzip in [docs/BENCHMARKS.md](docs/BENCHMARKS.md); reproduced up to `8291.8 req/s` H2 / `5923.4 req/s` H3 with `99.87%` / `99.00%` cache hit ratios via `make cdn-lab`).
- [Reproducible Local CDN Lab Script](scripts/run_cdn_lab.sh) · [Go Benchmark Suite](tests/benchmark)

---

## Key Capabilities

- **mTLS & E2E Encrypted Control Plane (`cmd/master` & `internal/transport`):**
  - Persistent bidirectional gRPC stream over TLS 1.3 mTLS enforcing certificate `CommonName`/SAN identity binding, timestamp skew guards, and graceful shutdown (`ShutdownCtx`).
  - Optional 32-byte **ChaCha20-Poly1305** payload encryption (`-payload-key-file` / `-payload-key-hex`) with per-message random nonces and AAD authentication.
  - Multi-Master HA via PostgreSQL advisory locks (`pg_advisory_unlock` safe step-down + follower auto-promotion) paired with `LISTEN/NOTIFY` + missed-event catch-up (`cluster_events`).
  - Control/Metrics REST API secured by Bearer token (`-control-token-file`), optional HTTPS/mTLS (`-control-tls`, `-control-mtls`), and optional private/metadata origin rejection (`-block-private-origins`).
- **High-Throughput Edge Data Plane (`cmd/slave`, `internal/edge`, `internal/proxy`, `internal/cache`):**
  - Dual-stack **HTTP/1.1, HTTP/2, and HTTP/3 (QUIC)** with `Alt-Svc` advertisement (honoring `-advertise-quic-addr`), dynamic Brotli/Gzip negotiation (`Vary: Accept-Encoding`), pooled writers/buffers, and bounded origin decompression.
  - **Two-Tier Cache:** 64-shard RAM LRU paired with Pebble metadata/LRU/null-framed prefix index (`PurgeExact`, `PurgePrefix`), generation-isolated disk blobs, and startup orphan GC; large assets stream simultaneously to disk and client via pooled 32 KiB buffers (`PutStream`).
  - **Correct HTTP Semantics:** `singleflight` miss collapse decoupled from first-caller cancellation, `HEAD` `Content-Length` preservation, `If-None-Match` (`304`), deduplicated background `stale-while-revalidate`, `Range` (`206 Partial Content`), query param normalization (`ignore_query_params`), custom `vary_headers`, cookie/path bypass rules, and `Set-Cookie` cache-leak protection (`strip_response_cookies`).
  - **P2P Origin Shielding:** Deterministic FNV-32a `HashRing` lookup over mTLS (`/_lambda/peer`) with client `Vary` header forwarding (`X-Cache: PEER-HIT`).
- **Edge Security, Resilience & Observability:**
  - **Compiled RE2 WAF Engine (`waf.go`):** Inspects URI, request headers (`User-Agent`, `Referer`, `Cookie`, `X-Forwarded-Host`), and optional bodies against built-in signatures (`waf-sqli`, `waf-xss`, `waf-rce`, `waf-ssti`, `waf-path-traversal`, `waf-sensitive-path`, `waf-null-byte`, `waf-crlf`, `waf-scanner`, `waf-sqli-probe`) plus per-origin `custom_waf_rules`, anomaly scoring (`waf_score_threshold`), and `off` / `on` / `detect` modes.
  - **Rate Limiting & IP Hygiene:** 64-shard lock-striped bounded LRU per-IP token buckets (`cluster_rate_limit_rps` auto-scaled across active edges), trusted-proxy right-to-left `X-Forwarded-For` parsing (`-trusted-proxies`), and DB-persisted IP/CIDR blocklists.
  - **Circuit Breaker & SSRF Protection:** Per-origin passive circuit breaker (`503` + `X-Lambda-Circuit: open`, `X-Cache: STALE-ERROR` fallback) and optional socket-level `-block-private-origins` DNS-rebinding protection via [internal/netguard/ssrf.go](internal/netguard/ssrf.go).
  - **Telemetry:** Prometheus `/metrics` exporters on both Master and Edge (`-edge-metrics-addr`) including circuit breaker counters/gauges and latency histograms, plus structured `log/slog` (`-log-format=json|text`).
- **Geo/Latency DNS & L7 Router (`cmd/router` & `internal/routing`):**
  - Geo-proximity and live RTT scoring over EDNS0 Client Subnet mappings (`-subnets`), regional hostnames, IP `A`/`AAAA`, and hostname `CNAME` DNS answers alongside L7 `redirect` and reverse-`proxy` modes.

---

## Architectural Topology

<details>
<summary>System Dataflow Overview</summary>

```text
                       ┌──────────────────────────────────┐
                       │     PostgreSQL (HA / Replica)    │
                       │ slaves, slave_peers, origins,    │
                       │ tasks, security_bans, configs,   │
                       │ masters, cluster_events          │
                       └────────────────▲─────────────────┘
                                        │ pgx + LISTEN/NOTIFY
             ┌──────────────────────────┼──────────────────────────┐
             ▼                                                     ▼
┌─────────────────────────┐                           ┌─────────────────────────┐
│    Master (Leader)      │◄────── ClusterBus ───────►│    Master (Follower)    │
│  gRPC mTLS + HTTP/HTTPS │                           │  gRPC mTLS + HTTP/HTTPS │
└────────────▲────────────┘                           └────────────▲────────────┘
             │ Control Stream (TLS 1.3 mTLS + ChaCha20-Poly1305)   │
    ┌────────┴──────────────────────┐                     ┌────────┴────────┐
    ▼                               ▼                     ▼                 │
┌───────────────────┐     ┌───────────────────┐   ┌───────────────────┐     │
│   Edge Node TR    │◄mTLS│   Edge Node DE    │◄──│   Edge Node NL    │     │
│ H1/H2/H3 + WAF/CB │ P2P │ H1/H2/H3 + WAF/CB │P2P│ H1/H2/H3 + WAF/CB │     │
└─────────▲─────────┘     └─────────▲─────────┘   └─────────▲─────────┘     │
          │                         │                       │               │
          └─────────────────────────┼───────────────────────┘               │
                                    │ Origin Fetch + Dialer SSRF Guard      │
                             ┌──────▼──────┐                                │
                             │   Origins   │                                │
                             └─────────────┘                                │
                                                                            │
┌─────────────────────────┐                                                 │
│   Router (cmd/router)   │───── GET /api/v1/edges (HTTP / HTTPS mTLS) ─────┘
│  GeoDNS + L7 Redirect   │
└───────────▲─────────────┘
            │
         Clients
```

</details>

---

## Prerequisites & Compilation

### System Requirements
- **Operating System:** Linux (`amd64` / `arm64`) recommended for production QUIC & BBR `sysctl` tuning
- **Toolchain:** Go `1.26.0`+
- **Control Plane Database:** PostgreSQL 16+ (default DSN port `5099`)
- **Optional Tooling:** `docker` (for `make test-db` / `make cdn-lab` / container image), `openssl` (`./scripts/gen_certs.sh`), `protoc` (`make proto`)

### Build Procedure

```bash
# Generate local mTLS CA and leaf certs into certs/
make certs

# Compile all 5 binaries into bin/
make build

# Build static hardened container binaries via multi-stage Dockerfile
docker build -f deploy/Dockerfile -t lambda-cdn:local .
```

The build produces the following binaries under `bin/`:
- `bin/master` — Control Plane server (gRPC mTLS, HA leader election, Control REST API, Prometheus `/metrics`)
- `bin/slave` — Edge Data Plane + Control session node (`HTTP/1.1`, `HTTP/2`, `HTTP/3`, P2P shield, WAF, Pebble cache)
- `bin/router` — Geo/Latency DNS (`miekg/dns`) and L7 `redirect`/`proxy` router
- `bin/cdnbench` — Built-in mock Origin server (`-serve-origin`) and HTTP/1.1–2–3 CDN load generator
- `bin/benchmark` — gRPC Control Plane connection & heartbeat stress client

---

## Usage Guide

### 1) Control Plane Master (`master`)

```bash
./bin/master \
  -addr :8443 \
  -metrics-addr 127.0.0.1:9090 \
  -cert certs/master.crt \
  -key certs/master.key \
  -ca certs/ca.crt \
  -db-primary "postgres://lambda:lambda@127.0.0.1:5099/lambda?sslmode=disable" \
  -control-token-file /etc/lambda/control-token \
  -payload-key-file /etc/lambda/payload-key \
  -control-tls \
  -control-mtls \
  -block-private-origins \
  -log-format json
```

### 2) Distributed Edge Node (`slave`)

Run on each PoP / Edge machine:

```bash
./bin/slave \
  -master <MASTER_IP>:8443 \
  -id edge-tr-01 \
  -region tr \
  -cert certs/edge-tr-01.crt \
  -key certs/edge-tr-01.key \
  -ca certs/ca.crt \
  -payload-key-file /etc/lambda/payload-key \
  -edge-addr :443 \
  -edge-quic-addr :443 \
  -edge-p2p-addr :9443 \
  -edge-metrics-addr 127.0.0.1:9100 \
  -advertise-edge-addr edge-tr.example.com:443 \
  -advertise-quic-addr edge-tr.example.com:443 \
  -advertise-p2p-addr 10.10.0.11:9443 \
  -cache-dir /var/cache/lambda \
  -cache-mem-mb 256 \
  -cache-disk-mb 4096 \
  -rate-limit-rps 200 \
  -trusted-proxies 10.10.0.0/24 \
  -waf=true \
  -block-private-origins \
  -log-format json
```

### 3) GeoDNS & L7 Router (`router`)

```bash
./bin/router \
  -control https://<MASTER_IP>:9090 \
  -control-token-file /etc/lambda/control-token \
  -control-cert certs/router.crt \
  -control-key certs/router.key \
  -ca certs/ca.crt \
  -http-addr :8080 \
  -mode redirect \
  -dns-addr :53 \
  -domain cdn.example.com \
  -subnets "10.1.0.0/16=tr,10.2.0.0/16=de" \
  -log-format json
```

### 4) Native MCP Server (`lambda-mcp`)

```bash
# Print ready-to-paste client configuration (claude_code, cursor, antigravity, codex)
./bin/lambda-mcp -print-client-config antigravity -control http://127.0.0.1:9090 -control-token-file /etc/lambda/control-token

# Run stdio JSON-RPC 2.0 MCP server directly
./bin/lambda-mcp -control https://127.0.0.1:9090 -ca certs/ca.crt -control-token-file /etc/lambda/control-token
```

### 5) Production Docker Compose, Systemd & Kernel Tuning

Ready-to-run production manifests live under [deploy/](deploy/):
- [deploy/docker-compose.prod.yml](deploy/docker-compose.prod.yml) — Launches PostgreSQL (`:5099`), `master`, `edge`, and `router` with read-only secret mounts and health checks.
- [deploy/Dockerfile](deploy/Dockerfile) — Multi-stage non-root Alpine image (`USER lambda`, `cap_net_bind_service=+ep` on `lambda-edge` and `lambda-router`).
- [deploy/sysctl/99-lambda-cdn.conf](deploy/sysctl/99-lambda-cdn.conf) — Increases UDP socket buffers (`net.core.rmem_max = 7500000`) for HTTP/3 QUIC and enables BBR congestion control.
- [deploy/systemd/lambda-master.service](deploy/systemd/lambda-master.service), [deploy/systemd/lambda-edge.service](deploy/systemd/lambda-edge.service), [deploy/systemd/lambda-router.service](deploy/systemd/lambda-router.service) — Hardened `systemd` service units.

---

## Subsystems & Package Map

| Subsystem | Package / Binary | Responsibilities |
| :--- | :--- | :--- |
| **Control Master** | [`cmd/master`](cmd/master/main.go) | gRPC mTLS stream server, HA leader loop, REST + Prometheus endpoints (HTTP/HTTPS/mTLS) |
| **Control REST API** | [`internal/controlhttp`](internal/controlhttp/server.go) | Bearer auth, `/api/v1/origins`, `/purge`, `/edges`, `/security/bans`, `/config`, SSRF gate |
| **Storage & Bus** | [`internal/storage`](internal/storage/postgres.go) | Embedded migrations `001`–`010`, primary/replica PG, advisory locks, enrollment tokens, `LISTEN/NOTIFY` ClusterBus |
| **Discovery & Join** | [`internal/discovery`](internal/discovery/discovery.go) | Zero-touch CSR enrollment (`-join`), DNS SRV (`-discovery-srv`), UDP LAN/multicast discovery (`-lan-discover`) |
| **MCP Server** | [`cmd/lambda-mcp`](cmd/lambda-mcp/main.go) · [`internal/mcp`](internal/mcp/server.go) | Pure-Go `stdio` JSON-RPC 2.0 MCP server (12 tools for cluster orchestration, join tokens, drain, WAF, purge) |
| **Edge Runtime** | [`cmd/slave`](cmd/slave/main.go) · [`internal/edge`](internal/edge/runtime.go) | Multi-master failover rotation, ACME bootstrap, dynamic `origin_sync`/`purge_cache`/`master_sync`/`drain_edge` |
| **Edge Proxy & Shield** | [`internal/proxy`](internal/proxy/edge.go) | HTTP/1.1 + H2 + H3 QUIC serving, Brotli/Gzip, mTLS `/_lambda/peer`, RE2 WAF, Circuit Breaker, Metrics |
| **Two-Tier Cache** | [`internal/cache`](internal/cache/store.go) | 64-shard RAM LRU, Pebble metadata index, streaming disk blobs, HTTP `Vary`/SWR/cookie safety |
| **SSRF Guard** | [`internal/netguard`](internal/netguard/ssrf.go) | Private/loopback/metadata IP validation + `net.Dialer.Control` DNS-rebinding protection |
| **GeoDNS & L7 Router** | [`cmd/router`](cmd/router/main.go) · [`internal/routing`](internal/routing/router.go) | RTT probing, EDNS0/subnet region scoring, DNS `A`/`AAAA`/`CNAME`, L7 `redirect`/`proxy` |
| **Security & Crypto** | [`internal/authentication`](internal/authentication/mtls.go) · [`internal/protocol`](internal/protocol) | mTLS identity extraction, RFC 8555 ACME manager, ChaCha20-Poly1305 payload codec |
| **CDN Benchmark** | [`cmd/cdnbench`](cmd/cdnbench/main.go) | Multi-asset test origin (`-serve-origin`) & HTTP/1.1–2–3 edge benchmark CLI |

---

## Verification & Test Suites

Run the full verification pipeline locally before committing or deploying:

```bash
# 1. Static analysis & build
make vet
make build

# 2. Full unit, integration, and stress suites with Go race detector
make test

# 3. Live PostgreSQL storage, migrations, advisory-lock failover & ClusterBus LISTEN/NOTIFY tests
make test-db

# 4. Vulnerability scan (Go & dependencies)
make vuln

# 5. End-to-end 3-Edge CDN lab + HTTP/2 & HTTP/3 QUIC benchmarks
make cdn-lab
```

---

## Documentation

| Area | Key Guides |
| :--- | :--- |
| **Architecture** | [System Architecture Overview](docs/ARCHITECTURE.md) · [Protobuf gRPC Contract](api/control/v1/control.proto) · [Shared Wire Types](pkg/protocol/cdn.go) |
| **Protocol & HA** | [Control Plane & Edge Mesh Protocol](docs/PROTOCOL.md) · [Multi-Master Cluster Bus](internal/storage/cluster_bus.go) |
| **Deployment** | [Production Docker Compose](deploy/docker-compose.prod.yml) · [Dockerfile](deploy/Dockerfile) · [QUIC/BBR Sysctl](deploy/sysctl/99-lambda-cdn.conf) · [Systemd Units](deploy/systemd) |
| **Benchmarking** | [Performance & Benchmark Report](docs/BENCHMARKS.md) · [3-Edge Lab Harness](scripts/run_cdn_lab.sh) · [Go Micro-Benchmarks](tests/benchmark) |
| **Security & CI** | [SSRF & Dialer Guard](internal/netguard/ssrf.go) · [RE2 WAF Engine](internal/proxy/waf.go) · [GitHub Quality Workflow](.github/workflows/quality.yml) |

---

## Security & Responsible Operation

- Always run `cmd/master` behind `-control-token-file` and enable `-control-tls` / `-control-mtls` whenever the Control API crosses untrusted networks.
- Enable `-block-private-origins` on both Master and Edge nodes when onboarding untrusted or multi-tenant Origin domains to prevent loopback, RFC 1918, ULA, and cloud metadata (`169.254.169.254`) SSRF and DNS-rebinding attacks.
- Keep Edge private mTLS certificates separate from public TLS/ACME certificates (Lambda enforces ACME dynamic host validation so unauthorized SNI probes never fall back to cluster mTLS identity certs).

---

## Contributors

- **Mehmet Okur** ([@Mehmet8-Dev](https://github.com/Mehmet8-Dev)) — Creator & Architect
