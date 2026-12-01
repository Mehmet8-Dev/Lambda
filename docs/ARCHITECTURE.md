# Lambda — Distributed CDN & Control Plane Architecture

This document describes the architecture, strict Control/Data Plane separation, modular package boundaries, and scaling design of **Lambda**.

---

## 1. High-Level Topology

Lambda separates cluster coordination (**Control Plane**) from user traffic delivery (**Data Plane**) so client HTTP/HTTPS/HTTP3 requests never traverse the Control Plane:

```text
                       ┌────────────────────────────────┐
                       │    PostgreSQL (HA / Replica)   │
                       │  slaves, slave_peers, origins, │
                       │  tasks, masters, cluster_events│
                       └───────────────▲────────────────┘
                                       │ pgx + LISTEN/NOTIFY
            ┌──────────────────────────┼──────────────────────────┐
            ▼                                                     ▼
┌────────────────────────┐                             ┌────────────────────────┐
│   Master (Leader)      │◄─────── ClusterBus ────────►│   Master (Follower)    │
│  gRPC mTLS + HTTP API  │                             │  gRPC mTLS + HTTP API  │
└───────────▲────────────┘                             └───────────▲────────────┘
            │ Control Stream (mTLS + ChaCha20-Poly1305)            │
   ┌────────┴───────────────────┐                         ┌────────┴────────┐
   ▼                            ▼                         ▼                 │
┌───────────────┐        ┌───────────────┐         ┌───────────────┐        │
│ Edge Node TR  │◄─mTLS─►│ Edge Node DE  │◄──mTLS─►│ Edge Node NL  │        │
│ H1/H2/H3+WAF  │  P2P   │ H1/H2/H3+WAF  │   P2P   │ H1/H2/H3+WAF  │        │
└──────▲────────┘        └───────▲───────┘         └───────▲───────┘        │
       │                         │                         │                │
       └─────────────────────────┼─────────────────────────┘                │
                                 │ Cache Miss / Shield Fill                 │
                          ┌──────▼──────┐                                   │
                          │   Origins   │                                   │
                          └─────────────┘                                   │
                                                                            │
┌────────────────────────┐                                                  │
│   Router (cmd/router)  │────── GET /api/v1/edges (sync & RTT probe) ──────┘
│  GeoDNS + L7 Redirect  │
└──────────▲─────────────┘
           │
        Clients
```

---

## 2. Modularity Principles

1. **Entrypoint Isolation (`cmd/`):**
   * [cmd/master](file:///home/mehmet/Lambda/cmd/master/main.go), [cmd/slave](file:///home/mehmet/Lambda/cmd/slave/main.go), [cmd/router](file:///home/mehmet/Lambda/cmd/router/main.go), [cmd/cdnbench](file:///home/mehmet/Lambda/cmd/cdnbench/main.go), and [cmd/benchmark](file:///home/mehmet/Lambda/cmd/benchmark/main.go) perform only CLI flag parsing, dependency wiring, and OS signal shutdown.
   * Node orchestration logic for Slave/Edge nodes lives in [internal/edge/runtime.go](file:///home/mehmet/Lambda/internal/edge/runtime.go).
2. **Cohesive `internal/` Packages:**
   * `internal/transport`: Bidirectional gRPC stream server, protobuf mapping, and custom DNS/TLS dialer.
   * `internal/protocol`: Optional end-to-end ChaCha20-Poly1305 payload codec.
   * `internal/authentication`: mTLS certificate verification, exponential backoff, and RFC 8555 ACME (`autocert.Manager`) certificate automation.
   * `internal/authorization`: Action-based allowlist policy for tasks and CDN control commands.
   * `internal/connection`: Lock-safe session registry and topic pub/sub `Broker`.
   * `internal/storage`: PostgreSQL persistence, embedded migrations (`001`–`009`), advisory-lock leader election with automatic follower failover, persistent `security_bans`/`configs`, and `ClusterBus` (`LISTEN/NOTIFY` + reconnect catch-up).
   * `internal/telemetry`: Rate-limited heartbeat tracker (`1/s` sustained, `burst 3`), stale TTL sweeper, and `log/slog` configuration.
   * `internal/scheduler`: Bounded task worker pool, DB poller (`FOR UPDATE SKIP LOCKED`), and FNV-32a `HashRing`.
   * `internal/netguard`: Private/loopback/metadata IP SSRF blocklist (`ValidatePublicOriginURL`) and socket-level `net.Dialer.Control` DNS-rebinding guard (`NewOriginDialer`).
   * `internal/controlhttp`: Bearer-protected REST API (with optional `-control-tls` / `-control-mtls` and `-block-private-origins`) for tasks, shards, origins, purge, edge inventory, persistent security bans, and dynamic global Edge config.
   * `internal/cache`: 64-shard RAM LRU, Pebble-backed disk metadata/LRU/null-framed host index, generation-safe disk blobs (`PutStream`), and HTTP caching policy (`Set-Cookie` protection, query normalization, `Vary`, bypass rules).
   * `internal/proxy`: Edge HTTP/1.1 + HTTP/2 + HTTP/3 (`quic-go`) server, pooled Brotli/Gzip compression, mTLS P2P Origin Shield with `Vary` forwarding, per-origin passive circuit breaker + `STALE-ERROR` fallback, SSRF-safe origin URL resolution + dialer guard, sharded bounded per-IP rate limiting, trusted-proxy XFF parsing, and compiled RE2 WAF engine with anomaly scoring.
   * `internal/routing`: Health/RTT probing, pre-parsed CIDR region/load scoring, GeoDNS server (`miekg/dns`, `A`/`AAAA`/`CNAME`), and L7 HTTP redirect/proxy handler.
   * `internal/metrics`: Prometheus text exposition for Control Plane (with short DB scrape TTL cache) and per-Edge CDN counters + request latency histograms.
3. **Shared Contracts (`pkg/protocol/`):**
   * Houses `Envelope`, `OriginRule`, `PurgeRequest`, `EdgeTelemetry`, `EdgeNodeInfo`, and `SecuritySyncPayload` without leaking internal implementation details.

---

## 3. Data Plane Request Lifecycle

1. **Ingress & Security:** Request arrives over HTTP/1.1, HTTP/2, or HTTP/3 (with optional ACME TLS). [SecurityGuard](file:///home/mehmet/Lambda/internal/proxy/security.go) checks static + cluster-synced IP/CIDR blocklists, per-origin WAF overrides (`off` / `on` / `detect`, `disabled_waf_rules`, optional `POST/PUT` body inspection), and cluster-scaled per-IP token-bucket rate limits.
2. **Host & Bypass Evaluation:** `Host` selects the `OriginRule`. Non-cacheable methods, `Cache-Control: no-store`, `bypass_path_prefixes`, and `bypass_cookies` route directly to Origin (`X-Cache: BYPASS`).
3. **Key Normalization:** Query parameters in `ignore_query_params` are stripped and sorted; `vary_headers` and `Accept-Encoding` (`br`, `gzip`, or `identity` for `Range`) form the canonical key.
4. **Tiered Cache Lookup:**
   * **Tier 1 (RAM):** 64-shard bounded LRU serves hot objects with zero disk I/O (`X-Cache: HIT`, `X-Cache-Tier: memory`).
   * **Tier 2 (Disk):** Pebble index resolves flat `.body` files for zero-buffer `io.Copy` and `Range` (`206 Partial Content`) streaming (`X-Cache-Tier: disk`).
   * **SWR / Conditional Revalidation:** Stale entries within `stale-while-revalidate` return immediately (`X-Cache: STALE`) while revalidating asynchronously; expired entries with an `ETag` issue `If-None-Match` (`304` refreshes TTL).
5. **Singleflight & P2P Origin Shield:** Concurrent cold misses collapse via `singleflight`. If another online Edge owns the key on the consistent `HashRing`, the Edge fetches from that peer over mTLS (`/_lambda/peer`, `X-Cache: PEER-HIT`). If the peer is unavailable or self is the owner, the Edge fetches from Origin — streaming objects above `MemoryObjectMaxBytes` directly to disk and the client simultaneously (`X-Cache-Tier: disk-stream`).
6. **Cookie Safety:** Origin responses carrying `Set-Cookie` are never cached unless `strip_response_cookies: true` is explicitly configured on the `OriginRule`, in which case `Set-Cookie` is stripped prior to caching.
