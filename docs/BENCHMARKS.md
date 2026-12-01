# Lambda — Performance & Benchmark Report

This document records measured micro-benchmarks and end-to-end 3-Edge Distributed CDN lab runs on `linux/amd64` (`AMD Ryzen 5 5600H`).

---

## 1. Running Benchmarks

```bash
# Control Plane micro-benchmarks
go test -bench=. -benchmem ./tests/benchmark

# Full local 3-Edge CDN lab (Docker PostgreSQL + 1 Master + 3 Edges + 1 Origin + 1 Router)
make cdn-lab

# Custom CDN load test against live Edge nodes
go run ./cmd/cdnbench \
  -targets https://127.0.0.1:8444,https://127.0.0.1:8445,https://127.0.0.1:8446 \
  -host cdn.example.local -proto h2 -encoding br -c 16 -n 1500
```

---

## 2. Control Plane & Edge Micro-Benchmarks

Measured with `go test -bench=. -benchmem ./tests/benchmark`:

| Benchmark | Time / Op | Memory / Op | Allocations |
| :--- | :--- | :--- | :--- |
| `BenchmarkBrokerPublish-12` | `106.6 ns/op` | `0 B/op` | `0 allocs/op` |
| `BenchmarkPayloadCodecEncrypt-12` | `317.7 ns/op` | `304 B/op` | `2 allocs/op` |
| `BenchmarkCacheStoreGetMemory-12` | `392.9 ns/op` | `496 B/op` | `5 allocs/op` |
| `BenchmarkCacheStoreGetDisk-12` | `20327 ns/op` | `2859 B/op` | `36 allocs/op` |
| `BenchmarkSecurityGuardInspectWAF-12` | `1183 ns/op` | `208 B/op` | `6 allocs/op` |
| `BenchmarkEdgeServeHTTPMemoryHit-12` | `5008 ns/op` | `3543 B/op` | `42 allocs/op` |

---

## 3. Distributed CDN Lab Benchmarks (1 Master + 3 Edges + 1 Origin + 1 Router)

Measured via [scripts/run_cdn_lab.sh](file:///home/mehmet/Lambda/scripts/run_cdn_lab.sh) across 4 mixed assets (`/static/app.js`, `/static/style.css`, `/api/data.json`, `/media/blob.bin`) with TLS 1.3, 64-shard RAM LRU + Pebble disk cache, mTLS P2P Origin Shield, and Edge WAF enabled:

| Protocol / Encoding | Requests | Throughput | Bandwidth | Cache Hit Ratio | Origin Offload | P50 / P95 / P99 Latency |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **HTTP/2 (`br`)** (`-c 16 -n 1500`) | `1500 ok, 0 err` | `8023.0 req/s` | `501.72 MiB/s` | `99.87%` (`HIT=1498`, `MISS=2`) | `99.87%` | `1.453ms / 4.301ms / 10.439ms` |
| **HTTP/3 QUIC (`gzip`)** (`-c 8 -n 600`) | `600 ok, 0 err` | `5207.9 req/s` | `325.80 MiB/s` | `99.00%` (`HIT=591`, `PEER-HIT=3`, `MISS=6`) | `99.00%` | `1.061ms / 3.926ms / 5.698ms` |

Cluster-wide Prometheus snapshot after the benchmark, L7 routing, purge, and WAF verification:
* `lambda_cdn_cache_hit_ratio`: `0.991477`
* `lambda_cdn_origin_offload_ratio`: `0.995907`
* `lambda_cdn_edge_waf_blocked_total{edge="edge-nl",region="nl"}`: `1` (HTTP `403` on traversal probe)
