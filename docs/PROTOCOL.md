# Lambda — Control Plane & Edge Mesh Protocol Specification

This document specifies the wire contracts, authentication rules, encryption scheme, and message lifecycles between Control Plane Masters, Edge/Slave nodes, and Peer Edges.

---

## 1. Control Plane Transport (`ControlService.Stream`)

Defined in [api/control/v1/control.proto](file:///home/mehmet/Lambda/api/control/v1/control.proto), Masters and Slaves/Edges communicate over a persistent bidirectional gRPC stream wrapped in TLS 1.3 mTLS:

* **mTLS Identity Binding:** On stream initiation, the first `Envelope` MUST have `type = REGISTER` and a non-empty `sender_id` matching the peer certificate's `CommonName` (or first DNS SAN). Every subsequent message must carry the exact same `sender_id`.
* **Clock Skew Guard:** Messages with `timestamp == 0` or `|now - timestamp| > 5m` are rejected.
* **Topic Access Control:**
  * Every authenticated session is automatically subscribed to `slave.<id>` and `all`. Unsubscribing from these built-in topics is forbidden.
  * Client-initiated `PUBLISH` and `SUBSCRIBE` are restricted to application topics prefixed with `user.`. System topics (`all`, `slave.*`) are Master-controlled.
* **Optional E2E Payload Encryption:** When `-payload-key-file` / `-payload-key-hex` is configured (32-byte key), all non-`REGISTER` payloads with `len(payload) > 0` are encrypted using **ChaCha20-Poly1305** with a random 12-byte nonce and Additional Authenticated Data (AAD) `SenderID + ":" + Type`.

---

## 2. Message Types & CDN Control Actions

| `MessageType` | Direction | Semantics |
| :--- | :--- | :--- |
| `REGISTER` | Edge -> Master | Registers node identity, capabilities, `region`, `edge_http_addr`, `edge_quic_addr`, `edge_p2p_addr`, and `peer_addr`. Triggers `peer_list` broadcast and initial `origin_sync`. |
| `HEARTBEAT` | Edge -> Master | Sent every 5s. Rate-limited per node (1 req/s sustained, burst 3). Carries JSON-encoded `EdgeTelemetry` (`cache_hits`, `cache_misses`, `peer_hits`, `rate_limited`, `waf_blocked`, `bytes_served`, `origin_bytes`, `active_conns`, `cache_objects`, `cache_bytes`). |
| `TASK` | Master -> Edge | Dispatches scheduled jobs or CDN control broadcasts (`origin_sync`, `purge_cache`, `security_sync`). |
| `ACK` | Bidirectional | Master sends `event=peer_list` (`[]PeerRecord`) and `event=subscribed`; Edge confirms task receipt with `event=task_received`. |
| `RESULT` / `ERROR` | Edge -> Master | Reports task execution outcome correlated via `correlation_id`. |

### CDN Broadcast Actions (`Type = TASK`, `Topic = all`)

1. **`origin_sync`:** Payload is `[]protocol.OriginRule`. Updates host routing, TTL, query-stripping, `Vary`, cookie safety, rate limits, compiled RE2 WAF overrides (`waf_mode`, `disabled_waf_rules`, `waf_inspect_body`, `waf_score_threshold`, `custom_waf_rules`), and policy state in memory on every connected Edge.
2. **`purge_cache`:** Payload is `protocol.PurgeRequest` (`{"host":"...", "mode":"exact|prefix", "path":"..."}`). Purges matching entries from both the 64-shard RAM LRU and Pebble disk store.
3. **`security_sync`:** Payload is `protocol.SecuritySyncPayload` (`{"blocked_ips":["..."]}`). Persisted in `security_bans`, distributed across all Edges immediately, and synced automatically to late-joining Edges upon `REGISTER`.
4. **`config_sync`:** Payload is `protocol.EdgeConfigPayload` (`enable_waf`, `rate_limit_rps`, `rate_limit_burst`, `max_uri_length`, `blocked_user_agents`). Persisted in `configs` and synced dynamically across connected and newly registered Edges.

---

## 3. Multi-Master Cluster Bus

When multiple Master instances share PostgreSQL:
* One Master holds the PostgreSQL advisory lock (`leaderLockID`) to poll the `tasks` lease table (`pending -> leased -> delivered -> completed|failed`, max 5 attempts before `dead_letter`). Follower Masters periodically retry advisory-lock acquisition and promote automatically on leader loss (explicitly calling `pg_advisory_unlock` on graceful step-down).
* Every Master (leader and followers) subscribes to PostgreSQL `LISTEN lambda_control_events` via [cluster_bus.go](file:///home/mehmet/Lambda/internal/storage/cluster_bus.go) and catches up on missed `cluster_events` rows (`id > last_event_id`) upon reconnect.
* Any broadcast (`peer_list`, `origin_sync`, `purge_cache`, `security_sync`, `config_sync`) persists an event row in `cluster_events` and emits `NOTIFY`, ensuring follower Masters immediately replay the envelope to Edges attached to them.

---

## 4. Edge-to-Edge P2P Cache Protocol (`/_lambda/peer`)

* **Endpoint:** `GET https://<edge_p2p_addr>/_lambda/peer?key=...&method=...&host=...&path=...&enc=...&vary=...`
* **Security:** Dedicated TLS 1.3 listener configured with `tls.RequireAndVerifyClientCert` against the cluster CA. Requests without verified peer chains return `401 Unauthorized`.
* **Consistent-Hash Origin Shielding:** The requesting Edge picks the deterministic shard owner via `HashRing.Get(cacheKey)`. If the owner already holds the object, it responds `200 OK` with `X-Lambda-Peer-Status: HIT` and base64 JSON metadata in `X-Lambda-Cache-Meta`. On a miss at the owner, the owner fetches from Origin under `singleflight`, stores it locally, and returns `X-Lambda-Peer-Status: SHIELD-MISS`.
