#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# Ensure generous open-file limit for Pebble DBs + 25-30 concurrent peers + multi-master streams.
if [ "$(ulimit -n)" -lt 8192 ] 2>/dev/null; then
  ulimit -n 8192 2>/dev/null || true
fi

MASTER_COUNT="${LAMBDA_MASTER_COUNT:-3}"
EDGE_COUNT="${LAMBDA_EDGE_COUNT:-25}"
DB_PORT="${LAMBDA_DB_PORT:-5299}"
ORIGIN_PORT="${LAMBDA_ORIGIN_PORT:-19009}"
ROUTER_HTTP_PORT="${LAMBDA_ROUTER_HTTP_PORT:-28080}"
ROUTER_DNS_PORT="${LAMBDA_ROUTER_DNS_PORT:-21053}"
MASTER_GRPC_BASE="${LAMBDA_MASTER_GRPC_BASE:-28400}"
MASTER_HTTP_BASE="${LAMBDA_MASTER_HTTP_BASE:-29000}"
EDGE_HTTP_BASE="${LAMBDA_EDGE_HTTP_BASE:-28500}"
EDGE_P2P_BASE="${LAMBDA_EDGE_P2P_BASE:-29500}"
EDGE_METRICS_BASE="${LAMBDA_EDGE_METRICS_BASE:-30500}"

DB_CONTAINER="lambda_scale_postgres_${DB_PORT}"
LAB_DIR="$(mktemp -d /tmp/lambda-scale-lab.XXXXXX)"
PIDS=()
REGIONS=(tr de nl us jp)

cleanup() {
  echo "[scale-lab] stopping all processes..."
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ "${KEEP_DB:-0}" != "1" ]; then
    docker rm -f "$DB_CONTAINER" >/dev/null 2>&1 || true
  fi
  rm -rf "$LAB_DIR"
}
trap cleanup EXIT

echo "[scale-lab] starting Docker PostgreSQL ($DB_CONTAINER) on 127.0.0.1:$DB_PORT (max_connections=300)..."
docker rm -f "$DB_CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$DB_CONTAINER" \
  -e POSTGRES_USER=lambda \
  -e POSTGRES_PASSWORD=lambda \
  -e POSTGRES_DB=lambda \
  -p "127.0.0.1:${DB_PORT}:5432" \
  postgres:16-alpine \
  postgres -c max_connections=300 >/dev/null

for _ in $(seq 1 40); do
  if docker exec "$DB_CONTAINER" pg_isready -U lambda -d lambda >/dev/null 2>&1; then
    break
  fi
  sleep 0.3
done

echo "[scale-lab] building Lambda binaries..."
make build >/dev/null

EDGE_IDS=()
for i in $(seq 1 "$EDGE_COUNT"); do
  EDGE_IDS+=("$(printf 'edge-%02d' "$i")")
done

echo "[scale-lab] generating mTLS CA + master + ${EDGE_COUNT} edge certs..."
./scripts/gen_certs.sh "$LAB_DIR/certs" "${EDGE_IDS[@]}" >/dev/null
printf "lambda-scale-control-token\n" > "$LAB_DIR/control-token"
openssl rand -hex 32 > "$LAB_DIR/payload-key"

DSN="postgres://lambda:lambda@127.0.0.1:${DB_PORT}/lambda?sslmode=disable"
TOKEN="lambda-scale-control-token"

echo "[scale-lab] starting Origin server on 127.0.0.1:${ORIGIN_PORT}..."
./bin/cdnbench -serve-origin "127.0.0.1:${ORIGIN_PORT}" >"$LAB_DIR/origin.log" 2>&1 &
PIDS+=($!)

MASTER_PIDS=()
MASTER_HTTP_ADDRS=()
MASTER_GRPC_ADDRS=()

echo "[scale-lab] starting ${MASTER_COUNT} Masters (Leader + Followers sharing PG + LISTEN/NOTIFY ClusterBus)..."
for m in $(seq 1 "$MASTER_COUNT"); do
  m_id="$(printf 'master-%02d' "$m")"
  g_port=$((MASTER_GRPC_BASE + m))
  h_port=$((MASTER_HTTP_BASE + m))
  MASTER_GRPC_ADDRS+=("127.0.0.1:${g_port}")
  MASTER_HTTP_ADDRS+=("127.0.0.1:${h_port}")

  ./bin/master \
    -master-id "$m_id" \
    -addr "127.0.0.1:${g_port}" \
    -metrics-addr "127.0.0.1:${h_port}" \
    -cert "$LAB_DIR/certs/master.crt" \
    -key "$LAB_DIR/certs/master.key" \
    -ca "$LAB_DIR/certs/ca.crt" \
    -ca-key "$LAB_DIR/certs/ca.key" \
    -db-primary "$DSN" \
    -control-token-file "$LAB_DIR/control-token" \
    -payload-key-file "$LAB_DIR/payload-key" \
    >"$LAB_DIR/${m_id}.log" 2>&1 &
  pid=$!
  PIDS+=("$pid")
  MASTER_PIDS+=("$pid")
done

for idx in $(seq 0 $((MASTER_COUNT - 1))); do
  h_addr="${MASTER_HTTP_ADDRS[$idx]}"
  for _ in $(seq 1 40); do
    if curl -fsS "http://${h_addr}/healthz" >/dev/null 2>&1; then
      break
    fi
    sleep 0.25
  done
done

MASTER_GRPC_CSV="$(IFS=,; echo "${MASTER_GRPC_ADDRS[*]}")"
echo "[scale-lab] starting ${EDGE_COUNT} Edge peers across 5 regions distributed across ${MASTER_COUNT} Masters (with multi-master failover)..."
EDGE_TARGETS=()
EDGE_HTTP_ADDRS=()
EDGE_METRICS_ADDRS=()
for i in $(seq 1 "$EDGE_COUNT"); do
  id="$(printf 'edge-%02d' "$i")"
  reg="${REGIONS[$(( (i - 1) % ${#REGIONS[@]} ))]}"
  m_idx=$(( (i - 1) % MASTER_COUNT ))
  master_grpc="${MASTER_GRPC_ADDRS[$m_idx]}"
  h_port=$((EDGE_HTTP_BASE + i))
  p2p_port=$((EDGE_P2P_BASE + i))
  met_port=$((EDGE_METRICS_BASE + i))

  EDGE_HTTP_ADDRS+=("127.0.0.1:${h_port}")
  EDGE_METRICS_ADDRS+=("127.0.0.1:${met_port}")
  EDGE_TARGETS+=("https://127.0.0.1:${h_port}")

  ./bin/slave \
    -master "$master_grpc" \
    -masters "$MASTER_GRPC_CSV" \
    -id "$id" \
    -region "$reg" \
    -cert "$LAB_DIR/certs/${id}.crt" \
    -key "$LAB_DIR/certs/${id}.key" \
    -ca "$LAB_DIR/certs/ca.crt" \
    -payload-key-file "$LAB_DIR/payload-key" \
    -edge-addr "127.0.0.1:${h_port}" \
    -edge-quic-addr "127.0.0.1:${h_port}" \
    -edge-p2p-addr "127.0.0.1:${p2p_port}" \
    -edge-metrics-addr "127.0.0.1:${met_port}" \
    -cache-dir "$LAB_DIR/cache-${id}" \
    -cache-mem-mb 16 \
    -cache-disk-mb 64 \
    -waf=true \
    >"$LAB_DIR/${id}.log" 2>&1 &
  PIDS+=($!)
done

echo "[scale-lab] waiting for all ${EDGE_COUNT} Edge peers to report online..."
ONLINE_COUNT=0
for _ in $(seq 1 50); do
  EDGES_JSON="$(curl -fsS -H "Authorization: Bearer $TOKEN" "http://${MASTER_HTTP_ADDRS[0]}/api/v1/edges" || echo "{}")"
  ONLINE_COUNT="$(printf '%s' "$EDGES_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(1 for e in d.get("edges",[]) if e.get("status")=="online"))' 2>/dev/null || echo 0)"
  if [ "$ONLINE_COUNT" -ge "$EDGE_COUNT" ]; then
    break
  fi
  sleep 0.3
done
echo "[scale-lab] online peers in Control Plane: ${ONLINE_COUNT}/${EDGE_COUNT}"
test "$ONLINE_COUNT" -eq "$EDGE_COUNT"

echo "[scale-lab] registering Origin cdn.example.local on master-01 (testing ClusterBus fanout across all ${MASTER_COUNT} Masters)..."
curl -fsS -X PUT "http://${MASTER_HTTP_ADDRS[0]}/api/v1/origins" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"host\":\"cdn.example.local\",\"origin_url\":\"http://127.0.0.1:${ORIGIN_PORT}\",\"default_ttl_seconds\":60,\"stale_while_revalidate_seconds\":15,\"ignore_query_params\":[\"utm_source\",\"fbclid\"],\"vary_headers\":[\"Accept-Language\"],\"bypass_path_prefixes\":[\"/admin\"]}"
echo
sleep 1.0

echo "[scale-lab] verifying cross-master origin_sync reached Edges connected to master-01, master-02, master-03..."
for idx in 0 1 2; do
  if [ "$idx" -lt "$EDGE_COUNT" ]; then
    edge_addr="${EDGE_HTTP_ADDRS[$idx]}"
    code="$(curl -s --cacert "$LAB_DIR/certs/ca.crt" -o /dev/null -w "%{http_code}" -H "Host: cdn.example.local" "https://${edge_addr}/static/probe-init")"
    echo "  -> edge-0$((idx + 1)) (master-0$(( (idx % MASTER_COUNT) + 1 ))) HTTP=$code"
    test "$code" = "200"
  fi
done

echo "[scale-lab] === P2P Content Sharing & Origin Shielding Test across ${EDGE_COUNT} Peers ==="
ORIGIN_BEFORE_P2P="$(curl -fsS "http://127.0.0.1:${ORIGIN_PORT}/_origin/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["hits"])')"
SHARED_ITEMS=12

# Phase 1: Seed 12 unique content paths via edge-01..edge-03 (P2P HashRing places each object on its owner peer).
for k in $(seq 1 "$SHARED_ITEMS"); do
  seed_idx=$(( (k - 1) % EDGE_COUNT ))
  seed_addr="${EDGE_HTTP_ADDRS[$seed_idx]}"
  curl -fsS --cacert "$LAB_DIR/certs/ca.crt" -o /dev/null -H "Host: cdn.example.local" "https://${seed_addr}/shared/obj-${k}.txt"
done
ORIGIN_AFTER_SEED="$(curl -fsS "http://127.0.0.1:${ORIGIN_PORT}/_origin/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["hits"])')"
SEED_ORIGIN_HITS=$((ORIGIN_AFTER_SEED - ORIGIN_BEFORE_P2P))

# Phase 2: Request all 12 objects from ALL 25 peers (total EDGE_COUNT * 12 requests) and measure PEER-HIT / HIT / MISS & origin delta!
P2P_LOG="$LAB_DIR/p2p_fanout.txt"
: > "$P2P_LOG"
for k in $(seq 1 "$SHARED_ITEMS"); do
  for i in $(seq 0 $((EDGE_COUNT - 1))); do
    e_addr="${EDGE_HTTP_ADDRS[$i]}"
    hdrs="$(curl -s --cacert "$LAB_DIR/certs/ca.crt" -D - -o /dev/null -H "Host: cdn.example.local" "https://${e_addr}/shared/obj-${k}.txt" | tr -d '\r')"
    xc="$(printf '%s\n' "$hdrs" | awk -F': ' 'tolower($1)=="x-cache"{print $2}' | tail -n1)"
    xp="$(printf '%s\n' "$hdrs" | awk -F': ' 'tolower($1)=="x-cache-peer"{print $2}' | tail -n1)"
    printf "%s %s\n" "${xc:-NONE}" "${xp:-self}" >> "$P2P_LOG"
  done
done

ORIGIN_AFTER_FANOUT="$(curl -fsS "http://127.0.0.1:${ORIGIN_PORT}/_origin/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["hits"])')"
FANOUT_ORIGIN_HITS=$((ORIGIN_AFTER_FANOUT - ORIGIN_AFTER_SEED))
TOTAL_FANOUT_REQS=$((SHARED_ITEMS * EDGE_COUNT))

python3 - "$P2P_LOG" "$SEED_ORIGIN_HITS" "$FANOUT_ORIGIN_HITS" "$TOTAL_FANOUT_REQS" <<'PY'
import sys, collections
path, seed_hits, fan_hits, total_reqs = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
counts = collections.Counter()
peers = collections.Counter()
with open(path) as f:
    for line in f:
        parts = line.strip().split()
        if len(parts) >= 1:
            counts[parts[0]] += 1
        if len(parts) >= 2 and parts[1] != "self":
            peers[parts[1]] += 1
offload = (1.0 - (fan_hits / total_reqs)) * 100.0 if total_reqs else 0.0
print(f"  Phase 1 (12 unique objects seeded): origin_hits={seed_hits}")
print(f"  Phase 2 ({total_reqs} requests across all edges): status_counts={dict(counts)}")
print(f"  Phase 2 additional Origin fetches: {fan_hits} (Fanout Origin Offload={offload:.2f}%)")
print(f"  Distinct HashRing Shield Peers serving content: {len(peers)} -> top5={peers.most_common(5)}")
if fan_hits > 2:
    print(f"ERROR: expected near-zero additional origin hits in P2P fanout, got {fan_hits}", file=sys.stderr)
    sys.exit(1)
PY

echo "[scale-lab] running HTTP/2 (br) load benchmark across all ${EDGE_COUNT} Edge targets..."
TARGETS_CSV="$(IFS=,; echo "${EDGE_TARGETS[*]}")"
./bin/cdnbench \
  -targets "$TARGETS_CSV" \
  -host cdn.example.local \
  -proto h2 \
  -encoding br \
  -ca "$LAB_DIR/certs/ca.crt" \
  -c 32 -n 5000 \
  -origin-stats-url "http://127.0.0.1:${ORIGIN_PORT}/_origin/stats"

echo "[scale-lab] running HTTP/3 (QUIC gzip) load benchmark across all ${EDGE_COUNT} Edge targets..."
./bin/cdnbench \
  -targets "$TARGETS_CSV" \
  -host cdn.example.local \
  -proto h3 \
  -encoding gzip \
  -ca "$LAB_DIR/certs/ca.crt" \
  -c 16 -n 2000 \
  -origin-stats-url "http://127.0.0.1:${ORIGIN_PORT}/_origin/stats"

echo "[scale-lab] starting Router (L7 :${ROUTER_HTTP_PORT} + GeoDNS :${ROUTER_DNS_PORT})..."
./bin/router \
  -control "http://${MASTER_HTTP_ADDRS[0]}" \
  -control-token-file "$LAB_DIR/control-token" \
  -http-addr "127.0.0.1:${ROUTER_HTTP_PORT}" \
  -mode proxy \
  -dns-addr "127.0.0.1:${ROUTER_DNS_PORT}" \
  -domain cdn.example.local \
  -ca "$LAB_DIR/certs/ca.crt" \
  >"$LAB_DIR/router.log" 2>&1 &
PIDS+=($!)
sleep 1.2

echo "[scale-lab] verifying L7 Router Geo-selection & HIT flow across regions..."
for reg in tr de nl us jp; do
  hdrs="$(curl -fsS -D - -o /dev/null -H "Host: cdn.example.local" -H "X-Client-Region: ${reg}" "http://127.0.0.1:${ROUTER_HTTP_PORT}/static/app.js" | tr -d '\r')"
  routed="$(printf '%s\n' "$hdrs" | awk -F': ' 'tolower($1)=="x-routed-edge"{print $2}' | tail -n1)"
  xc="$(printf '%s\n' "$hdrs" | awk -F': ' 'tolower($1)=="x-cache"{print $2}' | tail -n1)"
  echo "  -> region=${reg} routed=${routed} x-cache=${xc}"
  test -n "$routed"
done

echo "[scale-lab] === Multi-Master Failover Verification (${MASTER_COUNT} Masters) ==="
LEADER_IDX=""
for idx in $(seq 0 $((MASTER_COUNT - 1))); do
  h_addr="${MASTER_HTTP_ADDRS[$idx]}"
  code="$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST "http://${h_addr}/api/v1/tasks" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"slave_id":"edge-01","action":"ping"}')"
  if [ "$code" = "201" ]; then
    LEADER_IDX="$idx"
    break
  fi
done
echo "  Current Leader index: ${LEADER_IDX} (master-0$((LEADER_IDX + 1)), PID=${MASTER_PIDS[$LEADER_IDX]})"
test -n "$LEADER_IDX"

echo "  Killing Leader master-0$((LEADER_IDX + 1)) to trigger automatic advisory-lock failover..."
kill -TERM "${MASTER_PIDS[$LEADER_IDX]}" 2>/dev/null || true
wait "${MASTER_PIDS[$LEADER_IDX]}" 2>/dev/null || true

NEW_LEADER_IDX=""
for _ in $(seq 1 30); do
  for idx in $(seq 0 $((MASTER_COUNT - 1))); do
    if [ "$idx" = "$LEADER_IDX" ]; then
      continue
    fi
    h_addr="${MASTER_HTTP_ADDRS[$idx]}"
    code="$(curl -s -o /dev/null -w "%{http_code}" \
      -X POST "http://${h_addr}/api/v1/tasks" \
      -H "Authorization: Bearer $TOKEN" \
      -H "Content-Type: application/json" \
      -d '{"slave_id":"edge-02","action":"ping"}' || echo 000)"
    if [ "$code" = "201" ]; then
      NEW_LEADER_IDX="$idx"
      break 2
    fi
  done
  sleep 0.5
done
echo "  New promoted Leader index: ${NEW_LEADER_IDX} (master-0$((NEW_LEADER_IDX + 1)))"
test -n "$NEW_LEADER_IDX"

SURVIVOR_HTTP="${MASTER_HTTP_ADDRS[$NEW_LEADER_IDX]}"
echo "[scale-lab] verifying Cluster Purge via newly promoted Leader (${SURVIVOR_HTTP}) reaches all surviving Edges..."
curl -fsS -X POST "http://${SURVIVOR_HTTP}/api/v1/purge" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"host":"cdn.example.local","mode":"prefix","path":"/shared/"}'
echo
sleep 0.5

# Pick an Edge connected to a DIFFERENT surviving Master than NEW_LEADER_IDX to prove ClusterBus cross-master fanout after failover.
CHECK_EDGE_IDX=0
for i in $(seq 0 $((EDGE_COUNT - 1))); do
  m_idx=$(( i % MASTER_COUNT ))
  if [ "$m_idx" != "$LEADER_IDX" ] && [ "$m_idx" != "$NEW_LEADER_IDX" ]; then
    CHECK_EDGE_IDX="$i"
    break
  fi
done
CHECK_EDGE_ADDR="${EDGE_HTTP_ADDRS[$CHECK_EDGE_IDX]}"
AFTER_PURGE_CACHE="$(curl -fsS --cacert "$LAB_DIR/certs/ca.crt" -D - -o /dev/null -H "Host: cdn.example.local" "https://${CHECK_EDGE_ADDR}/shared/obj-1.txt" | tr -d '\r' | awk -F': ' 'tolower($1)=="x-cache"{print $2}' | tail -n1)"
echo "  Edge $(printf 'edge-%02d' "$((CHECK_EDGE_IDX + 1))") (on surviving follower master) after purge X-Cache=${AFTER_PURGE_CACHE}"
test "$AFTER_PURGE_CACHE" = "MISS" || test "$AFTER_PURGE_CACHE" = "PEER-HIT"

echo "[scale-lab] verifying Edge WAF (403) + dynamic Security Ban (403 -> 200) via ClusterBus..."
WAF_CODE="$(curl -s -o /dev/null -w "%{http_code}" -H "Host: cdn.example.local" "http://127.0.0.1:${ROUTER_HTTP_PORT}/shared/%2e%2e%2fetc/passwd")"
echo "  WAF probe HTTP status: ${WAF_CODE}"
test "$WAF_CODE" = "403"

curl -fsS -X POST "http://${SURVIVOR_HTTP}/api/v1/security/bans" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"blocked_ips":["127.0.0.1"]}' >/dev/null
sleep 0.5
BAN_CODE="$(curl -s --cacert "$LAB_DIR/certs/ca.crt" -o /dev/null -w "%{http_code}" -H "Host: cdn.example.local" "https://${CHECK_EDGE_ADDR}/shared/obj-1.txt")"
echo "  Dynamic ban on ${CHECK_EDGE_ADDR} HTTP status: ${BAN_CODE}"
test "$BAN_CODE" = "403"

curl -fsS -X POST "http://${SURVIVOR_HTTP}/api/v1/security/bans" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"blocked_ips":[]}' >/dev/null
sleep 0.5
UNBAN_CODE="$(curl -s --cacert "$LAB_DIR/certs/ca.crt" -o /dev/null -w "%{http_code}" -H "Host: cdn.example.local" "https://${CHECK_EDGE_ADDR}/shared/obj-1.txt")"
echo "  Unban recovery on ${CHECK_EDGE_ADDR} HTTP status: ${UNBAN_CODE}"
test "$UNBAN_CODE" = "200"

echo "[scale-lab] === Zero-Touch Join Enrollment + Drain + Native MCP Verification ==="
JOIN_TOKEN="$(curl -fsS -X POST "http://${SURVIVOR_HTTP}/api/v1/enrollment-tokens" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"region":"tr","max_uses":1,"ttl_seconds":300}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
test -n "$JOIN_TOKEN"
JOIN_HTTP_PORT=$((EDGE_HTTP_BASE + EDGE_COUNT + 1))
JOIN_P2P_PORT=$((EDGE_P2P_BASE + EDGE_COUNT + 1))
mkdir -p "$LAB_DIR/join-certs"
./bin/slave \
  -id "edge-join-01" \
  -join "http://${SURVIVOR_HTTP}" \
  -join-token "$JOIN_TOKEN" \
  -cert "$LAB_DIR/join-certs/edge.crt" \
  -key "$LAB_DIR/join-certs/edge.key" \
  -ca "$LAB_DIR/join-certs/ca.crt" \
  -payload-key-file "$LAB_DIR/payload-key" \
  -edge-addr "127.0.0.1:${JOIN_HTTP_PORT}" \
  -edge-quic-addr "127.0.0.1:${JOIN_HTTP_PORT}" \
  -edge-p2p-addr "127.0.0.1:${JOIN_P2P_PORT}" \
  -cache-dir "$LAB_DIR/cache-join-01" \
  -cache-mem-mb 8 -cache-disk-mb 32 \
  >"$LAB_DIR/edge-join-01.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 30); do
  if curl -fsS --cacert "$LAB_DIR/join-certs/ca.crt" "https://127.0.0.1:${JOIN_HTTP_PORT}/_lambda/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
echo "  Enrolled edge-join-01 healthy via auto-signed CSR cert!"

curl -fsS -X POST "http://${SURVIVOR_HTTP}/api/v1/edges/edge-join-01/drain" -H "Authorization: Bearer $TOKEN" >/dev/null
sleep 0.3
DRAIN_CODE="$(curl -s --cacert "$LAB_DIR/join-certs/ca.crt" -o /dev/null -w "%{http_code}" "https://127.0.0.1:${JOIN_HTTP_PORT}/_lambda/health")"
echo "  edge-join-01 health status during drain: ${DRAIN_CODE}"
test "$DRAIN_CODE" = "503"
curl -fsS -X POST "http://${SURVIVOR_HTTP}/api/v1/edges/edge-join-01/undrain" -H "Authorization: Bearer $TOKEN" >/dev/null
sleep 0.3
UNDRAIN_CODE="$(curl -s --cacert "$LAB_DIR/join-certs/ca.crt" -o /dev/null -w "%{http_code}" "https://127.0.0.1:${JOIN_HTTP_PORT}/_lambda/health")"
echo "  edge-join-01 health status after undrain: ${UNDRAIN_CODE}"
test "$UNDRAIN_CODE" = "200"

MCP_OUT="$(printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lambda_cluster_status","arguments":{}}}\n' | ./bin/lambda-mcp -control "http://${SURVIVOR_HTTP}" -control-token-file "$LAB_DIR/control-token")"
echo "  MCP lambda_cluster_status: ${MCP_OUT}"
printf '%s' "$MCP_OUT" | grep -q '"isError":false'

sleep 5.2
echo "[scale-lab] Cluster Prometheus summary from promoted Leader (${SURVIVOR_HTTP}/metrics):"
curl -fsS "http://${SURVIVOR_HTTP}/metrics" | grep -E '^(lambda_cdn_cache_hit_ratio|lambda_cdn_origin_offload_ratio|lambda_tasks_|lambda_pg_stat_activity_connections)' || true
echo "[scale-lab] SUCCESS: ${EDGE_COUNT} peers + ${MASTER_COUNT} masters + join + drain + MCP verified!"
