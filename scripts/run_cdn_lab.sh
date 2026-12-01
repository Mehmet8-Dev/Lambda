#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

DB_PORT="${LAMBDA_DB_PORT:-5199}"
ROUTER_HTTP_PORT="${LAMBDA_ROUTER_HTTP_PORT:-18070}"
DB_CONTAINER="lambda_cdn_postgres_${DB_PORT}"
LAB_DIR="$(mktemp -d /tmp/lambda-cdn-lab.XXXXXX)"
PIDS=()

cleanup() {
  echo "[lab] stopping processes..."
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

echo "[lab] starting PostgreSQL container ($DB_CONTAINER) on 127.0.0.1:$DB_PORT..."
docker rm -f "$DB_CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$DB_CONTAINER" \
  -e POSTGRES_USER=lambda \
  -e POSTGRES_PASSWORD=lambda \
  -e POSTGRES_DB=lambda \
  -p "127.0.0.1:${DB_PORT}:5432" \
  postgres:16-alpine >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$DB_CONTAINER" pg_isready -U lambda -d lambda >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

echo "[lab] building binaries..."
make build >/dev/null

echo "[lab] generating CA + edge mTLS certs..."
./scripts/gen_certs.sh "$LAB_DIR/certs" edge-tr edge-de edge-nl >/dev/null
printf "lambda-lab-control-token\n" > "$LAB_DIR/control-token"
openssl rand -hex 32 > "$LAB_DIR/payload-key"

DSN="postgres://lambda:lambda@127.0.0.1:${DB_PORT}/lambda?sslmode=disable"

echo "[lab] starting Origin server on 127.0.0.1:9009..."
./bin/cdnbench -serve-origin 127.0.0.1:9009 >"$LAB_DIR/origin.log" 2>&1 &
PIDS+=($!)

echo "[lab] starting Control Plane (Master) on :8443 (HTTP :9090)..."
./bin/master \
  -addr 127.0.0.1:8443 \
  -metrics-addr 127.0.0.1:9090 \
  -cert "$LAB_DIR/certs/master.crt" \
  -key "$LAB_DIR/certs/master.key" \
  -ca "$LAB_DIR/certs/ca.crt" \
  -db-primary "$DSN" \
  -control-token-file "$LAB_DIR/control-token" \
  -payload-key-file "$LAB_DIR/payload-key" \
  >"$LAB_DIR/master.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:9090/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 0.3
done

start_edge() {
  local id="$1" region="$2" http_port="$3" p2p_port="$4"
  ./bin/slave \
    -master 127.0.0.1:8443 \
    -id "$id" \
    -region "$region" \
    -cert "$LAB_DIR/certs/${id}.crt" \
    -key "$LAB_DIR/certs/${id}.key" \
    -ca "$LAB_DIR/certs/ca.crt" \
    -payload-key-file "$LAB_DIR/payload-key" \
    -edge-addr "127.0.0.1:${http_port}" \
    -edge-quic-addr "127.0.0.1:${http_port}" \
    -edge-p2p-addr "127.0.0.1:${p2p_port}" \
    -cache-dir "$LAB_DIR/cache-${id}" \
    >"$LAB_DIR/${id}.log" 2>&1 &
  PIDS+=($!)
}

echo "[lab] starting 3 Edge nodes (TR :8444, DE :8445, NL :8446)..."
start_edge edge-tr tr 8444 9444
start_edge edge-de de 8445 9445
start_edge edge-nl nl 8446 9446

sleep 1.5

echo "[lab] registering Origin cdn.example.local -> http://127.0.0.1:9009..."
curl -fsS -X PUT http://127.0.0.1:9090/api/v1/origins \
  -H "Authorization: Bearer lambda-lab-control-token" \
  -H "Content-Type: application/json" \
  -d '{"host":"cdn.example.local","origin_url":"http://127.0.0.1:9009","default_ttl_seconds":60,"stale_while_revalidate_seconds":15,"ignore_query_params":["utm_source","fbclid"],"vary_headers":["Accept-Language"],"bypass_path_prefixes":["/admin"]}'
echo

echo "[lab] starting Router (L7 :${ROUTER_HTTP_PORT} + DNS :1053)..."
./bin/router \
  -control http://127.0.0.1:9090 \
  -control-token-file "$LAB_DIR/control-token" \
  -http-addr "127.0.0.1:${ROUTER_HTTP_PORT}" \
  -mode proxy \
  -dns-addr 127.0.0.1:1053 \
  -domain cdn.example.local \
  -ca "$LAB_DIR/certs/ca.crt" \
  >"$LAB_DIR/router.log" 2>&1 &
PIDS+=($!)

sleep 1.0

echo "[lab] running HTTP/2 benchmark across 3 edges..."
./bin/cdnbench \
  -targets "https://127.0.0.1:8444,https://127.0.0.1:8445,https://127.0.0.1:8446" \
  -host cdn.example.local \
  -proto h2 \
  -encoding br \
  -ca "$LAB_DIR/certs/ca.crt" \
  -c 16 -n 1500 \
  -origin-stats-url http://127.0.0.1:9009/_origin/stats

echo "[lab] running HTTP/3 (QUIC) benchmark across 3 edges..."
./bin/cdnbench \
  -targets "https://127.0.0.1:8444,https://127.0.0.1:8445,https://127.0.0.1:8446" \
  -host cdn.example.local \
  -proto h3 \
  -encoding gzip \
  -ca "$LAB_DIR/certs/ca.crt" \
  -c 8 -n 600 \
  -origin-stats-url http://127.0.0.1:9009/_origin/stats

echo "[lab] verifying L7 Router routing + cache hit (before purge)..."
PRE_HEADERS="$(curl -fsS -D - -o /dev/null -H "Host: cdn.example.local" -H "X-Client-Region: tr" "http://127.0.0.1:${ROUTER_HTTP_PORT}/static/app.js")"
printf "%s\n" "$PRE_HEADERS" | grep -iE '^(HTTP/|X-Routed-Edge:|X-Edge-ID:|X-Cache:)'
printf "%s\n" "$PRE_HEADERS" | grep -qi '^X-Routed-Edge: edge-tr'
printf "%s\n" "$PRE_HEADERS" | grep -qi '^X-Cache: HIT'

echo "[lab] verifying real-time cache purge..."
curl -fsS -X POST http://127.0.0.1:9090/api/v1/purge \
  -H "Authorization: Bearer lambda-lab-control-token" \
  -H "Content-Type: application/json" \
  -d '{"host":"cdn.example.local","mode":"prefix","path":"/static/"}'
echo

sleep 0.3
echo "[lab] verifying cache MISS after purge via L7 Router..."
POST_HEADERS="$(curl -fsS -D - -o /dev/null -H "Host: cdn.example.local" -H "X-Client-Region: tr" "http://127.0.0.1:${ROUTER_HTTP_PORT}/static/app.js")"
printf "%s\n" "$POST_HEADERS" | grep -iE '^(HTTP/|X-Routed-Edge:|X-Edge-ID:|X-Cache:)'
printf "%s\n" "$POST_HEADERS" | grep -qi '^X-Cache: MISS'

echo "[lab] verifying Edge WAF blocks traversal/SQLi (HTTP 403)..."
WAF_CODE="$(curl -s -o /dev/null -w "%{http_code}" -H "Host: cdn.example.local" "http://127.0.0.1:${ROUTER_HTTP_PORT}/static/%2e%2e%2fetc/passwd")"
echo "WAF HTTP status: $WAF_CODE"
test "$WAF_CODE" = "403"

sleep 5.2
echo "[lab] Control Plane /api/v1/edges snapshot:"
curl -fsS http://127.0.0.1:9090/api/v1/edges \
  -H "Authorization: Bearer lambda-lab-control-token"
echo

echo "[lab] Control Plane Prometheus CDN metrics:"
curl -fsS http://127.0.0.1:9090/metrics | grep '^lambda_cdn_' || true
