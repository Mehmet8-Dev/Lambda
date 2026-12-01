#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

SECRETS_DIR="$ROOT_DIR/deploy/lab-secrets"
mkdir -p "$SECRETS_DIR"

if [ ! -f "$SECRETS_DIR/ca.crt" ] || [ ! -f "$SECRETS_DIR/edge-jp.crt" ]; then
  echo "[5peer-lab] generating mTLS certificates in deploy/lab-secrets..."
  ./scripts/gen_certs.sh "$SECRETS_DIR" edge-tr edge-de edge-nl edge-us edge-jp >/dev/null
fi

if [ ! -f "$SECRETS_DIR/control-token" ]; then
  printf "lambda-docker-lab-token\n" > "$SECRETS_DIR/control-token"
fi

if [ ! -f "$SECRETS_DIR/payload-key" ]; then
  openssl rand -hex 32 > "$SECRETS_DIR/payload-key"
fi

chmod 644 "$SECRETS_DIR"/*

echo "[5peer-lab] building and starting Docker Compose stack (1 Master + 5 Edges + PostgreSQL + Origin + Router)..."
docker compose -f deploy/docker-compose.5peer.yml up -d --build

TOKEN="$(tr -d '\r\n' < "$SECRETS_DIR/control-token")"

echo "[5peer-lab] waiting for Master Control API (http://127.0.0.1:19090/healthz)..."
for _ in $(seq 1 40); do
  if curl -fsS http://127.0.0.1:19090/healthz >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

echo "[5peer-lab] waiting for all 5 Edge peers to register online..."
ONLINE=0
for _ in $(seq 1 40); do
  EDGES_JSON="$(curl -fsS -H "Authorization: Bearer $TOKEN" http://127.0.0.1:19090/api/v1/edges 2>/dev/null || echo "{}")"
  ONLINE="$(printf '%s' "$EDGES_JSON" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(sum(1 for e in d.get("edges",[]) if e.get("status")=="online"))' 2>/dev/null || echo 0)"
  if [ "$ONLINE" -ge 5 ]; then
    break
  fi
  sleep 0.5
done
echo "[5peer-lab] online edges: ${ONLINE}/5"
test "$ONLINE" -eq 5

echo "[5peer-lab] registering Origin cdn.example.local -> http://origin:19009..."
curl -fsS -X PUT http://127.0.0.1:19090/api/v1/origins \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"host":"cdn.example.local","origin_url":"http://origin:19009","default_ttl_seconds":60,"stale_while_revalidate_seconds":15,"ignore_query_params":["utm_source","fbclid"],"vary_headers":["Accept-Language"],"bypass_path_prefixes":["/admin"],"waf_mode":"on"}'
echo

echo "[5peer-lab] waiting for Router (http://127.0.0.1:18070) to sync all 5 Edges..."
for _ in $(seq 1 24); do
  if curl -fsS -o /dev/null -H "Host: cdn.example.local" -H "X-Client-Region: tr" http://127.0.0.1:18070/static/app.js 2>/dev/null; then
    break
  fi
  sleep 0.5
done

echo "[5peer-lab] verifying live L7 Router -> Edge cache flow (tr, de, nl, us, jp)..."
for reg in tr de nl us jp; do
  hdrs="$(curl -fsS -D - -o /dev/null -H "Host: cdn.example.local" -H "X-Client-Region: ${reg}" http://127.0.0.1:18070/static/app.js | tr -d '\r')"
  routed="$(printf '%s\n' "$hdrs" | awk -F': ' 'tolower($1)=="x-routed-edge"{print $2}' | tail -n1)"
  xc="$(printf '%s\n' "$hdrs" | awk -F': ' 'tolower($1)=="x-cache"{print $2}' | tail -n1)"
  echo "  -> region=${reg} routed=${routed} x-cache=${xc}"
done

echo
echo "[5peer-lab] Stack is UP and running in the background:"
echo "  Control API / Metrics : http://127.0.0.1:19090  (Bearer: ${TOKEN})"
echo "  L7 HTTP Router        : http://127.0.0.1:18070  (Host: cdn.example.local)"
echo "  GeoDNS                : 127.0.0.1:11053 (UDP)"
echo "  Edges (HTTPS+H3)      : 127.0.0.1:18444 (tr), 18445 (de), 18446 (nl), 18447 (us), 18448 (jp)"
echo "  Origin                : http://127.0.0.1:19009"
echo "  Stop anytime with     : docker compose -f deploy/docker-compose.5peer.yml down"
