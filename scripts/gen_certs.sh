#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-certs}"
shift || true
SLAVES=("$@")
if [ ${#SLAVES[@]} -eq 0 ]; then
  SLAVES=("slave-01")
fi
mkdir -p "$OUT_DIR"

# 1. CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$OUT_DIR/ca.key" -out "$OUT_DIR/ca.crt" -days 365 \
  -subj "/CN=lambda-ca" 2>/dev/null

# 2. Master
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$OUT_DIR/master.key" -out "$OUT_DIR/master.csr" \
  -subj "/CN=lambda-master" 2>/dev/null

openssl x509 -req -in "$OUT_DIR/master.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/master.crt" -days 365 \
  -extfile <(printf "subjectAltName=DNS:lambda-master,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth") 2>/dev/null

# 3. Slaves / Edge Nodes (with serverAuth + clientAuth + SAN for HTTP/2, HTTP/3 & P2P mTLS)
FIRST=1
for SLAVE_ID in "${SLAVES[@]}"; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT_DIR/${SLAVE_ID}.key" -out "$OUT_DIR/${SLAVE_ID}.csr" \
    -subj "/CN=$SLAVE_ID" 2>/dev/null

  openssl x509 -req -in "$OUT_DIR/${SLAVE_ID}.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
    -out "$OUT_DIR/${SLAVE_ID}.crt" -days 365 \
    -extfile <(printf "subjectAltName=DNS:localhost,DNS:*.lambda.local,DNS:cdn.example.local,DNS:*.cdn.example.local,DNS:%s,IP:127.0.0.1,IP:127.0.0.2,IP:127.0.0.3,IP:127.0.0.4\nextendedKeyUsage=serverAuth,clientAuth" "$SLAVE_ID") 2>/dev/null

  if [ "$FIRST" -eq 1 ]; then
    cp "$OUT_DIR/${SLAVE_ID}.crt" "$OUT_DIR/slave.crt"
    cp "$OUT_DIR/${SLAVE_ID}.key" "$OUT_DIR/slave.key"
    FIRST=0
  fi
done

rm -f "$OUT_DIR"/*.csr "$OUT_DIR"/*.srl
echo "Generated mTLS & Edge TLS certs in $OUT_DIR/ (nodes: ${SLAVES[*]})"
