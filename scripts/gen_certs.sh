#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-certs}"
SLAVE_ID="${2:-slave-01}"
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
  -extfile <(printf "subjectAltName=DNS:lambda-master,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth") 2>/dev/null

# 3. Slave
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$OUT_DIR/slave.key" -out "$OUT_DIR/slave.csr" \
  -subj "/CN=$SLAVE_ID" 2>/dev/null

openssl x509 -req -in "$OUT_DIR/slave.csr" -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -out "$OUT_DIR/slave.crt" -days 365 \
  -extfile <(printf "extendedKeyUsage=clientAuth") 2>/dev/null

rm -f "$OUT_DIR"/*.csr "$OUT_DIR"/*.srl
echo "Generated mTLS certs in $OUT_DIR/ (slave CN=$SLAVE_ID)"
