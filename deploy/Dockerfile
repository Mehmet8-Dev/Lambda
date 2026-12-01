# Multi-stage build for Lambda Control Plane, Edge Data Plane, and Router
FROM golang:1.26-alpine AS builder
WORKDIR /src

RUN apk add --no-cache ca-certificates git
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/master ./cmd/master && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/slave ./cmd/slave && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/router ./cmd/router && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cdnbench ./cmd/cdnbench

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata libcap wget && \
    adduser -D -H -u 10001 lambda && \
    mkdir -p /var/cache/lambda /var/lib/lambda/acme && \
    chown -R 10001:10001 /var/cache/lambda /var/lib/lambda
WORKDIR /app
COPY --from=builder /out/master /usr/local/bin/lambda-master
COPY --from=builder /out/slave /usr/local/bin/lambda-edge
COPY --from=builder /out/router /usr/local/bin/lambda-router
COPY --from=builder /out/cdnbench /usr/local/bin/lambda-cdnbench
RUN setcap cap_net_bind_service=+ep /usr/local/bin/lambda-edge && \
    setcap cap_net_bind_service=+ep /usr/local/bin/lambda-router

USER lambda
ENTRYPOINT ["/usr/local/bin/lambda-edge"]
