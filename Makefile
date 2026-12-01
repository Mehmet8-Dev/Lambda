.PHONY: test test-db vet vuln proto certs build run-master run-slave bench bench-all cdn-lab scale-lab

test:
	go test -race -count=1 ./...

test-db:
	@cid=$$(docker run -d -e POSTGRES_USER=lambda -e POSTGRES_PASSWORD=lambda -e POSTGRES_DB=lambda -p 127.0.0.1::5432 postgres:16-alpine); \
	port=$$(docker port $$cid 5432/tcp | head -n1 | awk -F: '{print $$NF}'); \
	for i in $$(seq 1 30); do docker exec $$cid pg_isready -U lambda -d lambda >/dev/null 2>&1 && break; sleep 0.3; done; \
	LAMBDA_TEST_PG_DSN="postgres://lambda:lambda@127.0.0.1:$$port/lambda?sslmode=disable" go test -v -race -count=1 ./internal/storage; \
	rc=$$?; docker rm -f $$cid >/dev/null 2>&1 || true; exit $$rc

vet:
	go vet ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

proto:
	PATH="$$PATH:$$HOME/go/bin" protoc --go_out=. --go_opt=paths=source_relative --go-grpc_out=. --go-grpc_opt=paths=source_relative api/control/v1/control.proto

certs:
	./scripts/gen_certs.sh certs slave-01

build:
	mkdir -p bin
	go build -o bin/master ./cmd/master
	go build -o bin/slave ./cmd/slave
	go build -o bin/router ./cmd/router
	go build -o bin/cdnbench ./cmd/cdnbench
	go build -o bin/benchmark ./cmd/benchmark
	go build -o bin/lambda-mcp ./cmd/lambda-mcp

run-master:
	go run ./cmd/master

run-slave:
	go run ./cmd/slave -id slave-01

bench:
	go run ./cmd/benchmark -conns 100 -msgs 10

bench-all:
	go test -bench=. -benchmem ./tests/benchmark

cdn-lab:
	./scripts/run_cdn_lab.sh

scale-lab:
	./scripts/run_scale_lab.sh
