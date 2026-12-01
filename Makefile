.PHONY: test vet vuln proto certs build run-master run-slave bench cdn-lab

test:
	go test -race -count=1 ./...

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

run-master:
	go run ./cmd/master

run-slave:
	go run ./cmd/slave -id slave-01

bench:
	go run ./cmd/benchmark -conns 100 -msgs 10

cdn-lab:
	./scripts/run_cdn_lab.sh
