.PHONY: test vet build run-db-migrate run-db-status

test:
	go test -race ./...

vet:
	go vet ./...

build:
	go build -trimpath -ldflags="-s -w" -o bin/pico-personal ./cmd/pico-personal

run-db-migrate:
	go run ./cmd/pico-personal db migrate

run-db-status:
	go run ./cmd/pico-personal db status
