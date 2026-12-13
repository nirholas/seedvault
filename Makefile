.PHONY: build test run-api run-proxy run-worker clean

GO ?= $(shell which go 2>/dev/null || echo /opt/homebrew/bin/go)

build:
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o bin/seedvault ./cmd/seedvault
	CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o bin/seedvault-api ./cmd/seedvault-api
	CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o bin/seedvault-seeder ./cmd/seedvault-seeder
	@echo "Built static binaries in ./bin/"

test:
	CGO_ENABLED=0 $(GO) test -v -count=1 ./...

run-api: build
	./bin/seedvault-api --addr :8080 --data-dir ./data --seed-file ./spec/seed_tier0_noahs_ark.json --web-dir ./web

run-proxy: build
	./bin/seedvault serve --addr 127.0.0.1:8081 --catalog http://127.0.0.1:8080 --concurrency 16 --p2p

run-worker: build
	./bin/seedvault worker --api http://127.0.0.1:8080 --worker-id local-worker

clean:
	rm -rf bin data
