BINARY_GATEWAY := mcp-tunnel-gateway
BINARY_AGENT   := mcp-tunnel-agent
DIST_DIR       := dist
PLATFORMS      := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64
VERSION        ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT         ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE     ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PKG_VER        := github.com/jonyhy96/mcp-tunnel/pkg/protocol
LDFLAGS        := -s -w -X $(PKG_VER).Version=$(VERSION) -X $(PKG_VER).Commit=$(COMMIT) -X $(PKG_VER).BuildDate=$(BUILD_DATE)

.PHONY: all build vet test test-race clean cross e2e check-install-script

all: vet test-race build

vet:
	go vet ./...

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(BINARY_GATEWAY) ./cmd/gateway
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(BINARY_AGENT) ./cmd/agent

cross:
	rm -rf $(DIST_DIR) && mkdir -p $(DIST_DIR)
	@for plat in $(PLATFORMS); do \
		os=$${plat%/*}; arch=$${plat#*/}; \
		echo "Building $$os/$$arch ($(VERSION))..."; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="$(LDFLAGS)" \
			-o $(DIST_DIR)/$(BINARY_GATEWAY)-$$os-$$arch ./cmd/gateway; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags="$(LDFLAGS)" \
			-o $(DIST_DIR)/$(BINARY_AGENT)-$$os-$$arch ./cmd/agent; \
	done
	cd $(DIST_DIR) && for f in *; do sha256sum "$$f" > "$$f.sha256"; done && sha256sum mcp-tunnel-* | grep -v '\.sha256$$' > checksums.txt

check-install-script:
	bash -n install/agent.sh
	bash install/agent.sh --dry-run --gateway wss://mcp.example.com/agent/ws --agent-id dry-box

e2e: build
	python3 scripts/e2e_smoke.py

clean:
	rm -rf bin $(DIST_DIR)
