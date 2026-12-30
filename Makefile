GO ?= $(shell if [ -x "$(HOME)/go-local/bin/go" ]; then echo "$(HOME)/go-local/bin/go"; else command -v go 2>/dev/null || echo go; fi)
APP_VERSION ?= 2.0.0
GIT_COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
LDFLAGS := -s -w -X cf-tunnel-kit/internal/config.AppVersion=$(APP_VERSION) -X cf-tunnel-kit/internal/config.GitCommit=$(GIT_COMMIT)
BUILD_FLAGS := -trimpath -tags timetzdata -ldflags "$(LDFLAGS)"

DIST_DIR := dist
BINARIES := \
	$(DIST_DIR)/cf-opt-linux-amd64 \
	$(DIST_DIR)/cf-opt-linux-arm64 \
	$(DIST_DIR)/cf-opt-darwin-arm64 \
	$(DIST_DIR)/cf-opt-windows-amd64.exe \
	$(DIST_DIR)/cf-opt-windows-arm64.exe

.PHONY: all build build-all vet test-go test-py test clean

all: build

build:
	@mkdir -p build
	CGO_ENABLED=0 $(GO) build $(BUILD_FLAGS) -o build/cf-opt ./cmd/cf-opt

build-all: $(BINARIES)

$(DIST_DIR)/cf-opt-linux-amd64:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build $(BUILD_FLAGS) -o $@ ./cmd/cf-opt

$(DIST_DIR)/cf-opt-linux-arm64:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build $(BUILD_FLAGS) -o $@ ./cmd/cf-opt

$(DIST_DIR)/cf-opt-darwin-arm64:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build $(BUILD_FLAGS) -o $@ ./cmd/cf-opt

$(DIST_DIR)/cf-opt-windows-amd64.exe:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build $(BUILD_FLAGS) -o $@ ./cmd/cf-opt

$(DIST_DIR)/cf-opt-windows-arm64.exe:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 $(GO) build $(BUILD_FLAGS) -o $@ ./cmd/cf-opt

vet:
	$(GO) vet ./...

test-go: vet
	$(GO) test -race -count=1 ./...

test-py:
	python3 -m unittest discover -s optimizer/tests -v

test: test-go test-py

clean:
	rm -rf $(DIST_DIR) build/cf-opt build/cf-opt.exe
