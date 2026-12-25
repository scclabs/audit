SHELL := /bin/bash
VERSION ?= 0.1.0-dev
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE    := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X github.com/scclabs/audit/pkg/version.Version=$(VERSION) \
	-X github.com/scclabs/audit/pkg/version.Commit=$(COMMIT) \
	-X github.com/scclabs/audit/pkg/version.BuildDate=$(DATE)

BIN_DIR := bin
BINS    := audit-manager audit-ingestor audit-gateway audit-agent kubectl-audit

.PHONY: all fmt verify test test-race build clean

all: verify test build

fmt:
	gofmt -w .

verify:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:" && gofmt -l . && exit 1)
	go vet ./...

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

build: $(BINS)

audit-manager:
	mkdir -p $(BIN_DIR)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/audit-manager ./cmd/manager

audit-ingestor:
	mkdir -p $(BIN_DIR)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/audit-ingestor ./cmd/ingestor

audit-gateway:
	mkdir -p $(BIN_DIR)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/audit-gateway ./cmd/gateway

audit-agent:
	mkdir -p $(BIN_DIR)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/audit-agent ./cmd/agent

kubectl-audit:
	mkdir -p $(BIN_DIR)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/kubectl-audit ./cmd/kubectl-audit

clean:
	rm -rf $(BIN_DIR)
