# Project Airlock - local build tooling (Phase 11: build & release engineering).
#
# Design rules:
#   * Offline-first: the module has zero external dependencies and GOPROXY=off
#     is exported here, so no target can reach the network.
#   * Deterministic: builds use -trimpath, strip debug info, and stamp the
#     version via -ldflags (make VERSION=x.y.z). 'make repro' proves two
#     independent builds are byte-identical.
#   * Nothing publishes: no target pushes, uploads, or activates CI.
#
# Run 'make help' for the target list.

GO      ?= go
VERSION ?= dev

export CGO_ENABLED = 0
export GOPROXY     = off

CMD       := ./cmd/airlock
LDFLAGS   := -s -w -X airlock/internal/report.Version=$(VERSION)
BUILDFLAGS := -trimpath -ldflags "$(LDFLAGS)"

PLATFORMS := linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64
BENCHTIME ?= 1s

.DEFAULT_GOAL := help
.PHONY: help fmt fmt-check vet test test-race test-repeat coverage bench \
	    build cross release repro smoke check clean

help: ## Show this help
	@echo "Project Airlock build tooling (VERSION=$(VERSION))"
	@echo ""
	@awk 'BEGIN { FS = ":.*##" } /^[a-zA-Z_-]+:.*##/ { printf "  make %-14s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@echo ""
	@echo "Enforced environment: CGO_ENABLED=0 GOPROXY=off (offline, no cgo)"
	@echo "Supported platforms: $(PLATFORMS)"
	@echo "Cross-compilation verifies compilation only; runtime testing is"
	@echo "native linux/amd64 (see scripts/RELEASE-PREPARATION.md)."

fmt: ## Rewrite all Go sources with gofmt
	@gofmt -w .
	@echo "fmt: gofmt applied"

fmt-check: ## Fail if any Go source is not gofmt-clean
	@out=$$(gofmt -l .); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi; \
	echo "fmt-check: all sources gofmt-clean"

vet: ## go vet ./...
	$(GO) vet ./...

test: ## Run the full test suite once
	$(GO) test -count=1 ./...

test-race: ## Run the test suite under the race detector
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

test-repeat: ## Run the test suite 10x (flakiness gate)
	$(GO) test -count=10 ./...

coverage: ## Statement coverage across all packages
	$(GO) test -coverprofile=coverage.out ./...
	@$(GO) tool cover -func=coverage.out | tail -n 1
	@echo "wrote coverage.out (HTML: $(GO) tool cover -html=coverage.out)"

bench: ## Bounded benchmark run (override: make bench BENCHTIME=5s)
	$(GO) test -run='^$$' -bench=. -benchtime=$(BENCHTIME) -timeout=900s ./...

build: ## Native binary -> bin/airlock (version stamped from VERSION)
	@mkdir -p bin
	$(GO) build $(BUILDFLAGS) -o bin/airlock $(CMD)
	@file bin/airlock
	@bin/airlock version

cross: ## Cross-compile every supported platform -> dist/ (compile check)
	@sh scripts/release.sh $(VERSION) --no-archive

release: ## Build release matrix + tarballs + SHA256SUMS -> dist/
	@sh scripts/release.sh $(VERSION) --archive

repro: ## Prove two independent native builds are byte-identical
	@tmp=$$(mktemp -d); \
	$(GO) build $(BUILDFLAGS) -o $$tmp/a $(CMD) && \
	$(GO) build $(BUILDFLAGS) -o $$tmp/b $(CMD) && \
	h1=$$(sha256sum $$tmp/a | cut -d' ' -f1); \
	h2=$$(sha256sum $$tmp/b | cut -d' ' -f1); \
	echo "build 1: $$h1"; \
	echo "build 2: $$h2"; \
	rm -rf $$tmp; \
	if [ "$$h1" = "$$h2" ]; then \
	    echo "REPRODUCIBLE: two independent builds are byte-identical"; \
	else \
	    echo "MISMATCH: builds differ"; exit 1; \
	fi

smoke: build ## Synthetic end-to-end CLI test in a temp dir
	@sh scripts/smoke.sh bin/airlock

check: fmt-check vet test coverage ## Local quality gate (fmt + vet + test + coverage)

clean: ## Remove generated artifacts (bin/, dist/, coverage.out)
	@rm -rf bin dist coverage.out
	@echo "clean: removed bin/, dist/, coverage.out"
