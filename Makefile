# Wraith Package Scanner Makefile
default: help

# Build configuration
BINARY_NAME = wraith
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS = -ldflags "-X main.version=$(VERSION)"

.PHONY: help
help: ## Show this help
	@echo "Usage: make [target]\n"
	@cat ${MAKEFILE_LIST} | grep "[#]# " | grep -v grep | sort | column -t -s '##' | sed -e 's/^/ /'
	@echo ""

.PHONY: deps
deps: ## Install Go dependencies
	go mod download
	go mod tidy

.PHONY: clean
clean: ## Clean test cache and tidy module
	go clean -testcache
	go mod tidy

.PHONY: test-all
test-all: ## Run all tests (unit + integration)
	go test -v ./...

.PHONY: test
test: ## Run unit tests only (fast, no OSV-Scanner required)
	go test -v ./pkg/... -short

.PHONY: test-integration
test-integration: ## Run integration tests (requires OSV-Scanner)
	@which osv-scanner || (echo "osv-scanner not found in PATH." && exit 1)
	go test -v ./pkg/... -run "Integration"

.PHONY: test-demo
test-demo: ## Run live demo with real lockfiles
	@which osv-scanner || (echo "osv-scanner not found in PATH." && exit 1)
	go test -v ./pkg/... -run "QuickScan"

.PHONY: fmt
fmt: ## Format all Go files with gofmt
	gofmt -w .

.PHONY: fmt-check
fmt-check: ## Fail if any Go file is not gofmt-formatted
	@unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		echo "Not gofmt-formatted:"; \
		echo "$$unformatted"; \
		echo "Run 'make fmt' to fix."; \
		exit 1; \
	fi
	@echo "All Go files are gofmt-formatted"

.PHONY: lint
lint: ## Run linter
	@which golangci-lint || go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
	golangci-lint run

.PHONY: release
release: ## Create a release using GoReleaser
	goreleaser release --clean

.PHONY: release-snapshot
release-snapshot: ## Create a snapshot release (no tagging required)
	goreleaser build --snapshot --clean --single-target
