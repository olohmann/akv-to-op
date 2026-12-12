BINARY  := akv-to-op
MODULE  := github.com/olohmann/akv-to-op
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS := -s -w -X $(MODULE)/cmd.version=$(VERSION)

# Install location (default ~/.local/bin). Override with e.g.
#   make install PREFIX=/usr/local      or      make install INSTALL_DIR=~/bin
PREFIX      ?= $(HOME)/.local
INSTALL_DIR ?= $(PREFIX)/bin

GOLANGCI_LINT_VERSION := v2.16.0
GOVULNCHECK_VERSION   := v1.11.0
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
GOVULNCHECK   := go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)

.PHONY: all build install uninstall test vet lint vuln fmt clean tidy run-help

all: fmt vet lint test vuln build

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

install: build
	install -d "$(INSTALL_DIR)"
	install -m 0755 $(BINARY) "$(INSTALL_DIR)/$(BINARY)"
	@echo "Installed $(BINARY) $(VERSION) to $(INSTALL_DIR)/$(BINARY)"

uninstall:
	rm -f "$(INSTALL_DIR)/$(BINARY)"

test:
	go test -race ./...

vet:
	go vet ./...

lint:
	$(GOLANGCI_LINT) run ./...

vuln:
	$(GOVULNCHECK) ./...

fmt:
	$(GOLANGCI_LINT) fmt ./...

clean:
	rm -f $(BINARY)
	go clean

tidy:
	go mod tidy

run-help:
	go run . --help
