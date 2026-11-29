APP = sshush
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

# reported by `sshush --version`; a linked worktree has no .git directory Go
# could read the revision from, so it is stamped here
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short=7 HEAD 2>/dev/null)$(shell git status --porcelain 2>/dev/null | grep -q . && echo -dirty)
LDFLAGS := -X github.com/mittwald/cli-kit/buildinfo.Version=$(VERSION) -X github.com/mittwald/cli-kit/buildinfo.Commit=$(COMMIT)

.DEFAULT_GOAL := build
.PHONY: help build install test race vet fmt

help: ## Show the targets
	@awk 'BEGIN {FS = ":.*## "}; /^[a-zA-Z0-9_.-]+:.*## / {printf "%-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build ./bin/sshush
	mkdir -p ./bin
	go build -ldflags "$(LDFLAGS)" -o ./bin/$(APP) ./cmd/$(APP)

install: build ## Install the binary to $(BINDIR); then run `sshush service install` as yourself
	install -m 0755 ./bin/$(APP) $(BINDIR)/$(APP)

test: ## Run the tests
	go test ./...

race: ## Run the tests with the race detector
	go test -race ./...

vet: ## Run go vet
	go vet ./...

fmt: ## Format the code
	gofmt -w cmd internal tests
