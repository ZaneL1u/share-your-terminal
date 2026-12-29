.DEFAULT_GOAL := verify
export GOTOOLCHAIN := go$(shell awk '$$1 == "go" {print $$2}' go.mod)

.PHONY: verify check vet test contracts race cross vuln preview

# Public command names plus compatibility aliases for existing automation.
.PHONY: build
EXE = $(shell go env GOEXE)
build:
	go build -o bin/share-your-terminal$(EXE) ./cmd/syt
	go build -o bin/share-your-terminal-server$(EXE) ./cmd/syt-server
	cp bin/share-your-terminal$(EXE) bin/syt$(EXE)
	cp bin/share-your-terminal-server$(EXE) bin/syt-server$(EXE)

verify: check vet test contracts
	git diff --check

check:
	go run ./tools/checkrepo

vet:
	go vet ./...

test:
	go test -p=1 -count=1 -timeout=10m ./...

contracts:
	go run ./tools/checktests -phase P01

race:
	go test -p=1 -count=1 -race -timeout=10m ./...
	go run ./tools/checktests -phase P01

cross:
	go run ./tools/crossbuild

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./...

preview:
	go run ./cmd/design-preview

.PHONY: docs playground browser-install browser p08-harness
docs:
	npm run docs:build
	npm run docs:check-links

# Regenerates the docs playground frames from the production renderers.
playground:
	go run ./tools/playgroundframes -out docs/.vitepress/theme/playground/frames.json

browser-install:
	npm run test:browser:install

browser:
	npm run test:browser

p08-harness:
	go run ./tools/checktests -phase P08 -p08-stage harness -json
