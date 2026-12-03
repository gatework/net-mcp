include standard.mk

.PHONY: build
build:
	$(GO) build -trimpath -o bin/net-mcp ./cmd/net-mcp
