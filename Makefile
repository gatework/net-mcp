include standard.mk

.PHONY: build build-local check-local
build:
	$(GO) build -trimpath -o bin/net-mcp ./cmd/net-mcp

# Integration build for co-developed Gatework modules before publication.
build-local:
	@sh scripts/build-local.sh "$(GO)"

# Apply the same project checks against the current sibling modules.
check-local:
	@sh scripts/build-local.sh "$(GO)" check

.PHONY: verify-routes
verify-routes:
	python3 scripts/verify-routes.py
