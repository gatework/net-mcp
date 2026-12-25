include standard.mk

# Use the developer's workspace when testing co-developed suite modules.
ifneq ($(wildcard go.work),)
export GOWORK := $(CURDIR)/go.work
endif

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

.PHONY: verify-managed
verify-managed:
	@set -e; for module in fabric wireless baseline firemon netops; do python3 scripts/verify-managed-change.py $(if $(MCP_BINARY),--net-mcp "$(MCP_BINARY)") --module "$$module"; done
	python3 scripts/verify-managed-bam.py $(if $(MCP_BINARY),--net-mcp "$(MCP_BINARY)")

.PHONY: verify-routing verify-routing-codex
verify-routing:
	python3 scripts/verify-routing.py --mode offline

# External model comparison uses only synthetic fixtures. Keep the report private.
verify-routing-codex:
	python3 scripts/verify-routing.py --mode codex $(if $(ROUTING_BASELINE),--baseline "$(ROUTING_BASELINE)") $(if $(ROUTING_REPORT),--output "$(ROUTING_REPORT)")

.PHONY: verify-netdisco
verify-netdisco:
	./scripts/verify-netdisco
