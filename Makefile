include standard.mk

# Race tests start real stdio clients and loopback services. The gateway
# package can exceed the Go default on a shared runner.
test: export GOFLAGS += -timeout=20m

.PHONY: build build-local check-local
build:
	$(GO) build -trimpath -o bin/ ./cmd/net-mcp ./cmd/netdisco ./cmd/zabbix

# Integration build for co-developed Gatework modules before publication.
build-local:
	@sh scripts/build-local.sh "$(GO)"

# Apply the same project checks against the current sibling modules.
check-local:
	@sh scripts/build-local.sh "$(GO)" check

.PHONY: verify-routes
verify-routes:
	$(GO) test -count=1 ./testdata/routecheck
	python3 scripts/verify-routes.py

.PHONY: verify-baseline-ai verify-baseline-ai-load
verify-baseline-ai verify-baseline-ai-load:
	@python3 -B scripts/verify-routes.py --domains baseline-ai $(if $(filter verify-baseline-ai-load,$@),--load)

.PHONY: verify-managed
verify-managed:
	@set -e; for module in fabric wireless baseline swtele firemon netops; do python3 scripts/verify-managed-change.py $(if $(MCP_BINARY),--net-mcp "$(MCP_BINARY)") --module "$$module"; done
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

.PHONY: release-archives
release-archives:
	python3 scripts/release-archives.py --go "$(GO)" "$(VERSION)"

# Firemon + suite release rehearsal without changing the published module pins.
.PHONY: verify-firemon-candidate
verify-firemon-candidate:
	sh scripts/verify-firemon-candidate.sh

# This module resolves the full suite, so the test also works outside go.work.
CHECK_EXTRA += check-layout
.PHONY: check-layout
check-layout:
	@set -eu; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
		lib=$$($(GO) list -m -f '{{.Dir}}' github.com/gatework/netops/v2); \
		$(GO) build -o "$$tmp/netops" github.com/gatework/netops-cli/cmd/netops; \
		python3 -B "$$lib/scripts/check-layout.py" --resolved --netops "$$tmp/netops"

# This offline check is independent of device configuration. To verify all
# binaries, supply a native suite directory with SUITE_BIN.
.PHONY: verify-suite
verify-suite:
	python3 -B scripts/test_suite.py
	python3 -B scripts/verify_suite.py $(if $(SUITE_BIN),--bin-dir "$(SUITE_BIN)") $(if $(SUITE_PINS),--mode staged --pins "$(SUITE_PINS)")
