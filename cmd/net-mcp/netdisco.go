package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops/v2/operator"
)

const netdiscoEndpoint = "/mcp/netdisco"

func (o serveOptions) netdiscoCatalog(version, inventory string, ceiling map[string]bool, store *security.Store, logger *slog.Logger, limits *server.Limits, middleware ...mcp.Middleware) (*server.Managed, error) {
	data, err := security.ReadPrivateConfig(o.netdiscoConfig)
	if err != nil {
		return nil, fmt.Errorf("net-mcp: Netdisco config: %w", err)
	}
	digest := sha256.Sum256(data)
	var service *netdisco.Service
	var ops []operator.Operation
	if o.runtime != nil {
		if digest != o.runtime.NetdiscoDigest {
			return nil, security.ErrDenied
		}
		service = o.runtime.Netdisco
		ops = o.runtime.Operations("netdisco")
	} else {
		service, err = netdisco.NewManaged(data, store.Environment(), inventory, ceiling["discover"])
		if err != nil {
			return nil, fmt.Errorf("net-mcp: %w", err)
		}
		ops = service.Operations()
	}
	check := func() error {
		current, err := security.ReadPrivateConfig(o.netdiscoConfig)
		if err != nil || sha256.Sum256(current) != digest {
			return security.ErrDenied
		}
		return nil
	}

	if ceiling["discover"] {
		if inventory == "" {
			return nil, errors.New("net-mcp: discovery requires a managed inventory")
		}
		handler := server.DiscoveryHandler(service, store, o.policy, ceiling, limits, check)
		ops = append(ops, service.ChangeOperations(handler)...)
	}
	call, issue := server.NetdiscoManagement(service, store, o.policy, ceiling, limits, digest, check)
	ops = append(ops, service.ManagementOperations(call)...)
	catalog, err := server.NewManaged("netdisco", version, inventory, o.policy, ops, ceiling, store, logger, limits, append([]mcp.Middleware{cancelWithHTTPRequest}, middleware...)...)
	if err != nil {
		return nil, fmt.Errorf("net-mcp: Netdisco catalog: %w", err)
	}
	if ceiling["netdisco_token_issue"] {
		catalog.IssueNetdiscoToken = issue
	}
	return catalog, nil
}

func personalNetdisco(ctx context.Context, version, path string, logger *slog.Logger) error {
	data, err := security.ReadPrivateConfig(path)
	if err != nil {
		return errors.New("net-mcp: cannot read private Netdisco configuration")
	}
	service, err := netdisco.NewPersonal(data)
	if err != nil {
		return errors.New("net-mcp: invalid Netdisco configuration")
	}
	defer service.Close()
	// Only scoped, ordinary Netdisco observation handlers are linked here. Never
	// elevate the full suite's collection grants to enable a personal read.
	ops := service.Operations()
	srv, err := server.New(version, ops, "collect")
	if err != nil {
		return errors.New("net-mcp: invalid Netdisco catalog")
	}
	return servePersonal(ctx, srv, logger, ops)
}
