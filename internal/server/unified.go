package server

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

type auditRoute struct {
	module *Managed
	id     string
}

// Unified shares the service's native registries, authority, budgets and audit
// journal. Only immutable projected directory descriptors are cached.
type Unified struct {
	routes    map[string]auditRoute
	modules   []*Managed
	catalog   *Managed
	directory viewCache[*mcp.Server]
}

// NewUnified combines the configured module endpoints in stable order.
func NewUnified(modules map[string]*Managed) *Unified {
	u := &Unified{routes: make(map[string]auditRoute)}
	for _, path := range slices.Sorted(maps.Keys(modules)) {
		if m := modules[path]; m != nil {
			u.modules = append(u.modules, m)
			for id := range m.access {
				r := auditRoute{m, id}
				u.routes[id], u.routes[nativeName(id)] = r, r
			}
		}
	}
	// Navigation operations use the suite's netops.operation namespace.
	u.catalog = modules["/mcp/netops"]
	if u.catalog == nil && len(u.modules) > 0 {
		u.catalog = u.modules[0]
	}
	for _, op := range navigationRoutes() {
		u.routes[op.ID] = auditRoute{u.catalog, op.ID}
	}
	return u
}

// View builds a compact directory solely from this request's granted projections.
func (u *Unified) View(ctx context.Context, id Identity) (*mcp.Server, error) {
	if id.Policy == nil {
		return nil, nil //nolint:nilnil // No visible directory.
	}
	return u.directory.get(ctx, id.Policy.CatalogAccess(id.Token), u.build)
}

func (u *Unified) build(key security.CatalogAccess) (*mcp.Server, error) {
	var visible []operator.Operation
	var entries []catalogEntry
	for _, m := range u.modules {
		// This work belongs to the shared directory, independent of any request.
		p, err := m.projections.get(context.Background(), key, m.buildProjection)
		if err != nil {
			return nil, err
		}
		if p == nil {
			continue
		}
		visible = append(visible, p.visible...)
		for _, op := range p.visible {
			entries = append(entries, catalogEntry{op: op, permission: m.access[op.ID].Permission, call: func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return m.call(ctx, op, req, visible)
			}})
		}
	}
	if len(entries) == 0 {
		return nil, nil //nolint:nilnil // No visible directory.
	}
	catalog := u.catalog

	v := compactServer(catalog.version, entries, u.audit)
	v.AddReceivingMiddleware(catalog.middleware...)
	return v, nil
}

// Resolve untrusted tool names against the native declarations before logging.
func (u *Unified) audit(ctx context.Context, name, decision, code string) error {
	who, ok := caller(ctx)
	if !ok || u.catalog.store.Active(ctx, who.Token) != nil {
		return errors.New("catalog: credential unavailable")
	}
	r, known := u.routes[name]
	if !known {
		r = auditRoute{u.catalog, "unknown"}
	}
	if code == "resource_read" {
		return r.module.auditResource(ctx, r.id, decision, code)
	}
	return r.module.record(ctx, who, r.id, decision, code, 0)
}
