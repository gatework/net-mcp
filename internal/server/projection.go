package server

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
	wireless "github.com/gatework/wireless/operator"
)

// View returns only the operations permitted to this request. Cached views
// hold immutable descriptors; every invocation resolves the caller afresh.
func (m *Managed) View(ctx context.Context, id Identity) (*mcp.Server, error) {
	p, err := m.projection(ctx, id)
	if p == nil || err != nil {
		return nil, err
	}
	p.mu.Lock()
	if !p.full.reusable() {
		p.full = &viewBuild[*mcp.Server]{ready: make(chan struct{})}
		p.full.start(func() (*mcp.Server, error) { return m.view(p), nil })
	}
	full := p.full
	p.mu.Unlock()
	return full.wait(ctx)
}

type projection struct {
	visible   []operator.Operation
	available map[string]bool
	mu        sync.Mutex
	full      *viewBuild[*mcp.Server]
}

// The cache holds immutable catalogs only. Every invocation checks its own
// token, targets and current policy independently.
func (m *Managed) projection(ctx context.Context, id Identity) (*projection, error) {
	if id.Policy == nil {
		return nil, nil //nolint:nilnil // No visible directory.
	}
	return m.projections.get(ctx, id.Policy.CatalogAccess(id.Token), m.buildProjection)
}

func (m *Managed) buildProjection(key security.CatalogAccess) (*projection, error) {
	args := m.catalogArguments(key)
	p := &projection{available: make(map[string]bool)}
	for _, op := range m.registry.Operations() {
		if !m.visibleIn(key, op) {
			continue
		}
		// registry.Operations returns independent descriptors. Restrict the
		// result before projecting away the sensitive opt-in argument.
		if m.module == "wireless" && !args.wirelessSensitive {
			wireless.RestrictResultSchema(&op)
		}
		projected, ok := args.project(op)
		if ok {
			p.visible = append(p.visible, projected)
			p.available[nativeName(op.ID)] = true
		}
	}
	if len(p.visible) == 0 {
		return nil, nil //nolint:nilnil // No visible directory.
	}
	return p, nil
}

func (m *Managed) visible(id Identity, op operator.Operation) bool {
	return m.visibleIn(id.Policy.CatalogAccess(id.Token), op)
}

func (m *Managed) visibleIn(key security.CatalogAccess, op operator.Operation) bool {
	a, ok := m.access[op.ID]
	if !ok {
		return false
	}
	if requiresFabricFields(op.ID) && slices.ContainsFunc(operator.IdentityFields(), func(f string) bool { return !m.ceiling[f] || !key.Field(f) }) {
		return false
	}
	if op.ID == fabricCompliance && (!key.Allows("baseline", "sensitive_read", false) || !key.Allows("fabric", "read", false)) {
		return false
	}
	switch a.Scope {
	case "change":
		global := m.module == "netdisco" && strings.HasPrefix(a.Permission, "netdisco_token_")
		return slices.ContainsFunc(strings.Split(a.Permission, "|"), func(p string) bool { return m.ceiling[p] && key.Allows(m.module, p, global) })
	case "patrol_sources", "observation", "environment", "cross_module", "path_sources", "diagnostic_sources", "port_sources", "uplink_sources", "inventory", "catalog", "device_filter", "receipt":
	default:
		return false
	}
	unbounded := a.Scope == "environment" || a.Scope == "cross_module" || a.Scope == "path_sources" || a.Scope == "diagnostic_sources" || a.Scope == "port_sources" || a.Scope == "uplink_sources"
	for p := range strings.SplitSeq(a.Permission, "+") {
		if m.module == "assurance" && (!key.Allows("netdisco", p, false) || !key.Allows("zabbix", p, false)) {
			return false
		}
		if !m.ceiling[p] || !key.Allows(m.module, p, unbounded) {
			return false
		}
	}
	return m.sourcesVisible(key, a)
}

func (m *Managed) sourcesVisible(key security.CatalogAccess, a access) bool {
	switch a.Scope {
	case "patrol_sources":
		return a.Permission == "read" && m.hasPatrol(key)
	case "cross_module":
		return fullCoverage(key, a.Permission)
	case "port_sources":
		if !key.Allows("baseline", "sensitive_read", true) {
			return false
		}
		fallthrough
	case "uplink_sources":
		return m.module == "netops" && a.Permission == "sensitive_read" && key.Allows("swtele", "sensitive_read", true)
	case "diagnostic_sources":
		if !key.Allows("baseline", a.Permission, true) {
			return false
		}
		fallthrough
	case "path_sources":
		for _, module := range []string{"fabric", "swtele", "wireless"} {
			if !key.Allows(module, a.Permission, true) {
				return false
			}
		}
	}
	return true
}

func fullCoverage(key security.CatalogAccess, p string) bool {
	for _, module := range []string{"netops", "fabric", "firemon", "baseline", "wireless", "swtele", "bam"} {
		if !key.Allows(module, p, true) {
			return false
		}
	}
	return true
}

func (m *Managed) crossModule(id Identity, permission string) bool {
	return fullCoverage(id.Policy.CatalogAccess(id.Token), permission)
}
