package server

import (
	"slices"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/operator"
)

// View returns only the operations permitted to this request. Cached views
// hold immutable descriptors; every invocation resolves the caller afresh.
func (m *Managed) View(id Identity) *mcp.Server {
	p := m.projection(id)
	if p == nil {
		return nil
	}
	p.once.Do(func() { p.full = m.view(p) })
	return p.full
}

type projection struct {
	visible   []operator.Operation
	available map[string]bool
	once      sync.Once
	full      *mcp.Server
}

// The cache holds immutable catalogs only. Every invocation checks its own
// token, targets and current policy independently.
func (m *Managed) projection(id Identity) *projection {
	if id.Policy == nil {
		return nil
	}
	return m.projectAccess(id.Policy.CatalogAccess(id.Token))
}

func (m *Managed) projectAccess(key security.CatalogAccess) *projection {
	m.mu.RLock()
	p, ok := m.views[key]
	m.mu.RUnlock()
	if ok {
		return p
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok = m.views[key]; ok {
		return p
	}
	p = m.buildProjection(key)
	if len(m.views) == len(m.slots) {
		delete(m.views, m.slots[m.next])
	}
	m.slots[m.next] = key
	m.next = (m.next + 1) % len(m.slots)
	m.views[key] = p
	return p
}

func (m *Managed) buildProjection(key security.CatalogAccess) *projection {
	args := m.catalogArguments(key)
	p := &projection{available: make(map[string]bool)}
	for _, op := range m.registry.Operations() {
		if !m.visibleIn(key, op) {
			continue
		}
		projected, ok := args.project(op)
		if ok {
			p.visible = append(p.visible, projected)
			p.available[strings.ReplaceAll(op.ID, ".", "_")] = true
		}
	}
	if len(p.visible) == 0 {
		return nil
	}
	return p
}

func (m *Managed) visible(id Identity, op operator.Operation) bool {
	return m.visibleIn(id.Policy.CatalogAccess(id.Token), op)
}

func (m *Managed) visibleIn(key security.CatalogAccess, op operator.Operation) bool {
	a, ok := m.access[op.ID]
	if !ok {
		return false
	}
	switch a.Scope {
	case "change":
		global := m.module == "netdisco" && strings.HasPrefix(a.Permission, "netdisco_token_")
		return slices.ContainsFunc(strings.Split(a.Permission, "|"), func(p string) bool { return m.ceiling[p] && key.Allows(m.module, p, global) })
	case "environment", "cross_module", "path_sources", "diagnostic_sources", "inventory", "catalog", "device_filter", "receipt":
	default:
		return false
	}
	unbounded := a.Scope == "environment" || a.Scope == "cross_module" || a.Scope == "path_sources" || a.Scope == "diagnostic_sources"
	for p := range strings.SplitSeq(a.Permission, "+") {
		if !m.ceiling[p] || !key.Allows(m.module, p, unbounded) {
			return false
		}
	}
	switch a.Scope {
	case "device_filter":
		_, ok := any(op).(deviceFilter)
		return ok
	case "cross_module":
		return fullCoverage(key, a.Permission)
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
