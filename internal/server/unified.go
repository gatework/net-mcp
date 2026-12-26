package server

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/operator"
)

type auditRoute struct {
	module *Managed
	id     string
}

// Unified shares the service's native registries, authority, budgets and audit
// journal. Only immutable projected directory descriptors are cached.
type Unified struct {
	routes  map[string]auditRoute
	modules []*Managed
	catalog *Managed
	mu      sync.RWMutex
	views   map[security.CatalogAccess]*unifiedView
	slots   [64]security.CatalogAccess
	next    int
}

type unifiedView struct {
	ready  chan struct{}
	server *mcp.Server
}

// NewUnified combines the configured module endpoints in stable order.
func NewUnified(modules map[string]*Managed) *Unified {
	u := &Unified{routes: make(map[string]auditRoute), views: make(map[security.CatalogAccess]*unifiedView)}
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
func (u *Unified) View(id Identity) *mcp.Server {
	if id.Policy == nil {
		return nil
	}
	key := id.Policy.CatalogAccess(id.Token)
	slot, build := u.reserve(key)
	if !build {
		<-slot.ready
		return slot.server
	}
	defer close(slot.ready)
	slot.server = u.build(key)
	return slot.server
}

// reserve installs one builder per permission matrix. A full cache waits only
// for its oldest in-flight entry, without holding a lock needed by hot hits.
func (u *Unified) reserve(key security.CatalogAccess) (*unifiedView, bool) {
	u.mu.RLock()
	slot := u.views[key]
	u.mu.RUnlock()
	if slot != nil {
		return slot, false
	}
	for {
		u.mu.Lock()
		if slot = u.views[key]; slot != nil {
			u.mu.Unlock()
			return slot, false
		}
		if len(u.views) == len(u.slots) {
			oldest := u.slots[u.next]
			done := u.views[oldest].ready
			select {
			case <-done:
				delete(u.views, oldest)
			default:
				u.mu.Unlock()
				<-done
				continue
			}
		}
		slot = &unifiedView{ready: make(chan struct{})}
		u.slots[u.next] = key
		u.next = (u.next + 1) % len(u.slots)
		u.views[key] = slot
		u.mu.Unlock()
		return slot, true
	}
}

func (u *Unified) build(key security.CatalogAccess) *mcp.Server {
	var visible []operator.Operation
	var entries []catalogEntry
	for _, m := range u.modules {
		p := m.projectAccess(key)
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
		return nil
	}
	catalog := u.catalog

	v := compactServer(catalog.version, entries, u.audit)
	v.AddReceivingMiddleware(catalog.middleware...)
	return v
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
	return r.module.record(ctx, who, r.id, decision, code, 0)
}
