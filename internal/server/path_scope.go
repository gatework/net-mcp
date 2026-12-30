package server

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

const pathID = "netops.path"

// A listener may expose an ordinary path without the other module's catalog.
// The environment-wide permission and the exact local query are both required.
func (m *Managed) pathPolicyVisible(key security.CatalogAccess) bool {
	return m.module == "netops" && m.environment != "" && m.ceiling["read"] &&
		key.Allows("netops", "read", true) && key.Allows("firemon", "read", true) &&
		m.pathReadVisible(key, "firemon.search")
}

func (m *Managed) pathReadVisible(key security.CatalogAccess, name string) bool {
	module, _, _ := strings.Cut(name, ".")
	endpoint := m.endpoints["/mcp/"+module]
	if endpoint == nil || endpoint.module != module || endpoint.environment != m.environment || endpoint.registry == nil {
		return false
	}
	item, ok := endpoint.registry.Lookup(name)
	return ok && item.Effect == "read" && endpoint.visibleIn(key, item)
}

// Check presence, including a single field or an explicitly empty argument.
// The native parser validates the pair and the IPv4 flow before opening files.
func pathPolicyDenied(ctx context.Context, args map[string]any) bool {
	_, snapshot := args["policy-snapshot"]
	_, service := args["service"]
	allow := operator.DeviceAuthorization(ctx)
	return (snapshot || service) && (allow == nil || !allow("firemon", device.Device{}))
}

// The three required path domains were checked at admission. Optional sources
// must also be present on this listener, visible to this identity, and in scope
// for both the current and the archived device.
func (m *Managed) pathScope(ctx context.Context, id Identity, op operator.Operation) context.Context {
	key := id.Policy.CatalogAccess(id.Token)
	assurance := m.pathReadVisible(key, "assurance.collections") && m.pathReadVisible(key, "assurance.model")
	optional := map[string]bool{
		"bam":       m.pathReadVisible(key, "bam.ip"),
		"firemon":   id.Token.Environment == m.environment && id.Policy.Environment() == m.environment && m.pathPolicyVisible(key),
		"assurance": assurance, "netdisco": assurance, "zabbix": assurance,
	}
	prior := operator.DeviceAuthorization(ctx)
	allow := operator.DeviceAuthorization(m.withDeviceFilter(ctx, id, op, "read"))
	return op.WithDeviceAuthorization(ctx, func(module string, d device.Device) bool {
		if enabled, extra := optional[module]; extra && !enabled {
			return false
		}
		return (prior == nil || prior(module, d)) && allow != nil && allow(module, d)
	})
}

// Bind only after the personal catalog has been filtered. A missing Firemon
// query must hide the arguments from both native and compact discovery.
func bindPersonalPath(visible []operator.Operation) []operator.Operation {
	allowed := slices.ContainsFunc(visible, func(item operator.Operation) bool {
		return item.ID == "firemon.search" && item.Effect == "read" && personalPermission(item) == "read"
	})
	for i, item := range visible {
		if item.ID != pathID {
			continue
		}
		projected, ok := (argumentGrants{pathPolicy: allowed}).project(item)
		if !ok {
			return slices.Delete(visible, i, i+1)
		}
		projected.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
			ctx = personalPathScope(ctx, item, allowed)
			if pathPolicyDenied(ctx, args) {
				return nil, operator.ErrDenied
			}
			return item.Invoke(ctx, args)
		}
		visible[i] = projected
	}
	return visible
}

// A personal session with no existing filter authorizes the path's original
// domains. Installing a policy check must not incidentally enable BAM or
// monitoring. Preserve any pre-existing filter for all other sources.
func personalPathScope(ctx context.Context, op operator.Operation, policy bool) context.Context {
	prior := operator.DeviceAuthorization(ctx)
	return op.WithDeviceAuthorization(ctx, func(module string, d device.Device) bool {
		if module == "firemon" {
			return policy && (prior == nil || prior(module, d))
		}
		if prior != nil {
			return prior(module, d)
		}
		return module == "netops" || module == "swtele" || module == "fabric" || module == "wireless"
	})
}
