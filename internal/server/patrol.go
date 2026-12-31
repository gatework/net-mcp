package server

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
)

const overviewID = "netops.patrol"

func isOverview(id string) bool { return id == overviewID || id == "netops.review" }
func isSummary(id string) bool {
	m, _, _ := strings.Cut(id, ".")
	return id == m+".patrol" || id == m+".review"
}

// Environment-only readers cannot safely be invoked with a device subset.
// Require full access in both the overview and source domains for those.
func (m *Managed) patrolAllowed(key security.CatalogAccess, module string) bool {
	if m.module != "netops" || !m.ceiling["read"] {
		return false
	}
	permission := "read"
	bounded := false
	switch module {
	case "fabric", "wireless":
		bounded = true
	case "baseline":
		permission = "sensitive_read"
	case "bam", "firemon", "swtele":
	default:
		return false
	}
	return m.ceiling[permission] && key.Allows("netops", "read", !bounded) && key.Allows(module, permission, !bounded)
}
func (m *Managed) hasPatrol(key security.CatalogAccess) bool {
	return slices.ContainsFunc([]string{"fabric", "wireless", "swtele", "baseline", "bam", "firemon"}, func(module string) bool { return m.patrolAllowed(key, module) })
}

func (m *Managed) patrolContext(ctx context.Context, id Identity) context.Context {
	key := id.Policy.CatalogAccess(id.Token)
	return patrol.WithAccess(ctx, func(c context.Context, module string) (context.Context, bool) {
		if !m.patrolAllowed(key, module) {
			return c, false
		}
		if module == "fabric" || module == "wireless" {
			c = m.withDeviceFilter(c, id, operator.Operation{ID: module + ".patrol"}, "read")
			if key.Allows(module, "read", true) && key.Allows("netops", "read", true) {
				c = patrol.WithFullSchedule(c, module)
			}
		}
		return c, true
	})
}

func personalPatrol(ctx context.Context, ops []operator.Operation, grants operator.Grants) context.Context {
	return patrol.WithAccess(ctx, func(c context.Context, module string) (context.Context, bool) {
		return c, (module != "baseline" || grants["sensitive_read"]) && slices.ContainsFunc(ops, func(op operator.Operation) bool { return op.ID == module+".patrol" && op.Effect == "read" })
	})
}
