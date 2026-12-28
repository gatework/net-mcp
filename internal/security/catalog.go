package security

import (
	"slices"
	"time"

	"github.com/gatework/netops/v2/operator"
)

// CatalogAccess describes all privileges affecting tool and argument discovery.
// A shared projection contains only descriptors. Calls always evaluate actual
// device selectors, even when callers have the same discovery privileges.
type CatalogAccess struct {
	fields uint8
	some   [len(modules)]uint32
	all    [len(modules)]uint32
}

const _ uint32 = 1 << (len(permissions) - 1)

// Allows reports discovery authorization for one reviewed module and operation permission.
// An unbounded operation requires permission across the entire module.
func (a *CatalogAccess) Allows(module, permission string, unbounded bool) bool {
	i, j := slices.Index(modules[:], module), slices.Index(permissions[:], permission)
	if i < 0 || j < 0 {
		return false
	}
	mask := a.some[i]
	if unbounded {
		mask = a.all[i]
	}
	return mask&(uint32(1)<<j) != 0
}

// Field reports whether this principal may receive a plaintext Fabric field.
func (a *CatalogAccess) Field(name string) bool {
	i := slices.Index(operator.IdentityFields(), name)
	return i >= 0 && a.Allows("fabric", "read", false) && a.fields&(1<<i) != 0
}

func (a *CatalogAccess) add(g grant) {
	for i, name := range operator.IdentityFields() {
		if slices.Contains(g.Fields, name) {
			a.fields |= 1 << i
		}
	}
	for i, m := range modules {
		for j, p := range permissions {
			if g.permits(m, p) {
				// Fabric requires configuration even for runtime refreshes.
				// Baseline only supports that dimension.
				if (m == "baseline" || m == "fabric") && p == "collect" && !g.allowsDimensions(p, []string{"configuration"}) {
					continue
				}
				bit := uint32(1) << j
				a.some[i] |= bit
				if len(g.Scope) == 0 && g.allowsDimensions(p, nil) {
					a.all[i] |= bit
				}
			}
		}
	}
}

// CatalogAccess intersects actor grants with current credential restrictions.
func (p *Policy) CatalogAccess(t Token) CatalogAccess {
	if t.Revoked || !t.ExpiresAt.After(time.Now()) || t.Environment != p.rules.Environment {
		return CatalogAccess{}
	}
	a := p.access[t.Actor]
	// Explicit fields are opt-in even on a credential with unrestricted operations.
	for i, field := range operator.IdentityFields() {
		if !slices.Contains(t.Limits.Fields, field) {
			a.fields &^= 1 << i
		}
	}
	var mask uint32
	if len(t.Limits.Permissions) == 0 {
		for i, permission := range permissions {
			if !explicitNetdisco(permission) && permission != "collect_bulk" {
				mask |= uint32(1) << i
			}
		}
	} else {
		for _, name := range t.Limits.Permissions {
			if i := slices.Index(permissions[:], name); i >= 0 {
				mask |= uint32(1) << i
			}
		}
	}
	for i, m := range modules {
		if len(t.Limits.Modules) > 0 && !slices.Contains(t.Limits.Modules, m) {
			a.some[i], a.all[i] = 0, 0
			continue
		}
		a.some[i] &= mask
		a.all[i] &= mask
		if len(t.Limits.Scope) > 0 {
			a.all[i] = 0
		}
	}
	return a
}
