package security

import (
	"slices"
	"time"
)

// CatalogAccess describes all privileges affecting tool and argument discovery.
// A shared projection contains only descriptors. Calls always evaluate actual
// device selectors, even when callers have the same discovery privileges.
type CatalogAccess struct {
	some [len(modules)]uint16
	all  [len(modules)]uint16
}

const _ uint16 = 1 << (len(permissions) - 1)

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
	return mask&(uint16(1)<<j) != 0
}

func (a *CatalogAccess) add(g grant) {
	for i, m := range modules {
		for j, p := range permissions {
			if g.permits(m, p) {
				bit := uint16(1) << j
				a.some[i] |= bit
				if len(g.Scope) == 0 {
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
	var mask uint16
	if len(t.Limits.Permissions) == 0 {
		mask = ^uint16(0)
	} else {
		for _, name := range t.Limits.Permissions {
			if i := slices.Index(permissions[:], name); i >= 0 {
				mask |= uint16(1) << i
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
