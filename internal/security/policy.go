// Package security authenticates MCP callers and journals authorized operations.
package security

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

// Limits narrows a credential to named modules, operations' permissions and devices.
type Limits struct {
	Modules     []string `json:"modules,omitempty" yaml:"modules,omitempty"`
	Permissions []string `json:"permissions,omitempty" yaml:"permissions,omitempty"`
	Scope       []string `json:"scope,omitempty" yaml:"scope,omitempty"`
	Fields      []string `json:"fields,omitempty" yaml:"fields,omitempty"`
}

type grant struct {
	Limits `yaml:",inline"`
	Role   string `yaml:"role"`

	CollectDimensions []string `yaml:"collect_dimensions"`
	selector          device.Selector
}

// Policy is an immutable, validated generation of deployment authorization rules.
type Policy struct {
	digest string
	rules  policyRules
	access map[string]CatalogAccess
}

// Digest identifies the exact authorization rules in force for this call.
func (p *Policy) Digest() string { return p.digest }

// Environment identifies the environment declared by this generation.
func (p *Policy) Environment() string { return p.rules.Environment }

type policyRules struct {
	Environment string             `yaml:"environment"`
	Maintainers []string           `yaml:"maintainers"`
	Users       map[string]string  `yaml:"users"`
	Actors      map[string][]grant `yaml:"actors"`
}

var (
	identifier  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$`)
	modules     = [...]string{"netops", "fabric", "wireless", "swtele", "baseline", "firemon", "bam", "netdisco", "zabbix", "assurance"}
	permissions = [...]string{"read", "online_read", "sensitive_read", "collect", "collect_bulk", "plan", "verify", "operator_cli", "deploy", "rollback", "save", "watch", "cancel", "discover",
		"netdisco_queue_read", "netdisco_user_read", "netdisco_collect", "netdisco_import",
		"netdisco_field_write", "netdisco_queue_delete", "netdisco_token_issue", "netdisco_token_revoke"}
	// ErrDenied reports invalid credentials, insufficient authority or a failed confirmation.
	ErrDenied = errors.New("security: permission denied")
	// ErrUnavailable reports an unavailable credential database.
	ErrUnavailable = errors.New("security: storage unavailable")
)

func (l Limits) validate() error {
	for _, m := range l.Modules {
		if !slices.Contains(modules[:], m) {
			return fmt.Errorf("security: unknown module %q", m)
		}
	}
	for _, p := range l.Permissions {
		if !slices.Contains(permissions[:], p) {
			return fmt.Errorf("security: unknown permission %q", p)
		}
	}
	if slices.ContainsFunc(l.Fields, func(name string) bool { return !operator.IsIdentityField(name) }) {
		return errors.New("security: unknown identity field")
	}
	_, err := device.ParseSelection(l.Scope, nil)
	return err
}

func validUID(uid string) bool {
	n, err := strconv.ParseUint(uid, 10, 32)
	return err == nil && strconv.FormatUint(n, 10) == uid
}

// Maintainer reports whether an authenticated OS peer can manage tokens and inspect the audit log.
func (p *Policy) Maintainer(uid string) bool { return slices.Contains(p.rules.Maintainers, uid) }

// Actor resolves the trusted management peer to its MCP identity.
func (p *Policy) Actor(uid string) (string, bool) { actor, ok := p.rules.Users[uid]; return actor, ok }

// HasActor checks that a named principal has a policy binding.
func (p *Policy) HasActor(actor string) bool { return len(p.rules.Actors[actor]) > 0 }

func explicitNetdisco(permission string) bool { return strings.HasPrefix(permission, "netdisco_") }

// NetdiscoPermission identifies opt-in Netdisco capabilities at the deployment boundary.
func NetdiscoPermission(permission string) bool {
	return explicitNetdisco(permission) && slices.Contains(permissions[:], permission)
}

func (gr grant) permits(module, permission string) bool {
	// Newly added discovery authority never follows an existing wildcard admin grant.
	if permission == "collect_bulk" && !slices.Contains(gr.Permissions, permission) {
		return false
	}
	if (permission == "discover" || explicitNetdisco(permission)) && (module != "netdisco" || !slices.Contains(gr.Permissions, permission)) {
		return false
	}
	return slices.Contains(gr.Modules, module) && (gr.Role == "admin" || viewerPermission(permission)) &&
		(len(gr.Permissions) == 0 || slices.Contains(gr.Permissions, permission))
}

func viewerPermission(p string) bool { return p == "read" || p == "online_read" }

// Has reports whether some resources may be authorized; concrete calls use Permits.
func (p *Policy) Has(t Token, module, permission string) bool {
	return p.admitted(t, module, permission) && slices.ContainsFunc(p.rules.Actors[t.Actor], func(g grant) bool { return g.permits(module, permission) })
}

// Permits checks every concrete device. Empty targets require unrestricted module scope.
func (p *Policy) Permits(t Token, module, permission string, targets []device.Device) bool {
	return p.permits(t, module, permission, targets, nil)
}

// PermitsCollection binds the allowed capabilities to the same grant as the
// device. An omitted dimension list requests all capabilities.
func (p *Policy) PermitsCollection(t Token, module string, targets []device.Device, dims []string) bool {
	// Check implicit reads against the same per-device grant as the request.
	// Keep the nil request unrestricted only for a full-capability grant.
	if len(dims) > 0 {
		if dep := requiredDimension(module, dims); dep != "" && !slices.Contains(dims, dep) {
			dims = append(slices.Clone(dims), dep)
		}
	}
	return p.permits(t, module, "collect", targets, dims)
}

func requiredDimension(module string, dims []string) string {
	switch module {
	case "fabric":
		return "configuration"
	case "swtele":
		for _, d := range dims {
			switch d {
			case "rates", "counters", "flap", "optics":
				return "interfaces"
			}
		}
	}
	return ""
}

func (gr grant) allowsDimensions(permission string, dims []string) bool {
	if permission != "collect" || gr.CollectDimensions == nil {
		return true
	}
	return len(dims) > 0 && !slices.ContainsFunc(dims, func(dim string) bool { return !slices.Contains(gr.CollectDimensions, dim) })
}

func (p *Policy) permits(t Token, module, permission string, targets []device.Device, dims []string) bool {
	if !p.Has(t, module, permission) {
		return false
	}
	if len(targets) == 0 {
		return len(t.Limits.Scope) == 0 && slices.ContainsFunc(p.rules.Actors[t.Actor], func(g grant) bool {
			return g.permits(module, permission) && g.allowsDimensions(permission, dims) && len(g.Scope) == 0
		})
	}
	limit, err := device.ParseSelection(t.Limits.Scope, nil)
	if err != nil {
		return false
	}
	for _, d := range targets {
		if d.ID == "" || !limit.Match(d) || !slices.ContainsFunc(p.rules.Actors[t.Actor], func(g grant) bool {
			return g.permits(module, permission) && g.allowsDimensions(permission, dims) && g.selector.Match(d)
		}) {
			return false
		}
	}
	return true
}

func (gr grant) validate() error {
	if (gr.Role != "admin" && gr.Role != "viewer") || len(gr.Modules) == 0 {
		return errors.New("security: grant requires a role and explicit modules")
	}
	if err := gr.Limits.validate(); err != nil {
		return err
	}
	if len(gr.Fields) > 0 {
		// A field grant applies to every returned row. A device-scoped grant
		// must never upgrade an independent, wider read grant.
		if !slices.Equal(gr.Modules, []string{"fabric"}) || len(gr.Scope) != 0 || !gr.permits("fabric", "read") ||
			slices.ContainsFunc(gr.Fields, func(s string) bool { return !operator.IsIdentityField(s) }) {
			return errors.New("security: fields require an unscoped Fabric read grant and supported field names")
		}
	}
	if gr.CollectDimensions != nil {
		if len(gr.CollectDimensions) == 0 || !slices.Equal(gr.Permissions, []string{"collect"}) || slices.ContainsFunc(gr.CollectDimensions, func(dim string) bool { return !identifier.MatchString(dim) }) {
			return errors.New("security: collect_dimensions requires a dedicated collect grant with explicit dimensions")
		}
	}
	if gr.Role == "viewer" && slices.ContainsFunc(gr.Permissions, func(p string) bool { return !viewerPermission(p) }) {
		return errors.New("security: viewer grants accept only read and online_read")
	}
	return nil
}

func (p *Policy) validate() error {
	if !identifier.MatchString(p.rules.Environment) || len(p.rules.Actors) == 0 {
		return errors.New("security: expected environment and actor grants")
	}
	for actor, grants := range p.rules.Actors {
		if !identifier.MatchString(actor) || len(grants) == 0 {
			return errors.New("security: invalid actor")
		}
		for i := range grants {
			g := &grants[i]
			if err := g.validate(); err != nil {
				return err
			}
			g.selector, _ = device.ParseSelector(g.Scope...)
			a := p.access[actor]
			a.add(*g)
			p.access[actor] = a
		}
	}
	for _, uid := range p.rules.Maintainers {
		if !validUID(uid) {
			return errors.New("security: invalid maintainer UID")
		}
	}
	for uid, actor := range p.rules.Users {
		if !validUID(uid) || !p.HasActor(actor) {
			return errors.New("security: invalid management account binding")
		}
	}
	return nil
}

func (p *Policy) admitted(t Token, module, permission string) bool {
	if (explicitNetdisco(permission) || permission == "collect_bulk") && !slices.Contains(t.Limits.Permissions, permission) {
		return false
	}
	return !t.Revoked && t.ExpiresAt.After(time.Now()) && t.Environment == p.rules.Environment && slices.Contains(permissions[:], permission) &&
		(len(t.Limits.Modules) == 0 || slices.Contains(t.Limits.Modules, module)) &&
		(len(t.Limits.Permissions) == 0 || slices.Contains(t.Limits.Permissions, permission))
}
