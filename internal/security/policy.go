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
)

// Limits narrows a credential to named modules, operations' permissions and devices.
type Limits struct {
	Modules     []string `json:"modules,omitempty" yaml:"modules,omitempty"`
	Permissions []string `json:"permissions,omitempty" yaml:"permissions,omitempty"`
	Scope       []string `json:"scope,omitempty" yaml:"scope,omitempty"`
}

type grant struct {
	Limits   `yaml:",inline"`
	Role     string `yaml:"role"`
	selector device.Selector
}

// Policy is an immutable, validated generation of deployment authorization rules.
type Policy struct {
	rules  policyRules
	access map[string]CatalogAccess
}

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
	permissions = [...]string{"read", "online_read", "sensitive_read", "collect", "plan", "verify", "operator_cli", "deploy", "rollback", "save", "watch", "cancel", "discover",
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
	if !p.Has(t, module, permission) {
		return false
	}
	if len(targets) == 0 {
		return len(t.Limits.Scope) == 0 && slices.ContainsFunc(p.rules.Actors[t.Actor], func(g grant) bool { return g.permits(module, permission) && len(g.Scope) == 0 })
	}
	limit, err := device.ParseSelection(t.Limits.Scope, nil)
	if err != nil {
		return false
	}
	for _, d := range targets {
		if d.ID == "" || !limit.Match(d) || !slices.ContainsFunc(p.rules.Actors[t.Actor], func(g grant) bool { return g.permits(module, permission) && g.selector.Match(d) }) {
			return false
		}
	}
	return true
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
			if (g.Role != "admin" && g.Role != "viewer") || len(g.Modules) == 0 {
				return errors.New("security: grant requires a role and explicit modules")
			}
			if err := g.validate(); err != nil {
				return err
			}
			if g.Role == "viewer" && slices.ContainsFunc(g.Permissions, func(p string) bool { return !viewerPermission(p) }) {
				return errors.New("security: viewer grants accept only read and online_read")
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
	if explicitNetdisco(permission) && !slices.Contains(t.Limits.Permissions, permission) {
		return false
	}
	return !t.Revoked && t.ExpiresAt.After(time.Now()) && t.Environment == p.rules.Environment && slices.Contains(permissions[:], permission) &&
		(len(t.Limits.Modules) == 0 || slices.Contains(t.Limits.Modules, module)) &&
		(len(t.Limits.Permissions) == 0 || slices.Contains(t.Limits.Permissions, permission))
}
