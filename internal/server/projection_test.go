package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

func TestProjectionLookupPrecedesRegistrationAndSeparatesAuthority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yml")
	contents := "environment: lab\nactors:\n  admin: [{role: admin, modules: [fabric]}]\n  west: [{role: admin, modules: [fabric], scope: [site=west]}]\n  east: [{role: admin, modules: [fabric], scope: [site=east]}]\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	op := operator.Operation{ID: "fabric.change.apply", Effect: "operator_cli", Route: []string{"fabric", "change"}, InputSchema: map[string]any{"type": "object", "additionalProperties": false}, OutputSchema: map[string]any{"type": "object"}}
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	m := Managed{module: "fabric", registry: reg, access: map[string]access{op.ID: {Permission: "operator_cli", Scope: "environment"}}, ceiling: map[string]bool{"operator_cli": true}}
	principal := func(actor string) Identity {
		return Identity{Policy: policy, Token: security.Token{Actor: actor, Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
	}
	project := func(id Identity) *projection {
		t.Helper()
		p, err := m.projection(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	admin := principal("admin")
	view := project(admin)
	if view == nil || view.full != nil || view != project(admin) || !view.available["fabric_change_apply"] {
		t.Fatal("projection did not reuse unregistered descriptors")
	}
	if project(principal("west")) != nil || project(principal("east")) != nil {
		t.Fatal("site token inherited environment-wide handoff")
	}
	scoped := admin
	scoped.Token.Limits.Scope = []string{"id=edge"}
	if project(scoped) != nil {
		t.Fatal("token target restriction ignored")
	}
	readOnly := admin
	readOnly.Token.Limits.Permissions = []string{"read"}
	if project(readOnly) != nil {
		t.Fatal("token permission restriction ignored")
	}
	expired := admin
	expired.Token.ExpiresAt = time.Now().Add(-time.Minute)
	if project(expired) != nil {
		t.Fatal("expired token reused catalog")
	}
}

func TestDiagnosticSourcePermissions(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	contents := `environment: lab
actors:
  complete: [{role: admin, modules: [netops, swtele, wireless, fabric, baseline]}, {role: viewer, modules: [fabric], fields: [ip,mac,hostname,interface_description]}]
  masked: [{role: admin, modules: [netops, swtele, wireless, fabric, baseline]}]
  limited: [{role: admin, modules: [netops, swtele, wireless, fabric, baseline], scope: [site=hq]}]
  path: [{role: admin, modules: [netops, swtele, wireless, fabric]}, {role: viewer, modules: [fabric], fields: [ip,mac,hostname,interface_description]}]
  partial: [{role: admin, modules: [netops, swtele, wireless, baseline]}]
`
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"netops.diagnose", "netops.diagnose.endpoint"} {
		op := operator.Operation{ID: id, Effect: "read"}
		m := Managed{module: "netops", access: map[string]access{op.ID: {Permission: "read", Scope: "diagnostic_sources"}}, ceiling: map[string]bool{"ip": true, "mac": true, "hostname": true, "interface_description": true, "read": true}}
		for _, actor := range []string{"complete", "masked", "limited", "path", "partial"} {
			who := Identity{Policy: p, Token: security.Token{Limits: security.Limits{Fields: operator.IdentityFields()}, Actor: actor, Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
			if m.visible(who, op) != (actor == "complete") {
				t.Errorf("wrong coverage for %s", actor)
			}
			who.Token.Limits.Scope = []string{"id=ac1"}
			if m.visible(who, op) {
				t.Errorf("scoped token for %s saw unrestricted diagnosis", actor)
			}
		}
	}

}

func TestPortSourcePermissions(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	const data = `environment: lab
actors:
  allowed: [{role: admin, modules: [netops, baseline, swtele]}]
  runtime: [{role: admin, modules: [netops, swtele]}]
  no_sensitive: [{role: admin, modules: [netops, baseline]}, {role: viewer, modules: [swtele]}]
  no_runtime: [{role: admin, modules: [netops, baseline]}]
  no_config: [{role: admin, modules: [netops, swtele]}, {role: viewer, modules: [baseline]}]
  no_suite: [{role: admin, modules: [baseline, swtele]}]
  scoped: [{role: admin, modules: [netops, baseline]}, {role: admin, modules: [swtele], scope: [site=hq]}]
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"port", "access", "clock", "uplink"} {
		scope := "port_sources"
		if name == "uplink" {
			scope = "uplink_sources"
		}
		op := operator.Operation{ID: "netops." + name + ".check", Effect: "read"}
		m := Managed{module: "netops", access: map[string]access{op.ID: {Permission: "sensitive_read", Scope: scope}}, ceiling: map[string]bool{"read": true, "sensitive_read": true}}
		for _, actor := range []string{"allowed", "runtime", "no_sensitive", "no_runtime", "no_config", "no_suite", "scoped"} {
			who := Identity{Policy: p, Token: security.Token{Actor: actor, Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
			if m.visible(who, op) != (actor == "allowed" || name == "uplink" && (actor == "no_config" || actor == "runtime")) {
				t.Errorf("wrong port access for %s", actor)
			}
			who.Token.Limits.Scope = []string{"id=sw"}
			if m.visible(who, op) {
				t.Errorf("scoped token allowed for %s", actor)
			}
		}
	}
}
