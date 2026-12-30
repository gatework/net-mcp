package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestPathOptionalDomainsRequireOwnGrant(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	contents := "environment: lab\nactors:\n  all: [{role: admin, modules: [netops, fabric, swtele, wireless, bam, firemon, assurance, netdisco, zabbix]}]\n  base: [{role: admin, modules: [netops, fabric, swtele, wireless]}]\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	endpoints := map[string]*Managed{}
	for module, actions := range map[string][]string{"netops": {"path"}, "firemon": {"search"}, "bam": {"ip"}, "assurance": {"collections", "model"}} {
		var ops []operator.Operation
		grants := map[string]access{}
		for _, action := range actions {
			item := sampleOperation(module+"."+action, "read")
			ops = append(ops, item)
			grants[item.ID] = access{Permission: "read", Scope: "environment"}
		}
		reg, err := newCatalogRegistry(ops)
		if err != nil {
			t.Fatal(err)
		}
		endpoints["/mcp/"+module] = &Managed{module: module, registry: reg, access: grants, ceiling: map[string]bool{"read": true}}
	}
	BindCatalogs(endpoints, "lab", nil)
	m := endpoints["/mcp/netops"]
	op := sampleOperation("netops.path", "read")
	check := func(actor string, prohibit bool) {
		t.Helper()
		id := Identity{Policy: policy, Token: security.Token{Actor: actor, Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
		ctx := t.Context()
		if prohibit {
			ctx = op.WithDeviceAuthorization(ctx, func(module string, _ device.Device) bool { return module == "fabric" })
		}
		scope, reason := m.authorizeScope(ctx, id, op, access{Permission: "read", Scope: "path_sources"}, nil)
		allow := operator.DeviceAuthorization(scope)
		if reason != "" || allow == nil || !allow("fabric", device.Device{}) {
			t.Fatal("lost native path scope", reason)
		}
		for _, module := range []string{"bam", "firemon", "assurance", "netdisco", "zabbix"} {
			if got := allow(module, device.Device{}); got != (actor == "all" && !prohibit) {
				t.Errorf("%s: %s allowed=%t", actor, module, got)
			}
		}
	}
	check("base", false)
	check("all", false)
	check("all", true)
}
