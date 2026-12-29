package server

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func liveService(t *testing.T, module, inventory string, watch bool) (*Managed, Identity) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yml")
	grants := `environment: lab
actors:
  alice:
    - {role: viewer, modules: [wireless], permissions: [online_read]}
    - {role: admin, modules: [baseline, swtele, fabric, netops, firemon], permissions: [collect, plan, online_read]}
`
	if watch {
		grants += "    - {role: admin, modules: [wireless], permissions: [collect, watch]}\n"
	}
	if err := os.WriteFile(path, []byte(grants), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := security.Open(t.Context(), filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	token, _, err := store.Issue(t.Context(), "admin", "alice", security.Limits{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := store.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	m := &Managed{module: module, store: store, policyPath: path, inventory: filepath.Join(dir, "inventory.yml")}
	if err := os.WriteFile(m.inventory, []byte("devices:\n"+inventory), 0600); err != nil {
		t.Fatal(err)
	}
	return m, Identity{Policy: policy, Token: token}
}

const westDevice = "- {id: d1, name: west1, mgmt: 192.0.2.1, site: west, platform: h3c_wireless}\n"

func TestWatchUsesCurrentGrantsAfterRequestEnds(t *testing.T) {
	t.Parallel()
	m, id := liveService(t, "wireless", westDevice, true)
	request, done := context.WithCancel(t.Context())
	defer done()
	args := map[string]any{"select": []any{"id=d1"}}
	op := operator.Operation{ID: "wireless.watch", Effect: "watch"}
	ctx, code := m.authorizeScope(request, id, op, access{"watch+collect", "environment"}, args)
	if code != "" {
		t.Fatal(code)
	}
	session, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	done()
	ds := []device.Device{{ID: "d1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless", Site: "west"}}
	if err := collection.ValidateTargets(session, ds); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(m.policyPath, []byte("environment: lab\nactors: {alice: [{role: admin, modules: [wireless], permissions: [collect]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := collection.ValidateTargets(session, ds); !errors.Is(err, operator.ErrDenied) {
		t.Fatal("watch continued with only collect access", err)
	}
}

func TestLiveReadAdmission(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		module, route, scope, permission string
	}{
		{"wireless", "summary.live", "inventory", "online_read"},
		{"baseline", "coverage.live", "environment", "collect"},
		{"swtele", "devices.live", "environment", "collect"},
		{"fabric", "collect", "environment", "collect"},
		{"netops", "collect", "environment", "collect"},
		{"netops", "change.plan.live", "environment", "collect+plan"},
		{"netops", "inventory.list.live", "device_filter", "online_read"},
		{"firemon", "collect", "environment", "collect"},
		{"firemon", "hits.collect", "environment", "collect"},
		{"firemon", "search.live", "environment", "collect"},
	} {
		t.Run(tc.module, func(t *testing.T) {
			t.Parallel()
			m, id := liveService(t, tc.module, westDevice, false)
			op := operator.Operation{ID: tc.module + "." + tc.route, Effect: "collect"}
			if tc.permission == "collect+plan" {
				op.Effect = "collect+plan"
			}
			rule := access{tc.permission, tc.scope}
			for _, args := range []map[string]any{
				{}, {"select": []any{"id=d1"}, "cloud-target": "foreign"}, {"exclude": []any{"id=d2"}}, {"all": true}, {"select": []any{"site=west"}},
				{"select": []any{"ip=0.0.0.0/0"}}, {"select": []any{"id=d1", "site=west"}},
			} {
				if _, code := m.authorizeScope(t.Context(), id, op, rule, args); code == "" {
					t.Fatalf("implicit fleet admitted: %+v", args)
				}
			}
			for _, selector := range []string{"id=d1", "ip=192.0.2.1"} {
				args := map[string]any{"select": []any{selector}}
				ctx, code := m.authorizeScope(t.Context(), id, op, rule, args)
				if code != "" || !slices.Equal(args["select"].([]string), []string{"ip=192.0.2.1"}) {
					t.Fatalf("%s: %q %+v", selector, code, args)
				}
				d := device.Device{ID: "d1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless"}
				if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
					t.Fatal(err)
				}
				d.ID = "reassigned"
				if err := collection.ValidateTargets(ctx, []device.Device{d}); err == nil {
					t.Fatal("accepted a new controller at the reviewed address")
				}
			}
		})
	}
}

func TestOnlineReadRejectsPartiallyAuthorizedSelection(t *testing.T) {
	t.Parallel()
	m, id := liveService(t, "wireless", westDevice+"- {id: d2, mgmt: 192.0.2.2, site: east}\n- {id: d3, mgmt: 192.0.2.3, site: south}\n", false)
	id.Token.Limits.Scope = []string{"site=west"}
	op := operator.Operation{ID: "wireless.auth.live", Effect: "collect"}
	args := map[string]any{"select": []any{"id=d1", "id=d2"}}
	if _, code := m.authorizeScope(t.Context(), id, op, access{"online_read", "inventory"}, args); code != "permission_denied" {
		t.Fatalf("partial selection was silently narrowed or admitted: %q %+v", code, args)
	}
	if _, code := m.boundTargets(t.Context(), id, "collect", map[string]any{"select": []any{"id=d1"}}); code != "permission_denied" {
		t.Fatalf("online_read improperly authorized collection: %q", code)
	}
}

func TestLiveReadRechecksScopeAtProviderBoundary(t *testing.T) {
	t.Parallel()
	m, id := liveService(t, "wireless", westDevice+"- {id: d2, mgmt: 192.0.2.2, site: east}\n", false)
	d := device.Device{ID: "d1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless", Site: "east"}
	for _, selector := range []string{"site=west", "id=d1"} {
		if selector == "id=d1" {
			id.Token.Limits.Scope = []string{"site=west"}
		}
		ctx, code := m.boundTargets(t.Context(), id, "online_read", map[string]any{"select": []any{selector}})
		if code != "" || collection.ValidateTargets(ctx, []device.Device{d}) == nil {
			t.Fatalf("%s changed sites between authorization and execution: %s", selector, code)
		}
	}
}
