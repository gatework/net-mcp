package server

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func testRefreshDevice() device.Device {
	return device.Device{ID: "d1", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "h3c_wireless", Site: "west"}
}

func TestRefreshOneManaged(t *testing.T) {
	t.Parallel()
	m, id := liveService(t, "baseline", westDevice+"- {id: d2, mgmt: 192.0.2.2, site: east}\n", false)
	d := testRefreshDevice()
	key := targetKey(d)
	op := operator.Operation{ID: "baseline.refresh.one", Effect: "collect"}
	rule := access{"collect", "observation"}
	for _, args := range []map[string]any{
		{}, {"device_key": true}, {"device_key": "short"}, {"device_key": strings.Repeat("z", 64)}, {"device_key": key, "environment": "lab"},
		{"device_key": key, "select": []any{"id=d1"}}, {"device_key": key, "dimension": []any{"configuration"}}, {"device_key": key, "all": false}, {"device_key": key, "exclude": []any{"id=d2"}},
	} {
		if _, code := m.authorizeScope(t.Context(), id, op, rule, args); code != "invalid_arguments" {
			t.Fatalf("invalid %+v: %s", args, code)
		}
	}
	if _, code := m.authorizeScope(t.Context(), id, op, rule, map[string]any{"device_key": strings.Repeat("f", 64)}); code != "permission_denied" {
		t.Fatalf("unknown target: %s", code)
	}
	setGrant := func(dimension string) {
		t.Helper()
		body := "environment: lab\nactors: {alice: [{role: admin, modules: [baseline], permissions: [collect], collect_dimensions: [" + dimension + "]}]}\n"
		if err := os.WriteFile(m.policyPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setGrant("configuration")
	args := map[string]any{"device_key": key}
	denied := id
	denied.Token.Limits.Scope = []string{"site=east"}
	if _, code := m.authorizeScope(t.Context(), denied, op, rule, args); code != "permission_denied" {
		t.Fatalf("scope restriction: %s", code)
	}
	ctx, code := m.authorizeScope(t.Context(), id, op, rule, args)
	if code != "" || !maps.Equal(args, map[string]any{"device_key": key}) || !slices.Equal(ctx.Value(reservedAddressesKey{}).([]string), deviceKeys([]device.Device{d})) {
		t.Fatalf("binding: %s, %+v", code, args)
	}
	if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	changed := d
	changed.Labels = map[string]string{"view": "different"}
	for _, ds := range [][]device.Device{nil, {changed}, {d, d}} {
		if err := collection.ValidateTargets(ctx, ds); err == nil {
			t.Fatalf("target substitution: %v", err)
		}
	}
	setGrant("interfaces")
	if err := collection.ValidateTargets(ctx, []device.Device{d}); !errors.Is(err, operator.ErrDenied) {
		t.Fatalf("ignored changed dimension grant: %v", err)
	}
}

func TestRefreshOnePersonal(t *testing.T) {
	t.Parallel()
	env := bootstrap.Env{Home: t.TempDir()}
	dir := filepath.Join(env.ConfigDir(), "environments")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.yml"), []byte("inventory: inventory.yml\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "inventory.yml"), []byte("devices:\n"+westDevice), 0600); err != nil {
		t.Fatal(err)
	}
	d := testRefreshDevice()
	args := map[string]any{"environment": "lab", "device_key": targetKey(d)}
	var calls int
	op := operator.Operation{ID: "baseline.refresh.one", Effect: "collect", Invoke: func(ctx context.Context, got map[string]any) (map[string]any, error) {
		calls++
		if !maps.Equal(args, got) {
			t.Fatalf("changed input %+v", got)
		}
		if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
			t.Fatal(err)
		}
		d.Platform = "another"
		if err := collection.ValidateTargets(ctx, []device.Device{d}); !errors.Is(err, operator.ErrDenied) {
			t.Fatalf("changed platform %v", err)
		}
		return map[string]any{}, nil
	}}
	call := PersonalCollections([]operator.Operation{op}, env)[0].Invoke
	if _, err := call(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"select", "all", "exclude", "dimension"} {
		modified := maps.Clone(args)
		modified[key] = false
		if _, err := call(t.Context(), modified); !errors.Is(err, operator.ErrArguments) {
			t.Fatalf("%s: %v", key, err)
		}
	}
	if calls != 1 {
		t.Fatalf("provider calls: %d", calls)
	}
}
