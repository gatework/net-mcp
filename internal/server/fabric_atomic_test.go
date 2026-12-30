package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestFabricAtomicEntrypoints(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"fabric.endpoint.lookup", "fabric.peers.inspect", "fabric.gateway.inspect", "fabric.route.lookup", "fabric.bgp.peer", "fabric.fact.list", "fabric.risk.compare", "fabric.collect.preview", "fabric.collections", "fabric.change.preview", "fabric.risk.recheck", "fabric.refresh.one"} {
		e := catalogEntry{op: operator.Operation{ID: id, Effect: "read"}}
		if got := e.entrypoint(); got != nativeName(id) {
			t.Errorf("%s exposed as %s", id, got)
		}
	}
}

func BenchmarkFabricActions(b *testing.B) {
	for _, size := range []int{0, 8, 12} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			op := operator.Operation{ID: "fabric.evidence.explain", Effect: "read", InputSchema: map[string]any{
				"type": "object", "additionalProperties": false, "properties": map[string]any{
					"evidence_id":   map[string]any{"type": "string", "minLength": 1},
					"collection_id": map[string]any{"type": "string", "minLength": 1},
				}, "required": []string{"collection_id", "evidence_id"},
			}}
			ctx := context.WithValue(b.Context(), catalogKey{}, newOperationIndex([]catalogEntry{{op: op}}))
			rows := make([]any, size)
			for i := range size {
				rows[i] = map[string]any{"operation": op.ID, "arguments": map[string]any{"collection_id": "BATCH", "evidence_id": fmt.Sprint(i)}}
			}
			doc := map[string]any{"next_actions": rows}
			b.ReportAllocs()
			for b.Loop() {
				reply := new(mcp.CallToolResult)
				addCatalogActions(ctx, reply, doc, nil)
				got, _ := reply.Meta["gatework.dev/next_actions"].([]catalogAction)
				if len(got) != size {
					b.Fatal(got)
				}
			}
		})
	}
}

func TestFabricProjectedLookupConstraints(t *testing.T) {
	t.Parallel()
	for _, op := range fabric.OperationsForEnvironment("lab", "artifacts") {
		if op.ID != "fabric.object.resolve" {
			continue
		}
		for _, keys := range [][]string{nil, {"ip"}, {"ip", "mac"}, {"hostname", "mac"}} {
			g := argumentGrants{identityFields: map[string]bool{}}
			for _, key := range keys {
				g.identityFields[key] = true
			}
			projected, ok := g.project(op)
			if !ok {
				t.Fatal("read hidden by optional lookup grant")
			}
			raw, err := json.Marshal(projected.InputSchema)
			if err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"ip", "mac", "name"} {
				if strings.Contains(string(raw), `"`+field+`"`) != g.allows(op, field) {
					t.Fatalf("withheld %s in projected lookup: %s", field, raw)
				}
			}
			validate := operator.InputValidator(projected.InputSchema)
			if validate(map[string]any{"collection_id": "batch"}) != nil || validate(map[string]any{"collection_id": "batch", "ip": "192.0.2.1", "mac": "00:00:5e:00:53:01"}) == nil {
				t.Fatalf("invalid projected constraints: %s", raw)
			}
		}
		return
	}
	t.Fatal("missing Fabric object resolution")
}

func TestFabricRefreshOneBindings(t *testing.T) {
	t.Parallel()
	m, id := liveService(t, "fabric", westDevice+"- {id: d2, mgmt: 192.0.2.2, site: east}\n", false)
	root, err := m.withFabricIdentity(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	d := testRefreshDevice()
	caller, _ := operator.CallerFrom(root)
	alias := fabric.DeviceReference(caller, targetKey(d))
	args := map[string]any{"subject_id": alias, "collection_id": "fixed", "dimension": []any{"nve_vnis"}}
	op := operator.Operation{ID: "fabric.refresh.one", Effect: "collect"}
	rule := access{"collect", "device_filter"}
	ctx, code := m.authorizeScope(t.Context(), id, op, rule, args)
	if code != "" {
		t.Fatal(code)
	}
	allow := operator.DeviceAuthorization(ctx)
	if allow == nil || !allow("fabric", d) || allow("wireless", d) || len(args) != 3 || args["subject_id"] != alias || args["select"] != nil {
		t.Fatal("invalid scoped identity")
	}
	if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
		t.Fatal(err)
	}
	changed := d
	changed.Platform = "another"
	if !errors.Is(collection.ValidateTargets(ctx, []device.Device{changed}), operator.ErrDenied) {
		t.Fatal("accepted substituted device identity")
	}
	for key, value := range map[string]any{"subject_id": "other-token-ref", "select": []any{"site=west"}, "dimension": []any{}, "all": false} {
		other := maps.Clone(args)
		other[key] = value
		if _, code := m.authorizeScope(t.Context(), id, op, rule, other); code == "" {
			t.Errorf("accepted %s", key)
		}
	}
	if err := os.WriteFile(m.policyPath, []byte("environment: lab\nactors: {alice: [{role: admin, modules: [fabric], permissions: [collect], collect_dimensions: [nve_vnis]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(collection.ValidateTargets(ctx, []device.Device{d}), operator.ErrDenied) {
		t.Fatal("implicit configuration survived withdrawal")
	}
}

func TestFabricTaskLookupGrants(t *testing.T) {
	t.Parallel()
	ops := fabric.OperationsForEnvironment("lab", "artifacts")
	for _, name := range []string{"fabric.endpoint.lookup", "fabric.route.lookup"} {
		for _, fields := range [][]string{nil, {"ip"}, {"mac"}, {"ip", "mac"}} {
			g := argumentGrants{identityFields: map[string]bool{}, artifacts: true, export: true, wirelessSensitive: true}
			for _, key := range fields {
				g.identityFields[key] = true
			}
			index := slices.IndexFunc(ops, func(v operator.Operation) bool { return v.ID == name })
			if index < 0 {
				t.Fatal("missing operation", name)
			}
			original := ops[index]
			projected, visible := g.project(original)
			want := g.identityFields["ip"] || name == "fabric.endpoint.lookup" && g.identityFields["mac"]
			if visible != want {
				t.Fatalf("%s %v: visible=%v", name, fields, visible)
			}
			if !visible {
				continue
			}
			raw, err := json.Marshal(projected.InputSchema)
			if err != nil {
				t.Fatal(err)
			}
			validate := operator.InputValidator(projected.InputSchema)
			base := map[string]any{"collection_id": "batch"}
			if name == "fabric.route.lookup" {
				base["vrf"] = "blue"
			}
			if validate(base) == nil {
				t.Fatalf("empty lookup accepted %s", raw)
			}
			for key, value := range map[string]string{"ip": "192.0.2.8", "mac": "00:00:5e:00:53:01"} {
				args := maps.Clone(base)
				args[key] = value
				allowed := g.identityFields[key] && (name == "fabric.endpoint.lookup" || key == "ip")
				if (validate(args) == nil) != allowed || strings.Contains(string(raw), `"`+key+`"`) != allowed {
					t.Fatalf("%s %v: %s grant mismatch %s", name, fields, key, raw)
				}
			}
		}
	}
}
