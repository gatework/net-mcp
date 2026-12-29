package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

func TestCrossEndpointSuggestionUsesTargetScope(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("environment: lab\nactors: {operator: [{role: admin, modules: [wireless], scope: [site=west]}], observer: [{role: viewer, modules: [wireless]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := security.Open(t.Context(), filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	policy, err := store.LoadPolicy(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	inv := filepath.Join(dir, "devices.yaml")
	if err := os.WriteFile(inv, []byte("devices: [{id: west, mgmt: 192.0.2.1, site: west},{id: east, mgmt: 192.0.2.2, site: east}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	op := operator.Operation{ID: "wireless.health.collect", Route: []string{"wireless", "health", "--live"}, Description: "fixture", Effect: "collect", InputSchema: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"rounds": map[string]any{"type": "integer"}, "select": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}}, OutputSchema: operator.ResultSchema(),
		Invoke: func(context.Context, map[string]any) (map[string]any, error) {
			t.Fatal("suggestion executed a provider")
			return nil, nil
		}}
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	from := &Managed{module: "netops"}
	target := &Managed{store: store, policyPath: policyPath, module: "wireless", inventory: inv, registry: reg, access: map[string]access{op.ID: {"collect", "inventory"}}, ceiling: map[string]bool{"collect": true}}
	BindCatalogs(map[string]*Managed{"/mcp/netops": from, "/mcp/wireless": target}, "lab", nil)
	for _, tc := range []struct {
		actor, env, selector string
		rounds               json.Number
		want                 bool
	}{
		{"operator", "lab", "site=west", "2", true}, {"operator", "lab", "site=east", "2", false},
		{"operator", "foreign", "site=west", "2", false}, {"observer", "lab", "site=west", "2", false},
		{"operator", "lab", "site=west", "11", false},
	} {
		args := map[string]any{"select": []any{tc.selector}, "rounds": tc.rounds, "environment": tc.env}
		row := map[string]any{"operation": op.ID, "arguments": args, "http": map[string]any{"endpoint": "/mcp/wireless", "tool": "wireless_health_collect", "arguments": map[string]any{"select": []any{tc.selector}, "rounds": tc.rounds}}}
		token, _, err := store.Issue(t.Context(), "reviewer", tc.actor, security.Limits{}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		id := Identity{Policy: policy, Token: token}
		if got := from.projectSuggestion(t.Context(), id, row); got != tc.want {
			t.Fatalf("%+v: %t", tc, got)
		}
		if tc.want {
			fields := row["http"].(map[string]any)["arguments"].(map[string]any)
			if fields["environment"] != nil || !slices.Equal(fields["select"].([]string), []string{"ip=192.0.2.1"}) {
				t.Fatalf("wrong bound scope: %v", fields)
			}
		}
	}
}
