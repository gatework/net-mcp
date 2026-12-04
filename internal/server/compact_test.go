package server

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/operator"
)

func TestReviewedNavigationMatchesNativeDeclaration(t *testing.T) {
	t.Parallel()
	p, ok := any(operator.Operation{}).(interface{ NavigationRoutes() []operator.Operation })
	if !ok {
		t.Skip("published suite uses reviewed descriptors")
	}
	var reviewed []operator.Operation
	if err := json.Unmarshal(reviewedNavigation, &reviewed); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(p.NavigationRoutes())
	b, _ := json.Marshal(reviewed)
	if string(a) != string(b) {
		t.Fatal("pinned navigation descriptors differ from suite")
	}
}

func TestCatalogFollowupsUseVisibleToolAndOriginalScope(t *testing.T) {
	t.Parallel()
	entry := catalogEntry{op: operator.Operation{ID: "fabric.snapshot.list", Effect: "read", InputSchema: map[string]any{"properties": map[string]any{"select": true}}}, permission: "read"}
	ctx := context.WithValue(t.Context(), catalogKey{}, newOperationIndex([]catalogEntry{entry}))
	actions := []any{map[string]any{"operation": entry.op.ID, "http": map[string]any{"arguments": map[string]any{}}}, map[string]any{"operation": "hidden.task"}}
	result := new(mcp.CallToolResult)
	addCatalogActions(ctx, result, map[string]any{"next_actions": actions}, map[string]any{"select": []string{"site=branch"}})
	got := result.Meta["gatework.dev/next_actions"].([]catalogAction)
	if len(got) != 1 || got[0].Tool != readTool || !slices.Equal(got[0].Arguments["arguments"].(map[string]any)["select"].([]string), []string{"site=branch"}) {
		t.Fatal(got)
	}
}
