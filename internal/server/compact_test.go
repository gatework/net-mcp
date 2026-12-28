package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/operator"
)

//go:embed reviewed_navigation.json
var reviewedNavigation []byte

func TestReviewedNavigationMatchesNativeDeclaration(t *testing.T) {
	t.Parallel()
	var reviewed []operator.Operation
	if err := json.Unmarshal(reviewedNavigation, &reviewed); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(navigationRoutes())
	b, _ := json.Marshal(reviewed)
	if string(a) != string(b) {
		t.Fatal("pinned navigation descriptors differ from suite")
	}
}

func TestCatalogFollowupsUseVisibleToolAndOriginalScope(t *testing.T) {
	t.Parallel()
	entry := catalogEntry{op: operator.Operation{ID: "fabric.snapshot.list", Effect: "read", InputSchema: map[string]any{"type": "object", "properties": map[string]any{
		"select":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"dimension": map[string]any{"type": "array", "items": map[string]any{"enum": []string{"cpu"}}},
	}}}, permission: "read"}
	ctx := context.WithValue(t.Context(), catalogKey{}, newOperationIndex([]catalogEntry{entry}))
	actions := []any{map[string]any{"operation": entry.op.ID, "http": map[string]any{"arguments": map[string]any{}}}, map[string]any{"operation": "hidden.task"}}
	result := new(mcp.CallToolResult)
	addCatalogActions(ctx, result, map[string]any{"next_actions": actions}, map[string]any{"select": []string{"site=branch"}, "dimension": []string{"cpu"}})
	got, _ := result.Meta["gatework.dev/next_actions"].([]catalogAction)
	if len(got) != 1 || got[0].Tool != readTool || !slices.Equal(got[0].Arguments["arguments"].(map[string]any)["select"].([]string), []string{"site=branch"}) {
		t.Fatal(got)
	}
	if !slices.Equal(got[0].Arguments["arguments"].(map[string]any)["dimension"].([]string), []string{"cpu"}) {
		t.Fatal("lost dimension", got)
	}
	if _, ok := ctx.Value(catalogKey{}).(*operationIndex).byID[entry.op.ID].followup(nil, map[string]any{"dimension": []string{"unsupported"}}); ok {
		t.Fatal("invalid scope inherited")
	}
}
