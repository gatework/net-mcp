package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/budget"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
)

func TestManagedResultNormalizesNestedEvidence(t *testing.T) {
	t.Parallel()
	const raw = `[{"items":[
		{"next_actions":[{"operation":"private"},{"operation":"visible","next_action":{"operation":"private"}}]},
		{"branch":{"next_action":{"operation":"overwritten"}},"\u0062ranch":{"counter":9007199254740993}}]}]`
	doc := map[string]any{"schema": "fixture.locate.v1", "status": "ok", "result": nil,
		"evidence": json.RawMessage(raw), "issues": []any{}, "next_actions": []any{}}
	op := resultFixture("fixture.locate", operator.ResultSchema(), doc)
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	out, err := reg.Call(t.Context(), op.ID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	reply, code := managedResult(t.Context(), op, nil, out, nil, reg, func(row map[string]any) bool {
		if row["operation"] == "visible" {
			row["operation"] = "projected"
			return true
		}
		return false
	})
	data := string(reply.StructuredContent.(json.RawMessage))
	if reply.IsError || code != "ok" || reply.Content[0].(*mcp.TextContent).Text != data ||
		strings.Contains(data, "private") || strings.Contains(data, "overwritten") || strings.Contains(data, "visible") ||
		!strings.Contains(data, `"next_actions":[{"operation":"projected"}]`) || !strings.Contains(data, "9007199254740993") {
		t.Fatalf("unexpected projected result: %s", data)
	}
}

func TestManagedResultOnlyPublishesValidatedProjection(t *testing.T) {
	t.Parallel()
	type evidence struct {
		Next map[string]string `json:"next_action"`
	}
	doc := map[string]any{"schema": "fixture.locate.v1", "status": "ok", "result": evidence{map[string]string{"operation": "private"}},
		"evidence": []any{}, "issues": []any{}, "next_actions": []any{}}
	op := resultFixture("fixture.locate", operator.ResultSchemaFor[evidence](), doc)
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	out, err := reg.Call(t.Context(), op.ID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	reply, code := managedResult(t.Context(), op, nil, out, nil, reg, func(map[string]any) bool { return false })
	if !reply.IsError || code != "invalid_result" || strings.Contains(string(reply.StructuredContent.(json.RawMessage)), "private") {
		t.Fatalf("invalid projection passed: %+v", reply)
	}
}

func TestManagedResultWithoutSuggestionsDropsOverwrittenEvidence(t *testing.T) {
	t.Parallel()
	doc := map[string]any{"schema": "fixture.locate.v1", "status": "ok", "result": nil, "issues": []any{}, "next_actions": []any{},
		"evidence": json.RawMessage(`{"device":{"next_action":{"operation":"private"}},"\u0064evice":{"name":"visible"}}`)}
	op := resultFixture("fixture.locate", operator.ResultSchema(), doc)
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	out, err := reg.Call(t.Context(), op.ID, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	reply, code := managedResult(t.Context(), op, nil, out, nil, reg, func(map[string]any) bool {
		t.Fatal("overwritten suggestion reached projection")
		return false
	})
	data := string(reply.StructuredContent.(json.RawMessage))
	if reply.IsError || code != "ok" || data != reply.Content[0].(*mcp.TextContent).Text ||
		strings.Contains(data, "private") || !strings.Contains(data, "visible") {
		t.Fatalf("unexpected normalized result: %s", data)
	}
}

func TestManagedValidatesLegacyDescribe(t *testing.T) {
	t.Parallel()
	op := resultFixture("netops.describe", operator.ResultSchemaFor[int](), nil)
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	m := &Managed{registry: reg}
	if _, err := m.invoke(t.Context(), op, nil, []operator.Operation{op}); !errors.Is(err, operator.ErrResult) {
		t.Fatalf("legacy catalog output bypassed result schema: %v", err)
	}
}

func TestBudgetOverflowKeepsPublication(t *testing.T) {
	const id = "wireless-ABCDEFGHIJKLMNOP"
	op := resultFixture("wireless.refresh", operator.ResultSchema(), nil)
	op.Effect = "collect"
	op.Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
		evidence.Published(ctx, "wireless", "collection_id", id)
		return map[string]any{"private": "sensitive-diagnostic"}, nil
	}
	reg, err := newCatalogRegistry([]operator.Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	b, err := budget.New(budget.Limits{Result: 1})
	if err != nil {
		t.Fatal(err)
	}
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: json.RawMessage("{}")}}
	reply, err := stdioHandler(reg, op, operator.Grants{"collect": true})(budget.WithContext(t.Context(), b), req)
	if err != nil {
		t.Fatal(err)
	}
	got := reply.Content[0].(*mcp.TextContent).Text
	if !reply.IsError || !strings.Contains(got, "limit_exceeded") || !strings.Contains(got, id) || strings.Contains(got, "sensitive-diagnostic") {
		t.Errorf("unexpected response: %s", got)
	}
}

func TestTransportContractBoundaries(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"pending", "error", "unknown", "incomplete", "verified", "unconfirmed"} {
		if _, known := resultStatus(status); known {
			t.Errorf("legacy state accepted as operation outcome: %s", status)
		}
	}
	op := resultFixture("wireless.current", operator.ResultSchema(), nil)
	op.InputSchema = map[string]any{"type": "object", "properties": map[string]any{"revision": map[string]any{"type": "string"}}}
	reply, _ := managedResult(t.Context(), op, map[string]any{"revision": "fixture-private"}, nil, operator.RevisionChanged(), nil, nil)
	data := string(reply.StructuredContent.(json.RawMessage))
	if !reply.IsError || !strings.Contains(data, "revision_changed") || !strings.Contains(data, "invalid") || strings.Contains(data, "fixture-private") {
		t.Error(data)
	}
	req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{}}
	for _, http := range []bool{true, false} {
		for _, effect := range []string{"collect", "watch", "verify", "read"} {
			for _, limit := range []int{0, 3, 64} {
				op.Effect = effect
				ctx, _ := observeWork(operator.WithParallelLimit(t.Context(), limit), req, op, http)
				want := maxParallel
				if limit > 0 {
					want = min(limit, want)
				}
				if got := operator.LimitParallel(ctx, 64, 64); got != want {
					t.Errorf("http=%t %s %d: got %d, want %d", http, effect, limit, got, want)
				}
			}
		}
	}
}
