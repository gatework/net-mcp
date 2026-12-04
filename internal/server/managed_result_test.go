package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/operator"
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
