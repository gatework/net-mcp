package server

import (
	"context"
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestFiremonDefaultsAtMCPBoundary(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"firemon.search", "firemon.search.plan", "firemon.search.live", "firemon.change.plan"} {
		var received map[string]any
		op := operator.Operation{ID: id, Effect: "read", InputSchema: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"strict": map[string]any{"type": "boolean"}, "plan-file": map[string]any{"type": "string"}}}, OutputSchema: operator.ResultSchema(), Invoke: func(_ context.Context, in map[string]any) (map[string]any, error) {
			received = in
			return map[string]any{"schema": id + ".v5", "status": "ok", "result": nil, "issues": []any{}, "evidence": []any{}, "next_actions": []any{}}, nil
		}}
		registry, err := newCatalogRegistry([]operator.Operation{op})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			args map[string]any
			want any
		}{
			{map[string]any{}, true}, {map[string]any{"strict": false}, false}, {map[string]any{"strict": true}, true}, {map[string]any{"plan-file": "review"}, nil},
		} {
			size := len(tc.args)
			if _, err = registry.Call(t.Context(), id, tc.args, operator.Grants{}); err != nil || received["strict"] != tc.want || len(tc.args) != size {
				t.Fatalf("%s: input %v received %v, %v", id, tc.args, received, err)
			}
		}
	}
}
