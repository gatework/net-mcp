package main

import (
	"context"
	"encoding/json"
	"maps"
	"testing"

	"github.com/gatework/netops/operator"
)

func TestStdioBAMRefreshKeepsDeclaredScope(t *testing.T) {
	t.Parallel()
	const query = "bam.dns.zone.list"
	for _, tc := range []struct {
		name, suggested, effect string
		sameSchema, bound       bool
	}{
		{"matching sibling", query + ".refresh", "collect", true, true},
		{"another operation", "bam.ip.refresh", "collect", true, false},
		{"another effect", query + ".refresh", "plan", true, false},
		{"different schema", query + ".refresh", "collect", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			schema := map[string]any{"properties": map[string]any{"environment": map[string]any{"type": "string"}, "view": map[string]any{"type": "integer"}}}
			targetSchema := schema
			if !tc.sameSchema {
				targetSchema = map[string]any{"properties": map[string]any{"environment": map[string]any{"type": "string"}}}
			}
			action := map[string]any{"operation": tc.suggested}
			evidenceJSON, err := json.Marshal(map[string]any{"reason": "not_collected", "next_action": action})
			if err != nil {
				t.Fatal(err)
			}
			ops := []operator.Operation{
				{ID: query + ".refresh", Effect: tc.effect, InputSchema: targetSchema},
				{ID: query, Effect: "read", InputSchema: schema, Invoke: func(context.Context, map[string]any) (map[string]any, error) {
					return map[string]any{"next_actions": []any{action}, "evidence": json.RawMessage(evidenceJSON)}, nil
				}},
			}
			bindStdioBAMRefreshes(ops)
			input := map[string]any{"view": 10, "environment": "regional"}
			doc, err := ops[1].Invoke(t.Context(), input)
			if err != nil {
				t.Fatal(err)
			}
			args, present := action["arguments"].(map[string]any)
			if present != tc.bound || present && !maps.Equal(args, input) {
				t.Fatalf("unexpected refresh arguments: %v", action)
			}
			if present {
				evidence := doc["evidence"].(map[string]any)
				duplicate := evidence["next_action"].(map[string]any)
				if duplicate["operation"] != tc.suggested || !maps.Equal(duplicate["arguments"].(map[string]any), input) {
					t.Fatalf("evidence differs from next action: %v", duplicate)
				}
			}
		})
	}
}
