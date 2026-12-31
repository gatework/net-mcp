package server

import (
	"encoding/json"
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestFilteredHandoffIndices(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"action_index", "action"} {
		first := map[string]any{field: json.Number("0"), "item_index": 0}
		second := map[string]any{field: json.Number("2"), "item_index": 5}
		result := map[string]any{"handoffs": []any{first, second}}
		doc := map[string]any{"result": result, "next_actions": []any{
			map[string]any{"operation": "hidden"},
			map[string]any{"operation": "visible"},
			map[string]any{"operation": "review"},
		}}
		projectActions("netops.patrol", doc, func(a map[string]any) bool { return a["operation"] != "hidden" })
		links := result["handoffs"].([]any)
		if len(links) != 1 || second[field] != 1 || links[0].(map[string]any)["item_index"] != 5 || doc["next_actions"].([]any)[1].(map[string]any)["operation"] != "review" {
			t.Fatalf("%s: links no longer identify the visible action: %+v", field, doc)
		}
		projectActions("netops.patrol", doc, func(map[string]any) bool { return false })
		if _, ok := result["handoffs"]; ok {
			t.Fatalf("orphan links: %+v", result)
		}
	}
}

func TestReviewValidationFeedback(t *testing.T) {
	t.Parallel()
	props := map[string]any{"pins": true, "case": true, "module": true}
	op := operator.Operation{ID: "netops.review"}
	for _, key := range []string{"case", "pins"} {
		field, reason := validationReason(op, props, operator.ErrArguments, []map[string]any{{key: "invalid", "module": "bam"}})
		if field != key || reason != "constraint" {
			t.Errorf("missing guidance for %s: %q/%q", key, field, reason)
		}
	}
}
