package server

import (
	"testing"

	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

func TestHandoffTransportErrors(t *testing.T) {
	t.Parallel()
	domain := operator.WithResultSchema(map[string]any{"type": "string"})
	wire := wireSchema(domain)
	branch := wire["anyOf"].([]any)[1].(map[string]any)
	validate := operator.InputValidator(branch)
	// InputValidator requires the outer object type supplied by wireSchema.
	legacy := operator.InputValidator(map[string]any{"type": "object", "allOf": []any{operator.ResultSchema(), map[string]any{
		"properties": map[string]any{
			"status": map[string]any{"enum": []string{"invalid", "denied", "failed", "interrupted"}},
			"result": map[string]any{"type": "null"},
		},
	}}})
	for _, status := range append(term.Statuses(), "other") {
		for _, result := range []any{nil, false, "unexpected"} {
			doc := map[string]any{
				"schema": term.OperationSchema, "operation": "sample.info", "request_id": "request",
				"result_version": 1, "status": status, "result": result, "issues": []any{},
				"evidence": []any{}, "next_actions": []any{},
			}
			accepted := validate(doc) == nil
			if accepted != (legacy(doc) == nil) || (result == nil && status == "denied" && !accepted) {
				t.Errorf("unexpected error contract for status %s, result %v", status, result)
			}
			delete(doc, "request_id")
			if validate(doc) == nil {
				t.Error("accepted missing request ID")
			}
		}
	}
	if err := operator.InputValidator(operator.ResultSchema())(map[string]any{
		"schema": term.OperationSchema, "operation": "sample.info", "request_id": "request",
		"result_version": 1, "status": "ok", "result": "success", "issues": []any{},
		"evidence": []any{}, "next_actions": []any{},
	}); err != nil {
		t.Fatal("error projection mutated the shared envelope", err)
	}
}
