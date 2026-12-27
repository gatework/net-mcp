package server

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The operation finished and its reply has passed schema validation. If only
// the final audit write failed, never replace a commit receipt with a generic
// failure that a client could mistake for permission to repeat the mutation.
func auditDeliveryFailure(ctx context.Context, id string, reply *mcp.CallToolResult) *mcp.CallToolResult {
	fallback := func() *mcp.CallToolResult { return failure(ctx, id, "audit_unavailable") }
	raw, ok := reply.StructuredContent.(json.RawMessage)
	if !ok {
		return fallback()
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return fallback()
	}
	outcome, _ := doc["result"].(map[string]any)
	if outcome["committed"] != true && outcome["saved"] != true {
		return fallback()
	}
	issues, _ := doc["issues"].([]any)
	doc["issues"] = append(issues, map[string]any{"code": "audit_unavailable", "do_not_retry": true})
	doc["status"] = "partial"
	body, err := json.Marshal(doc)
	if err != nil {
		return fallback()
	}
	result := response(body, true)
	result.Meta = reply.Meta
	return result
}
