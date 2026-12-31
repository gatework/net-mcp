package server

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"

	"github.com/gatework/netops/v2/term"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
)

type catalogKey struct{}

func (idx *operationIndex) handler(e catalogEntry) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return e.call(context.WithValue(ctx, catalogKey{}, idx), req)
	}
}

// Native suite queries use cli.ErrUsage for semantic validation after JSON schema checks.
func invalidArguments(err error) bool {
	return errors.Is(err, operator.ErrArguments) || errors.Is(err, cli.ErrUsage)
}

// Validation feedback comes from the projected declaration. Provider errors
// and user-supplied values can include credentials and must never be echoed.
func operationFailure(ctx context.Context, op operator.Operation, code string) *mcp.CallToolResult {
	if code != "invalid_arguments" {
		return failure(ctx, op.ID, code)
	}
	return validationFailure(ctx, op, operator.ErrArguments)
}

func validationFailure(ctx context.Context, op operator.Operation, err error, inputs ...map[string]any) *mcp.CallToolResult {
	properties, _ := op.InputSchema["properties"].(map[string]any)
	field, reason := validationReason(op, properties, err, inputs)
	issue := map[string]any{"code": "invalid_arguments", "reason": reason, "allowed_fields": slices.Sorted(maps.Keys(properties))}
	// Keep the safe restart signal for versioned pages. Never forward
	// provider error text, arbitrary issue codes, or the supplied cursor.
	if _, ok := properties["revision"]; ok && operator.ErrorIssue(err).Code == "revision_changed" {
		issue["code"], field = "revision_changed", "revision"
	}
	if _, ok := properties["select"]; ok {
		issue["select_example"] = []string{"site=campus"}
	}
	if op.ID == "netops.operation.search" {
		issue["limit_range"] = []int{1, 10}
	}
	if field != "" {
		issue["field"] = field
		if reason == "required" {
			issue["required_inputs"] = []string{field}
		}
		if prop, ok := properties[field].(map[string]any); ok {
			if hint, ok := prop["description"].(string); ok && hint != "" {
				issue["field_description"] = hint
			}
		}
	}
	if required := op.InputSchema["required"]; required != nil {
		issue["required"] = required
	}
	body, _ := json.Marshal(term.OperationDocument(op.ID, term.RequestID(ctx), map[string]any{
		"schema": op.ID + ".v1", "status": "invalid", "result": nil,
		"evidence": []any{}, "issues": []any{issue}, "next_actions": []any{},
	}))
	return response(body, true)
}

type catalogAction struct {
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	Effect    string         `json:"effect"`
}

// addCatalogActions translates existing native follow-ups into this endpoint's
// tool names. The domain document keeps its schema and original evidence.
func addCatalogActions(ctx context.Context, reply *mcp.CallToolResult, doc, original map[string]any) {
	idx, ok := ctx.Value(catalogKey{}).(*operationIndex)
	if !ok {
		return
	}
	var rows []map[string]any
	switch next := doc["next_actions"].(type) {
	case []map[string]any:
		rows = next
	case []any:
		for _, v := range next {
			if row, ok := v.(map[string]any); ok {
				rows = append(rows, row)
			}
		}
	}
	var actions []catalogAction
	for _, row := range rows {
		id, _ := row["operation"].(string)
		e, ok := idx.byID[id]
		if !ok || e.op.Effect == "deploy" {
			continue
		}
		action, ok := e.followup(row, original)
		if !ok {
			continue
		}
		actions = append(actions, action)
		if len(actions) == 16 {
			break
		}
	}
	if len(actions) > 0 {
		if reply.Meta == nil {
			reply.Meta = mcp.Meta{}
		}
		reply.Meta["gatework.dev/next_actions"] = actions
	}
}

func (e catalogEntry) followup(row, original map[string]any) (catalogAction, bool) {
	props, _ := e.op.InputSchema["properties"].(map[string]any)
	input, _ := row["arguments"].(map[string]any)
	if http, ok := row["http"].(map[string]any); ok && e.permission != "" {
		input, _ = http["arguments"].(map[string]any)
	}
	args := make(map[string]any, len(input))
	for k, v := range input {
		if _, ok := props[k]; !ok {
			return catalogAction{}, false
		}
		args[k] = v
	}
	for _, k := range []string{"environment", "snapshot", "batch", "collection", "reference", "select", "exclude", "dimension"} {
		// Endpoint rechecks already contain the original selection. Adding
		// filters would turn an exact handoff into a different request.
		if e.op.ID == endpointDiagnosis && args["recheck"] != nil && k != "environment" {
			continue
		}
		if value, ok := original[k]; ok && props[k] != nil && args[k] == nil {
			args[k] = value
		}
	}
	// Never advertise a broader or invalid selection after inheriting scope.
	if e.validate == nil || e.validate(args) != nil {
		return catalogAction{}, false
	}
	tool := e.entrypoint()
	if tool == runTool || tool == readTool {
		args = map[string]any{"operation": e.op.ID, "arguments": args}
	}
	return catalogAction{Tool: tool, Arguments: args, Effect: e.op.Effect}, true
}

func validationReason(op operator.Operation, properties map[string]any, err error, inputs []map[string]any) (string, string) {
	field, reason := "", "constraint"
	var native interface{ ArgumentIssue() (string, string) }
	if errors.As(err, &native) {
		field, reason = native.ArgumentIssue()
		if _, declared := properties[field]; !declared {
			field = ""
		}
		if !slices.Contains([]string{"unknown_field", "required", "invalid_value", "constraint", "unknown"}, reason) {
			reason = "constraint"
		}
		return field, reason
	}
	if len(inputs) != 0 {
		for key := range inputs[0] {
			if _, ok := properties[key]; !ok {
				return "", "unknown_field"
			}
		}
		if op.ID == "netops.review" {
			for _, key := range []string{"pins", "case"} {
				if _, present := inputs[0][key]; present && properties[key] != nil {
					return key, reason
				}
			}
		}
		required, _ := op.InputSchema["required"].([]string)
		for _, key := range required {
			if _, found := inputs[0][key]; !found {
				return key, "required"
			}
		}
	}
	return field, reason
}
