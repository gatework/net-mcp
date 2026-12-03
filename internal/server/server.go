// Package server projects Gatework's linked operation catalog onto MCP tools.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/operator"
)

// New binds each operation at startup so a duplicate or incompatible route
// fails before a client can start using a partial catalog.
func New(version string, operations []operator.Operation, grants string) (*mcp.Server, error) {
	allowed, err := operator.ParseGrants(grants)
	if err != nil {
		return nil, err
	}
	registry, err := operator.NewRegistry(operations)
	if err != nil {
		return nil, err
	}
	var instructions strings.Builder
	instructions.WriteString("查询以本地资料为准。请通过显式采集补充证据，设备写入交给运维人员在 CLI 执行。")
	var workflows []workflowPrompt
	for _, guide := range guides {
		if slices.ContainsFunc(operations, func(op operator.Operation) bool { return op.ID == guide.anchor }) {
			instructions.WriteString(guide.routing)
			workflows = append(workflows, guide.workflows...)
		}
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "net-mcp", Version: version}, &mcp.ServerOptions{
		Instructions: instructions.String(),
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	for _, op := range registry.Operations() {
		register(server, registry, op, allowed)
	}
	for _, workflow := range workflows {
		workflow.register(server)
	}
	return server, nil
}

func register(server *mcp.Server, registry *operator.Registry, op operator.Operation, grants operator.Grants) {
	name := strings.ReplaceAll(op.ID, ".", "_")
	allowed, _ := grants.Permits(op.Effect) // Registry construction validated the effect.
	readOnly := op.Effect == "read" || op.Effect == "operator_cli"
	tool := &mcp.Tool{
		Name: name, Title: op.ID, Description: op.Description,
		InputSchema: op.InputSchema, OutputSchema: wireSchema(op.OutputSchema),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: readOnly},
		Meta:        mcp.Meta{"gatework.dev/operation": op.ID, "gatework.dev/effect": op.Effect, "gatework.dev/allowed": allowed},
	}
	server.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !allowed {
			return failure(op.ID, "permission_denied"), nil
		}
		args := map[string]any{}
		if raw := req.Params.Arguments; len(raw) > 0 && (json.Unmarshal(raw, &args) != nil || args == nil) {
			return failure(op.ID, "invalid_arguments"), nil //nolint:nilerr // Invalid input is an MCP tool result.
		}
		result, err := registry.Call(ctx, op.ID, args, grants)
		if err != nil {
			switch {
			case ctx.Err() != nil:
				return nil, ctx.Err()
			case errors.Is(err, operator.ErrArguments):
				return failure(op.ID, "invalid_arguments"), nil
			case errors.Is(err, operator.ErrResult):
				return failure(op.ID, "invalid_result"), nil
			default:
				return failure(op.ID, "operation_failed"), nil
			}
		}
		body, err := json.Marshal(result)
		if err != nil {
			return failure(op.ID, "invalid_result"), nil //nolint:nilerr // Return the structured tool error without echoing the provider output.
		}
		status, _ := result["status"].(string)
		return response(body, slices.Contains([]string{"error", "invalid", "failed", "interrupted"}, status)), nil
	})
}

// Tool invocation errors may precede a domain result (e.g. a rejected
// argument). Advertise their structured representation as well.
func wireSchema(domain map[string]any) map[string]any {
	errSchema := map[string]any{"allOf": []any{operator.ResultSchema(), map[string]any{"properties": map[string]any{
		"status": map[string]string{"const": "error"}, "result": map[string]string{"type": "null"},
	}}}}
	wire := map[string]any{"type": "object", "anyOf": []any{domain, errSchema}}
	if defs, ok := domain["$defs"]; ok {
		wire["$defs"] = defs
	}
	return wire
}

func failure(id, code string) *mcp.CallToolResult {
	// Raw schema and provider error messages can contain the rejected input.
	body, _ := json.Marshal(map[string]any{
		"schema": id + ".error.v1", "status": "error", "result": nil,
		"evidence": []any{}, "issues": []any{map[string]string{"code": code}},
		"next_actions": []any{},
	})
	return response(body, true)
}

func response(document []byte, failed bool) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError: failed, StructuredContent: json.RawMessage(document),
		Content: []mcp.Content{&mcp.TextContent{Text: string(document)}},
	}
}
