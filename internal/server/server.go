// Package server projects Gatework's linked operation catalog onto MCP tools.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/operator"
)

var operationID = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)+$`)

// New binds each operation at startup so a duplicate or incompatible route
// fails before a client can start using a partial catalog.
func New(version string, operations []operator.Operation, grants string) (*mcp.Server, error) {
	allowed := map[string]bool{"read": true, "operator_cli": true, "cancel": true}
	if grants != "" {
		for effect := range strings.SplitSeq(grants, ",") {
			effect = strings.TrimSpace(effect)
			switch effect {
			case "collect", "plan", "verify":
				allowed[effect] = true
			default:
				return nil, fmt.Errorf("net-mcp: unknown grant %q (use collect, plan or verify)", effect)
			}
		}
	}
	allowed["watch"] = allowed["collect"]
	server := mcp.NewServer(&mcp.Implementation{Name: "net-mcp", Version: version}, &mcp.ServerOptions{
		Instructions: "查询以本地资料为准。请通过显式采集补充证据，设备写入交给运维人员在 CLI 执行。",
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
	})
	names := make(map[string]bool, len(operations))
	for _, op := range operations {
		name := strings.ReplaceAll(op.ID, ".", "_")
		if !operationID.MatchString(op.ID) || len(name) > 128 || names[name] {
			return nil, fmt.Errorf("net-mcp: invalid or duplicate tool name for %q", op.ID)
		}
		if err := register(server, name, op, allowed[op.Effect]); err != nil {
			return nil, fmt.Errorf("net-mcp: %s: %w", op.ID, err)
		}
		names[name] = true
	}
	return server, nil
}

func register(server *mcp.Server, name string, op operator.Operation, allowed bool) error {
	switch op.Effect {
	case "read", "collect", "plan", "verify", "watch", "cancel":
		if op.Invoke == nil {
			return errors.New("operation handler is missing")
		}
	case "operator_cli":
		if len(op.Route) == 0 {
			return errors.New("operator CLI route is missing")
		}
	default:
		return errors.New("unrecognized operation effect")
	}
	if extra, ok := op.InputSchema["additionalProperties"].(bool); !ok || extra {
		return errors.New("tool input must reject undeclared properties")
	}
	input, err := resolve(op.InputSchema)
	if err != nil {
		return fmt.Errorf("input schema: %w", err)
	}
	output, err := resolve(op.OutputSchema)
	if err != nil {
		return fmt.Errorf("output schema: %w", err)
	}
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
		args, valid := arguments(req.Params.Arguments, input)
		if !valid {
			return failure(op.ID, "invalid_arguments"), nil
		}
		var result map[string]any
		if op.Effect == "operator_cli" {
			result = operator.Handoff(op)
		} else {
			var invokeErr error
			result, invokeErr = op.Invoke(ctx, args)
			if invokeErr != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return failure(op.ID, "operation_failed"), nil
			}
		}
		return checkedResult(op.ID, output, result), nil
	})
	return nil
}

// Tool invocation errors may precede a domain result (e.g. a rejected
// argument). Advertise their structured representation as well.
func wireSchema(domain map[string]any) map[string]any {
	errSchema := map[string]any{"allOf": []any{operator.ResultSchema(), map[string]any{"properties": map[string]any{
		"status": map[string]string{"const": "error"}, "result": map[string]string{"type": "null"},
	}}}}
	return map[string]any{"type": "object", "anyOf": []any{domain, errSchema}}
}

func arguments(raw json.RawMessage, schema *jsonschema.Resolved) (map[string]any, bool) {
	args := map[string]any{}
	if len(raw) > 0 && json.Unmarshal(raw, &args) != nil {
		return nil, false
	}
	return args, args != nil && schema.Validate(args) == nil
}

func resolve(value map[string]any) (*jsonschema.Resolved, error) {
	if value["type"] != "object" {
		return nil, errors.New("expected object schema")
	}
	body, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	var schema jsonschema.Schema
	if err := json.Unmarshal(body, &schema); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}
	return resolved, nil
}

func checkedResult(id string, output *jsonschema.Resolved, result map[string]any) *mcp.CallToolResult {
	body, err := json.Marshal(result)
	if err != nil {
		return failure(id, "invalid_result")
	}
	// Validate the wire representation after domain types, times and enums
	// have run their JSON encoders. Keep the original bytes for exact integers.
	var document map[string]any
	if err := json.Unmarshal(body, &document); err != nil || document == nil || output.Validate(document) != nil {
		return failure(id, "invalid_result")
	}
	switch document["status"] {
	case "error", "invalid", "failed", "interrupted":
		return response(body, true)
	default:
		return response(body, false)
	}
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
