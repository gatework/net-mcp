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
	registry, err := newCatalogRegistry(operations)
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
		Capabilities: serverCapabilities(),
	})
	dir := directory{}
	for _, op := range registry.Operations() {
		if ok, _ := allowed.Permits(op.Effect); ok {
			dir.add(op, nativeName(op.ID), "")
		}
		register(server, registry, op, allowed)
	}
	dir.register(server)
	for _, workflow := range workflows {
		workflow.register(server)
	}
	return server, nil
}

func register(server *mcp.Server, registry *catalogRegistry, op operator.Operation, grants operator.Grants) {
	allowed, _ := grants.Permits(op.Effect)
	tool := toolDefinition(op, allowed)
	server.AddTool(tool, stdioHandler(registry, op, grants))
}

func stdioHandler(registry *catalogRegistry, op operator.Operation, grants operator.Grants) mcp.ToolHandler {
	allowed, _ := grants.Permits(op.Effect)
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !allowed {
			return failure(op.ID, "permission_denied"), nil
		}
		if resolved, ok := ctx.Value(resolvedOperationKey{}).(*string); ok {
			*resolved = op.ID
		}
		args := map[string]any{}
		if raw := req.Params.Arguments; !decodeArguments(raw, &args) {
			return validationFailure(op, operator.ErrArguments), nil
		}
		reply, _ := isolateOperation(op.ID, func() (*mcp.CallToolResult, string) {
			ctx, progress := observeWork(ctx, req, op, false)
			result, err := registry.Call(ctx, op.ID, args, grants)
			if err != nil && (ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return progress.interrupted(op.ID), "interrupted"
			}
			reply, status := managedResult(ctx, op, args, result, err, registry, func(row map[string]any) bool {
				return registry.stdioSuggestion(grants, row)
			})
			if err != nil && status == "limit_exceeded" {
				reply = progress.failed(op.ID, status)
			}
			return reply, status
		})
		return reply, nil
	}
}

// isolateOperation keeps provider panics and runtime.Goexit out of the SDK's
// request goroutine. Wait for cleanup even on cancellation: a write can still
// commit, and its admission slot and audit must remain open until it finishes.
func isolateOperation(id string, run func() (*mcp.CallToolResult, string)) (*mcp.CallToolResult, string) {
	reply, status, returned := isolated(run)
	if !returned || reply == nil {
		return failure(id, "operation_failed"), "operation_failed"
	}
	return reply, status
}

// A deferred close also signals runtime.Goexit, which recover cannot catch.
// Never format the panic value or publish a partially returned result.
func isolated[T, U any](run func() (T, U)) (result T, detail U, returned bool) {
	done := make(chan struct{})
	go func() {
		defer func() {
			_ = recover()
			close(done)
		}()
		result, detail = run()
		returned = true
	}()
	<-done
	return result, detail, returned
}

func toolDefinition(op operator.Operation, allowed bool) *mcp.Tool {
	name := strings.ReplaceAll(op.ID, ".", "_")
	return &mcp.Tool{
		Name: name, Title: op.ID, Description: op.Description,
		InputSchema: op.InputSchema, OutputSchema: wireSchema(op.OutputSchema),
		Annotations: annotations(op),
		Meta:        mcp.Meta{"gatework.dev/operation": op.ID, "gatework.dev/effect": op.Effect, "gatework.dev/allowed": allowed},
	}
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
	return failureWithEvidence(id, code, nil)
}

func failureWithEvidence(id, code string, evidence []any) *mcp.CallToolResult {
	if evidence == nil {
		evidence = []any{}
	}
	// Raw schema and provider error messages can contain the rejected input.
	body, _ := json.Marshal(map[string]any{
		"schema": id + ".error.v1", "status": "error", "result": nil,
		"evidence": evidence, "issues": []any{map[string]string{"code": code}},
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

// Reject repeated keys (including escaped equivalents) and malformed Unicode
// before authorization, schema validation, audit or execution.
func decodeArguments(raw json.RawMessage, args *map[string]any) bool {
	return len(raw) == 0 || raw.IsValid() && json.Unmarshal(raw, args) == nil && *args != nil
}

// resultStatus accepts only public operation outcomes and durable change states.
// Unknown provider text must never reach the audit journal as a status code.
func resultStatus(value string) (failed, known bool) {
	switch value {
	case "error", "invalid", "failed", "interrupted":
		return true, true
	case "ok", "findings", "unknown", "partial", "incomplete", "needs_review", "requires_operator",
		"pending", "approved", "running", "completed", "verified", "accepted", "unconfirmed":
		return false, true
	default:
		return false, false
	}
}
