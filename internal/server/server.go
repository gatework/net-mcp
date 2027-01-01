// Package server projects Gatework's linked operation catalog onto MCP tools.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/term"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/operator"
	swteleop "github.com/gatework/swtele/operator"
)

// New binds each operation at startup so a duplicate or incompatible route
// fails before a client can start using a partial catalog.
func New(version string, operations []operator.Operation, grants string) (*mcp.Server, error) {
	allowed, err := operator.ParseGrants(grants)
	if err != nil {
		return nil, err
	}
	operations, err = personalCatalog(operations, allowed)
	if err != nil {
		return nil, err
	}
	registry, err := newCatalogRegistry(operations)
	if err != nil {
		return nil, err
	}
	available := make(map[string]bool, len(operations))
	for _, op := range operations {
		available[nativeName(op.ID)] = true
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "net-mcp", Version: version}, &mcp.ServerOptions{
		Instructions: "查询以本地资料为准。设备写入由运维人员在 CLI 执行。" + routingGuidance(available) + runtimeGuidance(operations),
		PageSize:     baselinePageSize(operations),
		Capabilities: serverCapabilities(),
	})
	dir := directory{}
	for _, op := range registry.Operations() {
		permission := personalPermission(op)
		dir.add(op, nativeName(op.ID), permission)
		permitted, _ := allowed.Permits(op.Effect)
		tool := directTool(server, op, permitted, permission, operations)
		server.AddTool(tool, stdioHandler(registry, op, allowed))
	}
	dir.register(server, nil)
	registerVisiblePrompts(server, available, nil)
	return server, nil
}

// Personal sessions use native grants. Watches are excluded from their catalog.
// Catalog assembly also checks sensitive reads and Baseline permissions.
func personalPermission(op operator.Operation) string {
	permission, _ := op.ManagedAccess()
	if permission == "sensitive_read" || permission != "" && strings.HasPrefix(op.ID, "baseline.") {
		return permission
	}
	return op.Effect
}

// Direct Baseline AI sessions share the compact duty report schemas. The full
// catalog retains inline results. Both use the original invocation handler.
func directTool(srv *mcp.Server, op operator.Operation, allowed bool, permission string, visible []operator.Operation) *mcp.Tool {
	tool := toolDefinition(op, allowed)
	tool.Meta["gatework.dev/permission"] = permission
	if strings.HasPrefix(op.ID, "baseline.") && atomicBaseline(visible) {
		// The atomic catalog already carries the exact ID in its operation
		// metadata. Avoid repeating that ID as a title on every tool.
		tool.Title = ""
		if isSummary(op.ID) {
			compactToolSchema(srv, tool, op)
		}
	}
	return tool
}

func stdioHandler(registry *catalogRegistry, op operator.Operation, grants operator.Grants) mcp.ToolHandler {
	allowed, _ := grants.Permits(op.Effect)
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !allowed {
			return failure(ctx, op.ID, "permission_denied"), nil
		}
		if resolved, ok := ctx.Value(resolvedOperationKey{}).(*string); ok {
			*resolved = op.ID
		}
		args := map[string]any{}
		if raw := req.Params.Arguments; !decodeArguments(raw, &args) {
			return validationFailure(ctx, op, operator.ErrArguments), nil
		}
		reply, _ := isolateOperation(ctx, op.ID, func() (*mcp.CallToolResult, string) {
			ctx, progress := observeWork(ctx, req, op, false)
			result, err := registry.callPersonal(ctx, req, op.ID, args, grants)
			if err != nil && (ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return progress.interrupted(ctx, op.ID), "interrupted"
			}
			reply, status := managedResult(ctx, op, args, result, err, registry, func(row map[string]any) bool {
				return registry.stdioSuggestion(grants, row)
			})
			if err != nil && status == "limit_exceeded" {
				reply = progress.failed(ctx, op.ID, status)
			}
			return reply, status
		})
		return reply, nil
	}
}

// isolateOperation keeps provider panics and runtime.Goexit out of the SDK's
// request goroutine. Wait for cleanup even on cancellation: a write can still
// commit, and its admission slot and audit must remain open until it finishes.
func isolateOperation(ctx context.Context, id string, run func() (*mcp.CallToolResult, string)) (*mcp.CallToolResult, string) {
	reply, status, returned := isolated(run)
	if !returned || reply == nil {
		return failure(ctx, id, "operation_failed"), "operation_failed"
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

func baselinePageSize(ops []operator.Operation) int {
	if atomicBaseline(ops) && !slices.ContainsFunc(ops, func(op operator.Operation) bool { return !strings.HasPrefix(op.ID, "baseline.") }) {
		return 6
	}
	return 0
}

func runtimeHint(op operator.Operation) string {
	props, _ := op.InputSchema["properties"].(map[string]any)
	if op.ID == diagnosisID && props["since"] != nil && props["until"] != nil {
		return " netops_diagnose 查报障时段可用 since=30m 或带时区的 RFC3339 起点，until 为可选的 RFC3339 终点，左闭右开，最长 24h，不能与 collection 或补采同用。答复时说明 window 中的实际起止时间。"
	}
	if (op.ID == "netops.port.check" || op.ID == "netops.access.check") && props["object_key"] != nil {
		return " " + nativeName(op.ID) + " 可用 object_key 代替 port，二者互斥。使用对象键须同时提供 configuration_id 和 runtime_id，不得使用 current。"
	}
	return ""
}

func runtimeGuidance(ops []operator.Operation) string {
	var out strings.Builder
	for _, op := range ops {
		out.WriteString(runtimeHint(op))
	}
	return out.String()
}

func toolDefinition(op operator.Operation, allowed bool) *mcp.Tool {
	name := nativeName(op.ID)
	return &mcp.Tool{
		Name: name, Title: op.ID, Description: op.Description,
		InputSchema: op.InputSchema, OutputSchema: wireSchema(op.OutputSchema),
		Annotations: annotations(op),
		Meta:        mcp.Meta{"gatework.dev/operation": op.ID, "gatework.dev/effect": op.Effect, "gatework.dev/allowed": allowed},
	}
}

// Tool invocation errors may precede a domain result (e.g. a rejected
// argument). Advertise their structured representation as well.
// Standard v1 Baseline operations already allow every transport failure:
// same operation ID, v1 result, standard status and a nullable result. Do not
// advertise the full envelope twice for each tool. Fail closed to the general
// wire schema if a provider changes or constrains any part of the envelope.
func includesBaselineFailure(domain map[string]any) bool {
	fields, _ := domain["properties"].(map[string]any)
	operation, _ := fields["operation"].(map[string]any)
	id, _ := operation["const"].(string)
	if !strings.HasPrefix(id, "baseline.") {
		return false
	}
	result, _ := fields["result"].(map[string]any)
	choices, _ := result["anyOf"].([]any)
	// A result may have several success shapes (e.g. one finding or a
	// group). An unconditional null branch admits the same failures.
	if len(result) != 1 || !slices.ContainsFunc(choices, func(choice any) bool {
		return reflect.DeepEqual(choice, map[string]any{"type": "null"})
	}) {
		return false
	}
	expected := operator.Operation{ID: id, OutputSchema: operator.ResultSchema()}.WithResultVersions(1).OutputSchema
	props, _ := expected["properties"].(map[string]any)
	props["result"] = result
	if defs, ok := domain["$defs"]; ok {
		expected["$defs"] = defs
	}
	return reflect.DeepEqual(expected, domain)
}

func wireSchema(domain map[string]any) map[string]any {
	// ResultSchema returns a fresh envelope. Narrow the two fields in
	// place instead of repeating their definitions in an allOf branch
	// for every tool in the directory. The native schema stays intact.
	errSchema := operator.ResultSchema()
	fields, _ := errSchema["properties"].(map[string]any)
	status, ok := fields["status"].(map[string]any)
	if !ok || status == nil {
		panic("operator result envelope must define a status schema")
	}
	status["enum"] = []string{"invalid", "denied", "failed", "interrupted"}
	fields["result"] = map[string]any{"type": "null"}
	wire := map[string]any{"type": "object", "anyOf": []any{domain, errSchema}}
	if includesBaselineFailure(domain) {
		wire["anyOf"] = []any{domain}
	}
	if defs, ok := domain["$defs"]; ok {
		wire["$defs"] = defs
	}
	return wire
}

func failure(ctx context.Context, id, code string) *mcp.CallToolResult {
	return failureWithEvidence(ctx, id, code, nil)
}

func failureWithEvidence(ctx context.Context, id, code string, evidence []any) *mcp.CallToolResult {
	if evidence == nil {
		evidence = []any{}
	}
	// Raw schema and provider error messages can contain the rejected input.
	status := "failed"
	switch code {
	case "invalid_arguments", "invalid_config":
		status = "invalid"
	case "permission_denied", "access_denied":
		status = "denied"
	case "interrupted", "cancelled":
		status = "interrupted"
	}
	body, _ := json.Marshal(term.OperationDocument(id, term.RequestID(ctx), map[string]any{
		"schema": id + ".v1", "status": status, "result": nil,
		"evidence": evidence, "issues": []any{map[string]string{"code": code}},
		"next_actions": []any{},
	}))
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

// The registry normalizes legacy states before transport. Only the shared
// outcome vocabulary is safe to send to clients and the audit journal.
func resultStatus(value string) (failed, known bool) {
	if !slices.Contains(term.Statuses(), value) {
		return false, false
	}
	switch value {
	case "denied", "invalid", "failed", "interrupted":
		return true, true
	}
	return false, true
}

// The device domains permit observations, scoped collection, planning and
// verification. Importing files into the active cache and executing changes
// remain local operator actions, even for a privileged HTTP identity.
func localDeviceWrites(id string) bool {
	module, _, _ := strings.Cut(id, ".")
	switch module {
	case "netops", "baseline", "fabric", "swtele", "wireless":
		return true
	}
	return false
}

func deviceCatalog(ops []operator.Operation) []operator.Operation {
	ops = slices.DeleteFunc(slices.Clone(ops), func(op operator.Operation) bool {
		// Keep operator-only collection routes out of both discovery and
		// dispatch, even in sessions with permission for scoped refresh.
		if swteleop.HumanOnly(op) {
			return true
		}
		if !localDeviceWrites(op.ID) {
			return false
		}
		_, name, _ := strings.Cut(op.ID, ".")
		return op.Effect == "deploy" || op.Effect != "operator_cli" && (name == "cache.import" || name == "settings.import" || name == "change.apply" || name == "change.execute" || name == "change.prepare")
	})
	for i, op := range ops {
		if op.ID == "fabric.collect.preview" {
			ops[i] = fabric.ScopedCollectionPreview(op)
		}
		if interactiveOperation(op) {
			ops[i].InputSchema = interactiveSchema(ops[i].InputSchema)
		}
	}
	return ops
}

// Project discovery onto the same allowed descriptors as compact dispatch.
func personalCatalog(ops []operator.Operation, allowed operator.Grants) ([]operator.Operation, error) {
	visible, err := personalDescriptors(ops, allowed)
	if err != nil {
		return nil, err
	}
	visible = bindPersonalPath(visible)
	visible = bindPersonalDiagnosis(visible, allowed["sensitive_read"])
	if err := personalIdentity(visible, allowed); err != nil {
		return nil, err
	}
	for i, op := range visible {
		if op.ID == "netops.describe" {
			visible[i].Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
				if scoped, ok := op.ProjectCatalog(ctx, visible); ok {
					return op.Invoke(scoped, args)
				}
				return describeVisible(visible, args)
			}
		}
	}
	return visible, nil
}

// DefaultOperations reports the same authorized projection used by personal stdio.
func DefaultOperations(ops []operator.Operation) ([]operator.Operation, error) {
	return personalDescriptors(ops, operator.Grants{})
}

// Inspecting a build must not load a private key or open a user profile.
// Bind per-session callers only when starting an actual server.
func personalDescriptors(ops []operator.Operation, allowed operator.Grants) ([]operator.Operation, error) {
	ops = deviceCatalog(ops)
	var visible []operator.Operation
	allFields := !slices.ContainsFunc(operator.IdentityFields(), func(f string) bool { return !allowed[f] })
	for _, op := range ops {
		// A personal collect grant permits a bounded synchronous refresh.
		// Long-running work belongs to operators or a separately authorized
		// managed watch. Never expose orphaned session controls either.
		if op.Effect == "watch" || strings.HasPrefix(op.ID, "netops.watch.") {
			continue
		}
		permitted, err := allowed.Permits(op.Effect)
		if err != nil {
			return nil, err
		}
		permission, _ := op.ManagedAccess()
		if (op.ID == "baseline.patrol" || op.ID == "baseline.review" || permission == "sensitive_read" || op.ID == fabricCompliance) && !allowed["sensitive_read"] {
			continue
		}
		if permitted && (allFields || !requiresFabricFields(op.ID)) {
			if fabricLookup(op.ID) {
				var ok bool
				op, ok = argumentGrants{identityFields: fabricFields(func(f string) bool { return allowed[f] })}.project(op)
				if !ok {
					continue
				}
			}
			visible = append(visible, op)
		}
	}
	return visible, nil
}
