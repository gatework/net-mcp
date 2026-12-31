package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/gatework/netops/v2/term"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/targets"

	failurecode "github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
)

// Identity is established by the HTTP listener for one authenticated request.
type Identity struct {
	Token             security.Token
	Policy            *security.Policy
	RequestID         string
	changeID, receipt string
}

type identityKey struct{}

// WithIdentity supplies the transport-authenticated principal.
func WithIdentity(ctx context.Context, id Identity) context.Context {
	ctx = operator.WithManagedActor(ctx, id.Token.Actor)
	ctx = security.WithRequestID(term.WithRequestID(ctx, id.RequestID), id.RequestID)
	return context.WithValue(ctx, identityKey{}, id)
}

func caller(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok && id.Policy != nil
}

type access struct{ Permission, Scope string }

// Managed is the compiled catalog for a single module in one environment.
type Managed struct {
	atomicBaseline bool
	// IssueNetdiscoToken is wired only to the authenticated management socket.
	IssueNetdiscoToken         TokenIssuer
	bulk                       *collectionQueue
	limits                     *Limits
	middleware                 []mcp.Middleware
	module, version, inventory string
	policyPath                 string
	ceiling                    map[string]bool
	registry                   *catalogRegistry
	access                     map[string]access
	store                      *security.Store
	logger                     *slog.Logger
	inventoryCache             targets.Cache
	projections                viewCache[*projection]
	native                     map[string]operator.Operation
	environment                string
	endpoints                  map[string]*Managed
}

// NewManaged compiles every schema before admitting any requests.
func NewManaged(module, version, inventory, policy string, ops []operator.Operation, ceiling map[string]bool, store *security.Store, logger *slog.Logger, limits *Limits, middleware ...mcp.Middleware) (*Managed, error) {
	rules := make(map[string]access, len(ops))
	m := &Managed{limits: limits, middleware: middleware, module: module, version: version, inventory: inventory, policyPath: policy, ceiling: maps.Clone(ceiling), store: store, logger: logger}
	m.atomicBaseline = module == "baseline" && atomicBaseline(ops)
	extra, err := m.collectionOperations(ops)
	if err != nil {
		return nil, err
	}
	// When the assistant catalog supports controlled fleet jobs, only the
	// queue owns the native collect pair. Never register the underlying routes.
	if module == "baseline" && slices.ContainsFunc(ops, func(o operator.Operation) bool { return o.ID == "baseline.refresh.one" }) {
		ops = slices.DeleteFunc(slices.Clone(ops), func(o operator.Operation) bool {
			return o.ID == "baseline.collect" || o.ID == "baseline.collect.preview"
		})
	}
	ops = append(addManagedChanges(deviceCatalog(ops), store, policy, ceiling, limits), extra...)
	for i, op := range ops {
		ops[i].InputSchema = managedInputSchema(op.InputSchema)
		permission, scope := op.ManagedAccess()
		if permission != "" && scope != "" {
			rules[op.ID] = access{permission, scope}
		}
	}
	r, err := newCatalogRegistry(ops)
	if err != nil {
		return nil, fmt.Errorf("managed catalog: %w", err)
	}
	m.registry, m.access = r, rules
	return m, nil
}

// SupportsChanges reports whether the linked provider has a reviewed execution path.
func (m *Managed) SupportsChanges() bool {
	_, available := m.registry.Lookup(m.module + ".change.execute")
	return available
}

var promptTool = regexp.MustCompile(`(?:netops|fabric|baseline|firemon|wireless|swtele|bam|netdisco|zabbix|assurance)_[a-z0-9_-]+`)

func (m *Managed) view(p *projection) *mcp.Server {
	visible, available := m.directOperations(p)
	v := mcp.NewServer(&mcp.Implementation{Name: "net-mcp", Version: m.version}, &mcp.ServerOptions{
		Instructions: "使用当前目录中的工具。查询结果须注明证据范围。配置下发须在管理主机确认具体计划。" + routingGuidance(available) + runtimeGuidance(visible),
		PageSize:     baselinePageSize(visible),
		Capabilities: serverCapabilities(),
	})
	dir := directory{}
	for _, op := range visible {
		a := m.access[op.ID]
		dir.add(op, nativeName(op.ID), a.Permission)
		tool := directTool(v, op, true, a.Permission, visible)
		v.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return m.call(ctx, op, req, visible)
		})
	}
	dir.register(v, m.auditResource)
	registerVisiblePrompts(v, available, nil)
	v.AddReceivingMiddleware(m.middleware...)
	v.AddReceivingMiddleware(m.auditUnknown(available))
	return v
}

func (m *Managed) auditUnknown(available map[string]bool) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if call, ok := req.(*mcp.CallToolRequest); ok && method == "tools/call" && !available[call.Params.Name] {
				id, _ := caller(ctx)
				op := "unknown"
				for _, d := range m.registry.Operations() {
					if nativeName(d.ID) == call.Params.Name {
						op = d.ID
						break
					}
				}
				if err := m.record(ctx, id, op, "denied", "permission_denied", 0); err != nil {
					return nil, errors.New("audit unavailable")
				}
				return nil, errors.New("tool unavailable")
			}
			return next(ctx, method, req)
		}
	}
}

func (m *Managed) record(ctx context.Context, id Identity, op, decision, code string, took time.Duration, stages ...slog.Attr) error {
	e := security.Event{RequestID: id.RequestID, ChangeID: id.changeID, Receipt: id.receipt, Actor: id.Token.Actor, TokenID: id.Token.ID, Module: m.module, Operation: op, Decision: decision, Code: code, DurationMS: took.Milliseconds()}
	start := time.Now()
	timing, err := m.store.RecordTimed(ctx, e)
	attrs := []slog.Attr{
		slog.String("request_id", id.RequestID), slog.String("actor", e.Actor), slog.String("token_id", e.TokenID),
		slog.String("module", m.module), slog.String("operation", op), slog.String("decision", decision), slog.String("code", code),
		slog.Int64("duration_ms", e.DurationMS), slog.Int64("audit_us", time.Since(start).Microseconds()),
		slog.Int64("audit_wait_us", timing.Wait.Microseconds()), slog.Int64("audit_commit_us", timing.Commit.Microseconds()),
		slog.Bool("audit_recorded", err == nil),
	}
	m.logger.LogAttrs(ctx, slog.LevelInfo, "tool", append(attrs, stages...)...)

	return err
}

func (m *Managed) call(ctx context.Context, op operator.Operation, req *mcp.CallToolRequest, visible []operator.Operation) (*mcp.CallToolResult, error) {
	start := time.Now()
	ctx = operator.WithParallelLimit(ctx, maxParallel)
	id, ok := caller(ctx)
	if !ok {
		return failure(ctx, op.ID, "permission_denied"), nil
	}
	args := map[string]any{}
	var code string
	switch {
	case !m.visible(id, op) || m.store.Active(ctx, id.Token) != nil:
		code = "permission_denied"
	case !decodeArguments(req.Params.Arguments, &args):
		code = "invalid_arguments"
	default:
		ctx, code = m.authorizeArgs(ctx, id, op, args, visible)
	}
	if code == "" {
		release, err := m.admit(ctx, op, args)
		if err != nil {
			code = "rate_limited"
		} else if release != nil {
			defer release()
		}
	}
	if code != "" {
		logCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		if ctx.Err() != nil {
			code = "interrupted"
		}
		if err := m.record(logCtx, id, op.ID, "denied", code, time.Since(start)); err != nil {
			return failure(ctx, op.ID, "audit_unavailable"), nil
		}
		if code == "invalid_arguments" {
			return validationFailure(ctx, op, m.registry.ValidateArguments(op.ID, args), args), nil
		}
		return operationFailure(ctx, op, code), nil
	}
	if m.access[op.ID].Scope == "receipt" {
		ref, _ := args["reference"].(string)
		if c, err := m.store.Receipt(ctx, m.module, ref); err == nil {
			id.changeID, id.receipt = c.ID, c.Receipt
		}
	}
	if err := m.record(ctx, id, op.ID, "started", "", 0); err != nil {
		return failure(ctx, op.ID, "audit_unavailable"), nil
	}
	nativeStart := time.Now()
	var resultTime time.Duration
	reply, status := isolateOperation(ctx, op.ID, func() (*mcp.CallToolResult, string) {
		ctx, progress := observeWork(ctx, req, op, true)
		doc, err := m.invoke(ctx, op, args, visible)
		// Only link identities returned by the authorized journal. Never trust
		// an arbitrary change_id from the request when attributing an audit.
		if err == nil && m.access[op.ID].Scope == "change" {
			result, _ := doc["result"].(map[string]any)
			id.changeID, _ = result["change_id"].(string)
			id.receipt, _ = result["receipt"].(string)
		}
		resultStart := time.Now()
		defer func() { resultTime = time.Since(resultStart) }()
		reply, status := managedResult(ctx, op, args, doc, err, m.registry, func(row map[string]any) bool { return m.projectSuggestion(ctx, id, row) })
		if err != nil && (status == "interrupted" || status == "limit_exceeded") {
			reply = progress.failed(ctx, op.ID, status)
		}
		return reply, status
	})
	nativeTime := time.Since(nativeStart) - resultTime
	logCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := m.record(logCtx, id, op.ID, "finished", status, time.Since(start), slog.Int64("native_us", nativeTime.Microseconds()), slog.Int64("result_us", resultTime.Microseconds())); err != nil {
		return auditDeliveryFailure(ctx, op.ID, reply), nil
	}
	return reply, nil
}

func managedResult(ctx context.Context, op operator.Operation, args, doc map[string]any, err error, registry *catalogRegistry, allow func(map[string]any) bool) (*mcp.CallToolResult, string) {
	if err != nil {
		code := "operation_failed"
		switch {
		case invalidArguments(err):
			code = "invalid_arguments"
		case errors.Is(err, term.ErrResultLimit), failurecode.Primary(err) == failurecode.CodeLimit:
			code = string(failurecode.CodeLimit)
		case errors.Is(err, operator.ErrResult):
			code = "invalid_result"
		case errors.Is(err, errRateLimited):
			code = "rate_limited"
		case errors.Is(err, security.ErrDenied), errors.Is(err, operator.ErrDenied):
			code = "permission_denied"
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			code = "interrupted"
		case operator.ErrorIssue(err).Code == "invalid_config":
			code = "invalid_config"
		}
		if invalidArguments(err) {
			return validationFailure(ctx, op, err, args), code
		}
		if errors.Is(err, operator.ErrNotFound) {
			return operationFailure(ctx, op, "unknown_operation"), "unknown_operation"
		}
		return operationFailure(ctx, op, code), code
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return failure(ctx, op.ID, "invalid_result"), "invalid_result"
	}
	var clean map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err = decoder.Decode(&clean); err != nil {
		return failure(ctx, op.ID, "invalid_result"), "invalid_result"
	}
	status, _ := clean["status"].(string)
	failed, known := resultStatus(status)
	if !known {
		return failure(ctx, op.ID, "invalid_result"), "invalid_result"
	}
	// Call already validated the native result. A scope projection can
	// remove required fields or rewrite arguments, so recheck those results.
	// Discovery descriptors contain schemas whose property names (for
	// example next_action) describe a field rather than an actual action.
	if op.Effect != "operator_cli" && op.ID != "netops.describe" && projectActions(op.ID, clean, allow) {
		if err := registry.ValidateResult(op.ID, clean); err != nil {
			return failure(ctx, op.ID, "invalid_result"), "invalid_result"
		}
	}
	// Always publish normalized JSON. Reusing a native RawMessage can expose
	// overwritten fields that disappeared when decoding duplicate keys.
	body, err = json.Marshal(clean)
	if err != nil {
		return failure(ctx, op.ID, "invalid_result"), "invalid_result"
	}
	reply := response(body, failed)
	addCatalogActions(ctx, reply, clean, args)
	return reply, status
}

func projectActions(id string, doc map[string]any, allow func(map[string]any) bool) bool {
	projected := cleanSuggestions(doc, allow)
	// A preview can describe a large roster, but the interactive transport
	// cannot execute it. Keep the evidence and omit the unavailable action.
	if id == "fabric.workflow.refresh.preview" {
		result, _ := doc["result"].(map[string]any)
		targets, _ := result["targets"].([]any)
		if len(targets) > maxTargets {
			doc["next_actions"] = []any{}
			return true
		}
	}
	if !fabricQuery(id) {
		return projected
	}
	// Fabric emits the same continuations in the domain result and the
	// envelope. Reuse the authorized list so a nested copy cannot bypass
	// target checks or expose arguments removed from the public actions.
	result, _ := doc["result"].(map[string]any)
	if id == "fabric.workflow.refresh" {
		result, _ = result["workflow"].(map[string]any)
	}
	if _, ok := result["actions"]; !ok {
		return projected
	}
	actions, ok := doc["next_actions"].([]any)
	if !ok {
		actions = []any{}
	}
	result["actions"] = actions
	return true
}

// Suggestions also occur inside native evidence (including raw JSON). Process
// their structured representation after normalization into ordinary JSON values.
func cleanSuggestions(value any, allow func(map[string]any) bool) (projected bool) {
	switch node := value.(type) {
	case []any:
		for _, v := range node {
			if cleanSuggestions(v, allow) {
				projected = true
			}
		}
	case map[string]any:
		projected = cleanActionList(node, allow)
		for k, v := range node {
			// A duty candidate carries its own action. Other evidence may
			// contain unrelated action strings (e.g. forwarding decisions).
			if k == "next_action" || (k == "action" && operationAction(v)) {
				projected = true
				if !allowedSuggestion(v, allow) {
					delete(node, k)
					continue
				}
			}
			if cleanSuggestions(v, allow) {
				projected = true
			}
		}
	}
	return projected
}

func cleanActionList(node map[string]any, allow func(map[string]any) bool) bool {
	value := node["next_actions"]
	if value == nil {
		return false
	}
	rows, ok := value.([]any)
	if !ok {
		delete(node, "next_actions")
		return true
	}
	// A handoff indexes the authorized envelope. Keep the relative order
	// of surviving actions and translate their old indices in the same pass.
	result, _ := node["result"].(map[string]any)
	links, _ := result["handoffs"].([]any)
	if len(links) == 0 {
		node["next_actions"] = slices.DeleteFunc(rows, func(x any) bool { return !allowedSuggestion(x, allow) })
		return len(rows) != 0
	}
	indices := make([]int, len(rows))
	visible := rows[:0]
	for i, row := range rows {
		indices[i] = -1
		if allowedSuggestion(row, allow) {
			indices[i] = len(visible)
			visible = append(visible, row)
		}
	}
	clear(rows[len(visible):])
	node["next_actions"] = visible
	projectHandoffs(result, links, indices)
	return true
}

func projectHandoffs(result map[string]any, links []any, indices []int) {
	links = slices.DeleteFunc(links, func(v any) bool {
		link, _ := v.(map[string]any)
		field := "action_index"
		if _, ok := link[field]; !ok {
			field = "action" // Endpoint incident and current views.
		}
		n, ok := wireNumber(link[field])
		if !ok || n < 0 || n >= float64(len(indices)) || n != float64(int(n)) || indices[int(n)] < 0 {
			return true
		}
		link[field] = indices[int(n)]
		return false
	})
	if len(links) == 0 {
		delete(result, "handoffs")
	} else {
		result["handoffs"] = links
	}
}

func operationAction(value any) bool {
	row, _ := value.(map[string]any)
	_, ok := row["operation"]
	return ok
}

func allowedSuggestion(v any, allow func(map[string]any) bool) bool {
	row, ok := v.(map[string]any)
	return ok && allow(row)
}

func (m *Managed) invoke(ctx context.Context, op operator.Operation, args map[string]any, visible []operator.Operation) (map[string]any, error) {
	// Managed HTTP is stateless. This runs after authorization and inside audit.
	if requiresBaselineConsent(op.ID) {
		return operatorReview(ctx, op.ID, args), nil
	}
	if needsScopedCaller(op.ID) {
		id, ok := caller(ctx)
		_, scope := op.ManagedAccess()
		if !ok || m.store == nil || (scope == "device_filter" && operator.DeviceAuthorization(ctx) == nil) {
			return nil, operator.ErrDenied
		}
		scoped, err := m.withFabricIdentity(ctx, id)
		if err != nil {
			return nil, operator.ErrDenied
		}
		ctx = scoped
		if isOverview(op.ID) {
			ctx = m.patrolContext(ctx, id)
		}
	}
	if op.ID == "netops.describe" {
		var scoped bool
		ctx, scoped = op.ProjectCatalog(ctx, visible)
		if !scoped {
			doc, err := describeVisible(visible, args)
			if err != nil {
				return nil, err
			}
			// The legacy discovery adapter produces its own result outside Call.
			doc = term.OperationDocument(op.ID, term.RequestID(ctx), doc)
			return doc, m.registry.ValidateResult(op.ID, doc)
		}
	}
	grants := operator.Grants{"collect": true, "plan": true, "verify": true, "deploy": !localDeviceWrites(op.ID)}
	if id, ok := caller(ctx); ok {
		grants["save"] = m.argumentGrants(id).export
		// Sensitive reads use the normal read transport. Recheck the bound
		// declaration, host ceiling and whole-environment grant for this caller.
		permission, scope := op.ManagedAccess()
		if m.module == "swtele" && op.Effect == "read" && permission == "sensitive_read" && scope == "environment" &&
			m.access[op.ID] == (access{permission, scope}) && m.visible(id, op) {
			grants[permission] = true
		}
	}
	return m.registry.Call(ctx, op.ID, args, grants)
}

func describeVisible(visible []operator.Operation, args map[string]any) (map[string]any, error) {
	// Validate against the native schema, then describe the request-specific catalog.
	if len(args) > 1 {
		return nil, operator.ErrArguments
	}
	var result any = visible
	if len(args) == 1 {
		name, ok := args["operation"].(string)
		if !ok {
			return nil, operator.ErrArguments
		}
		index := slices.IndexFunc(visible, func(v operator.Operation) bool { return v.ID == name })
		if index < 0 {
			return nil, security.ErrDenied
		}
		result = visible[index]
	}
	return map[string]any{"schema": "netops.describe.v1", "status": "ok", "generated": time.Now().UTC(), "result": result, "issues": []any{}, "next_actions": []any{}, "evidence": []any{}}, nil
}
