package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/operator"
)

const (
	searchTool = "netops_operation_search"
	readTool   = "netops_operation_read"
	runTool    = "netops_operation_run"
)

func navigationRoutes() []operator.Operation { return operator.Operation{}.NavigationRoutes() }

type catalogEntry struct {
	atomicTool bool
	validate   func(map[string]any) error
	op         operator.Operation
	permission string
	call       mcp.ToolHandler
}

// A nonempty entry permission also selects HTTP hints and follow-ups.
// Keep that transport distinction when advertising a personal grant.
func (e catalogEntry) advertisedPermission() string {
	if e.permission != "" {
		return e.permission
	}
	return personalPermission(e.op)
}

func nativeName(id string) string {
	if id == "baseline.finding.recheck" {
		return "baseline_recheck"
	}
	return strings.ReplaceAll(id, ".", "_")
}

func (e catalogEntry) direct() bool {
	if isSummary(e.op.ID) || e.atomicTool || fabricQuery(e.op.ID) || e.op.ID == fabricCompliance {
		return true
	}
	switch e.op.ID {
	case "fabric.collection.plan", "fabric.collection.submit", "fabric.collection.status", "fabric.collection.cancel",
		"assurance.port.observe", "assurance.endpoint.locate", "netops.port.check", "netops.diagnose", "netops.diagnose.endpoint", "netops.locate", "netops.path", "netops.check", "netops.inventory.list",
		"wireless.find", "wireless.auth", "fabric.locate", "swtele.ledger.list",
		"swtele.locate", "swtele.route", "baseline.check", "baseline.assess", "firemon.search", "bam.ip", "bam.dns.lookup":
		return true
	}
	return e.op.Effect == "deploy" && (strings.HasSuffix(e.op.ID, ".change.prepare") || strings.HasSuffix(e.op.ID, ".change.execute"))
}

func (e catalogEntry) entrypoint() string {
	switch {
	case e.direct():
		return nativeName(e.op.ID)
	case e.op.Effect == "read":
		return readTool
	default:
		return runTool
	}
}

// NewCompact opens a personal stdio catalog. All native declarations are
// validated before constructing the granted directory.
func NewCompact(version string, ops []operator.Operation, grants string) (*mcp.Server, error) {
	allowed, err := operator.ParseGrants(grants)
	if err != nil {
		return nil, err
	}
	atomic := atomicBaseline(ops)
	ops, err = personalCatalog(ops, allowed)
	if err != nil {
		return nil, err
	}
	registry, err := newCatalogRegistry(ops)
	if err != nil {
		return nil, err
	}
	var entries []catalogEntry
	for _, op := range ops {
		ok, _ := allowed.Permits(op.Effect)
		if !ok {
			continue
		}
		// Publish the authorized atomic tools directly. Plans and handoffs
		// remain behind the compact catalog's search and dispatch tools.
		direct := atomic && strings.HasPrefix(op.ID, "baseline.") && !BaselineReview(op)
		entries = append(entries, catalogEntry{op: op, atomicTool: direct, call: stdioHandler(registry, op, allowed)})
	}
	return compactServer(version, entries, nil), nil
}

// catalogAudit covers navigation and rejected dispatches. Successful native
// calls record their own operation, start, outcome and request ID.
type catalogAudit func(ctx context.Context, operation, decision, code string) error

func compactServer(version string, entries []catalogEntry, audit catalogAudit) *mcp.Server {
	index := newOperationIndex(entries)
	available := index.available
	advertised := make(map[string]bool, len(entries))
	for _, e := range entries {
		advertised[e.entrypoint()] = true
		switch {
		case e.op.Effect == "read":
			advertised[readTool] = true
		case !e.direct() && e.op.Effect != "deploy":
			advertised[runTool] = true
		}
	}
	advertised[searchTool] = true
	instructions := "已列出的工具与问题直接匹配时可立即调用。专项目标应选择对应的专用操作。指引中的点分名称是原生操作 ID。其他操作先用 netops_operation_search 查中文意图或完整 ID，按返回的 tool 和参数调用。默认查已有证据；缺证时报告范围。仅在用户明确要求实时查询或操作时执行相应工具。设备筛选写作 select=[\"site=campus\"]。定位结果应注明设备及接口。来源、对象或两端不明确且影响选择时只问一个必要问题。复查时沿用同一 snapshot、batch、collection 或 receipt。"
	srv := mcp.NewServer(&mcp.Implementation{Name: "net-mcp", Version: version}, &mcp.ServerOptions{
		Instructions: instructions + index.guide(routingGuidance(available)+index.runtimeGuidance()), Capabilities: serverCapabilities(),
	})
	dir := directory{}
	for _, e := range entries {
		permission := e.advertisedPermission()
		dir.add(e.op, e.entrypoint(), permission)
		if e.direct() {
			tool := toolDefinition(e.op, true)
			// The operation ID is already in _meta. A duplicate title adds no
			// information to a compact directory.
			tool.Title = ""
			compactToolSchema(srv, tool, e.op)
			tool.Description += index.directHint(e.op.ID)
			tool.Meta["gatework.dev/permission"] = permission
			srv.AddTool(tool, index.handler(e))
		}
	}
	dir.register(srv, audit)
	for _, op := range navigationRoutes() {
		name := nativeName(op.ID)
		if !advertised[name] {
			continue
		}
		tool := toolDefinition(op, true)
		if name == searchTool {
			srv.AddTool(tool, index.searchHandler(audit))
		} else {
			srv.AddTool(tool, index.dispatch(name, audit))
		}
	}
	registerVisiblePrompts(srv, available, index.guide)
	if audit != nil {
		srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
			return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
				if call, ok := req.(*mcp.CallToolRequest); ok && method == "tools/call" && !advertised[call.Params.Name] {
					if err := audit(ctx, call.Params.Name, "denied", "permission_denied"); err != nil {
						return nil, errors.New("audit unavailable")
					}
					return nil, errors.New("tool unavailable")
				}
				return next(ctx, method, req)
			}
		})
	}
	return srv
}

func catalogResult(ctx context.Context, audit catalogAudit, id, code string, value any) *mcp.CallToolResult {
	decision := "finished"
	if code != "" {
		decision = "denied"
	}
	if audit != nil && audit(ctx, id, decision, code) != nil {
		return failure(ctx, id, "audit_unavailable")
	}
	if code != "" {
		for _, op := range navigationRoutes() {
			if op.ID == id {
				return operationFailure(ctx, op, code)
			}
		}
		return failure(ctx, id, code)
	}
	body, err := json.Marshal(value)
	if err != nil {
		return failure(ctx, id, "invalid_result")
	}
	return response(body, false)
}

func (idx *operationIndex) searchHandler(audit catalogAudit) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var q struct {
			Query string
			Limit *int
		}
		const id = "netops.operation.search"
		if !decodeControl(req.Params.Arguments, &q, "query", "limit") || strings.TrimSpace(q.Query) == "" || utf8.RuneCountInString(q.Query) > 512 ||
			q.Limit != nil && (*q.Limit < 1 || *q.Limit > 10) {
			return catalogResult(ctx, audit, id, "invalid_arguments", nil), nil
		}
		limit := 3
		if q.Limit != nil {
			limit = *q.Limit
		}
		return catalogResult(ctx, audit, id, "", idx.search(q.Query, limit)), nil
	}
}

func (idx *operationIndex) dispatch(name string, audit catalogAudit) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var input struct {
			Operation         string
			Arguments         json.RawMessage
			ResolveCollection bool `json:"resolve_collection"`
		}
		id := strings.ReplaceAll(name, "_", ".")
		keys := []string{"operation", "arguments"}
		if name == readTool {
			keys = append(keys, "resolve_collection")
		}
		if !decodeControl(req.Params.Arguments, &input, keys...) || len(input.Operation) == 0 || len(input.Operation) > 128 || len(input.Arguments) == 0 || input.Arguments[0] != '{' {
			return catalogResult(ctx, audit, id, "invalid_arguments", nil), nil
		}
		e, ok := idx.byID[input.Operation]
		if !ok || (e.op.Effect == "read") != (name == readTool) || e.op.Effect == "deploy" {
			code := "tool_unavailable"
			if audit != nil && audit(ctx, input.Operation, "denied", code) != nil {
				code = "audit_unavailable"
			}
			return failure(ctx, id, code), nil
		}
		if input.ResolveCollection {
			return idx.resolveFirstPage(ctx, req, e, input.Arguments, audit)
		}
		return idx.invokeEntry(ctx, req, e, input.Arguments)
	}
}

func (idx *operationIndex) invokeEntry(ctx context.Context, req *mcp.CallToolRequest, e catalogEntry, args json.RawMessage) (*mcp.CallToolResult, error) {
	inner := *req.Params
	inner.Name, inner.Arguments = nativeName(e.op.ID), args
	call := *req
	call.Params = &inner
	return idx.handler(e)(ctx, &call)
}

func decodeControl(raw json.RawMessage, dst any, keys ...string) bool {
	var fields map[string]json.RawMessage
	if !raw.IsValid() || json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	for k, v := range fields {
		if !slices.Contains(keys, k) || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	return json.Unmarshal(raw, dst) == nil
}

// Keep whole instructions under explicit tool dependencies. Sentence splitting
// would discard sentences about provenance, paging and consent.
func baselineInstructions(available map[string]bool) string {
	var out strings.Builder
	if available["baseline_rules"] {
		out.WriteString(" 用 baseline_rules 查检查项，续页保持筛选不变，传回 revision 和 next_offset 作为 offset。")
	}
	for _, block := range []string{baselineSources, baselineAIRouting, baselineShift, baselineGovernance, baselineOverview, " 用 baseline_waivers 查看豁免。", baselineStandards, baselineSave, baselinePlan} {
		if !slices.ContainsFunc(promptTool.FindAllString(block, -1), func(name string) bool { return !available[name] }) {
			out.WriteString(block)
		}
	}
	if available["baseline_standard_save"] || available["baseline_change_plan"] {
		out.WriteString(baselineConsent)
	}
	if available["baseline_refresh_one"] {
		out.WriteString(" 只有用户对具体单台设备明确授权后，才可用 baseline_refresh_one 补采。")
	}
	return out.String()
}

func (idx *operationIndex) runtimeGuidance() string {
	var out strings.Builder
	for _, id := range []string{"netops.port.check", "netops.access.check", diagnosisID} {
		if e, ok := idx.byID[id]; ok {
			out.WriteString(runtimeHint(e.op))
		}
	}
	return out.String()
}

func routingGuidance(available map[string]bool) string {
	var out strings.Builder
	for _, guide := range guides {
		if strings.HasPrefix(guide.anchor, "baseline.") && !available[nativeName(guide.anchor)] {
			continue
		}
		out.WriteString(visibleSentences(guide.routing, available))
	}
	return out.String() + baselineInstructions(available)
}

func visibleSentences(text string, available map[string]bool) string {
	var out strings.Builder
	for sentence := range strings.SplitSeq(text, "。") {
		names := promptTool.FindAllString(sentence, -1)
		if len(names) != 0 && !slices.ContainsFunc(names, func(n string) bool { return !available[n] }) {
			out.WriteString(sentence)
			out.WriteString("。")
		}
	}
	return out.String()
}

func (idx *operationIndex) guide(text string) string {
	return promptTool.ReplaceAllStringFunc(text, func(name string) string {
		id := idx.byWire[name]
		if entry, ok := idx.byID[id]; ok && !entry.direct() {
			return id
		}
		return name
	})
}

func registerVisiblePrompts(srv *mcp.Server, available map[string]bool, transform func(string) string) {
	for _, guide := range guides {
		for _, p := range guide.workflows {
			names := promptTool.FindAllString(p.workflow, -1)
			if available[nativeName(guide.anchor)] && !slices.ContainsFunc(names, func(n string) bool { return !available[n] }) {
				if p.name == "baseline_inspect_configuration" {
					p.workflow = baselineInstructions(available)
				}
				if p.name == "baseline_verify_configuration" && available["baseline_sources"] && available["baseline_device_resolve"] {
					p.workflow = baselineSources + baselineProof
				}
				if transform != nil {
					p.workflow = transform(p.workflow)
				}
				p.register(srv)
			}
		}
	}
}

// Keep common entry points from masking a more specific granted operation.
func (idx *operationIndex) directHint(id string) string {
	switch id {
	case "swtele.ledger.list":
		return " 用于列举批次或核对 latest。查询错误计数、光功率或端口抖动时可直接查询对应指标。"
	case "wireless.find":
		if _, ok := idx.byID["wireless.conflicts"]; ok {
			return " 定位终端接入点。查询重复 IP 和地址争用请检索 wireless.conflicts。"
		}
	case "baseline.check":
		if _, ok := idx.byID["baseline.coverage"]; ok {
			return " 按实际检查项核查配置。检查项覆盖率或缺证统计请检索 baseline.coverage。"
		}
	case "netops.check", "netops.inventory.list":
		return " select/exclude 使用字符串数组，例如 [\"site=campus\"]。"
	}
	return ""
}
