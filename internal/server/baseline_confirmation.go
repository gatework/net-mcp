package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os/user"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

const (
	saveStandard = "baseline.standard.save"
	issuePlan    = "baseline.change.plan"
	exportSurvey = "baseline.survey.draft"
)

func requiresBaselineConsent(id string) bool {
	return id == saveStandard || id == issuePlan || id == exportSurvey
}

// Argument digests bind evidence, not consent. Ask for a new decision on this
// invocation, after replaying the read-only preview in this caller's directory.
// The native writer rechecks the same immutable arguments after the form closes.
func (r *catalogRegistry) callPersonal(ctx context.Context, req *mcp.CallToolRequest, id string, args map[string]any, grants operator.Grants) (map[string]any, error) {
	if !requiresBaselineConsent(id) {
		return r.Call(ctx, id, args, grants)
	}
	if err := r.ValidateArguments(id, args); err != nil {
		return nil, err
	}
	if !grants["plan"] || id != issuePlan && !grants["save"] || id == saveStandard && !grants["sensitive_read"] {
		return nil, operator.ErrDenied
	}
	if req.Session == nil || !grants["sensitive_read"] || !supportsForm(req) {
		return operatorReview(ctx, id, args), nil
	}
	preview, inputs := confirmationRead(id, args)
	if op, ok := r.suggestion(preview); !ok || op.Effect != "read" {
		return operatorReview(ctx, id, args), nil
	}
	doc, err := r.Call(ctx, preview, inputs, grants)
	if err != nil {
		return nil, err
	}
	message, err := reviewMessage(id, args, doc)
	if err != nil {
		return nil, err
	}
	formCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	choice, err := req.Session.Elicit(formCtx, &mcp.ElicitParams{
		Mode: "form", Message: message,
		RequestedSchema: map[string]any{
			"type": "object", "required": []string{"confirm"},
			"properties": map[string]any{"confirm": map[string]any{
				"type": "boolean", "title": "我已核对上述范围，同意本次操作",
			}},
		},
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || choice == nil {
		return operatorReview(ctx, id, args), nil
	}
	if choice.Action != "accept" || choice.Content["confirm"] != true {
		return nil, context.Canceled
	}
	// The process identity identifies the issuer only, never the approver.
	if operator.ManagedActor(ctx) == "" {
		u, err := user.Current()
		if err != nil || u.Uid == "" {
			return operatorReview(ctx, id, args), nil
		}
		ctx = operator.WithManagedActor(ctx, "stdio:uid:"+u.Uid)
	}
	return r.Call(ctx, id, args, grants)
}

func supportsForm(req *mcp.CallToolRequest) bool {
	caps := req.ClientCapabilities()
	return caps != nil && caps.Elicitation != nil && (caps.Elicitation.Form != nil || caps.Elicitation.URL == nil)
}

func confirmationRead(id string, args map[string]any) (string, map[string]any) {
	in := maps.Clone(args)
	switch id {
	case saveStandard:
		delete(in, "name")
		delete(in, "confirmed_preview_sha256")
		return "baseline.standard.preview", in
	case exportSurvey:
		if !validReference(args["snapshot"]) {
			return "", nil
		}
		in["draft"] = true
		return "baseline.survey", in
	case issuePlan:
		if !validReference(in["report_ref"]) || !validReference(in["scope_sha256"]) || in["finding_ids"] == nil {
			return "", nil
		}
		for key := range in {
			switch key {
			case "environment", "report_ref", "finding_ids", "scope_sha256", "export":
			default:
				return "", nil
			}
		}
		delete(in, "scope_sha256")
		delete(in, "export")
		return "baseline.finding.repair_preview", in
	}
	return "", nil
}

func validReference(v any) bool {
	s, _ := v.(string)
	return evidence.Digest(s).Valid()
}

// Handoff uses templates, never raw inventory, policy values, file names or
// command fragments supplied by the model. Only closed, typed references can
// appear in a remote reply. No follow-up is callable automatically.
func operatorReview(ctx context.Context, id string, args map[string]any) map[string]any {
	issue := map[string]any{"code": "confirmation_required", "message": "未保存。请在支持确认表单的本机客户端重新预览，或由操作员按同一环境和范围在本机 CLI 核对后办理。"}
	for _, field := range []string{"snapshot", "confirmed_preview_sha256", "recommendation", "report_ref", "scope_sha256"} {
		if validReference(args[field]) {
			issue[field] = args[field]
		}
	}
	switch id {
	case issuePlan:
		issue["cli_template"] = "baseline issues reports --json → baseline issues repair-preview ID [ID ...] --from REPORT --json → baseline change --plan --from REPORT --finding-id ID [--finding-id ID ...] --scope-sha256 SCOPE"
		issue["instructions"] = "将 report_ref 与正式报告摘要逐字匹配，使用对应的本机报告名。核对同一环境和每页关联项，完整指定所有问题 ID。范围或摘要变化时重新预览，当前未生成计划。"
	case saveStandard:
		issue["cli_template"] = "baseline standard preview --snapshot SNAPSHOT --select SCOPE --check RULE --params JSON → baseline standard save --snapshot SNAPSHOT --select SCOPE --check RULE --params JSON --name NAME --confirm PREVIEW"
		issue["instructions"] = "沿用原始选择和参数，核对重新试算的摘要。未发布标准，也未修改设备。"
		if validReference(args["recommendation"]) {
			issue["cli_template"] = "baseline standard preview --snapshot SNAPSHOT --select SCOPE --check RULE --recommendation DIGEST → baseline standard save --snapshot SNAPSHOT --select SCOPE --check RULE --recommendation DIGEST --name NAME --confirm PREVIEW"
			issue["instructions"] = "两步沿用同一建议编号和原样本条件，建议过期或样本变化时重新提取共识并试算。"
		}
	case exportSurvey:
		issue["cli_template"] = "baseline survey --offline --snapshot SNAPSHOT --select SCOPE --draft NEW_FILE"
		issue["instructions"] = "核对原调查范围和样本条件，仅保存独立 YAML 草案。"
	}
	return term.OperationDocument(id, term.RequestID(ctx), map[string]any{
		"schema": id + ".v1", "status": "requires_operator", "result": nil, "issues": []any{issue}, "next_actions": []any{}, "evidence": []any{},
	})
}

// Decode the public shape uniformly whether the native handler returned a
// typed struct or a JSON object. No recommendation values or scripts are logged.
type baselineReviewAction struct {
	Rule   string `json:"rule"`
	Change string `json:"change_kind"`
	Count  int    `json:"count"`
}

type reviewedPreview struct {
	Preview       string   `json:"preview_sha256"`
	Scope         string   `json:"scope_sha256"`
	Devices       int      `json:"devices"`
	Check         string   `json:"check"`
	Required      []string `json:"required_findings"`
	SourcePartial bool     `json:"source_partial"`
	Total         int      `json:"total"`
	Ready         int      `json:"ready"`
	Impact        struct {
		Affected    int  `json:"affected_devices"`
		Relaxations int  `json:"relaxations"`
		Partial     bool `json:"partial"`
	} `json:"impact"`
	Rows    []baselineReviewAction `json:"rows"`
	Summary []baselineReviewAction `json:"action_summary"`
	Survey  struct {
		Devices int `json:"devices"`
	} `json:"survey"`
	DraftSkipped string `json:"draft_skipped"`
}

// Echo only the local caller's explicit selection in the form. A caller
// cannot infer inventory names or policy values from a server-side lookup.
func confirmationScope(args map[string]any) string {
	var label string
	if env, ok := args["environment"].(string); ok && env != "" {
		label = fmt.Sprintf("环境 %q。", env)
	}
	var selected []string
	if raw, err := json.Marshal(args["select"]); err == nil && json.Unmarshal(raw, &selected) == nil && len(selected) == 1 {
		label += fmt.Sprintf("选定 %q。", selected[0])
	}
	return label
}

func reviewMessage(id string, args, doc map[string]any) (string, error) {
	var p reviewedPreview
	body, err := json.Marshal(doc["result"])
	if err != nil || json.Unmarshal(body, &p) != nil {
		return "", operator.ErrResult
	}
	if doc["status"] != "ok" && doc["status"] != "findings" {
		return "", operator.ErrArguments
	}
	switch id {
	case saveStandard:
		if p.Devices <= 0 || p.Impact.Partial || !validReference(p.Preview) || p.Preview != args["confirmed_preview_sha256"] {
			return "", operator.ErrArguments
		}
		return confirmationScope(args) + reviewedParameters(args) + fmt.Sprintf("仅保存候选标准 %s。检查项 %s，范围 %d 台，影响 %d 台，放宽 %d 项。试算 %s。不发布、不修改设备。", args["name"], p.Check, p.Devices, p.Impact.Affected, p.Impact.Relaxations, p.Preview), nil
	case issuePlan:
		if !p.completeSelection(args) {
			return "", operator.ErrArguments
		}
		actions, ok := p.actions()
		if !ok {
			return "", operator.ErrArguments
		}
		export := ""
		if args["export"] == true {
			export = "并导出计划工件"
		}
		return confirmationScope(args) + fmt.Sprintf("仅生成整改计划%s。范围 %d 台、%d 条问题（含全部关联项），涉及 %s。范围摘要 %s。不执行、不修改设备或标准。", export, p.Devices, len(p.Required), actions, p.Scope), nil
	case exportSurvey:
		if p.Survey.Devices <= 0 || p.DraftSkipped != "" {
			return "", operator.ErrArguments
		}
		return confirmationScope(args) + fmt.Sprintf("根据 %d 台设备的现网共识导出独立 YAML 自举草案。固定快照 %s。不会发布或修改设备。", p.Survey.Devices, args["snapshot"]), nil
	}
	return "", operator.ErrArguments
}

func (p reviewedPreview) completeSelection(args map[string]any) bool {
	if p.SourcePartial || p.Devices <= 0 || p.Ready != p.Devices || len(p.Required) == 0 || !validReference(p.Scope) || p.Scope != args["scope_sha256"] {
		return false
	}
	var selected []string
	body, err := json.Marshal(args["finding_ids"])
	if err != nil || json.Unmarshal(body, &selected) != nil {
		return false
	}
	slices.Sort(selected)
	return slices.Equal(selected, slices.Sorted(slices.Values(p.Required)))
}

// Public parameter categories and counts only. Never interpolate an arbitrary
// map key, user-supplied endpoint, credential or policy value into a form.
func reviewedParameters(args map[string]any) string {
	if validReference(args["recommendation"]) {
		return "采用本轮现网共识建议。"
	}
	params, _ := args["params"].(map[string]any)
	if endpoints, ok := params["servers"].([]any); ok {
		return fmt.Sprintf("指定服务器 %d 个，共 %d 个参数。", len(endpoints), len(params))
	}
	if len(params) > 0 {
		return fmt.Sprintf("指定 %d 个参数。", len(params))
	}
	return ""
}

func (p reviewedPreview) actions() (string, bool) {
	rows := p.Summary
	if len(rows) == 0 {
		// Older handlers can only be reviewed if all rows fit in one page.
		if p.Total > len(p.Rows) {
			return "", false
		}
		rows = p.Rows
	}
	var labels []string
	total := 0
	for _, row := range rows {
		label := row.Rule
		switch row.Change {
		case "reconcile_endpoints":
			label += "（调整服务器列表）"
		case "align_source_interface":
			label += "（调整来源接口）"
		case "align_utc_offset":
			label += "（调整时区）"
		case "enforce_access":
			label += "（调整接入认证）"
		}
		if row.Rule == "" {
			return "", false
		}
		if len(p.Summary) > 0 {
			if row.Count <= 0 || row.Count > p.Total-total {
				return "", false
			}
			total += row.Count
			label += fmt.Sprintf(" × %d", row.Count)
		}
		if !slices.Contains(labels, label) {
			labels = append(labels, label)
		}
	}
	if len(labels) == 0 || len(p.Summary) > 0 && total != p.Total {
		return "", false
	}
	return strings.Join(labels, "、"), true
}
