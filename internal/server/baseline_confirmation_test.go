package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/operator"
)

func testReviewOperations(t *testing.T, calls *atomic.Int32) []operator.Operation {
	t.Helper()
	preview := sampleOperation("baseline.standard.preview", "read")
	save := sampleOperation(saveStandard, "plan")
	save.InputSchema = map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"name": map[string]string{"type": "string"}, "confirmed_preview_sha256": map[string]string{"type": "string"},
	}}
	preview.Invoke = func(ctx context.Context, _ map[string]any) (map[string]any, error) {
		return map[string]any{"status": "ok", "result": map[string]any{"check": "ntp.servers", "devices": 4, "preview_sha256": strings.Repeat("a", 64), "impact": map[string]any{"affected_devices": 2, "relaxations": 1}}, "next_actions": []any{}, "issues": []any{}, "evidence": []any{}}, ctx.Err()
	}
	writer := save.Invoke
	save.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
		if !strings.HasPrefix(operator.ManagedActor(ctx), "stdio:uid:") {
			t.Error("missing local issuer")
		}
		calls.Add(1)
		return writer(ctx, args)
	}
	return []operator.Operation{preview, save}
}

func TestBaselineConsentPerInvocation(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	srv, err := NewCompact("test", testReviewOperations(t, &calls), "sensitive_read,plan,save")
	if err != nil {
		t.Fatal(err)
	}
	var prompts atomic.Int32
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
		ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			if req.Params.Mode != "form" || !strings.Contains(req.Params.Message, "范围 4 台，影响 2 台，放宽 1 项") {
				t.Errorf("incomplete prompt: %v", req.Params)
			}
			switch prompts.Add(1) {
			case 1:
				return &mcp.ElicitResult{Action: "decline"}, nil
			case 2:
				return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": false}}, nil
			case 3:
				return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": true}}, nil
			}
			return &mcp.ElicitResult{Action: "cancel"}, nil
		},
	})
	ctx := t.Context()
	a, b := mcp.NewInMemoryTransports()
	ss, err := srv.Connect(ctx, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	cs, err := client.Connect(ctx, a, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	call := func(client *mcp.ClientSession, digit string) map[string]any {
		t.Helper()
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: runTool, Arguments: map[string]any{
			"operation": saveStandard, "arguments": map[string]any{"name": "ntp", "confirmed_preview_sha256": strings.Repeat(digit, 64)},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return res.StructuredContent.(map[string]any)
	}
	if d := call(resourceClient(t, srv), "a"); d["status"] != "requires_operator" || d["result"] != nil || calls.Load() != 0 {
		t.Fatal(d)
	}
	if d := call(cs, "b"); d["status"] != "invalid" || prompts.Load() != 0 || calls.Load() != 0 {
		t.Fatal(d)
	}
	for i, test := range []struct {
		status string
		writes int32
	}{{"interrupted", 0}, {"interrupted", 0}, {"ok", 1}, {"interrupted", 1}} {
		if d := call(cs, "a"); d["status"] != test.status || calls.Load() != test.writes || prompts.Load() != int32(i+1) {
			t.Fatal(i, d, prompts.Load(), calls.Load())
		}
	}
}

func TestBaselineManagedConsentAlwaysHandsOff(t *testing.T) {
	t.Parallel()
	for _, id := range []string{issuePlan, saveStandard, exportSurvey} {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			op := sampleOperation(id, "plan")
			doc, err := (&Managed{}).invoke(t.Context(), op, map[string]any{"snapshot": strings.Repeat("b", 64), "report": "private-file", "params": "private-endpoint"}, nil)
			raw, _ := json.Marshal(doc)
			if err != nil || doc["status"] != "requires_operator" || doc["result"] != nil || !strings.Contains(string(raw), "cli_template") || !strings.Contains(string(raw), strings.Repeat("b", 64)) || strings.Contains(string(raw), "private-") {
				t.Fatal(err, string(raw))
			}
		})
	}
}

func TestBaselineReviewBindsEveryFinding(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("b", 64)
	args := map[string]any{"environment": "lab", "report_ref": digest, "scope_sha256": digest, "finding_ids": []any{"a", "b"}, "export": true}
	doc := map[string]any{"status": "findings", "result": map[string]any{"scope_sha256": digest, "devices": 2, "ready": 2, "required_findings": []any{"b", "a"}, "rows": []any{map[string]string{"rule": "ntp.servers", "change_kind": "reconcile_endpoints"}}}}
	read, in := confirmationRead(issuePlan, args)
	if read != "baseline.finding.repair_preview" || in["export"] != nil || in["scope_sha256"] != nil || args["export"] != true {
		t.Fatal(read, in, args)
	}
	message, err := reviewMessage(issuePlan, args, doc)
	if err != nil || !strings.Contains(message, "2 台、2 条问题") || !strings.Contains(message, "导出") || !strings.Contains(message, "ntp.servers") {
		t.Fatal(message, err)
	}
	args["finding_ids"] = []string{"b"}
	if _, err := reviewMessage(issuePlan, args, doc); err == nil {
		t.Fatal("missing linked selection entered form")
	}
	delete(args, "scope_sha256")
	if id, _ := confirmationRead(issuePlan, args); id != "" {
		t.Fatal("unbound legacy input entered remote write")
	}
}

func TestBaselineSurveyRequiresFixedSnapshot(t *testing.T) {
	t.Parallel()
	if id, _ := confirmationRead(exportSurvey, nil); id != "" {
		t.Fatal("unbound draft")
	}
	args := map[string]any{"snapshot": strings.Repeat("c", 64)}
	id, in := confirmationRead(exportSurvey, args)
	if id != "baseline.survey" || in["draft"] != true || args["draft"] != nil {
		t.Fatal(id, in)
	}
	doc := map[string]any{"status": "ok", "result": map[string]any{"survey": map[string]int{"devices": 3}}}
	if msg, err := reviewMessage(exportSurvey, args, doc); err != nil || !strings.Contains(msg, "独立 YAML") {
		t.Fatal(msg, err)
	}
}

func TestLocalConfirmationNamesOnlyExplicitScope(t *testing.T) {
	t.Parallel()
	label := confirmationScope(map[string]any{
		"environment": "lab",
		"select":      []any{"site=LAB1"},
		"params":      map[string]any{"servers": []string{"192.0.2.5"}},
	})
	if label != `环境 "lab"。选定 "site=LAB1"。` {
		t.Fatal(label)
	}
}

func TestCompleteReviewAcrossPages(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("b", 64)
	args := map[string]any{"scope_sha256": digest, "finding_ids": []string{"a", "b"}}
	body := map[string]any{"scope_sha256": digest, "devices": 2, "ready": 2, "total": 2, "required_findings": []string{"b", "a"}, "rows": []baselineReviewAction{{Rule: "ntp.servers"}}}
	doc := map[string]any{"status": "ok", "result": body}
	for _, partial := range [][]baselineReviewAction{nil, {{Rule: "ntp.servers", Count: 1}}, {{Rule: "ntp.servers", Count: 3}}} {
		body["action_summary"] = partial
		if _, err := reviewMessage(issuePlan, args, doc); err == nil {
			t.Fatal("incomplete page summarized as complete")
		}
	}
	body["action_summary"] = []baselineReviewAction{{Rule: "ntp.servers", Count: 1}, {Rule: "ntp.source", Change: "align_source_interface", Count: 1}}
	msg, err := reviewMessage(issuePlan, args, doc)
	if err != nil || !strings.Contains(msg, "ntp.source（调整来源接口） × 1") {
		t.Fatal(msg, err)
	}
	msg = reviewedParameters(map[string]any{"params": map[string]any{"servers": []any{"192.0.2.9", "192.0.2.3"}, "private-secret": "private-data"}})
	if !strings.Contains(msg, "2 个") || strings.Contains(msg, "192.0.2.") || strings.Contains(msg, "private") {
		t.Fatal(msg)
	}
}

func TestBaselineInstructionsPerGrant(t *testing.T) {
	t.Parallel()
	grants := map[string]bool{"baseline_standard_explain": true, "baseline_finding_repair_preview": true}
	if text := baselineInstructions(grants); strings.Contains(text, "baseline.") || strings.Contains(text, "baseline_standard_save") || strings.Contains(text, "baseline_status") || !strings.Contains(text, "获授权") {
		t.Fatal(text)
	}
	grants["baseline_status"] = true
	if text := baselineInstructions(grants); !strings.Contains(text, "pending=true") || strings.Contains(text, "baseline_change_plan") {
		t.Fatal(text)
	}
	grants["baseline_change_plan"] = true
	if text := baselineInstructions(grants); !strings.Contains(text, "requires_operator") || !strings.Contains(text, "scope_sha256") {
		t.Fatal(text)
	}
}
