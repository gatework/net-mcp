package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestBaselineReviewDiscovery(t *testing.T) {
	for _, tc := range []struct{ profile, grants string }{
		{"", ""}, {"", "plan"}, {"compact", "sensitive_read"}, {"compact", "plan,save"}, {"compact", "sensitive_read,plan,save"},
	} {
		t.Run(tc.profile+"-"+tc.grants, func(t *testing.T) {
			ctx, client, _ := dialCatalog(t, tc.grants, tc.profile)
			call := func(name string, args map[string]any) map[string]any {
				t.Helper()
				reply, err := client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
				if err != nil || reply.IsError {
					t.Fatalf("%s %v: %v %v", name, args, err, reply)
				}
				return reply.StructuredContent.(map[string]any)
			}
			for _, test := range []struct {
				id, tool   string
				permission string
			}{
				{"baseline.capabilities", "netops_operation_read", ""},
				{"baseline.change.show", "netops_operation_read", "sensitive_read"},
				{"baseline.standard.preview", "netops_operation_read", "sensitive_read"},
				{"baseline.standard.save", "netops_operation_run", "sensitive_read+plan+save"},
				{"baseline.standard.publish", "", ""},
				{"baseline.change.register_manual", "", ""},
				{"baseline.change.apply", "netops_operation_run", ""},
				{"baseline.change.plan", "netops_operation_run", "plan"},
				{"baseline.change.export", "netops_operation_run", "save"},
				{"baseline.report.export", "netops_operation_run", "save"},
				{"baseline.check.export", "netops_operation_run", "save"},
				{"baseline.change.execute", "", ""},
				{"baseline.change.verify", "", ""},
				{"baseline.collect", "", ""},
			} {
				found := call("netops_operation_search", map[string]any{"query": test.id})["matches"].([]any)
				missing := slices.ContainsFunc(strings.Split(test.permission, "+"), func(required string) bool {
					return required != "" && !slices.Contains(strings.Split(tc.grants, ","), required)
				})
				if test.tool == "" || missing {
					if len(found) > 0 {
						t.Errorf("unexpected operation %s", test.id)
					}
					continue
				}
				if len(found) != 1 || found[0].(map[string]any)["tool"] != test.tool {
					t.Fatalf("missing %s", test.id)
				}
			}
			if d := call("netops_operation_read", map[string]any{"operation": "baseline.capabilities", "arguments": map[string]any{}}); d["status"] != "ok" {
				t.Fatal(d)
			}
			if d := call("netops_operation_run", map[string]any{"operation": "baseline.change.apply", "arguments": map[string]any{"reference": strings.Repeat("a", 64)}}); d["status"] != "requires_operator" {
				t.Fatal(d)
			}
		})
	}
}

func TestBaselineFullPromptsRespectGrant(t *testing.T) {
	for _, grant := range []string{"", "plan", "collect,plan,save,verify,sensitive_read"} {
		ctx, client, _ := dialCatalog(t, grant, "full")
		var names []string
		for tool, err := range client.Tools(ctx, nil) {
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(tool.Name, "baseline_") && tool.Meta["gatework.dev/allowed"] != true {
				t.Errorf("unexpected disabled tool %s", tool.Name)
			}
			names = append(names, tool.Name)
		}
		grants := strings.Split(grant, ",")
		if slices.Contains(names, "baseline_change_plan") != slices.Contains(grants, "plan") ||
			slices.Contains(names, "baseline_change_export") != slices.Contains(grants, "save") ||
			slices.Contains(names, "baseline_recheck") != slices.Contains(grants, "sensitive_read") ||
			slices.Contains(names, "baseline_change_show") != slices.Contains(grants, "sensitive_read") ||
			!slices.Contains(names, "baseline_change_apply") || slices.Contains(names, "baseline_refresh_one") {
			t.Fatal("manual handoff and plan visibility")
		}
		for p, err := range client.Prompts(ctx, nil) {
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(p.Name, "baseline_") {
				continue
			}
			if p.Name == "baseline_verify_configuration" {
				t.Fatal("atomic prompt on legacy tool")
			}
			reply, err := client.GetPrompt(ctx, &mcp.GetPromptParams{Name: p.Name, Arguments: map[string]string{p.Arguments[0].Name: "lab"}})
			if err != nil {
				t.Fatal(err)
			}
			checkGuideTools(t, p.Name, reply.Messages[0].Content.(*mcp.TextContent).Text, names)
		}
	}
}
