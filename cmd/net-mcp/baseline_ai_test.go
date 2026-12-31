package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	baseline "github.com/gatework/baseline/operator"
	"github.com/gatework/net-mcp/internal/server"
)

func TestBaselineAtomicBindings(t *testing.T) {
	t.Parallel()
	items := baseline.AtomicOperationsForEnvironment("fixture", "artifacts")
	data, err := os.ReadFile("../../internal/server/reviewed_baseline_ai.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string][]string
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	for _, op := range items {
		permission, scope := op.ManagedAccess()
		actual := []string{server.AccessFingerprint(op), permission, scope}
		if !slices.Equal(actual, want[op.ID]) || permission == "" || scope == "" {
			t.Errorf("review %s %v", op.ID, actual)
		}
		delete(want, op.ID)
	}
	if len(want) > 0 {
		t.Fatal("withdrawn actions", want)
	}
}

func TestBaselineAtomicDiscovery(t *testing.T) {
	// The release and the coordinated candidate have separate reviewed lists.
	data, err := os.ReadFile("../../internal/server/reviewed_baseline_ai.json")
	if err != nil {
		t.Fatal(err)
	}
	var reviewed map[string][]string
	if err := json.Unmarshal(data, &reviewed); err != nil {
		t.Fatal(err)
	}
	discovery := reviewed["baseline.device.resolve"] != nil
	extra := 0
	if discovery {
		extra = 2
	}
	reports := reviewed["baseline.report.list"] != nil
	if reports {
		extra += 2
	}
	governance := reviewed["baseline.standard.explain"] != nil
	if governance != (reviewed["baseline.finding.repair_preview"] != nil) {
		t.Fatal("incomplete review catalog")
	}
	if governance {
		extra += 2
	}
	if reports != (reviewed["baseline.risk.compare"] != nil) || reports && !discovery {
		t.Fatal("incomplete report catalog")
	}
	if discovery != (reviewed["baseline.sources"] != nil) {
		t.Fatal("incomplete discovery catalog")
	}
	for _, tc := range []struct {
		profile, allow string
		count          int
	}{
		{"", "", 4}, {"", "sensitive_read", 13 + extra},
		{"default", "sensitive_read,collect", 14 + extra},
		{"compact", "sensitive_read", 13 + extra},
		{"baseline-ai", "", 4}, {"baseline-ai", "collect", 5},
		{"baseline-ai", "sensitive_read", 13 + extra}, {"baseline-ai", "sensitive_read,collect", 14 + extra},
	} {
		ctx, s, _ := dialCatalog(t, tc.allow, tc.profile)
		seen := map[string]bool{}
		size, inputSize := 0, 0
		if tc.profile == "baseline-ai" {
			params := new(mcp.ListToolsParams)
			for {
				page, err := s.ListTools(ctx, params)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(page)
				if err != nil || len(raw) >= 64<<10 {
					t.Fatalf("tools/list: %d bytes error %v", len(raw), err)
				}
				if page.NextCursor == "" {
					break
				}
				params.Cursor = page.NextCursor
			}
		}
		const schemaBase = "gatework://patrol/schemas/"
		for tool, err := range s.Tools(ctx, nil) {
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(tool.Name, "baseline_") {
				if tc.profile == "baseline-ai" {
					t.Errorf("unexpected domain %q", tool.Name)
				}
				continue
			}
			if tool.InputSchema == nil || tool.OutputSchema == nil || tool.Meta["gatework.dev/allowed"] != true {
				t.Fatal(tool.Name)
			}
			data, err := json.Marshal(tool)
			if err != nil {
				t.Fatal(err)
			}
			if tool.Name == "baseline_patrol" || tool.Name == "baseline_review" {
				uri := schemaBase + strings.Replace(tool.Name, "_", ".", 1)
				if tool.Meta["gatework.dev/output_schema"] != uri {
					t.Fatal("missing schema reference for", tool.Name)
				}
				if _, err := s.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri}); err != nil {
					t.Fatal(err)
				}
			}
			size += len(data)
			prompt, err := json.Marshal(map[string]any{"name": tool.Name, "description": tool.Description, "inputSchema": tool.InputSchema})
			if err != nil {
				t.Fatal(err)
			}
			inputSize += len(prompt)
			seen[tool.Name] = true
		}
		grants := strings.Split(tc.allow, ",")
		sensitive := slices.Contains(grants, "sensitive_read")
		if !sensitive {
			for _, id := range []string{"baseline.patrol", "baseline.review"} {
				if _, err := s.ReadResource(ctx, &mcp.ReadResourceParams{URI: schemaBase + id}); err == nil {
					t.Fatal(id, "schema was visible without sensitive_read")
				}
			}
		}
		guide := s.InitializeResult().Instructions
		if (reports && sensitive) != strings.Contains(guide, "before_ref") || (discovery && sensitive) != strings.Contains(guide, "report_ref") ||
			!strings.Contains(guide, "revision") || slices.Contains(grants, "collect") != strings.Contains(guide, "baseline_refresh_one") {
			t.Fatalf("incorrect guidance profile=%q grants=%q %s", tc.profile, tc.allow, guide)
		}
		if len(seen) != tc.count || size >= 80<<10 || inputSize >= 32<<10 || seen["baseline_report_list"] != (reports && sensitive) || seen["baseline_risk_compare"] != (reports && sensitive) || !seen["baseline_rules"] ||
			seen["baseline_device_resolve"] != (discovery && sensitive) || seen["baseline_sources"] != (discovery && sensitive) ||
			seen["baseline_standard_explain"] != (governance && sensitive) || seen["baseline_finding_repair_preview"] != (governance && sensitive) || seen["baseline_review"] != sensitive || seen["baseline_patrol"] != sensitive || seen["baseline_assess"] != sensitive || seen["baseline_recheck"] != sensitive ||
			seen["baseline_refresh_one"] != slices.Contains(grants, "collect") || seen["baseline_collect"] || seen["baseline_check"] {
			t.Fatalf("profile=%q size=%d tools=%v", tc.profile, size, seen)
		}
	}
}
