package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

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
	for _, tc := range []struct {
		profile, allow string
		count          int
	}{
		{"", "", 4}, {"", "sensitive_read", 12},
		{"default", "sensitive_read,collect", 13},
		{"compact", "sensitive_read", 12},
		{"baseline-ai", "", 4}, {"baseline-ai", "collect", 5},
		{"baseline-ai", "sensitive_read", 12}, {"baseline-ai", "sensitive_read,collect", 13},
	} {
		ctx, s, _ := dialCatalog(t, tc.allow, tc.profile)
		seen := map[string]bool{}
		size := 0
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
			size += len(data)
			seen[tool.Name] = true
		}
		grants := strings.Split(tc.allow, ",")
		sensitive := slices.Contains(grants, "sensitive_read")
		if len(seen) != tc.count || size >= 64<<10 || !seen["baseline_rules"] ||
			seen["baseline_patrol"] != sensitive || seen["baseline_assess"] != sensitive || seen["baseline_recheck"] != sensitive ||
			seen["baseline_refresh_one"] != slices.Contains(grants, "collect") || seen["baseline_collect"] || seen["baseline_check"] {
			t.Fatalf("profile=%q size=%d tools=%v", tc.profile, size, seen)
		}
	}
}
