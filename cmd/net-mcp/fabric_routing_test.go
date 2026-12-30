package main

import (
	"os"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Replay through the shipped stdio transport. Search must not invoke a
// provider, set up an environment, or offer a hidden or mutating route.
func TestFabricRoutingStdio(t *testing.T) {
	fixture, err := os.ReadFile("../../testdata/routing/fabric.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, grant := range []string{allFabricFields, ""} {
		ctx, s, home := dialCatalog(t, grant, "default")
		search := func(query string) (map[string]any, string) {
			t.Helper()
			result, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "netops_operation_search", Arguments: map[string]any{"query": query}})
			if err != nil || result.IsError {
				t.Fatalf("search %q: %v %v", query, result, err)
			}
			doc := result.StructuredContent.(map[string]any)
			hits := doc["matches"].([]any)
			clarification, _ := doc["clarification"].(string)
			if len(hits) == 0 {
				return nil, clarification
			}
			for _, row := range hits {
				h := row.(map[string]any)
				if h["effect"] != "read" {
					t.Errorf("%s: unexpected %v effect for %v", query, h["effect"], h["operation"])
				}
			}
			return hits[0].(map[string]any), clarification
		}
		if grant == "" {
			for _, q := range []string{"数据中心 192.0.2.2 接在哪", "重启 Leaf-01 的影响", "VXLAN 192.0.2.1 到 192.0.2.2 不通"} {
				h, ask := search(q)
				if h["operation"] != "fabric.workflow" || !strings.Contains(ask, "target_id") || strings.Contains(ask, "192.0.2.") {
					t.Errorf("%s: %v %s", q, h["operation"], ask)
				}
			}
			h, ask := search("数据中心查询 192.0.2.8 的路由下一跳")
			if h != nil || !strings.Contains(ask, "授权") {
				t.Errorf("hidden lookup: %v %s", h["operation"], ask)
			}
		} else {
			count := 0
			for line := range strings.Lines(string(fixture)) {
				if strings.HasPrefix(line, "#") {
					continue
				}
				fields := strings.Split(strings.TrimSpace(line), "\t")
				if len(fields) != 3 {
					t.Fatal("malformed routing fixture", line)
				}
				expected, missing, q := fields[0], fields[1], fields[2]
				h, ask := search(q)
				id := expected
				if !strings.Contains(expected, ".") {
					id = "fabric.workflow"
					description, _ := h["description"].(string)
					if !strings.HasPrefix(description, "task="+expected+"。") {
						t.Errorf("%s: want task %s, got %s", q, expected, description)
					}
				}
				if h["operation"] != id || missing == "-" && ask != "" || missing != "-" && !strings.Contains(ask, missing) {
					t.Errorf("%s: want %s/%s got %v/%s", q, id, missing, h["operation"], ask)
				}
				count++
			}
			if count < 60 {
				t.Fatalf("only %d cases replayed", count)
			}
			t.Logf("replayed %d Chinese queries through stdio", count)
		}
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Fatalf("search modified the fixture home: %v %v", entries, err)
		}
	}
}

func TestFabricReadStdio(t *testing.T) {
	ctx, session, home := dialCatalog(t, "ip", "default")
	call := func(name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		reply, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	hit := call("netops_operation_search", map[string]any{"query": "数据中心 192.0.2.1 接在哪台设备上"})
	doc := hit.StructuredContent.(map[string]any)
	if hit.IsError || doc["clarification"] != nil {
		t.Fatal("IP query was blocked", doc["clarification"])
	}
	for _, test := range []struct {
		args      map[string]any
		wantError bool
	}{
		{map[string]any{"task": "status"}, false},
		{map[string]any{"task": "locate", "target": "192.0.2.5"}, false},
		{map[string]any{"task": "locate", "target": "00:00:5e:00:53:01"}, true},
		{map[string]any{"task": "impact", "target": "leaf-01"}, true},
		{map[string]any{"task": "path", "source": "192.0.2.5"}, true},
		{map[string]any{"task": "status", "collect": true}, true},
	} {
		reply := call("netops_operation_read", map[string]any{"operation": "fabric.workflow", "arguments": test.args})
		doc, ok := reply.StructuredContent.(map[string]any)
		if reply.IsError != test.wantError || !ok || !reply.IsError && doc["status"] != "partial" {
			t.Errorf("unexpected workflow admission for %v: isError=%t status=%v", test.args, reply.IsError, doc["status"])
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("offline queries wrote fixture files: %v %v", entries, err)
	}
}
