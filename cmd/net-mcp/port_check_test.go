package main

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestPortCheckDiscovery(t *testing.T) {
	for _, tc := range []struct {
		catalog, grant string
		visible        bool
	}{
		{"default", "", false},
		{"default", "collect", false},
		{"default", "sensitive_read", true},
		{"baseline-ai", "sensitive_read", false},
	} {
		t.Run(tc.catalog+"/"+tc.grant, func(t *testing.T) {
			ctx, s, _ := dialCatalog(t, tc.grant, tc.catalog)
			found := false
			for tool, err := range s.Tools(ctx, nil) {
				if err != nil {
					t.Fatal(err)
				}
				if tool.Name != "netops_port_check" {
					continue
				}
				found = true
				if tool.InputSchema == nil || tool.OutputSchema == nil || tool.Meta["gatework.dev/effect"] != "read" {
					t.Fatal("missing read contract")
				}
				a := tool.Annotations
				if a == nil || !a.ReadOnlyHint || !a.IdempotentHint || a.OpenWorldHint == nil || *a.OpenWorldHint {
					t.Fatal("expected an offline, idempotent read")
				}
			}
			if found != tc.visible {
				t.Fatalf("port check visible=%v", found)
			}
			guide := false
			for prompt, err := range s.Prompts(ctx, nil) {
				if err != nil {
					t.Fatal(err)
				}
				if prompt.Name == "netops_port_evidence" {
					guide = true
				}
			}
			if guide != found {
				t.Fatalf("workflow visible=%v, operation visible=%v", guide, found)
			}
			if !found {
				return
			}
			args := map[string]any{"configuration_id": "a", "runtime_id": "b", "device_key": strings.Repeat("a", 64), "port": "Gi1/0/1", "collect": true}
			reply, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "netops_port_check", Arguments: args})
			if err != nil || !reply.IsError {
				t.Fatalf("accepted acquisition via evidence query: %v %v", reply, err)
			}
		})
	}
}

func TestPortCheckSearch(t *testing.T) {
	const query = "核对交换机单端口的配置和实测管理状态，为什么链路断开"
	for _, grant := range []string{"", "sensitive_read"} {
		ctx, s, _ := dialCatalog(t, grant, "default")
		reply, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "netops_operation_search", Arguments: map[string]any{"query": query}})
		if err != nil || reply.IsError {
			t.Fatalf("search: %v %v", reply, err)
		}
		hits := reply.StructuredContent.(map[string]any)["matches"].([]any)
		rank := -1
		for i, hit := range hits {
			row := hit.(map[string]any)
			if row["operation"] == "netops.port.check" {
				if row["permission"] != "sensitive_read" {
					t.Fatal("search returned the wrong permission")
				}
				rank = i
			}
		}
		if grant == "" && rank != -1 || grant != "" && rank != 0 {
			t.Fatalf("grant=%q rank=%d", grant, rank)
		}
	}
}
