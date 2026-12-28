package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestStdioReadPermissions(t *testing.T) {
	for _, profile := range []string{"default", "compact", "baseline-ai", "full"} {
		for _, grant := range []string{"", "sensitive_read"} {
			t.Run(profile+"/"+grant, func(t *testing.T) {
				ctx, s, _ := dialCatalog(t, grant, profile)
				tools := make(map[string]*mcp.Tool)
				for tool, err := range s.Tools(ctx, nil) {
					if err != nil {
						t.Fatal(err)
					}
					tools[tool.Name] = tool
				}
				check := func(id, permission string) {
					t.Helper()
					module, _, _ := strings.Cut(id, ".")
					res, err := s.ReadResource(ctx, &mcp.ReadResourceParams{URI: "gatework://capabilities/" + module})
					if err != nil || len(res.Contents) != 1 {
						t.Fatalf("%s directory: %v", module, err)
					}
					var dir struct {
						Operations []struct{ Operation, Effect, Permission string }
					}
					if err := json.Unmarshal([]byte(res.Contents[0].Text), &dir); err != nil {
						t.Fatal(err)
					}
					want := permission == "read" || grant == permission
					found := false
					for _, op := range dir.Operations {
						if op.Operation != id {
							continue
						}
						found = true
						if op.Effect != "read" || op.Permission != permission {
							t.Errorf("%s directory effect=%q permission=%q", id, op.Effect, op.Permission)
						}
					}
					tool := tools[strings.ReplaceAll(id, ".", "_")]
					if found != want || (tool != nil) != want {
						t.Errorf("%s visible in directory=%v tools=%v want=%v", id, found, tool != nil, want)
					}
					if tool != nil && (tool.Meta["gatework.dev/effect"] != "read" || tool.Meta["gatework.dev/permission"] != permission) {
						t.Errorf("%s tool metadata %v", id, tool.Meta)
					}
					if profile == "compact" || profile == "default" {
						reply, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "netops_operation_search", Arguments: map[string]any{"query": id}})
						if err != nil || reply.IsError {
							t.Fatalf("search %s: %v", id, err)
						}
						hits := reply.StructuredContent.(map[string]any)["matches"].([]any)
						if !want && len(hits) != 0 || want && (len(hits) != 1 || hits[0].(map[string]any)["permission"] != permission) {
							t.Errorf("%s search does not match the directory", id)
						}
					}
				}
				if profile != "baseline-ai" {
					check("netops.port.check", "sensitive_read")
				}
				if profile != "full" {
					check("baseline.rules", "read")
					check("baseline.assess", "sensitive_read")
				}
				check("baseline.model", "sensitive_read")
			})
		}
	}
}
