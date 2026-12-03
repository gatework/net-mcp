package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops-cli/suite"
)

func TestStdio(t *testing.T) {
	if os.Getenv("GATEWORK_TEST_MCP_CHILD") == "1" {
		var flags []string
		if grants := os.Getenv("GATEWORK_TEST_MCP_GRANTS"); grants != "" {
			flags = []string{"--allow", grants}
		}
		if err := run(context.Background(), flags, os.Stdout); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}

	ctx, s, home := dialFixture(t, "")
	var names, want []string
	for item, err := range s.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		if item.InputSchema == nil || item.OutputSchema == nil {
			t.Fatalf("missing schemas for %s", item.Name)
		}
		checkToolContract(t, item)
		names = append(names, item.Name)
	}
	catalog, closeCatalog := suite.Session()
	defer closeCatalog()
	for _, op := range catalog {
		want = append(want, strings.ReplaceAll(op.ID, ".", "_"))
	}
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("registered %d of %d tools", len(names), len(want))
	}
	for _, tc := range []struct {
		name    string
		args    map[string]any
		status  string
		isError bool
	}{
		{"fabric_change_apply", map[string]any{}, "requires_operator", false},
		{"swtele_watch", map[string]any{}, "error", true},
		{"netops_locate", map[string]any{"target": "192.0.2.50", "environment": "test"}, "partial", false},
		{"netops_locate", map[string]any{"target": "192.0.2.50", "script": "input"}, "error", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tc.name, Arguments: tc.args})
			if err != nil {
				t.Fatal(err)
			}
			result, ok := got.StructuredContent.(map[string]any)
			if tc.name == "swtele_watch" && !strings.Contains(got.Content[0].(*mcp.TextContent).Text, "permission_denied") {
				t.Fatal("watch did not require the collect grant")
			}
			if !ok || result["status"] != tc.status || got.IsError != tc.isError {
				t.Fatalf("got status=%v isError=%t, wanted %s %t", result["status"], got.IsError, tc.status, tc.isError)
			}
		})
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("read or handoff changed home: %v %v", entries, err)
	}
}

func dialFixture(t *testing.T, grants string) (context.Context, *mcp.ClientSession, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	home := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, exe, "-test.run=^TestStdio$")
	child.Dir = home
	child.Env = []string{"GATEWORK_TEST_MCP_CHILD=1", "GATEWORK_TEST_MCP_GRANTS=" + grants, "HOME=" + home,
		"GATEWORK_CONFIG_HOME=" + filepath.Join(home, "conf"), "GATEWORK_DATA_HOME=" + filepath.Join(home, "data")}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	s, err := client.Connect(ctx, &mcp.CommandTransport{Command: child}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return ctx, s, home
}

func TestStdioWatchGrant(t *testing.T) {
	ctx, session, _ := dialFixture(t, "collect")
	invoke := func(name string, args map[string]any) map[string]any {
		t.Helper()
		r, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		doc, ok := r.StructuredContent.(map[string]any)
		if !ok || r.IsError || doc["status"] != "ok" {
			t.Fatalf("%s: %v", name, doc)
		}
		return doc["result"].(map[string]any)
	}
	ticket := invoke("wireless_watch", map[string]any{"environment": "no-devices", "interval": "1s", "rounds": 1})
	id, ok := ticket["id"].(string)
	if !ok || len(id) != 32 {
		t.Fatalf("invalid ticket %v", ticket)
	}
	args := map[string]any{"id": id}
	invoke("netops_watch_cancel", args)
	status := invoke("netops_watch_status", args)
	if status["id"] != id {
		t.Fatalf("unexpected status %v", status)
	}
}

// The public catalog is also the machine-readable capability boundary.
func checkToolContract(t *testing.T, item *mcp.Tool) {
	t.Helper()
	schema, ok := item.InputSchema.(map[string]any)
	if !ok || schema["additionalProperties"] != false {
		t.Fatalf("%s accepts undeclared input", item.Name)
	}
	properties, _ := schema["properties"].(map[string]any)
	for _, key := range []string{"args", "argv", "raw_args", "script", "commands", "password", "token", "api-key", "env-file", "config", "hosts", "ssh-port"} {
		if _, ok := properties[key]; ok {
			t.Fatalf("%s exposes transport input %s", item.Name, key)
		}
	}
	switch item.Meta["gatework.dev/effect"] {
	case "collect", "watch", "plan", "verify":
		if item.Meta["gatework.dev/allowed"] != false {
			t.Fatalf("%s granted by default", item.Name)
		}
	}
}

func TestStdioCollectInventoryBoundary(t *testing.T) {
	ctx, s, home := dialFixture(t, "collect")
	conf := filepath.Join(home, "conf")
	if err := os.MkdirAll(conf, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"netops.yml":  "environment: lab\nenvironments:\n  lab: {inventory: devices.yml}\n",
		"devices.yml": "devices:\n  - {id: leaf-a, mgmt: 192.0.2.11, platform: cisco_nxos}\n  - {id: leaf-b, mgmt: 192.0.2.12, platform: cisco_nxos}\n",
	} {
		if err := os.WriteFile(filepath.Join(conf, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	call := func(args map[string]any) *mcp.CallToolResult {
		t.Helper()
		r, err := s.CallTool(ctx, &mcp.CallToolParams{Name: "fabric_collect", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, sel := range []string{"id=leaf-a", "192.0.2.253"} {
		r := call(map[string]any{"environment": "lab", "dry-run": true, "select": []string{sel}})
		doc := r.StructuredContent.(map[string]any)
		payload, ok := doc["result"].(map[string]any)
		if r.IsError || !ok || doc["status"] != "ok" {
			t.Fatalf("preview for %s: %v", sel, doc)
		}
		targets := payload["targets"].([]any)
		if sel == "id=leaf-a" {
			if len(targets) != 1 || targets[0].(map[string]any)["id"] != "leaf-a" {
				t.Fatalf("selected wrong inventory members: %v", targets)
			}
		} else if len(targets) != 0 {
			t.Fatalf("accepted host outside inventory: %v", targets)
		}
	}
	for _, key := range []string{"hosts", "args", "script", "password"} {
		r := call(map[string]any{"environment": "lab", "dry-run": true, key: "private-fixture"})
		text := r.Content[0].(*mcp.TextContent).Text
		if !r.IsError || !strings.Contains(text, "invalid_arguments") || strings.Contains(text, "private-fixture") {
			t.Fatalf("invalid %s reached the provider or echoed the value", key)
		}
	}
}
