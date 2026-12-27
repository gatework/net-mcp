package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/operator"
)

func TestNetopsHTTPCatalog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GATEWORK_CONFIG_HOME", home)
	t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("GATEWORK_ENVIRONMENT", "other")
	for file, body := range map[string]string{
		"netops.yml":        "environments:\n  lab: {inventory: lab-devices.yml}\n  other: {inventory: other-devices.yml}\n",
		"lab-devices.yml":   "devices:\n  - {id: lab-leaf, mgmt: 192.0.2.11, platform: cisco_nxos}\n",
		"other-devices.yml": "devices:\n  - {id: other-leaf, mgmt: 192.0.2.12, platform: cisco_nxos}\n",
	} {
		if err := os.WriteFile(filepath.Join(home, file), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	endpoints, err := moduleEndpoints("test", "lab", filepath.Join(home, "artifacts"), "sensitive_read,"+allFabricFields)
	if err != nil {
		t.Fatal(err)
	}
	service := httptest.NewServer(moduleHandler(endpoints, "catalog-token"))
	defer service.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint: service.URL + netopsEndpoint, HTTPClient: &http.Client{Transport: testTokenTransport("catalog-token")},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	t.Run("describe", func(t *testing.T) { checkNetopsCatalog(t, session) })
	t.Run("settings", func(t *testing.T) {
		settings := callNetops(t.Context(), t, session, "netops_settings_show", nil, "ok")["result"].(map[string]any)
		if settings["environment"] != "lab" || settings["inventory"] != filepath.Join(home, "lab-devices.yml") {
			t.Fatalf("unexpected effective environment: %v", settings)
		}
		profiles, _ := settings["settings"].(map[string]any)["environments"].(map[string]any)
		if _, ok := profiles["other"]; ok {
			t.Fatalf("exposed unrelated environment: %v", profiles)
		}
	})
	targets := callNetops(t.Context(), t, session, "netops_inventory_list", nil, "ok")["result"].(map[string]any)["targets"].([]any)
	if len(targets) != 1 || targets[0].(map[string]any)["device"].(map[string]any)["id"] != "lab-leaf" {
		t.Fatalf("selected unrelated inventory: %v", targets)
	}
	reference := strings.Repeat("abcd", 16)
	handoff := callNetops(t.Context(), t, session, "netops_change_apply", map[string]any{"reference": reference}, "requires_operator")
	argv := handoff["result"].(map[string]any)["cli"].([]any)
	next := handoff["next_actions"].([]any)
	if len(next) != 1 || !reflect.DeepEqual(next[0].(map[string]any)["route"], argv) {
		t.Fatalf("handoff and next action differ: %v", handoff)
	}
	env := slices.Index(argv, "--environment")
	if env < 0 || env+1 >= len(argv) || argv[env+1] != "lab" {
		t.Fatalf("missing bound environment in %v", argv)
	}
	if got := slices.Delete(slices.Clone(argv), env, env+2); !slices.Equal(got, []any{"netops", "change", "--apply", reference, "--confirm", reference}) {
		t.Fatalf("unexpected apply arguments: %v", argv)
	}
	importPlan := callNetops(t.Context(), t, session, "netops_settings_import", map[string]any{"file": "lab settings.yml"}, "requires_operator")
	fileArgs := importPlan["result"].(map[string]any)["cli"].([]any)
	if !slices.Equal(fileArgs, []any{"netops", "settings", "import", "--environment", "lab", "--", "lab settings.yml"}) {
		t.Fatalf("unexpected import arguments: %v", fileArgs)
	}
	for _, tc := range []struct {
		name string
		args map[string]any
		code string
	}{
		{"netops_check", map[string]any{"environment": "other"}, "invalid_arguments"},
		{"netops_locate", map[string]any{"target": "192.0.2.71", "live": true}, "invalid_arguments"},
		{"netops_change_apply", map[string]any{"reference": strings.ToUpper(reference)}, "invalid_arguments"},
		{"netops_collect", nil, "permission_denied"},
		{"netops_change_plan", nil, "permission_denied"},
		{"netops_change_verify", map[string]any{"reference": reference}, "permission_denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.code == "permission_denied" {
				if _, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tc.name, Arguments: tc.args}); err == nil {
					t.Fatal("ungranted operation registered")
				}
				return
			}
			issues := callNetops(t.Context(), t, session, tc.name, tc.args, "error")["issues"].([]any)
			if len(issues) != 1 || issues[0].(map[string]any)["code"] != tc.code {
				t.Fatalf("wanted %s, got %v", tc.code, issues)
			}
		})
	}
}

func checkNetopsCatalog(t *testing.T, session *mcp.ClientSession) {
	t.Helper()
	source := map[string]string{}
	for _, op := range suite.Operations() {
		allowed, err := operator.Grants{}.Permits(op.Effect)
		if err != nil {
			t.Fatal(err)
		}
		if allowed && strings.HasPrefix(op.ID, "netops.") {
			source[strings.ReplaceAll(op.ID, ".", "_")] = op.Effect
		}
	}
	tools := map[string]*mcp.Tool{}
	for tool, err := range session.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		checkToolContract(t, tool)
		if effect, found := source[tool.Name]; !found || effect != tool.Meta["gatework.dev/effect"] {
			t.Fatalf("unexpected HTTP tool %s", tool.Name)
		}
		fields := tool.InputSchema.(map[string]any)["properties"].(map[string]any)
		if _, found := fields["environment"]; found {
			t.Fatalf("%s accepts an environment override", tool.Name)
		}
		tools[tool.Name] = tool
	}
	var args map[string]any
	fields := tools["netops_describe"].InputSchema.(map[string]any)["properties"].(map[string]any)
	if _, ok := fields["full"]; ok {
		args = map[string]any{"full": true}
	}
	described := callNetops(t.Context(), t, session, "netops_describe", args, "ok")["result"].([]any)
	if len(tools) != len(source) {
		t.Fatalf("unexpected tool count %d want %d", len(tools), len(source))
	}
	if len(described) != len(tools) {
		t.Fatalf("advertised %d tools, described %d, suite declares %d", len(tools), len(described), len(source))
	}
	for _, row := range described {
		op := row.(map[string]any)
		name := strings.ReplaceAll(op["id"].(string), ".", "_")
		tool := tools[name]
		if tool == nil || tool.Meta["gatework.dev/effect"] != op["effect"] || !reflect.DeepEqual(tool.InputSchema, op["input_schema"]) {
			t.Fatalf("%s descriptor differs from tools/list", name)
		}
		delete(tools, name)
	}
	callNetops(t.Context(), t, session, "netops_describe", map[string]any{"operation": "fabric.status"}, "error")
}

func callNetops(ctx context.Context, t *testing.T, session *mcp.ClientSession, name string, args map[string]any, status string) map[string]any {
	t.Helper()
	req := &mcp.CallToolParams{Name: name}
	if args != nil {
		req.Arguments = args
	}
	reply, err := session.CallTool(ctx, req)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	doc, ok := reply.StructuredContent.(map[string]any)
	wantError := status == "error"
	if wantError {
		status = expectedFailure(t, doc)
	}
	if !ok || doc["status"] != status || reply.IsError != wantError {
		t.Fatalf("%s: want %s, got %v (isError=%t)", name, status, reply.StructuredContent, reply.IsError)
	}
	return doc
}
