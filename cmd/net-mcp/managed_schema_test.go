package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/bootstrap"
)

func TestHTTPArtifactPermission(t *testing.T) {
	base, socket := managedFixture(t)
	limited := fixtureToken(t, socket, "bob", "--module", "firemon", "--permission", "read")
	full := fixtureToken(t, socket, "bob")
	for _, tc := range []struct {
		token    string
		artifact bool
	}{{limited.Secret, false}, {full.Secret, true}, {limited.Secret, false}} {
		cs := testSession(t, base+firemonEndpoint, tc.token)
		found := false
		for tool, err := range cs.Tools(t.Context(), nil) {
			if err != nil {
				t.Fatal(err)
			}
			if tool.Name != "firemon_search" {
				continue
			}
			body, err := json.Marshal(tool.InputSchema)
			if err != nil {
				t.Fatal(err)
			}
			var schema struct {
				Properties map[string]any
				OneOf      []map[string]any
			}
			if err = json.Unmarshal(body, &schema); err != nil {
				t.Fatal(err)
			}
			_, hasFile := schema.Properties["file"]
			if hasFile != tc.artifact || (!hasFile && len(schema.OneOf) != 1) {
				t.Fatal("wrong file permissions in tool schema")
			}
			found = true
			break
		}
		if !found {
			t.Fatal("missing permitted search")
		}
		if tc.artifact {
			continue
		}
		r, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "firemon_search", Arguments: map[string]any{"file": "ticket.csv"}})
		if err != nil {
			t.Fatal(err)
		}
		if !r.IsError || !strings.Contains(r.Content[0].(*mcp.TextContent).Text, "permission_denied") {
			t.Fatal("missing file permission check on direct invocation")
		}
	}
}

func TestStdioProductionIsolation(t *testing.T) {
	root := t.TempDir()
	t.Setenv("GATEWORK_DATA_HOME", root)
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", "")
	if err := checkStdioEnvironment(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", "/etc/net-mcp/deploy.env")
	if err := checkStdioEnvironment(); err == nil {
		t.Fatal("stdio accepted deployment credential source")
	}
	t.Setenv("GATEWORK_DEPLOY_ENV_FILE", "")
	layout := bootstrap.Env{App: "net-mcp", Environ: map[string]string{"GATEWORK_DATA_HOME": root}}
	dir := layout.ToolDir("another")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "security.sqlite"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkStdioEnvironment(); err == nil {
		t.Fatal("stdio accepted production data root")
	}
}
