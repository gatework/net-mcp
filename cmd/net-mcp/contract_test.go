package main

import (
	"bytes"
	"encoding/json"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	fabricop "github.com/gatework/fabric/operator"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/operator"
)

func reviewedAccessRules(t *testing.T) map[string][]string {
	t.Helper()
	data, err := os.ReadFile("../../internal/server/reviewed_access.json")
	if err != nil {
		t.Fatal(err)
	}
	var rules map[string][]string
	if err := json.Unmarshal(data, &rules); err != nil {
		t.Fatal(err)
	}
	// A candidate may still pin the previous published provider. Verify that
	// exact version against its reviewed fingerprint. Local replacements and
	// newer versions must match the candidate. Grants are never overridden.
	var lock struct {
		State     string                                              `json:"state"`
		Published map[string]struct{ Module, Version, SHA256 string } `json:"published_access"`
	}
	data, err = os.ReadFile("../../suite.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		t.Fatal(err)
	}
	if lock.State == "candidate" && len(lock.Published) > 0 {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			t.Fatal("missing provider build information")
		}
		for _, dep := range info.Deps {
			for id, previous := range lock.Published {
				if dep.Path == "github.com/gatework/"+previous.Module && dep.Version == previous.Version && dep.Replace == nil {
					if len(rules[id]) != 3 {
						t.Fatalf("invalid reviewed access for %s", id)
					}
					rules[id][0] = previous.SHA256
				}
			}
		}
	}
	return rules
}

// The routing audit and older providers use the reviewed manifest. Compare it
// with every native HTTP declaration, including withdrawn or newly added tools.
func TestPublishedAccessBindings(t *testing.T) {
	t.Parallel()
	rules := reviewedAccessRules(t)
	for _, module := range httpModules {
		for _, op := range module.operations("fixture", "artifacts") {
			permission, scope := op.ManagedAccess()
			want := []string{server.AccessFingerprint(op), permission, scope}
			if permission == "" || scope == "" || !slices.Equal(rules[op.ID], want) {
				t.Errorf("reviewed %s = %v, native declaration = %v", op.ID, rules[op.ID], want)
			}
			delete(rules, op.ID)
		}
	}
	for id := range rules {
		t.Errorf("reviewed access for withdrawn operation %s", id)
	}
}

// Exercise every projection on a real stdio process. The loopback fixtures in
// verify-routes cover the corresponding provider business results over HTTP.
func TestStdioRouteContracts(t *testing.T) {
	ctx, session, home := dialFixture(t, suiteGrants)
	catalog, closeSession := suite.Session()
	defer closeSession()
	domain := make(map[string]operator.Operation, len(catalog))
	for _, op := range catalog {
		domain[op.ID] = fabricop.ScopedCollectionPreview(op)
	}
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		t.Run(tool.Name, func(t *testing.T) {
			id, _ := tool.Meta["gatework.dev/operation"].(string)
			op, ok := domain[id]
			if !ok || tool.Meta["gatework.dev/effect"] != op.Effect || !sameJSON(tool.InputSchema, expectedStdioInput(t, op)) {
				t.Fatal("operation declaration differs from published tool")
			}
			output := tool.OutputSchema.(map[string]any)
			branches, _ := output["anyOf"].([]any)
			if len(branches) == 0 || !sameJSON(branches[0], op.OutputSchema) {
				t.Fatal("tool does not publish its domain output schema")
			}
			bad, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool.Name, Arguments: map[string]any{"_undeclared": true}})
			if err != nil || !bad.IsError {
				t.Fatalf("invalid argument succeeded or failed at transport: %v", err)
			}
			code := "invalid_arguments"
			if tool.Meta["gatework.dev/allowed"] == false {
				code = "permission_denied"
			}
			doc := bad.StructuredContent.(map[string]any)
			issues := doc["issues"].([]any)
			if len(issues) != 1 || issues[0].(map[string]any)["code"] != code {
				t.Fatalf("expected %s: %v", code, issues)
			}
			if op.Effect != "operator_cli" {
				return
			}
			args := manualFixture(t, tool)
			reply, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool.Name, Arguments: args})
			if err != nil || reply.IsError {
				t.Fatalf("handoff failed: %v %v", err, reply)
			}
			doc = reply.StructuredContent.(map[string]any)
			argv := doc["result"].(map[string]any)["cli"].([]any)
			next := doc["next_actions"].([]any)
			if doc["status"] != "requires_operator" || len(argv) == 0 || len(next) != 1 || !sameJSON(argv, next[0].(map[string]any)["route"]) {
				t.Fatalf("invalid handoff: %v", doc)
			}
		})
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("rejected calls or handoffs changed the environment: %v %v", entries, err)
	}
}

// Personal acquisition tools tighten the native CLI schema. Derive the
// expected wire contract independently of the server's projection, keeping
// every unrelated field and constraint in the equality check.
func expectedStdioInput(t *testing.T, op operator.Operation) map[string]any {
	t.Helper()
	module, action, _ := strings.Cut(op.ID, ".")
	if !slices.Contains([]string{"wireless", "swtele", "fabric", "baseline", "firemon", "netops"}, module) ||
		(op.Effect != "collect" && op.Effect != "watch" && op.Effect != "collect+plan") ||
		slices.Contains([]string{"cache.import", "hits.import", "ledger.build", "ledger.backfill"}, action) {
		return op.InputSchema
	}
	raw, err := json.Marshal(op.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	sel, ok := props["select"].(map[string]any)
	if !ok {
		return schema
	}
	delete(props, "cloud-target")
	if n, _ := sel["minItems"].(float64); n < 1 {
		sel["minItems"] = 1
	}
	required, _ := schema["required"].([]any)
	if !slices.Contains(required, any("select")) {
		schema["required"] = append(required, "select")
	}
	if _, ok := props["all"]; ok {
		delete(props, "all")
		if branches, ok := schema["oneOf"].([]any); ok {
			schema["oneOf"] = slices.DeleteFunc(branches, func(branch any) bool {
				needs, _ := branch.(map[string]any)["required"].([]any)
				return slices.Contains(needs, any("all"))
			})
		}
	}
	for key, limit := range map[string]float64{"parallel": 8, "rounds": 10} {
		field, ok := props[key].(map[string]any)
		if !ok {
			continue
		}
		if n, ok := field["maximum"].(float64); !ok || n > limit {
			field["maximum"] = limit
		}
		if n, _ := field["minimum"].(float64); key == "parallel" && n < 1 {
			field["minimum"] = 1
		}
		if n, ok := field["default"].(float64); ok && (n > limit || key == "parallel" && n < 1) {
			delete(field, "default")
		}
	}
	return schema
}

func manualFixture(t *testing.T, tool *mcp.Tool) map[string]any {
	t.Helper()
	values := map[string]string{"reference": strings.Repeat("a", 64), "target": "lab-edge", "scope": "lab", "kind": "switch",
		"file": "candidate.yml", "directory": "captures", "output": "evidence.txt", "batch": "before", "from": "before", "to": "after",
		"cidr": "192.0.2.0/24", "script": "reviewed.txt", "commands-file": "observations.txt"}
	schema := tool.InputSchema.(map[string]any)
	required, _ := schema["required"].([]any)
	args := map[string]any{}
	for _, field := range required {
		key := field.(string)
		value, ok := values[key]
		if !ok {
			t.Fatalf("missing named fixture for %s", key)
		}
		args[key] = value
	}
	switch tool.Name {
	case "netops_change_plan_deploy":
		args["script"] = "reviewed.txt"
	case "swtele_inventory_update":
		args["site"] = "campus"
	case "swtele_network_scope_update", "swtele_topology_node_update":
		args["name"] = "lab-edge"
	case "swtele_network_subnet_update":
		args["vlan"] = 171
	case "swtele_topology_link_update":
		args["to-port"] = "Eth1/48"
	}
	return args
}

func sameJSON(left, right any) bool {
	a, err := json.Marshal(left)
	b, other := json.Marshal(right)
	return err == nil && other == nil && bytes.Equal(a, b)
}

// An elevated ceiling is required by unrelated providers. It must not
// synthesize prepare/execute tools for the device domains.
func TestManagedDeviceChangesStayLocal(t *testing.T) {
	t.Parallel()
	covered := 0
	for _, module := range httpModules {
		if module.path == firemonEndpoint || module.path == bamEndpoint {
			continue
		}
		name := strings.TrimPrefix(module.path, "/mcp/")
		ops := module.operations("fixture", "artifacts")
		endpoint, err := server.NewManaged(name, "test", "fixture", "", ops, map[string]bool{"deploy": true, "rollback": true}, nil, nil, server.NewLimits())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if endpoint.SupportsChanges() {
			t.Fatalf("%s exposes managed execution", name)
		}
		covered++
	}
	if covered != 5 {
		t.Fatalf("unexpected device module count %d", covered)
	}
}
