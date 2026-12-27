package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestFabricProjectionStdio(t *testing.T) {
	for _, mode := range []string{"full", "compact"} {
		t.Run(mode, func(t *testing.T) {
			_, s, _ := dialCatalog(t, "", mode)
			checkFrozenProjection(t, s, mode == "compact")
		})
	}
	_, plan, _ := dialFixture(t, "plan,verify,"+allFabricFields)
	names := sessionNames(t, plan)
	if !slices.Contains(names, "fabric_network_add") {
		t.Fatal("preview hidden")
	}
	for _, denied := range []string{"fabric_network_add_save", "fabric_change_plan", "fabric_change_rollback_plan", "fabric_template"} {
		if slices.Contains(names, denied) {
			t.Errorf("%s without save grant", denied)
		}
	}
}

func TestFabricProjectionHTTP(t *testing.T) {
	base, socket := managedFixture(t)
	reader := fixtureToken(t, socket, "west")
	ref := checkFrozenProjection(t, testSession(t, base+fabricEndpoint, reader.Secret), false)
	other := fixtureToken(t, socket, "west")
	session := testSession(t, base+fabricEndpoint, other.Secret)
	if _, err := session.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: ref}); err == nil {
		t.Error("different token read the same resource")
	}
	checkFrozenProjection(t, testSession(t, base+"/mcp", reader.Secret), true)
	admin := fixtureToken(t, socket, "bob")
	names := sessionNames(t, testSession(t, base+fabricEndpoint, admin.Secret))
	for _, name := range []string{"fabric_model", "fabric_change_plan", "fabric_change_rollback_plan", "fabric_network_add_save"} {
		if !slices.Contains(names, name) {
			t.Errorf("%s unavailable with explicit permissions", name)
		}
	}
}

func checkFrozenProjection(t *testing.T, s *mcp.ClientSession, compact bool) string {
	t.Helper()
	names := sessionNames(t, s)
	for _, hidden := range []string{"fabric_locate", "fabric_model", "fabric_change_preview", "fabric_network_add_save", "netops_locate"} {
		if slices.Contains(names, hidden) {
			t.Errorf("published %s", hidden)
		}
	}
	read := func(uri string) string {
		t.Helper()
		r, err := s.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: uri})
		if err != nil || len(r.Contents) != 1 || !json.Valid([]byte(r.Contents[0].Text)) {
			t.Fatalf("invalid JSON resource %s: %v", uri, err)
		}
		return r.Contents[0].Text
	}
	dir := read("gatework://capabilities/fabric")
	if strings.Contains(dir, "fabric.locate") || !strings.Contains(dir, "fabric.object.resolve") {
		t.Fatal("unexpected Fabric catalog")
	}
	if rules := read("gatework://fabric/risk-rules"); !strings.Contains(rules, "fabric.nve_peer_down") || !strings.Contains(rules, "pinned_observations") || !strings.Contains(rules, "subject_kind") {
		t.Fatal("no operational rules")
	}
	var guides struct {
		Examples []struct {
			Operation, Tool string
			Arguments       map[string]any
		}
	}
	if err := json.Unmarshal([]byte(read("gatework://fabric/examples")), &guides); err != nil || len(guides.Examples) != 14 {
		t.Fatalf("examples: %v count=%d", err, len(guides.Examples))
	}
	for _, e := range guides.Examples {
		direct := slices.Contains([]string{"fabric.diagnose", "fabric.risk.list", "fabric.object.resolve"}, e.Operation)
		if !slices.Contains(names, e.Tool) || compact && !direct && (e.Tool != "netops_operation_read" || e.Arguments["operation"] != e.Operation) || direct && e.Tool != strings.ReplaceAll(e.Operation, ".", "_") {
			t.Errorf("unreachable example %s via %s", e.Operation, e.Tool)
		}
	}
	workflows := 0
	maintenance := false
	for p, err := range s.Prompts(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if p.Name == "fabric_maintenance_review" {
			maintenance = true
		}
		if p.Name == "fabric_frozen_preview" || p.Name == "fabric_recovery" {
			t.Errorf("workflow without permissions: %s", p.Name)
		}
		if strings.HasPrefix(p.Name, "fabric_frozen_") {
			workflows++
		}
	}
	if !maintenance || workflows != 7 {
		t.Errorf("%d authorized workflows", workflows)
	}
	tool := "fabric_object_resolve"
	args := map[string]any{"unapproved": "PRIVATE_VALUE"}
	if compact {
		tool, args = "netops_operation_read", map[string]any{"operation": "fabric.object.resolve", "arguments": args}
	}
	res, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil || !res.IsError {
		t.Fatalf("invalid request accepted: %v", err)
	}
	doc, _ := json.Marshal(res.StructuredContent)
	if !strings.Contains(string(doc), `"status":"invalid"`) || strings.Contains(string(doc), "PRIVATE_VALUE") {
		t.Fatalf("invalid response: %s", doc)
	}
	missing := map[string]any{"collection_id": "missing-batch"}
	if compact {
		missing = map[string]any{"operation": "fabric.object.resolve", "arguments": missing}
	}
	res, err = s.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: missing})
	if err != nil || res.IsError || len(res.Content) != 1 {
		t.Fatalf("missing batch did not return a gap: %v %v", err, res)
	}
	var fallback map[string]any
	if json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &fallback) != nil || fallback["status"] != "partial" || !sameJSON(fallback, res.StructuredContent) {
		t.Fatal("unavailable batch must return the same partial JSON in both representations", res.StructuredContent)
	}

	ref, _ := res.Meta["gatework.dev/resource"].(string)
	if !strings.HasPrefix(ref, "gatework://fabric/objects/") || strings.Contains(ref, "missing-batch") || !strings.Contains(read(ref), "fabric.object.resolve") {
		t.Fatalf("missing query receipt %s", ref)
	}
	return ref
}

func TestDefaultCatalogIsCompact(t *testing.T) {
	_, s, _ := dialCatalog(t, "", "")
	names := sessionNames(t, s)
	for _, name := range []string{"netops_operation_read", "fabric_diagnose", "fabric_risk_list", "fabric_object_resolve"} {
		if !slices.Contains(names, name) {
			t.Errorf("missing direct tool %s", name)
		}
	}
	if slices.Contains(names, "fabric_fact_list") || slices.Contains(names, "fabric_locate") {
		t.Fatal("default catalog is full or exposes unprojected tools")
	}
}
