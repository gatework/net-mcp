package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/netops/v2/operator"
)

func TestPersonalFabricBulkHidden(t *testing.T) {
	_, s, _ := dialCatalog(t, "collect", "compact")
	names := sessionNames(t, s)
	for _, action := range []string{"plan", "submit", "status", "cancel"} {
		if slices.Contains(names, "fabric_collection_"+action) {
			t.Fatalf("unexpected managed collection action %s", action)
		}
	}
}

func TestFabricProjectionStdio(t *testing.T) {
	for _, mode := range []string{"full", "compact"} {
		t.Run(mode, func(t *testing.T) {
			_, s, _ := dialCatalog(t, "", mode)
			checkFrozenProjection(t, s, mode == "compact")
		})
	}
	_, extra, _ := dialCatalog(t, "sensitive_read", "compact")
	checkFabricComplianceTool(t, extra)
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
	unified := testSession(t, base+"/mcp", admin.Secret)
	checkFabricComplianceTool(t, unified)
	direct := sessionNames(t, unified)
	for _, name := range []string{"fabric_change_preview", "fabric_refresh_one"} {
		if !slices.Contains(direct, name) {
			t.Errorf("granted compact tool missing: %s", name)
		}
	}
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
	for _, hidden := range []string{"fabric_endpoint_lookup", "fabric_route_lookup", "fabric_route_receipts", "fabric_locate", "fabric_model", "fabric_change_preview", "fabric_network_add_save", "netops_locate", "netops_fabric_compliance"} {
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
	if compact {
		if _, err := s.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "gatework://fabric/schemas/fabric.change.preview"}); err == nil {
			t.Fatal("unauthorized plan schema")
		}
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
	if err := json.Unmarshal([]byte(read("gatework://fabric/examples")), &guides); err != nil || len(guides.Examples) != 38 {
		t.Fatalf("examples: %v count=%d", err, len(guides.Examples))
	}
	if !slices.Contains(names, "fabric_workflow_refresh_preview") || slices.Contains(names, "fabric_workflow_refresh") {
		t.Fatal("read-only projection must separate task preview and collection")
	}
	schemas := map[string]map[string]any{}
	for tool, err := range s.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		schemas[tool.Name], _ = tool.InputSchema.(map[string]any)
		if compact && tool.Name == "fabric_object_resolve" {
			uri, _ := tool.Meta["gatework.dev/output_schema"].(string)
			if uri != "gatework://fabric/schemas/fabric.object.resolve" {
				t.Fatalf("missing schema reference %s", uri)
			}
			full := read(uri)
			brief, _ := json.Marshal(tool.OutputSchema)
			if len(full) <= len(brief) || !strings.Contains(full, "coverage") || !strings.Contains(string(brief), "gap_count") || !strings.Contains(string(brief), "objects") {
				t.Errorf("wrong schema projection, full=%d brief=%d", len(full), len(brief))
			}
		}
	}
	for _, e := range guides.Examples {
		if !slices.Contains(names, e.Tool) || e.Tool != strings.ReplaceAll(e.Operation, ".", "_") {
			t.Errorf("unreachable example %s via %s", e.Operation, e.Tool)
			continue
		}
		if err := operator.InputValidator(schemas[e.Tool])(e.Arguments); err != nil {
			t.Errorf("invalid projected example %s: %v", e.Tool, err)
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
		if p.Name == "fabric_single_refresh" || p.Name == "fabric_policy_correlation" || p.Name == "fabric_frozen_preview" || p.Name == "fabric_recovery" {
			t.Errorf("workflow without permissions: %s", p.Name)
		}
		if strings.HasPrefix(p.Name, "fabric_frozen_") {
			workflows++
		}
	}
	if !maintenance || workflows != 7 {
		t.Errorf("%d authorized workflows", workflows)
	}
	for _, name := range []string{"fabric_workflow", "fabric_region_evaluate", "fabric_baseline_evaluate", "fabric_risk_recheck", "fabric_path_trace", "fabric_collection_quality", "fabric_retry_review"} {
		r, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{}})
		if err != nil || r == nil || !r.IsError {
			t.Errorf("%s missing argument accepted: %v", name, err)
		}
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

	if fallback["result_version"] != float64(2) {
		t.Errorf("old result version: %v", fallback["result_version"])
	}
	res2, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "fabric_region_evaluate", Arguments: map[string]any{"region": "west", "collection_id": "absent", "previous_collection_id": "older"}})
	if err != nil || res2 == nil || res2.IsError {
		t.Fatalf("region pin rejected: %v %v", err, res2)
	}
	raw, _ := json.Marshal(res2.StructuredContent)
	if !strings.Contains(string(raw), `"result_version":1`) || !strings.Contains(string(raw), `"status":"partial"`) {
		t.Errorf("region coverage: %.220s", raw)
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
	if !slices.Contains(names, "fabric_fact_list") || slices.Contains(names, "fabric_locate") {
		t.Fatal("default catalog is full or exposes unprojected tools")
	}
}

func checkFabricComplianceTool(t *testing.T, s *mcp.ClientSession) {
	t.Helper()
	guide, err := s.ReadResource(t.Context(), &mcp.ReadResourceParams{URI: "gatework://fabric/examples"})
	if err != nil || len(guide.Contents) != 1 || !strings.Contains(guide.Contents[0].Text, "netops_fabric_compliance") {
		t.Fatalf("missing authorized cross-domain example: %v", err)
	}
	reply, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: "netops_fabric_compliance", Arguments: map[string]any{"fabric_collection_id": "missing-fabric", "baseline_collection_id": "missing-baseline", "subject_id": "device-ref"}})
	if err != nil || reply == nil || reply.IsError {
		t.Fatalf("correlation call failed: %v %v", err, reply)
	}
	doc, _ := reply.StructuredContent.(map[string]any)
	if doc["status"] != "partial" || doc["operation"] != "netops.fabric.compliance" {
		t.Errorf("wrong correlation result %v", doc)
	}
}
