package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestUnifiedUsesProjectedCatalogAndNativeAuthorization(t *testing.T) {
	base, socket := startManagedFixture(t, true)
	full := fixtureToken(t, socket, "bob")
	reader := fixtureToken(t, socket, "bob", "--module", "firemon", "--permission", "read")
	const search, read, run = "netops_operation_search", "netops_operation_read", "netops_operation_run"
	session := func(secret string) *mcp.ClientSession { return testSession(t, base+"/mcp", secret) }
	call := func(s *mcp.ClientSession, name string, args map[string]any) *mcp.CallToolResult {
		t.Helper()
		got, err := s.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	admin := session(full.Secret)
	directory, err := admin.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(directory)
	if err != nil || len(wire) > 256<<10 || directory.NextCursor != "" {
		t.Fatalf("compact directory: bytes=%d cursor=%q err=%v", len(wire), directory.NextCursor, err)
	}
	t.Logf("authorized compact directory, %d tools in %d bytes", len(directory.Tools), len(wire))
	restricted := session(reader.Secret)
	checkDiagnosisSchema(t, directory.Tools, admin, restricted)
	for _, tc := range []struct {
		session *mcp.ClientSession
		file    bool
	}{{restricted, false}, {admin, true}, {restricted, false}} {
		names := sessionNames(t, tc.session)
		if !slices.Contains(names, search) || !slices.Contains(names, "firemon_search") || slices.Contains(names, "firemon_nat") || slices.Contains(names, "bam_ip") != tc.file {
			t.Fatal("incorrect projected tool list", names)
		}
		reply := call(tc.session, search, map[string]any{"query": "firemon.search"})
		hits := reply.StructuredContent.(map[string]any)["matches"].([]any)
		if len(hits) != 1 {
			t.Fatal(hits)
		}
		props := hits[0].(map[string]any)["input_schema"].(map[string]any)["properties"].(map[string]any)
		if _, has := props["file"]; has != tc.file {
			t.Fatal("file permission mismatch")
		}
	}
	descriptor := call(admin, search, map[string]any{"query": "netops.describe"}).StructuredContent.(map[string]any)["matches"].([]any)[0].(map[string]any)
	props := descriptor["input_schema"].(map[string]any)["properties"].(map[string]any)
	if _, paged := props["offset"]; paged {
		request := map[string]any{"operation": "netops.describe", "arguments": map[string]any{"module": "netops", "limit": 1}}
		page := call(admin, read, request)
		doc := page.StructuredContent.(map[string]any)
		if page.IsError || len(doc["result"].([]any)) != 1 || doc["pagination"].(map[string]any)["next_offset"] != float64(1) {
			t.Fatal("missing native scoped pagination", doc)
		}
	}
	// The unified directory spans only the actor's granted domains. Module
	// endpoints retain their narrower catalogs.
	detail := map[string]any{"operation": "netops.describe", "arguments": map[string]any{"operation": "wireless.model"}}
	described := call(admin, read, detail)
	if described.IsError || described.StructuredContent.(map[string]any)["result"].(map[string]any)["id"] != "wireless.model" {
		t.Fatal("unified describe did not resolve a visible cross-domain operation", described)
	}
	local := fixtureToken(t, socket, "bob", "--module", "netops", "--permission", "read")
	for _, denied := range []*mcp.CallToolResult{
		call(session(local.Secret), read, detail),
		call(testSession(t, base+netopsEndpoint, full.Secret), "netops_describe", detail["arguments"].(map[string]any)),
	} {
		if !denied.IsError || !strings.Contains(denied.Content[0].(*mcp.TextContent).Text, "permission_denied") {
			t.Fatal("module or token exceeded its directory", denied)
		}
	}
	for _, q := range []string{"bam.ip", "firemon.change.execute", "firemon.search.live"} {
		r := call(restricted, search, map[string]any{"query": q})
		if len(r.StructuredContent.(map[string]any)["matches"].([]any)) != 0 {
			t.Fatal("hidden operation found", q)
		}
	}
	for _, tc := range []struct {
		s        *mcp.ClientSession
		tool, op string
		args     map[string]any
		code     string
	}{
		{restricted, read, "firemon.search", map[string]any{"file": "private-ticket.csv"}, "permission_denied"},
		{restricted, read, "bam.ip", nil, "tool_unavailable"},
		{admin, read, "firemon.search.live", nil, "tool_unavailable"},
		{admin, run, "firemon.search", nil, "tool_unavailable"},
		{admin, run, "firemon.change.execute", nil, "tool_unavailable"},
		{restricted, read, "firemon.nat", map[string]any{"bogus": "private-ticket.csv"}, "invalid_arguments"},
	} {
		args := tc.args
		if args == nil {
			args = map[string]any{}
		}
		r := call(tc.s, tc.tool, map[string]any{"operation": tc.op, "arguments": args})
		body, err := json.Marshal(r.StructuredContent)
		if err != nil || !r.IsError || !strings.Contains(string(body), tc.code) || strings.Contains(string(body), "private-ticket") {
			t.Fatalf("%s: invalid sanitized denial: %s", tc.op, body)
		}
	}
	handoff := call(admin, run, map[string]any{"operation": "fabric.change.apply", "arguments": map[string]any{"reference": strings.Repeat("a", 64)}})
	if handoff.IsError || handoff.StructuredContent.(map[string]any)["status"] != "requires_operator" {
		t.Fatalf("native handoff missing: %+v", handoff.StructuredContent)
	}
	argv := handoff.StructuredContent.(map[string]any)["result"].(map[string]any)["cli"].([]any)
	n := slices.Index(argv, "--environment")
	if n < 0 || n+1 >= len(argv) || argv[n+1] != "default" {
		t.Fatalf("handoff lost its authorized environment: %v", argv)
	}
	var exported bytes.Buffer
	if err := runControl(t.Context(), []string{"audit", "list", "--socket", socket, "--actor", "bob"}, &exported); err != nil {
		t.Fatal(err)
	}
	var report controlReply
	if err := json.Unmarshal(exported.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range report.Events {
		if e.TokenID == reader.Token.ID && e.Module == "bam" && e.Operation == "bam.ip" && e.Decision == "denied" && e.Code == "tool_unavailable" {
			found = true
		}
	}
	if !found || strings.Contains(exported.String(), "private-ticket") {
		t.Fatal("missing or unsanitized delegated denial audit")
	}

}

func checkDiagnosisSchema(t *testing.T, tools []*mcp.Tool, admin, restricted *mcp.ClientSession) {
	t.Helper()
	const uri = "gatework://netops/schemas/netops.diagnose"
	index := slices.IndexFunc(tools, func(tool *mcp.Tool) bool { return tool.Name == "netops_diagnose" })
	if index < 0 || tools[index].Meta["gatework.dev/output_schema"] != uri {
		t.Fatal("missing diagnosis schema link")
	}
	summary, err := json.Marshal(tools[index].OutputSchema)
	if err != nil || !bytes.Contains(summary, []byte(`"hypotheses"`)) || bytes.Contains(summary, []byte(`"authorized_vlan"`)) {
		t.Fatal("expected compact typed diagnosis")
	}
	request := &mcp.ReadResourceParams{URI: uri}
	full, err := admin.ReadResource(t.Context(), request)
	if err != nil || len(full.Contents) != 1 || !strings.Contains(full.Contents[0].Text, `"authorized_vlan"`) {
		t.Fatal("incomplete diagnosis resource", err)
	}
	if _, err := restricted.ReadResource(t.Context(), request); err == nil {
		t.Fatal("diagnosis resource visible outside projection")
	}
}
