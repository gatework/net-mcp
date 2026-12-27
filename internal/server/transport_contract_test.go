package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
)

func TestStdioGrantedSuggestionsAndNormalizedStatus(t *testing.T) {
	t.Parallel()
	type status string
	const raw = `{"next_action":{"operation":"fixture.refresh"},"next_actions":{"operation":"PRIVATE"},"overwritten":"PRIVATE","overwritten":41}`
	doc := map[string]any{
		"schema": "fixture.read.v1", "status": status("failed"), "result": nil, "issues": []any{},
		"next_actions": []any{
			map[string]any{"operation": "fixture.refresh"},
			map[string]any{"operation": "fixture.read", "arguments": map[string]any{"bogus": "PRIVATE"}},
			map[string]any{"operation": "fixture.read"},
			map[string]any{"operation": "fixture.missing"},
		}, "evidence": json.RawMessage(raw),
	}
	ops := []operator.Operation{resultFixture("fixture.read", operator.ResultSchema(), doc), sampleOperation("fixture.refresh", "collect")}
	for _, build := range []func(string, []operator.Operation, string) (*mcp.Server, error){New, NewCompact} {
		for _, grants := range []string{"", "collect"} {
			srv, err := build("test", ops, grants)
			if err != nil {
				t.Fatal(err)
			}
			cs := resourceClient(t, srv)
			name, args := "fixture_read", map[string]any{}
			if tools, err := cs.ListTools(t.Context(), nil); err != nil {
				t.Fatal(err)
			} else {
				for _, tool := range tools.Tools {
					if tool.Name == readTool {
						name, args = readTool, map[string]any{"operation": "fixture.read", "arguments": map[string]any{}}
					}
				}
			}
			r, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
			if err != nil {
				t.Fatal(err)
			}
			wire := r.Content[0].(*mcp.TextContent).Text
			if !r.IsError || !strings.Contains(wire, `"status":"failed"`) || strings.Contains(wire, "PRIVATE") || strings.Contains(wire, "fixture.missing") ||
				!strings.Contains(wire, `"operation":"fixture.read"`) || strings.Count(wire, "fixture.refresh") != map[string]int{"": 0, "collect": 2}[grants] {
				t.Fatalf("unexpected status or actions for %s: %s", name, wire)
			}
		}
	}
}

func TestManagedValidationPrecedesAdmissionAndAuditsSafeStatus(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors: {alice: [{role: admin, modules: [wireless]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := security.Open(t.Context(), filepath.Join(dir, "security.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	token, _, err := store.Issue(t.Context(), "maintainer", "alice", security.Limits{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Policy: policy, Token: token, RequestID: "test"}
	ctx := WithIdentity(t.Context(), id)
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	limits := NewLimits()
	op := sampleOperation("wireless.refresh", "collect")
	props := map[string]any{
		"select":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1},
		"rounds":   map[string]any{"type": "integer"},
		"parallel": map[string]any{"type": "integer", "maximum": 500},
	}
	op.InputSchema["properties"] = props
	op.InputSchema["required"] = []string{"select"}
	calls := 0
	op.Invoke = func(context.Context, map[string]any) (map[string]any, error) {
		calls++
		return map[string]any{"schema": "wireless.refresh.v1", "status": "PRIVATE_STATUS", "result": nil, "issues": []any{}, "next_actions": []any{}, "evidence": []any{}}, nil
	}
	ops := operator.DeclareAccess([]operator.Operation{op}, []operator.AccessGroup{{Effect: "collect", Permission: "collect", Scope: "environment", Names: "refresh"}})
	m, err := NewManaged("wireless", "test", refreshInventory(t), path, ops, map[string]bool{"collect": true}, store, logger, limits)
	if err != nil {
		t.Fatal(err)
	}
	view, err := m.projection(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if view == nil || len(view.visible) != 1 {
		t.Fatal("missing projected fixture")
	}
	projected := view.visible[0]
	fields := projected.InputSchema["properties"].(map[string]any)
	for key, want := range map[string]int{"rounds": 10, "parallel": 8} {
		if n, _ := wireNumber(fields[key].(map[string]any)["maximum"]); n != float64(want) {
			t.Fatalf("unexpected %s limit %v", key, fields[key])
		}
	}
	if props["rounds"].(map[string]any)["maximum"] != nil || props["parallel"].(map[string]any)["maximum"] != 500 {
		t.Fatal("modified personal catalog")
	}
	call := func(args string) string {
		t.Helper()
		r, err := m.call(ctx, projected, &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Arguments: json.RawMessage(args)}}, view.visible)
		if err != nil || !r.IsError {
			t.Fatalf("invalid arguments accepted: %+v %v", r, err)
		}
		return r.Content[0].(*mcp.TextContent).Text
	}
	release, err := limits.acquire(ctx, nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := call("{}"); !strings.Contains(got, "invalid_arguments") || !strings.Contains(got, `"field":"select"`) {
		t.Fatal(got)
	}
	release()
	before := limits.unknown
	for key, args := range map[string]string{"select": "{}", "rounds": `{"select":["a"],"rounds":11}`, "parallel": `{"select":["a"],"parallel":9}`} {
		got := call(args)
		if !strings.Contains(got, "invalid_arguments") || !strings.Contains(got, `"field":"`+key+`"`) {
			t.Fatal(got)
		}
	}
	if calls != 0 || limits.unknown != before || strings.Contains(logs.String(), `"started"`) {
		t.Fatalf("invalid requests consumed admission: %s", logs.String())
	}
	if got := call(`{"select":["id=PRIVATE"]}`); !strings.Contains(got, "invalid_result") || strings.Contains(got, "PRIVATE") || calls != 1 {
		t.Fatal(got)
	}
	events, err := store.Events(ctx, security.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := json.Marshal(events)
	if err != nil || strings.Contains(string(recorded), "PRIVATE") || strings.Contains(logs.String(), "PRIVATE") || events[len(events)-1].Code != "invalid_result" {
		t.Fatalf("unsafe audit %s %v", recorded, err)
	}
}

func TestStdioLoggingLevelsAndUntrustedInputs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		level string
		want  int
	}{
		{"", 0}, {"off", 0}, {"debug", 6}, {"info", 3}, {"warn", 2}, {"error", 1},
	} {
		t.Run(tc.level, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			log, err := bootstrap.OperationLogger(&buf, tc.level)
			if err != nil {
				t.Fatal(err)
			}
			doc := map[string]any{"schema": "fixture.partial.v1", "status": "partial", "result": "PRIVATE_BODY", "issues": []any{}, "next_actions": []any{}, "evidence": []any{}}
			ops := []operator.Operation{sampleOperation("fixture.read", "read"), resultFixture("fixture.partial", operator.ResultSchema(), doc)}
			srv, err := New("test", ops, "")
			if err != nil {
				t.Fatal(err)
			}
			LogStdio(t.Context(), srv, log, ops)
			cs := resourceClient(t, srv)
			for _, name := range []string{"fixture_read", "fixture_partial", "PRIVATE_TOOL"} {
				args := map[string]any{}
				if name == "fixture_read" {
					args["select"] = "PRIVATE_ARGS"
				}
				_, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
				if name != "PRIVATE_TOOL" && err != nil {
					t.Fatal(err)
				}
			}
			got := buf.String()
			if strings.Count(got, "\n") != tc.want || strings.Contains(got, "PRIVATE") || tc.want > 0 && !strings.Contains(got, `"operation":"unknown"`) {
				t.Fatalf("unsafe or unexpected log: %q", got)
			}
		})
	}
}

func TestManagedInputSchemaKeepsStricterConstraints(t *testing.T) {
	t.Parallel()
	for _, n := range []any{3, float64(3), json.Number("3")} {
		field := map[string]any{"type": "integer", "minimum": n, "maximum": n}
		schema := map[string]any{"properties": map[string]any{"parallel": field}}
		got := managedInputSchema(schema)["properties"].(map[string]any)["parallel"].(map[string]any)
		if got["maximum"] != n || got["minimum"] != n {
			t.Fatalf("provider bounds changed: %v", got)
		}
	}
}

func TestUnobservedStatus(t *testing.T) {
	// Wireless health reports an explicit unknown when no evidence is available.
	reply := &mcp.CallToolResult{StructuredContent: json.RawMessage("{\"status\":\"unknown\"}")}
	if status, level := stdioOutcome(reply, nil); status != "unknown" || level != slog.LevelWarn {
		t.Fatal(status, level)
	}
}

func TestStdioCompactLogsResolvedOperation(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger, err := bootstrap.OperationLogger(&buf, "info")
	if err != nil {
		t.Fatal(err)
	}
	ops := []operator.Operation{sampleOperation("wireless.refresh", "collect")}
	srv, err := NewCompact("test", ops, "collect")
	if err != nil {
		t.Fatal(err)
	}
	LogStdio(t.Context(), srv, logger, ops)
	cs := resourceClient(t, srv)
	for _, op := range []string{"wireless.refresh", "PRIVATE_TOOL"} {
		reply, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: runTool, Arguments: map[string]any{"operation": op, "arguments": map[string]any{}}})
		if err != nil || reply.IsError != (op == "PRIVATE_TOOL") {
			t.Fatalf("%s: %+v %v", op, reply, err)
		}
	}
	got := buf.String()
	if strings.Contains(got, "PRIVATE") || !strings.Contains(got, `"operation":"wireless.refresh"`) || strings.Count(got, `"tool":"netops_operation_run"`) != 2 {
		t.Fatalf("unexpected log: %s", got)
	}
}
