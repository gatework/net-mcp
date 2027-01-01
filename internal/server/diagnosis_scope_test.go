package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

func diagnosisTestOperation() operator.Operation {
	op := sampleOperation(diagnosisID, "read")
	props := op.InputSchema["properties"].(map[string]any)
	for _, field := range []string{"target", "account", "service", "policy-snapshot", "symptom", "since", "until"} {
		props[field] = map[string]any{"type": "string"}
	}
	return op
}

func TestPersonalDiagnosisAccess(t *testing.T) {
	t.Parallel()
	op := diagnosisTestOperation()
	for _, sensitive := range []bool{false, true} {
		ops := []operator.Operation{op, sampleOperation("wireless.client.associations", "read"), sampleOperation("bam.ip", "read")}
		projected := bindPersonalDiagnosis(ops, sensitive)[0]
		fields := projected.InputSchema["properties"].(map[string]any)
		if (fields["account"] != nil) != sensitive || fields["policy-snapshot"] != nil || fields["service"] != nil || fields["target"] == nil || (projected.InputSchema["required"] != nil) == sensitive {
			t.Fatal(projected.InputSchema)
		}
		if _, err := projected.Invoke(t.Context(), map[string]any{"account": "private"}); errors.Is(err, operator.ErrDenied) == sensitive {
			t.Fatal("wrong account grant")
		}
		restricted := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{})
		for _, field := range []string{"account", "service", "policy-snapshot", "since", "until"} {
			if _, err := projected.Invoke(restricted, map[string]any{field: ""}); !errors.Is(err, operator.ErrDenied) {
				t.Fatal("nested policy bypassed", field)
			}
		}
	}
	if op.InputSchema["properties"].(map[string]any)["account"] == nil {
		t.Fatal("mutated native schema")
	}
}

func TestManagedDiagnosisSources(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	policy := `environment: lab
actors:
  all: [{role: admin, modules: [netops, swtele, baseline, wireless, bam, firemon, fabric]}, {role: viewer, modules: [fabric], fields: [ip,mac,hostname,interface_description]}]
  limited: [{role: viewer, modules: [netops, swtele, baseline, wireless, fabric]}, {role: viewer, modules: [bam,firemon], scope: [site=west]}]
`
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Policy: p, Token: security.Token{Environment: "lab", Actor: "all", ExpiresAt: time.Now().Add(time.Hour), Limits: security.Limits{Fields: operator.IdentityFields()}}}
	endpoint := func(module string, op operator.Operation, scope string) *Managed {
		t.Helper()
		reg, err := newCatalogRegistry([]operator.Operation{op})
		if err != nil {
			t.Fatal(err)
		}
		return &Managed{module: module, registry: reg, access: map[string]access{op.ID: {Permission: "read", Scope: scope}}, ceiling: map[string]bool{"read": true, "sensitive_read": true, "ip": true, "hostname": true, "mac": true, "interface_description": true}}
	}
	op := diagnosisTestOperation()
	m := endpoint("netops", op, "diagnostic_sources")
	modules := map[string]*Managed{
		"/mcp/netops":   m,
		"/mcp/bam":      endpoint("bam", sampleOperation("bam.ip", "read"), "environment"),
		"/mcp/wireless": endpoint("wireless", sampleOperation("wireless.client.associations", "read"), "device_filter"),
		"/mcp/firemon":  endpoint("firemon", sampleOperation("firemon.search", "read"), "environment"),
	}
	BindCatalogs(modules, "lab", nil)
	all := operator.DiagnosisAccess{Account: true, AddressRegistration: true, PolicySnapshot: true}
	if got := m.argumentGrants(id).diagnosis; got != all {
		t.Fatalf("full access: %+v", got)
	}
	ctx, code := m.authorizeArgs(context.Background(), id, op, map[string]any{"account": "private"}, nil)
	if code != "" || operator.DiagnosisAccessFromContext(ctx) != all || operator.DeviceAuthorization(ctx) != nil {
		t.Fatal("diagnosis scope", code)
	}
	// Both operations require diagnostic_sources. Only netops.diagnose
	// requests optional evidence from the wireless diagnosis policy.
	ep := sampleOperation(endpointDiagnosis, "read")
	em := endpoint("netops", ep, "diagnostic_sources")
	em.environment = "lab"
	if _, code := em.authorizeArgs(t.Context(), id, ep, nil, nil); code != "" {
		t.Fatalf("endpoint diagnosis was denied: %s", code)
	}
	mismatch := id
	mismatch.Token.Environment = "unrelated"
	if _, code := em.authorizeArgs(t.Context(), mismatch, ep, nil, nil); code != "permission_denied" {
		t.Fatalf("endpoint diagnosis crossed environments: %s", code)
	}
	limited := id
	limited.Token.Actor = "limited"
	if got := m.argumentGrants(limited).diagnosis; got != (operator.DiagnosisAccess{}) {
		t.Fatal("scoped authority broadened", got)
	}
	for _, field := range []string{"account", "service", "policy-snapshot", "since", "until"} {
		if _, code := m.authorizeArgs(t.Context(), limited, op, map[string]any{field: ""}, nil); code != "permission_denied" {
			t.Fatal(field, code)
		}
	}
	modules["/mcp/bam"].environment = "other"
	modules["/mcp/firemon"].environment = "other"
	m.ceiling["sensitive_read"] = false
	if got := m.argumentGrants(id).diagnosis; got != (operator.DiagnosisAccess{}) {
		t.Fatal("ceiling or environment ignored", got)
	}

	checkManagedDiagnosisHistory(t, m, id, op, false)
	timeline := endpoint("wireless", sampleOperation(stationHistoryID, "read"), "environment")
	modules["/mcp/wireless"] = timeline
	BindCatalogs(modules, "lab", nil)
	checkManagedDiagnosisHistory(t, m, id, op, true)
	if m.argumentGrants(limited).diagnosis.StationHistory {
		t.Fatal("history granted without required diagnostic sources")
	}
	timeline.environment = "other"
	checkManagedDiagnosisHistory(t, m, id, op, false)
	timeline.environment = "lab"
	timeline.ceiling["read"] = false
	checkManagedDiagnosisHistory(t, m, id, op, false)
}

func checkDiagnosisHistoryFields(t *testing.T, schema map[string]any, want bool) {
	t.Helper()
	props := schema["properties"].(map[string]any)
	if props["target"] == nil || (props["since"] != nil) != want || (props["until"] != nil) != want {
		t.Fatalf("history visible=%t, got %v", want, props)
	}
}

func checkManagedDiagnosisHistory(t *testing.T, m *Managed, id Identity, op operator.Operation, want bool) {
	t.Helper()
	p, err := m.buildProjection(id.Policy.CatalogAccess(id.Token))
	if err != nil || p == nil || len(p.visible) != 1 {
		t.Fatalf("ordinary diagnosis unavailable: %v", err)
	}
	checkDiagnosisHistoryFields(t, p.visible[0].InputSchema, want)
	if ctx, code := m.authorizeArgs(t.Context(), id, op, map[string]any{"target": "192.0.2.1"}, nil); code != "" || operator.DiagnosisAccessFromContext(ctx).StationHistory != want {
		t.Fatal("unexpected ordinary diagnosis authority", code)
	}
	for _, key := range []string{"since", "until"} {
		args := map[string]any{"target": "192.0.2.1", key: "2026-12-30T08:00:00Z"}
		_, code := m.authorizeArgs(t.Context(), id, op, args, nil)
		if want && code != "" || !want && code != "permission_denied" {
			t.Fatalf("history permitted=%t, %s returned %q", want, key, code)
		}
		restricted := operator.WithDiagnosisAccess(t.Context(), operator.DiagnosisAccess{})
		if _, code := m.authorizeArgs(restricted, id, op, args, nil); code != "permission_denied" {
			t.Fatalf("nested history denial lost for %s", key)
		}
	}
}

func TestPersonalDiagnosisHistoryTransport(t *testing.T) {
	t.Parallel()
	for _, build := range []func(string, []operator.Operation, string) (*mcp.Server, error){New, NewCompact} {
		for _, effect := range []string{"", "plan", "read"} {
			want := effect == "read"
			op := diagnosisTestOperation()
			var calls atomic.Int32
			invoke := op.Invoke
			op.Invoke = func(ctx context.Context, args map[string]any) (map[string]any, error) {
				calls.Add(1)
				if access := operator.DiagnosisAccessFromContext(ctx); access.StationHistory != want || access.Account {
					t.Errorf("unexpected source access: %+v", access)
				}
				return invoke(ctx, args)
			}
			ops := []operator.Operation{op}
			if effect != "" {
				ops = append(ops, sampleOperation(stationHistoryID, effect))
			}
			s, err := build("test", ops, strings.Join(operator.IdentityFields(), ",")+",plan")
			if err != nil {
				t.Fatal(err)
			}
			client := resourceClient(t, s)
			checkDiagnosisHistoryDirectory(t, client, want)
			found := false
			for tool, err := range client.Tools(t.Context(), nil) {
				if err != nil {
					t.Fatal(err)
				}
				switch tool.Name {
				case "netops_diagnose":
					checkDiagnosisHistoryFields(t, tool.InputSchema.(map[string]any), want)
					found = true
				case readTool:
				default:
					continue
				}
				checkDiagnosisHistoryCall(t, client, tool.Name, &calls, want)
			}
			if !found {
				t.Fatal("ordinary diagnosis disappeared")
			}
			checkDiagnosisHistoryFields(t, op.InputSchema, true)
		}
	}
}

func checkDiagnosisHistoryDirectory(t *testing.T, c *mcp.ClientSession, want bool) {
	t.Helper()
	ops := readDirectory(t, c, "netops")
	if len(ops) != 1 || slices.Contains(ops[0].Inputs, "since") != want || slices.Contains(ops[0].Inputs, "until") != want {
		t.Fatalf("unexpected history directory: %+v", ops)
	}
	if strings.Contains(c.InitializeResult().Instructions, "since=30m") != want {
		t.Fatal("guidance ignored history scope")
	}
	reply, err := c.GetPrompt(t.Context(), &mcp.GetPromptParams{Name: "netops_wireless_ticket"})
	if err != nil || len(reply.Messages) != 1 {
		t.Fatalf("missing diagnosis workflow: %v", err)
	}
	text := reply.Messages[0].Content.(*mcp.TextContent).Text
	for _, term := range []string{"symptom_assessment", "发生时段", "时区", "完整 MAC", "当前状态"} {
		if !strings.Contains(text, term) {
			t.Errorf("missing ticket guidance for %s", term)
		}
	}
}

func checkDiagnosisHistoryCall(t *testing.T, c *mcp.ClientSession, name string, calls *atomic.Int32, want bool) {
	t.Helper()
	for _, args := range []map[string]any{{"target": "192.0.2.1"}, {"target": "192.0.2.1", "since": "30m"}, {"target": "192.0.2.1", "since": "2h", "until": "2026-12-30T08:00:00Z"}} {
		allowed := want || args["since"] == nil
		before := calls.Load()
		if name == readTool {
			args = map[string]any{"operation": diagnosisID, "arguments": args}
		}
		reply, err := c.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil || reply.IsError == allowed || (calls.Load() == before+1) != allowed {
			t.Fatalf("%s: want permitted=%t, result=%v err=%v", name, allowed, reply, err)
		}
	}
}
