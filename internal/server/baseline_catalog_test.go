package server

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/netops/v2/operator"
)

func TestBaselineReviewEffects(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"baseline.status", "baseline.waivers", "baseline.standard.preview", "baseline.standard.suggest", "baseline.standard.show", "baseline.standard.save", "baseline.policy.impact", "baseline.capabilities", "baseline.change.plan", "baseline.change.show", "baseline.change.export", "baseline.change.apply", "baseline.check.export", "baseline.report.export"} {
		for _, effect := range []string{"deploy", "collect", "collect+plan", "verify"} {
			if BaselineReview(operator.Operation{ID: id, Effect: effect}) {
				t.Errorf("unexpected effect %s %s", id, effect)
			}
		}
	}
}

func TestManagedBaselineDirectory(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors: {admin: [{role: admin, modules: [baseline]}]}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	id := Identity{Policy: policy, Token: security.Token{Actor: "admin", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
	handoff := sampleOperation("baseline.change.apply", "operator_cli")
	handoff.Route = []string{"baseline", "change", "--apply", "PLAN_ID"}
	ops := operator.DeclareAccess([]operator.Operation{
		sampleOperation("baseline.assess", "read"),
		sampleOperation("baseline.capabilities", "read"),
		sampleOperation("baseline.report.export", "plan"),
		sampleOperation("baseline.standard.preview", "read"), sampleOperation("baseline.standard.save", "plan"),
		handoff,
	}, []operator.AccessGroup{
		{Effect: "read", Permission: "read", Scope: "environment", Names: "assess capabilities"},
		{Effect: "plan", Permission: "plan+save", Scope: "environment", Names: "report.export"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "standard.preview"},
		{Effect: "plan", Permission: "plan+save+sensitive_read", Scope: "environment", Names: "standard.save"},
		{Effect: "operator_cli", Permission: "operator_cli", Scope: "environment", Names: "change.apply"},
	})
	m, err := NewManaged("baseline", "test", "", path, ops, map[string]bool{"read": true, "sensitive_read": true, "save": true, "plan": true, "operator_cli": true}, nil, slog.New(slog.DiscardHandler), NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	view, err := m.View(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if got := readDirectory(t, resourceClient(t, view), "baseline"); len(got) != 1 || got[0].Operation != "baseline.assess" {
		t.Fatal(got)
	}
	u := NewUnified(map[string]*Managed{"/mcp/baseline": m})
	for _, permissions := range [][]string{nil, {"read", "plan"}, {"read", "operator_cli"}, {"read", "plan", "save"}, {"read", "sensitive_read"}, {"read", "sensitive_read", "save"}, {"read", "plan", "save", "sensitive_read"}} {
		id.Token.Limits.Permissions = permissions
		v, err := u.View(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		got := readDirectory(t, resourceClient(t, v), "baseline")
		has := func(name, tool string) bool {
			return slices.ContainsFunc(got, func(c capability) bool { return c.Operation == name && c.Tool == tool })
		}
		permits := func(permission string) bool {
			return permissions == nil || slices.Contains(permissions, permission)
		}
		canExport := permits("plan") && permits("save")
		if !has("baseline.capabilities", readTool) || has("baseline.report.export", runTool) != canExport ||
			has("baseline.standard.save", runTool) != (canExport && permits("sensitive_read")) ||
			has("baseline.standard.preview", readTool) != permits("sensitive_read") ||
			has("baseline.change.apply", runTool) != permits("operator_cli") {
			t.Fatalf("grants %v, directory %+v", permissions, got)
		}
	}
}

func TestLegacyHTTPRecheckPromptDoesNotRequireFindingID(t *testing.T) {
	t.Parallel()
	op := sampleOperation("baseline.recheck", "read")
	m := Managed{module: "baseline", version: "test", access: map[string]access{op.ID: {"sensitive_read", "environment"}}}
	p := projection{visible: []operator.Operation{op}, available: map[string]bool{"baseline_recheck": true}}
	for prompt, err := range resourceClient(t, m.view(&p)).Prompts(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if prompt.Name == "baseline_verify_configuration" {
			t.Fatal("legacy HTTP alias inherited an atomic prompt")
		}
	}
}

func TestManagedBaselineRefreshRequiresConfiguration(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "policy.yml")
	const grants = `environment: lab
actors:
  other:
    - {role: viewer, modules: [baseline]}
    - {role: admin, modules: [baseline], permissions: [collect], collect_dimensions: [interfaces]}
  config:
    - {role: viewer, modules: [baseline]}
    - {role: admin, modules: [baseline], permissions: [collect], collect_dimensions: [configuration]}
`
	if err := os.WriteFile(path, []byte(grants), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	ops := operator.DeclareAccess([]operator.Operation{
		sampleOperation("baseline.assess", "read"),
		sampleOperation("baseline.refresh.one", "collect"),
	}, []operator.AccessGroup{
		{Effect: "read", Permission: "read", Scope: "environment", Names: "assess"},
		{Effect: "collect", Permission: "collect", Scope: "observation", Names: "refresh.one"},
	})
	m, err := NewManaged("baseline", "test", "", path, ops, map[string]bool{"read": true, "collect": true}, nil, slog.New(slog.DiscardHandler), NewLimits())
	if err != nil {
		t.Fatal(err)
	}
	u := NewUnified(map[string]*Managed{"/mcp/baseline": m})
	for _, actor := range []string{"config", "other", "config"} {
		id := Identity{Policy: policy, Token: security.Token{Actor: actor, Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}}
		direct, err := m.View(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		unified, err := u.View(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		for _, dir := range [][]capability{
			readDirectory(t, resourceClient(t, direct), "baseline"),
			readDirectory(t, resourceClient(t, unified), "baseline"),
		} {
			if slices.ContainsFunc(dir, func(c capability) bool { return c.Operation == "baseline.refresh.one" }) != (actor == "config") {
				t.Fatalf("actor %s, directory %+v", actor, dir)
			}
		}
	}
}

func TestBaselineWireFailureEnvelope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		id                string
		version, branches int
	}{
		{"baseline.example", 1, 1}, {"baseline.example", 2, 2}, {"other.example", 1, 2},
	} {
		op := operator.Operation{ID: tc.id, OutputSchema: operator.ResultSchemaFor[struct{}]()}.WithResultVersions(tc.version)
		choices, _ := wireSchema(op.OutputSchema)["anyOf"].([]any)
		if len(choices) != tc.branches {
			t.Fatalf("%s v%d branches: %d", tc.id, tc.version, len(choices))
		}
	}
}

func TestBaselineWireBatchFailure(t *testing.T) {
	t.Parallel()
	op := operator.Operation{ID: "baseline.example", OutputSchema: operator.ResultSchemaFor[struct{}]()}.WithResultVersions(1)
	fields, _ := op.OutputSchema["properties"].(map[string]any)
	result, _ := fields["result"].(map[string]any)
	item := map[string]any{"type": "object"}
	batch := map[string]any{"type": "array"}
	result["anyOf"] = []any{item, map[string]any{"type": "null"}, batch}
	if !includesBaselineFailure(op.OutputSchema) {
		t.Fatal("nullable batch result should include transport failures")
	}
	result["anyOf"] = []any{item, batch, map[string]any{"type": "null", "not": map[string]any{}}}
	if includesBaselineFailure(op.OutputSchema) {
		t.Fatal("constrained null branch cannot guarantee a transport failure")
	}
	result["anyOf"] = []any{item, batch}
	if includesBaselineFailure(op.OutputSchema) {
		t.Fatal("non-nullable batch requires an explicit failure envelope")
	}
}
